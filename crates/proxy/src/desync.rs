//! HTTP request smuggling (desync) detection over raw HTTP/1.1 connections.
//!
//! Probes, in the order that avoids poisoning a back-end connection:
//! - **CL.TE**: `Content-Length` covers only part of a chunked body. A front-end that frames by
//!   length forwards a truncated chunk, and a back-end that frames by chunks waits for the rest.
//! - **TE.CL**: a complete chunked body shorter than `Content-Length`. A front-end that frames by
//!   chunks forwards less than the back-end expects, and the back-end waits. Skipped when CL.TE
//!   fired, because against a CL.TE pair this probe leaves bytes on the back-end connection.
//! - **CL.0**: a body holding the start of a request for a canary path, then a normal request on
//!   the same connection. A back-end that ignores `Content-Length` answers the canary instead.
//!
//! Timing probes count only when the baseline answers well within the timeout, and every
//! positive is repeated once before it is reported.

use domain::HeaderList;
use std::time::{Duration, Instant};

use policy::ActionRisk;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::active::canary;
use crate::api_audit::ApiAuditSeverity;
use crate::api_scan::{EndpointFinding, persist_endpoint_finding};
use crate::group_send::{NO_VAULT, holds_handle};
use crate::intruder::{AttackContext, AttackControl};
use crate::raw_http::{
    RawConn, RawReadError, RawResponse, RawTarget, host_header, record_exchange,
};
use crate::replay::{ReplayError, ReplayRequest};
use crate::suite::ToolSource;
use crate::upstream::Upstream;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DesyncOptions {
    /// How long a timing probe waits before it counts as a hang.
    pub timeout_ms: u64,
    pub probe_cl_te: bool,
    pub probe_te_cl: bool,
    pub probe_cl_0: bool,
}

impl Default for DesyncOptions {
    fn default() -> Self {
        Self {
            timeout_ms: 8_000,
            probe_cl_te: true,
            probe_te_cl: true,
            probe_cl_0: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DesyncKind {
    #[serde(rename = "CL.TE")]
    ClTe,
    #[serde(rename = "TE.CL")]
    TeCl,
    #[serde(rename = "CL.0")]
    Cl0,
}

impl DesyncKind {
    const fn rule_id(self) -> &'static str {
        match self {
            Self::ClTe => "desync-cl-te",
            Self::TeCl => "desync-te-cl",
            Self::Cl0 => "desync-cl-0",
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::ClTe => "CL.TE",
            Self::TeCl => "TE.CL",
            Self::Cl0 => "CL.0",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DesyncEvent {
    Item {
        index: usize,
        total: usize,
        url: String,
    },
    Finding {
        finding: Box<EndpointFinding>,
    },
    /// A probe could not run against an item (out of scope, unreachable, slow baseline).
    Skipped {
        url: String,
        reason: String,
    },
    Progress {
        requests_sent: usize,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DesyncReport {
    pub items_done: usize,
    pub requests_sent: usize,
    pub findings: usize,
    pub skipped: usize,
    /// Why the scan ended early: a request was sent that History could not record.
    pub error: Option<String>,
}

/// Probe every distinct origin+path in `requests` for request smuggling. Each probe is an
/// active action; out-of-scope items are skipped.
pub async fn run_desync_scan(
    requests: &[ReplayRequest],
    options: DesyncOptions,
    ctx: AttackContext<'_>,
    control: &AttackControl,
    mut on_event: impl FnMut(DesyncEvent),
) -> DesyncReport {
    let _work = policy::stop::begin(policy::stop::WorkKind::Scan);
    let mut seen = std::collections::BTreeSet::new();
    let items: Vec<&ReplayRequest> = requests
        .iter()
        .filter(|r| {
            Url::parse(&r.url).is_ok_and(|u| {
                seen.insert(format!(
                    "{}://{}{}",
                    u.scheme(),
                    u.host_str().unwrap_or_default(),
                    u.path()
                ))
            })
        })
        .collect();
    let mut report = DesyncReport::default();
    let upstream = match Upstream::load(ctx.store) {
        Ok(upstream) => upstream,
        Err(e) => {
            report.error = Some(ReplayError::Upstream(e).to_string());
            return report;
        }
    };
    let total = items.len();
    for (index, base) in items.into_iter().enumerate() {
        if !control.proceed().await {
            break;
        }
        on_event(DesyncEvent::Item {
            index,
            total,
            url: base.url.clone(),
        });
        let mut prober = Prober {
            ctx,
            upstream: &upstream,
            control,
            base,
            timeout: Duration::from_millis(options.timeout_ms.max(1_000)),
            sent: 0,
            traffic_ids: Vec::new(),
            halted: None,
        };
        match prober.probe_all(options, control).await {
            Ok(found) => {
                for kind_evidence in found {
                    let finding = prober.finding(kind_evidence);
                    report.findings += 1;
                    on_event(DesyncEvent::Finding {
                        finding: Box::new(finding),
                    });
                }
            }
            Err(_) if prober.halted.is_some() => {}
            Err(reason) => {
                report.skipped += 1;
                on_event(DesyncEvent::Skipped {
                    url: base.url.clone(),
                    reason,
                });
            }
        }
        report.requests_sent += prober.sent;
        report.items_done += 1;
        on_event(DesyncEvent::Progress {
            requests_sent: report.requests_sent,
        });
        if prober.halted.is_some() {
            report.error = prober.halted;
            break;
        }
    }
    report
}

struct Prober<'a, 'b> {
    ctx: AttackContext<'a>,
    upstream: &'b Upstream,
    control: &'b AttackControl,
    base: &'b ReplayRequest,
    timeout: Duration,
    sent: usize,
    traffic_ids: Vec<i64>,
    /// Why an exchange that was sent is missing from History; nothing more is sent after it.
    halted: Option<String>,
}

/// How one raw exchange ended.
enum Probe {
    Answered(RawResponse, Duration),
    Hung,
    Closed,
}

impl Prober<'_, '_> {
    async fn probe_all(
        &mut self,
        options: DesyncOptions,
        control: &AttackControl,
    ) -> Result<Vec<(DesyncKind, String)>, String> {
        // Probes are written from these headers, and nothing here fills a handle in.
        if holds_handle(&self.base.url, &self.base.headers, &self.base.body) {
            return Err(ReplayError::Vault(NO_VAULT.to_string()).to_string());
        }
        let target = RawTarget::resolve(
            &self.base.url,
            self.ctx.policy,
            self.upstream,
            None,
            ActionRisk::Active,
            |_| {},
        )
        .await
        .map_err(|e| e.to_string())?;
        let baseline = self.baseline(&target).await?;
        let mut found = Vec::new();
        if options.probe_cl_te
            && control.proceed().await
            && let Some(evidence) = self.timing_probe(&target, DesyncKind::ClTe, baseline).await
        {
            found.push((DesyncKind::ClTe, evidence));
        }
        if options.probe_te_cl
            && found.is_empty()
            && control.proceed().await
            && let Some(evidence) = self.timing_probe(&target, DesyncKind::TeCl, baseline).await
        {
            found.push((DesyncKind::TeCl, evidence));
        }
        if options.probe_cl_0
            && control.proceed().await
            && let Some(evidence) = self.cl0_probe(&target).await
        {
            found.push((DesyncKind::Cl0, evidence));
        }
        Ok(found)
    }

    /// A well-formed POST must answer in under half the timeout, or timing probes mean nothing.
    async fn baseline(&mut self, target: &RawTarget) -> Result<Duration, String> {
        let req = self.post_request(target, &[("Content-Length", "3")], b"x=1");
        match self.exchange(target, &req, "x=1").await {
            Probe::Answered(_, took) if took < self.timeout / 2 => Ok(took),
            Probe::Answered(_, took) => Err(format!(
                "baseline took {}ms, too slow for timing probes",
                took.as_millis()
            )),
            Probe::Hung | Probe::Closed => Err("baseline request got no response".into()),
        }
    }

    /// Hangs twice where the baseline answered: evidence string, else `None`.
    async fn timing_probe(
        &mut self,
        target: &RawTarget,
        kind: DesyncKind,
        baseline: Duration,
    ) -> Option<String> {
        let (headers, body): (&[(&str, &str)], &[u8]) = match kind {
            DesyncKind::ClTe => (
                &[("Transfer-Encoding", "chunked"), ("Content-Length", "4")],
                b"1\r\nA\r\nX",
            ),
            DesyncKind::TeCl => (
                &[("Transfer-Encoding", "chunked"), ("Content-Length", "6")],
                b"0\r\n\r\nX",
            ),
            DesyncKind::Cl0 => return None,
        };
        let raw = self.post_request(target, headers, body);
        let body_text = String::from_utf8_lossy(body).to_string();
        for _ in 0..2 {
            if !matches!(self.exchange(target, &raw, &body_text).await, Probe::Hung) {
                return None;
            }
        }
        Some(format!(
            "{} probe got no response within {}ms twice; a normal POST answered in {}ms",
            kind.label(),
            self.timeout.as_millis(),
            baseline.as_millis()
        ))
    }

    /// The second request on the connection is answered as the smuggled canary, twice.
    async fn cl0_probe(&mut self, target: &RawTarget) -> Option<String> {
        let path = Url::parse(&self.base.url).ok()?.path().to_string();
        let canary = format!("/{}", canary(&format!("desync{}", rand_u32())));
        let normal = self.get_request(target, &path);
        let direct_canary = self.get_request(target, &canary);
        let Probe::Answered(normal_resp, _) = self.exchange(target, &normal, "").await else {
            return None;
        };
        let Probe::Answered(canary_resp, _) = self.exchange(target, &direct_canary, "").await
        else {
            return None;
        };
        if normal_resp.status == canary_resp.status {
            return None;
        }
        let smuggled = format!("GET {canary} HTTP/1.1\r\nX-Ignore: x");
        let mut attack = self.post_request(
            target,
            &[
                ("Content-Length", &smuggled.len().to_string()),
                ("Connection", "keep-alive"),
            ],
            smuggled.as_bytes(),
        );
        attack.extend_from_slice(&normal);
        for _ in 0..2 {
            if self.halted.is_some() {
                return None;
            }
            let _slot = self.control.paced(self.ctx.pacer, &target.host).await?;
            let Ok(mut conn) = target.connect().await else {
                return None;
            };
            self.sent += 2;
            conn.write(&attack).await.ok()?;
            let first = self
                .control
                .unless_halted(conn.read_response(self.timeout, false))
                .await?
                .ok()?;
            self.record(target, "POST", &path, &smuggled, &first, 0);
            let second = self
                .control
                .unless_halted(conn.read_response(self.timeout, false))
                .await?
                .ok()?;
            self.record(target, "GET", &path, "", &second, 0);
            if second.status != canary_resp.status || second.status == normal_resp.status {
                return None;
            }
        }
        Some(format!(
            "after a POST whose body began a request for {canary}, the next request on the \
             connection (GET {path}, normally {}) was answered {} like {canary} itself, twice",
            normal_resp.status, canary_resp.status
        ))
    }

    fn post_request(&self, target: &RawTarget, framing: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
        let path = Url::parse(&self.base.url).map_or_else(
            |_| "/".to_string(),
            |u| match u.query() {
                Some(q) => format!("{}?{q}", u.path()),
                None => u.path().to_string(),
            },
        );
        let mut out = format!("POST {path} HTTP/1.1\r\n").into_bytes();
        self.push_headers(target, &mut out);
        out.extend_from_slice(b"Content-Type: application/x-www-form-urlencoded\r\n");
        for (k, v) in framing {
            out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(body);
        out
    }

    fn get_request(&self, target: &RawTarget, path: &str) -> Vec<u8> {
        let mut out = format!("GET {path} HTTP/1.1\r\n").into_bytes();
        self.push_headers(target, &mut out);
        out.extend_from_slice(b"\r\n");
        out
    }

    /// `Host` plus the base request's headers, minus anything that frames or ends the message.
    fn push_headers(&self, target: &RawTarget, out: &mut Vec<u8>) {
        out.extend_from_slice(format!("Host: {}\r\n", host_header(target)).as_bytes());
        for (k, v) in &self.base.headers {
            let skip = [
                "host",
                "content-length",
                "transfer-encoding",
                "connection",
                "content-type",
                "keep-alive",
            ]
            .iter()
            .any(|h| k.eq_ignore_ascii_case(h));
            if !skip {
                out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
            }
        }
    }

    /// Send `raw` on a fresh connection and wait for one response.
    async fn exchange(&mut self, target: &RawTarget, raw: &[u8], body_text: &str) -> Probe {
        if self.halted.is_some() {
            return Probe::Closed;
        }
        let Some(_slot) = self.control.paced(self.ctx.pacer, &target.host).await else {
            return Probe::Closed;
        };
        let Ok(mut conn): Result<RawConn, ReplayError> = target.connect().await else {
            return Probe::Closed;
        };
        self.sent += 1;
        let started = Instant::now();
        if conn.write(raw).await.is_err() {
            return Probe::Closed;
        }
        let (method, path) = request_line(raw);
        let Some(answer) = self
            .control
            .unless_halted(conn.read_response(self.timeout, false))
            .await
        else {
            return Probe::Closed;
        };
        match answer {
            Ok(resp) => {
                let took = started.elapsed();
                self.record(
                    target,
                    &method,
                    &path,
                    body_text,
                    &resp,
                    u64::try_from(took.as_millis()).unwrap_or(u64::MAX),
                );
                Probe::Answered(resp, took)
            }
            Err(RawReadError::Timeout) => Probe::Hung,
            Err(RawReadError::Closed | RawReadError::Invalid(_)) => Probe::Closed,
        }
    }

    fn record(
        &mut self,
        target: &RawTarget,
        method: &str,
        path: &str,
        body: &str,
        resp: &RawResponse,
        duration_ms: u64,
    ) {
        self.ctx
            .pacer
            .record_status(&target.host, resp.status, resp.headers.get("retry-after"));
        let scheme = if target.https { "https" } else { "http" };
        let req = ReplayRequest {
            method: method.into(),
            url: format!("{scheme}://{}{path}", target.host_port),
            headers: HeaderList::new(),
            body: body.as_bytes().to_vec(),
        };
        let recorded = record_exchange(
            self.ctx.store,
            self.ctx.blobs,
            self.ctx.bus,
            ToolSource::Scanner,
            target,
            &req,
            resp,
            duration_ms,
            String::new(),
        );
        match recorded {
            Ok(id) => self.traffic_ids.push(id),
            Err(err) => {
                self.traffic_ids.extend(err.traffic_id());
                self.halted = Some(err.to_string());
            }
        }
    }

    fn finding(&self, (kind, evidence): (DesyncKind, String)) -> EndpointFinding {
        let mut finding = EndpointFinding {
            rule_id: kind.rule_id().into(),
            category: "HTTP request smuggling".into(),
            cwe: "CWE-444".into(),
            severity: ApiAuditSeverity::High,
            title: format!("Possible {} request smuggling", kind.label()),
            evidence,
            remediation: "Make every hop agree on message length: reject requests that carry \
                both Content-Length and Transfer-Encoding or a malformed Transfer-Encoding, honour \
                Content-Length on every method, and use HTTP/2 end to end where possible."
                .into(),
            method: "POST".into(),
            url: self.base.url.clone(),
            traffic_id: self.traffic_ids.last().copied(),
            finding_id: None,
        };
        finding.finding_id = persist_endpoint_finding(self.ctx, &finding, "desync");
        finding
    }
}

fn request_line(raw: &[u8]) -> (String, String) {
    let line = raw
        .split(|b| *b == b'\r')
        .next()
        .map(|l| String::from_utf8_lossy(l).to_string())
        .unwrap_or_default();
    let mut parts = line.split(' ');
    (
        parts.next().unwrap_or("POST").to_string(),
        parts.next().unwrap_or("/").to_string(),
    )
}

fn rand_u32() -> u32 {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    nanos ^ std::process::id().rotate_left(16)
}
