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
//! positive is repeated once before it is reported. A server that waits on a malformed body
//! hangs too, so a timing result is tentative.

use std::time::{Duration, Instant};

use domain::{FindingRecord, StoreError, VerdictSource};
use policy::ActionRisk;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::active::{AuditRequest, Confidence, canary};
use crate::api_audit::ApiAuditSeverity;
use crate::api_scan::{EndpointFinding, persist_endpoint_finding};
use crate::group_send::{NO_VAULT, holds_handle};
use crate::intruder::{AttackContext, AttackControl};
use crate::raw_http::{
    RawConn, RawReadError, RawResponse, RawTarget, host_header, parse_verbatim, record_exchange,
};
use crate::replay::{Attempt, ReplayError, ReplayRequest};
use crate::scan_report::{Untested, UntestedReason};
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

    /// What was seen, not what it may mean.
    const fn title(self) -> &'static str {
        match self {
            Self::ClTe => "Request smuggling timing: the CL.TE probe timed out twice",
            Self::TeCl => "Request smuggling timing: the TE.CL probe timed out twice",
            Self::Cl0 => {
                "CL.0: the next request on the connection got the smuggled request's status"
            }
        }
    }

    /// A timeout has many causes; an answer that changes with what was smuggled has few.
    const fn weight(self) -> (ApiAuditSeverity, Confidence) {
        match self {
            Self::ClTe | Self::TeCl => (ApiAuditSeverity::Medium, Confidence::Tentative),
            Self::Cl0 => (ApiAuditSeverity::High, Confidence::Firm),
        }
    }
}

/// One probe's positive result, with its own exchange.
struct Seen {
    kind: DesyncKind,
    evidence: String,
    traffic_id: Option<i64>,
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
    /// A probe could not run against an item (out of scope, unreachable).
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
    /// Endpoints a probe got no answer from, or could not be sent to.
    #[serde(default)]
    pub untested: Untested,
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
            halted: None,
            missed: None,
        };
        match prober.probe_all(options, control).await {
            Ok(found) => {
                for seen in found {
                    let finding = prober.finding(seen);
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
        if prober.halted.is_none()
            && let Some(mut reason) = prober.missed
        {
            if control.is_stopped() {
                reason = UntestedReason::Stopped;
            }
            let endpoint = AuditRequest {
                method: base.method.clone(),
                url: base.url.clone(),
                headers: Default::default(),
                body: Vec::new(),
            };
            report.untested.add_request(&endpoint, reason);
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
    /// Why an exchange that was sent is missing from History; nothing more is sent after it.
    halted: Option<String>,
    /// Why a probe that should have been answered was not.
    missed: Option<UntestedReason>,
}

/// How one raw exchange ended.
enum Probe {
    Answered(RawResponse, Duration),
    /// Nothing came back in time; holds the exchange's id in History.
    Hung(Option<i64>),
    Closed,
}

impl Prober<'_, '_> {
    async fn probe_all(
        &mut self,
        options: DesyncOptions,
        control: &AttackControl,
    ) -> Result<Vec<Seen>, String> {
        // Probes are written from these headers, and nothing here fills a handle in.
        if holds_handle(&self.base.url, &self.base.headers, &self.base.body) {
            self.missed = Some(UntestedReason::NotSent);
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
        .map_err(|e| {
            self.missed = Some(match e {
                ReplayError::Dns(_) | ReplayError::Transport(_) | ReplayError::TimedOut(_) => {
                    UntestedReason::NoAnswer
                }
                _ => UntestedReason::NotSent,
            });
            e.to_string()
        })?;
        let baseline = self.baseline(&target).await?;
        let mut found = Vec::new();
        // Answers this slow hide what a timing probe shows; CL.0 is told by what comes back.
        let timed = baseline < self.timeout / 2;
        if !timed && (options.probe_cl_te || options.probe_te_cl) {
            self.missed = Some(UntestedReason::Untimed);
        }
        if options.probe_cl_te
            && timed
            && control.proceed().await
            && let Some(seen) = self.timing_probe(&target, DesyncKind::ClTe, baseline).await
        {
            found.push(seen);
        }
        if options.probe_te_cl
            && timed
            && found.is_empty()
            && control.proceed().await
            && let Some(seen) = self.timing_probe(&target, DesyncKind::TeCl, baseline).await
        {
            found.push(seen);
        }
        if options.probe_cl_0
            && control.proceed().await
            && let Some(seen) = self.cl0_probe(&target).await
        {
            found.push(seen);
        }
        Ok(found)
    }

    /// How long a well-formed POST takes.
    async fn baseline(&mut self, target: &RawTarget) -> Result<Duration, String> {
        let req = self.post_request(target, &[("Content-Length", "3")], b"x=1");
        match self.exchange(target, &req).await {
            Probe::Answered(_, took) => Ok(took),
            Probe::Hung(_) | Probe::Closed => {
                self.missed = Some(UntestedReason::NoAnswer);
                Err("baseline request got no response".into())
            }
        }
    }

    /// Hangs twice where the baseline answered: evidence string, else `None`.
    async fn timing_probe(
        &mut self,
        target: &RawTarget,
        kind: DesyncKind,
        baseline: Duration,
    ) -> Option<Seen> {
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
        let mut traffic_id = None;
        for _ in 0..2 {
            let Probe::Hung(id) = self.exchange(target, &raw).await else {
                return None;
            };
            traffic_id = id;
        }
        Some(Seen {
            kind,
            evidence: format!(
                "{} probe got no response within {}ms twice; a normal POST answered in {}ms",
                kind.label(),
                self.timeout.as_millis(),
                baseline.as_millis()
            ),
            traffic_id,
        })
    }

    /// The second request on the connection is answered as the smuggled canary, twice.
    async fn cl0_probe(&mut self, target: &RawTarget) -> Option<Seen> {
        let path = Url::parse(&self.base.url).ok()?.path().to_string();
        let canary = format!("/{}", canary(&format!("desync{}", rand_u32())));
        let normal = self.get_request(target, &path);
        let direct_canary = self.get_request(target, &canary);
        let Probe::Answered(normal_resp, _) = self.exchange(target, &normal).await else {
            self.missed = Some(UntestedReason::NoAnswer);
            return None;
        };
        let Probe::Answered(canary_resp, _) = self.exchange(target, &direct_canary).await else {
            self.missed = Some(UntestedReason::NoAnswer);
            return None;
        };
        if self.turned_away(&normal_resp) || self.turned_away(&canary_resp) {
            return None;
        }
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
        let attack_end = attack.len();
        attack.extend_from_slice(&normal);
        let mut traffic_id = None;
        for _ in 0..2 {
            if self.halted.is_some() {
                return None;
            }
            let _slot = self.control.paced(self.ctx.pacer, &target.host).await?;
            let Ok(mut conn) = target.connect().await else {
                self.missed = Some(UntestedReason::NoAnswer);
                return None;
            };
            self.sent += 2;
            conn.write(&attack).await.ok()?;
            // The finding opens the request that carried the smuggled one.
            let (first, id) = self
                .answer(target, &mut conn, &attack[..attack_end])
                .await?;
            // A busy server may close the connection behind this answer.
            if self.turned_away(&first) {
                return None;
            }
            let (second, _) = self.answer(target, &mut conn, &normal).await?;
            if self.turned_away(&second) {
                return None;
            }
            traffic_id = id;
            if second.status != canary_resp.status || second.status == normal_resp.status {
                return None;
            }
        }
        Some(Seen {
            kind: DesyncKind::Cl0,
            evidence: format!(
                "after a POST whose body began a request for {canary}, the next request on the \
                 connection (GET {path}, normally {}) was answered {} like {canary} itself, twice",
                normal_resp.status, canary_resp.status
            ),
            traffic_id,
        })
    }

    /// A server this busy may answer any request like the canary, so CL.0 is not tested.
    fn turned_away(&mut self, resp: &RawResponse) -> bool {
        let busy = matches!(resp.status, 429 | 502 | 503 | 504);
        if busy {
            self.missed = Some(UntestedReason::Refused);
        }
        busy
    }

    /// The next answer on `conn`, recorded as that of `raw`, with its id in History.
    async fn answer(
        &mut self,
        target: &RawTarget,
        conn: &mut RawConn,
        raw: &[u8],
    ) -> Option<(RawResponse, Option<i64>)> {
        let started = Instant::now();
        match self
            .control
            .unless_halted(conn.read_response(self.timeout, false))
            .await?
        {
            Ok(resp) => {
                let id = self.record(target, raw, &resp, millis(started.elapsed()));
                Some((resp, id))
            }
            Err(RawReadError::Timeout) => {
                self.record_unanswered(target, raw);
                self.missed = Some(UntestedReason::NoAnswer);
                None
            }
            Err(RawReadError::Closed | RawReadError::Invalid(_)) => None,
        }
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
    async fn exchange(&mut self, target: &RawTarget, raw: &[u8]) -> Probe {
        if self.halted.is_some() {
            return Probe::Closed;
        }
        let Some(_slot) = self.control.paced(self.ctx.pacer, &target.host).await else {
            return Probe::Closed;
        };
        let Ok(mut conn): Result<RawConn, ReplayError> = target.connect().await else {
            self.missed = Some(UntestedReason::NoAnswer);
            return Probe::Closed;
        };
        self.sent += 1;
        let started = Instant::now();
        if conn.write(raw).await.is_err() {
            return Probe::Closed;
        }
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
                self.record(target, raw, &resp, millis(took));
                Probe::Answered(resp, took)
            }
            Err(RawReadError::Timeout) => Probe::Hung(self.record_unanswered(target, raw)),
            Err(RawReadError::Closed | RawReadError::Invalid(_)) => Probe::Closed,
        }
    }

    /// The request `raw` as History shows it, with the framing headers it was sent with.
    fn sent_request(&mut self, raw: &[u8]) -> Option<ReplayRequest> {
        parse_verbatim(&self.base.url, raw)
            .map_err(|err| self.halted = Some(err.to_string()))
            .ok()
    }

    fn record(
        &mut self,
        target: &RawTarget,
        raw: &[u8],
        resp: &RawResponse,
        duration_ms: u64,
    ) -> Option<i64> {
        self.ctx
            .pacer
            .record_status(&target.host, resp.status, resp.headers.get("retry-after"));
        let req = self.sent_request(raw)?;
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
        self.recorded(recorded)
    }

    /// A probe that timed out is in History too, marked failed.
    fn record_unanswered(&mut self, target: &RawTarget, raw: &[u8]) -> Option<i64> {
        let req = self.sent_request(raw)?;
        let url = Url::parse(&req.url).ok()?;
        let path = url.query().map_or_else(
            || url.path().to_string(),
            |query| format!("{}?{query}", url.path()),
        );
        let recorded = Attempt {
            store: self.ctx.store,
            blobs: self.ctx.blobs,
            bus: self.ctx.bus,
            tool: ToolSource::Scanner.traffic_tool(),
            scheme: url.scheme(),
            host_port: &target.host_port,
            method: &req.method,
            path: &path,
            headers: &req.headers,
            body: &req.body,
            redactor: None,
            started: Instant::now()
                .checked_sub(self.timeout)
                .unwrap_or_else(Instant::now),
            armed: false,
        }
        .unanswered(&format!(
            "no response within {}ms",
            self.timeout.as_millis()
        ));
        self.recorded(recorded)
    }

    /// The id of a row just written; a failure ends the scan.
    fn recorded(&mut self, recorded: Result<i64, ReplayError>) -> Option<i64> {
        recorded
            .map_err(|err| {
                let id = err.traffic_id();
                self.halted = Some(err.to_string());
                id
            })
            .map_or_else(|id| id, Some)
    }

    /// A finding stored under the title and severity an earlier Penta gave it takes today's:
    /// a rescan alone keeps the old title and the higher severity. One a person judged or
    /// renamed stays as it is.
    fn restate(&self, id: &str, kind: DesyncKind, now: &EndpointFinding) -> Result<(), StoreError> {
        let Some(stored) = self.ctx.store.get_finding(id)? else {
            return Ok(());
        };
        let before = format!("Possible {} request smuggling", kind.label());
        if stored.title != before || stored.severity != "high" {
            return Ok(());
        }
        let severity = match now.severity {
            ApiAuditSeverity::Medium => "medium",
            _ => "high",
        };
        self.ctx.store.upsert_finding(
            &FindingRecord {
                title: now.title.clone(),
                severity: severity.to_string(),
                ..stored
            },
            VerdictSource::Scan,
        )
    }

    fn finding(&mut self, seen: Seen) -> EndpointFinding {
        let (severity, confidence) = seen.kind.weight();
        let mut finding = EndpointFinding {
            rule_id: seen.kind.rule_id().into(),
            category: "HTTP request smuggling".into(),
            cwe: "CWE-444".into(),
            severity,
            confidence: Some(confidence),
            title: seen.kind.title().into(),
            evidence: seen.evidence,
            remediation: "Make every hop agree on message length: reject requests that carry \
                both Content-Length and Transfer-Encoding or a malformed Transfer-Encoding, honour \
                Content-Length on every method, and use HTTP/2 end to end where possible."
                .into(),
            method: "POST".into(),
            url: self.base.url.clone(),
            traffic_id: seen.traffic_id,
            finding_id: None,
        };
        finding.finding_id = persist_endpoint_finding(self.ctx, &finding, "desync");
        if let Some(id) = &finding.finding_id
            && let Err(err) = self.restate(id, seen.kind, &finding)
        {
            self.halted = Some(err.to_string());
        }
        finding
    }
}

fn millis(took: Duration) -> u64 {
    u64::try_from(took.as_millis()).unwrap_or(u64::MAX)
}

fn rand_u32() -> u32 {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    nanos ^ std::process::id().rotate_left(16)
}
