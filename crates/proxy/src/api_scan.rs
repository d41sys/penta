//! API scans: send API requests (typically seeded from an OpenAPI/Swagger/GraphQL definition),
//! check every exchange against the OWASP API Top 10 passive rules and GraphQL document limits,
//! and probe each origin for CORS origin reflection and each GraphQL endpoint for introspection.
//! Every request goes through the replay engine, so it is scope-checked, paced and recorded.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::AtomicBool;

use domain::{
    FindingRecord, HeaderList, VerdictSource, compute_finding_fingerprint, finding_origin,
    fingerprint_id,
};
use policy::PolicyDecision;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::active::{AuditRequest, Confidence, insertion_points};
use crate::api_audit::{
    ApiAuditFinding, ApiAuditSeverity, ApiExchange, GRAPHQL_INTROSPECTION_PROBE_BODY,
    GraphQlAuditLimits, UNTRUSTED_CORS_PROBE_ORIGIN, analyze_api_exchange_passive,
    analyze_graphql_document, cors_probe_findings, graphql_introspection_findings,
};
use crate::api_import::{ImportNote, build_repeater_seeds_from_spec};
use crate::audit_config::action_risk_for_method;
use crate::intruder::{AttackContext, AttackControl};
use crate::login::{LoginUse, METHOD_OVERRIDES};
use crate::replay::{
    ForeignHost, Refusals, ReplayError, ReplayOptions, ReplayRequest, ReplayResponse,
    replay_with_options,
};
use crate::scan_report::{Untested, UntestedReason};
use crate::suite::ToolSource;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ApiScanOptions {
    pub probe_cors: bool,
    pub probe_graphql: bool,
}

impl Default for ApiScanOptions {
    fn default() -> Self {
        Self {
            probe_cors: true,
            probe_graphql: true,
        }
    }
}

/// One API finding, tied to the request that showed it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EndpointFinding {
    pub rule_id: String,
    /// OWASP API Security Top 10 code, e.g. `API1:2023`.
    pub category: String,
    pub cwe: String,
    pub severity: ApiAuditSeverity,
    /// How sure the rule is, for one that says so.
    #[serde(default)]
    pub confidence: Option<Confidence>,
    pub title: String,
    pub evidence: String,
    pub remediation: String,
    pub method: String,
    pub url: String,
    pub traffic_id: Option<i64>,
    /// Finding id the result was stored under, when persisted.
    pub finding_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ApiScanEvent {
    /// Work on request `index` (0-based) started.
    Item {
        index: usize,
        total: usize,
        url: String,
    },
    Finding {
        finding: Box<EndpointFinding>,
    },
    Progress {
        requests_sent: usize,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiScanReport {
    pub items_done: usize,
    pub requests_sent: usize,
    pub findings: usize,
    /// Requests the scope refused or that failed to send.
    pub not_sent: usize,
    /// Why the scan ended early: a request was sent that History could not record.
    pub error: Option<String>,
    /// How many requests scope or a `Host` rule refused, and why the first one was; also why a
    /// login could not sign in.
    pub warning: Option<String>,
    /// Requests nothing can be said of: not sent, not answered, or because of their login.
    #[serde(default)]
    pub untested: Untested,
    /// A login could not sign in, so the rest was not sent.
    #[serde(default)]
    pub signed_out: bool,
}

/// The requests an API description gives, and what of it gives none.
#[derive(Debug, Default)]
pub struct SpecRequests {
    pub requests: Vec<AuditRequest>,
    /// Requests that need a variable the file gives no value, as they are said.
    pub unresolved: Vec<String>,
    /// Requests past the limit of one import.
    pub cut: usize,
    pub notes: Vec<ImportNote>,
}

/// Requests for every endpoint in `spec` (`base_url` overrides the spec's servers when set),
/// each with `headers` added.
pub fn requests_from_spec(
    spec: &str,
    base_url: &str,
    headers: &HeaderList,
) -> Result<SpecRequests, String> {
    let base = Some(base_url.trim()).filter(|b| !b.is_empty());
    let found = build_repeater_seeds_from_spec(spec, base)?;
    let mut out = SpecRequests {
        cut: found.cut,
        notes: found.notes,
        ..SpecRequests::default()
    };
    for seed in found.seeds {
        if !seed.unresolved.is_empty() {
            out.unresolved.push(format!(
                "{} {} needs {}",
                seed.method,
                seed.shown,
                seed.unresolved.join(", ")
            ));
            continue;
        }
        let mut all: HeaderList = seed.headers.into_iter().collect();
        for (k, v) in headers.iter() {
            all.set(k, v);
        }
        out.requests.push(AuditRequest {
            method: seed.method,
            url: seed.url,
            headers: all,
            body: seed.body.into_bytes(),
        });
    }
    Ok(out)
}

/// Whether sending `request` may change something: its method is not GET, HEAD or OPTIONS, or a
/// method-override header or a `_method` parameter names one that is not.
#[must_use]
pub fn changes_state(request: &AuditRequest) -> bool {
    let unsafe_ = |method: &str| {
        !["GET", "HEAD", "OPTIONS"]
            .iter()
            .any(|safe| method.trim().eq_ignore_ascii_case(safe))
    };
    // An override that names nothing overrides nothing.
    let names_unsafe = |method: &str| !method.trim().is_empty() && unsafe_(method);
    unsafe_(&request.method)
        || request.headers.iter().any(|(name, value)| {
            METHOD_OVERRIDES
                .iter()
                .any(|header| name.eq_ignore_ascii_case(header))
                && names_unsafe(value)
        })
        || insertion_points(request, &[], usize::MAX)
            .iter()
            .any(|point| {
                matches!(point.name.as_str(), "_method" | "/_method")
                    && point.base_value != "null"
                    && names_unsafe(&point.base_value)
            })
}

/// Whether the request is a GraphQL call: a `graphql` path, or a JSON body carrying a `query`.
fn is_graphql(req: &AuditRequest) -> bool {
    let path_hit =
        Url::parse(&req.url).is_ok_and(|u| u.path().to_ascii_lowercase().contains("graphql"));
    let body_hit = serde_json::from_slice::<Value>(&req.body).is_ok_and(|v| {
        let has_query = |o: &Value| o.get("query").is_some_and(Value::is_string);
        has_query(&v) || v.as_array().is_some_and(|a| a.iter().any(has_query))
    });
    path_hit || body_hit
}

fn without_query(url: &str) -> String {
    Url::parse(url).map_or_else(
        |_| url.to_string(),
        |mut u| {
            u.set_query(None);
            u.set_fragment(None);
            u.to_string()
        },
    )
}

pub(crate) fn persist_endpoint_finding(
    ctx: AttackContext<'_>,
    finding: &EndpointFinding,
    id_prefix: &str,
) -> Option<String> {
    let parsed = Url::parse(&finding.url).ok()?;
    let asset = parsed.host_str().unwrap_or_default().to_string();
    let endpoint = format!("{} {}", finding.method, parsed.path());
    let fingerprint =
        compute_finding_fingerprint(&finding.rule_id, &finding_origin(&finding.url), &endpoint);
    let record = FindingRecord {
        id: format!("{id_prefix}-{}", fingerprint_id(&fingerprint)),
        title: finding.title.clone(),
        severity: serde_json::to_value(finding.severity)
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_else(|| "info".into()),
        vuln_class: finding.rule_id.clone(),
        status: "candidate".into(),
        asset_id: Some(asset),
        traffic_id: finding.traffic_id,
        summary: format!(
            "{} ({}, {})\n\nURL: {} {}\n{}Evidence: {}\n\nRemediation: {}",
            finding.title,
            finding.category,
            finding.cwe,
            finding.method,
            finding.url,
            finding
                .confidence
                .map_or_else(String::new, |c| format!("Confidence: {c:?}\n")),
            finding.evidence,
            finding.remediation
        ),
        poc_script: None,
        created_at_ms: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX)),
    };
    ctx.store
        .upsert_finding_dedup_with_fingerprint(&record, &fingerprint, VerdictSource::Scan)
        .ok()
        .map(|(id, _)| id)
}

struct Sender<'a, 'c> {
    ctx: AttackContext<'a>,
    control: &'c AttackControl,
    sent: usize,
    not_sent: usize,
    refused: Refusals,
    halted: Option<String>,
    /// Why a login could not sign in; nothing more is sent after it.
    signed_out: Option<String>,
    untested: Untested,
    /// Method, address and body of each request in `untested`.
    missed: BTreeSet<(String, String, Vec<u8>)>,
}

impl Sender<'_, '_> {
    /// List `req` once, though a probe may repeat it.
    fn miss(&mut self, req: &AuditRequest, reason: UntestedReason) {
        let named = (req.method.clone(), req.url.clone(), req.body.clone());
        if self.missed.insert(named) {
            self.untested.add_request(req, reason);
        }
    }

    async fn send(&mut self, req: &AuditRequest) -> Option<ReplayResponse> {
        if self.halted.is_some() || self.signed_out.is_some() || !self.control.proceed().await {
            return None;
        }
        let risk = action_risk_for_method(&req.method);
        if let PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } =
            self.ctx.policy.evaluate_url(&req.url, risk)
        {
            self.refused.note(reason);
            self.not_sent += 1;
            self.miss(req, UntestedReason::NotSent);
            return None;
        }
        let host = Url::parse(&req.url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string));
        let _slot = self
            .control
            .paced(self.ctx.pacer, host.as_deref().unwrap_or_default())
            .await?;
        let replay = ReplayRequest {
            method: req.method.clone(),
            url: req.url.clone(),
            headers: req.headers.clone(),
            body: req.body.clone(),
        };
        let dead = AtomicBool::new(false);
        let options = ReplayOptions {
            sessions: self.ctx.sessions,
            login: LoginUse::Rules,
            dead_answer: Some(&dead),
            blobs: self.ctx.blobs,
            bus: self.ctx.bus,
            tool_source: ToolSource::Scanner,
            foreign_host: ForeignHost::IfInScope,
            ..ReplayOptions::default()
        };
        self.sent += 1;
        let resp = match self
            .control
            .in_flight(replay_with_options(
                &replay,
                self.ctx.policy,
                self.ctx.store,
                options,
            ))
            .await
        {
            Ok(resp) => resp,
            Err(err @ (ReplayError::Unrecorded { .. } | ReplayError::Vault(_))) => {
                self.halted = Some(err.to_string());
                return None;
            }
            Err(ReplayError::SignIn { account, why, .. }) => {
                self.signed_out = Some(format!("cannot sign in as {account}: {why}"));
                return None;
            }
            Err(err) => {
                let reason = match &err {
                    _ if self.control.is_stopped() => UntestedReason::Stopped,
                    ReplayError::Dns(_) | ReplayError::Transport(_) => UntestedReason::NoAnswer,
                    _ => UntestedReason::NotSent,
                };
                if let ReplayError::PolicyDenied(why) = err {
                    self.refused.note(why);
                }
                self.not_sent += 1;
                self.miss(req, reason);
                return None;
            }
        };
        if let Some(host) = &host {
            self.ctx
                .pacer
                .record_status(host, resp.status_code, resp.headers.get("retry-after"));
        }
        if dead.into_inner() {
            self.miss(req, UntestedReason::SignInFailed);
        }
        Some(resp)
    }
}

fn emit(
    ctx: AttackContext<'_>,
    found: Vec<ApiAuditFinding>,
    req: &AuditRequest,
    traffic_id: Option<i64>,
    report: &mut ApiScanReport,
    on_event: &mut impl FnMut(ApiScanEvent),
) {
    for f in found {
        let mut finding = EndpointFinding {
            rule_id: f.rule_id,
            category: f.owasp_category.code().to_string(),
            cwe: f.cwe,
            severity: f.severity,
            confidence: None,
            title: f.title,
            evidence: f.evidence,
            remediation: f.remediation,
            method: req.method.clone(),
            url: req.url.clone(),
            traffic_id,
            finding_id: None,
        };
        finding.finding_id = persist_endpoint_finding(ctx, &finding, "api");
        report.findings += 1;
        on_event(ApiScanEvent::Finding {
            finding: Box::new(finding),
        });
    }
}

/// Send each request once, check the exchanges, then run the CORS and GraphQL probes. Findings
/// are stored (deduplicated) and streamed through `on_event`.
pub async fn run_api_scan<F>(
    requests: &[AuditRequest],
    options: ApiScanOptions,
    ctx: AttackContext<'_>,
    control: &AttackControl,
    mut on_event: F,
) -> ApiScanReport
where
    F: FnMut(ApiScanEvent),
{
    let _work = policy::stop::begin(policy::stop::WorkKind::Scan);
    let mut sender = Sender {
        ctx,
        control,
        sent: 0,
        not_sent: 0,
        refused: Refusals::default(),
        halted: None,
        signed_out: None,
        untested: Untested::default(),
        missed: BTreeSet::new(),
    };
    let mut report = ApiScanReport::default();
    let mut cors_targets: BTreeMap<String, &AuditRequest> = BTreeMap::new();
    let mut graphql_targets: BTreeSet<String> = BTreeSet::new();
    let limits = GraphQlAuditLimits::default();
    for (index, req) in requests.iter().enumerate() {
        if control.is_stopped() || sender.halted.is_some() || sender.signed_out.is_some() {
            break;
        }
        on_event(ApiScanEvent::Item {
            index,
            total: requests.len(),
            url: req.url.clone(),
        });
        let graphql = is_graphql(req);
        if graphql {
            graphql_targets.insert(without_query(&req.url));
            if let Ok(analysis) =
                analyze_graphql_document(&String::from_utf8_lossy(&req.body), &limits)
            {
                emit(
                    ctx,
                    analysis.findings,
                    req,
                    None,
                    &mut report,
                    &mut on_event,
                );
            }
        }
        if req.method.eq_ignore_ascii_case("GET")
            && let Ok(url) = Url::parse(&req.url)
        {
            cors_targets
                .entry(url.origin().ascii_serialization())
                .or_insert(req);
        }
        if let Some(resp) = sender.send(req).await {
            let exchange = ApiExchange {
                method: req.method.clone(),
                url: req.url.clone(),
                request_headers: req.headers.clone(),
                request_body: req.body.clone(),
                response_status: resp.status_code,
                response_headers: resp.headers.clone(),
                response_body: resp.body.clone(),
            };
            emit(
                ctx,
                analyze_api_exchange_passive(&exchange),
                req,
                Some(resp.traffic_id),
                &mut report,
                &mut on_event,
            );
        }
        if sender.signed_out.is_some() {
            break;
        }
        report.items_done = index + 1;
        on_event(ApiScanEvent::Progress {
            requests_sent: sender.sent,
        });
    }

    if options.probe_cors {
        for req in cors_targets.into_values() {
            if control.is_stopped() {
                break;
            }
            let mut probe = req.clone();
            probe.headers.remove("origin");
            probe.headers.push("Origin", UNTRUSTED_CORS_PROBE_ORIGIN);
            if let Some(resp) = sender.send(&probe).await {
                emit(
                    ctx,
                    cors_probe_findings(&resp.headers),
                    &probe,
                    Some(resp.traffic_id),
                    &mut report,
                    &mut on_event,
                );
            }
        }
    }
    if options.probe_graphql {
        let auth: HeaderList = requests
            .iter()
            .find(|r| is_graphql(r))
            .map(|r| {
                r.headers
                    .iter()
                    .filter(|(k, _)| {
                        k.eq_ignore_ascii_case("authorization") || k.eq_ignore_ascii_case("cookie")
                    })
                    .collect()
            })
            .unwrap_or_default();
        for url in graphql_targets {
            if control.is_stopped() {
                break;
            }
            let mut headers = auth.clone();
            headers.push("Content-Type", "application/json");
            headers.push("Accept", "application/json");
            let probe = AuditRequest {
                method: "POST".into(),
                url,
                headers,
                body: GRAPHQL_INTROSPECTION_PROBE_BODY.into(),
            };
            if let Some(resp) = sender.send(&probe).await {
                emit(
                    ctx,
                    graphql_introspection_findings(resp.status_code, &resp.body),
                    &probe,
                    Some(resp.traffic_id),
                    &mut report,
                    &mut on_event,
                );
            }
        }
    }
    report.requests_sent = sender.sent;
    report.not_sent = sender.not_sent;
    report.warning = sender.refused.warning();
    if let Some(why) = sender.signed_out {
        report.signed_out = true;
        for req in &requests[report.items_done..] {
            sender
                .untested
                .add_request(req, UntestedReason::SignInFailed);
        }
        report.warning = Some(match report.warning.take() {
            Some(warning) => format!("{why}. {warning}"),
            None => why,
        });
    }
    report.untested = sender.untested;
    report.error = sender.halted;
    on_event(ApiScanEvent::Progress {
        requests_sent: sender.sent,
    });
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(method: &str, url: &str, body: &str) -> AuditRequest {
        AuditRequest {
            method: method.into(),
            url: url.into(),
            headers: HeaderList::new(),
            body: body.into(),
        }
    }

    #[test]
    fn an_endpoint_flaw_on_two_ports_is_two_findings() -> Result<(), Box<dyn std::error::Error>> {
        let policy = policy::ScopePolicy::new(Vec::new(), Vec::new(), true);
        let pacer = policy::EgressPacer::from_profile(policy::NoiseProfile::Off);
        let store = domain::WorkspaceStore::open_in_memory()?;
        let ctx = AttackContext {
            policy: &policy,
            pacer: &pacer,
            store: &store,
            blobs: None,
            bus: None,
            sessions: None,
        };
        let stored = |server: &str| {
            let finding = EndpointFinding {
                rule_id: "jwt-none".into(),
                category: "API2:2023".into(),
                cwe: "CWE-347".into(),
                severity: ApiAuditSeverity::High,
                confidence: None,
                title: "Unsigned token accepted".into(),
                evidence: "200".into(),
                remediation: "Check the signature".into(),
                method: "GET".into(),
                url: format!("{server}/me"),
                traffic_id: None,
                finding_id: None,
            };
            persist_endpoint_finding(ctx, &finding, "jwt").ok_or("not stored")
        };
        let ids = [stored("http://a.test:3000")?, stored("http://a.test:8080")?];
        assert_ne!(ids[0], ids[1]);
        assert_eq!(stored("https://a.test")?, stored("https://a.test:443")?);
        assert_eq!(stored("http://a.test:3000")?, ids[0]);
        assert_eq!(store.list_findings()?.len(), 3);
        Ok(())
    }

    #[test]
    fn graphql_calls_are_recognised_by_path_or_body() {
        assert!(is_graphql(&req("POST", "https://a.test/graphql", "")));
        assert!(is_graphql(&req(
            "POST",
            "https://a.test/api",
            r#"{"query":"{ me { id } }"}"#
        )));
        assert!(is_graphql(&req(
            "POST",
            "https://a.test/api",
            r#"[{"query":"{ a }"}]"#
        )));
        assert!(!is_graphql(&req(
            "POST",
            "https://a.test/api",
            r#"{"q":"x"}"#
        )));
    }

    #[test]
    fn spec_requests_carry_the_extra_headers_and_base_url() -> Result<(), String> {
        let spec = r#"{"openapi":"3.0.0","info":{"title":"t","version":"1"},
            "servers":[{"url":"https://prod.example"}],
            "paths":{"/users/{id}":{"get":{"summary":"user"},"delete":{}}}}"#;
        let headers: HeaderList = [("Authorization", "Bearer t")].into_iter().collect();
        let reqs = requests_from_spec(spec, "http://127.0.0.1:9", &headers)?.requests;
        assert_eq!(reqs.len(), 2);
        assert!(
            reqs.iter()
                .all(|r| r.url.starts_with("http://127.0.0.1:9/users/"))
        );
        assert!(
            reqs.iter()
                .all(|r| r.headers.get("Authorization") == Some("Bearer t"))
        );
        Ok(())
    }
}
