//! Detection rules written from a proof of concept and tested before they are offered.
//!
//! The distinguishing part of the attack is what differs between it and its control (a query
//! value, a body field, a path, a header). Sigma, YARA and Suricata rules are written around
//! that, then run over the recorded attack exchanges and over benign exchanges. A rule passes
//! only when it fires on every attack, on no benign exchange, and the benign set has at least
//! [`MIN_BENIGN`] members; a rule that was never run against benign traffic is not a tested rule.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use agent::poc_intake::PocArtifact;
use agent::verifier::PocRequest;
use domain::blobs::BlobStore;
use domain::http_pcap::{HttpBytes, build_http_pcap, exchange_of_port};
use domain::{TrafficRecord, WorkspaceStore};
use plugins::{DockerClient, PluginManifest, RunLimits, build_tier2_run_argv, run_tier2_job};
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;
use url::Url;

use crate::detection_runner::{
    DetectionRuleInput, DetectionRuleKind, DetectionTestCase, run_detection_test_suite,
};
use crate::traffic_detection::{Case, read_exchange, run_sigma};

/// Fewest held-out benign exchanges a rule must be tested against. They are exchanges the rule
/// was not written or tuned on, apart from the control.
pub const MIN_BENIGN: usize = 3;
/// The row label of the PoC's own control exchange.
pub const CONTROL_LABEL: &str = "control";
const MAX_TOKEN_CHARS: usize = 120;

#[derive(Debug, Error)]
pub enum RuleGenError {
    #[error("the PoC has no request or no control to compare it with")]
    NoComparison,
    #[error(
        "nothing in the attack distinguishes it from the control well enough to write a rule on"
    )]
    NoDistinguishingToken,
    #[error("{0}")]
    Other(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Where {
    Query,
    Path,
    Body,
    Header(String),
}

/// A part of the attack that the control does not have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub at: Where,
    pub value: String,
}

fn raw_pairs(query: Option<&str>) -> BTreeMap<String, String> {
    query
        .unwrap_or("")
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (k.to_string(), v.to_string())
        })
        .collect()
}

fn strong(value: &str) -> bool {
    let v = value.trim();
    if v.is_empty() {
        return false;
    }
    let plain = v.chars().all(|c| c.is_ascii_alphanumeric());
    !(plain && v.chars().count() < 3)
}

/// What the attack has that the control does not.
#[must_use]
pub fn attack_tokens(attack: &PocRequest, control: &PocRequest) -> Vec<Token> {
    let mut out = Vec::new();
    let (Ok(a), Ok(c)) = (Url::parse(&attack.url), Url::parse(&control.url)) else {
        return out;
    };
    if a.path() != c.path() && strong(a.path()) {
        out.push(Token {
            at: Where::Path,
            value: a.path().to_string(),
        });
    }
    let (ap, cp) = (raw_pairs(a.query()), raw_pairs(c.query()));
    for (k, v) in &ap {
        if cp.get(k) != Some(v) && strong(v) {
            out.push(Token {
                at: Where::Query,
                value: v.chars().take(MAX_TOKEN_CHARS).collect(),
            });
            let decoded: String = url::form_urlencoded::parse(format!("x={v}").as_bytes())
                .next()
                .map(|(_, d)| d.into_owned())
                .unwrap_or_default();
            if decoded != *v && strong(&decoded) {
                out.push(Token {
                    at: Where::Query,
                    value: decoded.chars().take(MAX_TOKEN_CHARS).collect(),
                });
            }
        }
    }
    for (name, value) in &attack.headers {
        let protected = [
            "host",
            "cookie",
            "authorization",
            "content-type",
            "content-length",
        ]
        .iter()
        .any(|p| name.eq_ignore_ascii_case(p));
        if !protected && control.headers.get(name) != Some(value) && strong(value) {
            out.push(Token {
                at: Where::Header(name.to_ascii_lowercase()),
                value: value.clone(),
            });
        }
    }
    if let (Some(ab), cb) = (attack.body.as_deref(), control.body.as_deref())
        && Some(ab) != cb
    {
        let json_of = |b: &str| serde_json::from_str::<serde_json::Value>(b).ok();
        match (json_of(ab), cb.and_then(json_of)) {
            (Some(serde_json::Value::Object(am)), cm) => {
                let cm = cm.and_then(|v| v.as_object().cloned()).unwrap_or_default();
                for (k, v) in am {
                    if cm.get(&k) != Some(&v)
                        && let Some(s) = v.as_str().filter(|s| strong(s))
                    {
                        out.push(Token {
                            at: Where::Body,
                            value: s.chars().take(MAX_TOKEN_CHARS).collect(),
                        });
                    }
                }
            }
            _ if ab.contains('=') && !ab.contains('\n') => {
                let cp = raw_pairs(cb);
                for (k, v) in raw_pairs(Some(ab)) {
                    if cp.get(&k) != Some(&v) && strong(&v) {
                        out.push(Token {
                            at: Where::Body,
                            value: v.chars().take(MAX_TOKEN_CHARS).collect(),
                        });
                    }
                }
            }
            _ if strong(ab) => {
                out.push(Token {
                    at: Where::Body,
                    value: ab.chars().take(MAX_TOKEN_CHARS).collect(),
                });
            }
            _ => {}
        }
    }
    out.dedup();
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleMeta {
    pub title: String,
    pub description: String,
    pub cwe: Option<String>,
    pub cve: Option<String>,
    /// ATT&CK technique ids (`T1190`).
    pub attack_ids: Vec<String>,
    pub date: String,
}

fn uuid_of(seed: &str) -> String {
    let h = blake3::hash(seed.as_bytes());
    let b = h.as_bytes();
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-4{:01x}{:02x}-{:01x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6] & 0x0f,
        b[7],
        8 + (b[8] & 3),
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

fn tokens_of(poc: &PocArtifact) -> Result<Vec<Token>, RuleGenError> {
    let (Some(a), Some(c)) = (&poc.request, &poc.control) else {
        return Err(RuleGenError::NoComparison);
    };
    let t = attack_tokens(a, c);
    if t.is_empty() {
        return Err(RuleGenError::NoDistinguishingToken);
    }
    Ok(t)
}

/// A Sigma rule that matches the attack's distinguishing parts in a web-server log.
pub fn generate_sigma(poc: &PocArtifact, meta: &RuleMeta) -> Result<String, RuleGenError> {
    let tokens = tokens_of(poc)?;
    let mut selections: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for t in &tokens {
        let field = match &t.at {
            Where::Query => "cs-uri-query".to_string(),
            Where::Path => "cs-uri-stem".to_string(),
            Where::Body => "request.body".to_string(),
            Where::Header(n) => format!("request.header.{n}"),
        };
        selections.entry(field).or_default().push(t.value.clone());
    }
    let mut detection = serde_json::Map::new();
    let mut names = Vec::new();
    for (i, (field, values)) in selections.iter().enumerate() {
        let name = format!("selection_{}", i + 1);
        detection.insert(name.clone(), json!({ format!("{field}|contains"): values }));
        names.push(name);
    }
    detection.insert("condition".into(), json!(names.join(" or ")));
    let mut tags: Vec<String> = meta
        .attack_ids
        .iter()
        .map(|t| format!("attack.{}", t.to_ascii_lowercase()))
        .collect();
    if let Some(c) = meta.cve.as_ref().or(poc.cve.as_ref()) {
        tags.push(format!(
            "cve.{}",
            c.trim_start_matches("CVE-").to_ascii_lowercase()
        ));
    }
    let mut description = meta.description.clone();
    if let Some(cwe) = &meta.cwe {
        description.push_str(&format!(" ({cwe})"));
    }
    let doc = json!({
        "title": meta.title,
        "id": uuid_of(&format!("sigma\0{}", poc.id)),
        "status": "experimental",
        "description": description,
        "author": "penta",
        "date": meta.date,
        "tags": tags,
        "logsource": { "category": "webserver" },
        "detection": serde_json::Value::Object(detection),
        "falsepositives": ["A legitimate request that carries the same value"],
        "level": "high",
    });
    serde_yaml_ng::to_string(&doc).map_err(|e| RuleGenError::Other(e.to_string()))
}

fn suricata_escape(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric()
            || matches!(
                b,
                b' ' | b'.'
                    | b'_'
                    | b'~'
                    | b'%'
                    | b'/'
                    | b'-'
                    | b'='
                    | b'\''
                    | b'('
                    | b')'
                    | b'<'
                    | b'>'
            )
        {
            out.push(b as char);
        } else {
            out.push_str(&format!("|{b:02X}|"));
        }
    }
    out
}

/// A Suricata rule for the attack's distinguishing parts in the HTTP request (`http.uri` for
/// the query and path, `http.request_body`, `http.header`). One rule per distinct part, the
/// sids numbered from a base made from the PoC.
pub fn generate_suricata(poc: &PocArtifact, meta: &RuleMeta) -> Result<String, RuleGenError> {
    let tokens = tokens_of(poc)?;
    let h = blake3::hash(poc.id.as_bytes());
    let base = 1_000_000
        + (u32::from_le_bytes([h.as_bytes()[0], h.as_bytes()[1], h.as_bytes()[2], 0]) % 800_000);
    let msg: String = meta
        .title
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || " -_.".contains(*c))
        .collect();
    let mut out = String::new();
    for (i, t) in tokens.iter().enumerate() {
        let buffer = match &t.at {
            Where::Query | Where::Path => "http.uri",
            Where::Body => "http.request_body",
            Where::Header(_) => "http.header",
        };
        out.push_str(&format!(
            "alert http any any -> any any (msg:\"PENTA {msg}\"; flow:established,to_server; {buffer}; content:\"{}\"; nocase; classtype:web-application-attack; sid:{}; rev:1;)\n",
            suricata_escape(&t.value),
            base + u32::try_from(i).unwrap_or(0),
        ));
    }
    Ok(out)
}

/// A YARA rule on the shortest byte sequence (4 to 24 bytes) of `attack` that none of the
/// `tuning` samples (the control and benign requests, kept apart from the hold-out set the
/// rule is tested on) contains.
pub fn generate_yara(
    rule_name: &str,
    attack: &[u8],
    tuning: &[&[u8]],
) -> Result<String, RuleGenError> {
    if tuning.is_empty() {
        return Err(RuleGenError::Other(
            "a YARA rule is tuned against benign samples; none were given".to_string(),
        ));
    }
    let benign = tuning;
    let name: String = format!("penta_{rule_name}")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let contains = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);
    for len in 4..=24usize.min(attack.len()) {
        for w in attack.windows(len) {
            if benign.iter().any(|b| contains(b, w)) {
                continue;
            }
            let printable = w
                .iter()
                .all(|b| (0x20..0x7f).contains(b) && !matches!(b, b'"' | b'\\'));
            let pattern = if printable {
                format!("$a = \"{}\" ascii", String::from_utf8_lossy(w))
            } else {
                format!(
                    "$a = {{ {} }}",
                    w.iter()
                        .map(|b| format!("{b:02X}"))
                        .collect::<Vec<_>>()
                        .join(" ")
                )
            };
            return Ok(format!(
                "rule {name} {{\n    meta:\n        source = \"penta-poc\"\n    strings:\n        {pattern}\n    condition:\n        $a\n}}\n"
            ));
        }
    }
    Err(RuleGenError::NoDistinguishingToken)
}

// ----- testing -------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseRow {
    pub label: String,
    pub expect_match: bool,
    pub matched: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleTestReport {
    /// `sigma`, `yara` or `suricata`.
    pub kind: String,
    pub engine: String,
    pub tp: usize,
    pub fp: usize,
    pub tn: usize,
    pub fn_count: usize,
    pub passed: bool,
    pub reasons: Vec<String>,
    pub cases: Vec<CaseRow>,
    /// The capture the rule ran on was written from stored HTTP bytes, not recorded on a wire.
    pub synthetic_capture: bool,
}

/// `METHOD path` of a raw request, without the query.
fn route_of_raw(req: &[u8]) -> Option<String> {
    let line = std::str::from_utf8(req).ok()?.lines().next()?;
    let mut parts = line.split_whitespace();
    let (method, target) = (parts.next()?, parts.next()?);
    Some(format!(
        "{method} {}",
        target.split('?').next().unwrap_or(target)
    ))
}

/// Whether any benign request is on a route an attack is on.
fn shares_a_route(attacks: &[Option<String>], benign: &[Option<String>]) -> bool {
    attacks
        .iter()
        .flatten()
        .any(|a| benign.iter().flatten().any(|b| a == b))
}

fn finish(
    kind: &str,
    engine: &str,
    cases: Vec<CaseRow>,
    synthetic: bool,
    same_route: bool,
) -> RuleTestReport {
    let count = |expect: bool, matched: bool| {
        cases
            .iter()
            .filter(|c| c.expect_match == expect && c.matched == matched)
            .count()
    };
    let (tp, fn_count, fp, tn) = (
        count(true, true),
        count(true, false),
        count(false, true),
        count(false, false),
    );
    let held_out = cases
        .iter()
        .filter(|c| !c.expect_match && c.label != CONTROL_LABEL)
        .count();
    let mut reasons = Vec::new();
    if tp + fn_count == 0 {
        reasons.push("there is no attack exchange to test against".to_string());
    }
    if fn_count > 0 {
        reasons.push(format!("the rule missed {fn_count} attack exchange(s)"));
    }
    if fp > 0 {
        reasons.push(format!("the rule fired on {fp} benign exchange(s)"));
    }
    if !cases.iter().any(|c| c.label == CONTROL_LABEL) {
        reasons.push("the PoC's control exchange was not part of the test".to_string());
    }
    if held_out < MIN_BENIGN {
        reasons.push(format!(
            "benign hold-out set too small: {held_out} of at least {MIN_BENIGN}"
        ));
    }
    if !same_route {
        reasons.push(
            "no held-out benign exchange is on the attacked route (same method and path), so the rule was never tried against normal use of the endpoint it protects".to_string(),
        );
    }
    RuleTestReport {
        kind: kind.to_string(),
        engine: engine.to_string(),
        tp,
        fp,
        tn,
        fn_count,
        passed: reasons.is_empty(),
        reasons,
        cases,
        synthetic_capture: synthetic,
    }
}

/// Run a Sigma rule over recorded exchanges: `attacks` must match; the `control` and the
/// held-out `benign` exchanges must not.
pub fn test_sigma(
    store: &WorkspaceStore,
    blobs: &BlobStore,
    rule_yaml: &str,
    title: &str,
    attacks: &[i64],
    control: i64,
    benign: &[i64],
) -> Result<RuleTestReport, String> {
    let route_of = |id: &i64| -> Option<String> {
        let t = store.get_traffic_by_id(*id).ok().flatten()?;
        Some(format!(
            "{} {}",
            t.method,
            t.path.split('?').next().unwrap_or(&t.path)
        ))
    };
    let same_route = shares_a_route(
        &attacks.iter().map(route_of).collect::<Vec<_>>(),
        &benign.iter().map(route_of).collect::<Vec<_>>(),
    );
    let cases: Vec<Case> = attacks
        .iter()
        .map(|id| (id, true, format!("exchange #{id}")))
        .chain(std::iter::once((
            &control,
            false,
            CONTROL_LABEL.to_string(),
        )))
        .chain(
            benign
                .iter()
                .map(|id| (id, false, format!("exchange #{id}"))),
        )
        .map(|(id, expect, label)| Case {
            rule: title.to_string(),
            label,
            expect_match: expect,
            exchange: Some(*id),
            event: None,
        })
        .collect();
    let run = run_sigma(store, blobs, rule_yaml, &cases, 1, Duration::from_secs(10))?;
    if let Some(e) = run.errors.first() {
        return Err(format!("the rule did not load: {e:?}"));
    }
    let mut rows = Vec::new();
    for (case, outcome) in run.cases {
        rows.push(CaseRow {
            label: case.label,
            expect_match: case.expect_match,
            matched: outcome?,
        });
    }
    Ok(finish(
        "sigma",
        "built-in Sigma evaluator",
        rows,
        false,
        same_route,
    ))
}

/// Run a YARA rule over the raw bytes of the attack requests (must match), the control and the
/// held-out benign requests (must not).
pub fn test_yara(
    rule: &str,
    attacks: &[Vec<u8>],
    control: &[u8],
    benign: &[Vec<u8>],
) -> Result<RuleTestReport, String> {
    let same_route = shares_a_route(
        &attacks.iter().map(|a| route_of_raw(a)).collect::<Vec<_>>(),
        &benign.iter().map(|b| route_of_raw(b)).collect::<Vec<_>>(),
    );
    let labels: Vec<String> = (0..attacks.len())
        .map(|i| format!("attack {}", i + 1))
        .chain(std::iter::once(CONTROL_LABEL.to_string()))
        .chain((0..benign.len()).map(|i| format!("benign {}", i + 1)))
        .collect();
    let cases: Vec<DetectionTestCase> = attacks
        .iter()
        .map(|p| (p.as_slice(), true))
        .chain(std::iter::once((control, false)))
        .chain(benign.iter().map(|p| (p.as_slice(), false)))
        .enumerate()
        .map(|(i, (p, expect))| DetectionTestCase {
            id: labels[i].clone(),
            description: String::new(),
            expected_match: expect,
            payload: String::new(),
            payload_hex: Some(p.iter().map(|b| format!("{b:02x}")).collect()),
        })
        .collect();
    let report = run_detection_test_suite(
        &DetectionRuleInput {
            kind: DetectionRuleKind::Yara,
            source: rule.to_string(),
        },
        &cases,
    )
    .map_err(|e| e.to_string())?;
    let rows = report
        .case_results
        .iter()
        .map(|c| CaseRow {
            label: c.case_id.clone(),
            expect_match: c.expected_match,
            matched: c.actual_match,
        })
        .collect();
    Ok(finish(
        "yara",
        "built-in YARA evaluator",
        rows,
        false,
        same_route,
    ))
}

/// The raw HTTP bytes of a stored exchange.
#[must_use]
pub fn raw_exchange(blobs: &BlobStore, record: TrafficRecord) -> (Vec<u8>, Vec<u8>) {
    let ex = read_exchange(blobs, record, true);
    let mut req = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\n",
        ex.record.method, ex.record.path, ex.record.host
    )
    .into_bytes();
    for (n, v) in &ex.request_headers {
        if !n.eq_ignore_ascii_case("host") {
            req.extend_from_slice(format!("{n}: {v}\r\n").as_bytes());
        }
    }
    req.extend_from_slice(b"\r\n");
    req.extend_from_slice(&ex.request_body);
    let mut resp = format!("HTTP/1.1 {} \r\n", ex.record.status_code).into_bytes();
    for (n, v) in &ex.response_headers {
        resp.extend_from_slice(format!("{n}: {v}\r\n").as_bytes());
    }
    resp.extend_from_slice(b"\r\n");
    resp.extend_from_slice(&ex.response_body);
    (req, resp)
}

/// Alerts of a Suricata `eve.json`: the signature ids and client ports.
#[must_use]
pub fn parse_eve_alerts(eve: &str) -> Vec<(u32, u16)> {
    eve.lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|v| v["event_type"] == "alert")
        .filter_map(|v| {
            Some((
                u32::try_from(v["alert"]["signature_id"].as_u64()?).ok()?,
                u16::try_from(v["src_port"].as_u64()?).ok()?,
            ))
        })
        .collect()
}

/// Runs Suricata offline over a capture in the plugin's container: no network, the capture and
/// rules read-only, alerts written to the run folder.
#[derive(Debug)]
pub struct SuricataRunner<'a> {
    pub manifest: &'a PluginManifest,
    pub client: &'a DockerClient,
    /// Mounted read-only at `/workspace`; the capture and rules are written under it.
    pub workspace_dir: &'a Path,
    /// Mounted read-write at `/out`.
    pub run_dir: &'a Path,
    /// The plugin's own `suricata.yaml`, copied next to the capture.
    pub config: &'a Path,
}

/// Write the capture and the rules, run Suricata over them and test `rules` against the
/// exchanges: `attacks` must alert, `benign` must not. Without a working Docker the result is
/// an error naming why, never a pass.
pub async fn test_suricata(
    runner: &SuricataRunner<'_>,
    rules: &str,
    sids: &[u32],
    attacks: &[(Vec<u8>, Vec<u8>)],
    control: &(Vec<u8>, Vec<u8>),
    benign: &[(Vec<u8>, Vec<u8>)],
) -> Result<RuleTestReport, String> {
    let all: Vec<HttpBytes<'_>> = attacks
        .iter()
        .chain(std::iter::once(control))
        .chain(benign.iter())
        .map(|(q, r)| HttpBytes {
            request: q,
            response: r,
        })
        .collect();
    let inputs = runner.workspace_dir.join("suricata-inputs");
    std::fs::create_dir_all(&inputs).map_err(|e| e.to_string())?;
    std::fs::write(inputs.join("capture.pcap"), build_http_pcap(&all))
        .map_err(|e| e.to_string())?;
    std::fs::write(inputs.join("poc.rules"), rules).map_err(|e| e.to_string())?;
    std::fs::copy(runner.config, inputs.join("suricata.yaml"))
        .map_err(|e| format!("{}: {e}", runner.config.display()))?;
    let _ = std::fs::remove_file(runner.run_dir.join("eve.json"));
    let args = [
        "-c",
        "/workspace/suricata-inputs/suricata.yaml",
        "-r",
        "/workspace/suricata-inputs/capture.pcap",
        "-S",
        "/workspace/suricata-inputs/poc.rules",
        "-l",
        "/out",
        "-k",
        "none",
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect::<Vec<_>>();
    let name = format!(
        "penta-suricata-{}",
        &blake3::hash(rules.as_bytes()).to_hex()[..12]
    );
    let argv = build_tier2_run_argv(
        runner.manifest,
        &args,
        runner.workspace_dir,
        runner.run_dir,
        &name,
    )
    .map_err(|e| e.to_string())?;
    let (_cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let outcome = run_tier2_job(
        &argv,
        &name,
        runner.client,
        &BTreeMap::new(),
        runner.run_dir,
        RunLimits {
            timeout_secs: 120,
            max_output_bytes: 1024 * 1024,
        },
        std::sync::Arc::new(|_, _| {}),
        cancel_rx,
    )
    .await
    .map_err(|e| e.to_string())?;
    if let policy::sandbox::StreamedOutcome::Exited(o) = &outcome
        && o.exit_code != 0
    {
        return Err(format!(
            "suricata exited {}: {}",
            o.exit_code,
            o.stderr.chars().take(300).collect::<String>()
        ));
    }
    let eve = std::fs::read_to_string(runner.run_dir.join("eve.json"))
        .map_err(|e| format!("no alerts file: {e}"))?;
    let alerts = parse_eve_alerts(&eve);
    let rows = (0..all.len())
        .map(|i| CaseRow {
            label: if i < attacks.len() {
                format!("attack {}", i + 1)
            } else if i == attacks.len() {
                CONTROL_LABEL.to_string()
            } else {
                format!("benign {}", i - attacks.len())
            },
            expect_match: i < attacks.len(),
            matched: alerts
                .iter()
                .any(|(sid, port)| sids.contains(sid) && exchange_of_port(*port) == Some(i)),
        })
        .collect();
    let same_route = shares_a_route(
        &attacks
            .iter()
            .map(|(q, _)| route_of_raw(q))
            .collect::<Vec<_>>(),
        &benign
            .iter()
            .map(|(q, _)| route_of_raw(q))
            .collect::<Vec<_>>(),
    );
    Ok(finish(
        "suricata",
        "suricata (container)",
        rows,
        true,
        same_route,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent::poc_intake::{PocOracle, PocSource, parse_poc};
    use agent::verifier::Oracle;
    use domain::{TrafficScheme, TrafficTool};

    fn poc() -> PocArtifact {
        parse_poc(
            &PocSource::Curl(
                "curl 'http://orig.test/api/products/search?q=%27%20OR%201%3D1--&page=2'".into(),
            ),
            Some(PocOracle::Http {
                oracle: Oracle::BodyRegex {
                    pattern: "SQL".into(),
                },
            }),
        )
        .unwrap_or_else(|e| panic!("{e}"))
    }

    fn meta() -> RuleMeta {
        RuleMeta {
            title: "SQL injection in product search".into(),
            description: "A quote and a tautology in the search term".into(),
            cwe: Some("CWE-89".into()),
            cve: None,
            attack_ids: vec!["T1190".into()],
            date: "2026-01-01".into(),
        }
    }

    fn put(store: &WorkspaceStore, path: &str) -> i64 {
        store
            .record_traffic(&TrafficRecord {
                id: 0,
                timestamp_ms: 1,
                method: "GET".into(),
                host: "127.0.0.1:80".into(),
                path: path.into(),
                status_code: 200,
                request_headers_json: r#"[["User-Agent","curl"]]"#.into(),
                response_headers_json: "[]".into(),
                scheme: TrafficScheme::Http,
                tool: TrafficTool::Poc,
                http_version: "HTTP/1.1".into(),
                ..TrafficRecord::default()
            })
            .unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn the_distinguishing_parts_are_what_the_control_lacks() {
        let p = poc();
        let t = attack_tokens(
            p.request.as_ref().unwrap_or_else(|| panic!("req")),
            p.control.as_ref().unwrap_or_else(|| panic!("control")),
        );
        assert!(
            t.iter()
                .any(|t| t.at == Where::Query && t.value == "%27%20OR%201%3D1--"),
            "{t:?}"
        );
        assert!(
            t.iter().any(|t| t.value == "' OR 1=1--"),
            "decoded form too: {t:?}"
        );
        assert!(
            t.iter().all(|t| t.value != "2"),
            "page=2 is the same in both"
        );
    }

    #[test]
    fn a_sigma_rule_fires_on_the_attack_and_on_no_held_out_benign_exchange() {
        let store = WorkspaceStore::open_in_memory().unwrap_or_else(|e| panic!("{e}"));
        let dir = std::env::temp_dir().join(format!("penta-pd-{}", std::process::id()));
        let blobs = BlobStore::open(&dir).unwrap_or_else(|e| panic!("{e}"));
        let rule = generate_sigma(&poc(), &meta()).unwrap_or_else(|e| panic!("{e}"));
        assert!(
            rule.contains("attack.t1190") && rule.contains("cs-uri-query|contains"),
            "{rule}"
        );
        let attacks = [
            put(&store, "/api/products/search?q=%27%20OR%201%3D1--&page=2"),
            put(&store, "/api/products/search?q=%27%20OR%201%3D1--"),
        ];
        let control = put(&store, "/api/products/search?q=&page=2");
        let benign = [
            put(&store, "/api/products/search?q=phone"),
            put(&store, "/api/products/search?q=laptop&page=2"),
            put(&store, "/api/health"),
        ];
        let r = test_sigma(
            &store,
            &blobs,
            &rule,
            &meta().title,
            &attacks,
            control,
            &benign,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert!(r.passed, "{r:?}");
        assert_eq!((r.tp, r.fp, r.tn, r.fn_count), (2, 0, 4, 0));
        assert!(r.cases.iter().any(|c| c.label == CONTROL_LABEL));
        // A rule on the bare quote also fires on a benign name, and the test says so.
        let loose = rule
            .replace("%27%20OR%201%3D1--", "%27")
            .replace("' OR 1=1--", "'");
        let with_name = put(&store, "/api/products/search?q=O%27Brien");
        let r = test_sigma(
            &store,
            &blobs,
            &loose,
            &meta().title,
            &attacks,
            control,
            &[benign[0], benign[1], with_name],
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert!(!r.passed && r.fp == 1, "{r:?}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_rule_is_not_called_tested_without_enough_held_out_benign_traffic_on_the_route() {
        let store = WorkspaceStore::open_in_memory().unwrap_or_else(|e| panic!("{e}"));
        let dir = std::env::temp_dir().join(format!("penta-pd2-{}", std::process::id()));
        let blobs = BlobStore::open(&dir).unwrap_or_else(|e| panic!("{e}"));
        let rule = generate_sigma(&poc(), &meta()).unwrap_or_else(|e| panic!("{e}"));
        let a = put(&store, "/api/products/search?q=%27%20OR%201%3D1--");
        let control = put(&store, "/api/products/search?q=");
        let b = put(&store, "/api/products/search?q=phone");
        let r = test_sigma(&store, &blobs, &rule, &meta().title, &[a], control, &[b])
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(
            !r.passed
                && r.reasons
                    .iter()
                    .any(|x| x.contains("hold-out set too small")),
            "{r:?}"
        );
        // Enough benign exchanges, but none on the attacked route: the control alone does not
        // stand in for them.
        let others: Vec<i64> = ["/a", "/b", "/c"].iter().map(|p| put(&store, p)).collect();
        let r = test_sigma(&store, &blobs, &rule, &meta().title, &[a], control, &others)
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(
            !r.passed
                && r.reasons
                    .iter()
                    .any(|x| x.contains("on the attacked route")),
            "{r:?}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_yara_rule_is_tuned_on_one_set_and_tested_on_another() {
        let req = |q: &str| {
            format!("GET /api/products/search?q={q} HTTP/1.1\r\nHost: t\r\n\r\n").into_bytes()
        };
        let attack = req("%27%20OR%201%3D1--");
        let control = req("");
        let tuning: Vec<Vec<u8>> = vec![control.clone(), req("tablet"), req("O%27Brien")];
        let holdout: Vec<Vec<u8>> = ["phone", "laptop", "camera"]
            .iter()
            .map(|q| req(q))
            .collect();
        let refs: Vec<&[u8]> = tuning.iter().map(Vec::as_slice).collect();
        let rule = generate_yara("sqli_search", &attack, &refs).unwrap_or_else(|e| panic!("{e}"));
        let r = test_yara(&rule, std::slice::from_ref(&attack), &control, &holdout)
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(r.passed, "{rule}\n{r:?}");
        assert!(r.cases.iter().any(|c| c.label == CONTROL_LABEL));
        // Nothing to tune against, or an attack identical to a sample: no rule is made.
        assert!(generate_yara("x", &attack, &[]).is_err());
        assert!(generate_yara("x", b"same bytes here", &[b"same bytes here"]).is_err());
        // Held-out traffic on another route does not count as normal use of this one.
        let elsewhere: Vec<Vec<u8>> = (0..3)
            .map(|i| format!("GET /other{i} HTTP/1.1\r\nHost: t\r\n\r\n").into_bytes())
            .collect();
        let r = test_yara(&rule, std::slice::from_ref(&attack), &control, &elsewhere)
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(!r.passed, "{r:?}");
    }

    #[test]
    fn a_suricata_rule_names_its_buffer_escapes_content_and_numbers_the_sid_locally() {
        let rules = generate_suricata(&poc(), &meta()).unwrap_or_else(|e| panic!("{e}"));
        let first = rules.lines().next().unwrap_or("");
        assert!(
            first.starts_with(
                "alert http any any -> any any (msg:\"PENTA SQL injection in product search\";"
            ),
            "{first}"
        );
        assert!(
            first.contains("http.uri; content:\"%27%20OR%201%3D1--\";") || first.contains("|"),
            "{first}"
        );
        let sid: u32 = first
            .split("sid:")
            .nth(1)
            .and_then(|s| s.split(';').next())
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        assert!((1_000_000..2_000_000).contains(&sid));
        let alerts = parse_eve_alerts(
            "{\"event_type\":\"alert\",\"src_port\":40001,\"alert\":{\"signature_id\":1000042}}\n{\"event_type\":\"http\",\"src_port\":40002}\n",
        );
        assert_eq!(alerts, vec![(1_000_042, 40_001)]);
    }
}
