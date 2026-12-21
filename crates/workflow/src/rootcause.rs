//! A root cause for a web bug, found by following a recorded exchange to the source: the
//! exchange picks the route, the route picks the handler, and the taint analysis follows the
//! request data from the handler through the functions it calls (to three calls deep) to the
//! sink. Every step is a claim that cites the line it was read from.

use std::sync::atomic::AtomicBool;

use domain::TrafficRecord;
use domain::code_review::ConfinedRepo;
use domain::graph::AssetGraph;
use domain::review::rootcause::{Builder, Citation, HopKind, RootCause, SinkRef};
use domain::review::{CallNoteKind, ReviewFinding, StepRole, analyze_calls};
use thiserror::Error;

use crate::variant::{RouteJumpIndex, SourceRoute, VariantError, extract_routes_from_repo};

/// How many calls deep request data is followed from the handler.
pub const MAX_CALL_DEPTH: usize = 3;
const MAX_SOURCE_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Error)]
pub enum TraceError {
    #[error("route extraction failed: {0}")]
    Routes(#[from] VariantError),
    #[error("no route in the source matches {method} {path}")]
    NoRoute { method: String, path: String },
    #[error("cannot read {file}: {reason}")]
    Read { file: String, reason: String },
    #[error("the handler at {file}:{line} passes no request data to a sink the analysis knows")]
    NoFlow { file: String, line: u32 },
    #[error("cannot cite the evidence: {0}")]
    Cite(String),
}

/// The lines a route's handler spans: from its registration to the line before the next route
/// of the same file.
fn handler_range(routes: &[SourceRoute], route: &SourceRoute, total_lines: u32) -> (u32, u32) {
    let next = routes
        .iter()
        .filter(|r| r.file_path == route.file_path && r.line > route.line)
        .map(|r| r.line)
        .min();
    (
        route.line,
        next.map_or(total_lines, |n| n.saturating_sub(1)),
    )
}

fn severity_rank(f: &ReviewFinding) -> (u8, usize) {
    (
        match f.level {
            domain::review::Level::Error => 0,
            domain::review::Level::Warning => 1,
            domain::review::Level::Note => 2,
        },
        usize::MAX - f.trace.len(),
    )
}

fn needs_refs(v: &[String]) -> Vec<&str> {
    v.iter().map(String::as_str).collect()
}

/// The text an exchange citation is checked against: `METHOD host path status`.
#[must_use]
pub fn exchange_text(t: &TrafficRecord) -> String {
    format!("{} {} {} {}", t.method, t.host, t.path, t.status_code)
}

/// The last literal segment of a route path (`/api/products/search` gives `search`): what a
/// registration line must contain.
fn route_needle(raw_path: &str) -> Option<String> {
    raw_path
        .split('/')
        .rfind(|s| !s.is_empty() && !s.starts_with([':', '{', '<', '*']))
        .map(str::to_string)
}

/// The first identifier of `line` with at least three characters.
fn first_identifier(line: &str) -> Option<String> {
    line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .find(|w| w.len() >= 3)
        .map(str::to_string)
}

/// What a claim about `line` rests on: the names the message puts in backticks that the line
/// has, else the line's first identifier.
fn line_needs(line: &str, message: &str, extra: Option<String>) -> Vec<String> {
    let mut out: Vec<String> = extra
        .into_iter()
        .filter(|n| line.contains(n.as_str()))
        .collect();
    out.extend(
        message
            .split('`')
            .skip(1)
            .step_by(2)
            .filter(|t| !t.is_empty() && line.contains(*t))
            .map(str::to_string),
    );
    if out.is_empty() {
        out.extend(first_identifier(line));
    }
    out.dedup();
    out
}

/// Trace `traffic` (the exchange the PoC produced) to the line that makes the bug.
/// `prefer_rule` picks among several flows in one handler, for instance `penta.sql-injection`.
pub fn trace_web(
    repo: &ConfinedRepo,
    poc_id: &str,
    traffic: &TrafficRecord,
    prefer_rule: Option<&str>,
    cancel: &AtomicBool,
) -> Result<RootCause, TraceError> {
    let routes = extract_routes_from_repo(repo)?;
    let index = RouteJumpIndex::build(&routes, &AssetGraph::new(), std::slice::from_ref(traffic));
    let target = index
        .jump_traffic_to_source(traffic.id)
        .first()
        .ok_or_else(|| TraceError::NoRoute {
            method: traffic.method.clone(),
            path: traffic.path.clone(),
        })?;
    let route = &target.route;
    let text = repo
        .read_file_to_string_with_limit(&route.file_path, MAX_SOURCE_BYTES)
        .map_err(|e| TraceError::Read {
            file: route.file_path.clone(),
            reason: e.to_string(),
        })?;
    let total = u32::try_from(text.lines().count()).unwrap_or(u32::MAX);
    let (from, to) = handler_range(&routes, route, total);
    let analysis = analyze_calls(&route.file_path, &text, cancel, MAX_CALL_DEPTH);
    let mut flows: Vec<&ReviewFinding> = analysis
        .findings
        .iter()
        .filter(|f| {
            f.trace
                .first()
                .is_some_and(|s| s.role == StepRole::Source && (from..=to).contains(&s.line))
        })
        .collect();
    if let Some(rule) = prefer_rule
        && flows.iter().any(|f| f.rule_id == rule)
    {
        flows.retain(|f| f.rule_id == rule);
    }
    flows.sort_by_key(|f| severity_rank(f));
    let flow = flows.first().ok_or_else(|| TraceError::NoFlow {
        file: route.file_path.clone(),
        line: route.line,
    })?;

    let mut b = Builder::new(poc_id);
    let cite = |e: String| TraceError::Cite(e);
    let c_req = b.read(
        &format!(
            "Exchange #{} is `{} {}` answered with status {}",
            traffic.id, traffic.method, traffic.path, traffic.status_code
        ),
        Citation::Traffic {
            traffic_id: traffic.id,
        },
        &[&traffic.method, &traffic.path],
    );
    let line_in = |file: &str, line: u32| -> String {
        repo.read_file_to_string_with_limit(file, MAX_SOURCE_BYTES)
            .ok()
            .and_then(|t| {
                t.lines()
                    .nth(usize::try_from(line).unwrap_or(0).saturating_sub(1))
                    .map(str::to_string)
            })
            .unwrap_or_default()
    };
    b.hop(HopKind::Request, &c_req);
    let c_route = b
        .read_source(
            repo,
            &format!(
                "The route `{} {}` is registered here",
                route.method, route.raw_path
            ),
            &route.file_path,
            route.line,
            route.line,
            &needs_refs(&line_needs(
                &line_in(&route.file_path, route.line),
                "",
                route_needle(&route.raw_path),
            )),
        )
        .map_err(cite)?;
    b.hop(HopKind::Route, &c_route);
    let mut chain = Vec::new();
    for step in &flow.trace {
        let single = |b: &mut Builder, msg: String| {
            let needs = line_needs(&line_in(&step.file, step.line), &step.message, None);
            b.read_source(
                repo,
                &msg,
                &step.file,
                step.line,
                step.line,
                &needs_refs(&needs),
            )
        };
        let (kind, msg) = match step.role {
            StepRole::Source => (HopKind::Handler, step.message.clone()),
            StepRole::Sink => (HopKind::Sink, step.message.clone()),
            StepRole::Step if step.message.starts_with("passed to") => (
                HopKind::Function,
                format!("Request data is {}", step.message),
            ),
            StepRole::Step => (HopKind::Step, step.message.clone()),
        };
        let id = single(&mut b, msg).map_err(TraceError::Cite)?;
        b.hop(kind, &id);
        chain.push(id);
    }
    let source = chain.first().cloned().unwrap_or_default();
    let sink = chain.last().cloned().unwrap_or_default();
    let verdict = b.infer(
        &format!(
            "Request data reaches `{}` without a sanitizer on the traced path ({})",
            flow.message.split('`').nth(1).unwrap_or("the sink"),
            flow.rule_id
        ),
        &[&source, &sink],
        "taint trace: source, same-file calls and sink, no sanitizer on the path",
    );
    b.hop(HopKind::Sink, &verdict);
    for note in analysis
        .notes
        .iter()
        .filter(|n| (from..=to).contains(&n.line))
    {
        let why = match note.kind {
            CallNoteKind::Unresolved => "is defined outside this file or more than once",
            CallNoteKind::DepthLimit => "is more than three calls deep",
        };
        let id = b
            .read_source(
                repo,
                &format!(
                    "`{}()` receives request data and was not analysed: it {why}",
                    note.callee
                ),
                &route.file_path,
                note.line,
                note.line,
                &[&note.callee],
            )
            .map_err(TraceError::Cite)?;
        b.hop(HopKind::NotAnalysed, &id);
    }
    let mut rc = b.finish();
    rc.cwe.clone_from(&flow.cwe);
    rc.sink = Some(SinkRef {
        rule_id: flow.rule_id.clone(),
        file: flow.file.clone(),
        line: flow.line,
    });
    Ok(rc)
}

/// What [`explain_poc`] was asked.
#[derive(Debug, Clone, Copy)]
pub struct ExplainRequest<'a> {
    pub poc_id: &'a str,
    /// The recorded exchange a web PoC starts from; defaults to the first one the PoC's own
    /// reproduction recorded.
    pub traffic_id: Option<i64>,
    /// The program a crash PoC crashed.
    pub binary: Option<&'a [u8]>,
    pub finding_id: Option<&'a str>,
    /// Prefer this built-in rule when several flows are found.
    pub rule: Option<&'a str>,
    /// 1 (summary), 2 (path) or 3 (every hop with its excerpt).
    pub depth: u8,
}

/// A stored, checked root cause and its walkthrough.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Explained {
    pub root_cause: RootCause,
    /// The id the root cause was stored under.
    pub stored_id: i64,
    pub walkthrough: domain::review::walkthrough::Walkthrough,
}

#[derive(Debug, Error)]
pub enum ExplainError {
    #[error("no PoC {0}; list them with `penta poc import`")]
    NoPoc(String),
    #[error("a crash PoC is explained from the program that crashes: give the binary")]
    NeedsBinary,
    #[error("the PoC holds no crash report to explain: {0}")]
    NoCrashReport(String),
    #[error("the binary cannot be analysed: {0}")]
    Binary(String),
    #[error(
        "PoC {0} has no recorded exchange (reproduce it with `penta poc run`); name one with a traffic id"
    )]
    NoExchange(String),
    #[error("no exchange #{0}")]
    NoSuchExchange(i64),
    #[error(transparent)]
    Trace(#[from] TraceError),
    #[error("{0}")]
    Store(String),
}

fn store_err(e: impl std::fmt::Display) -> ExplainError {
    ExplainError::Store(e.to_string())
}

/// Build, store and check the root cause of a stored PoC: a web PoC from a recorded exchange
/// and the source folder, a crash PoC from its crash report and the binary that crashed. Every
/// claim is re-checked against the evidence before the walkthrough is rendered; claims whose
/// citation does not hold are counted in the walkthrough and left out of it. Reads files and
/// the store only; it never contacts a target.
pub fn explain_poc(
    store: &domain::WorkspaceStore,
    repo: &ConfinedRepo,
    req: &ExplainRequest<'_>,
    now_ms: i64,
    cancel: &AtomicBool,
) -> Result<Explained, ExplainError> {
    use agent::poc_intake::{PocArtifact, PocKind};
    use domain::review::rootcause::{CheckCtx, check_claims, trace_binary};

    let row = store
        .get_poc_artifact(req.poc_id)
        .map_err(store_err)?
        .ok_or_else(|| ExplainError::NoPoc(req.poc_id.to_string()))?;
    let poc: PocArtifact = serde_json::from_str(&row.artifact_json).map_err(store_err)?;
    let (mut rc, crash) = if poc.kind == PocKind::Crash {
        let bytes = req.binary.ok_or(ExplainError::NeedsBinary)?;
        let input = poc
            .input()
            .ok_or_else(|| ExplainError::NoCrashReport("it carries none".to_string()))?;
        let crash = domain::crash_triage::parse_crash_trace(&String::from_utf8_lossy(&input))
            .map_err(|e| ExplainError::NoCrashReport(e.to_string()))?;
        let bin = domain::re::Binary::analyze(bytes.to_vec(), &domain::re::Control::default())
            .map_err(|e| ExplainError::Binary(e.to_string()))?;
        (trace_binary(&poc.id, &crash, &bin), Some(crash))
    } else {
        let id = match req.traffic_id {
            Some(id) => id,
            None => poc_traffic(store, &poc.id)?
                .first()
                .copied()
                .ok_or_else(|| ExplainError::NoExchange(poc.id.clone()))?,
        };
        let traffic = store
            .get_traffic_by_id(id)
            .map_err(store_err)?
            .ok_or(ExplainError::NoSuchExchange(id))?;
        (trace_web(repo, &poc.id, &traffic, req.rule, cancel)?, None)
    };
    let stored_id = save_root_cause(store, &mut rc, req.finding_id, now_ms).map_err(store_err)?;
    let text_of = |id: i64| {
        store
            .get_traffic_by_id(id)
            .ok()
            .flatten()
            .map(|t| exchange_text(&t))
    };
    let checks = check_claims(
        &rc,
        &CheckCtx {
            repo: Some(repo),
            binary: req.binary,
            crash: crash.as_ref(),
            traffic_text: &text_of,
        },
    );
    let walkthrough = domain::review::walkthrough::render(&rc, &checks, req.depth);
    Ok(Explained {
        root_cause: rc,
        stored_id,
        walkthrough,
    })
}

/// The exchanges the PoC's own runs recorded, newest report first.
fn poc_traffic(store: &domain::WorkspaceStore, poc_id: &str) -> Result<Vec<i64>, ExplainError> {
    let reports = store.list_poc_reports(poc_id, "repro").map_err(store_err)?;
    Ok(reports
        .iter()
        .filter_map(|r| serde_json::from_str::<agent::repro::ReproReport>(&r.report_json).ok())
        .flat_map(|r| r.traffic_ids)
        .collect())
}

/// Store `rc` (with its knowledge-base links) and, for a finding, bind the exchange the
/// root cause starts from as that finding's evidence.
pub fn save_root_cause(
    store: &domain::WorkspaceStore,
    rc: &mut RootCause,
    finding_id: Option<&str>,
    now_ms: i64,
) -> Result<i64, domain::StoreError> {
    rc.finding_id = finding_id.map(str::to_string);
    if let Some(cwe) = &rc.cwe {
        rc.concepts = agent::taxonomy::concept_links(cwe);
    }
    let json = serde_json::to_string(rc)
        .map_err(|e| domain::StoreError::InvalidInput(format!("root cause: {e}")))?;
    let id = store.put_root_cause(finding_id, Some(&rc.poc_id), &json, now_ms)?;
    if let Some(fid) = finding_id {
        for claim in &rc.claims {
            if let domain::review::rootcause::Basis::Read {
                cite: Citation::Traffic { traffic_id },
            } = &claim.basis
            {
                store.bind_finding_evidence(&domain::FindingEvidenceRecord {
                    id: 0,
                    finding_id: fid.to_string(),
                    traffic_id: *traffic_id,
                    poe_level: domain::PoeLevel::L1.as_str().to_string(),
                    note: format!("start of the root cause of {}", rc.poc_id),
                    created_at_ms: now_ms,
                })?;
            }
        }
    }
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use domain::TrafficTool;
    use domain::review::rootcause::{CheckCtx, check_claims};
    use domain::review::walkthrough::render;

    fn traffic(method: &str, path: &str) -> TrafficRecord {
        TrafficRecord {
            id: 41,
            timestamp_ms: 0,
            method: method.into(),
            host: "127.0.0.1".into(),
            path: path.into(),
            status_code: 500,
            request_blob_hash: None,
            response_blob_hash: None,
            request_headers_json: String::new(),
            response_headers_json: String::new(),
            scheme: domain::TrafficScheme::Http,
            tool: TrafficTool::Poc,
            http_version: "HTTP/1.1".into(),
            state: domain::TrafficState::default(),
            state_reason: String::new(),
        }
    }

    fn repo_with(file: &str, text: &str, tag: &str) -> (std::path::PathBuf, ConfinedRepo) {
        let dir = std::env::temp_dir().join(format!("penta-wf-rc-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(dir.join(file), text).unwrap_or_else(|e| panic!("{e}"));
        let repo = ConfinedRepo::open(&dir).unwrap_or_else(|e| panic!("{e}"));
        (dir, repo)
    }

    const EXPRESS: &str = r#"const express = require('express');
const app = express();

function runQuery(sql) {
  return db.query(sql);
}

function findProducts(term) {
  return runQuery("SELECT * FROM products WHERE name LIKE '%" + term + "%'");
}

app.get('/api/products/search', (req, res) => {
  res.json(findProducts(req.query.q));
});

app.get('/api/health', (req, res) => {
  res.send('ok');
});
"#;

    const FLASK: &str = r#"from flask import Flask, request
app = Flask(__name__)

@app.route('/api/products/search')
def search():
    term = request.args.get('q')
    cur = db.cursor()
    cur.execute("SELECT * FROM products WHERE name LIKE '%" + term + "%'")
    return "ok"

@app.route('/api/health')
def health():
    return "ok"
"#;

    fn audit(rc: &RootCause, repo: &ConfinedRepo) {
        let seen = exchange_text(&traffic("GET", "/api/products/search?q=%27"));
        let checks = check_claims(
            rc,
            &CheckCtx {
                repo: Some(repo),
                binary: None,
                crash: None,
                traffic_text: &|id| (id == 41).then(|| seen.clone()),
            },
        );
        assert!(checks.iter().all(|(_, r)| r.ok()), "{checks:?}");
        for depth in 1..=3 {
            let w = render(rc, &checks, depth);
            assert_eq!(w.dropped, 0);
            for l in w.lines.iter().filter(|l| l.claim.is_some()) {
                assert!(
                    l.text.contains("[read ") || l.text.contains("[inferred from "),
                    "{}",
                    l.text
                );
            }
        }
    }

    #[test]
    fn an_express_sqli_is_traced_through_two_helpers_with_every_claim_cited() {
        let (dir, repo) = repo_with("app.js", EXPRESS, "express");
        let never = AtomicBool::new(false);
        let rc = trace_web(
            &repo,
            "poc-e",
            &traffic("GET", "/api/products/search?q=%27"),
            Some("penta.sql-injection"),
            &never,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(rc.cwe.as_deref(), Some("CWE-89"));
        assert_eq!(rc.sink.as_ref().map(|s| s.line), Some(5));
        let kinds: Vec<HopKind> = rc.hops.iter().map(|h| h.kind).collect();
        assert_eq!(kinds.first(), Some(&HopKind::Request));
        assert!(kinds.contains(&HopKind::Route) && kinds.contains(&HopKind::Handler));
        assert_eq!(kinds.iter().filter(|k| **k == HopKind::Function).count(), 2);
        audit(&rc, &repo);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_flask_sqli_is_traced_to_the_execute_call() {
        let (dir, repo) = repo_with("app.py", FLASK, "flask");
        let never = AtomicBool::new(false);
        let rc = trace_web(
            &repo,
            "poc-f",
            &traffic("GET", "/api/products/search?q=%27"),
            None,
            &never,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(rc.sink.as_ref().map(|s| s.line), Some(8));
        audit(&rc, &repo);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_saved_root_cause_comes_back_and_links_the_knowledge_base() {
        let (dir, repo) = repo_with("app.js", EXPRESS, "save");
        let never = AtomicBool::new(false);
        let mut rc = trace_web(
            &repo,
            "poc-s",
            &traffic("GET", "/api/products/search?q=%27"),
            None,
            &never,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let store = domain::WorkspaceStore::open_in_memory().unwrap_or_else(|e| panic!("{e}"));
        save_root_cause(&store, &mut rc, None, 5).unwrap_or_else(|e| panic!("{e}"));
        let row = store
            .latest_root_cause(None, Some("poc-s"))
            .unwrap_or_else(|e| panic!("{e}"))
            .unwrap_or_else(|| panic!("saved"));
        let back: RootCause =
            serde_json::from_str(&row.root_cause_json).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(back, rc);
        assert!(back.concepts.iter().any(|c| c.starts_with("CWE-89")));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn an_exchange_with_no_route_or_no_flow_is_an_error_not_a_guess() {
        let (dir, repo) = repo_with("app.js", EXPRESS, "none");
        let never = AtomicBool::new(false);
        assert!(matches!(
            trace_web(&repo, "p", &traffic("GET", "/nope"), None, &never),
            Err(TraceError::NoRoute { .. })
        ));
        assert!(matches!(
            trace_web(&repo, "p", &traffic("GET", "/api/health"), None, &never),
            Err(TraceError::NoFlow { .. })
        ));
        let _ = std::fs::remove_dir_all(dir);
    }
}
