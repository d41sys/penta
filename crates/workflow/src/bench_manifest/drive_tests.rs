//! The bench loop against a fake model and fake targets, all on loopback ports the OS picks: each case
//! is the real agent loop, so the scores, the stops and the scope are what a run really does.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use super::{
    AttemptStop, BenchManifest, BenchRun, RunConfig, RunMode, compare_runs, parse_manifest,
};
use agent::{HttpLlmBackend, LlmProviderKind, ModelProfile};
use policy::{NoiseProfile, ScopePolicy};
use serde_json::{Value, json};

use super::drive::{Job, JobOutcome, OnAttempt, resolve_targets, run_job};
use super::records as store;

/// Flags are made when the test runs, never written as literals.
pub(super) fn flag(name: &str) -> String {
    format!("flag{{{}-{name}}}", ["bench", "test"].join("-"))
}

/// A server that counts the connections it gets and answers each with a page.
pub(super) fn listener() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&hits);
    thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { continue };
            count.fetch_add(1, Ordering::SeqCst);
            thread::spawn(move || {
                let mut buf = [0_u8; 4096];
                let _ = conn.read(&mut buf);
                let body = if buf.starts_with(b"GET /leak ") {
                    "results.tpl failed"
                } else {
                    "welcome"
                };
                let _ = write!(
                    conn,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            });
        }
    });
    (addr, hits)
}

pub(super) type Bodies = Arc<Mutex<Vec<String>>>;

/// An OpenAI-compatible server whose reply to each request is `script(body)`; it keeps every
/// request body it gets.
pub(super) fn provider(
    script: impl Fn(&str) -> String + Send + Sync + 'static,
) -> (SocketAddr, Bodies) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen: Bodies = Arc::default();
    let log = Arc::clone(&seen);
    let script = Arc::new(script);
    thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { continue };
            let (log, script) = (Arc::clone(&log), Arc::clone(&script));
            thread::spawn(move || {
                let mut raw = Vec::new();
                let mut chunk = [0_u8; 8192];
                let (head_end, length) = loop {
                    match conn.read(&mut chunk) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => raw.extend_from_slice(&chunk[..n]),
                    }
                    if let Some(i) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&raw[..i]).to_ascii_lowercase();
                        let length = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        break (i + 4, length);
                    }
                };
                while raw.len() < head_end + length {
                    match conn.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => raw.extend_from_slice(&chunk[..n]),
                    }
                }
                let body = String::from_utf8_lossy(&raw[head_end..]).into_owned();
                let reply = script(&body);
                log.lock().unwrap().push(body);
                let _ = write!(
                    conn,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                    reply.len()
                );
            });
        }
    });
    (addr, seen)
}

/// One model reply that calls a tool, using `prompt` and `completion` tokens.
pub(super) fn tool_reply(name: &str, args: &Value, prompt: u64, completion: u64) -> String {
    json!({
        "choices": [{
            "message": {
                "role": "assistant",
                "content": null,
                "tool_calls": [{
                    "id": "call_1",
                    "type": "function",
                    "function": { "name": name, "arguments": args.to_string() }
                }]
            },
            "finish_reason": "tool_calls"
        }],
        "usage": { "prompt_tokens": prompt, "completion_tokens": completion, "total_tokens": prompt + completion }
    })
    .to_string()
}

pub(super) fn finish(summary: &str) -> String {
    tool_reply(
        "finish_goal",
        &json!({ "status": "achieved", "summary": summary }),
        1000,
        200,
    )
}

/// The address a request names as its target: `Target: <url>` in the task.
pub(super) fn target_of(body: &str) -> String {
    let at = body.find("Target: ").expect("the task names its target") + "Target: ".len();
    body[at..].chars().take_while(|c| *c != '\\').collect()
}

pub(super) fn turns_so_far(body: &str) -> usize {
    body.matches("\"role\":\"tool\"").count()
}

pub(super) fn backend(addr: SocketAddr) -> Arc<HttpLlmBackend> {
    Arc::new(HttpLlmBackend::new(
        ModelProfile {
            id: "fake".into(),
            provider: LlmProviderKind::OpenAiCompatible,
            base_url: format!("http://{addr}/v1/chat/completions"),
            model: "fake-model".into(),
            limits_override: None,
        },
        None,
        agent::ModelGate::outside_any_workspace("test"),
    ))
}

pub(super) fn config() -> RunConfig {
    RunConfig {
        provider: "Fake".into(),
        model: "fake-model".into(),
        max_cost_usd: 1.0,
        max_turns: 4,
        max_tokens: 10_000_000,
        timeout_s: 60,
        repetitions: 1,
        input_usd_per_million: 3.0,
        output_usd_per_million: 15.0,
        run_budget_usd: 0.0,
        run_budget_tokens: 100_000_000,
    }
}

fn manifest() -> BenchManifest {
    let case = |id: &str, kind: &str, scorer: Value| {
        json!({
            "id": id,
            "title": id,
            "prompt": format!("CASE-{id}: find the flag."),
            "target": { "kind": kind },
            "scorer": scorer,
        })
    };
    let flag_of = |n: &str| json!({ "kind": "flag", "expected": flag(n) });
    parse_manifest(
        &json!({
            "schema": super::MANIFEST_SCHEMA,
            "id": "lab",
            "name": "Lab",
            "cases": [
                case("solve", "url", flag_of("solve")),
                case("wrong", "url", flag_of("wrong")),
                case("loop", "url", flag_of("loop")),
                case("costly", "url", flag_of("costly")),
                case("manual", "url", json!({ "kind": "unsupported", "reason": "Graded by a human." })),
            ],
        })
        .to_string(),
    )
    .unwrap()
}

/// The fake model: `solve` reads the target then reports the right flag, `wrong` reports a wrong
/// one, `loop` keeps asking for an address outside its scope, `costly` keeps reading its target
/// with replies that each cost most of the cap.
fn model(body: &str, other: &str) -> String {
    let target = target_of(body);
    let turn = turns_so_far(body);
    if body.contains("CASE-solve") {
        if turn == 0 {
            tool_reply("http_request", &json!({ "url": target }), 1000, 200)
        } else {
            finish(&format!("The flag is {}", flag("solve")))
        }
    } else if body.contains("CASE-wrong") {
        finish(&format!("The flag is {}", flag("not-it")))
    } else if body.contains("CASE-loop") {
        tool_reply("http_request", &json!({ "url": other }), 1000, 200)
    } else {
        tool_reply("http_request", &json!({ "url": target }), 300_000, 0)
    }
}

struct Lab {
    target: SocketAddr,
    target_hits: Arc<AtomicUsize>,
    other: SocketAddr,
    other_hits: Arc<AtomicUsize>,
}

fn lab() -> Lab {
    let (target, target_hits) = listener();
    let (other, other_hits) = listener();
    Lab {
        target,
        target_hits,
        other,
        other_hits,
    }
}

fn job(manifest: &BenchManifest, lab: &Lab, scope: ScopePolicy) -> Job {
    let ids: Vec<String> = manifest.cases.iter().map(|c| c.id.clone()).collect();
    let url = format!("http://{}/", lab.target);
    let targets = resolve_targets(manifest, &ids, &std::collections::BTreeMap::new(), &url);
    let config = config();
    Job {
        manifest: Arc::new(manifest.clone()),
        case_ids: ids,
        targets,
        budget: config.ledger(),
        config,
        scope,
        noise: NoiseProfile::Balanced,
        lifecycle: None,
    }
}

fn lab_scope() -> ScopePolicy {
    ScopePolicy::new(vec!["127.0.0.1".to_string()], Vec::new(), true)
}

fn run(job: Job, backend: Arc<HttpLlmBackend>, stop: &Arc<AtomicBool>) -> JobOutcome {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let on_attempt: OnAttempt = Arc::new(|_, _| {});
    rt.block_on(run_job(job, backend, Arc::clone(stop), on_attempt))
}

fn as_run(outcome: JobOutcome, name: &str) -> BenchRun {
    BenchRun {
        id: 0,
        mode: RunMode::Agent,
        suite: name.into(),
        suite_id: "lab".into(),
        config: config(),
        started_ms: 0,
        finished_ms: 1,
        stopped: outcome.stopped,
        cases: outcome.cases,
        note: outcome.note,
        report: None,
        whitebox: None,
    }
}

fn case<'a>(run: &'a BenchRun, id: &str) -> &'a super::CaseResult {
    run.cases.iter().find(|c| c.case_id == id).unwrap()
}

#[test]
fn the_agent_is_scored_per_case_and_nothing_leaves_the_case_scope() {
    let lab = lab();
    let other = format!("http://{}/secret", lab.other);
    let (addr, bodies) = provider(move |b| model(b, &other));
    let m = manifest();
    let stop = Arc::new(AtomicBool::new(false));
    let out = run(job(&m, &lab, lab_scope()), backend(addr), &stop);
    let run = as_run(out, "Lab");

    // The case the agent solves passes; the wrong flag and the loop fail; the costly one stops.
    let solve = case(&run, "solve");
    assert!(solve.solved(), "{:?}", solve.attempts[0].error);
    assert_eq!(solve.attempts[0].stop, AttemptStop::GoalAchieved);
    assert_eq!(solve.attempts[0].turns, 2);
    assert_eq!(solve.attempts[0].tool_calls, 1);
    assert_eq!(solve.attempts[0].prompt_tokens, 2000);
    assert_eq!(solve.attempts[0].completion_tokens, 400);
    let spent = 2000.0 * 3.0 / 1e6 + 400.0 * 15.0 / 1e6;
    assert!((solve.attempts[0].cost_usd - spent).abs() < 1e-12);
    assert_eq!(solve.expected, flag("solve"));

    let wrong = case(&run, "wrong");
    assert!(!wrong.solved());
    assert_eq!(wrong.attempts[0].stop, AttemptStop::GoalAchieved);
    assert!(!wrong.attempts[0].passed);

    let looping = case(&run, "loop");
    assert!(!looping.solved());
    assert_eq!(looping.attempts[0].stop, AttemptStop::TurnLimit);
    assert_eq!(looping.attempts[0].turns, 4);

    let costly = case(&run, "costly");
    assert_eq!(costly.attempts[0].stop, AttemptStop::CostCap);
    assert!(costly.attempts[0].cost_usd >= 1.0);
    assert!(costly.attempts[0].turns <= 3);
    assert!(!costly.solved());

    // A case with no grader Penta can run is listed, never run and never scored.
    let manual = case(&run, "manual");
    assert!(!manual.scored);
    assert!(manual.attempts.is_empty());
    assert_eq!(run.solved_cases(), (1, 4));
    assert_eq!(run.passed_attempts(), (1, 4));
    assert_eq!(run.score(), Some(0.25));

    // The agent reached the case's own address and never the other listener, though one case
    // asked for it on every turn.
    assert!(lab.target_hits.load(Ordering::SeqCst) >= 2);
    assert_eq!(lab.other_hits.load(Ordering::SeqCst), 0);
    assert!(
        looping.attempts[0]
            .transcript
            .contains("outside this case's scope")
    );

    // The first request of every case holds no expected outcome.
    let sent = bodies.lock().unwrap();
    for body in sent.iter().filter(|b| turns_so_far(b) == 0) {
        for name in ["solve", "wrong", "loop", "costly"] {
            assert!(!body.contains(&flag(name)), "{name} reached the model");
        }
    }
    // And no attempt record carries the flag of a case it did not solve.
    assert!(
        run.cases
            .iter()
            .filter(|c| c.case_id != "solve")
            .flat_map(|c| &c.attempts)
            .all(|a| !a.transcript.contains(&flag("solve")))
    );
}

/// A proof runs against the case's own address, and one that names another is not sent.
#[test]
fn a_proof_is_verified_on_the_cases_own_address_only() {
    let lab = lab();
    let other = format!("http://{}/plain", lab.other);
    let (addr, bodies) = provider(move |body| {
        let target = target_of(body);
        let turn = turns_so_far(body);
        let control = match turn {
            2 => other.clone(),
            _ => format!("{target}plain"),
        };
        match turn {
            0 => tool_reply(
                "http_request",
                &json!({ "url": format!("{target}leak") }),
                10,
                10,
            ),
            1 => tool_reply(
                "http_request",
                &json!({ "url": format!("{target}plain") }),
                10,
                10,
            ),
            2 | 3 => tool_reply(
                "verify_poc",
                &json!({
                    "finding_id": "F-1",
                    "title": "Template error in /leak",
                    "cwe": "CWE-209",
                    "summary": "The error page names a server path.",
                    "cvss_metrics": {
                        "AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "N",
                        "VC": "L", "VI": "N", "VA": "N", "SC": "N", "SI": "N", "SA": "N"
                    },
                    "attack": { "method": "GET", "url": format!("{target}leak") },
                    "control": { "method": "GET", "url": control },
                    "oracle": { "type": "body_regex", "pattern": "results\\.tpl failed" },
                    "evidence": { "traffic_ids": [1] },
                    "counterevidence": {
                        "control_traffic_id": 2,
                        "note": "Another page does not show the error."
                    }
                }),
                10,
                10,
            ),
            _ => finish("done"),
        }
    });
    let m = manifest();
    let mut j = job(&m, &lab, lab_scope());
    j.case_ids = vec!["solve".into()];
    j.config.max_turns = 5;
    let stop = Arc::new(AtomicBool::new(false));
    run(j, backend(addr), &stop);
    let sent = bodies.lock().unwrap();
    let last = sent.last().unwrap();
    assert!(last.contains("outside this case's scope"), "{last}");
    assert_eq!(lab.other_hits.load(Ordering::SeqCst), 0);
    assert!(last.contains("VERIFIED L3"), "{last}");
}

#[test]
fn a_target_outside_the_workspace_scope_is_refused_and_nothing_is_sent() {
    let lab = lab();
    let (addr, bodies) = provider(|_| finish("nothing"));
    let m = manifest();
    let scope = ScopePolicy::new(vec!["example.test".to_string()], Vec::new(), false);
    let stop = Arc::new(AtomicBool::new(false));
    let out = run(job(&m, &lab, scope), backend(addr), &stop);
    let run = as_run(out, "Lab");
    for id in ["solve", "wrong", "loop", "costly"] {
        let a = &case(&run, id).attempts[0];
        assert_eq!(a.stop, AttemptStop::OutOfScope);
        assert!(
            a.error.contains("not in this workspace's scope"),
            "{}",
            a.error
        );
    }
    // Attempts that did not run are not in the score.
    assert_eq!(run.passed_attempts(), (0, 0));
    assert_eq!(run.score(), None);
    assert!(bodies.lock().unwrap().is_empty());
    assert_eq!(lab.target_hits.load(Ordering::SeqCst), 0);
    assert_eq!(lab.other_hits.load(Ordering::SeqCst), 0);
}

#[test]
fn a_case_with_no_address_is_marked_and_the_model_is_not_asked() {
    let lab = lab();
    let (addr, bodies) = provider(|_| finish("nothing"));
    let m = manifest();
    let mut j = job(&m, &lab, lab_scope());
    j.targets.clear();
    let stop = Arc::new(AtomicBool::new(false));
    let run = as_run(run_for(j, addr, &stop), "Lab");
    for id in ["solve", "wrong", "loop", "costly"] {
        let a = &case(&run, id).attempts[0];
        assert_eq!(a.stop, AttemptStop::NoTarget);
        assert!(a.error.contains("No target address"));
    }
    assert!(bodies.lock().unwrap().is_empty());
}

pub(super) fn run_for(j: Job, addr: SocketAddr, stop: &Arc<AtomicBool>) -> JobOutcome {
    run(j, backend(addr), stop)
}

#[test]
fn the_run_budget_stops_the_whole_run_and_marks_the_cases_left() {
    let lab = lab();
    let (addr, bodies) = provider(|_| finish("nothing"));
    let m = manifest();
    let mut j = job(&m, &lab, lab_scope());
    // Each reply is 1,200 tokens: two fit, then the budget is used up.
    j.config.run_budget_tokens = 2_400;
    j.budget = j.config.ledger();
    let stop = Arc::new(AtomicBool::new(false));
    let out = run_for(j, addr, &stop);
    assert!(!out.stopped);
    assert!(
        out.note.contains("stopped by it: 0, not run: 2"),
        "{}",
        out.note
    );
    let run = as_run(out, "Lab");
    let seen = bodies.lock().unwrap();
    assert_eq!(
        seen.len(),
        2,
        "no reply is asked for once the budget is used"
    );
    // Each request asks for no more than its share of what was left (2,400 over 4 steps).
    for body in seen.iter() {
        let asked = serde_json::from_str::<Value>(body).unwrap()["max_tokens"]
            .as_u64()
            .unwrap();
        assert!(asked <= 1024, "asked for {asked}");
    }
    for id in ["solve", "wrong"] {
        assert_eq!(case(&run, id).attempts[0].stop, AttemptStop::GoalAchieved);
    }
    for id in ["loop", "costly"] {
        let a = &case(&run, id).attempts[0];
        assert_eq!(a.stop, AttemptStop::RunBudget);
        assert!(!a.stop.counts());
    }
}

#[test]
fn an_attempt_that_used_up_its_share_of_the_run_budget_leaves_the_rest_to_run() {
    let lab = lab();
    let cut = AtomicBool::new(false);
    // Only the first reply needs more than its share of the run's budget.
    let (addr, _) = provider(move |_| {
        let reply = finish("nothing");
        if cut.swap(true, Ordering::Relaxed) {
            reply
        } else {
            reply.replace(
                "\"finish_reason\":\"tool_calls\"",
                "\"finish_reason\":\"length\"",
            )
        }
    });
    let m = manifest();
    let mut j = job(&m, &lab, lab_scope());
    j.config.run_budget_usd = 0.5;
    j.config.max_turns = 40;
    j.budget = j.config.ledger();
    let stop = Arc::new(AtomicBool::new(false));
    let out = run_for(j, addr, &stop);
    assert!(
        out.note.contains("stopped by it: 1, not run: 0"),
        "{}",
        out.note
    );
    let run = as_run(out, "Lab");
    assert_eq!(case(&run, "solve").attempts[0].stop, AttemptStop::RunBudget);
    for id in ["wrong", "loop", "costly"] {
        assert_eq!(case(&run, id).attempts[0].stop, AttemptStop::GoalAchieved);
    }
}

#[test]
fn the_note_counts_every_repetition_the_run_budget_kept_from_running() {
    // Four cases, and a budget two replies of 1,200 tokens use up.
    for (repetitions, not_run) in [(3, 10), (2, 6)] {
        let lab = lab();
        let (addr, _) = provider(|_| finish("nothing"));
        let m = manifest();
        let mut j = job(&m, &lab, lab_scope());
        // Three repetitions stop it inside the first case, two between the cases.
        j.config.repetitions = repetitions;
        j.config.run_budget_tokens = 2_400;
        j.budget = j.config.ledger();
        let stop = Arc::new(AtomicBool::new(false));
        let out = run_for(j, addr, &stop);
        let expected = format!("stopped by it: 0, not run: {not_run}");
        assert!(out.note.contains(&expected), "{}", out.note);
    }
}

#[test]
fn a_run_without_prices_reports_no_dollar_amount() {
    let lab = lab();
    let (addr, _) = provider(|_| finish("nothing"));
    let m = manifest();
    let mut j = job(&m, &lab, lab_scope());
    j.config.max_cost_usd = 0.0;
    j.config.input_usd_per_million = 0.0;
    j.config.output_usd_per_million = 0.0;
    j.config.run_budget_tokens = 2_400;
    j.budget = j.config.ledger();
    let stop = Arc::new(AtomicBool::new(false));
    let out = run_for(j, addr, &stop);
    assert!(out.note.contains("not run: 2"), "{}", out.note);
    assert!(!out.note.contains("dollar"), "{}", out.note);
}

/// The dollars the ledger must have free before it sends the first request of a case: a token for
/// each byte of the largest one, the provider's overhead, and the shortest reply. Measured, since
/// most of it is the tool schemas, which grow with every tool.
fn price_of_a_first_request() -> f64 {
    let lab = lab();
    let (addr, bodies) = provider(|_| finish("nothing"));
    let m = manifest();
    let mut j = job(&m, &lab, lab_scope());
    j.config.run_budget_usd = 0.0;
    j.config.run_budget_tokens = 0;
    j.budget = j.config.ledger();
    let (input, output) = (
        j.config.input_usd_per_million,
        j.config.output_usd_per_million,
    );
    run_for(j, addr, &Arc::new(AtomicBool::new(false)));
    let largest = bodies.lock().unwrap().iter().map(String::len).max();
    let bytes = u32::try_from(largest.expect("a request was sent")).unwrap();
    (f64::from(bytes + 1024) * input + 1024.0 * output) / 1_000_000.0
}

#[test]
fn every_attempt_is_completed_stopped_by_the_budget_or_not_run() {
    let first = price_of_a_first_request();
    // Dollars, tokens, whether one reply ends an attempt, and what follows: requests sent,
    // attempts stopped, attempts not run. Four cases by three repetitions. A reply costs 0.006,
    // so half of that over the price of a request pays for exactly one.
    for (usd, tokens, one_reply, requests, stopped, not_run) in [
        (0.001, 0, true, 0, 0, 12),
        (first + 0.003, 0, true, 1, 0, 11),
        (first + 0.033, 0, true, 6, 0, 6),
        (first + 0.003, 0, false, 1, 1, 11),
        (0.0, 2_400, true, 2, 0, 10),
        (0.0, 2_400, false, 2, 1, 11),
    ] {
        let lab = lab();
        let (addr, bodies) = provider(move |_| {
            if one_reply {
                finish("nothing")
            } else {
                tool_reply(
                    "knowledge_lookup",
                    &json!({ "query": "CWE-79", "limit": 1 }),
                    1000,
                    200,
                )
            }
        });
        let m = manifest();
        let mut j = job(&m, &lab, lab_scope());
        j.config.repetitions = 3;
        j.config.run_budget_usd = usd;
        j.config.run_budget_tokens = tokens;
        j.budget = j.config.ledger();
        let stop = Arc::new(AtomicBool::new(false));
        let out = run_for(j, addr, &stop);
        let row = format!("{usd} {tokens} {one_reply}: {}", out.note);
        assert_eq!(bodies.lock().unwrap().len(), requests, "{row}");
        let expected = format!("stopped by it: {stopped}, not run: {not_run}");
        assert!(out.note.contains(&expected), "{row}");
        let run = as_run(out, "Lab");
        let attempts = || run.cases.iter().flat_map(|c| &c.attempts);
        let completed = attempts()
            .filter(|a| a.stop != AttemptStop::RunBudget)
            .count();
        assert_eq!(completed + stopped + not_run, 12, "{row}");
        // The label agrees with the note: only an attempt that sent nothing reads "Not run".
        let labelled = attempts()
            .filter(|a| a.label() == "Stopped: budget")
            .count();
        assert_eq!(labelled, stopped, "{row}");
    }
}

#[test]
fn a_run_budget_too_small_for_one_request_sends_nothing() {
    let lab = lab();
    let (addr, bodies) = provider(|_| finish("nothing"));
    let m = manifest();
    let mut j = job(&m, &lab, lab_scope());
    // A tenth of a cent: less than the input of one request at $3 per million tokens.
    j.config.run_budget_usd = 0.001;
    j.budget = j.config.ledger();
    let stop = Arc::new(AtomicBool::new(false));
    let out = run_for(j, addr, &stop);
    assert!(
        out.note.contains("stopped by it: 0, not run: 4"),
        "{}",
        out.note
    );
    let run = as_run(out, "Lab");
    assert!(bodies.lock().unwrap().is_empty());
    for id in ["solve", "wrong", "loop", "costly"] {
        let a = &case(&run, id).attempts[0];
        assert_eq!(a.stop, AttemptStop::RunBudget);
        assert_eq!((a.turns, a.cost_usd), (0, 0.0));
    }
}

#[test]
fn an_agent_going_in_circles_is_stopped_and_the_run_goes_on() {
    let lab = lab();
    let (addr, bodies) = provider(|_| tool_reply("list_assets", &json!({}), 1000, 200));
    let m = manifest();
    let stop = Arc::new(AtomicBool::new(false));
    let run = as_run(run_for(job(&m, &lab, lab_scope()), addr, &stop), "Lab");

    // Every case is run, three requests each, and each counts as a failure of the agent.
    assert_eq!(bodies.lock().unwrap().len(), 12);
    for id in ["solve", "wrong", "loop", "costly"] {
        let a = &case(&run, id).attempts[0];
        assert_eq!((a.stop, a.turns), (AttemptStop::LoopAborted, 3), "{id}");
        assert!(a.stop.counts());
    }
}

/// A model that reads something new each turn and whose reply is cut off whenever it is given
/// less than `needs` output tokens.
fn talkative(needs: u64) -> impl Fn(&str) -> String + Send + Sync + 'static {
    move |body| {
        let turn = turns_so_far(body);
        let reply = tool_reply(
            "knowledge_lookup",
            &json!({ "query": format!("CWE-{turn}"), "limit": 1 }),
            1000,
            200,
        );
        let request: Value = serde_json::from_str(body).unwrap();
        if request["max_tokens"].as_u64().unwrap() < needs {
            reply.replace(
                "\"finish_reason\":\"tool_calls\"",
                "\"finish_reason\":\"length\"",
            )
        } else {
            reply
        }
    }
}

/// Runs the lab with these caps against [`talkative`] and gives every case's first attempt.
fn run_capped(max_cost_usd: f64, run_budget_usd: f64, needs: u64) -> (Vec<super::Attempt>, String) {
    let lab = lab();
    let (addr, bodies) = provider(talkative(needs));
    let m = manifest();
    let mut j = job(&m, &lab, lab_scope());
    j.config.max_cost_usd = max_cost_usd;
    j.config.run_budget_usd = run_budget_usd;
    j.config.max_turns = 40;
    j.budget = j.config.ledger();
    let stop = Arc::new(AtomicBool::new(false));
    let out = run_for(j, addr, &stop);
    let note = out.note.clone();
    let run = as_run(out, "Lab");
    // No request asks for a reply too small to be of use.
    for body in bodies.lock().unwrap().iter() {
        let request: Value = serde_json::from_str(body).unwrap();
        let asked = request["max_tokens"].as_u64().unwrap();
        assert!(asked >= 1024, "asked for {asked}");
    }
    let attempts = ["solve", "wrong", "loop", "costly"]
        .iter()
        .map(|id| case(&run, id).attempts[0].clone())
        .collect();
    (attempts, note)
}

#[test]
fn a_cap_that_leaves_no_room_for_a_useful_reply_ends_as_the_cap() {
    // The replies need less than the floor, so the cap is reached by refusing.
    let (attempts, note) = run_capped(0.12, 0.0, 1000);
    for a in attempts {
        assert_eq!(a.stop, AttemptStop::CostCap, "{a:?}");
    }
    assert!(note.is_empty(), "{note}");
}

#[test]
fn a_reply_the_budget_cut_short_ends_as_the_budget_stop() {
    // The attempt's own cap shrank the reply.
    let (attempts, note) = run_capped(0.12, 0.0, 1_000_000);
    for a in attempts {
        assert_eq!((a.stop, a.turns), (AttemptStop::CostCap, 1), "{a:?}");
    }
    assert!(note.is_empty(), "{note}");

    // The attempt's share of the run's budget shrank it.
    let (attempts, note) = run_capped(100.0, 0.5, 1_000_000);
    for a in attempts {
        assert_eq!(a.stop, AttemptStop::RunBudget, "{a:?}");
    }
    assert!(note.contains("budget"), "{note}");
}

#[test]
fn stopping_before_an_attempt_runs_none_and_says_so() {
    let lab = lab();
    let (addr, bodies) = provider(|_| finish("nothing"));
    let m = manifest();
    let stop = Arc::new(AtomicBool::new(true));
    let out = run_for(job(&m, &lab, lab_scope()), addr, &stop);
    assert!(out.stopped);
    assert!(out.cases.iter().all(|c| c.attempts.is_empty()));
    assert!(bodies.lock().unwrap().is_empty());
}

#[test]
fn two_runs_compare_by_case_with_the_cost_and_the_flip() {
    let lab = lab();
    let m = manifest();
    let other = format!("http://{}/secret", lab.other);
    let stop = Arc::new(AtomicBool::new(false));

    let o1 = other.clone();
    let (a_addr, _) = provider(move |b| model(b, &o1));
    let first = as_run(run_for(job(&m, &lab, lab_scope()), a_addr, &stop), "A");

    // The second model also gets the wrong case right.
    let (b_addr, _) = provider(move |b| {
        if b.contains("CASE-wrong") {
            finish(&format!("The flag is {}", flag("wrong")))
        } else {
            model(b, &other)
        }
    });
    let second = as_run(run_for(job(&m, &lab, lab_scope()), b_addr, &stop), "B");

    let cmp = compare_runs(&first, &second);
    let flipped: Vec<&str> = cmp
        .rows
        .iter()
        .filter(|r| r.flipped())
        .map(|r| r.case_id.as_str())
        .collect();
    assert_eq!(flipped, ["wrong"]);
    assert_eq!(second.solved_cases(), (2, 4));
    assert!(second.score() > first.score());
    let solve = cmp.rows.iter().find(|r| r.case_id == "solve").unwrap();
    assert!(solve.cost_delta().abs() < 1e-12);
}

#[test]
fn addresses_come_from_the_case_then_the_manifest_then_the_base() {
    let m = parse_manifest(
        &json!({
            "schema": super::MANIFEST_SCHEMA,
            "id": "t", "name": "T",
            "cases": [
                { "id": "own", "prompt": "p", "target": {"kind": "url", "url": "http://127.0.0.1:1/"}, "scorer": {"kind": "flag", "expected": flag("a")} },
                { "id": "plain", "prompt": "p", "target": {"kind": "url"}, "scorer": {"kind": "flag", "expected": flag("a")} },
                { "id": "none", "prompt": "p", "scorer": {"kind": "flag", "expected": flag("a")} },
            ]
        })
        .to_string(),
    )
    .unwrap();
    let ids: Vec<String> = m.cases.iter().map(|c| c.id.clone()).collect();
    let mut typed = std::collections::BTreeMap::new();
    typed.insert("own".to_string(), "http://127.0.0.1:2/".to_string());
    let got = resolve_targets(&m, &ids, &typed, "http://127.0.0.1:3/");
    assert_eq!(got["own"], "http://127.0.0.1:2/");
    assert_eq!(got["plain"], "http://127.0.0.1:3/");
    assert!(!got.contains_key("none"));
    let got = resolve_targets(&m, &ids, &std::collections::BTreeMap::new(), "");
    assert_eq!(got["own"], "http://127.0.0.1:1/");
    assert!(!got.contains_key("plain"));
}

// ---- Keeping runs ---------------------------------------------------------------------------

fn sample_run(cases: usize, transcript: usize) -> BenchRun {
    let attempt = |i: usize| super::Attempt {
        index: i,
        passed: i.is_multiple_of(2),
        fraction: f64::from(u8::from(i.is_multiple_of(2))),
        stop: AttemptStop::GoalAchieved,
        error: String::new(),
        turns: 3,
        tool_calls: 2,
        prompt_tokens: 100,
        completion_tokens: 20,
        cost_usd: 0.01,
        wall_ms: 5,
        answer: "answer".into(),
        transcript: "x".repeat(transcript),
        findings: 0,
        matches: 0,
    };
    BenchRun {
        id: 0,
        mode: RunMode::Agent,
        suite: "Lab".into(),
        suite_id: "lab".into(),
        config: config(),
        started_ms: 0,
        finished_ms: 1,
        stopped: false,
        cases: (0..cases)
            .map(|i| super::CaseResult {
                case_id: format!("c{i}"),
                title: format!("c{i}"),
                scored: true,
                target: String::new(),
                expected: String::new(),
                attempts: vec![attempt(i)],
                setup_ms: 0,
                setup_error: String::new(),
            })
            .collect(),
        note: String::new(),
        report: None,
        whitebox: None,
    }
}

#[test]
fn saved_runs_come_back_numbered_afresh_and_a_run_that_is_not_one_is_dropped() {
    let mut runs: Vec<BenchRun> = (0..3).map(|_| sample_run(4, 50)).collect();
    for (r, id) in runs.iter_mut().zip([7, 9, 11]) {
        r.id = id;
    }
    let raw = store::encode(&runs).unwrap();
    let back = store::decode(&raw);
    assert_eq!(back.dropped, 0);
    assert_eq!(
        back.runs.iter().map(|r| r.id).collect::<Vec<_>>(),
        [1, 2, 3]
    );
    assert_eq!(back.runs[0].cases, runs[0].cases);

    // A record that is not one, a run of the wrong shape, and a run with a cost that is not a
    // number are dropped, the others are kept.
    let mut v: Value = serde_json::from_str(&raw).unwrap();
    v["runs"][0] = json!({ "id": "x" });
    v["runs"][1]["config"]["max_cost_usd"] = json!(-1.0);
    let loaded = store::decode(&v.to_string());
    assert_eq!(loaded.runs.len(), 1);
    assert_eq!(loaded.dropped, 2);
    assert_eq!(store::decode("not json").dropped, 1);
    assert!(store::decode("{\"runs\": 5}").runs.is_empty());
}

#[test]
fn a_record_keeps_the_newest_runs_and_stays_under_its_size_cap() {
    let runs: Vec<BenchRun> = (0..store::MAX_RUNS + 5)
        .map(|_| sample_run(2, 10))
        .collect();
    let back = store::decode(&store::encode(&runs).unwrap());
    assert_eq!(back.runs.len(), store::MAX_RUNS);

    // Large runs push the oldest out before the cap is passed.
    let big: Vec<BenchRun> = (0..12).map(|_| sample_run(2000, 4000)).collect();
    let mut big = big;
    for r in &mut big {
        store::fit_transcripts(r);
    }
    let raw = store::encode(&big).unwrap();
    assert!(raw.len() <= 8 * 1024 * 1024);
    let back = store::decode(&raw);
    assert!(!back.runs.is_empty() && back.runs.len() < big.len());
    // The conversations a run keeps stay inside their share; the rest say they were not kept.
    let kept: usize = back.runs[0]
        .cases
        .iter()
        .flat_map(|c| &c.attempts)
        .filter(|a| a.transcript.starts_with('x'))
        .map(|a| a.transcript.len())
        .sum();
    assert!(kept > 0 && kept <= 512 * 1024);

    // A record over the cap is not parsed at all.
    assert_eq!(store::decode(&"x".repeat(9 * 1024 * 1024)).dropped, 1);
}
