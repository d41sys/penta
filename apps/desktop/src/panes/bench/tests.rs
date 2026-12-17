//! The bench against a fake model and fake targets, all on loopback ports the OS picks: each case
//! is the real agent loop, so the scores, the stops and the scope are what a run really does.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use penta_agent::{HttpLlmBackend, LlmProviderKind, ModelProfile};
use penta_core::WorkspaceStore;
use penta_policy::{NoiseProfile, ScopePolicy};
use penta_workflow::{
    AttemptStop, BenchManifest, BenchRun, RunConfig, RunMode, compare_runs, parse_manifest,
};
use serde_json::{Value, json};

use super::run::{Job, JobOutcome, OnAttempt, RunBudget, resolve_targets, run_job};
use super::store;

/// Flags are made when the test runs, never written as literals.
fn flag(name: &str) -> String {
    format!("flag{{{}-{name}}}", ["bench", "test"].join("-"))
}

/// A server that counts the connections it gets and answers each with a page.
fn listener() -> (SocketAddr, Arc<AtomicUsize>) {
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
                let body = "welcome";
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

type Bodies = Arc<Mutex<Vec<String>>>;

/// An OpenAI-compatible server whose reply to each request is `script(body)`; it keeps every
/// request body it gets.
fn provider(script: impl Fn(&str) -> String + Send + Sync + 'static) -> (SocketAddr, Bodies) {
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
fn tool_reply(name: &str, args: &Value, prompt: u64, completion: u64) -> String {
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

fn finish(summary: &str) -> String {
    tool_reply(
        "finish_goal",
        &json!({ "status": "achieved", "summary": summary }),
        1000,
        200,
    )
}

/// The address a request names as its target: `Target: <url>` in the task.
fn target_of(body: &str) -> String {
    let at = body.find("Target: ").expect("the task names its target") + "Target: ".len();
    body[at..].chars().take_while(|c| *c != '\\').collect()
}

fn turns_so_far(body: &str) -> usize {
    body.matches("\"role\":\"tool\"").count()
}

fn backend(addr: SocketAddr) -> Arc<HttpLlmBackend> {
    Arc::new(
        HttpLlmBackend::try_new(
            ModelProfile {
                id: "fake".into(),
                provider: LlmProviderKind::OpenAiCompatible,
                base_url: format!("http://{addr}/v1/chat/completions"),
                model: "fake-model".into(),
            },
            None,
        )
        .unwrap(),
    )
}

fn config() -> RunConfig {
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
            "schema": penta_workflow::MANIFEST_SCHEMA,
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
        budget: Arc::new(RunBudget::new(&config)),
        config,
        scope,
        noise: NoiseProfile::Balanced,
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
    }
}

fn case<'a>(run: &'a BenchRun, id: &str) -> &'a penta_workflow::CaseResult {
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

fn run_for(j: Job, addr: SocketAddr, stop: &Arc<AtomicBool>) -> JobOutcome {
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
    j.budget = Arc::new(RunBudget::new(&j.config));
    let stop = Arc::new(AtomicBool::new(false));
    let out = run_for(j, addr, &stop);
    assert!(!out.stopped);
    assert!(out.note.contains("budget"));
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
        assert!(asked <= 600, "asked for {asked}");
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
fn a_run_budget_in_dollars_counts_every_attempt_of_the_run() {
    let config = RunConfig {
        run_budget_usd: 0.01,
        run_budget_tokens: 0,
        ..config()
    };
    let budget = RunBudget::new(&config);
    assert!(!budget.exhausted());
    // 1,000 in and 200 out at $3 and $15 per million is $0.006.
    budget.add(&penta_agent::TokenUsage {
        prompt_tokens: 1000,
        completion_tokens: 200,
    });
    assert!(!budget.exhausted());
    budget.add(&penta_agent::TokenUsage {
        prompt_tokens: 1000,
        completion_tokens: 200,
    });
    assert!(budget.exhausted());
    assert!((budget.spent_usd() - 0.012).abs() < 1e-9);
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

    // The conversation of the flipped case differs between the runs.
    let text = |run: &BenchRun| super::compare::conversation_of(run, "wrong");
    assert_ne!(text(&first), text(&second));
}

#[test]
fn addresses_come_from_the_case_then_the_manifest_then_the_base() {
    let m = parse_manifest(
        &json!({
            "schema": penta_workflow::MANIFEST_SCHEMA,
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
    let attempt = |i: usize| penta_workflow::Attempt {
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
            .map(|i| penta_workflow::CaseResult {
                case_id: format!("c{i}"),
                title: format!("c{i}"),
                scored: true,
                target: String::new(),
                expected: String::new(),
                attempts: vec![attempt(i)],
            })
            .collect(),
        note: String::new(),
        report: None,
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

#[test]
fn a_late_write_never_replaces_a_newer_one() {
    let st = WorkspaceStore::open_in_memory().unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut saving = store::Saving::default();
    let older = saving.next_write(&st, &[sample_run(1, 1)]).unwrap();
    let newer = saving
        .next_write(&st, &[sample_run(1, 1), sample_run(2, 1)])
        .unwrap();
    // The newer write lands first; the older one, landing late, is dropped.
    rt.block_on(async {
        assert!(newer.await.unwrap());
        assert!(!older.await.unwrap());
    });
    let kept = store::decode(&st.get_kv("bench.runs").unwrap().unwrap());
    assert_eq!(kept.runs.len(), 2);
}
