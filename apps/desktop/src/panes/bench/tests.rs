//! The pane's own pieces: its saves are numbered so a late write never replaces a newer one.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use domain::WorkspaceStore;
use workflow::{Attempt, AttemptStop, BenchRun, CaseResult, RunConfig, RunMode};

use super::store;

fn sample_run(cases: usize) -> BenchRun {
    let attempt = |i: usize| Attempt {
        index: i,
        passed: false,
        fraction: 0.0,
        stop: AttemptStop::GoalAchieved,
        error: String::new(),
        turns: 1,
        tool_calls: 0,
        prompt_tokens: 1,
        completion_tokens: 1,
        cost_usd: 0.0,
        wall_ms: 1,
        answer: String::new(),
        transcript: "x".into(),
        findings: 0,
        matches: 0,
    };
    BenchRun {
        id: 0,
        mode: RunMode::Agent,
        suite: "Lab".into(),
        suite_id: "lab".into(),
        config: RunConfig {
            provider: "Fake".into(),
            model: "fake-model".into(),
            max_cost_usd: 1.0,
            max_turns: 4,
            max_tokens: 1000,
            timeout_s: 60,
            repetitions: 1,
            input_usd_per_million: 3.0,
            output_usd_per_million: 15.0,
            run_budget_usd: 0.0,
            run_budget_tokens: 0,
        },
        started_ms: 0,
        finished_ms: 1,
        stopped: false,
        cases: (0..cases)
            .map(|i| CaseResult {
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
fn a_late_write_never_replaces_a_newer_one() {
    let st = WorkspaceStore::open_in_memory().unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut saving = store::Saving::default();
    let older = saving.next_write(&st, &[sample_run(1)]).unwrap();
    let newer = saving
        .next_write(&st, &[sample_run(1), sample_run(2)])
        .unwrap();
    // The newer write lands first; the older one, landing late, is dropped.
    rt.block_on(async {
        assert!(newer.await.unwrap());
        assert!(!older.await.unwrap());
    });
    let kept = workflow::decode(&st.get_kv("bench.runs").unwrap().unwrap());
    assert_eq!(kept.runs.len(), 2);
}
