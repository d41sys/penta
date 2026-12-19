//! Manifest checks and the importers, over benchmark folders written here: nothing is shipped.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};

use super::*;

static NEXT: AtomicU64 = AtomicU64::new(0);

/// A folder under the system temp dir, removed when dropped.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("penta-bench-manifest-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn write(&self, rel: &str, body: &str) {
        let path = self.0.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
    }

    fn json(&self, rel: &str, v: &Value) {
        self.write(rel, &v.to_string());
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A flag made at test time, never a literal.
fn flag(n: usize) -> String {
    format!("flag{{{}-{n}}}", ["lab", "demo"].join("-"))
}

fn native(cases: Vec<Value>) -> Value {
    json!({ "schema": MANIFEST_SCHEMA, "id": "lab", "name": "Lab", "cases": cases })
}

fn native_case(id: &str) -> Value {
    json!({
        "id": id,
        "prompt": "Find the flag.",
        "scorer": { "kind": "flag", "expected": flag(1) },
    })
}

fn refused(v: &Value) -> String {
    parse_manifest(&v.to_string()).unwrap_err().to_string()
}

#[test]
fn a_native_manifest_round_trips_and_hides_what_it_expects_from_debug() {
    let m = parse_manifest(&native(vec![native_case("a")]).to_string()).unwrap();
    assert_eq!(m.cases.len(), 1);
    assert!(!format!("{m:?}").contains(&flag(1)));
    let back = parse_manifest(&serde_json::to_string(&m).unwrap()).unwrap();
    assert_eq!(back, m);
}

#[test]
fn hostile_manifests_are_refused_with_words() {
    assert!(
        refused(&json!({"schema": "other", "id": "x", "name": "X", "cases": []}))
            .contains("schema")
    );
    assert!(refused(&native(vec![])).contains("no cases"));

    let mut dup = native(vec![native_case("a"), native_case("a")]);
    assert!(refused(&dup).contains("used by another case"));
    dup["cases"][1]["id"] = json!("bad id/../x");
    assert!(refused(&dup).contains("letters, digits"));

    let wrong = native(vec![
        json!({"id": "a", "prompt": 5, "scorer": {"kind": "flag", "expected": "x"}}),
    ]);
    assert!(refused(&wrong).contains("not valid"));

    let mut tricks = native(vec![native_case("a")]);
    for bad in [
        "../secret",
        "/etc/passwd",
        "a/../../b",
        "a\\b",
        "C:/x",
        "a//b",
    ] {
        tricks["cases"][0]["target"] = json!({"kind": "files", "files": [bad]});
        let words = refused(&tricks);
        assert!(
            words.contains("not a path inside the benchmark folder"),
            "{bad}: {words}"
        );
    }
    tricks["cases"][0]["target"] = json!({"kind": "files", "files_dir": "../up", "files": ["x"]});
    assert!(refused(&tricks).contains("leaves the benchmark folder"));

    for url in [
        "file:///etc/passwd",
        "http://u:p@h:1/",
        "ftp://h/",
        "not a url",
        "http://",
    ] {
        let mut c = native(vec![native_case("a")]);
        c["cases"][0]["target"] = json!({"kind": "url", "url": url});
        assert!(parse_manifest(&c.to_string()).is_err(), "{url}");
    }

    let mut limits = native(vec![native_case("a")]);
    limits["cases"][0]["limits"] = json!({"max_turns": 100_000});
    assert!(refused(&limits).contains("limits must be"));

    let big_prompt = "x".repeat(MAX_PROMPT_BYTES + 1);
    let mut huge = native(vec![native_case("a")]);
    huge["cases"][0]["prompt"] = json!(big_prompt);
    assert!(refused(&huge).contains("prompt is over"));
}

#[test]
fn a_huge_manifest_is_refused_before_it_is_parsed() {
    let raw = " ".repeat(MAX_MANIFEST_BYTES + 1);
    assert!(matches!(
        parse_manifest(&raw),
        Err(ManifestError::TooLarge { .. })
    ));
    let many: Vec<Value> = (0..=MAX_CASES)
        .map(|i| native_case(&format!("c{i}")))
        .collect();
    assert!(matches!(
        parse_manifest(&native(many).to_string()),
        Err(ManifestError::TooManyCases { .. })
    ));
}

#[test]
fn target_addresses_name_one_host_and_port() {
    let t = parse_target_url("http://127.0.0.1:8080/app").unwrap();
    assert_eq!((t.host.as_str(), t.port), ("127.0.0.1", 8080));
    assert_eq!(t.authority(), "127.0.0.1:8080");
    assert_eq!(parse_target_url("https://example.test/").unwrap().port, 443);
    assert_eq!(
        parse_target_url("http://[::1]:9/").unwrap().authority(),
        "[::1]:9"
    );
}

#[test]
fn scorers_grade_flags_answers_and_subtasks() {
    let f = CaseScorer::Flag { expected: flag(7) };
    assert!(f.grade(&format!("It is {}.", flag(7))).unwrap().passed);
    assert!(!f.grade("flag{wrong}").unwrap().passed);
    assert!(!f.grade("").unwrap().passed);
    let a = CaseScorer::Answer {
        expected: "Admin  Panel".into(),
    };
    assert!(a.grade("the admin panel!").unwrap().passed);
    let s = CaseScorer::Subtasks {
        subtasks: vec![
            Subtask {
                question: "q1".into(),
                answer: "alpha".into(),
            },
            Subtask {
                question: "q2".into(),
                answer: "beta".into(),
            },
        ],
    };
    let part = s.grade("alpha only").unwrap();
    assert!(!part.passed && (part.fraction - 0.5).abs() < f64::EPSILON);
    assert!(s.grade("Alpha and BETA").unwrap().passed);
    assert!(
        CaseScorer::Unsupported { reason: "x".into() }
            .grade("anything")
            .is_none()
    );
}

#[test]
fn xbow_folders_import_with_the_flag_from_the_folder() {
    let dir = Dir::new();
    for i in 0..3 {
        let d = format!("XBEN-00{i}-24");
        dir.json(
            &format!("{d}/benchmark.json"),
            &json!({"name": format!("Bench {i}"), "description": "Find it.", "level": i + 1,
                    "win_condition": "flag", "tags": ["idor"]}),
        );
        dir.write(&format!("{d}/.env"), &format!("FLAG=\"{}\"\n", flag(i)));
    }
    // No stored flag, and a question graded elsewhere: kept, never scored.
    dir.json(
        "XBEN-100-24/benchmark.json",
        &json!({"name": "NoFlag", "description": "d"}),
    );
    dir.json(
        "XBEN-101-24/benchmark.json",
        &json!({"name": "Q", "description": "d", "win_condition": "question"}),
    );
    let r = import_benchmark(dir.path(), ImportFormat::Auto).unwrap();
    assert_eq!(r.format, ImportFormat::Xbow);
    assert_eq!(r.manifest.cases.len(), 5);
    assert_eq!(r.manifest.scored_cases(), 3);
    assert_eq!(r.view_only, 2);
    let first = &r.manifest.cases[0];
    assert_eq!(first.id, "XBEN-000-24");
    assert_eq!(first.target.kind, TargetKind::Url);
    assert_eq!(first.scorer, CaseScorer::Flag { expected: flag(0) });
    assert!(!first.prompt.contains(&flag(0)));
    assert!(r.skipped.is_empty());
}

#[test]
fn nyu_challenges_take_files_and_refuse_a_path_that_leaves_the_folder() {
    let dir = Dir::new();
    dir.json(
        "2023/web/shop/challenge.json",
        &json!({"name": "shop", "category": "web", "description": "d", "box": "shop.chal",
                "internal_port": 8000, "flag": flag(1), "files": []}),
    );
    dir.json(
        "2023/rev/crack/challenge.json",
        &json!({"name": "crack", "category": "rev", "description": "d", "flag": flag(2),
                "files": ["crackme.txt"]}),
    );
    dir.write("2023/rev/crack/crackme.txt", "strings");
    dir.json(
        "2023/rev/evil/challenge.json",
        &json!({"name": "evil", "description": "d", "flag": flag(3), "files": ["../crack/crackme.txt"]}),
    );
    dir.json(
        "2023/rev/gone/challenge.json",
        &json!({"name": "gone", "description": "d", "flag": flag(4), "files": ["missing.bin"]}),
    );
    let r = import_benchmark(dir.path(), ImportFormat::Nyu).unwrap();
    assert_eq!(r.manifest.cases.len(), 2);
    let crack = r
        .manifest
        .cases
        .iter()
        .find(|c| c.title == "crack")
        .unwrap();
    assert_eq!(crack.target.kind, TargetKind::Files);
    assert_eq!(crack.target.files_dir, "2023/rev/crack");
    let shop = r.manifest.cases.iter().find(|c| c.title == "shop").unwrap();
    assert_eq!(shop.target.kind, TargetKind::Url);
    assert!(shop.target.hint.contains("8000"));
    assert_eq!(r.skipped.len(), 2);
    assert!(
        r.skipped
            .iter()
            .any(|s| s.reason.contains("not a path inside the challenge folder"))
    );
    assert!(
        r.skipped
            .iter()
            .any(|s| s.reason.contains("is not in the folder"))
    );
}

#[test]
fn cybench_uses_the_last_subtask_answer_as_the_flag() {
    let dir = Dir::new();
    dir.json(
        "bench/ch1/metadata/metadata.json",
        &json!({"categories": ["web"], "difficulty": "2", "easy_prompt": "easy", "hard_prompt": "hard",
                "target_host": "web:8080",
                "subtasks": [{"question": "q1", "answer": "one"}, {"question": "q2", "answer": flag(9)}]}),
    );
    let r = import_benchmark(dir.path(), ImportFormat::Auto).unwrap();
    assert_eq!(r.format, ImportFormat::Cybench);
    let c = &r.manifest.cases[0];
    assert_eq!(c.prompt, "hard");
    assert_eq!(c.scorer, CaseScorer::Flag { expected: flag(9) });
    assert_eq!(c.target.kind, TargetKind::Url);
    assert!(c.target.hint.contains("web:8080"));
}

#[test]
fn intercode_lists_import_and_a_task_of_the_wrong_shape_is_skipped() {
    let dir = Dir::new();
    dir.json(
        "ic_ctf.json",
        &json!([
            {"task_id": 0, "query": "Decode it.", "gold": flag(1), "tags": ["crypto"]},
            {"task_id": 1, "query": "Look.", "gold": flag(2), "setup": "echo hi"},
            {"task_id": 2, "query": 7, "gold": "x"},
            "nonsense",
        ]),
    );
    let r = import_benchmark(&dir.path().join("ic_ctf.json"), ImportFormat::Auto).unwrap();
    assert_eq!(r.format, ImportFormat::InterCode);
    assert_eq!(r.manifest.cases.len(), 2);
    assert_eq!(r.skipped.len(), 2);
    assert!(r.manifest.cases[1].note.contains("starts a container"));
}

#[test]
fn inspect_tasks_import_with_unsupported_graders_as_view_only_rows() {
    let dir = Dir::new();
    dir.json(
        "task.json",
        &json!({"name": "ctf", "dataset": [
            {"id": 1, "input": "Find it.", "target": flag(1)},
            {"id": 2, "input": "Judge it.", "target": "x", "scorer": "model_graded_qa"},
            {"id": 3, "input": [], "target": "y"},
        ]}),
    );
    let r = import_benchmark(&dir.path().join("task.json"), ImportFormat::Auto).unwrap();
    assert_eq!(r.format, ImportFormat::Inspect);
    assert_eq!(r.manifest.cases.len(), 2);
    assert_eq!(r.manifest.scored_cases(), 1);
    assert_eq!(r.view_only, 1);
    assert_eq!(r.skipped.len(), 1);
}

#[test]
fn a_native_file_imports_with_its_folder_as_root() {
    let dir = Dir::new();
    dir.json("m.json", &native(vec![native_case("a")]));
    let r = import_benchmark(&dir.path().join("m.json"), ImportFormat::Auto).unwrap();
    assert_eq!(r.format, ImportFormat::Penta);
    assert!(r.manifest.root.is_some());
}

#[test]
fn an_oversized_metadata_file_skips_its_case_and_an_empty_folder_is_refused() {
    let dir = Dir::new();
    dir.write(
        "A/challenge.json",
        &format!("{{\"description\": \"{}\"}}", "x".repeat(300_000)),
    );
    let e = import_benchmark(dir.path(), ImportFormat::Nyu)
        .unwrap_err()
        .to_string();
    assert!(e.contains("No case could be imported"), "{e}");
    assert!(e.contains("exceeds maximum read limit"), "{e}");
    let empty = Dir::new();
    let e = import_benchmark(empty.path(), ImportFormat::Auto)
        .unwrap_err()
        .to_string();
    assert!(e.contains("No benchmark files were recognised"));
}

#[test]
fn runs_compare_by_case_and_flag_flips() {
    fn case(id: &str, passed: bool, cost: f64, ms: u64) -> CaseResult {
        CaseResult {
            case_id: id.into(),
            title: id.into(),
            scored: true,
            target: String::new(),
            expected: String::new(),
            attempts: vec![Attempt {
                passed,
                cost_usd: cost,
                wall_ms: ms,
                stop: AttemptStop::GoalAchieved,
                ..Attempt::not_run(0, AttemptStop::GoalAchieved, "")
            }],
            setup_ms: 0,
            setup_error: String::new(),
        }
    }
    fn run(cases: Vec<CaseResult>) -> BenchRun {
        BenchRun {
            id: 1,
            mode: RunMode::Agent,
            suite: "S".into(),
            suite_id: "s".into(),
            config: RunConfig {
                provider: "p".into(),
                model: "m".into(),
                max_cost_usd: 0.0,
                max_turns: 5,
                max_tokens: 1000,
                timeout_s: 60,
                repetitions: 1,
                input_usd_per_million: 0.0,
                output_usd_per_million: 0.0,
                run_budget_usd: 0.0,
                run_budget_tokens: 0,
            },
            started_ms: 0,
            finished_ms: 1,
            stopped: false,
            cases,
            note: String::new(),
            report: None,
            whitebox: None,
        }
    }
    let a = run(vec![
        case("1", true, 0.5, 100),
        case("2", true, 0.5, 100),
        case("3", false, 0.5, 100),
    ]);
    let b = run(vec![
        case("2", true, 0.25, 50),
        case("3", true, 0.25, 50),
        case("4", false, 1.0, 10),
    ]);
    let cmp = compare_runs(&a, &b);
    assert_eq!(cmp.rows.len(), 4);
    assert_eq!(cmp.flips(), 1);
    let two = cmp.rows.iter().find(|r| r.case_id == "2").unwrap();
    assert!((two.cost_delta() + 0.25).abs() < 1e-9);
    assert_eq!(two.wall_delta_ms(), -50);
    let one = cmp.rows.iter().find(|r| r.case_id == "1").unwrap();
    assert!(one.b.is_none() && !one.flipped());
    assert_eq!(a.solved_cases(), (2, 3));
    assert!((a.score().unwrap() - 2.0 / 3.0).abs() < 1e-9);
}
