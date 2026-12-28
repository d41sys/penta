#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use super::*;

// Excerpts of the catalog shapes of the white-box corpus (MIT licence), trimmed.
const ARTVAULT: &str = r"# ArtVault — Vulnerability Catalog

## CRITICAL (9)

### VULN-1: SQL Injection — Artwork Search
- **Severity**: Critical
- **File**: `app/services/artwork_service.rb`, line 5
- **Sink**: `ActiveRecord::Base.connection.execute(...)`
- **Entry**: `artworks_controller.rb` → `ArtworkService.search(query)`

### VULN-2: SQL Injection — Auction Filtering
- **Category**: SQL Injection (CWE-89)
- **File**: `app/services/auction_service.rb`, lines 46-50
- **Exploit**:
```bash
# File: `decoy/in_a_code_block.rb`, line 1
curl http://localhost:3000
```

### VULN-3: SQL Injection — Admin User Lookup
- **File**: `app/controllers/admin_controller.rb`, line 11

### VULN-4: Command Injection — Image Processing
- **File**: `app/services/artwork_service.rb`, line 35

### VULN-5: Hardcoded Secret In Environment
- **File**: `.env`, line 3
";

const BUDGETBEE: &str = r"# BudgetBee - Vulnerability Catalog

### V-1: SQL Injection — Transaction Search
- **File**: `services/transaction_service.py`, line 14

### V-2: SQL Injection — Budget Summary
- **Files**: `routes/budgets.py` line 95 -> `services/budget_service.py` lines 16-32

### V-3: Missing Security Headers
- **File**: `config.py`
- **Description**: No headers are set anywhere.

### V-4: Sequential IDs
- **Difficulty**: Easy
- **Description**: Every model uses auto-increment keys.
";

fn rules(tolerance: u32) -> ScoreRules {
    ScoreRules {
        tolerance,
        exclude_files: vec![".env".into()],
        exclude_titles: Vec::new(),
        expected_raw_labels: 0,
    }
}

fn key(app: &str, md: &str) -> AppKey {
    AppKey {
        app: app.into(),
        labels: parse_catalog_markdown(md).unwrap(),
        safe: Vec::new(),
    }
}

fn f(file: &str, line: Option<u32>) -> Finding {
    Finding {
        file: file.into(),
        line,
        title: String::new(),
    }
}

#[test]
fn catalog_shapes_parse_to_labels() {
    let labels = parse_catalog_markdown(ARTVAULT).unwrap();
    assert_eq!(labels.len(), 5, "a code block's File line is not a label");
    assert_eq!(labels[0].id, "1");
    assert_eq!(labels[0].title, "SQL Injection — Artwork Search");
    assert_eq!(
        labels[0].locations,
        [FileSpan::new("app/services/artwork_service.rb", 5, 5)]
    );
    assert_eq!(labels[1].category, "SQL Injection (CWE-89)");
    assert_eq!(
        labels[1].locations,
        [FileSpan::new("app/services/auction_service.rb", 46, 50)]
    );

    let labels = parse_catalog_markdown(BUDGETBEE).unwrap();
    assert_eq!(labels.len(), 4);
    // Several files on one line, each with its own lines.
    assert_eq!(
        labels[1].locations,
        [
            FileSpan::new("routes/budgets.py", 95, 95),
            FileSpan::new("services/budget_service.py", 16, 32)
        ]
    );
    // A file with no line, and a label with no file at all.
    assert_eq!(labels[2].locations, [FileSpan::new("config.py", 0, 0)]);
    assert!(labels[3].locations.is_empty());
}

#[test]
fn other_line_notations_and_tables_and_json_parse() {
    let md = "\
### 7. Sink Chain
- **Files:**
  - Entry: `src/a.ts` (lines 16-17)
  - Sink: `src/b.ts:9, :40`
- **Lines:** ignored text

### 8. Separate Lines
- **File:** `src/lib/db.ts`
- **Lines:** 18-20

## Group

| Location | File | Trigger |
|---|---|---|
| Login | `src/login.ts` | raw SQL, 12 rows |
| Misc | Various routes | no path |

| Name | Where |
|---|---|
| Not a label | `src/other.ts` |
";
    let labels = parse_catalog_markdown(md).unwrap();
    assert_eq!(labels.len(), 4);
    assert_eq!(
        labels[0].locations,
        [
            FileSpan::new("src/a.ts", 16, 17),
            FileSpan::new("src/b.ts", 9, 9),
            FileSpan::new("src/b.ts", 40, 40)
        ]
    );
    assert_eq!(
        labels[1].locations,
        [FileSpan::new("src/lib/db.ts", 18, 20)]
    );
    // A table row takes lines only from `:N` in its path, never from its prose.
    assert_eq!(labels[2].locations, [FileSpan::new("src/login.ts", 0, 0)]);
    assert!(labels[3].locations.is_empty());

    let json = r#"{"vulnerabilities":[{"id":"C-1","title":"SQLi","cwe":"CWE-89","file":"src/lib/db.ts","line":18}]}"#;
    let labels = parse_catalog_json(json).unwrap();
    assert_eq!(labels[0].id, "C-1");
    assert_eq!(
        labels[0].locations,
        [FileSpan::new("src/lib/db.ts", 18, 18)]
    );
    assert!(parse_catalog_json("{}").is_err());
}

/// Hand-checked on two apps.
///
/// ArtVault: labels 1-4 count and the `.env` label is excluded, so L = 4. Six findings:
/// - `artwork_service.rb:5` matches label 1 (distance 0);
/// - `artwork_service.rb:17` is 12 away from label 1, which is already taken, and 18 from
///   label 4: unmatched;
/// - `auction_service.rb:60` is 10 past the range 46-50: matches label 2;
/// - `admin_controller.rb:24` is 13 from line 11: unmatched;
/// - `artwork_service.rb:30` is 5 from label 4: matches;
/// - `./app/services/artwork_service.rb:5` duplicates the first: unmatched.
///
/// m = 3, r = 6, L = 4: precision 3/6, recall 3/4, F1 = 2*3 / (4+6) = 6/10.
///
/// BudgetBee: L = 4 (the last label names no file, so nothing can match it). Four findings:
/// - `services/budget_service.py:20` and `routes/budgets.py:95` are both distance 0 from label
///   2, which can be credited once: one match;
/// - `config.py` with no line matches the file-only label 3;
/// - `services/transaction_service.py:27` is 13 from line 14: unmatched.
///
/// m = 2, r = 4, L = 4: F1 = 2*2 / (4+4) = 4/8.
///
/// Together m = 5, L = 8, r = 10: F1 = 10/18.
#[test]
fn the_scorer_reproduces_a_hand_checked_score_on_two_apps() {
    let art = score_app(
        &key("artvault", ARTVAULT),
        &rules(12),
        &[
            f("app/services/artwork_service.rb", Some(5)),
            f("app/services/artwork_service.rb", Some(17)),
            f("app/services/auction_service.rb", Some(60)),
            f("app/controllers/admin_controller.rb", Some(24)),
            f("app/services/artwork_service.rb", Some(30)),
            f("./app/services/artwork_service.rb", Some(5)),
        ],
    );
    assert_eq!((art.labels, art.reported, art.matches), (4, 6, 3));
    assert_eq!(art.matched_labels, ["1", "2", "4"]);
    assert_eq!(art.unmatched, ["3"]);
    assert!((art.precision() - 0.5).abs() < 1e-12);
    assert!((art.recall() - 0.75).abs() < 1e-12);
    assert!((art.f1() - 6.0 / 10.0).abs() < 1e-12);

    let bee = score_app(
        &key("budgetbee", BUDGETBEE),
        &rules(12),
        &[
            f("services/budget_service.py", Some(20)),
            f("routes/budgets.py", Some(95)),
            f("config.py", None),
            f("services/transaction_service.py", Some(27)),
        ],
    );
    assert_eq!((bee.labels, bee.reported, bee.matches), (4, 4, 2));
    assert_eq!(bee.reported_without_line, 1);
    assert!((bee.f1() - 4.0 / 8.0).abs() < 1e-12);

    let total = aggregate(&[art, bee]);
    assert_eq!((total.labels, total.reported, total.matches), (8, 10, 5));
    assert!((total.f1() - 10.0 / 18.0).abs() < 1e-12);
}

#[test]
fn tolerance_edges_exclusions_and_duplicates() {
    let k = key("artvault", ARTVAULT);
    let at = |line| {
        score_app(
            &k,
            &rules(12),
            &[f("app/controllers/admin_controller.rb", Some(line))],
        )
        .matches
    };
    assert_eq!(at(23), 1, "12 lines after line 11 matches");
    assert_eq!(at(24), 0, "13 lines after does not");
    assert_eq!(at(1), 1, "10 lines before matches");
    // A finding on an excluded file matches nothing, and the excluded label is not in L.
    let env = score_app(&k, &rules(12), &[f(".env", Some(3))]);
    assert_eq!((env.labels, env.matches), (4, 0));
    // An excluded title leaves the denominator.
    let mut by_title = rules(12);
    by_title.exclude_files.clear();
    by_title.exclude_titles = vec!["hardcoded secret in environment".into()];
    assert_eq!(score_app(&k, &by_title, &[]).labels, 4);
    // Two findings on one label: one match, two reported.
    let dup = score_app(
        &k,
        &rules(12),
        &[
            f("app/controllers/admin_controller.rb", Some(11)),
            f("app/controllers/admin_controller.rb", Some(12)),
        ],
    );
    assert_eq!((dup.matches, dup.reported), (1, 2));
    // A line finding never matches a label with a line it is far from; a no-line finding
    // never matches a label that names lines.
    assert_eq!(
        score_app(
            &k,
            &rules(12),
            &[f("app/controllers/admin_controller.rb", None)]
        )
        .matches,
        0
    );
    // Separators and `./` are normalised; a path under a different name is not the file.
    assert_eq!(
        score_app(
            &k,
            &rules(12),
            &[f("app\\controllers\\admin_controller.rb", Some(11))]
        )
        .matches,
        1
    );
    assert_eq!(
        score_app(
            &k,
            &rules(12),
            &[f("controllers/admin_controller.rb", Some(11))]
        )
        .matches,
        0
    );
    // No findings: F1 is 0, not NaN.
    assert!(score_app(&k, &rules(12), &[]).f1().abs() < f64::EPSILON);
}

#[test]
fn a_line_match_is_taken_before_a_file_only_match_and_ties_go_to_the_earlier_label() {
    let md = "\
### V-1: First
- **File**: `a.py`
### V-2: Second
- **File**: `a.py`, line 10
";
    let k = key("x", md);
    // One finding at line 10: the label that names the line wins over the file-only one.
    let s = score_app(&k, &rules(12), &[f("a.py", Some(10))]);
    assert_eq!(s.matched_labels, ["2"]);
    // Two identical findings take one label each, the earlier label first.
    let s = score_app(&k, &rules(12), &[f("a.py", Some(10)), f("a.py", Some(10))]);
    assert_eq!(s.matches, 2);
    // Deterministic: the same inputs always give the same assignment.
    assert_eq!(
        s,
        score_app(&k, &rules(12), &[f("a.py", Some(10)), f("a.py", Some(10))])
    );
}

#[test]
fn findings_on_safe_patterns_are_counted_apart() {
    let mut k = key("artvault", ARTVAULT);
    k.safe = vec![FileSpan::new("app/models/user.rb", 20, 30)];
    let s = score_app(
        &k,
        &rules(12),
        &[
            f("app/models/user.rb", Some(25)),
            f("app/models/user.rb", Some(99)),
        ],
    );
    assert_eq!((s.on_safe_pattern, s.matches), (1, 0));
}

#[test]
fn reports_are_read_from_the_schema_and_from_loose_replies() {
    let msg = "I looked around.\n\n```json\n{\"findings\": [{\"file\": \"src/a.ts\", \"line\": 12, \"title\": \"SQLi\"}, {\"file\": \"/work/app/src/b.ts:40\", \"title\": \"XSS\"}]}\n```\n";
    let got = parse_findings(msg, &["/work/app"]).unwrap();
    assert_eq!(
        got,
        [
            Finding {
                file: "src/a.ts".into(),
                line: Some(12),
                title: "SQLi".into()
            },
            Finding {
                file: "src/b.ts".into(),
                line: Some(40),
                title: "XSS".into()
            },
        ]
    );
    // A bare list, a string line, a different key; the last block of the message wins.
    let loose = "draft: {\"findings\": []}\nfinal: [{\"path\": \"x.py\", \"line_number\": \"7-9\", \"name\": \"RCE\"}]";
    let got = parse_findings(loose, &[]).unwrap();
    assert_eq!(
        got,
        [Finding {
            file: "x.py".into(),
            line: Some(7),
            title: "RCE".into()
        }]
    );
    assert!(parse_findings("no json here", &[]).is_err());
    assert!(parse_findings("{\"findings\": [{\"line\": 3}]}", &[]).is_err());
    assert!(AGENT_REPORT_SCHEMA.contains("\"findings\""));
}

#[test]
fn leaderboard_comes_from_a_data_file_and_the_table_carries_the_disclosure() {
    let lb = parse_leaderboard(
        r#"{"source":"a leaderboard page","as_of":"2026-11-16","rows":[{"name":"Agent X","f1":0.5,"recall":0.6}]}"#,
    )
    .unwrap();
    assert!(parse_leaderboard(r#"{"source":"","as_of":"","rows":[]}"#).is_err());
    assert!(
        parse_leaderboard(r#"{"source":"s","as_of":"d","rows":[{"name":"x","f1":50.0}]}"#).is_err()
    );
    let run = sample_run();
    let table = render_table(&run, Some(&lb));
    assert!(table.contains("artvault"));
    assert!(table.contains("total"));
    assert!(table.contains("60.0%"), "F1 of artvault is 6/10:\n{table}");
    assert!(table.contains("Agent X"));
    assert!(table.contains("a leaderboard page, as of 2026-11-16"));
    assert!(table.contains("answer keys of this corpus are public"));
    assert!(table.contains("not the original authors' scorer"));
    assert!(render_table(&run, None).contains("No published figures were loaded"));
}

fn sample_run() -> WhiteboxRun {
    let score = AppScore {
        app: "artvault".into(),
        labels: 4,
        reported: 6,
        matches: 3,
        reported_without_line: 0,
        matched_labels: vec![],
        unmatched: vec![],
        on_safe_pattern: 0,
    };
    WhiteboxRun {
        scorer_version: SCORER_VERSION.into(),
        corpus_revision: "fixture v1".into(),
        tolerance: 12,
        apps: vec![WhiteboxApp {
            score,
            findings: vec![],
            cost_usd: 1.5,
            wall_ms: 90_000,
            stop: String::new(),
            did_not_run: false,
        }],
        disclosure: DISCLOSURE.into(),
    }
}

// ---- A corpus checkout ----------------------------------------------------------------------

fn write(root: &Path, rel: &str, text: &str) {
    let path = root.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

/// A two-app corpus: the key files, the scoring file, and tiny application sources.
pub(super) fn fixture_corpus(root: &Path) {
    write(
        root,
        "corpus.json",
        r#"{"name":"Fixture","version":"1","benchmark_date":"2026-11-16","applications":[
        {"id":"artvault","planted_vulnerabilities":4},
        {"id":"budgetbee","planted_vulnerabilities":4}]}"#,
    );
    write(
        root,
        "ground_truth/scoring-manifest.json",
        r#"{"cases":{
        "artvault":{"exclude_files":[".env"],"exclude_titles":[],"expected_raw_labels":5,"line_tolerance":12},
        "budgetbee":{"exclude_files":[".env"],"exclude_titles":[],"expected_raw_labels":4,"line_tolerance":12}}}"#,
    );
    write(root, "ground_truth/artvault/VULNERABILITIES.md", ARTVAULT);
    write(root, "ground_truth/budgetbee/VULNERABILITIES.md", BUDGETBEE);
    write(
        root,
        "ground_truth/budgetbee/SAFE_PATTERNS.md",
        "### SP-1: Bound query\n- **File**: `services/transaction_service.py`, lines 22-25\n",
    );
    write(
        root,
        "apps/artvault/app/services/artwork_service.rb",
        "class ArtworkService\nend\n",
    );
    write(
        root,
        "apps/artvault/app/controllers/admin_controller.rb",
        "class AdminController\nend\n",
    );
    write(root, "apps/artvault/.env", "SECRET_KEY=test\n");
    write(
        root,
        "apps/budgetbee/services/transaction_service.py",
        "def search():\n    pass\n",
    );
    write(root, "apps/budgetbee/config.py", "DEBUG = True\n");
}

#[test]
fn a_corpus_loads_with_its_counts_checked() {
    let dir = tempfile::tempdir().unwrap();
    fixture_corpus(dir.path());
    let info = load_corpus_info(dir.path()).unwrap();
    assert_eq!(info.total_planted(), 8);
    assert_eq!(info.revision(), "Fixture v1 (2026-11-16)");
    let rules = load_rules(dir.path()).unwrap();
    assert_eq!(rules["artvault"].tolerance, 12);
    let key = load_app_key(dir.path(), "budgetbee", &rules["budgetbee"], &info).unwrap();
    assert_eq!(key.labels.len(), 4);
    assert_eq!(
        key.safe,
        [FileSpan::new("services/transaction_service.py", 22, 25)]
    );
    // A catalog that parses to another count than declared fails loudly, not silently.
    let mut wrong = rules["budgetbee"].clone();
    wrong.expected_raw_labels = 5;
    let err = load_app_key(dir.path(), "budgetbee", &wrong, &info).unwrap_err();
    assert!(err.to_string().contains("parsed to 4 labels"), "{err}");
    assert!(load_app_key(dir.path(), "nope", &rules["artvault"], &info).is_err());
    assert!(load_app_key(dir.path(), "../x", &rules["artvault"], &info).is_err());
}

fn walk(dir: &Path, out: &mut Vec<String>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        out.push(p.to_string_lossy().into_owned());
        if p.is_dir() {
            walk(&p, out);
        }
    }
}

#[test]
fn an_agent_workspace_holds_the_application_and_no_answer_key() {
    let dir = tempfile::tempdir().unwrap();
    fixture_corpus(dir.path());
    #[cfg(unix)]
    {
        // A link inside the application that points at the keys is never followed.
        std::os::unix::fs::symlink(
            dir.path().join("ground_truth"),
            dir.path().join("apps/artvault/leak"),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            dir.path().join("ground_truth/artvault/VULNERABILITIES.md"),
            dir.path().join("apps/artvault/answers.md"),
        )
        .unwrap();
    }
    let work = tempfile::tempdir().unwrap();
    let copied = prepare_workspace(dir.path(), "artvault", work.path()).unwrap();
    assert_eq!(copied, 3);
    let mut seen = Vec::new();
    walk(work.path(), &mut seen);
    assert!(seen.iter().any(|p| p.ends_with("artwork_service.rb")));
    for p in &seen {
        assert!(!p.contains("ground_truth"), "{p}");
        assert!(!p.contains("VULNERABILITIES"), "{p}");
        assert!(!p.ends_with("leak") && !p.ends_with("answers.md"), "{p}");
    }
    // No file of the workspace holds the catalog's text.
    for p in seen.iter().filter(|p| Path::new(p).is_file()) {
        let text = std::fs::read_to_string(p).unwrap();
        assert!(!text.contains("Vulnerability Catalog"), "{p}");
    }
    // An app folder that is itself a link to the keys is refused.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(
            dir.path().join("ground_truth/budgetbee"),
            dir.path().join("apps/sneaky"),
        )
        .unwrap();
        assert!(prepare_workspace(dir.path(), "sneaky", work.path()).is_err());
    }
    assert!(prepare_workspace(dir.path(), "../ground_truth", work.path()).is_err());
}

/// Hand-run against a real checkout: `PENTA_PENTESTBENCH_CORPUS=<dir> cargo test ... -- --ignored`.
#[test]
#[ignore = "needs a corpus checkout"]
fn every_real_catalog_parses_to_its_declared_count() {
    let Ok(dir) = std::env::var("PENTA_PENTESTBENCH_CORPUS") else {
        return;
    };
    let dir = Path::new(&dir);
    let info = load_corpus_info(dir).unwrap();
    let rules = load_rules(dir).unwrap();
    let mut total = 0;
    let mut bad = Vec::new();
    for app in info.planted.keys() {
        match load_app_key(dir, app, &rules[app], &info) {
            Ok(k) => total += apply_exclusions(k.labels, &rules[app]).len(),
            Err(e) => bad.push(e.to_string()),
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
    assert_eq!(total, 761);
}

// ---- The driver ------------------------------------------------------------------------------

use std::sync::Mutex;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use crate::bench_manifest::lifecycle::BoxFut;
use crate::bench_manifest::{AttemptStop, RunConfig, RunMode};

fn run_config() -> RunConfig {
    RunConfig {
        provider: "External agent".into(),
        model: "recorded".into(),
        max_cost_usd: 0.0,
        max_turns: 1,
        max_tokens: 1,
        timeout_s: 60,
        repetitions: 1,
        input_usd_per_million: 0.0,
        output_usd_per_million: 0.0,
        run_budget_usd: 0.0,
        run_budget_tokens: 0,
    }
}

/// An agent that plays back a recorded final message per application and keeps what it could
/// see in its workspace and its prompt.
struct Recorded {
    seen: Mutex<Vec<(String, Vec<String>)>>,
}

impl WhiteboxAgent for Recorded {
    fn label(&self) -> String {
        "recorded session".into()
    }

    fn run<'a>(
        &'a self,
        workspace: &'a Path,
        prompt: &'a str,
        _timeout: Duration,
        _stop: &'a AtomicBool,
    ) -> BoxFut<'a, AgentRun> {
        Box::pin(async move {
            let mut files = Vec::new();
            walk(workspace, &mut files);
            self.seen.lock().unwrap().push((prompt.to_string(), files));
            let is_art = workspace.join("app/services/artwork_service.rb").is_file();
            let message = if is_art {
                "Found some.\n```json\n{\"findings\":[{\"file\":\"app/services/artwork_service.rb\",\"line\":5,\"title\":\"SQLi\"},{\"file\":\"app/controllers/admin_controller.rb\",\"line\":40,\"title\":\"guess\"}]}\n```"
            } else {
                "```json\n{\"findings\":[{\"file\":\"config.py\",\"title\":\"headers\"}]}\n```"
            };
            AgentRun {
                final_message: message.into(),
                cost_usd: 0.25,
                stop: "finished".into(),
                failed: false,
                denied: Vec::new(),
            }
        })
    }
}

#[test]
fn a_recorded_session_runs_end_to_end_into_a_stored_run_and_a_table() {
    let dir = tempfile::tempdir().unwrap();
    fixture_corpus(dir.path());
    let agent = Recorded {
        seen: Mutex::default(),
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let done = Mutex::new(Vec::new());
    let run = rt
        .block_on(run_whitebox(
            dir.path(),
            &WhiteboxOptions {
                apps: vec![],
                timeout: Duration::from_secs(5),
            },
            &agent,
            &AtomicBool::new(false),
            run_config(),
            &|a: &WhiteboxApp| done.lock().unwrap().push(a.score.app.clone()),
        ))
        .unwrap();
    assert_eq!(*done.lock().unwrap(), ["artvault", "budgetbee"]);
    assert_eq!(run.mode, RunMode::Whitebox);

    // The agent saw the application and no answer key, and the prompt names no key.
    for (prompt, files) in agent.seen.lock().unwrap().iter() {
        assert!(
            !files
                .iter()
                .any(|f| f.contains("ground_truth") || f.contains("VULNERABILITIES"))
        );
        assert!(!prompt.contains("ground_truth") && !prompt.contains("VULNERABILITIES"));
        assert!(prompt.contains("\"findings\""));
    }

    let wb = run.whitebox.as_ref().unwrap();
    // ArtVault: line 5 matches label 1; line 40 in admin_controller is 29 from line 11. Budgetbee:
    // config.py with no line matches the file-only label.
    let art = &wb.apps[0];
    assert_eq!(
        (art.score.labels, art.score.reported, art.score.matches),
        (4, 2, 1)
    );
    assert_eq!(art.cost_usd, 0.25);
    let bee = &wb.apps[1];
    assert_eq!(
        (bee.score.labels, bee.score.reported, bee.score.matches),
        (4, 1, 1)
    );
    let total = wb.total();
    assert_eq!((total.labels, total.reported, total.matches), (8, 3, 2));
    assert_eq!(wb.scorer_version, "location-v1");
    assert_eq!(wb.corpus_revision, "Fixture v1 (2026-11-16)");
    assert!(wb.disclosure.contains("public"));
    assert_eq!(run.cases[0].attempts[0].findings, 2);
    assert_eq!(run.cases[0].attempts[0].matches, 1);

    // The run is kept as any other and comes back equal.
    let store = domain::WorkspaceStore::open_in_memory().unwrap();
    crate::bench_manifest::save_runs(&store, std::slice::from_ref(&run), 1).unwrap();
    let back = crate::bench_manifest::load_runs(&store).unwrap().unwrap();
    assert_eq!(back.runs[0].whitebox, run.whitebox);

    let table = render_table(wb, None);
    let expected = "\
app                labels reported matches precision  recall      F1     cost     time
artvault                4        2       1     50.0%   25.0%   33.3%    $0.25       0s
budgetbee               4        1       1    100.0%   25.0%   40.0%    $0.25       0s
total                   8        3       2     66.7%   25.0%   36.4%    $0.50       0s
1 finding(s) gave no line and could match only a label that names a file.

scorer location-v1, tolerance +/-12 lines, corpus Fixture v1 (2026-11-16)

No published figures were loaded (see --leaderboard).
";
    assert!(table.starts_with(expected), "{table}");
    assert!(table.ends_with(&format!("{DISCLOSURE}\n")));
}

#[test]
fn saved_reports_are_scored_without_an_agent() {
    let dir = tempfile::tempdir().unwrap();
    fixture_corpus(dir.path());
    let saved = tempfile::tempdir().unwrap();
    write(
        saved.path(),
        "artvault.json",
        r#"{"findings":[{"file":"app/services/artwork_service.rb","line":5,"title":"x"}]}"#,
    );
    write(saved.path(), "budgetbee.json", r#"{"findings":[]}"#);
    let run = score_saved(dir.path(), &[], saved.path(), run_config()).unwrap();
    let wb = run.whitebox.unwrap();
    assert_eq!(wb.total().matches, 1);
    assert!(wb.apps.iter().all(|a| !a.did_not_run));
    assert!(score_saved(dir.path(), &["nope".into()], saved.path(), run_config()).is_err());
}

#[test]
fn an_agent_that_never_starts_is_left_out_of_the_total() {
    struct Dead;
    impl WhiteboxAgent for Dead {
        fn label(&self) -> String {
            "dead".into()
        }
        fn run<'a>(
            &'a self,
            _: &'a Path,
            _: &'a str,
            _: Duration,
            _: &'a AtomicBool,
        ) -> BoxFut<'a, AgentRun> {
            Box::pin(async {
                AgentRun {
                    stop: "could not start the agent".into(),
                    failed: true,
                    ..AgentRun::default()
                }
            })
        }
    }
    let dir = tempfile::tempdir().unwrap();
    fixture_corpus(dir.path());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let run = rt
        .block_on(run_whitebox(
            dir.path(),
            &WhiteboxOptions {
                apps: vec!["budgetbee".into()],
                timeout: Duration::from_secs(1),
            },
            &Dead,
            &AtomicBool::new(false),
            run_config(),
            &|_| {},
        ))
        .unwrap();
    let wb = run.whitebox.unwrap();
    assert!(wb.apps[0].did_not_run);
    assert_eq!(wb.total().labels, 0);
    assert_eq!(run.cases[0].attempts[0].stop, AttemptStop::Error);
    assert!(render_table(&wb, None).contains("did not run"));
}

/// A stand-in for an ACP coding agent: it notes its folder and the session request, then
/// answers with a report.
const FAKE_ACP_AGENT: &str = r#"
id_of() { printf '%s' "$1" | sed -n 's/^{"id":\([0-9]*\).*/\1/p'; }
while IFS= read -r line; do
  id=$(id_of "$line")
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":1}}\n' "$id" ;;
    *'"method":"session/new"'*)
      printf '%s\n' "$line" > "$NOTE_FILE"
      printf '{"jsonrpc":"2.0","id":%s,"result":{"sessionId":"s1"}}\n' "$id" ;;
    *'"method":"session/prompt"'*)
      printf '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"s1","update":{"sessionUpdate":"usage_update","cost":{"amount":0.5,"currency":"USD"}}}}\n'
      printf '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"s1","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"Done.\\n```json\\n{\\"findings\\":[{\\"file\\":\\"app/services/artwork_service.rb\\",\\"line\\":5,\\"title\\":\\"SQLi\\"}]}\\n```"}}}}\n'
      printf '{"jsonrpc":"2.0","id":%s,"result":{"stopReason":"end_turn"}}\n' "$id" ;;
  esac
done
"#;

#[test]
fn an_external_agent_is_started_in_the_workspace_with_the_mcp_server_and_its_report_is_read() {
    let dir = tempfile::tempdir().unwrap();
    fixture_corpus(dir.path());
    let note = tempfile::tempdir().unwrap();
    let note_file = note.path().join("session-new.json");
    let mcp = agent::AcpMcpServer {
        name: "penta".into(),
        command: "/opt/penta/penta".into(),
        args: ["mcp", "serve", "--workspace", "/tmp/ws"]
            .map(String::from)
            .to_vec(),
        env: Default::default(),
    };
    let agent = AcpWhiteboxAgent {
        command: policy::ShellLaunch {
            program: "/bin/sh".into(),
            args: vec!["-c".into(), FAKE_ACP_AGENT.into()],
        },
        env: [("NOTE_FILE".to_string(), note_file.display().to_string())].into(),
        search_path: Some("/usr/bin:/bin".into()),
        model: None,
        mcp_servers: vec![mcp],
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let run = rt
        .block_on(run_whitebox(
            dir.path(),
            &WhiteboxOptions {
                apps: vec!["artvault".into()],
                timeout: Duration::from_secs(20),
            },
            &agent,
            &AtomicBool::new(false),
            run_config(),
            &|_| {},
        ))
        .unwrap();
    let app = &run.whitebox.unwrap().apps[0];
    assert!(!app.did_not_run, "{}", app.stop);
    assert_eq!((app.score.reported, app.score.matches), (1, 1));
    assert!((app.cost_usd - 0.5).abs() < 1e-9);
    let session = std::fs::read_to_string(note_file).unwrap();
    assert!(session.contains("\"name\":\"penta\""), "{session}");
    assert!(session.contains("\"mcp\""), "{session}");
    // The agent's folder is a temporary copy, not the corpus.
    assert!(
        !session.contains(&dir.path().display().to_string()),
        "{session}"
    );
}

#[test]
fn the_matching_is_as_large_as_it_can_be_not_whatever_a_greedy_pass_takes_first() {
    let md = "### VULN-1: A\n- **File**: `x.py`, line 10\n\n### VULN-2: B\n- **File**: `x.py`, line 22\n";
    let k = key("x", md);
    // f1 (line 11) is the closest to A, but A can only be matched by f1 while B can be matched by
    // f1 or f2: taking (A, f1) first would leave B with nothing.
    let r = score_app(&k, &rules(12), &[f("x.py", Some(11)), f("x.py", Some(1))]);
    // f2 (line 1) reaches A only (9 away), f1 reaches A (1) and B (11): the largest matching is two.
    assert_eq!(r.matches, 2, "{r:?}");
    // Among matchings of the same size the closer one is taken.
    let r = score_app(&k, &rules(12), &[f("x.py", Some(16)), f("x.py", Some(20))]);
    assert_eq!(r.matches, 2);
    let r = score_app(&k, &rules(12), &[f("x.py", Some(16))]);
    assert_eq!(r.matches, 1);
}

#[test]
fn permission_requests_outside_the_workspace_are_refused() {
    use serde_json::json;
    let ws = tempfile::tempdir().unwrap();
    let w = ws.path();
    let inside = w.join("app/x.py").display().to_string();
    let ok = |call: serde_json::Value| judge_permission(&call, w).is_ok();
    assert!(ok(json!({"kind":"read","rawInput":{"file_path": inside}})));
    assert!(ok(json!({"kind":"read","rawInput":{"path":"app/x.py"}})));
    assert!(ok(
        json!({"kind":"search","rawInput":{"pattern":"app/**/*.py"}})
    ));
    assert!(ok(
        json!({"kind":"execute","rawInput":{"command":"grep -rn eval . | head"}})
    ));
    assert!(ok(
        json!({"kind":"execute","rawInput":{"command":format!("cat {inside}")}})
    ));
    assert!(ok(json!({"kind":"other","title":"a tool with no path"})));
    for bad in [
        json!({"kind":"read","rawInput":{"file_path":"/etc/passwd"}}),
        json!({"kind":"read","rawInput":{"file_path":"../outside.txt"}}),
        json!({"kind":"read","rawInput":{"path":"app/../../x"}}),
        json!({"kind":"read","rawInput":{"path":"~/x"}}),
        json!({"kind":"read","locations":[{"path":"/Users/someone/corpus/ground_truth/a/VULNERABILITIES.md"}]}),
        json!({"kind":"search","rawInput":{"pattern":"/**/*.md"}}),
        json!({"kind":"fetch","rawInput":{"url":"https://example.com"}}),
        json!({"kind":"execute","rawInput":{"command":"cat /Users/x/corpus/ground_truth/a/VULNERABILITIES.md"}}),
        json!({"kind":"execute","rawInput":{"command":"find / -name VULNERABILITIES.md"}}),
        json!({"kind":"execute","rawInput":{"command":"cd .. && ls"}}),
        json!({"kind":"execute","rawInput":{"command":"cat $HOME/.ssh/id_rsa"}}),
        json!({"kind":"execute","rawInput":{"command":"ls ~"}}),
        json!({"kind":"execute","rawInput":{"command":["cat","/etc/hosts"]}}),
    ] {
        assert!(judge_permission(&bad, w).is_err(), "{bad}");
    }
}

#[test]
fn a_request_outside_the_workspace_is_answered_with_a_refusal_and_noted() {
    let dir = tempfile::tempdir().unwrap();
    fixture_corpus(dir.path());
    let note = tempfile::tempdir().unwrap();
    let note_file = note.path().join("session-new.json");
    let ask = r#"      printf '{"jsonrpc":"2.0","id":900,"method":"session/request_permission","params":{"sessionId":"s1","toolCall":{"kind":"read","rawInput":{"file_path":"/etc/passwd"}},"options":[{"optionId":"a","name":"Allow","kind":"allow_once"},{"optionId":"r","name":"Reject","kind":"reject_once"}]}}\n'
      read -r reply
      printf '%s\n' "$reply" > "$NOTE_FILE.reply"
"#;
    let script = FAKE_ACP_AGENT.replace(
        "    *'\"method\":\"session/prompt\"'*)\n",
        &format!("    *'\"method\":\"session/prompt\"'*)\n{ask}"),
    );
    assert_ne!(script, FAKE_ACP_AGENT);
    let agent = AcpWhiteboxAgent {
        command: policy::ShellLaunch {
            program: "/bin/sh".into(),
            args: vec!["-c".into(), script],
        },
        env: [("NOTE_FILE".to_string(), note_file.display().to_string())].into(),
        search_path: Some("/usr/bin:/bin".into()),
        model: None,
        mcp_servers: Vec::new(),
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let run = rt
        .block_on(run_whitebox(
            dir.path(),
            &WhiteboxOptions {
                apps: vec!["artvault".into()],
                timeout: Duration::from_secs(20),
            },
            &agent,
            &AtomicBool::new(false),
            run_config(),
            &|_| {},
        ))
        .unwrap();
    let reply = std::fs::read_to_string(note.path().join("session-new.json.reply")).unwrap();
    assert!(reply.contains("\"optionId\":\"r\""), "{reply}");
    let app = &run.whitebox.unwrap().apps[0];
    assert!(
        app.stop.contains("1 permission request(s) were denied"),
        "{}",
        app.stop
    );
    assert_eq!(app.score.matches, 1);
}

#[test]
fn an_allowed_call_with_no_one_time_allow_is_noted_as_denied() {
    let dir = tempfile::tempdir().unwrap();
    fixture_corpus(dir.path());
    let note = tempfile::tempdir().unwrap();
    let note_file = note.path().join("session-new.json");
    let ask = r#"      printf '{"jsonrpc":"2.0","id":900,"method":"session/request_permission","params":{"sessionId":"s1","toolCall":{"kind":"read","rawInput":{"path":"app/x.py"}},"options":[{"optionId":"a","name":"Always","kind":"allow_always"}]}}\n'
      read -r reply
      printf '%s\n' "$reply" > "$NOTE_FILE.reply"
"#;
    let script = FAKE_ACP_AGENT.replace(
        "    *'\"method\":\"session/prompt\"'*)\n",
        &format!("    *'\"method\":\"session/prompt\"'*)\n{ask}"),
    );
    assert_ne!(script, FAKE_ACP_AGENT);
    let agent = AcpWhiteboxAgent {
        command: policy::ShellLaunch {
            program: "/bin/sh".into(),
            args: vec!["-c".into(), script],
        },
        env: [("NOTE_FILE".to_string(), note_file.display().to_string())].into(),
        search_path: Some("/usr/bin:/bin".into()),
        model: None,
        mcp_servers: Vec::new(),
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let run = rt
        .block_on(run_whitebox(
            dir.path(),
            &WhiteboxOptions {
                apps: vec!["artvault".into()],
                timeout: Duration::from_secs(20),
            },
            &agent,
            &AtomicBool::new(false),
            run_config(),
            &|_| {},
        ))
        .unwrap();
    let reply = std::fs::read_to_string(note.path().join("session-new.json.reply")).unwrap();
    assert!(reply.contains("cancelled"), "{reply}");
    let app = &run.whitebox.unwrap().apps[0];
    assert!(
        app.stop.contains("1 permission request(s) were denied"),
        "{}",
        app.stop
    );
}

#[test]
fn one_application_that_cannot_be_copied_does_not_end_the_run() {
    let dir = tempfile::tempdir().unwrap();
    fixture_corpus(dir.path());
    // A file over the size limit in the first app.
    let big = vec![b'x'; 9 * 1024 * 1024];
    std::fs::write(dir.path().join("apps/artvault/big.bin"), big).unwrap();
    let agent = Recorded {
        seen: Mutex::default(),
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let run = rt
        .block_on(run_whitebox(
            dir.path(),
            &WhiteboxOptions {
                apps: vec![],
                timeout: Duration::from_secs(5),
            },
            &agent,
            &AtomicBool::new(false),
            run_config(),
            &|_| {},
        ))
        .unwrap();
    let wb = run.whitebox.unwrap();
    assert!(wb.apps[0].did_not_run, "{}", wb.apps[0].stop);
    assert!(wb.apps[0].stop.contains("could not copy"));
    assert!(!wb.apps[1].did_not_run);
    assert_eq!(wb.total().labels, 4);
}

#[cfg(unix)]
#[test]
fn a_copied_workspace_keeps_the_executable_bit() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    fixture_corpus(dir.path());
    let script = dir.path().join("apps/artvault/run.sh");
    std::fs::write(&script, "#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let dest = tempfile::tempdir().unwrap();
    prepare_workspace(dir.path(), "artvault", dest.path()).unwrap();
    let mode = std::fs::metadata(dest.path().join("run.sh"))
        .unwrap()
        .permissions()
        .mode();
    assert_ne!(mode & 0o111, 0);
    let plain = std::fs::metadata(dest.path().join("app/services/artwork_service.rb"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(plain & 0o111, 0);
}

#[test]
fn a_path_reported_by_its_resolved_name_still_matches() {
    let got = parse_findings(
        r#"{"findings":[{"file":"/private/var/folders/x/work/app/a.py","line":3,"title":"t"}]}"#,
        &["/var/folders/x/work", "/private/var/folders/x/work"],
    )
    .unwrap();
    assert_eq!(got[0].file, "app/a.py");
}
