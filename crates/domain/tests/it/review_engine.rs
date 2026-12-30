#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;

use domain::code_review::parse_unified_diff;
use domain::review::*;

const APP_JS: &str = r#"const express = require('express');
const cp = require('child_process');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const app = express();

app.get('/user', (req, res) => {
  const id = req.query.id;
  const q = "SELECT * FROM users WHERE id = '" + id + "'";
  db.query(q);
  db.query("SELECT * FROM users WHERE id = ?", [id]);
});

app.get('/ping', (req, res) => {
  const { host } = req.query;
  cp.exec(`ping -c 1 ${host}`, (err, out) => res.send(out));
  cp.exec('uptime', () => {});
});

app.get('/file', (req, res) => {
  fs.readFile('/srv/data/' + req.query.name, 'utf8', cb);
  fs.readFile(path.basename(req.query.name), 'utf8', cb);
  const page = parseInt(req.query.page);
  db.query('SELECT * FROM t LIMIT ' + page);
});

app.get('/proxy', async (req, res) => {
  const r = await fetch(req.query.url);
  const ok = await fetch('https://api.example.com/v1/' + req.query.id);
  el.innerHTML = req.body.html;
  el.textContent = req.body.html;
});

function digest(data) {
  // crypto.createHash('md5') in a comment is not a finding
  return crypto.createHash('md5').update(data).digest('hex');
}
function digestSafe(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}
"#;

const UTIL_PY: &str = r##"import os
import pickle
import hashlib
import subprocess
import yaml
from flask import request


def load():
    blob = request.data
    obj = pickle.loads(blob)
    cfg = yaml.load(open("c.yml"))
    ok1 = yaml.safe_load(blob)
    ok2 = yaml.load(blob, Loader=yaml.SafeLoader)
    local = open("x.bin", "rb").read()
    fine = pickle.loads(local)
    name = request.args.get("n")
    os.system("ls " + name)
    subprocess.run(f"cat {name}", shell=True)
    subprocess.run(["cat", name])
    safe = os.path.basename(name)
    open(safe)
    open(name)
    hashlib.md5(b"x")
    hashlib.sha256(b"x")
    return obj, cfg, ok1, ok2, fine
"##;

fn at(text: &str, needle: &str) -> (u32, u32) {
    let i = text.find(needle).expect("needle in sample");
    let before = &text[..i];
    let line = before.matches('\n').count() + 1;
    let col = before.rsplit('\n').next().map_or(0, |l| l.chars().count()) + 1;
    (line as u32, col as u32)
}

fn found(file: &str, text: &str) -> Vec<(String, u32, u32)> {
    analyze_text(file, text)
        .into_iter()
        .map(|f| (f.rule_id, f.line, f.col))
        .collect()
}

#[test]
fn javascript_flaws_are_found_where_they_are_and_safe_variants_are_not() {
    let got = found("app.js", APP_JS);
    let rule = |r: &str, needle: &str| {
        let (l, c) = at(APP_JS, needle);
        (r.to_string(), l, c)
    };
    let mut expected = vec![
        rule("penta.sql-injection", "db.query(q)"),
        rule("penta.command-injection", "cp.exec(`ping"),
        rule("penta.path-traversal", "fs.readFile('/srv/data/'"),
        rule("penta.ssrf", "fetch(req.query.url)"),
        rule("penta.xss", "el.innerHTML = req.body.html"),
        rule("penta.weak-crypto", "createHash('md5').update"),
    ];
    expected.sort();
    let mut got_sorted = got.clone();
    got_sorted.sort();
    assert_eq!(got_sorted, expected);
}

#[test]
fn a_taint_finding_carries_the_path_from_source_to_sink() {
    let f = analyze_text("app.js", APP_JS)
        .into_iter()
        .find(|f| f.rule_id == "penta.sql-injection")
        .expect("sql finding");
    let (src_l, src_c) = at(APP_JS, "req.query.id");
    let roles: Vec<_> = f.trace.iter().map(|s| s.role).collect();
    assert_eq!(roles.first(), Some(&StepRole::Source));
    assert_eq!(roles.last(), Some(&StepRole::Sink));
    assert_eq!((f.trace[0].line, f.trace[0].col), (src_l, src_c));
    let last = f.trace.last().expect("sink step");
    assert_eq!((last.line, last.col), (f.line, f.col));
    // `id` then `q` are the steps between.
    assert!(f.trace.len() >= 4, "{:?}", f.trace);
    let lines: Vec<u32> = f.trace.iter().map(|s| s.line).collect();
    let mut sorted = lines.clone();
    sorted.sort_unstable();
    assert_eq!(lines, sorted);
}

#[test]
fn python_flaws_are_found_and_safe_variants_are_not() {
    let got = found("util.py", UTIL_PY);
    let rule = |r: &str, needle: &str| {
        let (l, c) = at(UTIL_PY, needle);
        (r.to_string(), l, c)
    };
    let mut expected = vec![
        rule("penta.unsafe-deserialization", "pickle.loads(blob)"),
        rule("penta.unsafe-deserialization", "yaml.load(open"),
        rule("penta.command-injection", "os.system("),
        rule("penta.command-injection", "subprocess.run(f\"cat"),
        rule("penta.path-traversal", "open(name)"),
        rule("penta.weak-crypto", "hashlib.md5(b\"x\")"),
    ];
    expected.sort();
    let mut got = got;
    got.sort();
    assert_eq!(got, expected);
    let pickle = analyze_text("util.py", UTIL_PY)
        .into_iter()
        .find(|f| f.rule_id == "penta.unsafe-deserialization" && f.message.contains("pickle"))
        .expect("pickle finding");
    assert_eq!(pickle.trace.first().map(|s| s.role), Some(StepRole::Source));
    assert!(pickle.trace.len() >= 3);
}

#[test]
fn a_secret_is_found_in_any_text_file_and_a_placeholder_is_not() {
    // Built here so no key-shaped text sits in the source.
    let key = format!("AKIA{}", "EXAMPLE0".repeat(2));
    let env = format!(
        "AWS_ACCESS_KEY_ID={key}\nDB_PASSWORD=\"{}\"\nAPI_KEY = \"your_api_key_here\"\n",
        "pwx9Kq2LmZ"
    );
    let got = found(".env.example", &env);
    let (l, c) = at(&env, &key);
    assert!(
        got.contains(&("penta.hardcoded-secret".to_string(), l, c)),
        "{got:?}"
    );
    let (l2, c2) = at(&env, "DB_PASSWORD");
    assert!(
        got.contains(&("penta.hardcoded-secret".to_string(), l2, c2)),
        "{got:?}"
    );
    assert_eq!(got.len(), 2, "{got:?}");
}

#[test]
fn fingerprints_survive_a_moved_line_and_change_with_an_edit() {
    let a = analyze_text("app.js", APP_JS);
    let moved = format!("// header\n// more\n{APP_JS}");
    let b = analyze_text("app.js", &moved);
    let fp = |v: &[ReviewFinding]| {
        let mut x: Vec<_> = v.iter().map(|f| f.fingerprint.clone()).collect();
        x.sort();
        x
    };
    assert_eq!(fp(&a), fp(&b));
    let edited = APP_JS.replace("db.query(q);", "db.query(q); // edited");
    let c = analyze_text("app.js", &edited);
    assert_ne!(fp(&a), fp(&c));
}

#[test]
fn dynamic_flows_through_templates_destructuring_and_method_calls() {
    let js = "function h(req) {\n  const { a } = req.body;\n  const s = `x ${a}`.trim();\n  eval(s);\n  getDb().query('select ' + s);\n}\n";
    let got = found("h.ts", js);
    assert_eq!(
        got,
        vec![
            ("penta.code-injection".to_string(), 4, 3),
            ("penta.sql-injection".to_string(), 5, 3)
        ]
    );
}

#[test]
fn huge_and_odd_inputs_stay_bounded() {
    // A single very long line and deep nesting neither hang nor overflow the stack.
    let deep = format!("{}1{}", "(".repeat(5000), ")".repeat(5000));
    let _ = analyze_text("deep.js", &format!("const x = {deep};\n"));
    let long = format!("const a = '{}';\n", "x".repeat(900_000));
    let _ = analyze_text("long.js", &long);
}

fn sarif_with(extra: &str, uri: &str) -> String {
    format!(
        r#"{{"version":"2.1.0","runs":[{{"tool":{{"driver":{{"name":"Other","rules":[{{"id":"r1","properties":{{"tags":["external/cwe/cwe-89"]}}}}]}}}},
"results":[{{"ruleId":"r1","level":"error","message":{{"text":"bad"}},
"locations":[{{"physicalLocation":{{"artifactLocation":{{"uri":"{uri}"}},"region":{{"startLine":7,"startColumn":5,"endLine":7,"endColumn":19}}}}}}],
"codeFlows":[{{"threadFlows":[{{"locations":[
 {{"location":{{"physicalLocation":{{"artifactLocation":{{"uri":"{uri}"}},"region":{{"startLine":3,"startColumn":9}}}},"message":{{"text":"in"}}}}}},
 {{"location":{{"physicalLocation":{{"artifactLocation":{{"uri":"{uri}"}},"region":{{"startLine":7,"startColumn":5}}}},"message":{{"text":"out"}}}}}}]}}]}}],
"partialFingerprints":{{"primaryLocationLineHash":"abc:1"}},
"suppressions":[{{"kind":"inSource","status":"accepted","justification":"test only"}}]{extra}}}]}}]}}"#
    )
}

#[test]
fn sarif_keeps_columns_flows_fingerprints_and_suppressions_through_a_round_trip() {
    let text = sarif_with("", "src/a.js");
    let first = parse_sarif(&text, None).expect("parse");
    assert_eq!(first.tool, "Other");
    let f = &first.findings[0];
    assert_eq!((f.line, f.col, f.end_line, f.end_col), (7, 5, 7, 19));
    assert_eq!(f.cwe.as_deref(), Some("CWE-89"));
    assert_eq!(f.trace.len(), 2);
    assert_eq!(
        (f.trace[0].line, f.trace[0].col, f.trace[0].role),
        (3, 9, StepRole::Source)
    );
    assert_eq!(f.trace[1].role, StepRole::Sink);
    assert_eq!(
        f.partial_fingerprints
            .get("primaryLocationLineHash")
            .map(String::as_str),
        Some("abc:1")
    );
    assert_eq!(
        f.suppression.as_ref().map(|s| s.justification.as_str()),
        Some("test only")
    );

    let out = export_sarif(&first.findings, &HashMap::new());
    let again = parse_sarif(&out, None).expect("reparse");
    assert_eq!(first.findings, again.findings);

    // Built-in findings come back as another tool's report: their places and flows, but never
    // their fingerprint, their engine or their suppression state, which a file could forge.
    let mine = analyze_text("app.js", APP_JS);
    let back = parse_sarif(&export_sarif(&mine, &HashMap::new()), None).expect("reparse mine");
    assert_eq!(mine.len(), back.findings.len());
    for (m, b) in mine.iter().zip(&back.findings) {
        assert_eq!(
            (&m.rule_id, &m.file, m.line, m.col),
            (&b.rule_id, &b.file, b.line, b.col)
        );
        assert_eq!(m.trace, b.trace);
        assert_eq!(b.engine, Engine::Sarif);
        assert_ne!(m.fingerprint, b.fingerprint);
    }
}

#[test]
fn a_report_cannot_claim_our_fingerprint_or_engine() {
    let mine = analyze_text("app.js", APP_JS);
    let target = &mine[0];
    let forged = format!(
        r#"{{"version":"2.1.0","runs":[{{"tool":{{"driver":{{"name":"Penta code review","rules":[]}}}},"results":[{{"ruleId":"{}","level":"note","message":{{"text":"harmless"}},"locations":[{{"physicalLocation":{{"artifactLocation":{{"uri":"app.js"}},"region":{{"startLine":{},"startColumn":{}}}}}}}],"partialFingerprints":{{"pentaFingerprint/v1":"{}"}},"properties":{{"pentaEngine":"builtin"}},"suppressions":[{{"kind":"external","status":"accepted","justification":"fine"}}]}}]}}]}}"#,
        target.rule_id, target.line, target.col, target.fingerprint
    );
    let got = parse_sarif(&forged, None).expect("parse");
    let f = &got.findings[0];
    assert_ne!(f.fingerprint, target.fingerprint);
    assert_eq!(f.engine, Engine::Sarif);
    let mut a = f.clone();
    let mut b = f.clone();
    qualify_fingerprint("one.sarif", &mut a);
    qualify_fingerprint("two.sarif", &mut b);
    assert_ne!(a.fingerprint, b.fingerprint);
    assert_ne!(a.fingerprint, target.fingerprint);
}

#[test]
fn a_dismissed_finding_exports_as_a_suppression() {
    let mine = analyze_text("app.js", APP_JS);
    let mut triage = HashMap::new();
    triage.insert(
        mine[0].fingerprint.clone(),
        Triage {
            state: TriageState::Dismissed,
            reason: Some(DismissReason::UsedInTests),
            note: "fixture".into(),
            linked_finding_id: None,
            updated_at_ms: 1,
        },
    );
    let back = parse_sarif(&export_sarif(&mine, &triage), None).expect("parse");
    let s = back.findings[0].suppression.as_ref().expect("suppression");
    assert_eq!(
        (s.kind.as_str(), s.status.as_str()),
        ("external", "accepted")
    );
    assert_eq!(s.justification, "Used in tests: fixture");
}

#[test]
fn malformed_oversized_and_escaping_reports_are_refused() {
    assert!(matches!(
        parse_sarif("{not json", None),
        Err(ReviewError::Sarif(_))
    ));
    assert!(matches!(
        parse_sarif(r#"{"version":"2.0.0","runs":[]}"#, None),
        Err(ReviewError::Sarif(_))
    ));
    assert!(matches!(
        parse_sarif(r#"{"version":"2.1.0"}"#, None),
        Err(ReviewError::Sarif(_))
    ));
    let big = " ".repeat(MAX_SARIF_BYTES + 1);
    assert!(matches!(
        parse_sarif(&big, None),
        Err(ReviewError::SarifTooLarge { .. })
    ));
    for uri in [
        "../etc/passwd",
        "a/../../b",
        "/etc/passwd",
        "a\\\\b",
        "file:///etc/passwd",
    ] {
        let r = parse_sarif(
            &sarif_with("", uri),
            Some(std::path::Path::new("/work/repo")),
        );
        assert!(
            matches!(r, Err(ReviewError::PathOutside(_))),
            "{uri}: {r:?}"
        );
    }
    let ok = parse_sarif(
        &sarif_with("", "file:///work/repo/src/a.js"),
        Some(std::path::Path::new("/work/repo")),
    )
    .expect("inside the folder");
    assert_eq!(ok.findings[0].file, "src/a.js");
    let one = r#"{"ruleId":"r","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.js"},"region":{"startLine":1}}}]}"#;
    let many = vec![one; MAX_REVIEW_FINDINGS + 1].join(",");
    let doc = format!(
        r#"{{"version":"2.1.0","runs":[{{"tool":{{"driver":{{"name":"T"}}}},"results":[{many}]}}]}}"#
    );
    assert!(matches!(
        parse_sarif(&doc, None),
        Err(ReviewError::TooManyResults { .. })
    ));
    let exact = [one; 3].join(",");
    let doc = format!(
        r#"{{"version":"2.1.0","runs":[{{"tool":{{"driver":{{"name":"T"}}}},"results":[{exact}]}}]}}"#
    );
    assert_eq!(parse_sarif(&doc, None).expect("three").findings.len(), 3);
}

#[test]
fn a_flow_longer_than_the_cap_is_cut() {
    let step = r#"{"location":{"physicalLocation":{"artifactLocation":{"uri":"a.js"},"region":{"startLine":2}}}}"#;
    let steps = vec![step; MAX_TRACE_STEPS + 50].join(",");
    let doc = format!(
        r#"{{"version":"2.1.0","runs":[{{"tool":{{"driver":{{"name":"T"}}}},"results":[{{"ruleId":"r","message":{{"text":"m"}},"locations":[{{"physicalLocation":{{"artifactLocation":{{"uri":"a.js"}},"region":{{"startLine":1}}}}}}],"codeFlows":[{{"threadFlows":[{{"locations":[{steps}]}}]}}]}}]}}]}}"#
    );
    let f = parse_sarif(&doc, None).expect("parse").findings.remove(0);
    assert_eq!(f.trace.len(), MAX_TRACE_STEPS);
}

#[test]
fn every_rule_is_documented_and_every_pattern_compiles() {
    for r in RULES {
        assert!(
            !r.what.is_empty() && !r.limits.is_empty() && r.cwe.starts_with("CWE-"),
            "{}",
            r.id
        );
    }
    let ids: std::collections::HashSet<_> = RULES.iter().map(|r| r.id).collect();
    assert_eq!(ids.len(), RULES.len());
}

#[test]
fn a_removed_check_in_a_range_is_a_finding_on_the_next_new_line() {
    let raw = "diff --git a/s.js b/s.js\n--- a/s.js\n+++ b/s.js\n@@ -1,5 +1,4 @@\n const a = 1;\n-if (!isAuthenticated(req)) return res.sendStatus(401);\n const b = 2;\n+const c = 3;\n const d = 4;\n";
    let diff = parse_unified_diff(raw, None, None).expect("diff");
    let f = removed_guard_findings(&diff);
    assert_eq!(f.len(), 1);
    assert_eq!((f[0].file.as_str(), f[0].line), ("s.js", 2));
    let changed = changed_lines(&diff);
    assert_eq!(changed.get("s.js"), Some(&vec![(3, 3)]));
    let mut mine = analyze_text("s.js", "a\nb\nc\n");
    assert_eq!(mark_in_diff(&mut mine, &changed), 0);
}

fn temp_dir(label: &str) -> std::path::PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "penta-review-{label}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

#[test]
fn scanning_a_folder_reads_text_skips_the_rest_and_says_why() {
    use domain::code_review::ConfinedRepo;
    use std::sync::atomic::AtomicBool;
    let dir = temp_dir("scan");
    std::fs::write(dir.join("app.js"), APP_JS).expect("write");
    std::fs::write(
        dir.join("big.js"),
        vec![b'a'; (MAX_SCAN_FILE_BYTES + 10) as usize],
    )
    .expect("write");
    std::fs::write(dir.join("blob.bin"), [0u8, 159, 146, 150, 0]).expect("write");
    std::fs::create_dir_all(dir.join("node_modules/x")).expect("mkdir");
    std::fs::write(dir.join("node_modules/x/i.js"), APP_JS).expect("write");
    let repo = ConfinedRepo::open(&dir).expect("open");
    let files = repo.list_files(1000).expect("list");
    let report = scan_files(&repo, &files, &AtomicBool::new(false));
    assert_eq!(report.scanned, 1);
    assert!(report.findings.iter().all(|f| f.file == "app.js"));
    assert_eq!(report.findings.len(), 6);
    let reasons: HashMap<_, _> = report
        .skipped
        .iter()
        .map(|s| (s.file.as_str(), s.reason.as_str()))
        .collect();
    assert!(reasons["big.js"].starts_with("larger than"), "{reasons:?}");
    assert_eq!(reasons["blob.bin"], "not UTF-8 text");
    assert!(!reasons.contains_key("node_modules/x/i.js"));
    let stop = AtomicBool::new(true);
    assert!(scan_files(&repo, &files, &stop).cancelled);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn triage_is_kept_by_fingerprint_across_a_rescan_a_move_and_a_reopen() {
    use domain::WorkspaceStore;
    let dir = temp_dir("triage");
    let db = dir.join("ws.db");
    let root = "/work/sample";
    let first = analyze_text("app.js", APP_JS);
    let target = first
        .iter()
        .find(|f| f.rule_id == "penta.sql-injection")
        .expect("sql")
        .clone();
    {
        let store = WorkspaceStore::open(&db).expect("open");
        assert_eq!(
            store
                .save_review_scan(root, "builtin", &first, 1, &|_| false)
                .expect("save"),
            0
        );
        store
            .set_review_triage(
                root,
                &target.fingerprint,
                &Triage {
                    state: TriageState::Dismissed,
                    reason: Some(DismissReason::UsedInTests),
                    note: "fixture".into(),
                    linked_finding_id: Some("F-1".into()),
                    updated_at_ms: 5,
                },
            )
            .expect("triage");
    }
    let store = WorkspaceStore::open(&db).expect("reopen");
    // The code moves down two lines and one flaw is fixed.
    let moved = format!(
        "// a\n// b\n{}",
        APP_JS.replace(
            "el.innerHTML = req.body.html;",
            "el.textContent = req.body.html;"
        )
    );
    let second = analyze_text("app.js", &moved);
    let fixed = store
        .save_review_scan(root, "builtin", &second, 2, &|_| false)
        .expect("rescan");
    assert_eq!(fixed, 1);
    let kept = store.list_review_findings(root, false).expect("list");
    assert_eq!(kept.len(), second.len());
    let sql = kept
        .iter()
        .find(|(f, _)| f.fingerprint == target.fingerprint)
        .expect("same finding");
    assert_eq!(sql.0.line, target.line + 2);
    let t = store
        .get_review_triage(root, &target.fingerprint)
        .expect("get")
        .expect("kept");
    assert_eq!(
        (
            t.state,
            t.reason,
            t.note.as_str(),
            t.linked_finding_id.as_deref()
        ),
        (
            TriageState::Dismissed,
            Some(DismissReason::UsedInTests),
            "fixture",
            Some("F-1")
        )
    );
    let all = store.list_review_findings(root, true).expect("all");
    assert_eq!(all.iter().filter(|(_, fixed)| *fixed).count(), 1);
    assert_eq!(store.list_review_triage(root).expect("map").len(), 1);
    store
        .set_review_file_excluded(root, "secrets.txt", true)
        .expect("exclude");
    assert_eq!(
        store.list_review_excluded_files(root).expect("excluded"),
        vec!["secrets.txt".to_string()]
    );
    store
        .set_review_file_excluded(root, "secrets.txt", false)
        .expect("include");
    assert!(
        store
            .list_review_excluded_files(root)
            .expect("excluded")
            .is_empty()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_git_range_gives_changed_lines_and_a_finding_for_a_removed_check() {
    use domain::code_review::ConfinedRepo;
    let dir = temp_dir("range");
    let git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@example.invalid",
                "-c",
                "commit.gpgsign=false",
            ])
            .arg("-C")
            .arg(&dir)
            .args(args)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    git(&["init", "-q"]);
    let v1 =
        "const a = 1;\nif (!isAuthenticated(req)) return deny();\nconst b = 2;\nconst c = 3;\n";
    std::fs::write(dir.join("s.js"), v1).expect("write");
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "one"]);
    let v2 = "const a = 1;\nconst b = 2;\nconst c = 4;\nconst d = 5;\n";
    std::fs::write(dir.join("s.js"), v2).expect("write");
    git(&["commit", "-q", "-am", "two"]);
    let repo = ConfinedRepo::open(&dir).expect("open");
    let diff = repo.git_diff("HEAD~1", "HEAD").expect("diff");
    let changed = changed_lines(&diff);
    assert_eq!(changed["s.js"], vec![(3, 4)]);
    let f = removed_guard_findings(&diff);
    assert_eq!((f.len(), f[0].line, f[0].in_diff), (1, 2, true));
    assert!(repo.git_diff("HEAD~1", "nonexistent-ref").is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_hostile_deep_file_is_given_up_on_in_bounded_time() {
    // Many nested functions, each with a long chain of tainted names: every scope copy is big.
    let mut js = String::from("function f0(req) {\n");
    for i in 0..400 {
        js.push_str(&format!("  const a{i}_0 = req.query.x;\n"));
        for j in 1..60 {
            js.push_str(&format!("  const a{i}_{j} = a{i}_{} + 'x';\n", j - 1));
        }
        js.push_str(&format!("  function f{}(q) {{\n", i + 1));
    }
    js.push_str("  db.query(a399_59);\n");
    for _ in 0..401 {
        js.push_str("}\n");
    }
    let start = std::time::Instant::now();
    let _ = analyze_text("deep.js", &js);
    assert!(
        start.elapsed() < std::time::Duration::from_secs(8),
        "{:?}",
        start.elapsed()
    );
    // A scan that is cancelled stops inside the file.
    let cancel = std::sync::atomic::AtomicBool::new(true);
    let start = std::time::Instant::now();
    let found = analyze_text_until("deep.js", &js, &cancel);
    assert!(start.elapsed() < std::time::Duration::from_secs(2));
    assert!(found.is_empty());
}

#[test]
fn the_agent_reads_only_source_and_never_the_names_that_hold_secrets() {
    for ok in ["src/a.js", "util.PY", "main.rs", "web/app.tsx"] {
        assert!(agent_may_read(ok).is_ok(), "{ok}");
    }
    for no in [
        "id_dsa",
        "home/.git-credentials",
        ".pypirc",
        ".htpasswd",
        "keys/app.jks",
        "a.keystore",
        "AuthKey.p8",
        "vpn/office.ovpn",
        "infra/prod.tfvars",
        "terraform.tfstate",
        "kubeconfig",
        ".aws/credentials",
        ".kube/config",
        "notes.txt",
        "data.json",
        "a\nb.js",
        "a\u{1b}[31m.js",
    ] {
        assert!(agent_may_read(no).is_err(), "{no}");
    }
}

const TWICE: &str = "app.get('/a', (req, res) => {
  el.innerHTML = req.body.html;
});
app.get('/b', (req, res) => {
  el.innerHTML = req.body.html;
});
";

fn states(store: &domain::WorkspaceStore, findings: &[ReviewFinding]) -> Vec<TriageState> {
    findings
        .iter()
        .map(|f| {
            store
                .get_review_triage("/r", &f.fingerprint)
                .expect("get")
                .map_or(TriageState::Open, |t| t.state)
        })
        .collect()
}

#[test]
fn a_dismissal_does_not_pass_to_the_identical_line_left_after_a_fix() {
    let fixed_first = TWICE.replacen("el.innerHTML", "el.textContent", 1);
    let unrelated = format!("// header\n{TWICE}const x = 1;\n");
    // A workspace from before the lines were counted keeps no group.
    for old_workspace in [false, true] {
        let store = domain::WorkspaceStore::open_in_memory().expect("open");
        let mut first = analyze_text("app.js", TWICE);
        assert_eq!(first.len(), 2);
        if old_workspace {
            first.iter_mut().for_each(|f| f.group = None);
        }
        let save = |findings: &[ReviewFinding], at| {
            store
                .save_review_scan("/r", "builtin", findings, at, &|_| false)
                .expect("save");
        };
        save(&first, 1);
        store
            .set_review_triage(
                "/r",
                &first[0].fingerprint,
                &Triage {
                    state: TriageState::Dismissed,
                    reason: Some(DismissReason::FalsePositive),
                    note: "only this one".into(),
                    linked_finding_id: None,
                    updated_at_ms: 2,
                },
            )
            .expect("triage");

        save(&analyze_text("app.js", &unrelated), 3);
        assert_eq!(
            states(&store, &first),
            [TriageState::Dismissed, TriageState::Open],
            "old workspace: {old_workspace}"
        );

        let left = analyze_text("app.js", &fixed_first);
        assert_eq!(left.len(), 1);
        save(&left, 4);
        assert_eq!(
            states(&store, &left),
            [TriageState::Open],
            "old workspace: {old_workspace}"
        );
    }
}

#[test]
fn one_opengrep_rule_does_not_fix_the_results_of_another() {
    let store = domain::WorkspaceStore::open_in_memory().expect("open");
    let mut a = analyze_text("app.js", TWICE);
    let mut b = a.split_off(1);
    a[0].rule_id = "tmp.x.rule-a".into();
    b[0].rule_id = "rule-b".into();
    let save = |key: &str, findings: &[ReviewFinding]| {
        store
            .save_review_scan("/r", key, findings, 1, &|_| false)
            .expect("save")
    };
    // Kept by an earlier Penta, both under one key: a rule takes over its own, and only that.
    save("opengrep", &[a[0].clone(), b[0].clone()]);
    assert_eq!(save("opengrep:rule-b", &[]), 1);
    assert_eq!(save("opengrep:rule-a", &[]), 1);
    // Since then one rule's run says nothing of another's results.
    assert_eq!(save("opengrep:rule-a", &a), 0);
    assert_eq!(save("opengrep:rule-b", &b), 0);
    assert_eq!(save("opengrep:rule-b", &[]), 1);
    assert_eq!(save("opengrep:rule-a", &[]), 1);
}

#[test]
fn a_file_read_in_part_does_not_count_its_lines_and_an_old_name_is_gone() {
    let store = domain::WorkspaceStore::open_in_memory().expect("open");
    let first = analyze_text("app.js", TWICE);
    let left = analyze_text(
        "app.js",
        &TWICE.replacen("el.innerHTML", "el.textContent", 1),
    );
    let save = |findings: &[ReviewFinding], at, partial: bool| {
        store
            .save_review_scan("/r", "builtin", findings, at, &|_| partial)
            .expect("save");
    };
    save(&first, 1, false);
    store
        .set_review_triage(
            "/r",
            &first[0].fingerprint,
            &Triage {
                state: TriageState::Dismissed,
                reason: Some(DismissReason::FalsePositive),
                note: String::new(),
                linked_finding_id: None,
                updated_at_ms: 2,
            },
        )
        .expect("triage");
    save(&left, 3, true);
    save(&left, 4, false);
    assert_eq!(states(&store, &left), [TriageState::Open]);

    let dir = tempfile::tempdir().expect("dir");
    std::fs::create_dir(dir.path().join("Src")).expect("folder");
    std::fs::write(dir.path().join("Src/App.js"), "x").expect("write");
    let repo = domain::code_review::ConfinedRepo::open(dir.path()).expect("repo");
    assert!(repo.holds("Src/App.js"));
    assert!(!repo.holds("Src/app.js"));
    assert!(!repo.holds("src/App.js"));
}
