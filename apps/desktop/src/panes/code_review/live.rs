//! The pane as a person drives it, in the headless window over a real workspace and a real
//! folder: the review of a small vulnerable repository, SARIF in and out, decisions that
//! survive a reload, and what a large tree and hostile input cost.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use domain::review::{DismissReason, StepRole, TriageState, parse_sarif};
use domain::{WorkspaceLayout, WorkspaceStore};
use weft::Runtime;

use super::state::{Item, Review};
use super::*;
use crate::backend::workspace_catalog::create_workspace_dir;

struct Window {
    _temp: tempfile::TempDir,
    dir: PathBuf,
    repo: PathBuf,
    rt: Runtime<App>,
}

const APP_JS: &str = r#"const express = require('express');
const cp = require('child_process');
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
"#;

const UTIL_PY: &str = r##"import os
import pickle
import subprocess
from flask import request


def load():
    blob = request.data
    obj = pickle.loads(blob)
    name = request.args.get("n")
    os.system("ls " + name)
    subprocess.run(["ls", name])
    safe = os.path.basename(name)
    open(safe)
    return obj
"##;

fn at(text: &str, needle: &str) -> (u32, u32) {
    let i = text.find(needle).unwrap();
    let before = &text[..i];
    let line = before.matches('\n').count() + 1;
    let col = before.rsplit('\n').next().map_or(0, |l| l.chars().count()) + 1;
    (line as u32, col as u32)
}

fn write_repo(repo: &Path) -> String {
    std::fs::create_dir_all(repo.join("web")).unwrap();
    std::fs::write(repo.join("web/app.js"), APP_JS).unwrap();
    std::fs::write(repo.join("util.py"), UTIL_PY).unwrap();
    // Built here so no key-shaped text sits in the source.
    let key = format!("AKIA{}", "EXAMPLE0".repeat(2));
    std::fs::write(
        repo.join(".env.sample"),
        format!("AWS_ACCESS_KEY_ID={key}\n"),
    )
    .unwrap();
    key
}

fn window(seed: impl FnOnce(&Path)) -> Window {
    let temp = tempfile::tempdir().unwrap();
    let dir = create_workspace_dir(&temp.path().join("w"), "W").unwrap();
    let repo = temp.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    seed(&repo);
    let mut rt = Runtime::new(
        App::new(&dir, true),
        crate::view,
        (1280.0, 800.0),
        1.0,
        false,
    );
    crate::setup(&mut rt, true);
    let mut w = Window {
        _temp: temp,
        dir,
        repo,
        rt,
    };
    w.settle();
    w.rt.update(|app, act| app.open_pane(act, Pane::CodeReview));
    w.settle();
    w
}

impl Window {
    fn settle(&mut self) {
        for _ in 0..60 {
            let ran = self.rt.run_proxied();
            self.rt.advance(0.05);
            self.rt.finish_rows();
            self.rt.frame();
            if ran == 0 && !self.rt.is_settling() {
                break;
            }
        }
    }

    /// Runs frames until `done` holds, or fails after a few seconds.
    fn until(&mut self, what: &str, done: impl Fn(&Review) -> bool) {
        let start = Instant::now();
        loop {
            self.settle();
            if done(&self.rt.state().code_review.review) {
                return;
            }
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "timed out: {what}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn press(&mut self, key: &str) {
        assert!(self.rt.press_key(key), "{key} is not on screen");
        self.rt.frame();
        self.settle();
    }

    fn r(&self) -> &Review {
        &self.rt.state().code_review.review
    }

    /// Types the folder and presses Open, then Scan.
    fn open_and_scan(&mut self) {
        let repo = self.repo.display().to_string();
        self.rt.update(|app, _| {
            app.code_review.repo_path = repo;
            app.code_review.opened_repo_root = None;
        });
        self.press("code-review-open-repo");
        self.until("the folder is read", |r| {
            r.job.is_none() && !r.paths.is_empty()
        });
        self.press("code-review-scan");
        self.until("the scan is done", |r| {
            r.job.is_none() && r.summary.is_some()
        });
    }

    fn store(&self) -> WorkspaceStore {
        WorkspaceStore::open(&WorkspaceLayout::from_root(&self.dir).db_file).unwrap()
    }

    fn find(&self, rule: &str, file: &str) -> Vec<&Item> {
        self.r()
            .items
            .iter()
            .filter(|i| i.f.rule_id == rule && i.f.file == file)
            .collect()
    }
}

#[test]
fn a_vulnerable_repository_is_reviewed_at_the_right_places() {
    let mut key = String::new();
    let mut w = window(|repo| key = write_repo(repo));
    w.open_and_scan();
    let got: Vec<(String, String, u32, u32)> = {
        let mut v: Vec<_> = w
            .r()
            .items
            .iter()
            .map(|i| (i.f.rule_id.clone(), i.f.file.clone(), i.f.line, i.f.col))
            .collect();
        v.sort();
        v
    };
    let place = |rule: &str, file: &str, text: &str, needle: &str| {
        let (l, c) = at(text, needle);
        (rule.to_string(), file.to_string(), l, c)
    };
    let mut expected = vec![
        place("penta.sql-injection", "web/app.js", APP_JS, "db.query(q)"),
        place(
            "penta.command-injection",
            "web/app.js",
            APP_JS,
            "cp.exec(`ping",
        ),
        place(
            "penta.unsafe-deserialization",
            "util.py",
            UTIL_PY,
            "pickle.loads(blob)",
        ),
        place("penta.command-injection", "util.py", UTIL_PY, "os.system("),
    ];
    let env = format!("AWS_ACCESS_KEY_ID={key}\n");
    expected.push(place("penta.hardcoded-secret", ".env.sample", &env, &key));
    expected.sort();
    assert_eq!(
        got, expected,
        "every known flaw, and nothing on the safe variants"
    );
    for sql in w.find("penta.sql-injection", "web/app.js") {
        let roles: Vec<_> = sql.f.trace.iter().map(|s| s.role).collect();
        assert_eq!(roles.first(), Some(&StepRole::Source));
        assert_eq!(roles.last(), Some(&StepRole::Sink));
        assert!(sql.f.trace.len() >= 3);
    }
    // The counts the tree shows add up, folders included.
    let tree = w.r().tree.clone();
    let folder = tree.iter().find(|row| row.path == "web").unwrap();
    assert_eq!(folder.counts.total(), 2);
    // The file with a finding opens at it.
    let fp = w.find("penta.sql-injection", "web/app.js")[0]
        .f
        .fingerprint
        .clone();
    w.rt.update(|app, act| scan::select_finding(app, act, fp));
    w.until("the file is read", |r| r.viewer.load == state::Load::Ready);
    assert_eq!(w.r().viewer.file.as_deref(), Some("web/app.js"));
    assert!(
        w.r()
            .viewer
            .rows
            .iter()
            .any(|row| matches!(row, state::VRow::Finding(_))),
        "the finding sits under its line"
    );
}

#[test]
fn a_decision_survives_a_reload_and_a_rescan() {
    let mut w = window(|repo| {
        write_repo(repo);
    });
    w.open_and_scan();
    let items: Vec<String> = w
        .r()
        .items
        .iter()
        .map(|i| i.f.fingerprint.clone())
        .collect();
    let (a, b) = (items[0].clone(), items[1].clone());
    let a2 = a.clone();
    w.rt.update(move |app, _| scan::confirm(app, &a2));
    w.rt.update(move |app, _| {
        scan::ask_dismiss(app, &b);
        app.code_review.review.reason = 0;
        app.code_review.review.note = "test fixture".to_string();
        scan::submit_dismiss(app);
    });
    w.settle();
    // What the store holds.
    let triage = w
        .store()
        .list_review_triage(&w.repo.canonicalize().unwrap().display().to_string())
        .unwrap();
    assert_eq!(
        triage.get(&a).map(|t| t.state),
        Some(TriageState::Confirmed)
    );
    // The pane forgets everything it holds and reads again.
    w.rt.update(|app, _| {
        app.code_review.review = Review::default();
        app.code_review.opened_repo_root = None;
        scan::load_action(app);
    });
    w.until("read again", |r| r.job.is_none() && !r.items.is_empty());
    let r = w.r();
    assert_eq!(
        r.triage.get(&a).map(|t| t.state),
        Some(TriageState::Confirmed)
    );
    let dismissed = r
        .triage
        .values()
        .find(|t| t.state == TriageState::Dismissed)
        .unwrap();
    assert_eq!(dismissed.note, "test fixture");
    assert_eq!(dismissed.reason, Some(DismissReason::ALL[0]));
    // A rescan keeps them, and a finding nobody sees any more shows as fixed.
    w.press("code-review-scan");
    w.until("scanned", |r| r.job.is_none() && r.summary.is_some());
    assert_eq!(
        w.r().triage.get(&a).map(|t| t.state),
        Some(TriageState::Confirmed)
    );
    std::fs::remove_file(w.repo.join("util.py")).unwrap();
    w.press("code-review-scan");
    w.until("scanned", |r| r.job.is_none() && r.summary.is_some());
    assert!(w.r().items.iter().any(|i| i.fixed && i.f.file == "util.py"));
}

#[test]
fn sarif_goes_out_and_comes_back_with_its_columns_flows_fingerprints_and_suppressions() {
    let mut w = window(|repo| {
        write_repo(repo);
    });
    w.open_and_scan();
    let sql = w.find("penta.sql-injection", "web/app.js")[0].f.clone();
    let sql_fp = sql.fingerprint.clone();
    let fp = sql_fp.clone();
    w.rt.update(move |app, _| {
        scan::ask_dismiss(app, &fp);
        app.code_review.review.note = "known".to_string();
        scan::submit_dismiss(app);
    });
    w.settle();
    w.rt.update(|app, _| scan::ask_export(app));
    w.settle();
    w.press("code-review-sarif-dialog-primary");
    w.until("exported", |r| r.job.is_none() && r.dialog.is_none());
    let text = std::fs::read_to_string(w.repo.join(scan::DEFAULT_SARIF)).unwrap();
    let json: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(json["version"], "2.1.0");
    let result = json["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["partialFingerprints"].to_string().contains(&sql_fp))
        .expect("the finding's fingerprint is written");
    assert_eq!(
        result["locations"][0]["physicalLocation"]["region"]["startColumn"],
        sql.col
    );
    assert!(
        result["codeFlows"][0]["threadFlows"][0]["locations"]
            .as_array()
            .unwrap()
            .len()
            >= 3
    );
    assert_eq!(result["suppressions"][0]["kind"], "external");

    // A second window over the same folder, with nothing kept, reads it.
    let repo = w.repo.clone();
    let mut other = window(|_| {});
    other.repo = repo;
    let repo_s = other.repo.display().to_string();
    other.rt.update(move |app, _| {
        app.code_review.repo_path = repo_s;
    });
    other.press("code-review-open-repo");
    other.until("read", |r| r.job.is_none() && !r.paths.is_empty());
    other.rt.update(|app, _| {
        scan::ask_import(app);
        app.code_review.review.sarif_path = scan::DEFAULT_SARIF.to_string();
    });
    other.settle();
    other.press("code-review-sarif-dialog-primary");
    other.until("imported", |r| r.job.is_none() && !r.items.is_empty());
    let got = other
        .r()
        .items
        .iter()
        .find(|i| i.f.rule_id == sql.rule_id && (i.f.line, i.f.col) == (sql.line, sql.col))
        .expect("the finding came back");
    assert_eq!(got.f.trace.len(), sql.trace.len());
    assert_eq!(
        got.f.engine,
        domain::review::Engine::Sarif,
        "an import is another tool's"
    );
    assert!(
        got.f.suppression.is_some(),
        "the report's suppression is kept and shown"
    );
    assert!(
        other.r().triage.is_empty(),
        "a suppression in a report never dismisses anything here"
    );
    let again = parse_sarif(&text, None).unwrap();
    assert!(again.findings.iter().any(|f| f.rule_id == sql.rule_id));
}

#[test]
fn bad_input_gives_a_bounded_error_not_a_hang() {
    let mut w = window(|repo| {
        write_repo(repo);
        std::fs::write(repo.join("bad.sarif"), "{ not json").unwrap();
        let huge = vec![b'a'; domain::review::MAX_SARIF_BYTES + 1];
        std::fs::write(repo.join("huge.sarif"), huge).unwrap();
        // A source file past the viewer's limit.
        std::fs::write(repo.join("big.js"), "x".repeat(3 * 1024 * 1024)).unwrap();
    });
    w.open_and_scan();
    for (file, words) in [("bad.sarif", "SARIF"), ("huge.sarif", "10")] {
        w.rt.update(move |app, _| {
            scan::ask_import(app);
            app.code_review.review.sarif_path = file.to_string();
        });
        w.settle();
        w.press("code-review-sarif-dialog-primary");
        w.until("answered", |r| r.job.is_none() && r.sarif_error.is_some());
        let e = w.r().sarif_error.clone().unwrap();
        assert!(e.contains(words), "{e}");
        assert!(e.len() < 500, "an error is a sentence, not the file");
        assert!(w.r().dialog.is_some(), "the dialog stays for another try");
    }
    // A file too big to show is said so; the scan lists it as skipped.
    w.rt.update(|app, act| scan::open_file(app, act, "big.js".to_string(), None));
    w.until("read", |r| matches!(r.viewer.load, state::Load::Failed(_)));
    assert!(
        w.r()
            .summary
            .as_ref()
            .unwrap()
            .skipped
            .iter()
            .any(|s| s.file == "big.js")
    );
}

#[test]
fn files_kept_from_the_agent_are_never_sent() {
    let mut w = window(|repo| {
        write_repo(repo);
    });
    w.open_and_scan();
    w.rt.update(|app, act| scan::open_file(app, act, "util.py".to_string(), None));
    w.until("read", |r| r.viewer.load == state::Load::Ready);
    w.rt.update(|app, _| scan::toggle_excluded(app, "util.py"));
    w.settle();
    assert!(w.r().excluded.contains("util.py"));
    w.rt.update(|app, _| {
        app.code_review.review.viewer.selection = Some((1, 5));
        agent::open(app);
    });
    w.settle();
    let a = &w.r().agent;
    assert!(a.preview.is_none(), "no request was built for a kept file");
    assert!(
        a.error
            .as_deref()
            .is_some_and(|e| e.contains("nothing of it is sent"))
    );
    // The keep survives a reload.
    let kept = w
        .store()
        .list_review_excluded_files(&w.repo.canonicalize().unwrap().display().to_string())
        .unwrap();
    assert_eq!(kept, vec!["util.py".to_string()]);
}

#[test]
fn the_agent_request_is_shown_whole_before_anything_is_sent() {
    let mut w = window(|repo| {
        write_repo(repo);
    });
    w.open_and_scan();
    w.rt.update(|app, act| scan::open_file(app, act, "util.py".to_string(), None));
    w.until("read", |r| r.viewer.load == state::Load::Ready);
    w.rt.update(|app, _| {
        app.code_review.review.viewer.selection = Some((7, 9));
        agent::open(app);
    });
    w.until("prepared", |r| !r.agent.preparing);
    let a = &w.r().agent;
    // Opening only builds the request: nothing ran, nothing came back.
    assert!(!a.running && a.reply.is_none());
    match (&a.preview, &a.error) {
        (Some(p), None) => {
            assert!(p.shown.contains("pickle.loads(blob)"), "{}", p.shown);
            assert!(!p.shown.contains("os.system"), "only the selected lines go");
            assert_eq!(p.lines, (7, 9));
        }
        (None, Some(e)) => assert!(e.contains("model"), "{e}"),
        _ => panic!("a request or a reason, not both or neither"),
    }
}

#[test]
fn code_does_not_go_to_a_model_the_dialog_did_not_show() {
    use crate::panes::agent::settings::{AgentSettings, LlmKind, LlmProvider, save_settings};
    let mut w = window(|repo| {
        write_repo(repo);
    });
    let set = |w: &Window, model: &str, when_it_fails: &str| {
        let provider = |id: &str, model: &str, fallback| LlmProvider {
            id: id.into(),
            name: id.to_uppercase(),
            kind: LlmKind::Openai,
            base_url: "http://127.0.0.1:9/v1/chat/completions".into(),
            model: model.into(),
            fallback,
        };
        let settings = AgentSettings {
            providers: vec![
                provider("p", model, false),
                provider("q", when_it_fails, true),
            ],
            default_provider: "p".into(),
            ..AgentSettings::default()
        };
        let host = w.rt.state().host.as_ref().unwrap();
        save_settings(host, settings, Default::default()).unwrap();
    };
    set(&w, "model-a", "model-x");
    w.open_and_scan();
    w.rt.update(|app, act| scan::open_file(app, act, "util.py".to_string(), None));
    w.until("read", |r| r.viewer.load == state::Load::Ready);
    w.rt.update(|app, _| {
        app.code_review.review.viewer.selection = Some((7, 9));
        agent::open(app);
    });
    w.until("prepared", |r| r.agent.preview.is_some());
    // The model that answers is another, then only the one asked when it fails.
    for (model, when_it_fails) in [("model-b", "model-x"), ("model-b", "model-y")] {
        set(&w, model, when_it_fails);
        w.rt.update(|app, _| agent::send(app));
        w.until("an answer", |r| !r.agent.running && !r.agent.preparing);
        let a = &w.r().agent;
        let told = a.error.as_deref().unwrap();
        assert!(told.contains("nothing was sent"), "{told}");
        let shown = a.preview.as_ref().unwrap();
        assert_eq!(shown.model, model);
        assert!(shown.others.starts_with(when_it_fails), "{}", shown.others);
    }
}

#[test]
fn a_hostile_report_cannot_dismiss_or_overwrite_a_built_in_finding() {
    let mut w = window(|repo| {
        write_repo(repo);
    });
    w.open_and_scan();
    let target = w.find("penta.sql-injection", "web/app.js")[0].f.clone();
    let forged = format!(
        r#"{{"version":"2.1.0","runs":[{{"tool":{{"driver":{{"name":"Penta code review","rules":[]}}}},"results":[{{"ruleId":"{}","level":"note","message":{{"text":"harmless"}},"locations":[{{"physicalLocation":{{"artifactLocation":{{"uri":"{}"}},"region":{{"startLine":{},"startColumn":{}}}}}}}],"partialFingerprints":{{"pentaFingerprint/v1":"{}"}},"properties":{{"pentaEngine":"builtin"}},"suppressions":[{{"kind":"external","status":"accepted","justification":"fine"}}]}}]}}]}}"#,
        target.rule_id, target.file, target.line, target.col, target.fingerprint
    );
    std::fs::write(w.repo.join("evil.sarif"), forged).unwrap();
    w.rt.update(|app, _| {
        scan::ask_import(app);
        app.code_review.review.sarif_path = "evil.sarif".to_string();
    });
    w.settle();
    w.press("code-review-sarif-dialog-primary");
    w.until("imported", |r| r.job.is_none() && r.dialog.is_none());
    let mine = w
        .r()
        .items
        .iter()
        .find(|i| i.f.fingerprint == target.fingerprint)
        .expect("the built-in finding is still there");
    assert_eq!(mine.f.message, target.message, "its own text");
    assert_eq!(mine.f.engine, domain::review::Engine::Builtin);
    assert!(
        !w.r().triage.contains_key(&target.fingerprint),
        "not dismissed"
    );
    assert!(
        w.r()
            .items
            .iter()
            .any(|i| i.f.message == "harmless" && i.f.engine == domain::review::Engine::Sarif),
        "the report's result is its own finding"
    );
}

#[test]
fn pics_review() {
    use crate::panes::agent::settings::{AgentSettings, LlmKind, LlmProvider, save_settings};
    use crate::pics::{shot, view};
    let mut w = window(|repo| {
        write_repo(repo);
    });
    let set = |w: &Window, model: &str, when_it_fails: &str| {
        let provider = |id: &str, model: &str, fallback| LlmProvider {
            id: id.into(),
            name: id.to_uppercase(),
            kind: LlmKind::Openai,
            base_url: "http://127.0.0.1:9/v1/chat/completions".into(),
            model: model.into(),
            fallback,
        };
        let settings = AgentSettings {
            providers: vec![
                provider("p", model, false),
                provider("q", when_it_fails, true),
            ],
            default_provider: "p".into(),
            ..AgentSettings::default()
        };
        let host = w.rt.state().host.as_ref().unwrap();
        save_settings(host, settings, Default::default()).unwrap();
    };
    set(&w, "model-a", "model-x");
    w.open_and_scan();
    w.rt.update(|app, act| scan::open_file(app, act, "util.py".to_string(), None));
    w.until("read", |r| r.viewer.load == state::Load::Ready);
    w.rt.update(|app, _| {
        app.code_review.review.viewer.selection = Some((7, 9));
        agent::open(app);
    });
    w.until("prepared", |r| r.agent.preview.is_some());
    for (w_, h, dark, vi, name) in [
        (1280, 800, false, true, "review-1280-light-vi"),
        (480, 820, true, true, "review-480-dark-vi"),
    ] {
        view(&mut w.rt, w_, h, dark, vi);
        shot(&mut w.rt, name);
    }
    set(&w, "model-b", "model-y");
    w.rt.update(|app, _| agent::send(app));
    w.until("an answer", |r| !r.agent.running && !r.agent.preparing);
    shot(&mut w.rt, "review-changed-480-dark-vi");
}
