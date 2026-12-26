//! Importing from the window: the file the panel chose is read off the UI thread, what was not
//! taken is shown, and Burp scope rules change nothing until confirmed.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::future::{Future, poll_fn};
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::task::Poll;
use std::time::{Duration, Instant};

use domain::{WorkspaceLayout, WorkspaceStore};
use weft::{FileChoice, PanelKind, Runtime};

use crate::App;
use crate::backend::workspace_catalog::create_workspace_dir;
use crate::panes::Pane;

struct Window {
    temp: tempfile::TempDir,
    dir: PathBuf,
    rt: Runtime<App>,
}

fn window(pane: Pane) -> Window {
    sized_window(pane, (1280.0, 800.0))
}

fn sized_window(pane: Pane, size: (f32, f32)) -> Window {
    let temp = tempfile::tempdir().unwrap();
    let dir = create_workspace_dir(&temp.path().join("w"), "W").unwrap();
    let mut rt = Runtime::new(App::new(&dir, true), crate::view, size, 1.0, false);
    crate::setup(&mut rt, true);
    let mut w = Window { temp, dir, rt };
    w.settle();
    w.rt.update(move |app, act| app.open_pane(act, pane));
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

    fn until(&mut self, what: &str, done: impl Fn(&App) -> bool) {
        let end = Instant::now() + Duration::from_secs(10);
        while !done(self.rt.state()) {
            assert!(Instant::now() < end, "timed out waiting for {what}");
            self.settle();
            std::thread::yield_now();
        }
        self.settle();
    }

    fn choose(&mut self, tag: &str, name: &str, content: &str) {
        let path = self.temp.path().join(name);
        std::fs::write(&path, content).unwrap();
        self.choose_path(tag, &path);
    }

    fn choose_path(&mut self, tag: &str, path: &Path) {
        let choice = FileChoice {
            tag: tag.into(),
            kind: PanelKind::Open,
            paths: vec![path.to_path_buf()],
        };
        self.rt
            .update(|app, act| crate::panes::on_file_choice(app, act, &choice));
    }

    fn store(&self) -> WorkspaceStore {
        WorkspaceStore::open(WorkspaceLayout::from_root(&self.dir).db_file).unwrap()
    }

    /// Whether any text on screen contains `words`.
    fn shows(&mut self, words: &str) -> bool {
        self.rt.tree().to_string().contains(words)
    }

    /// The words of the element keyed `key`.
    fn label(&mut self, key: &str) -> String {
        fn find(v: &serde_json::Value, key: &str) -> Option<String> {
            if v["key"] == key {
                return v["text"].as_str().map(str::to_string);
            }
            v["children"].as_array()?.iter().find_map(|k| find(k, key))
        }
        find(&self.rt.tree(), key).unwrap()
    }

    fn press(&mut self, key: &str) {
        assert!(self.rt.press_key(key), "{key} is not on screen");
        self.settle();
    }
}

const ENTRY: &str = r#"{"startedDateTime":"2024-01-02T03:04:05Z","request":{"method":"GET","url":"https://imported.test/x"},"response":{"status":200,"content":{"text":"hi"}}}"#;

#[test]
fn a_chosen_har_is_imported_into_history() {
    let mut w = window(Pane::History);
    w.choose(
        "history-import-history",
        "a.har",
        &format!(r#"{{"log":{{"entries":[{ENTRY}]}}}}"#),
    );
    w.until("the import", |app| !app.history.importing);
    w.until("the grid", |app| app.history.total == 1);
    assert!(w.rt.state().history.import_report.is_none());
    assert_eq!(w.store().list_traffic(10).unwrap()[0].host, "imported.test");
}

#[test]
fn a_file_is_read_off_the_thread_that_asks_for_it() {
    let w = window(Pane::History);
    let path = w.temp.path().join("a.har");
    std::fs::write(&path, format!(r#"{{"log":{{"entries":[{ENTRY}]}}}}"#)).unwrap();
    let host = w.rt.state().host.clone().unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    let report = rt.block_on(async {
        // The one blocking thread is held, so an import that leaves this thread cannot finish.
        let (release, held) = std::sync::mpsc::channel::<()>();
        let busy = tokio::task::spawn_blocking(move || held.recv());
        let mut import = pin!(host.import_traffic(path));
        let first = poll_fn(|cx| Poll::Ready(import.as_mut().poll(cx))).await;
        assert!(first.is_pending(), "read on the asking thread");
        release.send(()).unwrap();
        busy.await.unwrap().unwrap();
        import.await
    });
    assert_eq!(report.unwrap().imported, 1);
}

#[test]
fn what_an_import_did_not_take_is_listed_until_closed() {
    let mut w = window(Pane::History);
    w.choose(
        "history-import-history",
        "items.xml",
        r#"<items><item><url>https://a.test/</url></item></items>"#,
    );
    w.until("the import", |app| app.history.import_report.is_some());
    assert!(w.shows("Import finished with problems"));
    assert!(w.shows("Entry 1: missing time"));
    w.press("history-import-report-dismiss");
    assert!(!w.shows("Import finished with problems"));

    w.choose(
        "history-import-history",
        "dtd.xml",
        r#"<!DOCTYPE items [<!ENTITY x "y">]><items></items>"#,
    );
    w.until("the refusal", |app| app.history.import_report.is_some());
    assert!(w.shows("Import failed"));
    assert!(w.shows("<!DOCTYPE>"));
    assert!(w.store().list_traffic(10).unwrap().is_empty());
}

#[test]
fn a_chosen_burp_save_items_file_is_imported_into_history() {
    let mut w = window(Pane::History);
    w.choose(
        "history-import-history",
        "items.xml",
        include_str!("../../../../../../crates/domain/tests/fixtures/burp-items.xml"),
    );
    w.until("the import", |app| !app.history.importing);
    w.until("the grid", |app| app.history.total == 1);
    assert!(w.rt.state().history.import_report.is_none());
    assert_eq!(w.store().list_traffic(10).unwrap()[0].path, "/api/login");
}

const SCOPE: &str = r#"{"target":{"scope":{"advanced_mode":true,"include":[{"enabled":true,"host":"^burp\\.example$"}],"exclude":[{"enabled":true,"host":"burp\\.example","file":"^/logout"}]}}}"#;

#[test]
fn burp_scope_rules_are_added_only_after_confirmation() {
    let mut w = window(Pane::Scope);
    w.until("the scope", |app| app.target_scope.saved_rules().is_empty());
    let saved = |w: &Window| w.store().get_kv(policy::SAVED_SCOPE_KEY).unwrap();

    w.choose("scope-burp", "scope.json", SCOPE);
    w.until("the rules", |app| app.target_scope.importing_rules());
    assert!(w.shows("Add 2 rules"));
    assert_eq!(
        w.label("scope-import-rule-0"),
        r"exclude /.*(?:burp\.example).*/ path (?i)^/logout"
    );
    assert_eq!(w.label("scope-import-rule-1"), r"include /^burp\.example$/");
    assert_eq!(saved(&w), None);
    w.press("scope-import-dismiss");
    assert_eq!(saved(&w), None);
    assert!(w.rt.state().target_scope.saved_rules().is_empty());

    w.choose("scope-burp", "scope.json", SCOPE);
    w.until("the rules", |app| app.target_scope.importing_rules());
    w.press("scope-import-primary");
    w.until("the save", |app| app.target_scope.saved_rules().len() == 2);
    assert!(saved(&w).is_some_and(|raw| raw.contains("logout")));

    w.choose("scope-burp", "bad.json", "{}");
    w.settle();
    assert!(!w.rt.state().target_scope.importing_rules());
}

#[test]
fn every_imported_rule_and_note_can_be_scrolled_to_with_the_buttons_on_screen() {
    let includes: Vec<String> = (0..60)
        .map(|i| format!(r#"{{"enabled":true,"host":"^h{i}\\.example$"}}"#))
        .collect();
    let file = format!(
        r#"{{"target":{{"scope":{{"include":[{},{{"enabled":true,"host":""}}]}}}}}}"#,
        includes.join(",")
    );
    // The sizes the layout lint draws at.
    for size in [
        (480.0, 820.0),
        (680.0, 820.0),
        (900.0, 600.0),
        (1280.0, 800.0),
        (1512.0, 949.0),
    ] {
        let mut w = sized_window(Pane::Scope, size);
        w.until("the scope", |app| app.target_scope.saved_rules().is_empty());
        w.choose("scope-burp", "scope.json", &file);
        w.until("the rules", |app| app.target_scope.importing_rules());
        for key in [
            "scope-import-rule-0",
            "scope-import-rule-59",
            "scope-import-note-0",
        ] {
            w.rt.update(move |_, act| act.scroll_into_view(key));
            w.settle();
            let shown = w.rt.rect_of(key).unwrap();
            let buttons = w.rt.rect_of("scope-import-actions").unwrap();
            assert!(
                shown.y >= 0.0 && shown.y + shown.h <= buttons.y,
                "{size:?} {key}: {shown:?} against the buttons at {buttons:?}"
            );
            assert!(buttons.y + buttons.h <= size.1, "{size:?}: {buttons:?}");
        }
    }
}

#[test]
fn the_dialog_warns_for_what_a_rule_matches_and_names_its_limit() {
    let mut w = window(Pane::Scope);
    w.until("the scope", |app| app.target_scope.saved_rules().is_empty());
    for (exclude, warned) in [
        (r#""host":".*","file":"logout""#, Some("blocks every host")),
        (r#""host":"^.*$""#, Some("blocks every host")),
        (r#""host":".+","file":"^/.*""#, Some("blocks every host")),
        (r#""file":"^\\/.*""#, Some("blocks every host")),
        (r#""port":"^8080$""#, Some("blocks every host on port 8080")),
        (r#""protocol":"http""#, Some("blocks every host over http")),
        (r#""host":"^shop\\.test$""#, None),
    ] {
        let file =
            format!(r#"{{"target":{{"scope":{{"exclude":[{{"enabled":true,{exclude}}}]}}}}}}"#);
        w.choose("scope-burp", "scope.json", &file);
        w.until("the rules", |app| app.target_scope.importing_rules());
        match warned {
            Some(words) => {
                let said = w.label("scope-import-warning-0");
                assert!(said.ends_with(words), "{exclude}: {said}");
            }
            None => assert!(
                w.rt.rect_of("scope-import-warning-0").is_none(),
                "{exclude}"
            ),
        }
        w.press("scope-import-dismiss");
    }
}

#[test]
fn an_exclude_that_blocks_every_host_is_seen_without_scrolling() {
    let includes: Vec<String> = (0..60)
        .map(|i| format!(r#"{{"enabled":true,"host":"^h{i}\\.example$"}}"#))
        .collect();
    let file = format!(
        r#"{{"target":{{"scope":{{"include":[{}],"exclude":[{{"enabled":true,"host":""}}]}}}}}}"#,
        includes.join(",")
    );
    for size in [(480.0, 820.0), (900.0, 600.0), (1280.0, 800.0)] {
        let mut w = sized_window(Pane::Scope, size);
        w.until("the scope", |app| app.target_scope.saved_rules().is_empty());
        w.choose("scope-burp", "scope.json", &file);
        w.until("the rules", |app| app.target_scope.importing_rules());
        assert!(
            w.label("scope-import-warning-0")
                .contains("blocks every host")
        );
        let warning = w.rt.rect_of("scope-import-warning-0").unwrap();
        let first_rule = w.rt.rect_of("scope-import-rule-0").unwrap();
        let buttons = w.rt.rect_of("scope-import-actions").unwrap();
        assert!(
            warning.y >= 0.0 && warning.y + warning.h <= first_rule.y.min(buttons.y),
            "{size:?}: {warning:?}, first rule {first_rule:?}, buttons {buttons:?}"
        );
    }
}
