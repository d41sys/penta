//! The pane as a person drives it, in the headless window over a real workspace: what the
//! tables cost a frame, which form a save result lands on, what the queue's controls do, and
//! the confirmations. Pure logic is in `tests.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::cell::RefCell;
use std::io::Write;
use std::path::PathBuf;
use std::rc::Rc;

use domain::{
    FindingEvidenceRecord, FindingRecord, HeaderList, PassiveAlertRecord, TrafficRecord,
    TrafficScheme, TrafficState, TrafficTool, WorkspaceLayout, WorkspaceStore,
};
use weft::{KeyEvent, Mods, Runtime};

use super::tests::issue;
use super::*;
use crate::backend::workspace_catalog::create_workspace_dir;

/// A trace sink the test can read back (`Runtime::trace_frames`).
#[derive(Clone, Default)]
struct Sink(Rc<RefCell<Vec<u8>>>);

impl Write for Sink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.borrow_mut().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// What the frames written since the last call cost: how many ran the view and how many list
/// rows they built.
#[derive(Debug, Default)]
struct Cost {
    frames: u64,
    views: u64,
    rows_built: u64,
}

impl Sink {
    fn take(&self) -> Cost {
        let bytes = std::mem::take(&mut *self.0.borrow_mut());
        let mut cost = Cost::default();
        for line in String::from_utf8(bytes).unwrap().lines() {
            let frame: serde_json::Value = serde_json::from_str(line).unwrap();
            cost.frames += 1;
            cost.views += frame["views"].as_u64().unwrap_or(0);
            cost.rows_built += frame["rows_built"].as_u64().unwrap_or(0);
        }
        cost
    }
}

struct Window {
    _temp: tempfile::TempDir,
    dir: PathBuf,
    rt: Runtime<App>,
    sink: Sink,
}

/// Findings open over a workspace that holds what `seed` wrote.
fn window(seed: impl FnOnce(&WorkspaceStore)) -> Window {
    let temp = tempfile::tempdir().unwrap();
    let dir = create_workspace_dir(&temp.path().join("w"), "W").unwrap();
    let layout = WorkspaceLayout::from_root(&dir);
    let store = WorkspaceStore::open(&layout.db_file).unwrap();
    seed(&store);
    drop(store);
    let mut rt = Runtime::new(
        App::new(&dir, true),
        crate::view,
        (1280.0, 800.0),
        1.0,
        false,
    );
    crate::setup(&mut rt, true);
    let sink = Sink::default();
    rt.trace_frames(Some(Box::new(sink.clone())));
    let mut w = Window {
        _temp: temp,
        dir,
        rt,
        sink,
    };
    w.settle();
    w.rt.update(|app, act| app.open_pane(act, Pane::Findings));
    w.settle();
    assert!(w.rt.state().findings.loaded, "the pane has read its store");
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

    /// Presses the element keyed `key` and lets what it asked for finish.
    fn press(&mut self, key: &str) {
        self.press_now(key);
        self.settle();
    }

    /// Presses the element keyed `key`; nothing it spawned has run when this returns.
    fn press_now(&mut self, key: &str) {
        assert!(self.rt.press_key(key), "{key} is not on screen");
        self.rt.frame();
    }

    fn on_screen(&mut self, key: &str) -> bool {
        self.rt.rect_of(key).is_some()
    }

    fn f(&self) -> &State {
        &self.rt.state().findings
    }

    /// The last notification's words.
    fn last_note(&self) -> String {
        self.rt
            .state()
            .shell
            .notes
            .last()
            .map(|n| n.text.clone())
            .unwrap_or_default()
    }

    fn store(&self) -> WorkspaceStore {
        WorkspaceStore::open(&WorkspaceLayout::from_root(&self.dir).db_file).unwrap()
    }
}

fn finding(id: &str, severity: &str, class: &str, traffic: Option<i64>) -> FindingRecord {
    FindingRecord {
        id: id.into(),
        title: format!("Title of {id}"),
        severity: severity.into(),
        vuln_class: class.into(),
        status: "candidate".into(),
        asset_id: Some("origin:shop.example".into()),
        traffic_id: traffic,
        summary: "Seeded.".into(),
        poc_script: None,
        created_at_ms: 1_000,
    }
}

/// An exchange of `host`+`path`, with a request header carrying a credential.
fn exchange(store: &WorkspaceStore, host: &str, path: &str) -> i64 {
    let mut request_headers = HeaderList::new();
    request_headers.push("Host", host);
    request_headers.push("Authorization", "Bearer seeded-token");
    let record = TrafficRecord {
        timestamp_ms: 1_000,
        method: "GET".into(),
        host: host.into(),
        path: path.into(),
        status_code: 200,
        request_headers_json: request_headers.to_json(),
        scheme: TrafficScheme::Https,
        tool: TrafficTool::Proxy,
        http_version: "HTTP/1.1".into(),
        state: TrafficState::Complete,
        ..TrafficRecord::default()
    };
    store
        .record_traffic_timed(&record, "", "", Some(5))
        .unwrap()
}

fn bind(store: &WorkspaceStore, finding_id: &str, traffic_id: i64) {
    store
        .bind_finding_evidence(&FindingEvidenceRecord {
            id: 0,
            finding_id: finding_id.into(),
            traffic_id,
            poe_level: "L1".into(),
            note: "Seeded".into(),
            created_at_ms: 1_000,
        })
        .unwrap();
}

// ---- What a frame costs -------------------------------------------------------------------

/// `n` findings of every severity, state and class, in memory.
fn many(n: usize) -> Vec<IssueRow> {
    const SEVERITIES: [&str; 5] = ["critical", "high", "medium", "low", "info"];
    const CLASSES: [&str; 4] = ["CWE-79", "CWE-639", "CWE-89", "CWE-16"];
    (0..n)
        .map(|i| {
            let mut row = issue(
                &format!("F-{i:05}"),
                &format!("Finding number {i}"),
                SEVERITIES[i % SEVERITIES.len()],
                "pending",
            );
            row.finding.vuln_class = CLASSES[i % CLASSES.len()].to_string();
            row.finding.created_at_ms = i as i64;
            row.host = Some(format!("h{}.example", i % 50));
            row.path = Some(format!("/api/{i}"));
            row
        })
        .collect()
}

/// A window on the Issues table over `n` findings held in memory (nothing reads the store
/// again), and the cost of the frames that showed them.
fn crowded(n: usize) -> (Window, Cost) {
    let mut w = window(|_| {});
    w.sink.take();
    w.rt.update(|app, _| {
        let f = &mut app.findings;
        f.set_issues(many(n));
        f.selected_id = f.issues.first().map(|i| i.finding.id.clone());
    });
    w.settle();
    let cost = w.sink.take();
    assert!(
        w.on_screen("findings-row-F-00000"),
        "the first row is on screen"
    );
    (w, cost)
}

/// Frames of the pointer crossing the rows and of the clock alone (a caret blinks, a hover
/// fades): what they cost of views and rows built.
fn idle_frames(w: &mut Window) -> Cost {
    let r = w.rt.rect_of("findings-row-F-00000").unwrap();
    w.sink.take();
    for i in 0..30 {
        w.rt.pointer_move(r.x + 40.0, r.y + 4.0 + (i % 12) as f32 * r.h);
        w.rt.advance(1.0 / 60.0);
        w.rt.frame();
    }
    for _ in 0..30 {
        w.rt.advance(0.5);
        w.rt.frame();
    }
    w.sink.take()
}

#[test]
fn the_issues_table_builds_the_rows_in_sight_and_filters_once_whatever_the_count() {
    let (mut small, small_first) = crowded(200);
    let (mut big, big_first) = crowded(5000);
    // Showing 5 000 findings builds the rows in sight, as many as 200 do.
    assert!(
        big_first.rows_built > 0,
        "the trace counts rows: {big_first:?}"
    );
    assert!(
        big_first.rows_built <= small_first.rows_built + 2,
        "5 000 findings built {} rows, 200 built {}",
        big_first.rows_built,
        small_first.rows_built
    );
    assert!(
        big_first.rows_built < 120,
        "{} rows built for one screen",
        big_first.rows_built
    );

    // Hover and clock frames neither run the filter (the listing held is the listing shown)
    // nor build more rows than a screen.
    let held = big.f().issue_list.held().unwrap();
    let small_idle = idle_frames(&mut small);
    let big_idle = idle_frames(&mut big);
    assert!(Rc::ptr_eq(&held, &big.f().issue_list.held().unwrap()));
    assert!(
        big_idle.rows_built <= small_idle.rows_built,
        "5 000 findings built {} rows in idle frames, 200 built {}",
        big_idle.rows_built,
        small_idle.rows_built
    );

    // A tick of a box changes what a row shows, not which rows there are.
    big.press("findings-chk-F-00005");
    assert!(Rc::ptr_eq(&held, &big.f().issue_list.held().unwrap()));
    assert!(big.f().checked.contains("F-00005"));

    // A search makes the listing again, once, and the table lists what it holds.
    big.rt
        .update(|app, _| app.findings.issues_search = "number 4999".to_string());
    big.settle();
    let narrowed = big.f().issue_list.held().unwrap();
    assert!(!Rc::ptr_eq(&held, &narrowed));
    assert_eq!(narrowed.len(), 1);
    idle_frames_after_search(&mut big);
    assert!(Rc::ptr_eq(&narrowed, &big.f().issue_list.held().unwrap()));
}

/// Idle frames over a table whose first row is not `F-00000`.
fn idle_frames_after_search(w: &mut Window) {
    for _ in 0..20 {
        w.rt.advance(0.5);
        w.rt.frame();
    }
}

#[test]
fn the_queue_holds_its_rows_through_idle_frames_and_sorts_again_only_for_its_filters() {
    let mut w = window(|_| {});
    w.rt.update(|app, _| {
        app.findings.set_issues(many(5000));
        app.findings.tab = FindingsTab::Queue;
    });
    w.settle();
    let held = w.f().queue_list.held().unwrap();
    assert_eq!(held.len(), 5000);
    for _ in 0..30 {
        w.rt.advance(0.5);
        w.rt.frame();
    }
    assert!(Rc::ptr_eq(&held, &w.f().queue_list.held().unwrap()));
    w.rt.update(|app, _| set_queue_lane(app, 1));
    w.settle();
    assert!(!Rc::ptr_eq(&held, &w.f().queue_list.held().unwrap()));
}

#[test]
fn select_all_ticks_every_row_the_filter_lists_and_the_arrow_keys_move_the_choice() {
    let (mut w, _) = crowded(40);
    w.press("findings-select-all");
    assert_eq!(w.f().checked.len(), 40);
    w.press("findings-select-all");
    assert!(w.f().checked.is_empty());

    // The rail has the keys: ArrowDown chooses the next critical finding, Space ticks its box.
    w.rt.focus("findings-issue-grid");
    w.settle();
    assert_eq!(w.f().selected_id.as_deref(), Some("F-00000"));
    w.rt.key_down(&KeyEvent::new("ArrowDown"));
    w.settle();
    assert_eq!(w.f().selected_id.as_deref(), Some("F-00005"));
    w.rt.key_down(&KeyEvent::new("Space"));
    w.settle();
    assert!(w.f().checked.contains("F-00005"));
}

// ---- A save lands on its own form ---------------------------------------------------------

#[test]
fn a_save_result_closes_only_the_form_it_was_asked_from() {
    let mut w = window(|store| {
        for id in ["F-a", "F-b"] {
            store
                .upsert_finding(
                    &finding(id, "high", "CWE-79", None),
                    domain::VerdictSource::Scan,
                )
                .unwrap();
        }
    });
    w.rt.update(|app, _| select_issue(app, "F-a".to_string()));
    w.press("findings-edit");
    assert_eq!(
        w.f().draft.as_ref().and_then(|d| d.id.as_deref()),
        Some("F-a")
    );

    // Save A, and before its result comes back open B's form.
    w.press_now("findings-edit-save");
    w.press_now("findings-row-F-b");
    w.press_now("findings-edit");
    assert_eq!(
        w.f().draft.as_ref().and_then(|d| d.id.as_deref()),
        Some("F-b")
    );
    w.settle();

    let f = w.f();
    assert_eq!(
        f.draft.as_ref().and_then(|d| d.id.as_deref()),
        Some("F-b"),
        "B's form survives A's result"
    );
    assert_eq!(
        f.selected_id.as_deref(),
        Some("F-b"),
        "the choice stays on B"
    );
    assert!(!f.save_busy);
    assert!(w.last_note().contains("Saved"), "A's save is still told");
}

#[test]
fn a_save_result_leaves_a_new_findings_blank_form_alone() {
    let mut w = window(|store| {
        store
            .upsert_finding(
                &finding("F-a", "high", "CWE-79", None),
                domain::VerdictSource::Scan,
            )
            .unwrap();
    });
    w.press("findings-edit");
    w.press_now("findings-edit-save");
    w.rt.update(|app, _| edit::new_finding(app));
    w.settle();
    let draft = w.f().draft.as_ref().expect("the new form stays open");
    assert!(draft.id.is_none());
}

#[test]
fn saving_an_edit_of_a_finding_that_is_gone_says_so_and_adds_nothing() {
    let mut w = window(|_| {});
    w.rt.update(|app, _| {
        app.findings.open_draft(Draft {
            id: Some("F-gone".to_string()),
            title: "Was deleted".to_string(),
            ..Draft::new_finding()
        });
        edit::save_draft(app);
        assert!(!app.findings.save_busy, "nothing was sent");
    });
    w.settle();
    assert!(w.last_note().contains("F-gone"), "{}", w.last_note());
    assert!(w.store().list_findings().unwrap().is_empty());
}

#[test]
fn a_reload_that_loses_the_chosen_finding_closes_its_form() {
    let mut w = window(|store| {
        for id in ["F-a", "F-b"] {
            store
                .upsert_finding(
                    &finding(id, "high", "CWE-79", None),
                    domain::VerdictSource::Scan,
                )
                .unwrap();
        }
    });
    w.rt.update(|app, _| select_issue(app, "F-b".to_string()));
    w.press("findings-edit");
    assert!(w.f().draft.is_some());
    w.store().delete_findings(&["F-b".to_string()]).unwrap();
    w.rt.update(|app, _| reload(app));
    w.settle();
    let f = w.f();
    assert_eq!(f.selected_id.as_deref(), Some("F-a"));
    assert!(f.draft.is_none(), "no form for a finding that is gone");
    assert!(w.last_note().contains("F-b"));
}

#[test]
fn a_reload_keeps_the_form_of_a_finding_being_written() {
    let mut w = window(|_| {});
    w.rt.update(|app, _| {
        edit::new_finding(app);
        reload(app);
    });
    w.settle();
    assert!(w.f().draft.as_ref().is_some_and(|d| d.id.is_none()));
}

// ---- Which exchange the evidence shows ----------------------------------------------------

#[test]
fn a_choice_among_exchanges_is_one_findings_and_goes_when_the_chosen_finding_does() {
    let mut w = window(|store| {
        let a = exchange(store, "shop.example", "/a");
        let b = exchange(store, "shop.example", "/b");
        for (id, sev) in [("F-a", "critical"), ("F-b", "low")] {
            store
                .upsert_finding(
                    &finding(id, sev, "CWE-79", Some(a)),
                    domain::VerdictSource::Scan,
                )
                .unwrap();
            bind(store, id, b);
        }
    });
    w.rt.update(|app, _| {
        select_section(app, 1);
        set_queue_lane(app, 1);
        pick_evidence(app, 1);
    });
    assert_eq!(w.f().evidence_pick, 1);
    assert_eq!(
        w.f().queue_chosen().map(|i| i.finding.id.as_str()),
        Some("F-a")
    );
    // F-a leaves the Candidate list: F-b is chosen and shows its own first exchange.
    w.rt.update(|app, _| {
        set_lane(app, vec!["F-a".to_string()], FindingLane::Exploited);
    });
    assert_eq!(
        w.f().queue_chosen().map(|i| i.finding.id.as_str()),
        Some("F-b")
    );
    assert_eq!(w.f().evidence_pick, 0);
    assert_eq!(
        w.f().wanted_exchange(),
        w.f()
            .queue_chosen()
            .and_then(|i| { evidence::exchange_at(i, 0) })
    );
}

#[test]
fn a_reload_that_moves_the_choice_to_another_finding_shows_its_first_exchange() {
    let mut w = window(|store| {
        let a = exchange(store, "shop.example", "/a");
        let b = exchange(store, "shop.example", "/b");
        for id in ["F-a", "F-b"] {
            store
                .upsert_finding(
                    &finding(id, "high", "CWE-79", Some(a)),
                    domain::VerdictSource::Scan,
                )
                .unwrap();
            bind(store, id, b);
        }
    });
    w.rt.update(|app, _| {
        select_issue(app, "F-b".to_string());
        pick_evidence(app, 1);
    });
    assert_eq!(w.f().evidence_pick, 1);
    w.store().delete_findings(&["F-b".to_string()]).unwrap();
    w.rt.update(|app, _| reload(app));
    w.settle();
    assert_eq!(w.f().selected_id.as_deref(), Some("F-a"));
    assert_eq!(w.f().evidence_pick, 0);
}

fn alert(id: i64, title: &str, traffic: i64) -> PassiveAlertRecord {
    PassiveAlertRecord {
        id,
        traffic_id: Some(traffic),
        rule_id: "header.missing".into(),
        severity: "low".into(),
        title: title.into(),
        host: "shop.example".into(),
        path: "/".into(),
        evidence: "Seeded".into(),
        promoted_finding_id: None,
        created_at_ms: 1,
    }
}

#[test]
fn the_passive_evidence_does_not_follow_an_alert_the_search_hides() {
    let mut f = State {
        tab: FindingsTab::PassiveAlerts,
        passive_alerts: vec![
            alert(1, "Missing HSTS", 11),
            alert(2, "Permissive CORS", 22),
        ],
        selected_alert: Some(2),
        ..State::default()
    };
    assert_eq!(f.wanted_exchange(), Some(22));
    f.passive_search = "hsts".to_string();
    assert_eq!(f.wanted_exchange(), None, "the alert is not in the list");
    f.passive_search = "cors".to_string();
    assert_eq!(f.wanted_exchange(), Some(22));
}

// ---- The queue ----------------------------------------------------------------------------

fn queue_seed(store: &WorkspaceStore) {
    let a = exchange(store, "shop.example", "/api/orders/7");
    for (id, sev, class) in [
        ("F-xss", "high", "CWE-79"),
        ("F-idor", "medium", "CWE-639"),
        ("F-misc", "low", "not-a-class"),
    ] {
        store
            .upsert_finding(
                &finding(id, sev, class, Some(a)),
                domain::VerdictSource::Scan,
            )
            .unwrap();
        bind(store, id, a);
    }
}

#[test]
fn the_class_filter_lists_one_owasp_class_or_the_findings_outside_the_top_10() {
    let mut w = window(queue_seed);
    w.rt.update(|app, _| select_section(app, 1));
    w.settle();
    let ids = |w: &Window| -> Vec<String> {
        let rows = w.f().queue_listing();
        rows.ids().map(str::to_string).collect()
    };
    assert_eq!(ids(&w), ["F-xss", "F-idor", "F-misc"]);

    // Through the controls: Filter opens, its select opens, a choice lists that class.
    w.press("findings-queue-filter");
    w.press("findings-queue-class");
    let injection = model::class_choices()
        .iter()
        .position(|c| c.ends_with("Injection"))
        .unwrap();
    w.press(&format!("findings-queue-class:list:{injection}"));
    assert_eq!(ids(&w), ["F-xss"]);
    assert!(w.on_screen("findings-queue-row-F-xss"));
    assert!(!w.on_screen("findings-queue-row-F-idor"));

    let other = model::class_choices().len() - 1;
    w.rt.update(|app, _| set_queue_class(app, other));
    w.settle();
    assert_eq!(ids(&w), ["F-misc"]);

    // A class with nothing offers the way back.
    w.rt.update(|app, _| set_queue_class(app, 2));
    w.settle();
    assert!(ids(&w).is_empty());
    w.press("findings-queue-show-all");
    assert_eq!(ids(&w).len(), 3);
}

#[test]
fn open_finding_shows_the_row_the_issue_filters_hide() {
    let mut w = window(queue_seed);
    w.rt.update(|app, _| {
        app.findings.severities = [false, false, true, true, true];
        app.findings.issues_search = "no such text".to_string();
        select_section(app, 1);
    });
    w.settle();
    assert_eq!(
        w.f().queue_chosen().map(|i| i.finding.id.as_str()),
        Some("F-xss")
    );
    w.press("findings-queue-open");
    let f = w.f();
    assert_eq!(f.tab, FindingsTab::Issues);
    assert_eq!(f.selected_id.as_deref(), Some("F-xss"));
    assert_eq!(f.severities, [true; 5]);
    assert!(f.issues_search.is_empty());
    assert!(w.on_screen("findings-row-F-xss"), "the row shows");
}

#[test]
fn a_double_press_on_a_queue_row_opens_the_finding() {
    let mut w = window(queue_seed);
    w.rt.update(|app, _| select_section(app, 1));
    w.settle();
    let r = w.rt.rect_of("findings-queue-row-F-idor").unwrap();
    assert!(w.rt.press_at_with(r.x + 30.0, r.y + r.h / 2.0, 2, Mods::default()));
    w.settle();
    let f = w.f();
    assert_eq!(f.tab, FindingsTab::Issues);
    assert_eq!(f.selected_id.as_deref(), Some("F-idor"));
}

#[test]
fn send_to_repeater_puts_the_chosen_items_request_in_repeater() {
    let mut w = window(queue_seed);
    w.rt.update(|app, _| select_section(app, 1));
    w.settle();
    w.press("findings-queue-repeater");
    let repeater = &w.rt.state().repeater;
    assert!(
        repeater
            .tabs
            .iter()
            .any(|t| t.text.contains("/api/orders/7") && t.target.contains("shop.example")),
        "Repeater holds the exchange's request: {:?}",
        repeater.tabs.iter().map(|t| &t.text).collect::<Vec<_>>()
    );
}

#[test]
fn copy_poc_says_the_copy_is_not_redacted() {
    let mut w = window(|store| {
        let mut rec = finding("F-a", "high", "CWE-79", None);
        rec.poc_script = Some("curl -H 'Authorization: Bearer x' https://shop.example/".into());
        store
            .upsert_finding(&rec, domain::VerdictSource::Scan)
            .unwrap();
    });
    w.press("findings-copy-poc");
    assert_eq!(w.last_note(), "Copied PoC (not redacted)");
}

// ---- Export -------------------------------------------------------------------------------

fn reports(w: &Window) -> PathBuf {
    w.rt.state()
        .host
        .as_ref()
        .unwrap()
        .workspace_dir
        .join("reports")
}

#[test]
fn saving_over_a_report_that_exists_asks_first() {
    let mut w = window(queue_seed);
    w.rt.update(|app, _| select_section(app, 4));
    w.settle();
    assert!(w.f().current_export().is_some(), "the preview is rendered");
    assert!(
        w.on_screen("findings-export-notice"),
        "the redaction notice shows"
    );
    let name = w.f().export_filename.trim().to_string();
    let path = reports(&w).join(&name);

    // A name not saved yet is written without a question.
    w.press("findings-export-save");
    assert!(!w.on_screen("findings-overwrite-dialog"));
    let first = std::fs::read_to_string(&path).unwrap();
    assert_ne!(first, "old report");

    // One that is saved asks, and Cancel leaves it as it was.
    std::fs::write(&path, "old report").unwrap();
    w.press("findings-export-save");
    assert!(w.on_screen("findings-overwrite-dialog"));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "old report");
    w.press("findings-overwrite-dialog-dismiss");
    assert!(!w.on_screen("findings-overwrite-dialog"));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "old report");

    // Replace writes it.
    w.press("findings-export-save");
    w.press("findings-overwrite-dialog-primary");
    assert!(!w.on_screen("findings-overwrite-dialog"));
    assert_ne!(std::fs::read_to_string(&path).unwrap(), "old report");
}

#[test]
fn coverage_is_recorded_only_with_a_note() {
    let mut w = window(|_| {});
    w.press("findings-tabs:3");
    w.rt.update(|app, _| app.findings.cov_surface = "/api/orders".into());
    w.settle();
    for note in ["", "   "] {
        w.rt.update(|app, _| app.findings.cov_reason = note.into());
        w.settle();
        // Record is disabled; Enter in the note says what is missing.
        w.rt.press_key("findings-cov-record");
        w.settle();
        assert!(
            w.rt.state().toasts.shown().is_empty(),
            "Record did something"
        );
        w.rt.update(|app, _| coverage::add_coverage(app));
        w.settle();
        assert!(w.f().coverage.is_empty(), "{note:?} was stored");
        w.rt.update(|app, _| app.toasts = crate::ToastQueue::default());
    }
    w.rt.update(|app, _| app.findings.cov_reason = "Two tenants, 403 each".into());
    w.settle();
    w.press("findings-cov-record");
    assert_eq!(w.f().coverage.len(), 1);
    assert_eq!(w.f().coverage[0].reason, "Two tenants, 403 each");
}
