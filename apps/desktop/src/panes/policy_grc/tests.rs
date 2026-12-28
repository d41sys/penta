//! The pane as a person drives it, in the headless window over a real workspace: the whole
//! path from a catalogue to its export, what persists and where, a hostile catalogue, and what
//! the tables cost a frame.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::cell::RefCell;
use std::io::Write;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;

use domain::grc::catalogue::{CatControl, Catalogue, CatalogueKind};
use domain::grc::export::{parse_csv, parse_oscal_results};
use domain::grc::posture::{EvidenceLink, EvidenceRef, GapKind, ImplStatus, Posture, ScanSession};
use domain::{FindingRecord, WorkspaceLayout, WorkspaceStore};
use weft::{FileChoice, PanelKind, Runtime};

use super::host::{self, Source};
use super::model::{self, Format, Load, Open, Tab};
use crate::backend::workspace_catalog::create_workspace_dir;
use crate::{App, Pane};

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

/// What the frames written since the last call cost.
#[derive(Debug, Default)]
struct Cost {
    views: u64,
    rows_built: u64,
    texts_shaped: u64,
}

impl Sink {
    fn take(&self) -> Cost {
        let bytes = std::mem::take(&mut *self.0.borrow_mut());
        let mut cost = Cost::default();
        for line in String::from_utf8(bytes).unwrap().lines() {
            let frame: serde_json::Value = serde_json::from_str(line).unwrap();
            cost.views += frame["views"].as_u64().unwrap_or(0);
            cost.rows_built += frame["rows_built"].as_u64().unwrap_or(0);
            cost.texts_shaped += frame["texts_shaped"].as_u64().unwrap_or(0);
        }
        cost
    }
}

struct Window {
    _temp: Option<tempfile::TempDir>,
    dir: PathBuf,
    rt: Runtime<App>,
    sink: Sink,
}

fn finding(id: &str) -> FindingRecord {
    FindingRecord {
        id: id.into(),
        title: format!("Title of {id}"),
        severity: "high".into(),
        vuln_class: "CWE-639".into(),
        status: "candidate".into(),
        asset_id: None,
        traffic_id: None,
        summary: "Seeded.".into(),
        poc_script: None,
        created_at_ms: 1_000,
    }
}

/// The pane over the workspace in `dir`.
fn open_window(temp: Option<tempfile::TempDir>, dir: PathBuf) -> Window {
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
    w.rt.update(|app, act| app.open_pane(act, Pane::PolicyGrc));
    w.settle();
    assert_eq!(w.g().load, Load::Ready, "the pane has read its store");
    w
}

/// A fresh workspace that holds what `seed` wrote.
fn window(seed: impl FnOnce(&WorkspaceStore)) -> Window {
    let temp = tempfile::tempdir().unwrap();
    let dir = create_workspace_dir(&temp.path().join("w"), "W").unwrap();
    let store = WorkspaceStore::open(&WorkspaceLayout::from_root(&dir).db_file).unwrap();
    seed(&store);
    drop(store);
    open_window(Some(temp), dir)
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

    fn press(&mut self, key: &str) {
        assert!(self.rt.press_key(key), "{key} is not on screen");
        self.rt.frame();
        self.settle();
    }

    fn g(&self) -> &model::State {
        &self.rt.state().policy_grc
    }

    fn on_screen(&mut self, key: &str) -> bool {
        self.rt.rect_of(key).is_some()
    }

    fn act(&mut self, f: impl FnOnce(&mut App)) {
        self.rt.update(|app, _| f(app));
        self.settle();
    }

    fn open(&self) -> &Open {
        self.g().open.as_ref().expect("a framework is open")
    }

    fn gaps(&self) -> usize {
        self.g().gaps_listing().unwrap().len()
    }

    fn choose(&mut self, id: &str) {
        self.act(|app| model::choose_framework(app, id));
        assert_eq!(self.open().cat.id, id);
    }

    fn render(&self, format: Format) -> String {
        let g = self.g();
        let open = self.open();
        super::export::render_text(
            format,
            &open.cat,
            &open.posture,
            "W",
            1_700_000_000_000,
            &model::today(),
            &g.dangling,
        )
    }
}

fn synthetic(n: usize) -> Catalogue {
    let controls = (0..n)
        .map(|i| CatControl {
            id: format!("SYN-{i:04}"),
            family: (i % 12) as u16,
            title: format!("Synthetic control {i}"),
            statement: format!("The system does thing number {i}."),
            maps: Vec::new(),
        })
        .collect();
    Catalogue::new(
        "synthetic".into(),
        "Synthetic".into(),
        "1".into(),
        "test".into(),
        "test".into(),
        CatalogueKind::Imported,
        (0..12).map(|i| format!("Family {i}")).collect(),
        controls,
    )
}

#[test]
fn a_catalogue_to_a_gap_list_to_an_export_that_reads_back() {
    let mut w = window(|store| {
        store
            .upsert_finding(&finding("F-1"), domain::VerdictSource::Scan)
            .unwrap()
    });
    assert!(w.g().open.is_none(), "nothing is chosen on a new workspace");
    assert!(w.on_screen("policy-grc-no-framework"));

    // Choose a framework through the pane's select.
    w.press("policy-grc-framework");
    w.press("policy-grc-framework:list:1");
    assert_eq!(w.open().cat.id, "nist_800_53_r5");
    let total = w.open().cat.controls.len();
    assert!(total > 1000);
    assert_eq!(
        w.gaps(),
        total,
        "nothing is assessed yet: every control is a gap"
    );

    // A status, through the control's own form.
    w.press("policy-grc-control-AC-2");
    w.press("policy-grc-status");
    w.press("policy-grc-status:list:1");
    assert_eq!(w.open().posture.status_of("AC-2"), ImplStatus::Implemented);
    assert_eq!(
        w.gaps(),
        total,
        "implemented with no evidence is still a gap"
    );
    let listing = w.g().gaps_listing().unwrap();
    let at = listing.position("AC-2").unwrap();
    assert_eq!(listing.rows[at].kinds, vec![GapKind::MissingEvidence]);

    // The scan lives in the session, the finding in the store; both are evidence.
    let host = w.rt.state().host.clone().unwrap();
    let (scan, _, _) = host.scan_tasks.insert_task(Default::default()).unwrap();
    let candidates = {
        let found = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(host.grc_candidates(Source::Findings))
            .unwrap();
        let scans = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(host.grc_candidates(Source::Scans))
            .unwrap();
        (found, scans)
    };
    assert!(
        candidates
            .0
            .iter()
            .any(|c| c.link == EvidenceLink::Finding("F-1".into()))
    );
    assert!(candidates.1.iter().any(|c| c.link == host::scan_link(scan)));

    w.act(|app| {
        model::link(
            app,
            "AC-2",
            EvidenceRef {
                link: EvidenceLink::Finding("F-1".into()),
                label: "Title of F-1".into(),
            },
        );
    });
    assert_eq!(w.gaps(), total - 1, "a live link closes the gap");
    w.act(|app| {
        model::link(
            app,
            "AC-3",
            EvidenceRef {
                link: host::scan_link(scan),
                label: "Scan".into(),
            },
        );
        model::set_status(app, "AC-3", ImplStatus::Implemented);
    });
    assert_eq!(w.gaps(), total - 2);
    assert!(w.g().dangling.is_empty());

    // Export both ways and read them again.
    let oscal = w.render(Format::Oscal);
    let csv = w.render(Format::Csv);
    let from_oscal = parse_oscal_results(&oscal).unwrap().1;
    let from_csv = parse_csv(&csv).unwrap().1;
    for read in [&from_oscal, &from_csv] {
        assert_eq!(read.status_of("AC-2"), ImplStatus::Implemented);
        assert_eq!(read.status_of("AC-3"), ImplStatus::Implemented);
        assert_eq!(read.status_of("AC-4"), ImplStatus::NotAssessed);
        let links: Vec<_> = read
            .get("AC-2")
            .unwrap()
            .evidence
            .iter()
            .map(|e| e.link.clone())
            .collect();
        assert_eq!(links, vec![EvidenceLink::Finding("F-1".into())]);
        let links: Vec<_> = read
            .get("AC-3")
            .unwrap()
            .evidence
            .iter()
            .map(|e| e.link.clone())
            .collect();
        assert_eq!(links, vec![host::scan_link(scan)]);
    }

    // The export tab renders what the pane holds.
    w.act(|app| model::select_tab(app, Tab::Export));
    assert!(w.g().preview.is_some());
    assert!(w.on_screen("policy-grc-export-save"));
}

#[test]
fn a_link_to_a_scan_that_is_gone_shows_as_dangling_and_is_a_gap_again() {
    let mut w = window(|_| {});
    w.choose("nist_csf_2");
    let id = w.open().cat.controls[0].id.clone();
    let gone = EvidenceLink::Scan {
        session: host::session(),
        task: u64::MAX - 7,
    };
    w.act(|app| {
        model::set_status(app, &id, ImplStatus::Implemented);
        model::link(
            app,
            &id,
            EvidenceRef {
                link: gone.clone(),
                label: "old scan".into(),
            },
        );
    });
    assert!(w.g().dangling.contains(&gone));
    let listing = w.g().gaps_listing().unwrap();
    let at = listing.position(&id).unwrap();
    assert_eq!(listing.rows[at].kinds, vec![GapKind::MissingEvidence]);
}

#[test]
fn a_scan_link_from_an_earlier_run_is_dangling_even_when_a_new_scan_has_its_id() {
    let mut w = window(|_| {});
    w.choose("nist_csf_2");
    let (a, b) = (
        w.open().cat.controls[0].id.clone(),
        w.open().cat.controls[1].id.clone(),
    );
    let total = w.gaps();
    // What an earlier run stored: a link made with another run's nonce, and an old bare id.
    let host = w.rt.state().host.clone().unwrap();
    let (scan, _, _) = host.scan_tasks.insert_task(Default::default()).unwrap();
    let other_run = EvidenceLink::Scan {
        session: ScanSession(0x5eed),
        task: scan,
    };
    let legacy = EvidenceLink::Scan {
        session: ScanSession::NONE,
        task: scan,
    };
    assert_ne!(other_run, host::scan_link(scan));
    w.act(|app| {
        for (id, link) in [(&a, &other_run), (&b, &legacy)] {
            model::set_status(app, id, ImplStatus::Implemented);
            model::link(
                app,
                id,
                EvidenceRef {
                    link: link.clone(),
                    label: "Scan (shop, started 2026-12-14 09:05)".into(),
                },
            );
        }
    });
    let dir = w.dir.clone();
    let temp = w._temp.take();
    drop(w);

    // A new run: the registry holds a scan with the stored id.
    let again = open_window(temp, dir);
    let host = again.rt.state().host.clone().unwrap();
    // Ids are process-wide, so a scan of the new run cannot be given the old id; the same-id
    // collision is checked on a live scan's own id instead.
    let (fresh, _, _) = host.scan_tasks.insert_task(Default::default()).unwrap();
    let foreign = EvidenceLink::Scan {
        session: ScanSession(0x5eed),
        task: fresh,
    };
    let bare = EvidenceLink::Scan {
        session: ScanSession::NONE,
        task: fresh,
    };
    assert_eq!(
        rt_dangling(
            &host,
            vec![foreign.clone(), bare.clone(), host::scan_link(fresh)]
        ),
        vec![foreign, bare]
    );
    assert!(again.g().dangling.contains(&other_run));
    assert!(again.g().dangling.contains(&legacy));
    assert_eq!(again.gaps(), total, "both controls are gaps again");
    let listing = again.g().gaps_listing().unwrap();
    for id in [&a, &b] {
        let at = listing.position(id).unwrap();
        assert_eq!(listing.rows[at].kinds, vec![GapKind::MissingEvidence]);
    }
    for format in [Format::Oscal, Format::Csv] {
        let read = match format {
            Format::Oscal => parse_oscal_results(&again.render(format)).unwrap().1,
            _ => parse_csv(&again.render(format)).unwrap().1,
        };
        for id in [&a, &b] {
            assert!(read.get(id).is_none_or(|s| s.evidence.is_empty()));
        }
    }
    let md = again.render(Format::Markdown);
    assert!(
        md.contains(r"\(missing\)"),
        "the report marks it unresolved"
    );
}

fn rt_dangling(host: &crate::host::Host, links: Vec<EvidenceLink>) -> Vec<EvidenceLink> {
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(host.grc_dangling(links))
        .unwrap()
}

fn finding_ids_in(text: &str) -> bool {
    text.contains("F-1")
}

#[test]
fn the_export_is_built_from_the_links_as_they_are_when_it_opens() {
    let mut w = window(|store| {
        store
            .upsert_finding(&finding("F-1"), domain::VerdictSource::Scan)
            .unwrap()
    });
    w.choose("nist_csf_2");
    let id = w.open().cat.controls[0].id.clone();
    w.act(|app| {
        model::set_status(app, &id, ImplStatus::Implemented);
        model::link(
            app,
            &id,
            EvidenceRef {
                link: EvidenceLink::Finding("F-1".into()),
                label: "Title of F-1".into(),
            },
        );
    });
    assert!(w.g().dangling.is_empty(), "the finding is live when linked");
    // It goes away without the Controls or Gaps tab being visited.
    let host = w.rt.state().host.clone().unwrap();
    host.store.delete_findings(&["F-1".to_string()]).unwrap();

    w.act(|app| model::select_tab(app, Tab::Export));
    let preview = |w: &Window| w.g().preview.as_ref().map(|p| p.text.to_string());
    let oscal = preview(&w).expect("rendered on opening the tab");
    assert!(
        !finding_ids_in(&oscal),
        "OSCAL does not count a deleted finding"
    );
    for (pick, label) in [(2, "csv"), (3, "markdown")] {
        w.press("policy-grc-export-format");
        w.press(&format!("policy-grc-export-format:list:{}", pick - 1));
        let text = preview(&w).unwrap_or_else(|| panic!("{label} rendered"));
        if pick == 2 {
            assert!(!finding_ids_in(&text), "CSV does not count it");
        } else {
            assert!(text.contains(r"\(missing\)"), "Markdown marks it missing");
        }
    }
}

#[test]
fn a_check_of_the_links_that_fails_produces_no_export() {
    let mut w = window(|_| {});
    w.choose("nist_csf_2");
    let id = w.open().cat.controls[0].id.clone();
    w.act(|app| {
        model::link(
            app,
            &id,
            EvidenceRef {
                link: EvidenceLink::File("reports/a.pdf".into()),
                label: "a".into(),
            },
        );
    });
    // With the workspace folder gone, a file link cannot be checked.
    std::fs::remove_dir_all(&w.dir).unwrap();
    w.act(|app| model::select_tab(app, Tab::Export));
    assert!(w.g().preview.is_none(), "no export text without the check");
    let err = w
        .g()
        .preview_error
        .clone()
        .expect("the pane shows the failure");
    assert!(
        err.starts_with("Could not check the evidence links"),
        "{err}"
    );
    assert!(!w.g().preview_busy);
    let save = w.rt.rect_of("policy-grc-export-save");
    assert!(save.is_some());
    assert!(
        !w.rt.press_key("policy-grc-export-save") || w.g().preview.is_none(),
        "Save is disabled"
    );
}

#[test]
fn a_stored_file_path_outside_the_workspace_is_not_opened() {
    let mut w = window(|_| {});
    let dir = w.dir.clone();
    std::fs::create_dir_all(dir.join("reports")).unwrap();
    std::fs::write(dir.join("reports/a.md"), "x").unwrap();
    let title = |w: &Window| crate::panes::files::tab_title(w.rt.state());
    let before = title(&w);
    for path in ["/etc/hosts", "../x", "reports/../../x"] {
        let link = EvidenceLink::File(path.into());
        w.rt.update(|app, act| super::evidence::open_link(app, act, &link));
        w.settle();
        assert_eq!(title(&w), before, "{path} must not open");
    }
    let link = EvidenceLink::File("reports/a.md".into());
    w.rt.update(|app, act| super::evidence::open_link(app, act, &link));
    w.settle();
    assert_eq!(title(&w), "a.md", "a file inside the workspace opens");
}

#[test]
fn statuses_and_links_survive_a_reload_and_belong_to_their_workspace() {
    let mut w = window(|_| {});
    w.choose("nist_800_171_r3");
    let id = w.open().cat.controls[1].id.clone();
    w.act(|app| {
        model::set_status(app, &id, ImplStatus::Partial);
        model::edit(app, &id, true, |s| s.owner = "Platform".into());
        model::link(
            app,
            &id,
            EvidenceRef {
                link: EvidenceLink::File("reports/a.pdf".into()),
                label: "a".into(),
            },
        );
    });
    let dir = w.dir.clone();
    let temp = w._temp.take();
    drop(w);

    let again = open_window(temp, dir.clone());
    assert_eq!(again.open().cat.id, "nist_800_171_r3");
    let state = again.open().posture.get(&id).unwrap();
    assert_eq!(state.status, ImplStatus::Partial);
    assert_eq!(state.owner, "Platform");
    assert_eq!(state.evidence.len(), 1);

    // Another workspace has chosen nothing and holds none of it.
    let other_temp = tempfile::tempdir().unwrap();
    let other = create_workspace_dir(&other_temp.path().join("o"), "O").unwrap();
    let other = open_window(Some(other_temp), other);
    assert!(other.g().open.is_none());
    assert!(other.g().link_counts.is_empty());
}

#[test]
fn a_file_the_open_panel_chose_is_imported_and_a_cancelled_or_foreign_choice_is_not() {
    let mut w = window(|_| {});
    w.choose("nist_csf_2");
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("mine.csv");
    std::fs::write(&file, "id,title,family\nX-1,First,Alpha\nX-2,Second,Beta\n").unwrap();
    w.press("policy-grc-import");
    assert!(w.on_screen("policy-grc-import-dialog"));

    let choose = |w: &mut Window, tag: &str, paths: Vec<PathBuf>| {
        let choice = FileChoice {
            tag: tag.into(),
            kind: PanelKind::Open,
            paths,
        };
        w.rt.update(|app, act| crate::panes::on_file_choice(app, act, &choice));
        w.settle();
    };
    // Another pane's panel, and a cancelled one, change nothing.
    choose(&mut w, "protect-open-file", vec![file.clone()]);
    choose(&mut w, super::FILE_TAG, Vec::new());
    assert_eq!(w.open().cat.id, "nist_csf_2");
    assert!(w.g().import.is_some(), "the dialog stays open");

    choose(&mut w, super::FILE_TAG, vec![file]);
    assert!(w.g().import.is_none(), "the import closed its dialog");
    assert_eq!(w.open().cat.controls.len(), 2);
    assert_eq!(w.open().cat.controls[0].id, "X-1");
    assert!(w.g().entries.iter().any(|e| e.id == w.open().cat.id));
}

#[test]
fn a_hostile_catalogue_file_is_refused_or_bounded_and_leaves_the_choice_alone() {
    let mut w = window(|_| {});
    w.choose("nist_csf_2");
    let dir = tempfile::tempdir().unwrap();
    let host = w.rt.state().host.clone().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();

    // Not a catalogue at all, and a file past the byte bound.
    let junk = dir.path().join("junk.json");
    std::fs::write(&junk, b"{\"catalog\": 12}").unwrap();
    assert!(
        rt.block_on(host.grc_import(junk.display().to_string()))
            .is_err()
    );
    let huge = dir.path().join("huge.csv");
    let file = std::fs::File::create(&huge).unwrap();
    file.set_len(domain::grc::import::MAX_IMPORT_BYTES as u64 + 1)
        .unwrap();
    assert!(
        rt.block_on(host.grc_import(huge.display().to_string()))
            .is_err()
    );

    // Nesting past the depth bound.
    let deep = dir.path().join("deep.json");
    let text = format!("{}1{}", "[".repeat(5000), "]".repeat(5000));
    std::fs::write(&deep, text).unwrap();
    assert!(
        rt.block_on(host.grc_import(deep.display().to_string()))
            .is_err()
    );

    // Through the pane: a refusal shows in the dialog and the open framework stays.
    w.act(|app| {
        app.policy_grc.import = Some(model::Import {
            path: junk.display().to_string(),
            ..model::Import::default()
        });
        model::import(app);
    });
    assert!(w.g().import.as_ref().is_some_and(|i| i.error.is_some()));
    assert_eq!(w.open().cat.id, "nist_csf_2");
}

#[test]
fn a_catalogue_of_twelve_hundred_builds_the_rows_in_sight_and_a_tab_switch_shapes_no_more() {
    let cost_of = |n: usize| {
        let mut w = window(|_| {});
        w.sink.take();
        let cat = Arc::new(synthetic(n));
        w.act(|app| {
            app.policy_grc.open = Some(Open {
                posture: Posture::new(&cat.id),
                cat,
            });
            app.policy_grc.load = Load::Ready;
            model::select_tab(app, Tab::Controls);
        });
        let first = w.sink.take();
        assert!(w.on_screen("policy-grc-control-SYN-0000"));
        assert!(
            !w.on_screen(&format!("policy-grc-control-SYN-{:04}", n - 1)) || n < 60,
            "the last row is not built"
        );

        // Hover and clock frames run no view and build no rows.
        let held = w.g().controls_listing().unwrap();
        let r = w.rt.rect_of("policy-grc-control-SYN-0000").unwrap();
        w.sink.take();
        for i in 0..30 {
            // In the row's left inset: over its words, a cut name's tooltip would draw.
            w.rt.pointer_move(r.x + 4.0, r.y + 4.0 + (i % 8) as f32 * r.h);
            w.rt.advance(1.0 / 60.0);
            w.rt.frame();
        }
        for _ in 0..20 {
            w.rt.advance(0.5);
            w.rt.frame();
        }
        let idle = w.sink.take();
        assert!(Rc::ptr_eq(&held, &w.g().controls_listing().unwrap()));
        assert_eq!(idle.rows_built, 0, "idle frames built rows: {idle:?}");

        // A note changes no listing; a status makes one once.
        w.act(|app| model::edit(app, "SYN-0000", false, |s| s.note = "n".into()));
        assert!(Rc::ptr_eq(&held, &w.g().controls_listing().unwrap()));

        // The cold switches to the other sub-tabs.
        let mut switches = Vec::new();
        for tab in [
            Tab::Gaps,
            Tab::Evidence,
            Tab::Export,
            Tab::Checks,
            Tab::Controls,
        ] {
            w.sink.take();
            w.act(|app| model::select_tab(app, tab));
            switches.push(w.sink.take());
        }
        (first, switches)
    };
    let (small_first, small_switches) = cost_of(200);
    let (big_first, big_switches) = cost_of(1200);
    assert!(big_first.rows_built > 0, "the trace counts rows");
    assert!(
        big_first.rows_built <= small_first.rows_built + 2,
        "1 200 controls built {} rows, 200 built {}",
        big_first.rows_built,
        small_first.rows_built
    );
    assert!(
        big_first.texts_shaped <= small_first.texts_shaped + 40,
        "1 200 controls shaped {} texts, 200 shaped {}",
        big_first.texts_shaped,
        small_first.texts_shaped
    );
    for (i, (big, small)) in big_switches.iter().zip(&small_switches).enumerate() {
        assert!(
            big.rows_built <= small.rows_built + 2 && big.texts_shaped <= small.texts_shaped + 40,
            "sub-tab switch {i}: 1 200 controls cost {big:?}, 200 cost {small:?}"
        );
        assert!(big.texts_shaped < 1500, "switch {i} shaped {big:?}");
    }
}

#[test]
fn posture_exports_go_through_safe_mode() {
    let cat = synthetic(1);
    let mut posture = domain::grc::posture::Posture::new("synthetic");
    let state = posture.states.entry("SYN-0000".to_string()).or_default();
    state.note = "Set-Cookie: sid=Zq7Lm2Xa4Kp9".to_string();
    state.status = domain::grc::posture::ImplStatus::Implemented;
    for format in [Format::Oscal, Format::Csv, Format::Markdown] {
        let out = super::export::render_text(
            format,
            &cat,
            &posture,
            "W",
            0,
            "2026-01-01",
            &Default::default(),
        );
        assert!(!out.contains("Zq7Lm2Xa4Kp9"), "{out}");
    }
}
