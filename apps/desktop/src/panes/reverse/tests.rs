//! The pane as a person drives it: files chosen with the file panel or dropped on the pane,
//! read through the policy, in the headless window over a real workspace. Samples of each
//! format are built here (`penta_core::re::samples`) and written outside the workspace.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::cell::RefCell;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use penta_core::re::samples::{ELF_RODATA, ELF_TEXT, elf_x86, elf64, fat, macho_arm64, pe_x64};
use penta_core::re::{Format, MAX_RE_BINARY_BYTES, SignatureKind};
use penta_core::static_re::PagedReResult;
use penta_plugins::load_re_project;
use penta_policy::WorkspaceRoot;
use serde_json::Value;
use weft::{FileChoice, PanelKind, Runtime};

use super::*;
use crate::backend::workspace_catalog::create_workspace_dir;
use crate::panes::Pane;

// ---- Pure logic ----------------------------------------------------------------------------

fn loaded(dir: &Path, path: &Path) -> Loaded {
    analyse(dir, path, None, &Control::default()).unwrap()
}

#[test]
fn every_page_is_read_in_order() {
    let data: Vec<usize> = (0..450).collect();
    let pages = all_pages(|q| {
        let end = (q.offset + q.limit).min(data.len());
        Ok(PagedReResult {
            total: data.len(),
            offset: q.offset,
            limit: q.limit,
            has_more: end < data.len(),
            items: data[q.offset..end].to_vec(),
            binary_blake3: String::new(),
        })
    })
    .unwrap();
    assert_eq!(pages, data);
}

#[test]
fn a_function_read_for_an_older_request_is_dropped() {
    let mut s = State::default();
    let shown = |start| Function {
        start,
        ..Function::default()
    };
    let a = request_function(&mut s, 0x1000);
    let b = request_function(&mut s, 0x2000);
    // A arrives after B was asked for: the pane waits for B.
    function_read(&mut s, a, shown(0x1000));
    assert!(s.function.is_none());
    assert_eq!(s.pending_function, Some(0x2000));
    function_read(&mut s, b, shown(0x2000));
    assert_eq!(s.function.as_ref().map(|f| f.start), Some(0x2000));
    assert_eq!(s.pending_function, None);
}

/// A workspace with the hello fixture next to it (outside the workspace folder).
fn fixture_workspace() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let temp = tempfile::tempdir().unwrap();
    let dir = create_workspace_dir(&temp.path().join("w"), "W").unwrap();
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/reverse/hello");
    let hello = temp.path().join("hello");
    std::fs::copy(&fixture, &hello).unwrap();
    (temp, dir, hello)
}

#[test]
fn a_rename_here_keeps_the_names_an_agent_saved_since_the_binary_was_opened() {
    let (_temp, dir, hello) = fixture_workspace();
    let mut app = App::new(&dir, true);
    let l = loaded(&dir, &hello);
    let blake3 = l.bin.blake3().to_string();
    let (agent_addr, here_addr) = (l.functions[0].addr, l.functions[1].addr);
    app.reverse.doc = Some(into_doc(l).0);

    // An MCP client names one function after the pane read the project.
    let root = WorkspaceRoot::open(&dir).unwrap();
    save_re_edit(&root, &blake3, ReEdit::Rename(agent_addr, "agent_named")).unwrap();

    app.reverse.cursor = Some(here_addr);
    app.reverse.panel = Panel::Rename;
    let bin = app.reverse.doc.as_ref().unwrap().bin.clone();
    let saved = save_on_disk(&dir, &blake3, true, here_addr, "pane_named");
    edit_saved(&mut app, &bin, saved);
    assert_eq!(app.reverse.edit_error, None);
    assert_eq!(app.reverse.panel, Panel::None);

    let on_disk = load_re_project(&root, &blake3).unwrap();
    assert_eq!(
        on_disk.names.get(&agent_addr).map(String::as_str),
        Some("agent_named")
    );
    assert_eq!(
        on_disk.names.get(&here_addr).map(String::as_str),
        Some("pane_named")
    );
    assert_eq!(app.reverse.doc.as_ref().map(|d| &d.project), Some(&on_disk));
}

#[test]
fn a_save_that_finishes_after_another_binary_opened_changes_nothing_shown() {
    let (_temp, dir, hello) = fixture_workspace();
    let mut app = App::new(&dir, true);
    let started_on = loaded(&dir, &hello);
    let blake3 = started_on.bin.blake3().to_string();
    let addr = started_on.functions[0].addr;
    let old_bin = started_on.bin.clone();
    // The save started on one load; the binary was opened again before it finished.
    app.reverse.doc = Some(into_doc(loaded(&dir, &hello)).0);
    app.reverse.panel = Panel::Rename;
    app.reverse.saving = true;
    let saved = save_on_disk(&dir, &blake3, true, addr, "late_name");
    edit_saved(&mut app, &old_bin, saved);
    assert!(!app.reverse.saving);
    assert_eq!(app.reverse.panel, Panel::Rename);
    assert!(
        app.reverse
            .doc
            .as_ref()
            .is_some_and(|d| d.project.names.is_empty())
    );
}

#[test]
fn the_search_lists_match_names_demangled_names_libraries_and_text() {
    let (_temp, dir, hello) = fixture_workspace();
    let l = loaded(&dir, &hello);
    let all = data::filter_symbols(&l.bin, &l.symbols, SymFilter::All, "");
    assert_eq!(all.len(), l.symbols.len());
    let libs = data::filter_symbols(&l.bin, &l.symbols, SymFilter::Imports, "libsystem");
    assert!(!libs.is_empty(), "imports are found by their library");
    assert!(data::filter_symbols(&l.bin, &l.symbols, SymFilter::Exports, "libsystem").is_empty());
    assert!(
        data::filter_symbols(&l.bin, &l.symbols, SymFilter::All, "no such symbol xyz").is_empty()
    );
    let ascii = data::filter_strings(&l.bin, StringEnc::Ascii, "");
    let wide = data::filter_strings(&l.bin, StringEnc::Utf16, "");
    assert_eq!(ascii.len() + wide.len(), l.bin.string_table().len());
}

// ---- The window ----------------------------------------------------------------------------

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

impl Sink {
    /// The list rows the frames written since the last call built.
    fn rows_built(&self) -> u64 {
        let bytes = std::mem::take(&mut *self.0.borrow_mut());
        String::from_utf8(bytes)
            .unwrap()
            .lines()
            .map(|l| {
                let v: Value = serde_json::from_str(l).unwrap();
                v["rows_built"].as_u64().unwrap_or(0)
            })
            .sum()
    }
}

struct Window {
    temp: tempfile::TempDir,
    rt: Runtime<App>,
    sink: Sink,
}

/// The pane open over a fresh workspace; analysis runs on the host's threads as it does for a
/// person.
fn window() -> Window {
    let temp = tempfile::tempdir().unwrap();
    let dir = create_workspace_dir(&temp.path().join("w"), "W").unwrap();
    let mut rt = Runtime::new(
        App::new(&dir, false),
        crate::view,
        (1280.0, 800.0),
        1.0,
        false,
    );
    crate::setup(&mut rt, true);
    let sink = Sink::default();
    rt.trace_frames(Some(Box::new(sink.clone())));
    let mut w = Window { temp, rt, sink };
    w.settle();
    // The Workspace dialog is up on a fresh app; a person has chosen a workspace by now.
    w.rt.update(|app, _| app.shell.workspace_gate_open = false);
    w.settle();
    w.rt.update(|app, act| app.open_pane(act, Pane::Reverse));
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

    /// Runs the window until `done` holds; it fails after the deadline, not by counting frames.
    fn until(&mut self, what: &str, done: impl Fn(&State) -> bool) {
        let end = std::time::Instant::now() + std::time::Duration::from_secs(120);
        loop {
            self.rt.run_proxied();
            self.rt.advance(0.05);
            self.rt.frame();
            if done(self.s()) {
                break;
            }
            assert!(
                std::time::Instant::now() < end,
                "timed out waiting for {what}"
            );
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        self.settle();
    }

    fn s(&self) -> &State {
        &self.rt.state().reverse
    }

    fn doc(&self) -> &Doc {
        self.s().doc.as_ref().expect("a binary is open")
    }

    fn dir(&self) -> PathBuf {
        self.temp.path().join("w")
    }

    /// A file written outside the workspace folder.
    fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.temp.path().join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }

    /// Chooses `path` in the file panel, as the panel answers.
    fn pick_now(&mut self, path: &Path) {
        let choice = FileChoice {
            tag: FILE_TAG.into(),
            kind: PanelKind::Open,
            paths: vec![path.to_path_buf()],
        };
        self.rt
            .update(|app, act| crate::panes::on_file_choice(app, act, &choice));
    }

    /// Chooses `path` and waits until the pane shows it or says why not.
    fn pick(&mut self, path: &Path) {
        self.pick_now(path);
        self.until("the file to open", |s| {
            !matches!(s.load, Load::Running { .. })
        });
    }

    fn press(&mut self, key: &str) {
        assert!(self.rt.press_key(key), "{key} is not on screen");
        self.settle();
    }

    fn on_screen(&mut self, key: &str) -> bool {
        self.rt.rect_of(key).is_some()
    }

    fn failure(&self) -> String {
        match &self.s().load {
            Load::Failed { message, .. } => message.clone(),
            _ => panic!("the pane has no error"),
        }
    }
}

fn names(doc: &Doc) -> Vec<&str> {
    doc.sections.iter().map(|s| s.name.as_str()).collect()
}

fn has_string(doc: &Doc, text: &str) -> bool {
    doc.bin.string_table().iter().any(|s| s.value == text)
}

#[test]
fn an_elf_chosen_in_the_file_panel_shows_its_sections_symbols_and_strings() {
    let mut w = window();
    let (elf, fx) = elf_x86();
    let path = w.file("sample.elf", &elf);
    w.pick(&path);
    let doc = w.doc();
    assert_eq!(doc.summary.format, Format::Elf);
    assert_eq!(doc.path, path);
    assert!(names(doc).contains(&".text") && names(doc).contains(&".rodata"));
    assert!(has_string(doc, "hello penta"));
    assert!(
        doc.functions
            .iter()
            .any(|f| f.addr == fx.main && f.name == "main")
    );
    // The summary part names the protections the headers record.
    assert!(
        doc.summary.protections.iter().any(|p| p.name == "NX"),
        "{:?}",
        doc.summary.protections
    );
    for key in [
        "reverse-summary",
        "reverse-nav",
        "reverse-main",
        "reverse-protections",
    ] {
        assert!(w.on_screen(key), "{key}");
    }
    // The navigator's tables, one at a time.
    w.press("reverse-nav-tabs:1");
    assert!(w.on_screen("reverse-section:0"));
    w.press("reverse-nav-tabs:3");
    assert!(w.on_screen("reverse-string:0"));
    w.press("reverse-nav-tabs:2");
    assert!(w.on_screen("reverse-symbol:0"));
    // The listing is the default main view.
    assert!(w.on_screen("reverse-line-0"));
}

#[test]
fn a_mach_o_thin_and_universal_shows_imports_strings_and_a_slice_picker() {
    let mut w = window();
    let thin = macho_arm64();
    let path = w.file("thin", &thin);
    w.pick(&path);
    let doc = w.doc();
    assert_eq!(doc.summary.format, Format::MachO);
    assert!(
        names(doc).iter().any(|n| n.contains("__text")),
        "{:?}",
        names(doc)
    );
    assert!(doc.bin.import_table().iter().any(|i| i.name == "_puts"));
    assert!(has_string(doc, "hello arm"));
    assert!(
        !w.on_screen("reverse-slice:0"),
        "a thin file has no slice picker"
    );

    let universal = w.file("universal", &fat(&thin));
    w.pick(&universal);
    assert_eq!(w.doc().summary.fat_slices.len(), 2);
    assert_eq!(
        w.doc().summary.selected_slice,
        Some(1),
        "arm64 is read first"
    );
    assert!(w.on_screen("reverse-slice:0") && w.on_screen("reverse-slice:1"));
    w.press("reverse-slice:0");
    w.until("the other slice", |s| {
        s.doc
            .as_ref()
            .is_some_and(|d| d.summary.selected_slice == Some(0))
            && !matches!(s.load, Load::Running { .. })
    });
    assert!(has_string(w.doc(), "hello arm"));
    // The bytes of a universal file's slice are offset into the file.
    let doc = w.doc();
    assert_eq!(doc.bin.slice_start(), 0x1000);
}

#[test]
fn a_pe_shows_its_sections_imports_strings_and_protections() {
    let mut w = window();
    let (pe, _, _) = pe_x64();
    let path = w.file("sample.exe", &pe);
    w.pick(&path);
    let doc = w.doc();
    assert_eq!(doc.summary.format, Format::Pe);
    assert!(names(doc).contains(&".text"));
    assert!(
        doc.bin
            .import_table()
            .iter()
            .any(|i| i.name == "ExitProcess")
    );
    assert!(has_string(doc, "hello pe"));
    assert!(
        doc.summary
            .protections
            .iter()
            .any(|p| p.name == "Code signature")
    );
    // A PE's segments are its sections, so the navigator lists them once.
    assert_eq!(nav::section_count(doc), doc.sections.len());
}

#[test]
fn a_malformed_file_is_an_error_state_and_try_again_reads_the_same_path() {
    let mut w = window();
    let (elf, _) = elf_x86();
    for (name, bytes) in [
        ("empty", Vec::new()),
        ("text", b"this is not an executable file at all".to_vec()),
        ("truncated", elf[..40].to_vec()),
        ("cut-in-the-sections", elf[..elf.len() - 30].to_vec()),
    ] {
        let path = w.file(name, &bytes);
        w.pick(&path);
        assert!(w.s().doc.is_none(), "{name} opened");
        assert!(w.on_screen("reverse-error"), "{name}");
        assert!(!w.failure().is_empty(), "{name}");
    }
    // The file is fixed in place; Try again opens the same path, not a bare name.
    let path = w.file("cut-in-the-sections", &elf);
    w.press("reverse-error-retry");
    w.until("the retry", |s| !matches!(s.load, Load::Running { .. }));
    assert_eq!(w.doc().path, path);
    assert_eq!(w.doc().summary.format, Format::Elf);
}

#[test]
fn a_file_that_is_not_a_plain_file_is_refused_with_a_message_that_says_why() {
    let mut w = window();
    let folder = w.temp.path().join("a-folder");
    std::fs::create_dir(&folder).unwrap();
    w.pick(&folder);
    assert!(w.failure().contains("folder"), "{}", w.failure());
    assert!(w.on_screen("reverse-error"));

    #[cfg(unix)]
    {
        let (elf, _) = elf_x86();
        let real = w.file("real", &elf);
        let link = w.temp.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        w.pick(&link);
        assert!(w.failure().contains("symbolic link"), "{}", w.failure());

        let fifo = w.temp.path().join("fifo");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status();
        if made.is_ok_and(|s| s.success()) {
            w.pick(&fifo);
            assert!(
                w.failure().contains("not a regular file"),
                "{}",
                w.failure()
            );
        }
    }

    // Past the cap, said by the size and the limit; a sparse file costs the disk nothing.
    let big = w.temp.path().join("big");
    let f = std::fs::File::create(&big).unwrap();
    f.set_len(MAX_RE_BINARY_BYTES as u64 + 1).unwrap();
    drop(f);
    w.pick(&big);
    let why = w.failure();
    assert!(
        why.contains(&(MAX_RE_BINARY_BYTES + 1).to_string()),
        "{why}"
    );
    assert!(why.contains(&MAX_RE_BINARY_BYTES.to_string()), "{why}");
    assert!(w.s().doc.is_none());
}

#[test]
fn a_file_dropped_on_the_pane_is_opened_and_a_folder_dropped_is_refused() {
    let mut w = window();
    let (elf, _) = elf_x86();
    let path = w.file("dropped.elf", &elf);
    let r = w.rt.rect_of("reverse-pane").expect("the pane is on screen");
    let (x, y) = (r.x + r.w / 2.0, r.y + r.h / 2.0);
    assert!(w.rt.drop_files(vec![path.clone()], x, y));
    w.until("the dropped file", |s| s.doc.is_some());
    assert_eq!(w.doc().path, path);

    assert!(w.rt.drop_files(vec![w.temp.path().to_path_buf()], x, y));
    w.until("the folder to be refused", |s| {
        matches!(s.load, Load::Failed { .. })
    });
    assert!(w.failure().contains("folder"));
}

#[test]
fn choosing_a_string_marks_its_bytes_in_the_hex_view_and_the_view_opens_on_the_file() {
    let mut w = window();
    let (elf, _) = elf_x86();
    let path = w.file("sample.elf", &elf);
    w.pick(&path);
    // The Hex tab starts at the file's first byte.
    w.rt.update(|app, _| select_section(app, 2));
    w.settle();
    assert!(w.on_screen("reverse-hex-row:0"));
    assert_eq!(w.s().hex.base, 0);
    assert_eq!(w.doc().bin.file_bytes(0, 4), b"\x7fELF");

    w.rt.update(|app, _| select_section(app, 0));
    w.press("reverse-nav-tabs:3");
    let at = {
        let doc = w.doc();
        doc.string_rows
            .iter()
            .position(|&i| doc.bin.string_table()[i as usize].value == "hello penta")
            .expect("the string is listed")
    };
    w.press(&format!("reverse-string:{at}"));
    let (from, len) = w.s().hex.select.expect("the bytes are selected");
    assert_eq!(w.s().tab, Tab::Hex);
    assert_eq!(w.doc().bin.file_bytes(from, len as usize), b"hello penta");
    let first_row = ((from - w.s().hex.base) / HEX_ROW) as usize;
    assert!(w.on_screen(&format!("reverse-hex-row:{first_row}")));

    // A section chosen in the navigator marks its bytes as well.
    w.press("reverse-nav-tabs:1");
    w.press("reverse-section:0");
    let (sec_from, _) = w.s().hex.select.expect("the section's bytes are selected");
    let doc = w.doc();
    let first = &doc.segments[0];
    assert_eq!(sec_from, doc.bin.slice_start() + first.file_offset);
}

#[test]
fn a_binary_the_engine_cannot_disassemble_says_so_in_the_pane() {
    let mut w = window();
    // A MIPS ELF: the structure is read, the code is not.
    let mips = elf64(0x08, ELF_TEXT, &[0u8; 16], b"\0abcd efgh\0", &[]);
    let path = w.file("sample.mips", &mips);
    w.pick(&path);
    assert!(!w.doc().summary.arch.disassembles());
    assert!(w.on_screen("reverse-code-none"));
    w.press("reverse-nav-tabs:0");
    assert!(w.on_screen("reverse-functions-none"));
    // Everything that does not need an instruction set still reads the file.
    w.press("reverse-nav-tabs:1");
    assert!(w.on_screen("reverse-section:0"));
}

#[test]
fn the_open_popover_lists_recent_files_and_the_workspace_folder() {
    let mut w = window();
    // A binary in the workspace folder itself, not its hidden data folder.
    let (elf, _) = elf_x86();
    std::fs::write(w.dir().join("tool.elf"), &elf).unwrap();
    let picked = w.file("elsewhere.elf", &elf);
    w.pick(&picked);
    w.press("reverse-open");
    w.until("the folder to be listed", |s| s.files.is_some());
    assert!(w.on_screen("reverse-open-panel"));
    assert!(
        w.on_screen("reverse-recent-0"),
        "the file just opened is listed"
    );
    assert!(w.on_screen("reverse-open-file-0"));
    let listed: Vec<String> = match &w.s().files {
        Some(Ok(files)) => files.iter().map(|f| f.shown.clone()).collect(),
        other => panic!("{other:?}"),
    };
    assert!(listed.contains(&"tool.elf".to_string()), "{listed:?}");
    assert_eq!(w.s().recent, vec![picked.display().to_string()]);
}

#[cfg(target_os = "macos")]
#[test]
fn the_system_ls_opens_with_sections_imports_strings_and_a_signature() {
    let ls = Path::new("/bin/ls");
    if !ls.is_file() {
        return;
    }
    let mut w = window();
    w.pick(ls);
    let doc = w.doc();
    assert_eq!(doc.summary.format, Format::MachO);
    assert!(
        names(doc).iter().any(|n| n.contains("__text")),
        "{:?}",
        names(doc)
    );
    assert!(!doc.bin.import_table().is_empty());
    assert!(!doc.bin.string_table().is_empty());
    assert!(doc.summary.protections.iter().any(|p| p.name == "PIE"));
    assert!(doc.bin.signature().is_some(), "a system binary is signed");
}

#[cfg(target_os = "macos")]
#[test]
fn an_ad_hoc_signed_copy_reports_an_ad_hoc_signature() {
    let (temp, _dir, hello) = fixture_workspace();
    let copy = temp.path().join("signed");
    std::fs::copy(&hello, &copy).unwrap();
    let signed = std::process::Command::new("codesign")
        .args(["--force", "-s", "-"])
        .arg(&copy)
        .output();
    let Ok(out) = signed else { return };
    if !out.status.success() {
        return;
    }
    let mut w = window();
    w.pick(&copy);
    let sig = w.doc().bin.signature().expect("the signature is read");
    assert_eq!(sig.kind, SignatureKind::AdHoc);
}

// ---- A large file --------------------------------------------------------------------------

/// A 100 MiB ELF: its code, and a data section of zeros with a short string every 4 KiB.
fn big_elf() -> Vec<u8> {
    let fx = penta_core::re::samples::x86_code(ELF_TEXT, ELF_RODATA + 8);
    let mut data = vec![0u8; 100 << 20];
    for (i, chunk) in data.chunks_mut(4096).enumerate() {
        let s = format!("string number {i}");
        chunk[..s.len()].copy_from_slice(s.as_bytes());
    }
    elf64(0x3e, fx.main, &fx.code, &data, &[("main", fx.main, 2u8)])
}

#[test]
fn a_100_mib_file_opens_off_the_ui_thread_and_its_tables_build_only_the_rows_in_sight() {
    let mut w = window();
    let path = w.file("big.elf", &big_elf());
    assert!(std::fs::metadata(&path).unwrap().len() > 100 << 20);

    w.pick_now(&path);
    assert!(
        matches!(w.s().load, Load::Running { .. }),
        "the read and the analysis run on a worker, not in the handler"
    );
    w.rt.frame();
    assert!(
        w.on_screen("reverse-loading-state"),
        "the window draws while the worker runs"
    );
    w.until("the big file", |s| !matches!(s.load, Load::Running { .. }));
    assert_eq!(w.doc().summary.format, Format::Elf);
    assert!(w.doc().bin.string_table().len() >= 25_000);

    // Strings: tens of thousands of rows are held, a screenful is built.
    w.press("reverse-nav-tabs:3");
    w.sink.rows_built();
    w.settle();
    let held = w.doc().string_rows.len();
    assert!(held >= 25_000);
    w.rt.update(|_, _| {});
    w.rt.frame();
    let built = w.sink.rows_built();
    assert!(built < 200, "built {built} rows for {held} strings");
    assert!(w.on_screen("reverse-string:0"));
    assert!(!w.on_screen(&format!("reverse-string:{}", held - 1)));

    // Hex: one window of a hundred megabytes, a screenful of rows.
    w.rt.update(|app, _| select_section(app, 2));
    w.settle();
    w.sink.rows_built();
    w.rt.frame();
    let built = w.sink.rows_built();
    assert!(built < 200, "built {built} hex rows");
    assert!(w.on_screen("reverse-hex-row:0"));
    let rows = (HEX_WINDOW / HEX_ROW) as usize;
    assert!(!w.on_screen(&format!("reverse-hex-row:{}", rows - 1)));

    // Going to an offset near the end of the file opens its window there.
    let end = w.doc().bin.file_len();
    w.rt.update(|app, _| {
        app.reverse.hex.goto = format!("{:x}", end - 100);
        goto_offset(app);
    });
    w.settle();
    assert!(w.s().hex.base > end - HEX_WINDOW - HEX_ROW);
    assert!(w.on_screen(&format!(
        "reverse-hex-row:{}",
        (end - 100 - w.s().hex.base) / HEX_ROW
    )));
}
