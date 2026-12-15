#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use penta_core::code_review::GitMarks;
use weft::Act;

use super::doc::{Content, HEAD_LIMIT, VIEW_LIMIT, read_view};
use super::tree::{Entry, Git, View, list, rows};
use super::*;
use crate::panes::notes::write_confined_workspace_file;

/// A workspace folder with a file outside it that must never be reached.
fn fixture() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("ws");
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("secret.txt"), "secret").unwrap();
    std::fs::write(ws.join("inside.txt"), "hello").unwrap();
    (tmp, ws, outside)
}

#[cfg(unix)]
#[test]
fn reads_and_writes_outside_the_workspace_are_refused() {
    let (_tmp, ws, outside) = fixture();
    std::os::unix::fs::symlink(outside.join("secret.txt"), ws.join("link.txt")).unwrap();
    std::os::unix::fs::symlink(&outside, ws.join("outdir")).unwrap();
    let absolute = outside.join("secret.txt").display().to_string();

    assert_eq!(
        read_view(&ws, "inside.txt").unwrap(),
        Content::Text("hello".into())
    );
    for bad in [
        "../outside/secret.txt",
        "sub/../../outside/secret.txt",
        absolute.as_str(),
        "link.txt",
        "outdir/secret.txt",
    ] {
        assert!(
            read_view(&ws, bad).is_err(),
            "read of {bad} must be refused"
        );
        assert!(
            write_confined_workspace_file(&ws, bad, "changed").is_err(),
            "write to {bad} must be refused"
        );
    }
    assert_eq!(
        std::fs::read_to_string(outside.join("secret.txt")).unwrap(),
        "secret"
    );
    // The listing shows neither link.
    let names: Vec<String> = list(&ws).unwrap().into_iter().map(|e| e.path).collect();
    assert_eq!(names, ["inside.txt"]);
}

#[test]
fn a_file_over_the_cap_shows_only_its_head_and_a_binary_one_is_described() {
    let (_tmp, ws, _) = fixture();
    let cap = VIEW_LIMIT as usize;
    let mut big = vec![b'a'; cap + 1];
    big[HEAD_LIMIT as usize - 1] = b'\n';
    std::fs::write(ws.join("big.log"), &big).unwrap();
    let mut bigbin = vec![b'a'; cap + 1];
    bigbin[10] = 0;
    std::fs::write(ws.join("big.bin"), &bigbin).unwrap();
    std::fs::write(ws.join("blob.bin"), [0x7f, b'E', b'L', b'F', 0, 1, 2]).unwrap();
    std::fs::write(ws.join("latin.txt"), [0xe9, 0xe8, 0xff]).unwrap();
    std::fs::write(ws.join("edge.txt"), vec![b'b'; cap]).unwrap();

    // One byte over: not loaded whole, its size is known, only the head is read.
    let Content::Large { bytes, head } = read_view(&ws, "big.log").unwrap() else {
        panic!("a file over the cap is Large");
    };
    assert_eq!(bytes, Some(VIEW_LIMIT + 1));
    assert_eq!(head.len(), HEAD_LIMIT as usize);
    // At the cap exactly: loaded, editable text.
    assert!(matches!(read_view(&ws, "edge.txt").unwrap(), Content::Text(t) if t.len() == cap));
    // A long file that starts with a NUL shows no head.
    assert!(
        matches!(read_view(&ws, "big.bin").unwrap(), Content::Large { head, .. } if head.is_empty())
    );
    assert_eq!(
        read_view(&ws, "blob.bin").unwrap(),
        Content::Binary { bytes: 7 }
    );
    assert_eq!(
        read_view(&ws, "latin.txt").unwrap(),
        Content::Binary { bytes: 3 }
    );
}

#[test]
fn a_line_is_found_by_its_number() {
    let text = "one\ntwo\n\nfour";
    assert_eq!(line_range(text, 1), (0, 3));
    assert_eq!(line_range(text, 2), (4, 7));
    assert_eq!(line_range(text, 3), (8, 8));
    assert_eq!(line_range(text, 4), (9, 13));
    assert_eq!(
        line_range(text, 99),
        (9, 13),
        "past the end is the last line"
    );
    assert_eq!(line_range(text, 0), (0, 3));
}

fn entry(path: &str, dir: bool) -> Entry {
    Entry {
        path: path.to_string(),
        dir,
        bytes: 0,
    }
}

fn names(rows: &[tree::Row]) -> Vec<&str> {
    rows.iter().map(|r| r.path.as_str()).collect()
}

#[test]
fn the_tree_filters_dims_ignored_entries_and_marks_git_changes() {
    let entries = vec![
        entry("docs", true),
        entry("docs/Report.md", false),
        entry("docs/notes.txt", false),
        entry(".env", false),
        entry("target", true),
        entry("target/out.bin", false),
        entry("src", true),
        entry("src/main.rs", false),
    ];
    let git = Git::from_marks(GitMarks {
        changed: vec![("src/main.rs".into(), 'M'), ("docs/notes.txt".into(), '?')],
        ignored: vec!["target/".into()],
        truncated: false,
    });
    let folded = BTreeSet::new();
    let view = |filter: &'static str, hidden: bool, folded: &BTreeSet<String>| {
        rows(
            &entries,
            &View {
                root: "",
                filter,
                hidden,
                folded,
                git: &git,
            },
        )
    };

    // Hidden files are left out unless asked for.
    let all = view("", false, &folded);
    assert!(!names(&all).contains(&".env"));
    assert!(names(&view("", true, &folded)).contains(&".env"));

    // Ignored entries are dimmed, changed ones carry git's mark, and a folder with a change
    // inside carries one too.
    let by = |p: &str| all.iter().find(|r| r.path == p).unwrap();
    assert!(by("target").dimmed && by("target/out.bin").dimmed);
    assert!(!by("src").dimmed);
    assert_eq!(by("src/main.rs").mark, Some('M'));
    assert_eq!(by("src").mark, Some('M'));
    assert_eq!(by("docs/notes.txt").mark, Some('?'));
    assert_eq!(by("docs/Report.md").mark, None);

    // A filter keeps the files whose name has the words, in any case, and the folders to them.
    assert_eq!(
        names(&view("report", false, &folded)),
        ["docs", "docs/Report.md"]
    );
    assert!(view("zzz", false, &folded).is_empty());

    // A folded folder hides what is in it; the filter opens it again.
    let folded: BTreeSet<String> = ["docs".to_string()].into();
    let shown = view("", false, &folded);
    assert!(!names(&shown).contains(&"docs/Report.md"));
    assert!(!shown.iter().find(|r| r.path == "docs").unwrap().open);
    assert!(names(&view("report", false, &folded)).contains(&"docs/Report.md"));

    // Rooted at a folder, the tree starts there.
    let sub = rows(
        &entries,
        &View {
            root: "docs",
            filter: "",
            hidden: false,
            folded: &BTreeSet::new(),
            git: &git,
        },
    );
    assert_eq!(names(&sub), ["docs/Report.md", "docs/notes.txt"]);
    assert_eq!(sub[0].depth, 0);
}

fn app_over(ws: &Path) -> App {
    let tmp_root = ws.parent().unwrap().join("home");
    penta_core::init_workspace(&tmp_root.join(".penta/workspace"), "t", &[]).unwrap();
    App::new(&tmp_root, true)
}

/// A path a tool printed opens in a File tab only when it is a file inside the workspace.
#[test]
fn a_printed_path_opens_only_inside_the_workspace() {
    let tmp = tempfile::tempdir().unwrap();
    let mut app = app_over(&tmp.path().join("x"));
    let ws = app.host.as_ref().unwrap().workspace_dir.clone();
    std::fs::write(ws.join("scan.txt"), "found").unwrap();
    std::fs::create_dir_all(ws.join("dir")).unwrap();
    let outside = tmp.path().join("elsewhere.txt");
    std::fs::write(&outside, "no").unwrap();
    let act = &mut Act::default();

    assert!(open_path(&mut app, act, Path::new("scan.txt"), None).is_ok());
    assert!(open_path(&mut app, act, &ws.join("scan.txt"), Some(3)).is_ok());
    assert_eq!(
        app.files.docs[0].line,
        Some(3),
        "the line waits for the read"
    );
    apply_read(&mut app.files.docs[0], read_view(&ws, "scan.txt"));
    show_line(&mut app.files.docs[0], act);
    assert_eq!(app.files.docs[0].line, None, "and is shown once");
    assert!(
        app.files.docs[0].editing,
        "selecting it needs the editor's field"
    );
    assert_eq!(app.files.docs.len(), 1, "the same file is one tab");
    assert_eq!(tab_title(&app), "scan.txt");
    for bad in [
        outside.as_path(),
        Path::new("../elsewhere.txt"),
        Path::new("dir"),
        Path::new("missing.txt"),
    ] {
        assert!(
            open_path(&mut app, act, bad, None).is_err(),
            "{} must not open",
            bad.display()
        );
    }
    assert_eq!(app.files.docs.len(), 1);
}

/// Edits are kept until saved; closing with unsaved edits asks first; saving writes the file
/// and reopening shows the saved text.
#[test]
fn edits_are_guarded_saved_and_read_back() {
    let tmp = tempfile::tempdir().unwrap();
    let mut app = app_over(&tmp.path().join("x"));
    let ws = app.host.as_ref().unwrap().workspace_dir.clone();
    std::fs::write(ws.join("a.txt"), "one").unwrap();
    let act = &mut Act::default();
    open_in_tab(&mut app, act, "a.txt");
    // The read runs on the runtime in the app; here it is applied as it would be.
    let doc = &mut app.files.docs[0];
    apply_read(doc, read_view(&ws, "a.txt"));
    assert_eq!(doc.text, "one");

    edit(&mut app, "two".to_string());
    assert!(app.files.docs[0].dirty);
    close_doc(&mut app, 0);
    assert_eq!(
        app.files.closing.as_deref(),
        Some("a.txt"),
        "closing asks first"
    );
    assert_eq!(app.files.docs.len(), 1);

    write_confined_workspace_file(&ws, "a.txt", &app.files.docs[0].text.clone()).unwrap();
    app.files.docs[0].saved = "two".to_string();
    app.files.docs[0].dirty = false;
    app.files.closing = None;
    close_doc(&mut app, 0);
    assert!(app.files.docs.is_empty(), "a saved file closes at once");

    open_in_tab(&mut app, act, "a.txt");
    apply_read(&mut app.files.docs[0], read_view(&ws, "a.txt"));
    assert_eq!(app.files.docs[0].text, "two");
}

/// What is written is the file's own text: a byte order mark comes back, and a file with
/// U+FEFF inside is not edited, so neither loses a character. Display never touches the file.
#[test]
fn a_save_is_byte_exact_for_a_bom_and_for_feff_inside() {
    let (_tmp, ws, _) = fixture();
    let with_bom = "\u{feff}# title\nbody\n";
    let inside = "a\u{feff}b\nc\n";
    std::fs::write(ws.join("bom.md"), with_bom).unwrap();
    std::fs::write(ws.join("inside.md"), inside).unwrap();

    let mut doc = Doc::new("bom.md");
    apply_read(&mut doc, read_view(&ws, "bom.md"));
    assert_eq!(doc.text, "# title\nbody\n", "the mark is not shown");
    assert!(!doc.locked);
    assert_eq!(on_disk(&doc), with_bom);
    doc.text.push_str("more\n");
    write_confined_workspace_file(&ws, "bom.md", &on_disk(&doc)).unwrap();
    assert_eq!(
        std::fs::read(ws.join("bom.md")).unwrap(),
        format!("{with_bom}more\n").into_bytes()
    );

    // Unedited, the written file is the same bytes.
    let mut doc = Doc::new("inside.md");
    apply_read(&mut doc, read_view(&ws, "inside.md"));
    assert!(
        doc.locked,
        "U+FEFF inside cannot be shown, so it is not edited"
    );
    assert_eq!(doc.text, "ab\nc\n");
    let mut app = app_over(&ws);
    app.files.docs.push(doc);
    app.files.active = 0;
    edit(&mut app, "changed".to_string());
    assert_eq!(app.files.docs[0].text, "ab\nc\n", "the edit is refused");
    assert!(!app.files.docs[0].dirty);
    // Saving a plain file leaves its characters alone too.
    std::fs::write(ws.join("plain.txt"), "plain \u{2603}\n").unwrap();
    let mut plain = Doc::new("plain.txt");
    apply_read(&mut plain, read_view(&ws, "plain.txt"));
    assert_eq!(on_disk(&plain), "plain \u{2603}\n");
}
