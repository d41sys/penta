#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use domain::code_review::GitMarks;
use weft::{Act, QuitReason, Runtime};

use super::doc::{Content, HEAD_LIMIT, VIEW_LIMIT, read_view};
use super::tree::{Entry, Git, View, list, rows};
use super::*;
use crate::backend::workspace_catalog::create_workspace_dir;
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
    domain::init_workspace(&tmp_root.join(".penta/workspace"), "t", &[]).unwrap();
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

/// The app over a new workspace whose file `a.txt` says "one" on disk and, with `edited`, "two"
/// in the editor.
fn editing(home: &Path, edited: bool) -> (Runtime<App>, PathBuf) {
    let folder = create_workspace_dir(&home.join("w"), "W").unwrap();
    let app = App::new(&folder, true);
    let mut rt = Runtime::new(app, crate::view, (1280.0, 800.0), 1.0, false);
    crate::setup(&mut rt, true);
    let ws = rt.state().host.as_ref().unwrap().workspace_dir.clone();
    std::fs::write(ws.join("a.txt"), "one").unwrap();
    rt.update(|app, act| open_in_tab(app, act, "a.txt"));
    settle(&mut rt);
    if edited {
        rt.update(|app, _| edit(app, "two".to_string()));
    }
    (rt, ws)
}

fn settle(rt: &mut Runtime<App>) {
    while rt.run_proxied() > 0 {}
    rt.advance(0.5);
}

fn press(rt: &mut Runtime<App>, key: &str) {
    assert!(rt.press_key(key), "{key} is there to press");
    settle(rt);
}

/// A way to lose the open files: how it is asked for, and whether it happened.
struct Way {
    name: &'static str,
    ask: fn(&mut Runtime<App>, &Path),
    done: fn(&App, &Path) -> bool,
}

const WAYS: [Way; 6] = [
    Way {
        name: "quit",
        ask: |rt, _| {
            rt.quit_for(QuitReason::User);
        },
        done: |app, _| app.exited,
    },
    Way {
        name: "log out",
        ask: |rt, _| {
            rt.quit_for(QuitReason::Logout);
        },
        done: |app, _| app.exited,
    },
    Way {
        name: "close the window",
        ask: |rt, _| {
            rt.close_by_person();
        },
        done: |app, _| app.exited,
    },
    Way {
        name: "switch workspace",
        ask: |rt, home| {
            let other = home.join("other");
            if !other.exists() {
                create_workspace_dir(&other, "Other").unwrap();
            }
            rt.update(|app, act| app.switch_workspace(act, other));
        },
        done: |app, _| app.host.as_ref().unwrap().name() == "Other",
    },
    Way {
        name: "create a workspace",
        ask: |rt, home| {
            let new = home.join("new").display().to_string();
            rt.update(|app, act| {
                app.set_new_workspace_name("New".to_string());
                app.set_new_workspace_path(new);
                app.create_and_open_workspace(act);
            });
        },
        done: |_, home| home.join("new").exists(),
    },
    Way {
        name: "close the file",
        ask: |rt, _| rt.update(|app, act| close_doc(app, act, 0)),
        done: |app, _| app.files.docs.is_empty(),
    },
];

#[test]
fn unsaved_edits_are_never_lost_without_asking() {
    for Way { name, ask, done } in WAYS {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path();
        let (mut rt, ws) = editing(home, true);
        let disk = || std::fs::read_to_string(ws.join("a.txt")).unwrap();
        let kept = |rt: &Runtime<App>, what: &str| {
            let app = rt.state();
            assert!(!done(app, home), "{name}: {what} stays");
            assert_eq!(app.files.docs[0].text, "two", "{name}: {what}");
            assert!(app.files.docs[0].dirty, "{name}: {what}");
            assert!(app.files.leaving.is_none(), "{name}: {what}");
        };

        ask(&mut rt, home);
        settle(&mut rt);
        assert!(!done(rt.state(), home), "{name} asks first");
        press(&mut rt, "files-unsaved-dismiss");
        kept(&rt, "Cancel");
        assert_eq!(disk(), "one", "{name}");

        // Another program wrote the file: its version is not replaced.
        std::fs::write(ws.join("a.txt"), "theirs").unwrap();
        ask(&mut rt, home);
        settle(&mut rt);
        press(&mut rt, "files-unsaved-primary");
        kept(&rt, "a file changed on disk");
        assert_eq!(disk(), "theirs", "{name}");
        let said = |rt: &Runtime<App>| rt.state().toasts.shown().last().unwrap().text.clone();
        assert!(said(&rt).contains("changed on disk"), "{name}");

        // The file cannot be written.
        std::fs::remove_file(ws.join("a.txt")).unwrap();
        std::fs::create_dir(ws.join("a.txt")).unwrap();
        ask(&mut rt, home);
        settle(&mut rt);
        press(&mut rt, "files-unsaved-primary");
        kept(&rt, "a failed write");
        std::fs::remove_dir(ws.join("a.txt")).unwrap();
        std::fs::write(ws.join("a.txt"), "one").unwrap();

        ask(&mut rt, home);
        settle(&mut rt);
        press(&mut rt, "files-unsaved-primary");
        assert!(done(rt.state(), home), "{name} goes on after Save");
        assert_eq!(disk(), "two", "{name}");

        // Also with the File pane closed, where the edits are out of sight.
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path();
        let (mut rt, ws) = editing(home, true);
        rt.update(|app, act| app.close_pane(act, Pane::File));
        ask(&mut rt, home);
        settle(&mut rt);
        assert!(!done(rt.state(), home), "{name} asks first");
        press(&mut rt, "files-unsaved-secondary");
        assert!(done(rt.state(), home), "{name} goes on without saving");
        assert_eq!(std::fs::read_to_string(ws.join("a.txt")).unwrap(), "one");

        let temp = tempfile::tempdir().unwrap();
        let (mut rt, _ws) = editing(temp.path(), false);
        ask(&mut rt, temp.path());
        assert!(done(rt.state(), temp.path()), "{name}: nothing to ask");
    }
}

/// Save saves every open file, and one that fails keeps the app open with the others saved.
#[test]
fn quitting_saves_every_edited_file_or_stays() {
    let temp = tempfile::tempdir().unwrap();
    let (mut rt, ws) = editing(temp.path(), true);
    std::fs::write(ws.join("b.txt"), "one").unwrap();
    rt.update(|app, act| open_in_tab(app, act, "b.txt"));
    settle(&mut rt);
    rt.update(|app, _| edit(app, "two".to_string()));
    std::fs::write(ws.join("a.txt"), "theirs").unwrap();

    rt.quit_for(QuitReason::User);
    settle(&mut rt);
    press(&mut rt, "files-unsaved-primary");
    let app = rt.state();
    assert!(!app.exited);
    assert_eq!(tab_title(app), "a.txt", "the file not saved is shown");
    assert!(app.files.docs[0].dirty && !app.files.docs[1].dirty);
    assert_eq!(std::fs::read_to_string(ws.join("b.txt")).unwrap(), "two");

    // Save on the file itself replaces the other version, and nothing is left to ask.
    press(&mut rt, "files-save");
    assert_eq!(std::fs::read_to_string(ws.join("a.txt")).unwrap(), "two");
    assert!(rt.quit_for(QuitReason::User));
}

/// A file edited while "Stop and quit" waits is asked about too; what was already given up is
/// not asked about again, and nor are the jobs.
#[test]
fn a_file_edited_while_the_jobs_question_is_open_is_not_lost() {
    let routes = [
        (&WAYS[0], "extensions-exit-primary"),
        (&WAYS[2], "extensions-exit-primary"),
        (&WAYS[3], "extensions-switch-primary"),
    ];
    for (Way { name, ask, done }, stop) in routes {
        for edited_again in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let home = temp.path();
            let (mut rt, ws) = editing(home, true);
            rt.update(|app, _| crate::panes::extensions::start_endless_job(app));
            ask(&mut rt, home);
            settle(&mut rt);
            press(&mut rt, "files-unsaved-secondary");
            assert!(!done(rt.state(), home), "{name} asks about the job");
            if edited_again {
                rt.update(|app, _| edit(app, "three".to_string()));
            }
            press(&mut rt, stop);
            if edited_again {
                assert!(!done(rt.state(), home), "{name} asks about the new edit");
                press(&mut rt, "files-unsaved-primary");
                assert_eq!(std::fs::read_to_string(ws.join("a.txt")).unwrap(), "three");
            }
            assert!(done(rt.state(), home), "{name} asks nothing twice");
        }
    }

    // "Don't save" counts for one try: after Cancel on the jobs, the next quit asks again.
    let temp = tempfile::tempdir().unwrap();
    let (mut rt, _ws) = editing(temp.path(), true);
    rt.update(|app, _| crate::panes::extensions::start_endless_job(app));
    rt.quit_for(QuitReason::User);
    settle(&mut rt);
    press(&mut rt, "files-unsaved-secondary");
    press(&mut rt, "extensions-exit-dismiss");
    rt.quit_for(QuitReason::User);
    assert!(is_asking(rt.state()));
}

/// Cmd-W under a dialog of the window would close a tab the person cannot see.
#[test]
fn a_shortcut_does_not_reach_the_tab_behind_a_dialog() {
    type Cover = fn(&mut App, &mut Act);
    let covers: [(&str, Cover); 5] = [
        ("unsaved files", |app, act| close_doc(app, act, 0)),
        ("settings", crate::panes::settings::open),
        ("crash notice", |app, _| {
            app.crash_report = Some(PathBuf::from("crash.txt"));
        }),
        ("response as a page", |app, _| {
            // Neither a page nor a picture: the dialog says so, and no browser starts.
            let response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}";
            let msg = crate::panes::message::Message::from_raw(
                "https://shop.test/",
                "GET / HTTP/1.1\r\n\r\n".into(),
                Some(response.into()),
                "Test",
            );
            crate::panes::message::page::open(app, &msg);
        }),
        ("request as it is sent", |app, _| {
            app.tag_preview = Some(crate::panes::editor::tags::Preview {
                title: "ui.close",
                shown: Err("no".into()),
            });
        }),
    ];
    let close_tab = weft::KeyEvent::new("w").cmd();
    for (name, cover) in covers {
        let temp = tempfile::tempdir().unwrap();
        let (mut rt, _ws) = editing(temp.path(), true);
        let tabs = rt.state().shell.tabs.len();
        rt.update(cover);
        settle(&mut rt);
        rt.key_down(&close_tab);
        settle(&mut rt);
        assert_eq!(rt.state().shell.tabs.len(), tabs, "{name}");
    }

    let temp = tempfile::tempdir().unwrap();
    let (mut rt, _ws) = editing(temp.path(), true);
    let tabs = rt.state().shell.tabs.len();
    rt.key_down(&close_tab);
    settle(&mut rt);
    assert_eq!(
        rt.state().shell.tabs.len(),
        tabs - 1,
        "with nothing over it"
    );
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
    assert_eq!(on_disk(&doc, &doc.text), with_bom);
    doc.text.push_str("more\n");
    write_confined_workspace_file(&ws, "bom.md", &on_disk(&doc, &doc.text)).unwrap();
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
    assert_eq!(on_disk(&plain, &plain.text), "plain \u{2603}\n");
}
