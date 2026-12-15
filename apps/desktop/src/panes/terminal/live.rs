//! The Terminal over a real shell (`/bin/sh`), driven as a person would: a program that
//! addresses the cursor draws where it asked, `less` and `vi` put up their full screens and
//! give the shell's screen back when they quit, a shell that ends offers Restart, and a shell
//! that cannot start says why. With `PENTA_TERMINAL_TREES=<dir>` each state's tree is written
//! there, at three sizes in both themes, for the layout lint's `trees` test.

use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use penta_core::{WorkspaceStore, init_workspace};
use weft::Runtime;
use weft::script::{Options, run};

use super::{INPUT_KEY, Life, line_text};
use crate::App;

/// A workspace whose Settings › Terminal › Shell is `shell`, in a folder removed with the guard.
fn workspace(shell: &str) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("lab");
    let layout = init_workspace(&folder.join(".penta/workspace"), "lab", &[]).unwrap();
    let store = WorkspaceStore::open(&layout.db_file).unwrap();
    let prefs = serde_json::json!({ "shell": shell }).to_string();
    store.set_kv("weft_terminal_prefs", &prefs, 1).unwrap();
    (dir, folder)
}

fn runtime(folder: &Path) -> Runtime<App> {
    let mut rt = Runtime::new(
        App::new(folder, true),
        crate::view,
        (1280.0, 800.0),
        1.0,
        false,
    );
    crate::setup(&mut rt, true);
    rt
}

fn step(rt: &mut Runtime<App>, folder: &Path, source: &str) {
    let mut opts = Options::new("terminal-live", folder);
    opts.pictures = false;
    if let Err(e) = run(rt, source, &opts) {
        panic!("{e}\nin:\n{source}");
    }
}

fn until(rt: &mut Runtime<App>, what: &str, done: impl FnMut(&App) -> bool) {
    until_for(rt, what, Duration::from_secs(45), done);
}

/// [`until`] with its own time limit, for floods that take seconds to parse in a dev build.
fn until_for(
    rt: &mut Runtime<App>,
    what: &str,
    limit: Duration,
    mut done: impl FnMut(&App) -> bool,
) {
    let deadline = Instant::now() + limit;
    loop {
        rt.run_proxied();
        if done(rt.state()) {
            return;
        }
        let shown = rt
            .state()
            .terminal
            .active_tab()
            .map(|t| t.screen.text())
            .unwrap_or_default();
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {what}; the screen shows:\n{shown}"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

/// Screen row `r` of the active session, as text.
fn screen_row(app: &App, r: u16) -> String {
    app.terminal
        .active_tab()
        .map(|t| line_text(&t.screen.line(r, None)))
        .unwrap_or_default()
}

/// The first screen row of the active session that holds `words`.
fn find_row(app: &App, words: &str) -> Option<u16> {
    let rows = app.terminal.active_tab()?.screen.size().1;
    (0..rows).find(|r| screen_row(app, *r).contains(words))
}

/// The steps that find the `hi` drawn at column 10 on the shell's screen. A taller or shorter
/// window (the trees go through three sizes) moves rows between the screen and the scrollback,
/// as in any terminal, so the row is looked up rather than assumed.
fn hi_is_drawn(app: &App) -> String {
    const HI: &str = "         hi";
    let tab = app.terminal.active_tab().unwrap();
    let rows = tab.screen.size().1;
    let key = (0..rows)
        .find(|r| line_text(&tab.screen.line(*r, None)).starts_with(HI))
        .map(|r| format!("terminal-screen-{r}:0"))
        .or_else(|| {
            (0..tab.screen.history_len())
                .find(|i| {
                    tab.screen
                        .history_line(*i)
                        .is_some_and(|l| line_text(l).starts_with(HI))
                })
                .map(|i| format!("terminal-history-{}:0", tab.screen.history_id(i)))
        })
        .unwrap_or_else(|| panic!("hi is gone from the shell's screen:\n{}", tab.screen.text()));
    format!("tick 100\nsettle\nexpect {key} text contains hi\n")
}

fn alternate(app: &App) -> bool {
    app.terminal
        .active_tab()
        .is_some_and(|t| t.screen.alternate())
}

/// The steps that write the trees of state `name` when `PENTA_TERMINAL_TREES` names a folder.
fn trees(name: &str) -> String {
    let Some(dir) = std::env::var_os("PENTA_TERMINAL_TREES").map(PathBuf::from) else {
        return String::new();
    };
    std::fs::create_dir_all(&dir).unwrap();
    let mut s = String::new();
    for theme in ["light", "dark"] {
        let on = if theme == "dark" { "on" } else { "off" };
        for (w, h) in [(1512, 949), (1280, 800), (900, 600)] {
            let file = dir.join(format!("terminal-{name}-{w}x{h}-{theme}.json"));
            s.push_str(&format!(
                "dark {on}\nsize {w} {h}\nsettle\ntree {}\n",
                file.display()
            ));
        }
    }
    s.push_str("dark off\nsize 1280 800\nsettle\n");
    s
}

const OPEN_TERMINAL: &str = "size 1280 800\na11y on\nsettle\nkey k cmd\ntick 100\nsettle\ntype Terminal\ntick 100\nkey Enter\ntick 300\nsettle\n";

#[test]
fn programs_that_address_the_cursor_draw_where_they_asked() {
    let (_guard, folder) = workspace("/bin/sh");
    std::fs::write(
        folder.join("notes.txt"),
        "PENTA LESS LINE 1\nPENTA LESS LINE 2\nPENTA LESS LINE 3\n",
    )
    .unwrap();
    let mut rt = runtime(&folder);
    step(&mut rt, &folder, OPEN_TERMINAL);
    until(&mut rt, "the shell's prompt", |app| {
        app.terminal
            .active_tab()
            .is_some_and(|t| t.life == Life::Running && !t.screen.text().trim().is_empty())
    });
    step(&mut rt, &folder, &trees("running"));

    // Clear the screen and draw at row 5, column 10.
    step(
        &mut rt,
        &folder,
        &format!("focus {INPUT_KEY}\ntype printf '\\033[2J\\033[5;10Hhi'\nkey Enter\n"),
    );
    until(&mut rt, "hi at row 5, column 10", |app| {
        screen_row(app, 4).starts_with("         hi")
    });
    step(
        &mut rt,
        &folder,
        "tick 100\nsettle\nexpect terminal-screen-4:0 text contains hi\n\
         expect-missing terminal-screen-0:0\nexpect-missing terminal-screen-3:0\n",
    );
    // The command line lies over the cursor, at the end of the prompt drawn after `hi`.
    let (cursor_row, cursor_col) = rt.state().terminal.tabs[0].screen.cursor_position();
    assert_eq!(cursor_row, 4);
    let row_rect = rt.rect_of("terminal-screen-4").unwrap();
    let hi = rt.rect_of("terminal-screen-4:0").unwrap();
    let field = rt.rect_of(INPUT_KEY).unwrap();
    let cell_w = hi.w / f32::from(cursor_col);
    assert!(
        (field.x - (row_rect.x + f32::from(cursor_col) * cell_w)).abs() < 1.0,
        "the field starts at the cursor's column: {field:?} on {hi:?}"
    );
    assert!(
        ((field.y + field.h / 2.0) - (row_rect.y + row_rect.h / 2.0)).abs() < 1.0,
        "the field is centred on the cursor's row: {field:?} on {row_rect:?}"
    );

    // `less` puts up its own screen and gives the shell's back when it quits. The environment's
    // `LESS` may hold `-X` (no alternate screen) or `-F`: put both back to less's defaults.
    step(&mut rt, &folder, "type less -+F -+X notes.txt\nkey Enter\n");
    until(&mut rt, "less's screen", |app| {
        alternate(app) && find_row(app, "notes.txt (END)").is_some()
    });
    // less starts a short file at the foot of its screen, as it does in any terminal.
    let first = find_row(rt.state(), "PENTA LESS LINE 1").unwrap();
    step(
        &mut rt,
        &folder,
        &format!(
            "tick 100\nsettle\nexpect terminal-screen-{first}:0 text = PENTA LESS LINE 1\n\
             expect terminal-screen-{}:0 text = PENTA LESS LINE 3\n\
             expect terminal-screen-{}:0 text contains notes.txt (END)\n{}",
            first + 2,
            first + 3,
            trees("program")
        ),
    );
    step(
        &mut rt,
        &folder,
        &format!("expect {INPUT_KEY} focused = true\nkey q\n"),
    );
    until(&mut rt, "the shell's screen again", |app| !alternate(app));
    until(&mut rt, "the prompt after less", |app| {
        app.terminal
            .active_tab()
            .is_some_and(|t| t.shell_in_foreground == Some(true))
    });
    let hi = hi_is_drawn(rt.state());
    step(&mut rt, &folder, &hi);
    let text = rt.state().terminal.tabs[0].screen.text();
    assert!(
        !text.contains("PENTA LESS LINE 2"),
        "less's screen is gone:\n{text}"
    );

    // `vi`: open, see the file, quit with `:q!`, the shell's screen is back.
    if Path::new("/usr/bin/vi").exists() {
        step(
            &mut rt,
            &folder,
            "type vi -u NONE -i NONE notes.txt\nkey Enter\n",
        );
        until(&mut rt, "vi's screen", |app| {
            alternate(app) && screen_row(app, 1).contains("PENTA LESS LINE 2")
        });
        step(
            &mut rt,
            &folder,
            "tick 100\nsettle\nexpect terminal-screen-1:0 text contains PENTA LESS LINE 2\n\
             key Escape\nkey :\nkey q\nkey !\nkey Enter\n",
        );
        until(&mut rt, "the shell's screen after vi", |app| {
            !alternate(app)
        });
        let hi = hi_is_drawn(rt.state());
        step(&mut rt, &folder, &hi);
    }

    // A shell that ends keeps its last screen and offers Restart, which starts a new one.
    until(&mut rt, "the prompt", |app| {
        app.terminal
            .active_tab()
            .is_some_and(|t| t.shell_in_foreground == Some(true))
    });
    // A shorter window brings the scroll fades in; the command line keeps the focus. (The
    // shell redraws its prompt line when the size changes, so this comes after the `hi` checks.)
    step(
        &mut rt,
        &folder,
        &format!(
            "expect {INPUT_KEY} focused = true\nsize 1280 640\nsettle\n\
             expect {INPUT_KEY} focused = true\nsize 1280 800\nsettle\n\
             expect {INPUT_KEY} focused = true\ntype exit\nkey Enter\n"
        ),
    );
    until(&mut rt, "the shell to exit", |app| {
        app.terminal
            .active_tab()
            .is_some_and(|t| t.life == Life::Exited)
    });
    // The last screen stays, drawn and in view at every window size, with what ran before.
    let last = find_row(rt.state(), "exit").unwrap();
    for (w, h) in [(1512, 949), (1280, 800), (900, 600), (1280, 800)] {
        step(
            &mut rt,
            &folder,
            &format!("size {w} {h}\nsettle\nexpect terminal-screen-{last}:0 text contains exit\n"),
        );
        let row = rt.rect_of(&format!("terminal-screen-{last}")).unwrap();
        let console = rt.rect_of("terminal-scroll").unwrap();
        assert!(
            row.y >= console.y && row.y + row.h <= console.y + console.h,
            "the last row is in view at {w}x{h}: {row:?} in {console:?}"
        );
    }
    let text = rt.state().terminal.tabs[0].screen.text();
    assert!(text.contains("exit"), "the last screen stays:\n{text}");
    // Restart sits right after the words, and a click on the screen gives it the focus (and
    // the pane with it).
    let words = rt.rect_of("terminal-exited").unwrap();
    let restart = rt.rect_of("terminal-restart").unwrap();
    assert!(
        restart.x + restart.w < words.x + words.w * 0.6,
        "Restart follows the sentence, away from the far end: {restart:?} in {words:?}"
    );
    let (x, y) = cell_point(&mut rt, last, 1);
    step(
        &mut rt,
        &folder,
        &format!(
            "tick 100\nsettle\nexpect terminal-exited w > 300\nexpect-missing {INPUT_KEY}\n\
             down {x} {y}\nup {x} {y}\nexpect terminal-restart focused = true\n\
             key c cmd shift\nexpect-clipboard {}\
             \n{}press terminal-restart\ntick 100\nsettle\n",
            text.replace('\\', "\\\\").replace('\n', "\\n"),
            trees("exited")
        ),
    );
    until(&mut rt, "the new shell's prompt", |app| {
        app.terminal.active_tab().is_some_and(|t| {
            t.title == "Shell 2" && t.life == Life::Running && !t.screen.text().trim().is_empty()
        })
    });
    assert_eq!(
        rt.state().terminal.tabs.len(),
        1,
        "Restart replaces the session"
    );
}

#[test]
fn a_shell_that_cannot_start_says_why_and_offers_to_try_again() {
    let (_guard, folder) = workspace("/nonexistent/penta-shell");
    let mut rt = runtime(&folder);
    step(&mut rt, &folder, OPEN_TERMINAL);
    until(&mut rt, "the spawn error", |app| {
        app.terminal
            .active_tab()
            .is_some_and(|t| matches!(t.life, Life::Failed(_)))
    });
    step(
        &mut rt,
        &folder,
        &format!(
            "tick 100\nsettle\nexpect terminal-error w > 300\n\
             expect terminal-error-retry label = Try again\nexpect-missing terminal-console\n\
             expect-missing {INPUT_KEY}\n{}",
            trees("error")
        ),
    );
    let Life::Failed(why) = &rt.state().terminal.tabs[0].life else {
        panic!("the session failed");
    };
    assert!(
        why.contains("penta-shell"),
        "the error names the shell: {why}"
    );
    // The starting state, before a slow PTY opens (a headless run opens it at once).
    rt.update(|app, _| app.terminal.tabs[0].life = Life::Starting);
    step(
        &mut rt,
        &folder,
        &format!(
            "tick 100\nsettle\nexpect terminal-starting w > 300\nexpect-missing terminal-error\n{}",
            trees("starting")
        ),
    );
}

#[test]
fn a_suggested_command_waits_on_the_command_line_and_tells_the_mentor() {
    let (_guard, folder) = workspace("/bin/sh");
    let mut rt = runtime(&folder);
    step(&mut rt, &folder, "size 1280 800\nsettle\n");
    rt.update(|app, act| super::paste_command(app, act, "echo penta-review"));
    until(&mut rt, "the shell's prompt", |app| {
        app.terminal
            .active_tab()
            .is_some_and(|t| t.life == Life::Running && !t.screen.text().trim().is_empty())
    });
    step(
        &mut rt,
        &folder,
        &format!("tick 100\nsettle\nexpect {INPUT_KEY} focused = true\n"),
    );
    let app = rt.state();
    let tab = app.terminal.active_tab().unwrap();
    assert_eq!(
        tab.command.input, "echo penta-review",
        "the command waits to be read"
    );
    assert!(
        !tab.screen.text().contains("penta-review"),
        "nothing reached the shell:\n{}",
        tab.screen.text()
    );
    let events = app.host.as_ref().unwrap().bus().snapshot();
    let told = events
        .iter()
        .find(|e| e.kind == penta_core::EventKind::MentorExplanationReady)
        .expect("the mentor hears of the pasted command");
    assert_eq!(told.payload["command"], "echo penta-review");
    assert_eq!(told.payload["auto_executed"], false);
}

/// The cell's centre in the window: `row` and `col` on the screen, from 0.
fn cell_point(rt: &mut Runtime<App>, row: u16, col: u16) -> (f32, f32) {
    let row_rect = rt.rect_of(&format!("terminal-screen-{row}")).unwrap();
    // The cell width, from the first run on the screen.
    let screen = &rt.state().terminal.active_tab().unwrap().screen;
    let (drawn, cells) = (0..screen.size().1)
        .find_map(|r| screen.line(r, None).first().map(|run| (r, run.cells)))
        .unwrap();
    let run = rt.rect_of(&format!("terminal-screen-{drawn}:0")).unwrap();
    let cell_w = run.w / f32::from(cells);
    (
        row_rect.x + (f32::from(col) + 0.5) * cell_w,
        row_rect.y + row_rect.h / 2.0,
    )
}

fn command(rt: &mut Runtime<App>, folder: &Path, cmd: &str) {
    step(
        rt,
        folder,
        &format!("focus {INPUT_KEY}\ntype {cmd}\nkey Enter\n"),
    );
}

#[test]
fn prompt_output_cannot_turn_keys_or_pointer_motion_into_raw_input() {
    let (_guard, folder) = workspace("/bin/sh");
    let mut rt = runtime(&folder);
    step(&mut rt, &folder, OPEN_TERMINAL);
    shell_ready(&mut rt);
    let host = rt.state().host.clone().unwrap();
    host.store
        .upsert_approval_rule(&penta_core::ApprovalRuleRecord {
            id: "deny-echo".into(),
            name: "Deny echo".into(),
            enabled: true,
            match_kind: "argv_prefix".into(),
            pattern: "echo".into(),
            action: "deny".into(),
            created_at_ms: 1,
        })
        .unwrap();

    command(
        &mut rt,
        &folder,
        r"printf 'PROMPT_TEST\n\033[?1049h\033[?1003h\033[?2004h'",
    );
    until(
        &mut rt,
        "the prompt after the mode-changing output",
        |app| {
            app.terminal.active_tab().is_some_and(|tab| {
                tab.screen.text().lines().any(|line| line == "PROMPT_TEST")
                    && !tab.screen.alternate()
                    && tab.shell_in_foreground == Some(true)
            })
        },
    );

    let (keys, mut incoming) = super::mpsc::channel(16);
    rt.update(|app, _| {
        app.terminal
            .active_tab_mut()
            .unwrap()
            .pty
            .as_mut()
            .unwrap()
            .input = keys
    });
    let (x, y) = cell_point(&mut rt, 0, 2);
    step(
        &mut rt,
        &folder,
        &format!("move {x} {y}\nmove {} {y}\nwheel {x} {y} 0 -40\n", x + 20.0),
    );
    command(&mut rt, &folder, "echo MUST_NOT_RUN");
    until(&mut rt, "the policy block", |app| {
        app.terminal
            .blocked_banner
            .as_deref()
            .is_some_and(|msg| msg.starts_with("Blocked by policy"))
    });
    assert!(matches!(
        incoming.try_recv(),
        Err(super::mpsc::error::TryRecvError::Empty)
    ));
    step(&mut rt, &folder, "press terminal-clear\n");
    assert_eq!(incoming.try_recv().unwrap().1, [12]);
}

#[test]
fn invalid_command_lines_do_not_reach_the_audit_or_the_writer() {
    let (_guard, folder) = workspace("/bin/sh");
    let mut rt = runtime(&folder);
    step(&mut rt, &folder, OPEN_TERMINAL);
    shell_ready(&mut rt);
    let host = rt.state().host.clone().unwrap();
    let (keys, mut incoming) = super::mpsc::channel(16);
    rt.update(|app, _| {
        app.terminal
            .active_tab_mut()
            .unwrap()
            .pty
            .as_mut()
            .unwrap()
            .input = keys
    });

    for invalid in ["echo ok\x7f", "echo ok\x15", "echo \x1b", "echo ok\n", "\t"] {
        rt.update(|app, _| super::submit_command(app, invalid.into()));
        let want = if invalid == "\t" {
            "Tabs are not accepted"
        } else {
            "control character"
        };
        assert!(
            rt.state()
                .terminal
                .blocked_banner
                .as_deref()
                .unwrap()
                .contains(want)
        );
        rt.update(|app, _| {
            app.terminal.pending_approval = Some(super::PendingCommand {
                session_id: app.terminal.active_tab().unwrap().id.clone(),
                command: invalid.into(),
                reason: "Approval required".into(),
                execute: true,
            });
            super::approve_pending_command(app);
        });
        assert!(rt.state().terminal.pending_approval.is_none());
    }
    rt.update(|app, _| super::submit_command(app, "x".repeat(super::MAX_PTY_WRITE_BYTES)));
    assert!(
        rt.state()
            .terminal
            .blocked_banner
            .as_deref()
            .unwrap()
            .contains("maximum allowed size")
    );
    assert!(host.store.list_command_audits(30).unwrap().is_empty());
    assert!(matches!(
        incoming.try_recv(),
        Err(super::mpsc::error::TryRecvError::Empty)
    ));
}

#[test]
fn passive_only_lock_blocks_terminal_commands_and_approval_waits_for_the_prompt() {
    let (_guard, folder) = workspace("/bin/sh");
    let mut rt = runtime(&folder);
    step(&mut rt, &folder, OPEN_TERMINAL);
    shell_ready(&mut rt);
    let host = rt.state().host.clone().unwrap();
    host.runtime().block_on(async {
        let mut scope = host.scope.lock().await;
        *scope = scope.clone().with_passive_only_lock(true);
    });
    let (keys, mut incoming) = super::mpsc::channel(16);
    rt.update(|app, _| {
        app.terminal
            .active_tab_mut()
            .unwrap()
            .pty
            .as_mut()
            .unwrap()
            .input = keys
    });
    command(&mut rt, &folder, "nmap --version");
    until(&mut rt, "passive-only block", |app| {
        app.terminal
            .blocked_banner
            .as_deref()
            .is_some_and(|msg| msg.contains("passive_only_lock is active"))
    });
    assert!(matches!(
        incoming.try_recv(),
        Err(super::mpsc::error::TryRecvError::Empty)
    ));

    rt.update(|app, _| {
        let tab = app.terminal.active_tab_mut().unwrap();
        tab.shell_in_foreground = Some(false);
        app.terminal.pending_approval = Some(super::PendingCommand {
            session_id: tab.id.clone(),
            command: "echo approved".into(),
            reason: "Approval required".into(),
            execute: true,
        });
        super::approve_pending_command(app);
    });
    assert!(rt.state().terminal.pending_approval.is_some());
    assert!(matches!(
        incoming.try_recv(),
        Err(super::mpsc::error::TryRecvError::Empty)
    ));
    rt.update(|app, _| {
        app.terminal.active_tab_mut().unwrap().shell_in_foreground = Some(true);
        super::approve_pending_command(app);
    });
    assert_eq!(incoming.try_recv().unwrap().1, b"echo approved\n");
}

#[test]
fn an_unread_input_queue_does_not_hold_up_another_shell() {
    // A shell with the prompt hook: one without it holds raw input back instead of queueing it.
    let Some((_guard, folder, mut rt)) = zsh_workspace() else {
        return;
    };
    command(&mut rt, &folder, "sleep 30");
    until(&mut rt, "sleep in the foreground", |app| {
        app.terminal
            .active_tab()
            .unwrap()
            .foreground_process
            .as_deref()
            == Some("sleep")
    });
    let parked = rt.state().terminal.active_tab().unwrap().id.clone();
    rt.update(|app, _| {
        let input = &app
            .terminal
            .active_tab()
            .unwrap()
            .pty
            .as_ref()
            .unwrap()
            .input;
        for _ in 0..super::INPUT_QUEUE {
            let _ = input.try_send((super::Input::Raw, vec![b'x'; super::MAX_PTY_WRITE_BYTES]));
        }
        let start = Instant::now();
        while app
            .terminal
            .active_tab()
            .unwrap()
            .pty
            .as_ref()
            .unwrap()
            .input
            .capacity()
            > 0
        {
            assert!(
                start.elapsed() < Duration::from_secs(60),
                "the parked PTY accepted all the input"
            );
            super::write_bytes_to_pty(
                app,
                &parked,
                vec![b'x'; super::MAX_PTY_WRITE_BYTES],
                super::Input::Raw,
            );
        }
        super::write_bytes_to_pty(app, &parked, vec![b'x'], super::Input::Raw);
    });
    assert!(
        rt.state()
            .shell
            .notes
            .iter()
            .any(|note| note.text.contains("these keys were not sent"))
    );

    // Ctrl+C would wait behind the unread keys, so it goes to the job as a signal.
    rt.update(|app, _| super::write_bytes_to_pty(app, &parked, vec![3], super::Input::Raw));
    until(&mut rt, "sleep to be interrupted", |app| {
        app.terminal.active_tab().unwrap().shell_in_foreground == Some(true)
    });
    let notes: Vec<_> = rt
        .state()
        .shell
        .notes
        .iter()
        .map(|n| n.text.as_str())
        .collect();
    assert!(
        notes.iter().any(|note| note.contains("was interrupted")),
        "{} notes, the last: {:?}",
        notes.len(),
        notes.last()
    );

    step(&mut rt, &folder, "press terminal-new-shell\nsettle\n");
    shell_ready(&mut rt);
    let second = rt.state().terminal.active_tab().unwrap().id.clone();
    let host = rt.state().host.clone().unwrap();
    rt.update(|app, _| {
        super::resize_pty(app, &second, (40, 10));
        assert_eq!(app.terminal.active_tab().unwrap().screen.size(), (40, 10));
        super::close_tab(app, 1);
    });
    assert!(
        !host
            .runtime()
            .block_on(host.pty_sessions.lock())
            .contains_key(&second)
    );
    rt.update(|app, _| super::close_tab(app, 0));
}

#[test]
fn late_start_cleanup_kills_a_shell_from_a_closed_tab_or_previous_workspace() {
    let (_guard, folder) = workspace("/bin/sh");
    let (_next_guard, next) = workspace("/bin/sh");
    let mut rt = runtime(&folder);
    let host = rt.state().host.clone().unwrap();
    let ui = rt.state().ui.clone().unwrap();
    for (sid, switch_workspace) in [
        ("closed-before-insert", false),
        ("switched-before-insert", true),
    ] {
        let mut events = host.bus().subscribe();
        rt.update(|app, act| {
            app.terminal.tabs.push(super::TerminalTab::new(
                sid.into(),
                "Shell 1".into(),
                String::new(),
                None,
                super::screen::SCROLLBACK_ROWS,
            ));
            if switch_workspace {
                app.switch_workspace(act, next.clone());
            } else {
                super::close_tab(app, 0);
            }
        });
        let result = host.runtime().block_on(super::spawn_pty_session_on_host(
            host.clone(),
            sid.into(),
            40,
            10,
            ui.clone(),
        ));
        assert!(result.is_ok());
        rt.update(|app, _| super::spawned(app, &host, sid, result));
        until(&mut rt, "the abandoned shell to be killed", |_| {
            while let Ok(event) = events.try_recv() {
                if event.kind == penta_core::EventKind::TerminalCommandFinished {
                    return true;
                }
            }
            false
        });
        assert!(
            !host
                .runtime()
                .block_on(host.pty_sessions.lock())
                .contains_key(sid)
        );
    }
}

#[test]
fn output_backpressure_bounds_a_50_mib_flood_without_delaying_ctrl_c() {
    use super::{Foreground, INPUT_KEY, mpsc};
    use penta_pty::{MAX_PENDING_OUTPUT, output_pipe};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct ForegroundJob;
    impl Foreground for ForegroundJob {
        fn shell_in_foreground(&self) -> Option<bool> {
            Some(false)
        }
        fn program(&self) -> Option<String> {
            None
        }
        fn discard_pending_input(&self) {}
    }

    // A PTY hands a flood over a few bytes per read.
    const PIECE: &[u8] = b"y\r\ny\r\ny\r\ny\r\ny\r\ny\r\ny\r\ny\r\n";
    const TOTAL: usize = 50 * 1024 * 1024 / PIECE.len() * PIECE.len();
    // Unread output is the pipe's bound plus the piece that crossed it, once in the pipe and
    // once taken by the reader and waiting for the UI.
    const HELD: usize = 2 * (MAX_PENDING_OUTPUT + PIECE.len());
    // Lines still on the grid are not history yet, so the drawn count trails by up to a screen.
    const GRID_SLACK: usize = 64 * 3;
    let (_guard, folder) = workspace("/bin/sh");
    let mut rt = runtime(&folder);
    step(&mut rt, &folder, OPEN_TERMINAL);
    shell_ready(&mut rt);
    let host = rt.state().host.clone().unwrap();
    let ui = rt.state().ui.clone().unwrap();
    let sid = rt.state().terminal.active_tab().unwrap().id.clone();
    let (keys, mut incoming) = mpsc::channel(16);
    rt.update(|app, _| {
        let tab = app.terminal.active_tab_mut().unwrap();
        tab.pty.as_mut().unwrap().input = keys;
        tab.request_resize((20, 6));
    });
    let (tx, rx) = output_pipe(MAX_PENDING_OUTPUT);
    let produced = Arc::new(AtomicUsize::new(0));
    let sent = Arc::clone(&produced);
    let mut pump = host
        .runtime()
        .spawn(super::read_output(rx, ForegroundJob, ui, sid));
    let producer = thread::spawn(move || {
        for _ in 0..TOTAL / PIECE.len() {
            assert!(tx.push(PIECE));
            sent.fetch_add(PIECE.len(), Ordering::Relaxed);
        }
    });
    // With no UI turns, the program is held at the bound: it gets there (however long the
    // machine takes) and a run of samples never sees it past it.
    let waiting = Instant::now();
    while produced.load(Ordering::Relaxed) < MAX_PENDING_OUTPUT {
        assert!(
            waiting.elapsed() < Duration::from_secs(60),
            "the producer never reached the bound"
        );
        thread::yield_now();
    }
    for _ in 0..200 {
        let before = produced.load(Ordering::Relaxed);
        assert!(
            before <= HELD,
            "{before} bytes before any turn, over {HELD}"
        );
        thread::sleep(Duration::from_millis(1));
    }

    // The next UI turn can send the interrupt without waiting for any output after it.
    step(
        &mut rt,
        &folder,
        &format!("focus {INPUT_KEY}\nkey c ctrl\n"),
    );
    assert_eq!(incoming.try_recv().unwrap().1, [3]);
    let deadline = Instant::now() + Duration::from_secs(90);
    while !pump.is_finished() {
        rt.run_proxied();
        let tab = rt.state().terminal.active_tab().unwrap();
        let drawn = tab.screen.history_id(tab.screen.history_len()) as usize * 3;
        let ahead = produced.load(Ordering::Relaxed).saturating_sub(drawn);
        assert!(
            ahead <= HELD + GRID_SLACK,
            "{ahead} bytes produced but not drawn, over {HELD} and the grid's {GRID_SLACK}"
        );
        assert!(
            Instant::now() < deadline,
            "the reader did not finish the flood: {drawn} of {TOTAL} bytes drawn"
        );
        thread::yield_now();
    }
    host.runtime().block_on(&mut pump).unwrap();
    producer.join().unwrap();
    assert_eq!(produced.load(Ordering::Relaxed), TOTAL);
    rt.run_proxied();
    let tab = rt.state().terminal.active_tab().unwrap();
    let drawn = tab.screen.history_id(tab.screen.history_len()) as usize * 3;
    // The rows still on the grid are not history yet.
    assert!(
        drawn + GRID_SLACK >= TOTAL,
        "{drawn} of {TOTAL} bytes drawn"
    );
}

#[test]
fn a_live_output_flood_keeps_the_terminal_responsive() {
    let (_guard, folder) = workspace("/bin/sh");
    let mut rt = runtime(&folder);
    step(&mut rt, &folder, OPEN_TERMINAL);
    shell_ready(&mut rt);
    command(
        &mut rt,
        &folder,
        "yes | head -c 20000000; printf '\\nFLOOD_DONE\\n'",
    );
    until_for(
        &mut rt,
        "the end of the flood and the prompt",
        Duration::from_secs(90),
        |app| {
            app.terminal.active_tab().is_some_and(|tab| {
                tab.shell_in_foreground == Some(true)
                    && tab.screen.text().lines().any(|line| line == "FLOOD_DONE")
            })
        },
    );
    command(&mut rt, &folder, "printf 'STILL_RESPONSIVE\\n'");
    until(&mut rt, "the next command's output", |app| {
        app.terminal
            .active_tab()
            .unwrap()
            .screen
            .text()
            .lines()
            .any(|line| line == "STILL_RESPONSIVE")
    });
}

fn shell_ready(rt: &mut Runtime<App>) {
    until(rt, "the shell's prompt", |app| {
        app.terminal.active_tab().is_some_and(|t| {
            t.life == Life::Running
                && t.shell_in_foreground == Some(true)
                && !t.screen.text().trim().is_empty()
        })
    });
}

#[test]
fn programs_get_answers_and_the_mouse_and_a_selection_copies_with_row_breaks() {
    let (_guard, folder) = workspace("/bin/sh");
    let mut rt = runtime(&folder);
    step(&mut rt, &folder, OPEN_TERMINAL);
    shell_ready(&mut rt);

    // A program asks where the cursor is and waits for the answer. (A program: the shell's own
    // `read` at its prompt gets no answer, which would land on its command line.)
    step(
        &mut rt,
        &folder,
        &format!(
            "focus {INPUT_KEY}\ntype sh -c 'printf \"\\033[2J\\033[4;7H\\033[6n\"; read -rsdR pos; echo \"POS${{pos#*[}}\"'\nkey Enter\n"
        ),
    );
    until(&mut rt, "the cursor position the shell read", |app| {
        app.terminal
            .active_tab()
            .is_some_and(|t| t.screen.text().contains("POS4;7"))
    });
    shell_ready(&mut rt);

    // A program that turns on SGR mouse reports reads a click at row 3, column 8.
    step(
        &mut rt,
        &folder,
        "type sh -c 'printf \"\\033[?1000h\\033[?1006h\"; read -rsdm m; printf \"\\033[?1000l\\033[?1006l\"; m=${m%%M*}; echo \"GOT${m#*<}\"'\nkey Enter\n",
    );
    until(&mut rt, "mouse reporting on in a program", |app| {
        app.terminal.active_tab().is_some_and(|t| {
            t.shell_in_foreground == Some(false)
                && t.screen.mouse().0 != vt100::MouseProtocolMode::None
        })
    });
    step(&mut rt, &folder, "tick 50\nsettle\n");
    let (x, y) = cell_point(&mut rt, 2, 7);
    step(&mut rt, &folder, &format!("down {x} {y}\nup {x} {y}\n"));
    until(&mut rt, "the click the program read", |app| {
        app.terminal
            .active_tab()
            .is_some_and(|t| t.screen.text().contains("GOT0;8;3"))
    });
    until(&mut rt, "mouse reporting off", |app| {
        app.terminal
            .active_tab()
            .is_some_and(|t| t.screen.mouse().0 == vt100::MouseProtocolMode::None)
    });
    shell_ready(&mut rt);

    // Without mouse reporting a drag selects text across rows; Cmd+C copies it with a line
    // break between rows.
    step(
        &mut rt,
        &folder,
        &format!("focus {INPUT_KEY}\ntype clear; printf 'alpha one\\nbeta two\\n'\nkey Enter\n"),
    );
    // The rows the program printed, not the command line that still holds the same words.
    until(&mut rt, "two lines", |app| {
        (0..app.terminal.active_tab().unwrap().screen.size().1)
            .any(|r| screen_row(app, r).trim_end() == "beta two")
    });
    let alpha = find_row(rt.state(), "alpha one").unwrap();
    // From the left edge of "alpha" to the edge between "beta" and its space.
    step(&mut rt, &folder, "tick 50\nsettle\n");
    let (x0, y1) = cell_point(&mut rt, alpha, 0);
    let (x3, y2) = cell_point(&mut rt, alpha + 1, 3);
    let (x4, _) = cell_point(&mut rt, alpha + 1, 4);
    let (x1, x2) = (x0 - (x4 - x3) / 2.0 + 0.5, (x3 + x4) / 2.0);
    step(
        &mut rt,
        &folder,
        &format!(
            "down {x1} {y1}\ntick 30\nmove {x2} {y2}\ntick 30\nup {x2} {y2}\ntick 30\nkey c cmd\nexpect-clipboard alpha one\\nbeta\n"
        ),
    );
}

/// A workspace whose shell is zsh with Penta's hooks (the app installs them), `ran` a path the
/// policy allows a command to create.
fn zsh_workspace() -> Option<(tempfile::TempDir, PathBuf, Runtime<App>)> {
    if !Path::new("/bin/zsh").exists() {
        return None;
    }
    let (guard, folder) = workspace("/bin/zsh");
    let mut rt = runtime(&folder);
    step(&mut rt, &folder, OPEN_TERMINAL);
    shell_ready(&mut rt);
    Some((guard, folder, rt))
}

/// Waits for the prompt after a program, then runs `echo OK_$((1+1))` through the command line
/// and waits for its answer: what the shell did with anything left over has happened by then.
fn probe_prompt(rt: &mut Runtime<App>, folder: &Path) -> String {
    until(rt, "the prompt", |app| {
        app.terminal
            .active_tab()
            .is_some_and(|t| t.shell_in_foreground == Some(true))
    });
    command(rt, folder, "echo OK_$((1+1))");
    until(rt, "the probe's answer", |app| {
        app.terminal
            .active_tab()
            .is_some_and(|t| t.screen.text().lines().any(|l| l == "OK_2"))
    });
    rt.state().terminal.active_tab().unwrap().screen.text()
}

#[test]
fn input_typed_while_a_program_runs_never_becomes_a_shell_command() {
    let Some((_guard, folder, mut rt)) = zsh_workspace() else {
        return;
    };
    let host = rt.state().host.clone().unwrap();
    host.store
        .upsert_approval_rule(&penta_core::ApprovalRuleRecord {
            id: "deny-tool".into(),
            name: "Deny tool".into(),
            enabled: true,
            match_kind: "argv_prefix".into(),
            pattern: "penta-blocked-tool".into(),
            action: "deny".into(),
            created_at_ms: 1,
        })
        .unwrap();
    let ran = folder.join("ran");
    command(&mut rt, &folder, "sleep 1");
    until(&mut rt, "sleep in the foreground", |app| {
        app.terminal.active_tab().unwrap().shell_in_foreground == Some(false)
    });
    // One command the policy allows (with a side effect), one it denies, one never finished.
    step(
        &mut rt,
        &folder,
        &format!(
            "focus {INPUT_KEY}\ntype touch {}\nkey Enter\ntype penta-blocked-tool --go\nkey Enter\ntype unfinished",
            ran.display()
        ),
    );
    let screen = probe_prompt(&mut rt, &folder);
    assert!(
        !ran.exists(),
        "typed-ahead input ran after the program ended"
    );
    assert!(
        !screen.contains("not found"),
        "the shell ran leftover input:\n{screen}"
    );
    assert!(
        !screen.contains("unfinishedecho"),
        "the unfinished line stayed:\n{screen}"
    );
    assert!(
        host.store
            .list_command_audits(30)
            .unwrap()
            .iter()
            .all(|a| !a.command.contains("penta-blocked-tool"))
    );
}

#[test]
fn a_paste_into_less_cannot_leave_a_command_behind() {
    let Some((_guard, folder, mut rt)) = zsh_workspace() else {
        return;
    };
    let ran = folder.join("ran");
    std::fs::write(folder.join("pages.txt"), "one\ntwo\nthree\n").unwrap();
    command(&mut rt, &folder, "less -+F -+X pages.txt");
    until(&mut rt, "less on its screen", |app| {
        let tab = app.terminal.active_tab().unwrap();
        tab.screen.alternate() && tab.shell_in_foreground == Some(false)
    });
    let paste = super::keys::paste_bytes(&format!("q\ntouch {}\n", ran.display()), false);
    rt.update(|app, _| {
        let sid = app.terminal.active_tab().unwrap().id.clone();
        super::write_bytes_to_pty(app, &sid, paste, super::Input::Raw);
    });
    let screen = probe_prompt(&mut rt, &folder);
    assert!(
        !ran.exists(),
        "a command pasted into less ran at the prompt"
    );
    assert!(!screen.contains("not found"), "{screen}");
}

#[test]
fn answers_to_a_screens_questions_leave_the_prompt_line_empty() {
    let Some((_guard, folder, mut rt)) = zsh_workspace() else {
        return;
    };
    // The terminal answers every `CSI c` with a device report, which `cat` never reads.
    std::fs::write(folder.join("asks.txt"), "\x1b[c\n".repeat(400)).unwrap();
    command(&mut rt, &folder, "cat asks.txt; sleep 1");
    until(&mut rt, "cat and sleep running", |app| {
        app.terminal.active_tab().unwrap().shell_in_foreground == Some(false)
    });
    let screen = probe_prompt(&mut rt, &folder);
    assert!(
        !screen.contains("not found") && !screen.contains("62;"),
        "{screen}"
    );
    // The command line the shell drew holds the probe and nothing the terminal answered.
    // Whatever the shell's prompt looks like, it ends in a prompt character and then the probe:
    // no echoed answer (`^[[?1;2c`) sits between them.
    let probe = "echo OK_$((1+1))";
    assert!(
        screen.lines().any(|l| l
            .strip_suffix(probe)
            .is_some_and(|prompt| prompt.trim_end().ends_with(['%', '>', '$', '#']))),
        "the probe was typed behind leftover input:\n{screen}"
    );
}

#[test]
fn the_lock_is_never_loosened_by_a_saved_rule_and_the_stricter_decision_wins() {
    use penta_policy::PolicyDecision::{Allow, Deny, RequireApproval};
    let approval = || RequireApproval { reason: "r".into() };
    let deny = || Deny { reason: "d".into() };
    for (a, b, want) in [
        (Allow, Allow, "allow"),
        (Allow, approval(), "approval"),
        (approval(), Allow, "approval"),
        (approval(), approval(), "approval"),
        (approval(), deny(), "deny"),
        (deny(), Allow, "deny"),
        (Allow, deny(), "deny"),
    ] {
        let got = match super::stricter(a, b) {
            Allow => "allow",
            RequireApproval { .. } => "approval",
            Deny { .. } => "deny",
        };
        assert_eq!(got, want);
    }

    let (_guard, folder) = workspace("/bin/sh");
    let rt = runtime(&folder);
    let host = rt.state().host.clone().unwrap();
    for (id, action) in [("allow-nmap", "allow"), ("ask-ls", "require_approval")] {
        host.store
            .upsert_approval_rule(&penta_core::ApprovalRuleRecord {
                id: id.into(),
                name: id.into(),
                enabled: true,
                match_kind: "argv_prefix".into(),
                pattern: id
                    .trim_start_matches("allow-")
                    .trim_start_matches("ask-")
                    .into(),
                action: action.into(),
                created_at_ms: 1,
            })
            .unwrap();
    }
    let locked = penta_policy::ScopePolicy::default().with_passive_only_lock(true);
    let open = penta_policy::ScopePolicy::default();
    // A saved allow rule does not open the lock.
    assert!(matches!(
        super::decide_command(&host.store, &locked, "nmap -sS 10.0.0.1", "operator"),
        Deny { reason } if reason.contains("passive_only_lock is active")
    ));
    // A saved approval rule still asks while the lock is on.
    assert!(matches!(
        super::decide_command(&host.store, &locked, "ls", "operator"),
        RequireApproval { .. }
    ));
    assert!(matches!(
        super::decide_command(&host.store, &open, "ls", "operator"),
        RequireApproval { .. }
    ));
}

#[test]
fn a_shell_without_the_hook_is_not_sent_input_for_a_line_mode_program() {
    let (_guard, folder) = workspace("/bin/sh");
    let mut rt = runtime(&folder);
    step(&mut rt, &folder, OPEN_TERMINAL);
    shell_ready(&mut rt);
    let ran = folder.join("ran");
    command(&mut rt, &folder, "sleep 1");
    until(&mut rt, "sleep in the foreground", |app| {
        app.terminal.active_tab().unwrap().shell_in_foreground == Some(false)
    });
    step(
        &mut rt,
        &folder,
        &format!(
            "focus {INPUT_KEY}\ntype touch {}\nkey Enter\ntype unfinished",
            ran.display()
        ),
    );
    let screen = probe_prompt(&mut rt, &folder);
    assert!(
        !ran.exists(),
        "typed-ahead input ran in a shell without the hook"
    );
    assert!(
        !screen.contains("not found") && !screen.contains("unfinishedecho"),
        "{screen}"
    );
    let notes: Vec<_> = rt
        .state()
        .shell
        .notes
        .iter()
        .map(|n| n.text.as_str())
        .collect();
    assert_eq!(
        notes
            .iter()
            .filter(|n| n.contains("no Penta prompt hook"))
            .count(),
        1,
        "{notes:?}"
    );
}

#[test]
fn ctrl_c_still_stops_a_line_mode_program_in_a_shell_without_the_hook() {
    let (_guard, folder) = workspace("/bin/sh");
    let mut rt = runtime(&folder);
    step(&mut rt, &folder, OPEN_TERMINAL);
    shell_ready(&mut rt);
    let ran = folder.join("ran");
    command(&mut rt, &folder, "sleep 600");
    until(&mut rt, "sleep in the foreground", |app| {
        app.terminal.active_tab().unwrap().shell_in_foreground == Some(false)
    });
    step(
        &mut rt,
        &folder,
        &format!("focus {INPUT_KEY}\ntype touch {}\nkey Enter", ran.display()),
    );
    let sid = rt.state().terminal.active_tab().unwrap().id.clone();
    rt.update(|app, _| super::write_bytes_to_pty(app, &sid, vec![3], super::Input::Raw));
    until(&mut rt, "sleep to be interrupted", |app| {
        app.terminal.active_tab().unwrap().shell_in_foreground == Some(true)
    });
    let screen = probe_prompt(&mut rt, &folder);
    assert!(!ran.exists(), "typed-ahead input ran after the interrupt");
    assert!(!screen.contains("not found"), "{screen}");
}
