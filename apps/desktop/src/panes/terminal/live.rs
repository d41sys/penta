//! The Terminal over a real shell (`/bin/sh`), driven as a person would: a program that
//! addresses the cursor draws where it asked, `less` and `vi` put up their full screens and
//! give the shell's screen back when they quit, a shell that ends offers Restart, and a shell
//! that cannot start says why.

use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use domain::{WorkspaceStore, init_workspace};
use weft::Runtime;
use weft::script::{Options, run};

use super::Life;
use super::input::INPUT_KEY;
use super::screen::line_text;
use super::session::{self, Outgoing};
use crate::App;
use tokio::sync::mpsc;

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

/// Waits until the window's text search finds `text` `count` times. A shell's echo, and its
/// redraw after a resize, reach the screen a moment after the state that asked for them.
fn until_found(rt: &mut Runtime<App>, folder: &Path, text: &str, count: usize) {
    let mut opts = Options::new("terminal-live", folder);
    opts.pictures = false;
    let source = format!("settle\nfind {text}\nexpect-match-count {count}\nfind-clear\n");
    let deadline = Instant::now() + Duration::from_secs(45);
    while let Err(e) = run(rt, &source, &opts) {
        assert!(Instant::now() < deadline, "{e}\nin:\n{source}");
        std::thread::sleep(Duration::from_millis(20));
        rt.run_proxied();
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
        let marked: Vec<String> = rt
            .state()
            .terminal
            .active_tab()
            .map(|t| {
                t.screen
                    .blocks()
                    .list()
                    .iter()
                    .map(|b| {
                        format!(
                            "#{} rows {}..{:?} cmd {:?} refused {:?}",
                            b.id,
                            b.start,
                            b.end,
                            b.command,
                            b.refused.as_ref().map(|r| &r.command)
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {what}; the screen shows:\n{shown}\nblocks: {marked:#?}\nchecking: {:?} foreground: {:?}",
            rt.state().terminal.active_tab().map(|t| t.checking.clone()),
            rt.state()
                .terminal
                .active_tab()
                .map(|t| t.shell_in_foreground)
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
/// window moves rows between the screen and the scrollback,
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

const OPEN_TERMINAL: &str = "size 1280 800\na11y on\nsettle\nkey k cmd\ntick 100\nsettle\ntype Terminal\ntick 100\nkey Enter\ntick 300\nsettle\n";

#[test]
fn a_second_terminal_pane_runs_its_own_shell_beside_the_first() {
    use crate::panes::{Block, Pane};
    let text = |app: &App, pane: u32| {
        app.terminal
            .tab_of(pane)
            .map(|t| t.screen.text())
            .unwrap_or_default()
    };
    let (_guard, folder) = workspace("/bin/sh");
    let mut rt = runtime(&folder);
    step(&mut rt, &folder, OPEN_TERMINAL);
    until(&mut rt, "the first shell's prompt", |app| {
        app.terminal
            .active_tab()
            .is_some_and(|t| t.life == Life::Running && !t.screen.text().trim().is_empty())
    });
    step(
        &mut rt,
        &folder,
        &format!("focus {INPUT_KEY}\ntype echo in-the-$((1+0))st\nkey Enter\n"),
    );
    until(&mut rt, "the first pane's output", |app| {
        text(app, 0).contains("in-the-1st")
    });

    // Split right: another terminal, with a shell of its own, takes the keys.
    rt.update(|app, act| app.split_another(act, crate::shell::Axis::Right, Pane::Terminal));
    until(&mut rt, "the second shell's prompt", |app| {
        app.terminal.current == 1
            && app.terminal.tabs.len() == 2
            && app
                .terminal
                .tab_of(1)
                .is_some_and(|t| t.life == Life::Running && !t.screen.text().trim().is_empty())
    });
    let second_input = super::Of(1).key(INPUT_KEY);
    step(
        &mut rt,
        &folder,
        &format!(
            "tick 100\nsettle\nexpect terminal-clear w > 10\nexpect terminal-2-clear w > 10\n\
             focus {second_input}\ntype echo in-the-$((1+1))nd\nkey Enter\n"
        ),
    );
    until(&mut rt, "the second pane's output", |app| {
        text(app, 1).contains("in-the-2nd")
    });
    assert!(!text(rt.state(), 0).contains("in-the-2"));
    assert!(!text(rt.state(), 1).contains("in-the-1st"));

    // The focus back in the first pane: what is typed goes to its shell.
    step(
        &mut rt,
        &folder,
        &format!("focus {INPUT_KEY}\ntype echo back-$((2+1))\nkey Enter\n"),
    );
    until(&mut rt, "the first pane's second command", |app| {
        text(app, 0).contains("back-3")
    });
    assert_eq!(rt.state().terminal.current, 0);
    assert!(!text(rt.state(), 1).contains("back-"));

    // Docked at the bottom, the second pane is in no tab: it still takes the keys, and a
    // shortcut pressed in it acts on its own shell.
    step(&mut rt, &folder, &format!("focus {second_input}\n"));
    rt.update(|app, act| app.dock_focused_pane(act, ::workspace::Edge::Bottom));
    step(
        &mut rt,
        &folder,
        &format!(
            "tick 100\nsettle\nexpect shell-dock-bottom-title text = Terminal 2\n\
             focus {INPUT_KEY}\nfocus {second_input}\ntype echo docked-$((2+2))\nkey Enter\n"
        ),
    );
    until(&mut rt, "the docked pane's output", |app| {
        text(app, 1).contains("docked-4")
    });
    let app = rt.state();
    assert_eq!(app.terminal.current, 1);
    assert_eq!(
        app.shell.active_tab().map(|t| t.focus),
        Some(Block::first(Pane::Terminal))
    );
    assert!(!text(app, 0).contains("docked-"));
    step(&mut rt, &folder, &format!("focus {INPUT_KEY}\n"));
    assert_eq!(rt.state().terminal.current, 0);

    // The second pane closes: its shell stays open, and the first keeps its own.
    rt.update(|app, act| {
        app.close_pane(
            act,
            Block {
                kind: Pane::Terminal,
                instance: 1,
            },
        );
    });
    let app = rt.state();
    assert_eq!((app.terminal.current, app.terminal.tabs.len()), (0, 2));
    assert!(text(app, 0).contains("back-3"));
    step(
        &mut rt,
        &folder,
        "tick 100\nsettle\nexpect-missing terminal-2-clear\nexpect terminal-clear w > 10\n",
    );
}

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
             expect terminal-screen-{}:0 text contains notes.txt (END)\n",
            first + 2,
            first + 3,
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
             \npress terminal-restart\ntick 100\nsettle\n",
            text.replace('\\', "\\\\").replace('\n', "\\n"),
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
             expect-missing {INPUT_KEY}\n",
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
        "tick 100\nsettle\nexpect terminal-starting w > 300\nexpect-missing terminal-error\n",
    );
}

#[test]
fn a_suggested_command_waits_at_the_prompt_and_tells_the_mentor() {
    let (_guard, folder) = workspace("/bin/sh");
    let mut rt = runtime(&folder);
    step(&mut rt, &folder, "size 1280 800\nsettle\n");
    rt.update(|app, act| super::paste_command(app, act, "echo penta-review"));
    until(&mut rt, "the command at the prompt", |app| {
        app.terminal.active_tab().is_some_and(|t| {
            t.life == Life::Running && t.screen.text().contains("echo penta-review")
        })
    });
    step(
        &mut rt,
        &folder,
        &format!("tick 100\nsettle\nexpect {INPUT_KEY} focused = true\n"),
    );
    let app = rt.state();
    let tab = app.terminal.active_tab().unwrap();
    assert!(
        !tab.screen.text().lines().any(|l| l == "penta-review"),
        "nothing ran:\n{}",
        tab.screen.text()
    );
    let events = app.host.as_ref().unwrap().bus().snapshot();
    let told = events
        .iter()
        .find(|e| e.kind == domain::EventKind::MentorExplanationReady)
        .expect("the mentor hears of the pasted command");
    assert_eq!(told.payload["command"], "echo penta-review");
    assert_eq!(told.payload["auto_executed"], false);
}

#[test]
fn a_refused_commands_reason_stays_until_escape() {
    let (_guard, folder) = workspace("/bin/sh");
    let mut rt = runtime(&folder);
    step(&mut rt, &folder, "size 1280 800\nsettle\n");
    rt.update(|app, act| super::paste_command(app, act, "echo penta-review"));
    until(&mut rt, "the command at the prompt", |app| {
        app.terminal
            .active_tab()
            .is_some_and(|t| t.life == Life::Running)
    });
    rt.update(|app, act| super::paste_command(app, act, "rm -rf /"));
    until(&mut rt, "the refusal", |app| {
        app.terminal.paste_blocked.is_some()
    });
    step(
        &mut rt,
        &folder,
        &format!(
            "tick 100\nsettle\nexpect terminal-paste-blocked label contains Blocked by policy\n\
             focus {INPUT_KEY}\nkey Escape\ntick 100\nsettle\n\
             expect-missing terminal-paste-blocked\n"
        ),
    );
}

/// The cell's centre in the window: `row` and `col` on the screen, from 0.
fn cell_point(rt: &mut Runtime<App>, row: u16, col: u16) -> (f32, f32) {
    let row_rect = rt.rect_of(&format!("terminal-screen-{row}")).unwrap();
    // The cell width, from the first run on the screen.
    let screen = &rt.state().terminal.active_tab().unwrap().screen;
    let (drawn, cells) = (0..screen.size().1)
        .find_map(|r| {
            let line = screen.line(r, None);
            let run = line
                .first()
                .filter(|run| !run.text.starts_with(' ') && !run.text.contains('/'))?;
            Some((r, run.cells))
        })
        .unwrap();
    let run = rt.rect_of(&format!("terminal-screen-{drawn}:0")).unwrap();
    let cell_w = run.w / f32::from(cells);
    (
        row_rect.x + (f32::from(col) + 0.5) * cell_w,
        row_rect.y + row_rect.h / 2.0,
    )
}

/// The bytes of a queued keystroke write.
fn bytes_of(item: Outgoing) -> Vec<u8> {
    match item {
        Outgoing::Bytes(_, bytes) => bytes,
        Outgoing::Paste { text, .. } => text.into_bytes(),
        Outgoing::Line { text, .. } => text.into_bytes(),
    }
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

    let (keys, mut incoming) = mpsc::channel(16);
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
    assert!(matches!(
        incoming.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    step(&mut rt, &folder, "press terminal-clear\n");
    assert_eq!(bytes_of(incoming.try_recv().unwrap()), [12]);
}

#[test]
fn an_unread_input_queue_does_not_hold_up_another_shell() {
    // A shell with the prompt hook: one without it holds raw input back instead of queueing it.
    let Some((_guard, folder, mut rt)) = zsh_workspace() else {
        return;
    };
    // Out of line mode, so a write the program does not read blocks. In line mode macOS drops
    // what does not fit, and the queue drains by itself.
    command(&mut rt, &folder, "stty -icanon; sleep 30");
    until(&mut rt, "sleep in the foreground", |app| {
        app.terminal
            .active_tab()
            .unwrap()
            .foreground_process
            .as_deref()
            == Some("sleep")
    });
    let parked = rt.state().terminal.active_tab().unwrap().id.clone();
    let queue = rt
        .state()
        .terminal
        .active_tab()
        .unwrap()
        .pty
        .as_ref()
        .unwrap()
        .input
        .clone();
    let unread = |len| Outgoing::Bytes(session::Input::Raw, vec![b'x'; len]);
    // More than any PTY buffers: the writer thread takes it and stays in that write.
    assert!(
        queue
            .try_send(unread(4 * super::MAX_PTY_WRITE_BYTES))
            .is_ok()
    );
    until(&mut rt, "the writer to take the large write", |_| {
        queue.capacity() == session::INPUT_QUEUE
    });
    for _ in 0..session::INPUT_QUEUE {
        assert!(queue.try_send(unread(1)).is_ok());
    }
    drop(queue);
    rt.update(|app, _| session::write_bytes_to_pty(app, &parked, vec![b'x'], session::Input::Raw));
    assert!(
        rt.state()
            .shell
            .notes
            .iter()
            .any(|note| note.text.contains("these keys were not sent"))
    );

    // Ctrl+C would wait behind the unread keys, so it goes to the job as a signal.
    rt.update(|app, _| session::write_bytes_to_pty(app, &parked, vec![3], session::Input::Raw));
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
        session::resize_pty(app, &second, (40, 10));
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
        let result = host.runtime().block_on(session::spawn_pty_session_on_host(
            host.clone(),
            sid.into(),
            40,
            10,
            settings::terminal::TerminalPrefs::default(),
            ui.clone(),
        ));
        assert!(result.is_ok());
        rt.update(|app, _| super::spawned(app, &host, sid, result));
        until(&mut rt, "the abandoned shell to be killed", |_| {
            while let Ok(event) = events.try_recv() {
                if event.kind == domain::EventKind::TerminalCommandFinished {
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
    use super::session::Foreground;
    use pty::{MAX_PENDING_OUTPUT, output_pipe};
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
        fn checking(&self) -> Option<pty::Checking> {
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
        .spawn(session::read_output(rx, ForegroundJob, ui, sid));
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
    assert_eq!(bytes_of(incoming.try_recv().unwrap()), [3]);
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
                && (!t.screen.text().trim().is_empty() || t.screen.blocks().hooked)
                && (!t.screen.blocks().hooked || t.checking == Some(Checking::Checked))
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
        app.terminal.active_tab().is_some_and(|t| {
            t.shell_in_foreground == Some(true)
                && (!t.screen.blocks().hooked || t.checking == Some(Checking::Checked))
        })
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
        .upsert_approval_rule(&domain::ApprovalRuleRecord {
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
        session::write_bytes_to_pty(app, &sid, paste, session::Input::Raw);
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
    // The command line the shell drew holds the probe and nothing the terminal answered: no
    // echoed answer (`^[[?1;2c`) sits before it.
    let probe = "echo OK_$((1+1))";
    assert!(
        screen.lines().any(|l| l.trim() == probe),
        "the probe was typed behind leftover input:\n{screen}"
    );
}

#[test]
fn the_lock_is_never_loosened_by_a_saved_rule_and_the_stricter_decision_wins() {
    use policy::PolicyDecision::{Allow, Deny, RequireApproval};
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
        let got = match a.strictest(b) {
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
            .upsert_approval_rule(&domain::ApprovalRuleRecord {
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
    let locked = policy::ScopePolicy::default().with_passive_only_lock(true);
    let open = policy::ScopePolicy::default();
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
    rt.update(|app, _| session::write_bytes_to_pty(app, &sid, vec![3], session::Input::Raw));
    until(&mut rt, "sleep to be interrupted", |app| {
        app.terminal.active_tab().unwrap().shell_in_foreground == Some(true)
    });
    let screen = probe_prompt(&mut rt, &folder);
    assert!(!ran.exists(), "typed-ahead input ran after the interrupt");
    assert!(!screen.contains("not found"), "{screen}");
}

// ---- Blocks, the gate and the screen's own controls ---------------------------------------

use super::actions;
use super::blocks::Block;
use pty::Checking;

/// The shells with Penta's hooks: zsh and bash 3.2 (macOS's `/bin/bash`).
const HOOKED: [&str; 2] = ["/bin/zsh", "/bin/bash"];

/// A workspace whose shell is `shell`, waited on until the hooks answer and its prompt is
/// checked; `None` where the shell is not installed.
fn hooked(shell: &str) -> Option<(tempfile::TempDir, PathBuf, Runtime<App>)> {
    if !Path::new(shell).exists() {
        return None;
    }
    let (guard, folder) = workspace(shell);
    let mut rt = runtime(&folder);
    step(&mut rt, &folder, OPEN_TERMINAL);
    until(&mut rt, "a checked prompt", |app| {
        app.terminal.active_tab().is_some_and(|t| {
            t.life == Life::Running
                && t.checking == Some(Checking::Checked)
                && t.screen.blocks().hooked
        })
    });
    Some((guard, folder, rt))
}

fn blocks(app: &App) -> &[Block] {
    app.terminal.active_tab().unwrap().screen.blocks().list()
}

fn block_of<'a>(app: &'a App, cmd: &str) -> Option<&'a Block> {
    blocks(app)
        .iter()
        .find(|b| b.command.as_deref() == Some(cmd))
}

/// The shell has drawn a whole new prompt (its command line has a start) and is checked: the
/// phase alone stays `Checked` through a refusal, so it does not say the prompt is back.
fn ready_prompt(app: &App) -> bool {
    app.terminal.active_tab().is_some_and(|t| {
        t.checking == Some(Checking::Checked)
            && t.screen
                .blocks()
                .list()
                .last()
                .is_some_and(|b| b.input.is_some() && b.command.is_none() && b.refused.is_none())
    })
}

/// Types `cmd` in the screen and waits until its block ended.
fn run_line(rt: &mut Runtime<App>, folder: &Path, cmd: &str) {
    command(rt, folder, cmd);
    until(rt, cmd, |app| {
        block_of(app, cmd).is_some_and(Block::finished)
    });
    // And the prompt is back, where the next line is checked.
    until(rt, "the prompt", |app| {
        app.terminal
            .active_tab()
            .is_some_and(|t| t.checking == Some(Checking::Checked))
    });
}

/// Screen rows (from 0) that hold `words`, the last one being the output when a command line
/// holds the same words.
fn rows_with(app: &App, words: &str) -> Vec<u16> {
    let rows = app.terminal.active_tab().unwrap().screen.size().1;
    (0..rows)
        .filter(|r| screen_row(app, *r).contains(words))
        .collect()
}

#[test]
fn typing_in_the_screen_makes_a_block_with_its_exit_and_time() {
    for shell in HOOKED {
        let Some((_guard, folder, mut rt)) = hooked(shell) else {
            continue;
        };
        run_line(&mut rt, &folder, "echo hi");
        let app = rt.state();
        let tab = app.terminal.active_tab().unwrap();
        let b = block_of(app, "echo hi").unwrap();
        assert_eq!(b.status, Some(0), "{shell}");
        assert!(b.duration_ms.is_some(), "{shell}: no duration");
        assert!(b.refused.is_none());
        assert_eq!(
            actions::output_text(tab, b.id).as_deref(),
            Some("hi\n"),
            "{shell}"
        );
        let info = actions::footer_info(app).unwrap();
        assert_eq!(info.last_command.as_deref(), Some("echo hi"), "{shell}");
        assert_eq!(info.last_status, Some(0));
        assert!(info.directory.unwrap().ends_with("lab"), "{shell}");
        let id = b.id;
        step(
            &mut rt,
            &folder,
            &format!(
                "tick 100\nsettle\nexpect terminal-block-{id}-status w > 0\nexpect terminal-checking label contains are checked against the policy\n"
            ),
        );
    }
}

#[test]
fn a_failed_command_shows_its_exit_code() {
    for shell in HOOKED {
        let Some((_guard, folder, mut rt)) = hooked(shell) else {
            continue;
        };
        run_line(&mut rt, &folder, "sh -c 'exit 7'");
        let b = block_of(rt.state(), "sh -c 'exit 7'").unwrap();
        assert_eq!(b.status, Some(7), "{shell}");
        let info = actions::footer_info(rt.state()).unwrap();
        assert_eq!(info.last_status, Some(7));
    }
}

#[test]
fn a_refused_command_never_runs_and_shows_its_reason() {
    for shell in HOOKED {
        let Some((_guard, folder, mut rt)) = hooked(shell) else {
            continue;
        };
        let host = rt.state().host.clone().unwrap();
        host.store
            .upsert_approval_rule(&domain::ApprovalRuleRecord {
                id: "deny-touch".into(),
                name: "Deny touch".into(),
                enabled: true,
                match_kind: "argv_prefix".into(),
                pattern: "touch".into(),
                action: "deny".into(),
                created_at_ms: 1,
            })
            .unwrap();
        let ran = folder.join("ran");
        let line = format!("touch {}", ran.display());
        command(&mut rt, &folder, &line);
        until(&mut rt, "the refusal", |app| {
            blocks(app)
                .iter()
                .any(|b| b.refused.as_ref().is_some_and(|r| r.command == line))
        });
        // The shell leaves a refused line on the command line to edit: clear it, and the next
        // command runs: the refused one is long settled.
        until(&mut rt, "the prompt after the refusal", ready_prompt);
        step(&mut rt, &folder, "tick 100\nsettle\nkey u ctrl\n");
        run_line(&mut rt, &folder, "echo AFTER");
        assert!(!ran.exists(), "{shell}: the refused command ran");
        let app = rt.state();
        let b = blocks(app).iter().find(|b| b.refused.is_some()).unwrap();
        assert!(
            b.refused
                .as_ref()
                .unwrap()
                .reason
                .contains("Blocked by policy"),
            "{shell}"
        );
        assert!(
            b.command.is_none(),
            "a refused line has no run: {:#?}",
            blocks(app)
        );
        let id = b.id;
        step(
            &mut rt,
            &folder,
            &format!(
                "tick 100\nsettle\nexpect terminal-block-{id}-refused label contains Not run\n"
            ),
        );
        let ran_audit = host
            .store
            .list_command_audits(30)
            .unwrap()
            .iter()
            .any(|a| a.command == line);
        assert!(ran_audit, "{shell}: the refusal is in the audit");
    }
}

#[test]
fn a_command_that_needs_approval_waits_for_the_answer() {
    for shell in HOOKED {
        let Some((_guard, folder, mut rt)) = hooked(shell) else {
            continue;
        };
        let host = rt.state().host.clone().unwrap();
        host.store
            .upsert_approval_rule(&domain::ApprovalRuleRecord {
                id: "ask-printf".into(),
                name: "Ask printf".into(),
                enabled: true,
                match_kind: "argv_prefix".into(),
                pattern: "printf".into(),
                action: "ask".into(),
                created_at_ms: 1,
            })
            .unwrap();
        let yes = "printf APPROVED_%s ok";
        command(&mut rt, &folder, yes);
        until(&mut rt, "the question", |app| {
            app.terminal.pending_approval.is_some()
        });
        step(
            &mut rt,
            &folder,
            "tick 100\nsettle\npress terminal-approval-confirm\n",
        );
        until(&mut rt, "the approved command", |app| {
            block_of(app, yes).is_some_and(Block::finished)
        });
        let tab = rt.state().terminal.active_tab().unwrap();
        assert!(tab.screen.text().contains("APPROVED_ok"), "{shell}");

        let no = "printf DECLINED_%s ok";
        until(&mut rt, "the prompt", |app| {
            app.terminal
                .active_tab()
                .is_some_and(|t| t.checking == Some(Checking::Checked))
        });
        command(&mut rt, &folder, no);
        until(&mut rt, "the second question", |app| {
            app.terminal.pending_approval.is_some()
        });
        step(
            &mut rt,
            &folder,
            "tick 100\nsettle\npress terminal-approval-cancel\n",
        );
        until(&mut rt, "the refusal", |app| {
            blocks(app)
                .iter()
                .any(|b| b.refused.as_ref().is_some_and(|r| r.command == no))
        });
        // The shell is back at a checked prompt, with the refused line left to edit.
        until(&mut rt, "the prompt after the refusal", ready_prompt);
        step(&mut rt, &folder, "tick 100\nsettle\nkey u ctrl\n");
        run_line(&mut rt, &folder, "echo AFTER");
        let tab = rt.state().terminal.active_tab().unwrap();
        assert!(!tab.screen.text().contains("DECLINED_ok"), "{shell}");
        assert!(rt.state().terminal.pending_approval.is_none());
    }
}

#[test]
fn the_prompt_jumps_between_commands() {
    for shell in HOOKED {
        let Some((_guard, folder, mut rt)) = hooked(shell) else {
            continue;
        };
        for n in ["one", "two", "three"] {
            run_line(&mut rt, &folder, &format!("echo {n}"));
        }
        let starts = |app: &App| -> Vec<u64> { blocks(app).iter().map(|b| b.start).collect() };
        let jump = |app: &App| app.terminal.active_tab().unwrap().jump_from;
        let all = starts(rt.state());
        let last = all.len() - 1;
        step(&mut rt, &folder, "press terminal-prompt-previous\nsettle\n");
        assert_eq!(
            jump(rt.state()),
            Some(all[last - 1]),
            "{shell}: previous from the end"
        );
        step(&mut rt, &folder, "press terminal-prompt-previous\nsettle\n");
        assert_eq!(
            jump(rt.state()),
            Some(all[last - 2]),
            "{shell}: previous again"
        );
        step(&mut rt, &folder, "press terminal-prompt-next\nsettle\n");
        assert_eq!(jump(rt.state()), Some(all[last - 1]), "{shell}: next");
        // Typing starts again from the end.
        command(&mut rt, &folder, "echo four");
        until(&mut rt, "four", |app| {
            block_of(app, "echo four").is_some_and(Block::finished)
        });
        assert_eq!(jump(rt.state()), None, "{shell}: typing resets the jump");
    }
}

#[test]
fn long_output_folds_and_unfolds_and_a_find_match_inside_opens_it() {
    for shell in HOOKED {
        let Some((_guard, folder, mut rt)) = hooked(shell) else {
            continue;
        };
        run_line(&mut rt, &folder, "seq 1 30");
        let (id, rows) = {
            let b = block_of(rt.state(), "seq 1 30").unwrap();
            assert!(b.can_fold(), "{shell}: 30 lines can fold");
            (b.id, b.output_rows())
        };
        assert!(rows >= 30);
        step(
            &mut rt,
            &folder,
            &format!(
                "tick 100\nsettle\nhover terminal-block-{id}-bar\npress terminal-block-{id}-fold\ntick 100\nsettle\n"
            ),
        );
        step(
            &mut rt,
            &folder,
            &format!("expect terminal-block-{id}-folded w > 0\n"),
        );
        assert!(block_of(rt.state(), "seq 1 30").unwrap().folded, "{shell}");
        // The output is not drawn, but it is still there: copy takes it.
        let tab = rt.state().terminal.active_tab().unwrap();
        let out = actions::output_text(tab, id).unwrap();
        assert!(
            out.starts_with("1\n") && out.ends_with("30\n"),
            "{shell}: {out:?}"
        );
        // Find a line inside the fold: the block opens for the current match.
        step(
            &mut rt,
            &folder,
            "key f cmd\ntick 100\nsettle\ntype 17\ntick 100\nsettle\n",
        );
        let app = rt.state();
        let marks = crate::shell::find::marks(app, crate::panes::Pane::Terminal, 0)
            .expect("find marks the terminal's text");
        assert!(!marks.ranges.is_empty(), "{shell}: 17 is in the output");
        step(
            &mut rt,
            &folder,
            &format!("expect-missing terminal-block-{id}-folded\n"),
        );
        step(&mut rt, &folder, "key Escape\nsettle\n");
        // Closing find folds it again; pressing the placeholder shows the output.
        step(&mut rt, &folder, "tick 100\nsettle\n");
        step(
            &mut rt,
            &folder,
            &format!(
                "expect terminal-block-{id}-folded w > 0\npress terminal-block-{id}-folded\ntick 100\nsettle\n"
            ),
        );
        step(
            &mut rt,
            &folder,
            &format!("expect-missing terminal-block-{id}-folded\n"),
        );
        assert!(!block_of(rt.state(), "seq 1 30").unwrap().folded);
    }
}

#[test]
fn a_block_copies_its_command_and_runs_again() {
    for shell in HOOKED {
        let Some((_guard, folder, mut rt)) = hooked(shell) else {
            continue;
        };
        run_line(&mut rt, &folder, "echo again");
        let id = block_of(rt.state(), "echo again").unwrap().id;
        step(
            &mut rt,
            &folder,
            &format!(
                "tick 100\nsettle\nhover terminal-block-{id}-bar\npress terminal-block-{id}-copy-command\nexpect-clipboard echo again\nhover terminal-block-{id}-bar\npress terminal-block-{id}-copy-output\nexpect-clipboard again\\n\nhover terminal-block-{id}-bar\npress terminal-block-{id}-rerun\n"
            ),
        );
        until(&mut rt, "the second run", |app| {
            blocks(app)
                .iter()
                .filter(|b| b.command.as_deref() == Some("echo again") && b.finished())
                .count()
                == 2
        });
    }
}

#[test]
fn a_link_on_the_screen_opens_where_it_belongs() {
    for shell in HOOKED {
        let Some((_guard, folder, mut rt)) = hooked(shell) else {
            continue;
        };
        let ws = rt
            .state()
            .host
            .clone()
            .unwrap()
            .workspace_dir
            .canonicalize()
            .unwrap();
        std::fs::write(ws.join("notes.txt"), "hello\nworld\n").unwrap();
        let shown = format!(
            "printf 'see http://127.0.0.1:9/docs and {}/notes.txt:2\\n'",
            ws.display()
        );
        // A plain row to measure a cell by: a row with a link is cut into pieces when drawn.
        run_line(&mut rt, &folder, "echo abcdefghij");
        run_line(&mut rt, &folder, &shown);
        step(&mut rt, &folder, "tick 100\nsettle\n");
        // The output row, not the command line that holds the same words.
        let row = *rows_with(rt.state(), "see http://").last().unwrap();
        let (x, y) = cell_point(&mut rt, row, 10);
        step(
            &mut rt,
            &folder,
            &format!("down {x} {y}\nup {x} {y}\nexpect-opened http://127.0.0.1:9/docs\n"),
        );
        let (x, y) = cell_point(&mut rt, row, 37);
        step(
            &mut rt,
            &folder,
            &format!("down {x} {y}\nup {x} {y}\nsettle\n"),
        );
        let opened =
            rt.state().shell.active_tab().map(|t| t.focus) == Some(crate::panes::Pane::File.into());
        assert!(
            opened,
            "{shell}: a file link opens a Files tab; notes: {:?}",
            rt.state()
                .shell
                .notes
                .iter()
                .map(|n| n.text.clone())
                .collect::<Vec<_>>()
        );
    }
}

#[test]
fn a_resize_reflows_the_scrollback_and_keeps_the_prompt() {
    for shell in HOOKED {
        let Some((_guard, folder, mut rt)) = hooked(shell) else {
            continue;
        };
        let words = "wrap-".repeat(30);
        run_line(&mut rt, &folder, &format!("echo {words}"));
        let sid = rt.state().terminal.active_tab().unwrap().id.clone();
        rt.update(|app, _| session::resize_pty(app, &sid, (60, 20)));
        let app = rt.state();
        let tab = app.terminal.active_tab().unwrap();
        assert_eq!(tab.screen.size(), (60, 20));
        // 150 characters over 60 columns: three rows that read as one line again when wider.
        let text = tab.screen.text();
        assert!(
            text.lines().filter(|l| l.contains("wrap-")).count() >= 3,
            "{shell}: reflowed to the new width:\n{text}"
        );
        let b = block_of(app, &format!("echo {words}")).unwrap();
        assert_eq!(b.status, Some(0));
        rt.update(|app, _| session::resize_pty(app, &sid, (200, 20)));
        let app = rt.state();
        let wide = app.terminal.active_tab().unwrap().screen.text();
        assert!(
            wide.lines()
                .any(|l| l.trim_end().ends_with(words.trim_end())),
            "{shell}: one row again when wide:\n{wide}"
        );
        // The prompt is still there and typing still works.
        run_line(&mut rt, &folder, "echo STILL_HERE");
        assert!(block_of(rt.state(), "echo STILL_HERE").is_some());
    }
}

#[test]
fn less_works_through_the_screen_and_leaves_no_stray_input() {
    for shell in HOOKED {
        let Some((_guard, folder, mut rt)) = hooked(shell) else {
            continue;
        };
        std::fs::write(folder.join("pages.txt"), "one\ntwo\nthree\n").unwrap();
        command(&mut rt, &folder, "less -+F -+X pages.txt");
        until(&mut rt, "less on its screen", |app| {
            let tab = app.terminal.active_tab().unwrap();
            tab.screen.alternate() && tab.shell_in_foreground == Some(false)
        });
        // The header says plainly that a program holds the keyboard.
        until(&mut rt, "the header to say so", |app| {
            app.terminal
                .active_tab()
                .and_then(|t| t.check_status())
                .is_some_and(|(check, words)| {
                    check == super::Check::Unchecked && words.contains("less")
                })
        });
        step(
            &mut rt,
            &folder,
            "tick 100\nsettle\nexpect terminal-checking label contains Unchecked\nkey q\n",
        );
        until(&mut rt, "the prompt back", |app| {
            let tab = app.terminal.active_tab().unwrap();
            !tab.screen.alternate()
                && tab.checking == Some(Checking::Checked)
                && tab.shell_in_foreground == Some(true)
        });
        // Nothing typed at less stayed behind: the next command runs as typed.
        run_line(&mut rt, &folder, "echo OK_AFTER_LESS");
        let tab = rt.state().terminal.active_tab().unwrap();
        let b = block_of(rt.state(), "echo OK_AFTER_LESS").unwrap();
        assert_eq!(
            actions::output_text(tab, b.id).as_deref(),
            Some("OK_AFTER_LESS\n")
        );
    }
}

#[test]
fn a_shell_without_the_hook_says_it_is_unchecked() {
    let (_guard, folder) = workspace("/bin/sh");
    let mut rt = runtime(&folder);
    step(&mut rt, &folder, OPEN_TERMINAL);
    shell_ready(&mut rt);
    until(&mut rt, "the header to say so", |app| {
        app.terminal
            .active_tab()
            .and_then(|t| t.check_status())
            .is_some_and(|(check, words)| {
                check == super::Check::Unchecked && words.starts_with("Unchecked")
            })
    });
    step(
        &mut rt,
        &folder,
        "tick 100\nsettle\nexpect terminal-checking label contains Unchecked\n",
    );
}

#[test]
fn a_typed_key_is_one_write_and_is_drawn_within_a_frame_budget() {
    let Some((_guard, folder, mut rt)) = hooked("/bin/zsh") else {
        return;
    };
    let typed = "abcdefghijklmnopqrst";
    step(&mut rt, &folder, &format!("focus {INPUT_KEY}\n"));
    let mut worst = Duration::ZERO;
    let mut total = Duration::ZERO;
    for (i, c) in typed.chars().enumerate() {
        let started = Instant::now();
        step(&mut rt, &folder, &format!("type {c}\n"));
        until(&mut rt, "the key's echo", |app| {
            let tab = app.terminal.active_tab().unwrap();
            let want: String = typed.chars().take(i + 1).collect();
            tab.screen
                .text()
                .lines()
                .any(|l| l.trim().starts_with(&want))
        });
        let took = started.elapsed();
        worst = worst.max(took);
        total += took;
    }
    // One write per key: a doubled write would echo `aabb…`, and a dropped one leaves a gap.
    let screen = rt.state().terminal.active_tab().unwrap().screen.text();
    assert!(
        screen.lines().any(|l| l.trim().starts_with(typed)),
        "{screen}"
    );
    // A debug build, one frame stepped per key: the echo is drawn well inside a second.
    assert!(
        worst < Duration::from_secs(3),
        "the slowest key took {worst:?}"
    );
    assert!(
        (total / typed.len() as u32) < Duration::from_millis(750),
        "keys took {:?} each on average",
        total / typed.len() as u32
    );
}

#[test]
fn an_output_flood_with_blocks_keeps_frames_and_memory_bounded() {
    let Some((_guard, folder, mut rt)) = hooked("/bin/zsh") else {
        return;
    };
    // Eight commands of 1 500 lines each: six times what the scrollback holds.
    for i in 0..8 {
        let cmd = format!("seq {} {}", i * 1500, i * 1500 + 1499);
        run_line(&mut rt, &folder, &cmd);
    }
    let tab = rt.state().terminal.active_tab().unwrap();
    assert!(
        tab.screen.history_len() <= super::screen::SCROLLBACK_ROWS,
        "{} rows kept",
        tab.screen.history_len()
    );
    let kept = tab.screen.blocks().list();
    assert!(
        kept.len() <= 9 && !kept.is_empty(),
        "{} blocks kept",
        kept.len()
    );
    // Blocks whose rows left the scrollback are gone, so the list is as old as the rows.
    assert!(
        kept.iter().all(|b| b.start >= tab.screen.first_row()),
        "a block outlived its rows"
    );
    // What the view builds is what is in sight, not what is kept.
    let shown = tab.shown_rows();
    let n = super::view::items(tab, shown, None).len();
    assert!(n <= super::screen::SCROLLBACK_ROWS + 200, "{n} items");
    let started = Instant::now();
    for _ in 0..30 {
        step(&mut rt, &folder, "tick 16\n");
    }
    let each = started.elapsed() / 30;
    assert!(
        each < Duration::from_millis(100),
        "a frame took {each:?} after the flood"
    );
    step(
        &mut rt,
        &folder,
        "settle\nexpect terminal-checking label contains are checked against the policy\n",
    );
}

#[test]
fn a_nested_shell_shows_unchecked() {
    let Some((_guard, folder, mut rt)) = hooked("/bin/zsh") else {
        return;
    };
    command(&mut rt, &folder, "bash --norc");
    until(&mut rt, "the header to say unchecked", |app| {
        app.terminal
            .active_tab()
            .and_then(|t| t.check_status())
            .is_some_and(|(check, _)| check == super::Check::Unchecked)
    });
    step(
        &mut rt,
        &folder,
        "tick 100\nsettle\nexpect terminal-checking label contains Unchecked\n",
    );
}

#[test]
fn lines_that_would_change_the_check_are_refused_and_say_why() {
    for line in ["exec bash --norc", "PROMPT_COMMAND="] {
        let Some((_guard, folder, mut rt)) = hooked("/bin/bash") else {
            continue;
        };
        command(&mut rt, &folder, line);
        until(&mut rt, "the refusal", |app| {
            blocks(app).iter().any(|b| {
                b.refused
                    .as_ref()
                    .is_some_and(|r| r.reason.contains("change Penta's command check"))
            })
        });
        let id = blocks(rt.state())
            .iter()
            .find(|b| b.refused.is_some())
            .unwrap()
            .id;
        step(
            &mut rt,
            &folder,
            &format!(
                "tick 100\nsettle\nexpect terminal-block-{id}-refused w > 0\nexpect terminal-checking label contains are checked against the policy\n"
            ),
        );
    }
}

#[test]
fn a_pasted_line_that_would_change_the_check_is_refused_and_says_why() {
    let Some((_guard, folder, mut rt)) = hooked("/bin/bash") else {
        return;
    };
    until(&mut rt, "a checked prompt", |app| {
        app.terminal
            .active_tab()
            .is_some_and(|t| t.checking == Some(Checking::Checked))
    });
    rt.update(|app, _| {
        let sid = app.terminal.active_tab().unwrap().id.clone();
        session::paste_to_pty(app, &sid, "trap - DEBUG".into(), session::Input::Keys);
    });
    until(&mut rt, "the pasted line", |app| {
        app.terminal
            .active_tab()
            .is_some_and(|t| t.screen.text().contains("trap - DEBUG"))
    });
    step(&mut rt, &folder, &format!("focus {INPUT_KEY}\nkey Enter\n"));
    until(&mut rt, "the refusal", |app| {
        blocks(app).iter().any(|b| {
            b.refused
                .as_ref()
                .is_some_and(|r| r.reason.contains("change Penta's command check"))
        })
    });
    let id = blocks(rt.state())
        .iter()
        .find(|b| b.refused.is_some())
        .unwrap()
        .id;
    step(
        &mut rt,
        &folder,
        &format!("tick 100\nsettle\nexpect terminal-block-{id}-refused w > 0\n"),
    );
}

#[test]
fn a_rerun_replaces_a_half_typed_line() {
    for shell in HOOKED {
        let Some((_guard, folder, mut rt)) = hooked(shell) else {
            continue;
        };
        run_line(&mut rt, &folder, "echo first");
        step(
            &mut rt,
            &folder,
            &format!("focus {INPUT_KEY}\ntype echo half\n"),
        );
        let id = block_of(rt.state(), "echo first").unwrap().id;
        step(
            &mut rt,
            &folder,
            &format!(
                "hover terminal-block-{id}-rerun\npress terminal-block-{id}-rerun\ntick 100\nsettle\n"
            ),
        );
        until(&mut rt, "the second run", |app| {
            blocks(app)
                .iter()
                .filter(|b| b.command.as_deref() == Some("echo first") && b.finished())
                .count()
                == 2
        });
        assert!(
            blocks(rt.state())
                .iter()
                .all(|b| b.command.as_deref().is_none_or(|c| !c.contains("half"))),
            "{shell}: the half-typed text joined the command"
        );
    }
}

#[test]
fn two_hundred_keys_over_five_prompts_lose_none() {
    let Some((_guard, folder, mut rt)) = hooked("/bin/zsh") else {
        return;
    };
    step(&mut rt, &folder, &format!("focus {INPUT_KEY}\n"));
    for prompt in 0..5 {
        // 40 keys at full speed: one script step, no waiting between them.
        let typed: String = (0..40)
            .map(|i| (b'a' + ((i + prompt) % 26) as u8) as char)
            .collect();
        step(&mut rt, &folder, &format!("type {typed}\n"));
        until(&mut rt, "every key echoed", |app| {
            let t = app.terminal.active_tab().unwrap();
            t.screen
                .text()
                .lines()
                .any(|l| l.trim().starts_with(typed.as_str()))
        });
        // Enter runs it (as an unknown command) and brings the next prompt.
        step(&mut rt, &folder, "key Enter\n");
        until(&mut rt, "the next prompt", |app| {
            block_of(app, &typed).is_some_and(Block::finished)
                && app
                    .terminal
                    .active_tab()
                    .is_some_and(|t| t.checking == Some(Checking::Checked))
        });
    }
}

/// The first node of a written tree with key `key`.
fn node<'a>(v: &'a serde_json::Value, key: &str) -> Option<&'a serde_json::Value> {
    if v.get("key").and_then(|k| k.as_str()) == Some(key) {
        return Some(v);
    }
    v.get("children")?
        .as_array()?
        .iter()
        .find_map(|c| node(c, key))
}

/// The first node whose text holds `words`.
fn node_with_text<'a>(v: &'a serde_json::Value, words: &str) -> Option<&'a serde_json::Value> {
    let own = ["text", "label"].iter().any(|k| {
        v.get(k)
            .and_then(|t| t.as_str())
            .is_some_and(|t| t.contains(words))
    });
    if own
        && v.get("children")
            .and_then(|c| c.as_array())
            .is_none_or(|c| c.is_empty())
    {
        return Some(v);
    }
    v.get("children")?
        .as_array()?
        .iter()
        .find_map(|c| node_with_text(c, words))
}

/// (x, y, w, h) of a node of a written tree.
fn rect(n: &serde_json::Value) -> [f32; 4] {
    let b = &n["bounds"];
    let f = |k: &str| b[k].as_f64().unwrap_or(0.0) as f32;
    [f("x"), f("y"), f("w"), f("h")]
}

/// The tree on screen now, at window size `w` x `h` in the light theme.
fn tree_at(rt: &mut Runtime<App>, folder: &Path, w: u32, h: u32) -> serde_json::Value {
    let file = folder.join("tree.json");
    step(
        rt,
        folder,
        &format!(
            "dark off\nsize {w} {h}\ntick 200\nsettle\ntree {}\n",
            file.display()
        ),
    );
    serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap()
}

/// The tree after `ticks` more milliseconds of frames, without waiting for anything to settle.
fn tree_after(rt: &mut Runtime<App>, folder: &Path, ticks: u32) -> serde_json::Value {
    let file = folder.join("tree.json");
    step(
        rt,
        folder,
        &format!("tick {ticks}\ntree {}\n", file.display()),
    );
    serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap()
}

fn scroll_y(tree: &serde_json::Value) -> f64 {
    node(tree, "terminal-scroll").unwrap()["scroll"]["y"]
        .as_f64()
        .unwrap()
}

#[test]
fn the_first_prompt_bar_is_whole_below_the_strip_at_both_sizes() {
    for shell in HOOKED {
        let Some((_guard, folder, mut rt)) = hooked(shell) else {
            continue;
        };
        run_line(&mut rt, &folder, "echo hello");
        run_line(&mut rt, &folder, "sh -c 'seq 1 3; exit 3'");
        for (w, h) in [(900, 600), (1280, 800)] {
            let tree = tree_at(&mut rt, &folder, w, h);
            let strip = rect(node(&tree, "terminal-checking").unwrap());
            let bar = rect(node(&tree, "terminal-block-0-bar").unwrap());
            assert!(
                bar[1] >= strip[1] + strip[3],
                "{shell} {w}x{h}: the first bar starts at {} under the strip that ends at {}",
                bar[1],
                strip[1] + strip[3]
            );
            assert_eq!(scroll_y(&tree), 0.0, "{shell} {w}x{h}: rows scrolled away");
        }
    }
}

#[test]
fn a_find_match_far_up_scrolls_into_view_and_the_offset_holds() {
    for shell in HOOKED {
        let Some((_guard, folder, mut rt)) = hooked(shell) else {
            continue;
        };
        run_line(&mut rt, &folder, "echo needle-far");
        run_line(&mut rt, &folder, "seq 1 300");
        run_line(&mut rt, &folder, "seq 1 300");
        for (w, h) in [(900, 600), (1280, 800)] {
            // At the foot of the scrollback, with the match hundreds of rows above.
            tree_at(&mut rt, &folder, w, h);
            step(&mut rt, &folder, "key Escape\ntick 100\nsettle\n");
            step(&mut rt, &folder, "focus terminal-console:input:input\n");
            step(
                &mut rt,
                &folder,
                "key End cmd\ntick 300\nsettle\nkey f cmd\ntick 100\nsettle\nexpect find-bar w > 0\n",
            );
            step(&mut rt, &folder, "type needle-far\ntick 100\nsettle\n");
            // The scroll glides to the match and then holds: two frames later it is where it was.
            let at_rest = tree_after(&mut rt, &folder, 16);
            let later = tree_after(&mut rt, &folder, 16);
            let last = tree_after(&mut rt, &folder, 16);
            assert_eq!(
                (scroll_y(&at_rest), scroll_y(&later)),
                (scroll_y(&later), scroll_y(&last)),
                "{shell} {w}x{h}: the offset kept moving after the search settled"
            );
            assert!(
                scroll_y(&last) < 100.0,
                "the match is at the top of the scrollback"
            );
            let view = rect(node(&last, "terminal-scroll").unwrap());
            let hit = node_with_text(&last, "needle-far")
                .unwrap_or_else(|| panic!("{shell} {w}x{h}: the match is not drawn"));
            let at = rect(hit);
            assert!(
                at[1] >= view[1] && at[1] + at[3] <= view[1] + view[3],
                "{shell} {w}x{h}: the match {at:?} is outside the view {view:?}"
            );
            step(&mut rt, &folder, "key Escape\ntick 100\nsettle\n");
        }
    }
}

#[test]
fn clear_keeps_the_blocks_before_it_in_the_scrollback() {
    for shell in HOOKED {
        let Some((_guard, folder, mut rt)) = hooked(shell) else {
            continue;
        };
        run_line(&mut rt, &folder, "echo before-clear");
        run_line(&mut rt, &folder, "clear");
        run_line(&mut rt, &folder, "echo after-clear");
        let app = rt.state();
        let tab = app.terminal.active_tab().unwrap();
        let text = tab.screen.text();
        assert!(
            text.contains("before-clear") && text.contains("after-clear"),
            "{shell}: {text}"
        );
        // The screen holds what came after the clear; the earlier block is above it, kept.
        let before = block_of(app, "echo before-clear").expect("the earlier block is kept");
        assert!(before.finished() && before.end.unwrap() <= tab.screen.first_screen_row());
        assert_eq!(rows_with(app, "before-clear"), Vec::<u16>::new(), "{shell}");
        assert!(!rows_with(app, "after-clear").is_empty(), "{shell}");
        let id = before.id;
        step(
            &mut rt,
            &folder,
            &format!(
                "dark off\nsize 900 600\ntick 100\nsettle\nexpect terminal-block-{id}-bar w > 0\n"
            ),
        );
    }
}

#[test]
fn the_approval_banner_shows_a_long_command_whole_and_selectable() {
    let Some((_guard, folder, mut rt)) = hooked("/bin/zsh") else {
        return;
    };
    let host = rt.state().host.clone().unwrap();
    host.store
        .upsert_approval_rule(&domain::ApprovalRuleRecord {
            id: "ask-printf".into(),
            name: "Ask printf".into(),
            enabled: true,
            match_kind: "argv_prefix".into(),
            pattern: "printf".into(),
            action: "ask".into(),
            created_at_ms: 1,
        })
        .unwrap();
    let words: String = (0..).map(|i| format!("w{i:03}-")).take(58).collect();
    let line = format!("printf %s {words}");
    assert!(line.len() >= 300);
    command(&mut rt, &folder, &line);
    until(&mut rt, "the question", |app| {
        app.terminal.pending_approval.is_some()
    });
    let tree = tree_at(&mut rt, &folder, 900, 600);
    let pane = rect(node(&tree, "terminal-root").unwrap());
    let shown = node(&tree, "terminal-approval-command").unwrap();
    let at = rect(shown);
    let one_line = rect(node(&tree, "terminal-approval-confirm").unwrap())[3];
    assert!(at[3] > one_line, "the command wraps onto lines: {at:?}");
    assert!(
        at[0] >= pane[0] && at[0] + at[2] <= pane[0] + pane[2],
        "the command {at:?} is inside the pane {pane:?}"
    );
    // Every word of the command is there, none cut to an ellipsis.
    let text = shown["text"].as_str().unwrap();
    assert_eq!(text, line);
    // It is selectable text: the window's text search takes it in, once more than without the
    // banner (the typed line is on the screen too).
    let last = "w057-";
    until_found(&mut rt, &folder, last, 2);
    step(&mut rt, &folder, "press terminal-approval-cancel\n");
    until(&mut rt, "the refusal", |app| {
        blocks(app).iter().any(|b| b.refused.is_some())
    });
    until_found(&mut rt, &folder, last, 1);
}

#[test]
fn a_shell_that_exits_mid_command_is_not_shown_running() {
    let Some((_guard, folder, mut rt)) = hooked("/bin/zsh") else {
        return;
    };
    command(&mut rt, &folder, "exit");
    until(&mut rt, "the shell to end", |app| {
        app.terminal
            .active_tab()
            .is_some_and(|t| t.life == Life::Exited)
    });
    let info = actions::footer_info(rt.state()).unwrap();
    assert!(!info.running, "the footer says the ended shell is running");
    let id = blocks(rt.state()).last().unwrap().id;
    step(
        &mut rt,
        &folder,
        &format!("tick 100\nsettle\nexpect-missing terminal-block-{id}-status\n"),
    );
}
