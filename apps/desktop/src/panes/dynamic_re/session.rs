//! Sessions: what works here (the capability table), and the builder that makes the exact
//! command for a tool that is installed. Run in terminal puts that command at the Terminal
//! prompt; the user reads it and presses Return there. Penta never starts or attaches itself.

use weft::{Act, Builtin, Cx, El, col, row};

use super::build::{self, Form, Kind as Session};
use super::caps::{self, CAPABILITIES};
use crate::App;
use crate::panes::{Pane, terminal};
use ui::{self, FadeScroll, Kind, Size, Tokens, form, grid, part, space, text as role};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Menu {
    Session,
    Reach,
    FsMode,
    Style,
    Level,
}

#[derive(Default)]
pub(super) struct State {
    pub(super) form: Form,
    open: Option<Menu>,
    /// The chosen row of the capability table.
    cap: usize,
}

impl State {
    pub(super) fn command(&self) -> Result<String, String> {
        build::build(&self.form)
    }
}

/// Puts the previewed command at the Terminal prompt.
pub(super) fn run(app: &mut App, act: &mut Act) {
    match app.dynamic_re.session.command() {
        Ok(cmd) => terminal::paste_command(app, act, &cmd),
        Err(why) => app.toast(weft::kit::Tone::Danger, why),
    }
}

const CAP_COLS: [grid::Col<'static>; 4] = [
    grid::Col::text("Technique", 260.0),
    grid::Col::text("Needs", 168.0).drops(2),
    grid::Col::text("Status", 112.0),
    grid::Col::fill("What to expect", 120.0).drops(1),
];

fn caps_part(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let st = &app.dynamic_re;
    let ink = grid::Ink::under_strip(t, ui::Surface::Island);
    let table = grid::Table::new(&ink, &CAP_COLS).fit(width);
    let rows = CAPABILITIES
        .iter()
        .enumerate()
        .map(|(i, cap)| {
            let (words, tone) = caps::status(cap, &st.installed);
            table
                .row(
                    st.session.cap == i,
                    vec![
                        Some(grid::words(&ink, cap.technique, ink.body)),
                        Some(grid::words(&ink, caps::needs(cap), ink.body)),
                        Some(ui::tag(cx, words, tone)),
                        Some(grid::words(&ink, cap.note, ink.body)),
                    ],
                )
                .key(format!("dynamic-re-cap-{}", cap.id))
                .on_press(move |s: &mut App| s.dynamic_re.session.cap = i)
        })
        .collect();
    let chosen = &CAPABILITIES[st.session.cap.min(CAPABILITIES.len() - 1)];
    let mut detail = ui::strip(cx, "dynamic-re-cap-detail")
        .child(role::body_strong(t, chosen.technique))
        .child(role::body(t, chosen.note).w_full().min_w(0.0));
    if let Some(bin) = chosen.tool
        && st.installed.of(bin) == Some(false)
    {
        detail = detail.child(
            role::caption(t, caps::install_hint(bin))
                .key("dynamic-re-cap-install")
                .w_full()
                .min_w(0.0),
        );
    }
    let refresh = ui::icon_button(
        cx,
        "dynamic-re-caps-refresh",
        "Check the tools again",
        Builtin::Refresh,
    )
    .on_press(|s: &mut App, _| super::probe_tools(s))
    .build(cx);
    part("dynamic-re-caps")
        .title("What works here")
        .actions([refresh])
        .body([
            table.list(
                cx,
                "dynamic-re-cap-table",
                "dynamic-re-cap-scroll",
                rows,
                None,
            ),
            detail,
        ])
        .build(t)
}

#[allow(clippy::too_many_arguments)]
fn text_row(
    cx: &Cx,
    size: Size,
    key: &str,
    label: &str,
    help: &str,
    value: &str,
    placeholder: &str,
    set: fn(&mut Form, String),
) -> El<App> {
    let input = ui::field(cx, &format!("{key}-input"), label, value)
        .placeholder(placeholder)
        .on_change(move |s: &mut App, _, v| set(&mut s.dynamic_re.session.form, v))
        .build(cx);
    form::row(
        cx,
        key,
        size,
        label,
        help,
        if size == Size::Compact {
            input.w_full()
        } else {
            input.w(260.0)
        },
    )
}

fn list_row(
    cx: &Cx,
    key: &str,
    label: &str,
    help: &str,
    value: &str,
    placeholder: &str,
    set: fn(&mut Form, String),
) -> El<App> {
    form::stacked(
        cx,
        key,
        label,
        help,
        ui::text_area(format!("{key}-input"), label, value.to_string())
            .placeholder(placeholder)
            .mono()
            .on_change(move |s: &mut App, _, v: String| set(&mut s.dynamic_re.session.form, v))
            .build(cx),
    )
}

fn switch_row(
    cx: &Cx,
    key: &str,
    label: &str,
    help: &str,
    on: bool,
    set: fn(&mut Form, bool),
) -> El<App> {
    form::inline(
        cx,
        key,
        label,
        help,
        ui::switch(format!("{key}-switch"), label)
            .on(on)
            .hide_label()
            .on_change(move |s: &mut App, _, v| set(&mut s.dynamic_re.session.form, v))
            .build(cx),
    )
}

#[allow(clippy::too_many_arguments)]
fn choice_row(
    cx: &Cx,
    st: &State,
    menu: Menu,
    key: &str,
    label: &str,
    help: &str,
    options: Vec<String>,
    at: usize,
    set: fn(&mut Form, usize),
) -> El<App> {
    form::inline(
        cx,
        key,
        label,
        help,
        ui::select(&format!("{key}-select"), label)
            .options(options)
            .selected(Some(at))
            .open(st.open == Some(menu))
            .on_open(move |s: &mut App, open| {
                s.dynamic_re.session.open = open.then_some(menu);
            })
            .on_choose(move |s: &mut App, i| {
                set(&mut s.dynamic_re.session.form, i);
                s.dynamic_re.session.open = None;
            })
            .max_w(240.0)
            .build(cx),
    )
}

/// The rows of the options of the chosen session.
fn option_rows(app: &App, cx: &Cx, size: Size) -> Vec<El<App>> {
    let st = &app.dynamic_re.session;
    let f = &st.form;
    let mut rows = Vec::new();
    let process_help = "A process id, or a name.";
    let reach = |rows: &mut Vec<El<App>>| {
        rows.push(choice_row(
            cx,
            st,
            Menu::Reach,
            "dynamic-re-opt-reach",
            "Target",
            "Start a program under the tool, or attach to one that runs.",
            build::REACH.iter().map(ToString::to_string).collect(),
            f.reach,
            |f, i| f.reach = i,
        ));
        if f.reach == 0 {
            rows.push(program_row(cx, size, f));
            rows.push(args_row(cx, f));
        } else {
            rows.push(text_row(
                cx,
                size,
                "dynamic-re-opt-process",
                "Process",
                process_help,
                &f.process,
                "1234 or Safari",
                |f, v| f.process = v,
            ));
        }
    };
    match f.kind {
        Session::LldbLaunch => {
            rows.push(program_row(cx, size, f));
            rows.push(args_row(cx, f));
            rows.push(text_row(
                cx,
                size,
                "dynamic-re-opt-symbol",
                "Stop at symbol",
                "A function to break at before the program runs.",
                &f.symbol,
                "main",
                |f, v| f.symbol = v,
            ));
            rows.extend(debugger_switches(cx, f));
        }
        Session::LldbAttach => {
            rows.push(text_row(
                cx,
                size,
                "dynamic-re-opt-process",
                "Process",
                process_help,
                &f.process,
                "1234 or Safari",
                |f, v| f.process = v,
            ));
            rows.extend(debugger_switches(cx, f));
        }
        Session::FridaTrace => {
            reach(&mut rows);
            rows.push(list_row(
                cx,
                "dynamic-re-opt-functions",
                "Functions",
                "Names to trace, one per line. * matches any run of characters.",
                &f.functions,
                "open*",
                |f, v| f.functions = v,
            ));
            rows.push(list_row(
                cx,
                "dynamic-re-opt-modules",
                "Modules",
                "Every function of these modules, one per line.",
                &f.modules,
                "libsystem_c.dylib",
                |f, v| f.modules = v,
            ));
        }
        Session::Frida => {
            reach(&mut rows);
            rows.push(text_row(
                cx,
                size,
                "dynamic-re-opt-script",
                "Script",
                "A JavaScript file. Observer writes one for you.",
                &f.script,
                "observer.js",
                |f, v| f.script = v,
            ));
        }
        Session::Dtruss => {
            reach(&mut rows);
            rows.push(switch_row(
                cx,
                "dynamic-re-opt-follow",
                "Follow child processes",
                "",
                f.follow,
                |f, v| f.follow = v,
            ));
            rows.push(switch_row(
                cx,
                "dynamic-re-opt-relative",
                "Relative times",
                "Time since the first call, not the clock.",
                f.relative,
                |f, v| f.relative = v,
            ));
            rows.push(text_row(
                cx,
                size,
                "dynamic-re-opt-syscall",
                "Only this call",
                "One system call name; blank traces them all.",
                &f.syscall,
                "open",
                |f, v| f.syscall = v,
            ));
        }
        Session::Dtrace => {
            rows.push(text_row(
                cx,
                size,
                "dynamic-re-opt-probe",
                "Probe",
                "A DTrace probe and action, as dtrace -n takes it.",
                &f.probe,
                "syscall::open*:entry { trace(execname); }",
                |f, v| f.probe = v,
            ));
            rows.push(text_row(
                cx,
                size,
                "dynamic-re-opt-pid",
                "Process id",
                "Blank watches every process the probe matches.",
                &f.process,
                "1234",
                |f, v| f.process = v,
            ));
        }
        Session::Sample => {
            rows.push(text_row(
                cx,
                size,
                "dynamic-re-opt-process",
                "Process",
                process_help,
                &f.process,
                "1234 or Safari",
                |f, v| f.process = v,
            ));
            rows.push(text_row(
                cx,
                size,
                "dynamic-re-opt-seconds",
                "Seconds",
                "How long to sample, 1 to 300. Blank is 10.",
                &f.duration,
                "10",
                |f, v| f.duration = v,
            ));
            rows.push(text_row(
                cx,
                size,
                "dynamic-re-opt-report",
                "Report file",
                "Where sample writes its report.",
                &f.file,
                "/tmp/sample.txt",
                |f, v| f.file = v,
            ));
            rows.push(switch_row(
                cx,
                "dynamic-re-opt-wait",
                "Wait for the process to start",
                "",
                f.wait,
                |f, v| f.wait = v,
            ));
        }
        Session::FsUsage => {
            rows.push(choice_row(
                cx,
                st,
                Menu::FsMode,
                "dynamic-re-opt-fsmode",
                "Show",
                "Which kind of activity.",
                build::FS_MODES.iter().map(ToString::to_string).collect(),
                f.fs_mode,
                |f, i| f.fs_mode = i,
            ));
            rows.push(text_row(
                cx,
                size,
                "dynamic-re-opt-seconds",
                "Seconds",
                "Blank runs until you stop it.",
                &f.duration,
                "30",
                |f, v| f.duration = v,
            ));
            rows.push(list_row(
                cx,
                "dynamic-re-opt-fsprocs",
                "Processes",
                "Process ids or names, one per line; blank shows them all.",
                &f.args,
                "Safari",
                |f, v| f.args = v,
            ));
        }
        Session::LogStream => {
            rows.push(choice_row(
                cx,
                st,
                Menu::Style,
                "dynamic-re-opt-style",
                "Style",
                "Results reads the compact style.",
                build::LOG_STYLES.iter().map(ToString::to_string).collect(),
                f.style,
                |f, i| f.style = i,
            ));
            rows.push(choice_row(
                cx,
                st,
                Menu::Level,
                "dynamic-re-opt-level",
                "Level",
                "",
                build::LOG_LEVELS.iter().map(ToString::to_string).collect(),
                f.level,
                |f, i| f.level = i,
            ));
            rows.push(text_row(
                cx,
                size,
                "dynamic-re-opt-process",
                "Process",
                "A process id or a name; blank shows every process.",
                &f.process,
                "Mail",
                |f, v| f.process = v,
            ));
            rows.push(text_row(
                cx,
                size,
                "dynamic-re-opt-predicate",
                "Predicate",
                "A log predicate.",
                &f.predicate,
                "subsystem == \"com.apple.mail\"",
                |f, v| f.predicate = v,
            ));
            rows.push(text_row(
                cx,
                size,
                "dynamic-re-opt-minutes",
                "Minutes",
                "Blank runs until you stop it.",
                &f.duration,
                "2",
                |f, v| f.duration = v,
            ));
        }
    }
    rows
}

fn program_row(cx: &Cx, size: Size, f: &Form) -> El<App> {
    text_row(
        cx,
        size,
        "dynamic-re-opt-program",
        "Program",
        "The file to start. A program you built or one that is not hardened.",
        &f.target,
        "./hello",
        |f, v| f.target = v,
    )
}

fn args_row(cx: &Cx, f: &Form) -> El<App> {
    list_row(
        cx,
        "dynamic-re-opt-args",
        "Arguments",
        "One per line, each stays one argument.",
        &f.args,
        "--input",
        |f, v| f.args = v,
    )
}

fn debugger_switches(cx: &Cx, f: &Form) -> Vec<El<App>> {
    vec![
        switch_row(
            cx,
            "dynamic-re-opt-bt",
            "Backtrace at the end",
            "Prints the stack where the process stopped.",
            f.backtrace,
            |f, v| f.backtrace = v,
        ),
        switch_row(
            cx,
            "dynamic-re-opt-images",
            "List loaded libraries",
            "Prints every image the process has loaded.",
            f.images,
            |f, v| f.images = v,
        ),
    ]
}

fn builder_part(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.dynamic_re.session;
    let kind = st.form.kind;
    let sessions: Vec<String> = Session::ALL.iter().map(|k| k.label().to_string()).collect();
    let at = Session::ALL.iter().position(|k| *k == kind).unwrap_or(0);
    let pick = choice_row(
        cx,
        st,
        Menu::Session,
        "dynamic-re-session-row",
        "Session",
        "What to run. Penta only builds the command.",
        sessions,
        at,
        |f, i| {
            if let Some(k) = Session::ALL.get(i) {
                f.kind = *k;
            }
        },
    );
    let workspace = app
        .host
        .as_ref()
        .map(|h| h.workspace_dir.display().to_string())
        .unwrap_or_default();
    let save_help = if workspace.is_empty() {
        "Also writes the output to this file, so Results can open it.".to_string()
    } else {
        format!(
            "Also writes the output to this file, so Results can open it. Results lists files in {workspace}."
        )
    };
    let save = text_row(
        cx,
        size,
        "dynamic-re-opt-save",
        "Save a copy to",
        &save_help,
        &st.form.save,
        "trace.txt",
        |f, v| f.save = v,
    );
    let body = col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "dynamic-re-builder-scroll", ui::Surface::Island)
        .pad_xy(tk.inset, tk.inset)
        .gap(space::XL)
        .child(form::section(
            cx,
            "dynamic-re-session",
            "Session",
            None,
            [pick],
        ))
        .child(form::section(
            cx,
            "dynamic-re-options",
            "Options",
            None,
            option_rows(app, cx, size),
        ))
        .child(form::section(
            cx,
            "dynamic-re-output",
            "Output",
            None,
            [save],
        ));
    part("dynamic-re-builder")
        .title("Session builder")
        .body([body, run_bar(app, cx)])
        .build(t)
}

/// The command as it will be pasted, why it cannot be yet, and Copy and Run in terminal.
fn run_bar(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.dynamic_re;
    let kind = st.session.form.kind;
    let built = st.session.command();
    let installed = st.installed.of(kind.bin());
    let mut problem = built.as_ref().err().cloned();
    if problem.is_none() {
        problem = match installed {
            Some(false) => Some(format!(
                "{} is not on PATH. {}",
                kind.bin(),
                caps::install_hint(kind.bin())
            )),
            None => Some(format!("Looking for {} on PATH.", kind.bin())),
            Some(true) => None,
        };
    }
    let ready = built.is_ok() && installed == Some(true);
    let cmd = built.unwrap_or_default();
    let mut bar = col()
        .key("dynamic-re-run-bar")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.gap)
        .gap(tk.gap);
    if kind.root() {
        bar = bar.child(
            role::label(t, "Runs under sudo: the Terminal asks for your password.")
                .key("dynamic-re-run-root")
                .color(t.colors.text_muted)
                .w_full(),
        );
    }
    if let Some(why) = problem {
        bar = bar.child(
            role::label(t, why)
                .key("dynamic-re-run-problem")
                .color(t.colors.warning)
                .max_lines(3)
                .w_full(),
        );
    }
    let shown = if cmd.is_empty() {
        "Fill in the options".to_string()
    } else {
        cmd.clone()
    };
    let copy = cmd.clone();
    bar.child(
        role::data(t, shown)
            .key("dynamic-re-cmd-preview")
            .max_lines(6)
            .w_full()
            .min_w(0.0),
    )
    .child(
        row()
            .w_full()
            .gap(tk.gap)
            .child(
                ui::button(cx, "dynamic-re-copy", "Copy", Kind::Ghost)
                    .icon(Builtin::Copy)
                    .disabled(cmd.is_empty())
                    .on_press(move |s: &mut App, act: &mut Act| {
                        act.copy(copy.clone());
                        s.toast(weft::kit::Tone::Success, "Copied the command.");
                    })
                    .build(cx),
            )
            .child(weft::el().grow(1.0))
            .child(
                ui::button(cx, "dynamic-re-run", "Run in terminal", Kind::Primary)
                    .icon(Builtin::SquareTerminal)
                    .disabled(!ready)
                    .on_press(|s: &mut App, act| run(s, act))
                    .build(cx),
            ),
    )
}

/// The width below which the capability table sits over the builder.
const SIDE_BY_SIDE_W: f32 = 520.0 + super::FORM_MIN_W + 48.0;

pub(super) fn view(app: &App, cx: &Cx, span: (f32, f32)) -> El<App> {
    let size = app.pane_size(cx, Pane::DynamicRe);
    let split = super::place(app, cx, "dynamic-re-sessions-split", span);
    // Side by side while both fit, else the table over the builder, a third of the height.
    let split = if span.0 < SIDE_BY_SIDE_W {
        split.over(0.55)
    } else {
        split.list_detail(520.0, super::FORM_MIN_W)
    };
    let layout = split.layout();
    let caps = caps_part(app, cx, layout.first.0);
    let builder = builder_part(app, cx, size);
    split
        .build(cx, caps, builder, |s| {
            s.dynamic_re.splits.at("dynamic-re-sessions-split")
        })
        .grow(1.0)
        .h(0.0)
}
