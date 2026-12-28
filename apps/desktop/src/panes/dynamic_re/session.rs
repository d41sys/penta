//! Sessions: what works here (the capability table), and the builder that makes the exact
//! command for a tool that is installed. Run in terminal puts that command at the Terminal
//! prompt; the user reads it and presses Return there. Penta never starts or attaches itself.

use weft::{Act, Builtin, Cx, El, col, row};

use super::build::{self, Form, Kind as Session};
use super::caps::{self, CAPABILITIES};
use crate::App;
use crate::panes::Pane;
use crate::panes::terminal;
use ui::{self, FadeScroll, Kind, Tokens, form, grid, part, space, text as role};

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
    /// Where one column fits, whether it is the builder's.
    builder: bool,
}

impl State {
    pub(super) fn command(&self, say: &build::Say<'_>) -> Result<String, String> {
        build::build(&self.form, say)
    }
}

/// Puts the previewed command at the Terminal prompt.
pub(super) fn run(app: &mut App, act: &mut Act) {
    let built = app
        .dynamic_re
        .session
        .command(&|key, args| app.format(key, args));
    match built {
        Ok(cmd) => terminal::paste_command(app, act, &cmd),
        Err(why) => app.toast(weft::kit::Tone::Danger, why),
    }
}

fn kind_of(cap: &str) -> Option<Session> {
    Some(match cap {
        "lldb-launch" => Session::LldbLaunch,
        "lldb-attach" => Session::LldbAttach,
        "frida-spawn" => Session::Frida,
        "frida-trace" => Session::FridaTrace,
        "dtruss" => Session::Dtruss,
        "dtrace" => Session::Dtrace,
        "sample" => Session::Sample,
        "fs-usage" => Session::FsUsage,
        "log-stream" => Session::LogStream,
        _ => return None,
    })
}

fn caps_part(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let st = &app.dynamic_re;
    let ink = grid::Ink::under_strip(t, ui::Surface::Island);
    let cols = [
        grid::Col::text(cx.text("dynamic_re.caps.technique"), 260.0),
        grid::Col::text(cx.text("dynamic_re.caps.needs"), 168.0).drops(2),
        grid::Col::text(cx.text("ui.status"), 112.0),
        grid::Col::fill(cx.text("dynamic_re.caps.expect"), 120.0).drops(1),
    ];
    let table = grid::Table::new(&ink, &cols).fit(width);
    let rows = CAPABILITIES
        .iter()
        .enumerate()
        .map(|(i, cap)| {
            let (words, tone) = caps::status(cap, &st.installed);
            table
                .row(
                    st.session.cap == i,
                    vec![
                        Some(grid::words(&ink, cx.text(cap.technique), ink.body)),
                        Some(grid::words(&ink, caps::needs(cx, cap), ink.body)),
                        Some(ui::tag(cx, cx.text(caps::status_key(words)), tone)),
                        Some(
                            grid::words(&ink, cx.text(cap.note), ink.body)
                                .tooltip(cx.text(cap.note)),
                        ),
                    ],
                )
                .key(format!("dynamic-re-cap-{}", cap.id))
                .on_press(move |s: &mut App| {
                    let session = &mut s.dynamic_re.session;
                    session.cap = i;
                    // The builder follows a technique it can build a command for.
                    if let Some(kind) = kind_of(CAPABILITIES[i].id) {
                        session.form.kind = kind;
                    }
                })
        })
        .collect();
    let chosen = &CAPABILITIES[st.session.cap.min(CAPABILITIES.len() - 1)];
    let mut detail = ui::strip(cx, "dynamic-re-cap-detail")
        .child(role::body_strong(t, cx.text(chosen.technique)))
        .child(role::body(t, cx.text(chosen.note)).w_full().min_w(0.0));
    if let Some(bin) = chosen.tool
        && st.installed.of(bin) == Some(false)
    {
        detail = detail.child(
            role::caption(t, caps::install_hint(cx, bin))
                .key("dynamic-re-cap-install")
                .w_full()
                .min_w(0.0),
        );
    }
    let refresh = ui::icon_button(
        cx,
        "dynamic-re-caps-refresh",
        cx.text("dynamic_re.caps.refresh"),
        Builtin::Refresh,
    )
    .on_press(|s: &mut App, _| s.refreshing(super::probe_tools))
    .build(cx);
    part("dynamic-re-caps")
        .title(cx.text("dynamic_re.caps.title"))
        .actions(side_switch(app, cx).into_iter().chain([refresh]))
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
        .build(cx)
        .w_full();
    form::stacked(cx, key, label, help, input)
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
    form::stacked(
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
            .max_w(320.0)
            .build(cx),
    )
}

/// The rows of the options of the chosen session.
fn option_rows(app: &App, cx: &Cx) -> Vec<El<App>> {
    let st = &app.dynamic_re.session;
    let f = &st.form;
    let mut rows = Vec::new();
    let process_help = cx.text("dynamic_re.help.process");
    let reach = |rows: &mut Vec<El<App>>| {
        rows.push(choice_row(
            cx,
            st,
            Menu::Reach,
            "dynamic-re-opt-reach",
            cx.text("dynamic_re.field.target"),
            cx.text("dynamic_re.help.reach"),
            build::REACH
                .iter()
                .map(|k| cx.text(k).to_string())
                .collect(),
            f.reach,
            |f, i| f.reach = i,
        ));
        if f.reach == 0 {
            rows.push(program_row(cx, f));
            rows.push(args_row(cx, f));
        } else {
            rows.push(text_row(
                cx,
                "dynamic-re-opt-process",
                cx.text("dynamic_re.field.process"),
                process_help,
                &f.process,
                cx.text("dynamic_re.hint.process"),
                |f, v| f.process = v,
            ));
        }
    };
    match f.kind {
        Session::LldbLaunch => {
            rows.push(program_row(cx, f));
            rows.push(args_row(cx, f));
            rows.push(text_row(
                cx,
                "dynamic-re-opt-symbol",
                cx.text("dynamic_re.field.symbol"),
                cx.text("dynamic_re.help.symbol"),
                &f.symbol,
                "main",
                |f, v| f.symbol = v,
            ));
            rows.extend(debugger_switches(cx, f));
        }
        Session::LldbAttach => {
            rows.push(text_row(
                cx,
                "dynamic-re-opt-process",
                cx.text("dynamic_re.field.process"),
                process_help,
                &f.process,
                cx.text("dynamic_re.hint.process"),
                |f, v| f.process = v,
            ));
            rows.extend(debugger_switches(cx, f));
        }
        Session::FridaTrace => {
            reach(&mut rows);
            rows.push(list_row(
                cx,
                "dynamic-re-opt-functions",
                cx.text("dynamic_re.field.functions"),
                cx.text("dynamic_re.help.functions"),
                &f.functions,
                "open*",
                |f, v| f.functions = v,
            ));
            rows.push(list_row(
                cx,
                "dynamic-re-opt-modules",
                cx.text("dynamic_re.field.modules"),
                cx.text("dynamic_re.help.modules"),
                &f.modules,
                "libsystem_c.dylib",
                |f, v| f.modules = v,
            ));
        }
        Session::Frida => {
            reach(&mut rows);
            rows.push(text_row(
                cx,
                "dynamic-re-opt-script",
                cx.text("dynamic_re.field.script"),
                cx.text("dynamic_re.help.script"),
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
                cx.text("dynamic_re.field.follow"),
                "",
                f.follow,
                |f, v| f.follow = v,
            ));
            rows.push(switch_row(
                cx,
                "dynamic-re-opt-relative",
                cx.text("dynamic_re.field.relative"),
                cx.text("dynamic_re.help.relative"),
                f.relative,
                |f, v| f.relative = v,
            ));
            rows.push(text_row(
                cx,
                "dynamic-re-opt-syscall",
                cx.text("dynamic_re.field.only_call"),
                cx.text("dynamic_re.help.syscall"),
                &f.syscall,
                "open",
                |f, v| f.syscall = v,
            ));
        }
        Session::Dtrace => {
            rows.push(text_row(
                cx,
                "dynamic-re-opt-probe",
                cx.text("dynamic_re.field.probe"),
                cx.text("dynamic_re.help.probe"),
                &f.probe,
                "syscall::open*:entry { trace(execname); }",
                |f, v| f.probe = v,
            ));
            rows.push(text_row(
                cx,
                "dynamic-re-opt-pid",
                cx.text("dynamic_re.field.process_id"),
                cx.text("dynamic_re.help.pid"),
                &f.process,
                "1234",
                |f, v| f.process = v,
            ));
        }
        Session::Sample => {
            rows.push(text_row(
                cx,
                "dynamic-re-opt-process",
                cx.text("dynamic_re.field.process"),
                process_help,
                &f.process,
                cx.text("dynamic_re.hint.process"),
                |f, v| f.process = v,
            ));
            rows.push(text_row(
                cx,
                "dynamic-re-opt-seconds",
                cx.text("dynamic_re.field.seconds"),
                cx.text("dynamic_re.help.sample_seconds"),
                &f.duration,
                "10",
                |f, v| f.duration = v,
            ));
            rows.push(text_row(
                cx,
                "dynamic-re-opt-report",
                cx.text("dynamic_re.field.report_file"),
                cx.text("dynamic_re.help.report"),
                &f.file,
                "/tmp/sample.txt",
                |f, v| f.file = v,
            ));
            rows.push(switch_row(
                cx,
                "dynamic-re-opt-wait",
                cx.text("dynamic_re.field.wait"),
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
                cx.text("dynamic_re.field.show"),
                cx.text("dynamic_re.help.fsmode"),
                build::FS_MODES
                    .iter()
                    .map(|v| ui::text::capitalize(v))
                    .collect(),
                f.fs_mode,
                |f, i| f.fs_mode = i,
            ));
            rows.push(text_row(
                cx,
                "dynamic-re-opt-seconds",
                cx.text("dynamic_re.field.seconds"),
                cx.text("dynamic_re.help.until_stopped"),
                &f.duration,
                "30",
                |f, v| f.duration = v,
            ));
            rows.push(list_row(
                cx,
                "dynamic-re-opt-fsprocs",
                cx.text("dynamic_re.field.processes"),
                cx.text("dynamic_re.help.processes"),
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
                cx.text("dynamic_re.field.style"),
                cx.text("dynamic_re.help.style"),
                build::LOG_STYLES
                    .iter()
                    .map(|v| ui::text::capitalize(v))
                    .collect(),
                f.style,
                |f, i| f.style = i,
            ));
            rows.push(choice_row(
                cx,
                st,
                Menu::Level,
                "dynamic-re-opt-level",
                cx.text("dynamic_re.field.level"),
                "",
                build::LOG_LEVELS
                    .iter()
                    .map(|v| ui::text::capitalize(v))
                    .collect(),
                f.level,
                |f, i| f.level = i,
            ));
            rows.push(text_row(
                cx,
                "dynamic-re-opt-process",
                cx.text("dynamic_re.field.process"),
                cx.text("dynamic_re.help.log_process"),
                &f.process,
                "Mail",
                |f, v| f.process = v,
            ));
            rows.push(text_row(
                cx,
                "dynamic-re-opt-predicate",
                cx.text("dynamic_re.field.predicate"),
                cx.text("dynamic_re.help.predicate"),
                &f.predicate,
                "subsystem == \"com.apple.mail\"",
                |f, v| f.predicate = v,
            ));
            rows.push(text_row(
                cx,
                "dynamic-re-opt-minutes",
                cx.text("dynamic_re.field.minutes"),
                cx.text("dynamic_re.help.until_stopped"),
                &f.duration,
                "2",
                |f, v| f.duration = v,
            ));
        }
    }
    rows
}

fn program_row(cx: &Cx, f: &Form) -> El<App> {
    text_row(
        cx,
        "dynamic-re-opt-program",
        cx.text("dynamic_re.field.program"),
        cx.text("dynamic_re.help.program"),
        &f.target,
        "./hello",
        |f, v| f.target = v,
    )
}

fn args_row(cx: &Cx, f: &Form) -> El<App> {
    list_row(
        cx,
        "dynamic-re-opt-args",
        cx.text("dynamic_re.field.arguments"),
        cx.text("dynamic_re.help.arguments"),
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
            cx.text("dynamic_re.field.backtrace"),
            cx.text("dynamic_re.help.backtrace"),
            f.backtrace,
            |f, v| f.backtrace = v,
        ),
        switch_row(
            cx,
            "dynamic-re-opt-images",
            cx.text("dynamic_re.field.images"),
            cx.text("dynamic_re.help.images"),
            f.images,
            |f, v| f.images = v,
        ),
    ]
}

fn builder_part(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.dynamic_re.session;
    let kind = st.form.kind;
    let sessions: Vec<String> = Session::ALL
        .iter()
        .map(|k| cx.text(k.label_key()).to_string())
        .collect();
    let at = Session::ALL.iter().position(|k| *k == kind).unwrap_or(0);
    let pick = choice_row(
        cx,
        st,
        Menu::Session,
        "dynamic-re-session-row",
        cx.text("dynamic_re.field.tool"),
        cx.text("dynamic_re.help.tool"),
        sessions,
        at,
        |f, i| {
            if let Some(k) = Session::ALL.get(i) {
                f.kind = *k;
            }
        },
    );
    let save = text_row(
        cx,
        "dynamic-re-opt-save",
        cx.text("dynamic_re.field.save_copy"),
        cx.text("dynamic_re.help.save"),
        &st.form.save,
        "trace.txt",
        |f, v| f.save = v,
    );
    let body = col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "dynamic-re-builder-scroll", ui::Surface::Island)
        .align(weft::Align::Center)
        .pad_xy(tk.inset, tk.inset)
        .gap(space::XL)
        .child(form::section(
            cx,
            "dynamic-re-session",
            cx.text("dynamic_re.build.session"),
            None,
            [pick],
        ))
        .child(form::section(
            cx,
            "dynamic-re-options",
            cx.text("dynamic_re.build.options"),
            None,
            option_rows(app, cx),
        ))
        .child(form::section(
            cx,
            "dynamic-re-output",
            cx.text("dynamic_re.build.output"),
            None,
            [save],
        ));
    part("dynamic-re-builder")
        .title(cx.text("dynamic_re.build.title"))
        .actions(side_switch(app, cx))
        .body([body, run_bar(app, cx)])
        .build(t)
}

/// The command as it will be pasted, why it cannot be yet, and Copy and Run in terminal.
fn run_bar(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.dynamic_re;
    let kind = st.session.form.kind;
    let built = st.session.command(&|key, args| cx.format(key, args));
    let installed = st.installed.of(kind.bin());
    let mut problem = built.as_ref().err().cloned();
    if problem.is_none() {
        problem = match installed {
            Some(false) => Some(cx.format(
                "dynamic_re.run.not_on_path",
                &[
                    ("bin", &kind.bin()),
                    ("hint", &caps::install_hint(cx, kind.bin())),
                ],
            )),
            None => Some(cx.format("dynamic_re.run.looking", &[("bin", &kind.bin())])),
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
            role::label(t, cx.text("dynamic_re.run.sudo"))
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
    let preview = (!cmd.is_empty()).then(|| {
        role::data(t, cmd.clone())
            .key("dynamic-re-cmd-preview")
            .max_lines(6)
            .w_full()
            .min_w(0.0)
    });
    let copy = cmd.clone();
    bar.children(preview).child(
        row()
            .w_full()
            .gap(tk.gap)
            .child(
                ui::button(cx, "dynamic-re-copy", cx.text("ui.copy"), Kind::Ghost)
                    .icon(Builtin::Copy)
                    .disabled(cmd.is_empty())
                    .on_press(move |s: &mut App, act: &mut Act| {
                        act.copy(copy.clone());
                        s.toast(
                            weft::kit::Tone::Success,
                            s.text("dynamic_re.copied_command"),
                        );
                    })
                    .build(cx),
            )
            .child(weft::el().grow(1.0))
            .child(
                ui::button(
                    cx,
                    "dynamic-re-run",
                    cx.text("dynamic_re.run.in_terminal"),
                    Kind::Primary,
                )
                .icon(Builtin::SquareTerminal)
                .disabled(!ready)
                .on_press(|s: &mut App, act| run(s, act))
                .build(cx),
            ),
    )
}

/// The width below which there is one column: the capability table or the builder.
const SIDE_BY_SIDE_W: f32 = 520.0 + super::FORM_MIN_W + 48.0;

/// Where one column fits, each side's head chooses which is shown.
fn side_switch(app: &App, cx: &Cx) -> Option<El<App>> {
    (app.body_box(cx, Pane::DynamicRe).0 < SIDE_BY_SIDE_W).then(|| {
        ui::segmented(
            "dynamic-re-session-side",
            cx.text("dynamic_re.field.show"),
            [
                cx.text("dynamic_re.side.techniques"),
                cx.text("dynamic_re.side.builder"),
            ],
        )
        .selected(Some(usize::from(app.dynamic_re.session.builder)))
        .on_select(|s: &mut App, _, i| s.dynamic_re.session.builder = i == 1)
        .build(cx)
    })
}

pub(super) fn view(app: &App, cx: &Cx, span: (f32, f32)) -> El<App> {
    if span.0 < SIDE_BY_SIDE_W {
        return if app.dynamic_re.session.builder {
            builder_part(app, cx)
        } else {
            caps_part(app, cx, span.0)
        }
        .w_full()
        .grow(1.0)
        .h(0.0);
    }
    let split = super::place(app, cx, "dynamic-re-sessions-split", span)
        .list_detail(520.0, super::FORM_MIN_W);
    let layout = split.layout();
    let caps = caps_part(app, cx, layout.first.0);
    let builder = builder_part(app, cx);
    split
        .build(cx, caps, builder, |s| {
            s.dynamic_re.splits.at("dynamic-re-sessions-split")
        })
        .grow(1.0)
        .h(0.0)
}
