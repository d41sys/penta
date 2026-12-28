//! Observer: read-only Frida scripts from templates, editable here. Save and run writes the
//! script to the workspace and puts the `frida` command that loads it at the Terminal prompt;
//! the user presses Return there. Nothing starts by itself.

use plugins::{
    DynamicReError, RenderedTelemetryObserver, TelemetryObserverTemplate,
    render_telemetry_observer, validate_symbol_identifier,
};
use weft::kit::Tone;
use weft::{Act, Builtin, Cx, El, col, row};

use super::build::{self, Form, Kind as Session};
use crate::App;
use crate::panes::notes::write_confined_workspace_file;
use crate::panes::{Pane, terminal};
use ui::{self, FadeScroll, Kind, Size, Tokens, form, part, space, text as role};

const TEMPLATE_KEYS: [&str; 4] = [
    "dynamic_re.observer.tls",
    "dynamic_re.observer.crypto",
    "dynamic_re.observer.file_io",
    "dynamic_re.observer.symbol_call",
];

const TEMPLATES: [TelemetryObserverTemplate; 4] = [
    TelemetryObserverTemplate::TlsPinningAudit,
    TelemetryObserverTemplate::CryptoApiInventory,
    TelemetryObserverTemplate::FileIoBoundaryAudit,
    TelemetryObserverTemplate::SymbolCallObserver,
];

#[derive(Default)]
pub(super) struct State {
    template: usize,
    template_open: bool,
    symbol: String,
    /// The script as edited; empty until a template is rendered.
    script: String,
    rendered: Option<RenderedTelemetryObserver>,
    error: Option<String>,
    saving: bool,
}

impl State {
    #[cfg(test)]
    pub(super) fn script(&self) -> &str {
        &self.script
    }

    pub(super) fn template(&self) -> TelemetryObserverTemplate {
        TEMPLATES[self.template.min(TEMPLATES.len() - 1)]
    }

    pub(super) fn set_symbol(&mut self, symbol: String) {
        self.symbol = symbol;
    }

    pub(super) fn select(&mut self, template: usize) {
        self.template = template.min(TEMPLATES.len() - 1);
    }
}

/// The observer for `template` and the symbol typed (blank: the template's own), validated.
pub(super) fn render_observer_template(
    template: TelemetryObserverTemplate,
    raw_symbol: &str,
) -> Result<RenderedTelemetryObserver, DynamicReError> {
    let trimmed = raw_symbol.trim();
    let symbol = if trimmed.is_empty() {
        None
    } else {
        Some(validate_symbol_identifier(trimmed)?)
    };
    render_telemetry_observer(template, symbol)
}

/// Renders the chosen template over whatever was edited.
pub(super) fn render(app: &mut App) {
    let st = &mut app.dynamic_re.observer;
    match render_observer_template(st.template(), &st.symbol) {
        Ok(r) => {
            st.script = r.observer_script.clone();
            st.rendered = Some(r);
            st.error = None;
        }
        Err(e) => {
            st.error = Some(e.to_string());
        }
    }
}

/// Where the script is saved: the workspace folder, a file of the template's name.
fn script_rel(st: &State) -> String {
    format!("dynamic-re/observer-{}.js", st.template().as_str())
}

fn script_path(app: &App) -> Option<String> {
    let host = app.host.as_ref()?;
    let rel = script_rel(&app.dynamic_re.observer);
    Some(host.workspace_dir.join(rel).display().to_string())
}

/// The command Save and run pastes: frida loading the saved script into the program of Sessions.
pub(super) fn command(app: &App) -> Result<String, String> {
    let path = script_path(app).ok_or_else(|| app.text("dynamic_re.observer.no_workspace"))?;
    let target = &app.dynamic_re.session.form;
    let form = Form {
        kind: Session::Frida,
        reach: 0,
        script: path,
        ..target.clone()
    };
    build::build(&form, &|key, args| app.format(key, args))
}

fn save_and_run(app: &mut App) {
    let (Some(host), Ok(cmd)) = (app.host.clone(), command(app)) else {
        return;
    };
    let st = &mut app.dynamic_re.observer;
    if st.script.trim().is_empty() {
        app.toast(Tone::Warning, app.text("dynamic_re.observer.render_first"));
        return;
    }
    st.saving = true;
    let (rel, content) = (script_rel(st), st.script.clone());
    let workspace = host.workspace_dir.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                write_confined_workspace_file(&workspace, &rel, &content)
            })
            .await
            .map_err(|e| e.to_string())?
        },
        move |app, act, res| {
            app.dynamic_re.observer.saving = false;
            match res {
                Ok(()) => terminal::paste_command(app, act, &cmd),
                Err(why) => {
                    app.dynamic_re.observer.error = Some(why.clone());
                    app.toast(
                        Tone::Danger,
                        app.format("dynamic_re.observer.not_saved", &[("error", &why)]),
                    );
                }
            }
        },
    );
}

fn form_part(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.dynamic_re.observer;
    let session = &app.dynamic_re.session.form;
    let template = form::row(
        cx,
        "dynamic-re-observer-template-row",
        size,
        cx.text("dynamic_re.observer.template"),
        cx.text("dynamic_re.observer.template_help"),
        ui::select(
            "dynamic-re-observer-template",
            cx.text("dynamic_re.observer.template_label"),
        )
        .options(TEMPLATE_KEYS.map(|key| cx.text(key).to_string()))
        .selected(Some(st.template))
        .open(st.template_open)
        .on_open(|s: &mut App, open| s.dynamic_re.observer.template_open = open)
        .on_choose(|s, i| {
            let st = &mut s.dynamic_re.observer;
            st.select(i);
            st.template_open = false;
        })
        .max_w(240.0)
        .build(cx),
    );
    let symbol = form::stacked(
        cx,
        "dynamic-re-observer-symbol-row",
        cx.text("dynamic_re.observer.symbol"),
        cx.text("dynamic_re.observer.symbol_help"),
        ui::field(
            cx,
            "dynamic-re-observer-symbol",
            cx.text("dynamic_re.observer.target_symbol"),
            st.symbol.as_str(),
        )
        .on_change(|s: &mut App, _, v| s.dynamic_re.observer.set_symbol(v))
        .build(cx)
        .w_full(),
    );
    let program = form::stacked(
        cx,
        "dynamic-re-observer-program-row",
        cx.text("dynamic_re.field.program"),
        cx.text("dynamic_re.observer.program_help"),
        ui::field(
            cx,
            "dynamic-re-observer-program",
            cx.text("dynamic_re.field.program"),
            session.target.as_str(),
        )
        .placeholder("./hello")
        .on_change(|s: &mut App, _, v| s.dynamic_re.session.form.target = v)
        .build(cx)
        .w_full(),
    );
    let render_btn = ui::button(
        cx,
        "dynamic-re-observer-render",
        cx.text("dynamic_re.observer.render"),
        Kind::Quiet,
    )
    .icon(Builtin::Play)
    .on_press(|s: &mut App, _| render(s))
    .build(cx);
    let body = col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "dynamic-re-observer-scroll", ui::Surface::Island)
        .align(weft::Align::Center)
        .pad_xy(tk.inset, tk.inset)
        .gap(space::XL)
        .child(form::section(
            cx,
            "dynamic-re-observer-form",
            cx.text("dynamic_re.tab.observer"),
            Some(cx.text("dynamic_re.observer.reads_only")),
            [template, symbol],
        ))
        .child(form::section(
            cx,
            "dynamic-re-observer-target",
            cx.text("dynamic_re.field.target"),
            None,
            [program],
        ));
    part("dynamic-re-observer-left")
        .title(cx.text("dynamic_re.observer.input"))
        .actions([render_btn])
        .body([body])
        .build(t)
}

fn script_part(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.dynamic_re.observer;
    if let Some(err) = &st.error {
        return part("dynamic-re-observer-right")
            .title(cx.text("dynamic_re.field.script"))
            .body([ui::error_state(
                cx,
                "dynamic-re-observer-error",
                err,
                |s: &mut App, _| render(s),
            )])
            .build(t);
    }
    let Some(r) = &st.rendered else {
        return part("dynamic-re-observer-right")
            .title(cx.text("dynamic_re.field.script"))
            .body([ui::empty_state(
                cx,
                "dynamic-re-observer-empty",
                cx.text("dynamic_re.observer.empty_title"),
                Some(cx.text("dynamic_re.observer.empty_help")),
                None,
            )])
            .build(t);
    };
    let frida = app.dynamic_re.installed.of("frida");
    let (cmd, problem) = match command(app) {
        Ok(c) => (c, None),
        Err(why) => (String::new(), Some(why)),
    };
    let problem = problem.or_else(|| match frida {
        Some(false) => Some(cx.format(
            "dynamic_re.run.not_on_path",
            &[
                ("bin", &"frida"),
                ("hint", &super::caps::install_hint(cx, "frida")),
            ],
        )),
        None => Some(cx.format("dynamic_re.run.looking", &[("bin", &"frida")])),
        Some(true) => None,
    });
    let ready = !cmd.is_empty() && frida == Some(true) && !st.saving;
    let copy = st.script.clone();
    let mut bar = col()
        .key("dynamic-re-observer-bar")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.gap)
        .gap(tk.gap)
        .child(
            role::caption(
                t,
                cx.format(
                    "dynamic_re.observer.hooks",
                    &[
                        ("symbol", &r.target_symbol),
                        ("description", &r.description),
                    ],
                ),
            )
            .key("dynamic-re-observer-preview")
            .w_full()
            .max_lines(3),
        );
    if let Some(why) = problem {
        bar = bar.child(
            role::label(t, why)
                .key("dynamic-re-observer-problem")
                .color(t.colors.warning)
                .max_lines(3)
                .w_full(),
        );
    }
    if !cmd.is_empty() {
        bar = bar.child(
            role::data(t, cmd)
                .key("dynamic-re-observer-cmd")
                .max_lines(4)
                .w_full()
                .min_w(0.0),
        );
    }
    let bar = bar.child(
        row()
            .w_full()
            .gap(tk.gap)
            .child(
                ui::button(
                    cx,
                    "dynamic-re-observer-copy",
                    cx.text("dynamic_re.observer.copy"),
                    Kind::Ghost,
                )
                .icon(Builtin::Copy)
                .on_press(move |s: &mut App, act: &mut Act| {
                    act.copy(copy.clone());
                    s.toast(Tone::Success, s.text("dynamic_re.observer.copied"));
                })
                .build(cx),
            )
            .child(weft::el().grow(1.0))
            .child(
                ui::button(
                    cx,
                    "dynamic-re-observer-run",
                    cx.text("dynamic_re.observer.save_run"),
                    Kind::Primary,
                )
                .icon(Builtin::SquareTerminal)
                .disabled(!ready)
                .on_press(|s: &mut App, _| save_and_run(s))
                .build(cx),
            ),
    );
    part("dynamic-re-observer-right")
        .title(cx.text("dynamic_re.field.script"))
        .body([
            ui::text_area(
                "dynamic-re-observer-editor",
                cx.text("dynamic_re.observer.editor"),
                st.script.clone(),
            )
            .mono()
            .fill()
            .on_change(|s: &mut App, _, v| s.dynamic_re.observer.script = v)
            .build(cx),
            bar,
        ])
        .build(t)
}

pub(super) fn view(app: &App, cx: &Cx, span: (f32, f32)) -> El<App> {
    let size = app.pane_size(cx, Pane::DynamicRe);
    super::place(app, cx, "dynamic-re-observer-body", span)
        .list_detail(super::FORM_MIN_W, 320.0)
        .build(cx, form_part(app, cx, size), script_part(app, cx), |s| {
            s.dynamic_re.splits.at("dynamic-re-observer-body")
        })
        .grow(1.0)
        .h(0.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observer_template_validates_symbols_and_rejects_script_injection()
    -> Result<(), Box<dyn std::error::Error>> {
        let default_tls = render_observer_template(TelemetryObserverTemplate::TlsPinningAudit, "")?;
        assert!(default_tls.read_only);
        assert_eq!(default_tls.target_symbol, "SSL_CTX_set_verify");
        assert!(default_tls.observer_script.contains("read_only_audit"));
        let custom = render_observer_template(
            TelemetryObserverTemplate::SymbolCallObserver,
            "ns::parse_frame_v2",
        )?;
        assert_eq!(custom.target_symbol, "ns::parse_frame_v2");
        assert!(
            render_observer_template(TelemetryObserverTemplate::SymbolCallObserver, "  ").is_err()
        );
        assert!(
            render_observer_template(
                TelemetryObserverTemplate::TlsPinningAudit,
                "SSL_read\"; process.exit(1);//"
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn the_saved_script_goes_to_a_file_named_for_the_template() {
        let mut st = State::default();
        assert_eq!(script_rel(&st), "dynamic-re/observer-tls_pinning_audit.js");
        st.select(3);
        assert_eq!(
            script_rel(&st),
            "dynamic-re/observer-symbol_call_observer.js"
        );
    }
}
