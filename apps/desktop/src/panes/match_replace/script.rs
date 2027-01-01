//! Script match and replace: the saved Luau hooks, which the proxy, Repeater and the agent run
//! on what they send and get. A hook is written, tried on a recorded exchange, saved and
//! switched on here.

use domain::LuauHookRecord;
use weft::kit::{CodeEditor, SwitchSize, Tone};
use weft::{Align, Builtin, Cx, El, col, row};

use super::http;
use crate::App;
use ui::form::Width;
use ui::{self, Kind, Tokens, text};

/// A phase as stored, the key of its words, and the script a new hook starts from.
const PHASES: [(&str, &str, &str); 3] = [
    (
        "request",
        "match_replace.phase.request",
        "function on_request(req)\n  req.headers[\"X-Example\"] = \"1\"\n  return req\nend\n",
    ),
    (
        "response",
        "match_replace.phase.response",
        "function on_response(resp)\n  resp.headers[\"X-Example\"] = \"1\"\n  return resp\nend\n",
    ),
    (
        "view",
        "match_replace.phase.view",
        "function on_view(msg)\n  if msg.side ~= \"response\" then return nil end\n  return \"Status \" .. msg.status .. \", \" .. #msg.body .. \" bytes\"\nend\n",
    ),
];

/// The height of the script and of what it made.
const CODE_H: f32 = 240.0;

#[derive(Clone, Debug, Default)]
struct Form {
    /// The hook being written; not in the list yet when it is new.
    id: String,
    name: String,
    phase: usize,
    enabled: bool,
    script: String,
    open: bool,
    phase_open: bool,
    exchange: usize,
    exchange_open: bool,
    error: Option<String>,
    /// What the script made of the chosen exchange, or why it did not.
    trial: Option<Result<plugins::HookTrial, String>>,
}

#[derive(Default)]
pub struct State {
    hooks: Vec<LuauHookRecord>,
    exchanges: Vec<(i64, String)>,
    form: Form,
    busy: bool,
}

pub fn load(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(host.luau_hooks(), |app, _, result| match result {
        Ok(hooks) => app.match_replace.script.hooks = hooks,
        Err(e) => {
            app.toast(Tone::Danger, e);
            app.read_failed();
        }
    });
    app.spawn(host.recent_exchanges(), |app, _, result| match result {
        Ok(exchanges) => {
            let s = &mut app.match_replace.script;
            // The choice is an exchange, not a place in the list.
            let chosen = s.exchanges.get(s.form.exchange).map(|(id, _)| *id);
            s.form.exchange = exchanges
                .iter()
                .position(|(id, _)| Some(*id) == chosen)
                .unwrap_or(0);
            s.exchanges = exchanges;
        }
        Err(e) => {
            app.toast(Tone::Danger, e);
            app.read_failed();
        }
    });
}

fn matches(hook: &LuauHookRecord, query: &str) -> bool {
    query.is_empty() || {
        let q = query.to_lowercase();
        hook.name.to_lowercase().contains(&q) || hook.script.to_lowercase().contains(&q)
    }
}

/// Take what a change left saved; the words of one that failed go in a toast.
fn saved(app: &mut App, result: Result<Vec<LuauHookRecord>, String>, done: Option<&str>) -> bool {
    app.match_replace.script.busy = false;
    crate::panes::editor::extra::hooks_changed(app);
    match result {
        Ok(hooks) => {
            app.match_replace.script.hooks = hooks;
            if let Some(key) = done {
                app.toast(Tone::Success, app.text(key));
            }
            true
        }
        Err(e) => {
            app.toast(Tone::Danger, e);
            // It may be saved all the same.
            load(app);
            false
        }
    }
}

fn switch(app: &mut App, id: String, on: bool) {
    let Some(host) = app.host.clone() else { return };
    if std::mem::replace(&mut app.match_replace.script.busy, true) {
        return;
    }
    app.spawn(
        host.switch_luau_hook(id.clone(), on),
        move |app, _, result| {
            if saved(app, result, None) {
                let form = &mut app.match_replace.script.form;
                if form.id == id {
                    form.enabled = on;
                }
            }
        },
    );
}

fn delete(app: &mut App, id: String) {
    let Some(host) = app.host.clone() else { return };
    if std::mem::replace(&mut app.match_replace.script.busy, true) {
        return;
    }
    let gone = id.clone();
    app.spawn(host.delete_luau_hook(id), move |app, _, result| {
        if saved(app, result, Some("match_replace.script.deleted")) {
            let form = &mut app.match_replace.script.form;
            if form.id == gone {
                *form = Form::default();
            }
        }
    });
}

fn submit(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let s = &mut app.match_replace.script;
    if s.busy {
        return;
    }
    let name = s.form.name.trim().to_string();
    if name.is_empty() {
        s.form.error = Some(crate::i18n::text("match_replace.script.name_needed"));
        return;
    }
    s.form.error = None;
    let now = crate::host::now_ms();
    let hook = LuauHookRecord {
        id: s.form.id.clone(),
        name,
        phase: PHASES[s.form.phase].0.to_string(),
        enabled: s.form.enabled,
        version: 1,
        script: s.form.script.clone(),
        updated_at_ms: now,
    };
    s.busy = true;
    app.spawn(host.save_luau_hook(hook), |app, _, result| {
        saved(app, result, Some("match_replace.script.saved"));
    });
}

fn try_it(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let s = &mut app.match_replace.script;
    let Some((id, _)) = s.exchanges.get(s.form.exchange) else {
        return;
    };
    if s.busy {
        return;
    }
    s.busy = true;
    let phase = s.form.phase;
    let (id, script) = (*id, s.form.script.clone());
    let trial = host.try_luau_hook(PHASES[phase].0.to_string(), script.clone(), id);
    app.spawn(trial, move |app, _, result| {
        let s = &mut app.match_replace.script;
        s.busy = false;
        // The answer is about what was tried, which may be changed or closed by now.
        let shown = s.exchanges.get(s.form.exchange).map(|(id, _)| *id);
        if s.form.phase == phase && s.form.script == script && shown == Some(id) {
            s.form.trial = Some(result);
        }
    });
}

fn edit(app: &mut App, id: &str) {
    let s = &mut app.match_replace.script;
    let Some(hook) = s.hooks.iter().find(|h| h.id == id) else {
        return;
    };
    s.form = Form {
        id: hook.id.clone(),
        name: hook.name.clone(),
        phase: PHASES
            .iter()
            .position(|(p, _, _)| *p == hook.phase)
            .unwrap_or(0),
        enabled: hook.enabled,
        script: hook.script.clone(),
        open: true,
        exchange: s.form.exchange,
        ..Form::default()
    };
}

/// A new hook in the editor.
pub fn add(app: &mut App) {
    let s = &mut app.match_replace.script;
    s.form = Form {
        id: format!("hook-{}", crate::host::now_ms()),
        script: PHASES[0].2.to_string(),
        enabled: true,
        open: true,
        exchange: s.form.exchange,
        ..Form::default()
    };
}

fn choose_phase(form: &mut Form, next: usize) {
    // A script nobody has written on yet follows the phase.
    if form.script == PHASES[form.phase].2 {
        form.script = PHASES[next].2.to_string();
    }
    form.phase = next;
    form.trial = None;
}

fn hook_row(app: &App, cx: &Cx, hook: &LuauHookRecord) -> ui::RailRow<App> {
    let chosen = app.match_replace.script.form.id == hook.id;
    let phase = PHASES
        .iter()
        .find(|(p, _, _)| *p == hook.phase)
        .map_or(hook.phase.as_str(), |(_, words, _)| cx.text(words));
    let (on_id, open_id) = (hook.id.clone(), hook.id.clone());
    let on = ui::switch(
        format!("intercept-hook-{}-on", hook.id),
        cx.format("match_replace.enable_rule", &[("name", &hook.name)]),
    )
    .on(hook.enabled)
    .size(SwitchSize::Small)
    .hide_label()
    .on_change(move |s: &mut App, _, next| switch(s, on_id.clone(), next))
    .build(cx);
    ui::rail_row(format!("intercept-hook-{}", hook.id), hook.name.clone())
        .detail(cx.format(
            "match_replace.script.detail",
            &[("phase", &phase), ("version", &hook.version)],
        ))
        .lead(on)
        .selected(chosen)
        .dim(!hook.enabled)
        .on_press(move |s: &mut App, _| edit(s, &open_id))
}

/// The rows of the rail for the hooks that read as matching `query`.
pub fn rows(app: &App, cx: &Cx, query: &str) -> Vec<ui::RailRow<App>> {
    app.match_replace
        .script
        .hooks
        .iter()
        .filter(|h| matches(h, query))
        .map(|h| hook_row(app, cx, h))
        .collect()
}

/// Whether there is nothing to list and nothing being written.
pub fn nothing(app: &App) -> bool {
    let s = &app.match_replace.script;
    s.hooks.is_empty() && !s.form.open
}

pub fn count(app: &App) -> usize {
    app.match_replace.script.hooks.len()
}

fn fields(app: &App, cx: &Cx, inner: f32) -> El<App> {
    let s = &app.match_replace.script;
    let f = &s.form;
    let name = ui::field(
        cx,
        "intercept-hook-name",
        cx.text("ui.name"),
        f.name.clone(),
    )
    .on_change(|s: &mut App, _, v| {
        s.match_replace.script.form.error = None;
        s.match_replace.script.form.name = v;
    })
    .on_submit(|s: &mut App, _| submit(s))
    .build(cx)
    .w_full();
    let phase = ui::select("intercept-hook-phase", cx.text("match_replace.field.scope"))
        .options(PHASES.iter().map(|(_, words, _)| cx.text(words)))
        .selected(Some(f.phase))
        .max_w(f32::MAX)
        .open(f.phase_open)
        .on_open(|s: &mut App, open| s.match_replace.script.form.phase_open = open)
        .on_choose(|s: &mut App, i| {
            if i < PHASES.len() {
                choose_phase(&mut s.match_replace.script.form, i);
            }
        })
        .build(cx)
        .w_full();
    ui::form::grid(
        cx,
        inner,
        vec![
            (
                Width::Medium,
                http::labelled(
                    cx,
                    "intercept-hook-name",
                    cx.text("ui.name"),
                    "",
                    name,
                    f.error.as_deref().map(|e| ("intercept-hook-form-err", e)),
                ),
            ),
            (
                Width::Medium,
                http::labelled(
                    cx,
                    "intercept-hook-phase",
                    cx.text("match_replace.field.scope"),
                    cx.text(if PHASES[f.phase].0 == "view" {
                        "match_replace.script.view_note"
                    } else {
                        "match_replace.script.note"
                    }),
                    phase,
                    None,
                ),
            ),
        ],
    )
}

/// Code in the form: a well of a fixed height that scrolls inside.
fn code_box(cx: &Cx, key: &str, code: El<App>) -> El<App> {
    let t = cx.theme();
    col()
        .key(key)
        .w_full()
        .h(CODE_H)
        .shrink(0.0)
        .radius(Tokens::of(t).radius.control)
        .clip()
        .child(code)
}

/// Trying the script: the exchange it runs on, Try, and the message it makes of it.
fn trial(app: &App, cx: &Cx) -> Vec<El<App>> {
    let s = &app.match_replace.script;
    let f = &s.form;
    let t = cx.theme();
    let tk = Tokens::of(t);
    let exchange = ui::select(
        "intercept-hook-exchange",
        cx.text("match_replace.script.try_on"),
    )
    .options(s.exchanges.iter().map(|(_, label)| label.as_str()))
    .selected((!s.exchanges.is_empty()).then_some(f.exchange))
    .open(f.exchange_open)
    .on_open(|s: &mut App, open| s.match_replace.script.form.exchange_open = open)
    .on_choose(|s: &mut App, i| {
        s.match_replace.script.form.exchange = i;
        s.match_replace.script.form.trial = None;
    })
    .build(cx)
    .shrink(1.0)
    .min_w(0.0);
    let bar = row()
        .key("intercept-hook-try-row")
        .w_full()
        .gap(tk.gap)
        .align(Align::Center);
    let bar = if s.exchanges.is_empty() {
        bar.child(text::label(
            t,
            cx.text("match_replace.script.nothing_recorded"),
        ))
    } else {
        bar.child(exchange).child(
            ui::button(
                cx,
                "intercept-hook-try",
                cx.text("match_replace.script.try"),
                Kind::Quiet,
            )
            .icon(Builtin::Play)
            .disabled(s.busy)
            .on_press(|s: &mut App, _| try_it(s))
            .build(cx),
        )
    };
    let made = |words: String| {
        let version = ui::text_version(&words);
        code_box(
            cx,
            "intercept-hook-result-box",
            ui::code_view("intercept-hook-result", words, version).build(cx),
        )
    };
    let result = f.trial.as_ref().map(|trial| match trial {
        Ok(plugins::HookTrial::Rewrite { before, after }) if before == after => {
            text::label(t, cx.text("match_replace.script.unchanged"))
                .key("intercept-hook-unchanged")
        }
        Ok(plugins::HookTrial::Rewrite { after, .. }) => made(after.clone()),
        Ok(plugins::HookTrial::View {
            request: Ok(None),
            response: Ok(None),
        }) => {
            text::label(t, cx.text("match_replace.script.no_view")).key("intercept-hook-unchanged")
        }
        Ok(plugins::HookTrial::View { request, response }) => {
            let mut words = Vec::new();
            for (side, view) in [("Request", request), ("Response", response)] {
                match view {
                    Ok(Some(view)) => words.push(format!("{side}\n{view}")),
                    Err(why) => words.push(format!(
                        "{side}\n{}",
                        cx.format("editor.view.script_failed", &[("why", why)])
                    )),
                    Ok(None) => {}
                }
            }
            made(words.join("\n\n"))
        }
        Err(why) => ui::form::error(t, "intercept-hook-failed", why),
    });
    std::iter::once(bar).chain(result).collect()
}

/// The editor of the selected or new hook.
pub fn editor(app: &App, cx: &Cx, width: f32) -> El<App> {
    let s = &app.match_replace.script;
    let f = &s.form;
    if !f.open {
        return ui::empty_state(
            cx,
            "intercept-hook-script-empty",
            cx.text("match_replace.none_selected"),
            Some(cx.text("match_replace.none_selected_body")),
            None,
        );
    }
    let script = ui::code_editor(
        cx,
        "intercept-hook-script",
        CodeEditor::new(
            "intercept-hook-script",
            cx.text("match_replace.script.editor"),
            &f.script,
        )
        .language("lua")
        .on_change(|s: &mut App, _, next| {
            s.match_replace.script.form.script = next;
            s.match_replace.script.form.trial = None;
        }),
    );
    let is_saved = s.hooks.iter().any(|h| h.id == f.id);
    let start = is_saved.then(|| {
        let id = f.id.clone();
        ui::icon_button(
            cx,
            "intercept-hook-delete",
            cx.text("match_replace.delete_rule"),
            Builtin::Trash,
        )
        .disabled(s.busy)
        .on_press(move |s: &mut App, _| delete(s, id.clone()))
        .build(cx)
    });
    let busy = s.busy;
    let submit_label = cx.text(if is_saved {
        "match_replace.save_rule"
    } else {
        "match_replace.add_rule"
    });
    let actions = ui::button_row("intercept-hook-actions")
        .button(
            "intercept-hook-cancel",
            cx.text("ui.cancel"),
            Kind::Ghost,
            |b| b.on_press(|s: &mut App, _| s.match_replace.script.form = Form::default()),
        )
        .button(
            "intercept-hook-save",
            submit_label,
            Kind::Primary,
            move |b| b.disabled(busy).on_press(|s: &mut App, _| submit(s)),
        )
        .build(cx);
    let title = cx.text(if is_saved {
        "match_replace.edit_rule"
    } else {
        "match_replace.new_rule"
    });
    http::editor_frame(
        cx,
        "intercept-hook-editor",
        vec![
            ui::form::group(
                cx,
                "intercept-hook-group",
                title,
                None,
                [
                    fields(app, cx, ui::form::group_w(cx.theme(), width)),
                    code_box(cx, "intercept-hook-script-box", script),
                ],
            ),
            ui::form::group(
                cx,
                "intercept-hook-trial",
                cx.text("match_replace.script.try_title"),
                None,
                trial(app, cx),
            ),
        ],
        ui::action_bar(cx, "intercept-hook-bar", start, [actions]),
    )
}
