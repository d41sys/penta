//! Script match and replace (`LuauHooksTab`), read-only: the saved Luau hooks with their
//! phase, version and state, and the selected hook's script below. This app cannot run hooks
//! (its proxy refuses to start while one is enabled), so it neither saves, tests nor deletes
//! them.

use domain::LuauHookRecord;
use weft::kit::{CodeEditor, Tone};
use weft::{Cx, El, Role, col};

use crate::App;

#[derive(Default)]
pub struct State {
    hooks: Vec<LuauHookRecord>,
    /// The hook whose script is shown; the first one when unset.
    shown: Option<String>,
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
}

fn shown(s: &State) -> Option<&LuauHookRecord> {
    s.shown
        .as_ref()
        .and_then(|id| s.hooks.iter().find(|h| &h.id == id))
        .or_else(|| s.hooks.first())
}

fn matches(hook: &LuauHookRecord, query: &str) -> bool {
    query.is_empty() || {
        let q = query.to_lowercase();
        hook.name.to_lowercase().contains(&q) || hook.script.to_lowercase().contains(&q)
    }
}

fn hook_row(app: &App, hook: &LuauHookRecord) -> ui::RailRow<App> {
    let chosen = shown(&app.match_replace.script).is_some_and(|h| h.id == hook.id);
    let id = hook.id.clone();
    let state = app.text(if hook.enabled {
        "ui.enabled"
    } else {
        "ui.disabled"
    });
    ui::rail_row(format!("intercept-hook-{}", hook.id), hook.name.clone())
        .detail(app.format(
            "match_replace.script.detail",
            &[
                ("phase", &hook.phase),
                ("version", &hook.version),
                ("state", &state),
            ],
        ))
        .selected(chosen)
        .dim(!hook.enabled)
        .on_press(move |s: &mut App, _| s.match_replace.script.shown = Some(id.clone()))
}

/// The rows of the rail for the hooks that read as matching `query`.
pub fn rows(app: &App, query: &str) -> Vec<ui::RailRow<App>> {
    app.match_replace
        .script
        .hooks
        .iter()
        .filter(|h| matches(h, query))
        .map(|h| hook_row(app, h))
        .collect()
}

pub fn has_hooks(app: &App) -> bool {
    !app.match_replace.script.hooks.is_empty()
}

/// The editor's title: the shown hook's phase.
fn editor_title(app: &App) -> String {
    shown(&app.match_replace.script).map_or_else(
        || "Script".to_string(),
        |hook| app.format("match_replace.script.title", &[("phase", &hook.phase)]),
    )
}

/// The selected hook's script under its title.
pub fn editor(app: &App, cx: &Cx) -> El<App> {
    let Some(hook) = shown(&app.match_replace.script) else {
        return ui::empty_state(
            cx,
            "intercept-hook-script-empty",
            cx.text("match_replace.script.none_selected"),
            Some(cx.text("match_replace.script.none_selected_body")),
            None,
        );
    };
    col()
        .key("intercept-hook-script-box")
        .role(Role::Region)
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(ui::rail_head(
            cx,
            "intercept-hooks-head",
            &editor_title(app),
            [ui::info(
                cx,
                "intercept-hooks-note",
                cx.text("match_replace.script.note"),
            )],
        ))
        .child(ui::code_editor(
            cx,
            "intercept-hook-script",
            CodeEditor::new(
                "intercept-hook-script",
                cx.format("match_replace.script.editor", &[("name", &hook.name)]),
                &hook.script,
            )
            .language("lua")
            .read_only(true),
        ))
}
