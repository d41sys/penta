//! Script match and replace (`LuauHooksTab`), read-only: the saved Luau hooks with their
//! phase, version and state, and the selected hook's script below. This app cannot run hooks
//! (its proxy refuses to start while one is enabled), so it neither saves, tests nor deletes
//! them.

use domain::LuauHookRecord;
use weft::kit::{CodeEditor, Tone};
use weft::{Cx, El, Role, col};

use crate::App;
use crate::panes::intercept::table::{
    W, cell, empty, fit, note, num, row_of, strip as strip_of, words,
};
use ui::{self, FadeScroll, Size, grid};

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
        Err(e) => app.toast(Tone::Danger, e),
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

fn columns(ink: &grid::Ink, size: Size) -> Vec<(&'static str, W)> {
    let mut out = vec![("Hook", W::Share(1.0)), ("Phase", fit(ink, 1, "response"))];
    if size != Size::Compact {
        out.push(("Version", fit(ink, 2, "Version")));
    }
    let n = out.len();
    out.push(("State", fit(ink, n, "Disabled")));
    out
}

fn hook_row(app: &App, cx: &Cx, hook: &LuauHookRecord, size: Size) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let chosen = shown(&app.match_replace.script).is_some_and(|h| h.id == hook.id);
    let id = hook.id.clone();
    let cols = columns(&ink, size);
    let mut cells = vec![
        words(&ink, hook.name.clone(), ink.strong),
        words(&ink, hook.phase.clone(), ink.body),
    ];
    if size != Size::Compact {
        cells.push(num(&ink, hook.version.to_string(), ink.body));
    }
    cells.push(words(
        &ink,
        if hook.enabled { "Enabled" } else { "Disabled" },
        ink.muted,
    ));
    let cells = cells
        .into_iter()
        .zip(cols)
        .enumerate()
        .map(|(i, (inner, (_, w)))| cell(&ink, i, w, inner))
        .collect::<Vec<_>>();
    row_of(format!("intercept-hook-{}", hook.id), &ink, chosen, cells)
        .on_press(move |s: &mut App| s.match_replace.script.shown = Some(id.clone()))
}

/// The hooks table, filtered by `query`, with the note that this app shows them read-only.
pub fn table(app: &App, cx: &Cx, size: Size, query: &str) -> El<App> {
    let t = cx.theme();
    let s = &app.match_replace.script;
    let region = col().key("intercept-hooks").w_full().h_full().child(note(
        cx,
        "intercept-hooks-note",
        "Hooks run on_request(req) in a sandboxed Luau VM inside the Penta app. This app shows them read-only, and its proxy does not start while one is enabled.",
        t.colors.text_muted,
    ));
    if s.hooks.is_empty() {
        return region.child(empty(
            "intercept-hooks-empty",
            "No saved Luau hooks",
            "Hooks saved in the Penta app are listed here.",
            cx,
            None,
        ));
    }
    let mut rows = col().key("intercept-hooks-list").w_full();
    let mut any = false;
    for hook in s.hooks.iter().filter(|h| matches(h, query)) {
        rows = rows.child(hook_row(app, cx, hook, size));
        any = true;
    }
    if !any {
        return region.child(empty(
            "intercept-hooks-none",
            "No hook matches the search",
            "Clear the search to see every hook.",
            cx,
            None,
        ));
    }
    region.child(
        col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .fade_scroll_y(cx, "intercept-hooks-scroll", ui::Surface::Island)
            .child(rows),
    )
}

/// The hooks table's column names, the strip of the hooks part.
pub fn strip(cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    strip_of(t, "intercept-hooks-head", &ink, &columns(&ink, size))
}

pub fn has_hooks(app: &App) -> bool {
    !app.match_replace.script.hooks.is_empty()
}

/// The editor's title: the shown hook's phase.
pub fn editor_title(app: &App) -> String {
    shown(&app.match_replace.script).map_or_else(
        || "Script".to_string(),
        |hook| format!("Luau script, {} phase", hook.phase),
    )
}

/// The selected hook's script.
pub fn editor(app: &App, cx: &Cx) -> El<App> {
    let Some(hook) = shown(&app.match_replace.script) else {
        return empty(
            "intercept-hook-script-empty",
            "No hook selected",
            "Select a hook to read its script.",
            cx,
            None,
        );
    };
    col()
        .key("intercept-hook-script-box")
        .role(Role::Region)
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(ui::code_editor(
            cx,
            "intercept-hook-script",
            CodeEditor::new(
                "intercept-hook-script",
                format!("Luau hook {}", hook.name),
                &hook.script,
            )
            .language("lua")
            .read_only(true),
        ))
}
