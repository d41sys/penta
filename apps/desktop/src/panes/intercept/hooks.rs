//! The Luau hooks sub-tab (`LuauHooksTab`), read-only: the saved hooks with their version and
//! enabled state, and the chosen hook's script. This app cannot run hooks (its proxy refuses to
//! start while one is enabled), so it neither saves, tests nor deletes them.

use penta_core::LuauHookRecord;
use weft::kit::Tone;
use weft::{Cx, El, Role, col, wrap_row};

use super::{code, empty};
use crate::App;
use crate::ui::{self, Tokens, space, text as role};

#[derive(Default)]
pub struct State {
    hooks: Vec<LuauHookRecord>,
    /// The hook whose script is shown; the first one when unset.
    shown: Option<String>,
}

pub fn load(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(host.luau_hooks(), |app, _, result| match result {
        Ok(hooks) => app.intercept.hooks.hooks = hooks,
        Err(e) => app.toast(Tone::Danger, e),
    });
}

/// A hook to show: a chip with its version, name and state, on as the selection.
fn chip(cx: &Cx, hook: &LuauHookRecord, shown: bool) -> El<App> {
    let id = hook.id.clone();
    let state = if hook.enabled { ", enabled" } else { "" };
    ui::chip_toggle(
        cx,
        &format!("intercept-hook-{}", hook.id),
        &format!("v{} {}{state}", hook.version, hook.name),
        shown,
    )
    .on_change(move |s: &mut App, _, _| s.intercept.hooks.shown = Some(id.clone()))
    .build(cx)
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let muted = t.colors.text_muted;
    let s = &app.intercept.hooks;
    let mut head = col()
        .key("intercept-hooks-head")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.block)
        .gap(space::XS)
        .child(role::body_strong(t, "Sandboxed Luau HTTP rewrite hook").role(Role::Heading))
        .child(
            role::body(
                t,
                "Executes on_request(req) inside a memory-capped, instruction-limited Luau VM.",
            )
            .color(muted),
        )
        .child(
            role::body(
                t,
                "Hooks run only in the Penta app: this app shows them read-only, and its proxy does not start while one is enabled. Save, test and delete hooks in the Penta app.",
            )
            .key("intercept-hooks-note")
            .color(muted),
        );
    let pane = col().key("intercept-hooks").w_full().h_full();
    if s.hooks.is_empty() {
        return pane.child(head).child(ui::divider(t)).child(empty(
            "intercept-hooks-empty",
            "No saved Luau hooks",
            "Hooks saved in the Penta app are listed here.",
            cx,
        ));
    }
    let shown = s
        .shown
        .as_ref()
        .and_then(|id| s.hooks.iter().find(|h| &h.id == id))
        .or_else(|| s.hooks.first());
    head = head.child(
        wrap_row()
            .key("intercept-hooks-list")
            .w_full()
            .pad_xy(0.0, space::SM)
            .gap(tk.gap)
            .children(
                s.hooks
                    .iter()
                    .map(|hook| chip(cx, hook, shown.is_some_and(|h| h.id == hook.id))),
            ),
    );
    let mut pane = pane.child(head).child(ui::divider(t));
    if let Some(hook) = shown {
        pane = pane.child(
            col()
                .key("intercept-hook-script-box")
                .w_full()
                .grow(1.0)
                .h(0.0)
                .child(ui::section_header(
                    cx,
                    "intercept-hook-script-head",
                    &format!("Luau script ({} phase)", hook.phase),
                    None,
                ))
                .child(ui::code_editor(
                    cx,
                    "intercept-hook-script",
                    code(
                        "intercept-hook-script",
                        format!("Luau hook {}", hook.name),
                        &hook.script,
                        "lua",
                    ),
                )),
        );
    }
    pane
}
