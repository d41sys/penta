//! Match and replace: the rules of the chosen kind (HTTP | WebSocket | Script) in a rail on the
//! left, the selected rule's form on the right (one over the other when the pane is narrow).
//! Search, Add rule and More are in the island's header. HTTP rules rewrite proxied messages,
//! WebSocket rules rewrite frame payloads, and Script runs Luau hooks.

mod http;
mod script;
mod ws;

use weft::kit::{ButtonSize, Dropdown, MenuOption};
use weft::{Act, Align, Builtin, Cx, El, Role, col, row};

use crate::App;
use crate::panes::Pane;
use ui::{self, Kind, space};

/// Which rules the pane lists.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    Http,
    WebSocket,
    Script,
}

const MODES: [&str; 3] = ["HTTP", "WebSocket", "Script"];

#[derive(Default)]
pub struct State {
    mode: Mode,
    /// The searched words, over every mode's rules.
    search: String,
    pub(crate) http: http::State,
    ws: ws::State,
    script: script::State,
    /// The table's share of the body, as last dragged.
    split: ui::SplitState,
    presets_open: bool,
}

fn load(app: &mut App) {
    http::load(app);
    ws::load(app);
    script::load(app);
}

pub fn opened(app: &mut App, act: &mut Act) {
    load(app);
    focus_search(app, act);
}

/// The cursor in the search, when this pane is the one being used.
fn focus_search(app: &App, act: &mut Act) {
    if app.shell.in_front(Pane::MatchReplace) {
        act.focus("match-replace-search:input");
    }
}

fn add_rule(app: &mut App, act: &mut Act) {
    match app.match_replace.mode {
        Mode::Http => {
            http::add_rule(app);
            act.focus("intercept-rewrite-name:input");
        }
        Mode::WebSocket => {
            ws::add_rule(app);
            act.focus("websockets-rule-pattern:input");
        }
        Mode::Script => {
            script::add(app);
            act.focus("intercept-hook-name:input");
        }
    }
}

fn set_mode(app: &mut App, i: usize) {
    app.match_replace.mode = match i {
        1 => Mode::WebSocket,
        2 => Mode::Script,
        _ => Mode::Http,
    };
}

/// The header's tools: search and count while there are rules, More, and Add rule.
pub fn header_tools(app: &App, cx: &Cx) -> ui::HeaderTools<App> {
    let s = &app.match_replace;
    let (count, any) = match s.mode {
        Mode::Http => (s.http.rules.len(), !http::nothing(app)),
        Mode::WebSocket => (s.ws.rules.len(), !ws::nothing(app)),
        Mode::Script => (script::count(app), !script::nothing(app)),
    };
    let http_mode = s.mode == Mode::Http;
    let mut tools = ui::header_tools("match-replace-toolbar")
        .more(
            MenuOption::new(cx.text("match_replace.menu.variables"))
                .on_press(|s: &mut App, _| http::open_variables(s)),
        )
        .more(
            MenuOption::new(cx.text("match_replace.menu.restore"))
                .disabled(!http_mode)
                .on_press(|s: &mut App, _| http::ask_restore(s)),
        )
        .more(
            MenuOption::new(cx.text("match_replace.menu.reload"))
                .icon(Builtin::Refresh)
                .on_press(|s: &mut App, _| s.refreshing(load)),
        );
    if http_mode && any {
        tools = tools
            .more(MenuOption::separator())
            .more(MenuOption::heading(cx.text("match_replace.add_preset")));
        for preset in presets() {
            tools = tools.more(preset);
        }
    }
    // Nothing listed: no search and no count over the empty state.
    if any {
        tools = tools.search(
            "match-replace-search",
            cx.text("match_replace.search"),
            &s.search,
            |s: &mut App, v| s.match_replace.search = v,
        );
        if count > 0 {
            tools = tools.count(cx.plural("match_replace.rule_count", count as f64, &[]));
        }
    }
    // While the page is empty its empty state holds the primary.
    if any {
        tools = tools.primary(
            "match-replace-add",
            cx.text("match_replace.add_rule"),
            Some(Builtin::Plus),
            false,
            add_rule,
        );
    }
    tools
}

/// Which kind of rule the rail lists.
fn mode_bar(app: &App, cx: &Cx) -> El<App> {
    row()
        .w_full()
        .shrink(0.0)
        .pad_xy(space::LG, space::SM)
        .align(Align::Center)
        .child(
            ui::segmented(
                "match-replace-mode",
                cx.text("match_replace.rule_kind"),
                MODES,
            )
            .selected(Some(app.match_replace.mode as usize))
            .on_select(|s: &mut App, _, i| set_mode(s, i))
            .build(cx),
        )
}

/// The ready-made rules, as menu items.
fn presets() -> Vec<MenuOption<App>> {
    http::preset_names()
        .enumerate()
        .map(|(i, name)| {
            MenuOption::new(name).on_press(move |s: &mut App, _| http::add_preset(s, i))
        })
        .collect()
}

/// The whole body while the chosen kind has no rule: what belongs here, Add rule, and over
/// HTTP a ready-made rule beside it. The header has no primary of its own then.
fn nothing(app: &App, cx: &Cx) -> El<App> {
    let add = || {
        ui::button(
            cx,
            "match-replace-add",
            cx.text("match_replace.add_rule"),
            Kind::Primary,
        )
        .icon(Builtin::Plus)
        .on_press(add_rule)
        .build(cx)
    };
    let with_presets = || {
        row().gap(space::SM).child(add()).child(
            Dropdown::new("match-replace-presets", cx.text("match_replace.add_preset"))
                .items(presets())
                .size(ButtonSize::Small)
                .open(app.match_replace.presets_open)
                .on_open(|s: &mut App, open| s.match_replace.presets_open = open)
                .build(cx),
        )
    };
    match app.match_replace.mode {
        Mode::Http => ui::empty_state(
            cx,
            "intercept-rewrite-empty",
            cx.text("match_replace.empty.http"),
            Some(cx.text("match_replace.empty.http_body")),
            Some(with_presets()),
        ),
        Mode::WebSocket => ui::empty_state(
            cx,
            "websockets-rules-empty",
            cx.text("match_replace.empty.ws"),
            Some(cx.text("match_replace.empty.ws_body")),
            Some(add()),
        ),
        Mode::Script => ui::empty_state(
            cx,
            "intercept-hooks-empty",
            cx.text("match_replace.empty.script"),
            Some(cx.text("match_replace.empty.script_body")),
            Some(add()),
        ),
    }
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let s = &app.match_replace;
    let q = s.search.trim();
    let split = ui::master_detail(
        "match-replace-split",
        cx.text("match_replace.split"),
        &s.split,
        app.body_box(cx, Pane::MatchReplace),
    );
    let form_w = split.layout().second.0;
    let (key, empty, problems) = match s.mode {
        Mode::Http => (
            "match-replace-http",
            http::nothing(app),
            http::problems(app, cx),
        ),
        Mode::WebSocket => ("match-replace-ws", ws::nothing(app), ws::problems(app, cx)),
        Mode::Script => ("match-replace-script", script::nothing(app), None),
    };
    let problems = problems.map(|p| col().w_full().pad_xy(space::LG, space::XS).child(p));
    let body = if empty {
        col()
            .w_full()
            .h_full()
            .child(mode_bar(app, cx))
            .children(problems)
            .child(nothing(app, cx))
    } else {
        let (list_key, rows) = match s.mode {
            Mode::Http => ("intercept-rewrite-rows", http::rows(app, cx, q)),
            Mode::WebSocket => ("websockets-rules-rows", ws::rows(app, cx, q)),
            Mode::Script => ("intercept-hooks-list", script::rows(app, cx, q)),
        };
        let list = if rows.is_empty() && !q.is_empty() {
            ui::empty_scene(
                cx,
                "match-replace-none",
                ui::Art::NoResults,
                cx.text("match_replace.no_match"),
                None,
                None,
            )
        } else {
            ui::rail_list(cx, list_key, cx.text("match_replace.rules"), rows)
        };
        let rail = col()
            .key("match-replace-rules")
            .w_full()
            .h_full()
            .child(mode_bar(app, cx))
            .children(problems)
            .child(list);
        let detail = col()
            .key("match-replace-editor")
            .w_full()
            .h_full()
            .child(match s.mode {
                Mode::Http => http::editor(app, cx, form_w),
                Mode::WebSocket => ws::editor(app, cx, form_w),
                Mode::Script => script::editor(app, cx, form_w),
            });
        split.build(cx, rail, detail, |s| &mut s.match_replace.split)
    };
    col()
        .key("match-replace-pane")
        .w_full()
        .h_full()
        .child(
            col()
                .key(key)
                .role(Role::Region)
                .w_full()
                .grow(1.0)
                .h(0.0)
                .child(body),
        )
        .children(http::variables_dialog(app, cx))
        .children(http::restore_dialog(app, cx))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use weft::Runtime;

    use super::*;
    use crate::backend::workspace_catalog::create_workspace_dir;

    fn window(size: (f32, f32)) -> (tempfile::TempDir, Runtime<App>) {
        let temp = tempfile::tempdir().unwrap();
        let dir = create_workspace_dir(&temp.path().join("w"), "W").unwrap();
        let mut rt = Runtime::new(App::new(&dir, true), crate::view, size, 1.0, false);
        crate::setup(&mut rt, true);
        rt.update(|app, act| {
            app.open_in_new_tab(act, Pane::MatchReplace);
            add_rule(app, act);
        });
        rt.run_proxied();
        for _ in 0..4 {
            rt.advance(0.1);
            rt.frame();
        }
        (temp, rt)
    }

    fn focused(rt: &Runtime<App>) -> Option<String> {
        rt.focused().map(|key| key.as_str().to_string())
    }

    #[test]
    fn a_new_rule_of_every_kind_has_the_cursor_in_its_first_field() {
        for (mode, field) in [
            (0, "intercept-rewrite-name:input"),
            (1, "websockets-rule-pattern:input"),
            (2, "intercept-hook-name:input"),
        ] {
            let (_t, mut rt) = window((1600.0, 900.0));
            rt.update(|app, _| set_mode(app, mode));
            rt.advance(0.1);
            rt.blur();
            rt.update(add_rule);
            rt.advance(0.1);
            assert_eq!(focused(&rt).as_deref(), Some(field));
        }
    }

    #[test]
    fn the_pane_opens_with_the_cursor_in_its_search_the_first_time_too() {
        let temp = tempfile::tempdir().unwrap();
        let dir = create_workspace_dir(&temp.path().join("w"), "W").unwrap();
        let app = App::new(&dir, true);
        let mut rt = Runtime::new(app, crate::view, (1600.0, 900.0), 1.0, false);
        crate::setup(&mut rt, true);
        // Saved, and not read by the pane yet.
        let rule = http::default_rules().remove(0);
        let host = rt.state().host.clone().unwrap();
        let save = host.upsert_rewrite_rules(vec![rule]);
        host.runtime().block_on(save).unwrap();
        // On screen the pane is drawn before its rules are read: there is no search yet.
        let host = rt.update(|app, act| {
            let host = app.host.take();
            app.open_pane(act, Pane::MatchReplace);
            host
        });
        rt.advance(0.1);
        assert_eq!(focused(&rt), None);
        rt.update(|app, _| {
            app.host = host;
            load(app);
        });
        rt.advance(0.1);
        assert_eq!(focused(&rt).as_deref(), Some("match-replace-search:input"));

        // Read again, it leaves the cursor where the person put it; opened again, it does not.
        rt.blur();
        rt.update(|app, _| load(app));
        rt.advance(0.1);
        assert_eq!(focused(&rt), None);
        rt.update(|app, act| app.open_pane(act, Pane::MatchReplace));
        rt.advance(0.1);
        assert_eq!(focused(&rt).as_deref(), Some("match-replace-search:input"));
    }

    #[test]
    fn the_rules_list_and_the_form_sit_side_by_side_and_stack_when_narrow() {
        let (_t, mut rt) = window((1600.0, 900.0));
        let list = rt.rect_of("match-replace-rules").expect("the list");
        let form = rt.rect_of("match-replace-editor").expect("the form");
        assert!(form.x >= list.x + list.w, "{form:?} right of {list:?}");
        assert!((form.y - list.y).abs() < 0.5 && (form.h - list.h).abs() < 0.5);
        assert!(list.w >= 220.0 && form.w >= 360.0, "{list:?} {form:?}");
        assert!(
            rt.rect_of("intercept-rewrite-save")
                .is_some_and(|r| r.x >= form.x)
        );

        let (_t, mut rt) = window((520.0, 900.0));
        let list = rt.rect_of("match-replace-rules").expect("the list");
        let form = rt.rect_of("match-replace-editor").expect("the form");
        assert!(form.y >= list.y + list.h, "{form:?} under {list:?}");
        assert!((form.w - list.w).abs() < 0.5, "{form:?} {list:?}");
    }

    #[test]
    fn a_toast_stands_above_the_action_bar_and_its_buttons() {
        for size in [(1600.0, 900.0), (900.0, 600.0)] {
            let (_t, mut rt) = window(size);
            rt.update(|app, _| app.toast(weft::kit::Tone::Success, "Saved."));
            for _ in 0..4 {
                rt.advance(0.1);
                rt.frame();
            }
            let toast = rt.rect_of("shell-toasts").expect("the toast");
            let bar = rt.rect_of("intercept-rewrite-bar").expect("the action bar");
            assert!(toast.y + toast.h <= bar.y, "{toast:?} over {bar:?}");
        }
    }
}
