//! Match and replace: one toolbar (Add rule, search, HTTP | WebSocket | Script, More), the
//! rules of the chosen kind in a list on the left, and the selected rule's form on the right
//! (one over the other when the pane is narrow), the two split by a divider that drags. HTTP rules rewrite proxied messages, WebSocket rules rewrite frame
//! payloads, and Script lists the saved Luau hooks read-only.

mod http;
mod script;
mod ws;

use weft::kit::MenuOption;
use weft::{Act, Builtin, Cx, El, Role, col};

use crate::App;
use crate::panes::Pane;
use crate::panes::intercept::table::control_w;
use ui::{self, Item, Kind, Size, Tokens, space, text_w};

/// Which rules the pane lists.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    Http,
    WebSocket,
    Script,
}

const MODES: [&str; 3] = ["HTTP", "WebSocket", "Script"];

/// The least the rules list keeps beside the form, and the least the form keeps.
const MIN_RULES_W: f32 = 300.0;
const MIN_FORM_W: f32 = 380.0;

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
}

fn load(app: &mut App) {
    http::load(app);
    ws::load(app);
    script::load(app);
}

pub fn opened(app: &mut App, act: &mut Act) {
    load(app);
    act.focus("match-replace-search");
}

fn add_rule(app: &mut App, act: &mut Act) {
    match app.match_replace.mode {
        Mode::Http => {
            http::add_rule(app);
            act.focus("intercept-rewrite-name");
        }
        Mode::WebSocket => {
            ws::add_rule(app);
            act.focus("websockets-rule-pattern");
        }
        Mode::Script => {}
    }
}

fn set_mode(app: &mut App, i: usize) {
    app.match_replace.mode = match i {
        1 => Mode::WebSocket,
        2 => Mode::Script,
        _ => Mode::Http,
    };
}

fn toolbar(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.match_replace;
    let script = s.mode == Mode::Script;
    let add_w = control_w(t, "Add rule", true);
    let modes_w = MODES
        .iter()
        .map(|l| text_w(tk.text.body.size, l) + 2.0 * space::MD + space::XXS)
        .sum::<f32>()
        + 2.0 * space::XXS;
    let search_w = (width - 2.0 * tk.inset - add_w - modes_w - tk.control_h - 3.0 * tk.gap)
        .clamp(120.0, 320.0);
    let add = ui::button(cx, "match-replace-add", "Add rule", Kind::Primary)
        .icon(Builtin::Plus)
        .disabled(script)
        .on_press(add_rule)
        .build(cx)
        .tooltip(if script {
            "Hooks are added in the Penta app"
        } else {
            "Add a rule of this kind"
        });
    let search = ui::field(cx, "match-replace-search", "Search rules", &s.search)
        .placeholder("Search rules")
        .on_change(|s: &mut App, _, v: String| s.match_replace.search = v)
        .build(cx)
        .w(search_w);
    let mode = ui::segmented("match-replace-mode", "Rule kind", MODES)
        .selected(Some(s.mode as usize))
        .on_select(|s: &mut App, _, i| set_mode(s, i))
        .build(cx);
    let http_mode = s.mode == Mode::Http;
    let presets: Vec<MenuOption<App>> = http::preset_names()
        .enumerate()
        .map(|(i, name)| {
            MenuOption::new(name).on_press(move |s: &mut App, _| http::add_preset(s, i))
        })
        .collect();
    ui::toolbar("match-replace-toolbar", width)
        .start(Item::new(add, add_w))
        .start(Item::new(search, search_w))
        .end(
            Item::new(mode, modes_w).fold(
                1,
                MenuOption::new("Rule kind").submenu(
                    MODES
                        .iter()
                        .enumerate()
                        .map(|(i, name)| {
                            MenuOption::new(*name)
                                .checked(s.mode as usize == i)
                                .on_press(move |s: &mut App, _| set_mode(s, i))
                        })
                        .collect(),
                ),
            ),
        )
        .more(MenuOption::new("Variables…").on_press(|s: &mut App, _| http::open_variables(s)))
        .more(
            MenuOption::new("Add preset")
                .disabled(!http_mode)
                .submenu(presets),
        )
        .more(
            MenuOption::new("Restore defaults…")
                .disabled(!http_mode)
                .on_press(|s: &mut App, _| http::ask_restore(s)),
        )
        .more(
            MenuOption::new("Reload rules")
                .icon(Builtin::Refresh)
                .on_press(|s: &mut App, _| load(s)),
        )
        .build(app, cx)
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let width = app.pane_width(cx, Pane::MatchReplace);
    let s = &app.match_replace;
    let q = s.search.trim();
    // The rules on the left, the chosen rule's form on the right; the kit stacks them when the
    // two least widths do not fit.
    let split = ui::split(
        "match-replace-split",
        "Resize rules and editor",
        &s.split,
        (width, app.below_toolbar(cx, Pane::MatchReplace)),
    )
    .list_detail(MIN_RULES_W, MIN_FORM_W);
    let layout = split.layout();
    let size = Size::of(layout.first.0);
    let form_w = layout.second.0;
    // An empty list has nothing to edit: its empty state is the whole body (the WebSocket
    // editor is also its add form, so it stays).
    let (key, first, second) = match s.mode {
        Mode::Http => (
            "match-replace-http",
            http::table(app, cx, size, q),
            http::has_rules_or_draft(app).then(|| http::editor(app, cx, form_w)),
        ),
        Mode::WebSocket => (
            "match-replace-ws",
            ws::table(app, cx, size, q),
            Some(ws::editor(app, cx, form_w)),
        ),
        Mode::Script => (
            "match-replace-script",
            script::table(app, cx, size, q),
            script::has_hooks(app).then(|| script::editor(app, cx)),
        ),
    };
    let title = match s.mode {
        Mode::Http => http::editor_title(app).to_string(),
        Mode::WebSocket => ws::editor_title(app).to_string(),
        Mode::Script => script::editor_title(app),
    };
    let list = ui::part("match-replace-rules")
        .bar(match s.mode {
            Mode::Http => http::strip(cx, size),
            Mode::WebSocket => ws::strip(cx, size),
            Mode::Script => script::strip(cx, size),
        })
        .body([first])
        .build(cx.theme());
    let body = match second {
        None => list,
        Some(second) => split.build(
            cx,
            list,
            ui::part("match-replace-editor")
                .title(title)
                .body([second])
                .build(cx.theme()),
            |s| &mut s.match_replace.split,
        ),
    };
    col()
        .key("match-replace-pane")
        .w_full()
        .h_full()
        .child(toolbar(app, cx, width))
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

    #[test]
    fn the_rules_list_and_the_form_sit_side_by_side_and_stack_when_narrow() {
        let (_t, mut rt) = window((1600.0, 900.0));
        let list = rt.rect_of("match-replace-rules").expect("the list");
        let form = rt.rect_of("match-replace-editor").expect("the form");
        assert!(form.x >= list.x + list.w, "{form:?} right of {list:?}");
        assert!((form.y - list.y).abs() < 0.5 && (form.h - list.h).abs() < 0.5);
        assert!(
            list.w >= MIN_RULES_W && form.w >= MIN_FORM_W,
            "{list:?} {form:?}"
        );
        assert!(
            rt.rect_of("intercept-rewrite-save")
                .is_some_and(|r| r.x >= form.x)
        );

        let (_t, mut rt) = window((640.0, 900.0));
        let list = rt.rect_of("match-replace-rules").expect("the list");
        let form = rt.rect_of("match-replace-editor").expect("the form");
        assert!(form.y >= list.y + list.h, "{form:?} under {list:?}");
        assert!((form.w - list.w).abs() < 0.5, "{form:?} {list:?}");
    }
}
