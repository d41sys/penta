//! Match and replace: one toolbar (Add rule, search, HTTP | WebSocket | Script, More), the
//! rules of the chosen kind in a table, and the selected rule's editor below, the two split
//! by a divider that drags. HTTP rules rewrite proxied messages, WebSocket rules rewrite frame
//! payloads, and Script lists the saved Luau hooks read-only.

mod http;
mod script;
mod ws;

use weft::kit::MenuOption;
use weft::{Act, Builtin, Cx, El, Role, col};

use crate::App;
use crate::panes::Pane;
use crate::panes::intercept::table::{control_w, segmented_w};
use crate::ui::{self, Item, Kind, Size, Tokens};

/// Which rules the pane lists.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    Http,
    WebSocket,
    Script,
}

const MODES: [&str; 3] = ["HTTP", "WebSocket", "Script"];

/// The table's share of the body when nothing was dragged.
const SPLIT: f32 = 0.5;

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

impl Default for State {
    fn default() -> Self {
        State {
            mode: Mode::default(),
            search: String::new(),
            http: http::State::default(),
            ws: ws::State::default(),
            script: script::State::default(),
            split: ui::SplitState::new(SPLIT),
        }
    }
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
    let modes_w = segmented_w(t, &MODES);
    let search_w = (width - 2.0 * tk.inset - add_w - modes_w - tk.control_h - 3.0 * tk.gap)
        .clamp(160.0, 320.0);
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
        .end(Item::new(mode, modes_w))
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
    let size = Size::of(width);
    let s = &app.match_replace;
    let q = s.search.trim();
    // An empty list has nothing to edit: its empty state is the whole body (the WebSocket
    // editor is also its add form, so it stays).
    let (key, first, second) = match s.mode {
        Mode::Http => (
            "match-replace-http",
            http::table(app, cx, size, q),
            http::has_rules_or_draft(app).then(|| http::editor(app, cx)),
        ),
        Mode::WebSocket => (
            "match-replace-ws",
            ws::table(app, cx, size, q),
            Some(ws::editor(app, cx)),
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
        .title(match s.mode {
            Mode::Script => "Hooks",
            _ => "Rules",
        })
        .body([first])
        .build(cx.theme());
    let body = match second {
        None => list,
        Some(second) => ui::split(
            "match-replace-split",
            "Resize rules and editor",
            &s.split,
            (width, app.below_toolbar(cx, Pane::MatchReplace)),
        )
        .axis(ui::Axis::Vertical)
        .build(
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
