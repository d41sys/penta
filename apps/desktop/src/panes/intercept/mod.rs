//! Intercept: one action bar (the Intercept switch, Forward, Drop, Forward all, the shown
//! message's target, Held or Handled, Rules, More), the queue of held HTTP messages and
//! WebSocket frames under it, and the shown message's editor below, the table and the editor
//! split by a divider that drags. What the proxy holds and the intercept rules are in the Rules
//! dialog; the decisions of this proxy session are the Handled mode of the table.
//!
//! At most one queue read is in flight with one queued behind it, and a read started before a
//! forward or drop is ignored.

mod decisions;
pub(crate) mod host;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod live;
pub(crate) mod queue;
mod rules;
pub(crate) mod table;
mod ws;

use domain::{EventKind, WorkspaceEvent};
use proxy::{
    InterceptController, InterceptDecision, InterceptPhase, InterceptRule, QuickExclusion,
};
use weft::kit::{ContextMenuModel, MenuOption, Tone};
use weft::{Act, Align, Builtin, Cx, El, Justify, Role, col, row};

use crate::App;
use crate::panes::Pane;
use crate::shell;
use table::{empty, segmented_w};
use ui::{self, Kind, Size, Tokens, text as role, text_w};

pub use queue::shortcut;

/// The intercept switches as the running proxy has them (from the saved file while it is off).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Settings {
    /// The master switch.
    pub enabled: bool,
    pub requests: bool,
    pub responses: bool,
    pub in_scope_only: bool,
}

/// What the table lists: the messages held now, or what was done with them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Tab {
    /// Held messages and frames, with the editor of the shown one.
    #[default]
    Queue,
    /// The decisions of this proxy session, newest first.
    History,
}

/// The table's share of the body when nothing was dragged (`.icp-queue`).
const SPLIT: f32 = 0.38;

/// The Rules button, which the rules panel hangs under.
const RULES_KEY: &str = "intercept-rules-open";

pub struct State {
    /// Messages and frames the proxy holds; the Proxy header shows the count.
    pub held: usize,
    pub settings: Settings,
    pub tab: Tab,
    queue: queue::State,
    ws: ws::State,
    /// The ordered intercept rules (`intercept-rules.json`).
    rules: Vec<InterceptRule>,
    /// Resolved messages, newest first, for this proxy session.
    history: Vec<InterceptDecision>,
    /// `queue_full_forwarded` as last seen: a rise is toasted once.
    queue_full_seen: u64,
    rule_form: rules::Form,
    /// The Rules panel is open.
    rules_open: bool,
    /// The editor shows the selected frame rather than the selected HTTP message.
    ws_focus: bool,
    /// The shared message pair's views and Inspector state for the shown message.
    pair: crate::panes::editor::pair::State,
    /// The held message's Action menu is open.
    action_open: bool,
    /// The table's share of the body, as last dragged.
    split: ui::SplitState,
    menu: ContextMenuModel,
    /// The Handled row last pressed, and its menu.
    handled_at: Option<(u64, u64)>,
    handled_menu: ContextMenuModel,
    reading: bool,
    again: bool,
    /// Bumped by every resolve: a read that started before it is dropped.
    generation: u64,
}

impl Default for State {
    fn default() -> Self {
        State {
            held: 0,
            settings: Settings::default(),
            tab: Tab::default(),
            queue: queue::State::default(),
            ws: ws::State::default(),
            rules: Vec::new(),
            history: Vec::new(),
            queue_full_seen: 0,
            rule_form: rules::Form::default(),
            rules_open: false,
            ws_focus: false,
            pair: raw_pair(),
            action_open: false,
            split: ui::SplitState::new(SPLIT),
            menu: ContextMenuModel::new(),
            handled_at: None,
            handled_menu: ContextMenuModel::new(),
            reading: false,
            again: false,
            generation: 0,
        }
    }
}

/// The pair's state with both halves on Raw: a held message is read as it goes on the wire.
fn raw_pair() -> crate::panes::editor::pair::State {
    let mut pair = crate::panes::editor::pair::State::default();
    pair.request = crate::panes::editor::view::Mode::Raw;
    pair.response = crate::panes::editor::view::Mode::Raw;
    pair
}

impl State {
    /// `held` from the two queues.
    fn recount(&mut self) {
        self.held = self.queue.items.len() + self.ws.held.len();
    }
}

/// Read the intercept state again: one read at a time, one more queued behind it.
pub fn refresh(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let s = &mut app.intercept;
    if s.reading {
        s.again = true;
        return;
    }
    s.reading = true;
    let started = s.generation;
    app.spawn(host.intercept_state(), move |app, _, snap| {
        app.intercept.reading = false;
        match snap {
            Ok(snap) if app.intercept.generation == started => {
                let s = &mut app.intercept;
                s.settings = Settings {
                    enabled: snap.enabled,
                    requests: snap.requests,
                    responses: snap.responses,
                    in_scope_only: snap.in_scope_only,
                };
                s.rules = snap.rules;
                s.history = snap.history;
                s.queue.set_items(snap.pending);
                s.recount();
                let full = snap.queue_full_forwarded;
                let seen = std::mem::replace(&mut s.queue_full_seen, full);
                if full > seen {
                    app.toast(
                        Tone::Warning,
                        app.format("intercept.queue_full", &[("count", &(full - seen))]),
                    );
                }
            }
            Ok(_) => {}
            Err(e) => app.toast(Tone::Danger, e),
        }
        if std::mem::take(&mut app.intercept.again) {
            refresh(app);
        }
    });
}

/// Read the held WebSocket frames again (the proxy started or stopped).
pub fn refresh_frames(app: &mut App) {
    ws::refresh(app);
}

pub fn opened(app: &mut App, act: &mut Act) {
    crate::panes::editor::pair::load_wrap(app, |s| &mut s.intercept.pair);
    refresh(app);
    ws::refresh(app);
    if app.intercept.tab == Tab::Queue {
        act.focus("intercept-queue");
    }
}

/// Bus events: a message was held or resolved, a frame was captured (and maybe held).
pub fn on_event(app: &mut App, _act: &mut Act, ev: &WorkspaceEvent) {
    match ev.kind {
        EventKind::TrafficInterceptPaused | EventKind::TrafficInterceptResolved => {
            refresh(app);
            ws::refresh(app);
        }
        EventKind::WebSocketFrameCaptured => ws::refresh(app),
        _ => {}
    }
}

/// Run `change` on the running proxy's intercept controller, then read the state again. With
/// the proxy stopped, `refused` is toasted (`set_intercept_enabled`, `set_intercept_phase_enabled`).
fn control(app: &mut App, change: impl FnOnce(&InterceptController) + Send + 'static) {
    let Some(host) = app.host.clone() else { return };
    let controller = host.intercept();
    app.spawn(
        async move {
            match controller.await {
                Some(c) => {
                    change(&c);
                    true
                }
                None => false,
            }
        },
        |app, _, ran| {
            if !ran {
                app.toast(Tone::Danger, app.text("intercept.start_proxy_first"));
            }
            refresh(app);
        },
    );
}

fn set_phase(app: &mut App, phase: InterceptPhase, on: bool) {
    match phase {
        InterceptPhase::Request => app.intercept.settings.requests = on,
        InterceptPhase::Response => app.intercept.settings.responses = on,
    }
    control(app, move |c| c.set_phase_enabled(phase, on));
}

fn set_in_scope_only(app: &mut App, on: bool) {
    let Some(host) = app.host.clone() else { return };
    app.intercept.settings.in_scope_only = on;
    app.spawn(host.save_intercept_in_scope_only(on), |app, _, result| {
        if let Err(e) = result {
            app.toast(Tone::Danger, e);
        }
        refresh(app);
    });
}

fn set_enabled(app: &mut App, on: bool) {
    app.intercept.settings.enabled = on;
    control(app, move |c| c.set_enabled(on));
}

fn set_tab(app: &mut App, act: &mut Act, tab: Tab) {
    app.intercept.tab = tab;
    match tab {
        Tab::Queue => act.focus("intercept-queue"),
        Tab::History => refresh(app),
    }
}

fn set_rules_open(app: &mut App, open: bool) {
    if !open {
        rules::close(app);
        return;
    }
    app.intercept.rules_open = true;
    refresh(app);
    ws::refresh(app);
}

/// How wide a switch of the kit's size is, for the bar's fold.
fn switch_w(tk: &Tokens) -> f32 {
    tk.control_h + ui::space::XS
}

/// The Intercept switch with its words beside it: bright when on.
fn master(cx: &Cx, on: bool, words_too: bool) -> (El<App>, f32) {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let words = cx.text(if on {
        "intercept.switch.on"
    } else {
        "intercept.switch.off"
    });
    let el = row()
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            ui::switch("intercept-enabled", "Intercept")
                .on(on)
                .hide_label()
                .on_change(|s: &mut App, _, on| set_enabled(s, on))
                .build(cx),
        )
        .children(words_too.then(|| {
            role::label(t, words)
                .key("intercept-enabled-label")
                .color(if on {
                    t.colors.text_strong
                } else {
                    t.colors.text_muted
                })
        }));
    let mut w = switch_w(&tk);
    if words_too {
        // As wide as the longer of the two, so the bar does not move when it is pressed.
        w += tk.gap
            + text_w(tk.text.label.size, cx.text("intercept.switch.on"))
                .max(text_w(tk.text.label.size, cx.text("intercept.switch.off")));
    }
    (el, w)
}

/// The queue with nothing held: why, a browser to fill it, and what else stands in the way.
fn idle(app: &App, cx: &Cx) -> El<App> {
    let (title, body, other) = if app.proxy_addr.is_none() {
        let start = ui::button(
            cx,
            "intercept-start-proxy",
            cx.text("intercept.idle.start"),
            Kind::Quiet,
        )
        .disabled(app.proxy_busy)
        .on_press(|s: &mut App, _| s.toggle_proxy())
        .build(cx);
        (
            "intercept.idle.stopped",
            "intercept.idle.stopped_body",
            Some(start),
        )
    } else if app.intercept.settings.enabled {
        (
            "intercept.idle.waiting",
            "intercept.idle.waiting_body",
            None,
        )
    } else {
        let turn_on = ui::switch("intercept-empty-enable", cx.text("intercept.idle.turn_on"))
            .on(false)
            .on_change(|s: &mut App, _, on| set_enabled(s, on))
            .build(cx);
        (
            "intercept.idle.off",
            "intercept.idle.off_body",
            Some(turn_on),
        )
    };
    let actions = row()
        .wrap(true)
        .gap(ui::space::SM)
        .align(Align::Center)
        .justify(Justify::Center)
        .child(shell::open_browser_button(
            app,
            cx,
            "intercept-open-browser",
        ))
        .children(other);
    empty(
        "intercept-empty",
        cx.text(title),
        cx.text(body),
        cx,
        Some(actions),
    )
}

/// A decision's host and path as recorded: the decision keeps no scheme, so none is guessed
/// (a path that is already an absolute URL stays as it is).
fn traffic_url(host: &str, path: &str) -> String {
    let path = path.replace(['\r', '\n'], "");
    if path.starts_with("http://") || path.starts_with("https://") {
        return path;
    }
    let slash = if !path.is_empty() && !path.starts_with('/') {
        "/"
    } else {
        ""
    };
    format!("{}{slash}{path}", host.trim())
}

/// "`name` (its shortcut)", the shortcut as the key map binds command `id`.
fn with_keys(app: &App, id: &str, name: &str) -> String {
    match crate::shell::keys_of_app(app, id) {
        Some(keys) => format!("{name} ({keys})"),
        None => name.to_string(),
    }
}

/// The island header's tools: the Intercept switch, Held or Handled, Rules; Send to Repeater,
/// Drop, Forward all, More; Forward.
pub fn header_actions(app: &App, cx: &Cx) -> ui::HeaderTools<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.intercept;
    let busy = s.queue.busy || s.ws.busy;
    let none = queue::shown(s).is_none();
    let queue_tab = s.tab == Tab::Queue;
    let shown_http = matches!(queue::shown(s), Some(queue::Entry::Http(_)));
    let request = shown_http
        && s.queue
            .selected_held()
            .is_some_and(|h| h.item.phase == InterceptPhase::Request);
    // A narrow header keeps room for Forward: the switch loses its words and the queue's
    // two views go to More.
    let compact = ui::Size::of(app.pane_width(cx, Pane::Intercept)) == ui::Size::Compact;
    let (switch, switch_w) = master(cx, s.settings.enabled, !compact);
    let modes = [cx.text("intercept.held"), cx.text("intercept.handled")];
    let mode = ui::segmented("intercept-mode", cx.text("intercept.queue_view"), modes)
        .chrome()
        .selected(Some(usize::from(s.tab == Tab::History)))
        .on_select(|s: &mut App, a, i| {
            set_tab(s, a, if i == 1 { Tab::History } else { Tab::Queue });
        })
        .build(cx);
    let panel = rules::panel(app, cx);
    let rules_on = panel.is_some();
    let rules = ui::chrome_button(
        RULES_KEY,
        cx.text("intercept.rules.title"),
        Builtin::Sliders,
    )
    .selected(rules_on)
    .expanded(rules_on)
    .on_press(move |s: &mut App, _| set_rules_open(s, !rules_on))
    .build(cx)
    .shrink(0.0)
    .children(panel);
    let mut bar = ui::header_tools("intercept-toolbar").control(switch, switch_w);
    if compact {
        for (i, label) in modes.into_iter().enumerate() {
            let tab = if i == 1 { Tab::History } else { Tab::Queue };
            bar = bar.more(
                MenuOption::new(label)
                    .checked(s.tab == tab)
                    .on_press(move |s: &mut App, a| set_tab(s, a, tab)),
            );
        }
        bar = bar.more(MenuOption::separator());
    } else {
        bar = bar.control(mode, segmented_w(t, &modes));
    }
    bar = bar
        .control(rules, tk.control_h)
        .tool(
            "intercept-repeater",
            cx.text("intercept.to_repeater"),
            Builtin::Send,
            !request || s.queue.busy,
            queue::shown_to_repeater,
        )
        .tool(
            "intercept-drop",
            cx.text("intercept.drop"),
            Builtin::CircleX,
            !queue_tab || none || busy,
            |s: &mut App, _| queue::drop_shown(s),
        )
        .tool(
            "intercept-forward-all",
            cx.text("intercept.forward_all"),
            Builtin::Check,
            s.held == 0 || busy,
            |s: &mut App, _| queue::forward_all(s),
        )
        .primary(
            "intercept-forward",
            cx.text("intercept.forward"),
            Some(Builtin::Play),
            !queue_tab || none || busy || queue::forward_blocked(app),
            |s: &mut App, _| queue::forward_shown(s),
        )
        .hint(
            "intercept-drop",
            cx.format(
                "intercept.drop_hint",
                &[(
                    "action",
                    &with_keys(app, "intercept-drop", cx.text("intercept.drop")),
                )],
            ),
        )
        .hint(
            "intercept-forward",
            with_keys(app, "intercept-forward", cx.text("intercept.forward")),
        )
        .more(
            MenuOption::new(cx.text("intercept.forward_hold"))
                .disabled(!queue_tab || !request || busy || queue::forward_blocked(app))
                .on_press(|s: &mut App, _| queue::forward_hold(s)),
        )
        .more(
            MenuOption::new(cx.text("intercept.drop_all"))
                .danger(true)
                .disabled(s.held == 0 || busy)
                .on_press(|s: &mut App, _| queue::drop_all(s)),
        )
        .more(MenuOption::separator())
        .more(
            MenuOption::new(cx.text("intercept.skip_host"))
                .disabled(!queue_tab || !shown_http || busy)
                .on_press(|s: &mut App, _| queue::skip(s, QuickExclusion::Host)),
        )
        .more({
            let (label, kind) = queue::directory_skip(app);
            MenuOption::new(label)
                .disabled(!queue_tab || !shown_http || busy)
                .on_press(move |s: &mut App, _| queue::skip(s, kind))
        });
    if let Some(ext) = queue::shown_extension(app).filter(|_| queue_tab) {
        bar = bar.more(
            MenuOption::new(cx.format("intercept.skip_extension", &[("ext", &ext)]))
                .disabled(busy)
                .on_press(|s: &mut App, _| queue::skip(s, QuickExclusion::Extension)),
        );
    }
    bar.more(MenuOption::separator()).more(
        MenuOption::new(cx.text("intercept.clear_handled"))
            .disabled(s.history.is_empty())
            .on_press(|s: &mut App, _| decisions::clear(s)),
    )
}

fn body(app: &App, cx: &Cx, size: Size) -> El<App> {
    let s = &app.intercept;
    if s.tab == Tab::History {
        return decisions::view(app, cx, size);
    }
    if s.held == 0 {
        return idle(app, cx);
    }
    ui::split(
        "intercept-split",
        cx.text("intercept.split"),
        &s.split,
        (
            app.pane_width(cx, Pane::Intercept),
            app.body_box(cx, Pane::Intercept).1,
        ),
    )
    .axis(ui::Axis::Vertical)
    .build(
        cx,
        ui::part("intercept-held")
            .title(cx.text("intercept.held"))
            .body([queue::table(app, cx, size)])
            .build(cx.theme()),
        queue::editor(app, cx),
        |s| &mut s.intercept.split,
    )
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let width = app.pane_width(cx, Pane::Intercept);
    let size = Size::of(width);
    col().key("intercept-pane").w_full().h_full().child(
        col()
            .key(match app.intercept.tab {
                Tab::Queue => "intercept-body-queue",
                Tab::History => "intercept-body-history",
            })
            .role(Role::Region)
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(body(app, cx, size)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_and_times_read_as_react_shows_them() {
        assert_eq!(
            traffic_url("shop.example:443", "/a?b"),
            "shop.example:443/a?b"
        );
        assert_eq!(traffic_url("shop.example:80", "x"), "shop.example:80/x");
        assert_eq!(traffic_url("h:80", "http://h/p"), "http://h/p");
    }

    #[test]
    #[allow(clippy::unwrap_used, clippy::expect_used)]
    fn the_rules_panel_hangs_from_its_button_and_stays_in_the_window() {
        let temp = tempfile::tempdir().unwrap();
        let dir =
            crate::backend::workspace_catalog::create_workspace_dir(&temp.path().join("w"), "W")
                .unwrap();
        let mut rt = weft::Runtime::new(
            App::new(&dir, true),
            crate::view,
            (1280.0, 800.0),
            1.0,
            false,
        );
        crate::setup(&mut rt, true);
        let mut opts = weft::script::Options::new("intercept-rules-panel", temp.path());
        opts.pictures = false;
        // The page the layout lint calls `rule-edit`: a saved rule being edited, which makes the
        // form taller than the window.
        let setup = "size 1280 800\nkey 2 cmd\ntick 100\nsettle\n\
             press intercept-start-proxy\ntick 300\nsettle\n\
             press intercept-rules-open\ntick 100\nsettle\n\
             focus intercept-rule-host:input\ntype api.example\n\
             press intercept-rule-submit\ntick 200\nsettle\n\
             press intercept-rule-2-edit\ntick 100\nsettle";
        weft::script::run(&mut rt, setup, &opts).unwrap();
        for (w, h) in [(1280.0_f32, 800.0_f32), (900.0, 600.0)] {
            weft::script::run(&mut rt, &format!("key Escape\nsize {w} {h}\ntick 100\nsettle\npress intercept-rules-open\ntick 100\nsettle"), &opts).unwrap();
            let panel = rt.rect_of("intercept-rules-panel").expect("the panel");
            let button = rt.rect_of("intercept-rules-open").expect("the button");
            assert!(
                (panel.x + panel.w - (button.x + button.w)).abs() <= 8.0,
                "right edges: panel {panel:?}, button {button:?} at {w}x{h}"
            );
            assert!(
                panel.y >= button.y + button.h && panel.y + panel.h <= h - 16.0,
                "panel {panel:?} is not between its button and the window's bottom at {w}x{h}"
            );
        }
    }
}
