//! Intercept: one action bar (the Intercept switch, Forward, Drop, Forward all, the shown
//! message's target, Held or Handled, Rules, More), the queue of held HTTP messages and
//! WebSocket frames under it, and the shown message's editor below, the table and the editor
//! split by a divider that drags. What the proxy holds and the intercept rules are in the Rules
//! dialog; the decisions of this proxy session are the Handled mode of the table.
//!
//! At most one queue read is in flight with one queued behind it, and a read started before a
//! forward or drop is ignored.

mod decisions;
mod host;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod live;
pub(crate) mod queue;
mod rules;
pub(crate) mod table;
mod ws;

use penta_core::{EventKind, WorkspaceEvent};
use penta_proxy::{
    InterceptController, InterceptDecision, InterceptPhase, InterceptRule, QuickExclusion,
};
use weft::kit::{CodeEditor, ContextMenuModel, MenuOption, Switch, Tone};
use weft::{Act, Align, Builtin, Cx, El, Role, col, row};

use crate::App;
use crate::panes::Pane;
use crate::ui::{self, Item, Kind, Size, Tokens, text as role, text_w};
use table::{control_w, empty, segmented_w};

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
    /// The Rules dialog is open.
    rules_open: bool,
    /// The editor shows the selected frame rather than the selected HTTP message.
    ws_focus: bool,
    /// The editor's view of a held HTTP message.
    view: queue::View,
    /// The view menu of a compact pane is open.
    view_open: bool,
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
            view: queue::View::default(),
            view_open: false,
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
                        format!(
                            "Intercept queue full: {} message(s) passed without holding. Forward or drop held messages to make room.",
                            full - seen
                        ),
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
                app.toast(
                    Tone::Danger,
                    "Start the MITM proxy first before enabling intercept.",
                );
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

fn open_rules(app: &mut App) {
    app.intercept.rules_open = true;
    refresh(app);
    ws::refresh(app);
}

/// How wide a switch of the kit's size is, for the bar's fold.
fn switch_w(tk: &Tokens) -> f32 {
    tk.control_h + ui::space::XS
}

/// The Intercept switch with its words beside it: bright when on.
fn master(cx: &Cx, on: bool) -> (El<App>, f32) {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let words = if on { "Intercept on" } else { "Intercept off" };
    let el = row()
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            Switch::new("intercept-enabled", "Intercept")
                .on(on)
                .hide_label()
                .on_change(|s: &mut App, _, on| set_enabled(s, on))
                .build(cx),
        )
        .child(
            role::label(t, words)
                .key("intercept-enabled-label")
                .color(if on {
                    t.colors.text_strong
                } else {
                    t.colors.text_muted
                }),
        );
    let w = switch_w(&tk) + tk.gap + text_w(tk.text.label.size, "Intercept off");
    (el, w)
}

/// The action bar: the switch, Forward, Drop and Forward all at the start, the shown message's
/// target taking what is left, then Held or Handled, Rules and More at the end.
fn action_bar(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.intercept;
    let busy = s.queue.busy || s.ws.busy;
    let none = queue::shown(s).is_none();
    let queue_tab = s.tab == Tab::Queue;
    let shown_http = matches!(queue::shown(s), Some(queue::Entry::Http(_)));
    let (switch, switch_w) = master(cx, s.settings.enabled);
    let forward = ui::button(cx, "intercept-forward", "Forward", Kind::Primary)
        .icon(Builtin::Play)
        .disabled(!queue_tab || none || busy || queue::forward_blocked(app))
        .on_press(|s: &mut App, _| queue::forward_shown(s))
        .build(cx)
        .tooltip("Forward (⌘⇧F), with your edits");
    let drop = ui::button(cx, "intercept-drop", "Drop", Kind::Danger)
        .icon(Builtin::CircleX)
        .disabled(!queue_tab || none || busy)
        .on_press(|s: &mut App, _| queue::drop_shown(s))
        .build(cx)
        .tooltip("Drop (⌘⇧X): the client gets a 502 page from Penta Intercept");
    let forward_all = ui::button(cx, "intercept-forward-all", "Forward all", Kind::Ghost)
        .disabled(s.held == 0 || busy)
        .on_press(|s: &mut App, _| queue::forward_all(s))
        .build(cx);
    let modes = ["Held", "Handled"];
    let mode = ui::segmented("intercept-mode", "Queue view", modes)
        .selected(Some(usize::from(s.tab == Tab::History)))
        .on_select(|s: &mut App, a, i| {
            set_tab(s, a, if i == 1 { Tab::History } else { Tab::Queue });
        })
        .build(cx);
    let rules = ui::button(cx, "intercept-rules-open", "Rules", Kind::Quiet)
        .icon(Builtin::Sliders)
        .on_press(|s: &mut App, _| open_rules(s))
        .build(cx)
        .tooltip("What Intercept holds, and the rules that choose");

    let fixed = [
        switch_w,
        control_w(t, "Forward", true),
        control_w(t, "Drop", true),
        control_w(t, "Forward all", false),
        segmented_w(t, &modes),
        control_w(t, "Rules", true),
        tk.control_h,
    ];
    let used: f32 = fixed.iter().sum::<f32>() + tk.gap * (fixed.len() + 1) as f32;
    let room = width - 2.0 * tk.inset - used;

    let mut bar = ui::toolbar("intercept-toolbar", width)
        .start(Item::new(switch, switch_w))
        .start(Item::new(forward, fixed[1]))
        .start(Item::new(drop, fixed[2]))
        .start(
            Item::new(forward_all, fixed[3]).fold(
                3,
                MenuOption::new("Forward all")
                    .disabled(s.held == 0 || busy)
                    .on_press(|s: &mut App, _| queue::forward_all(s)),
            ),
        );
    if let Some(words) = queue::target_words(app).filter(|_| queue_tab && room > tk.control_h * 3.0)
    {
        let target = role::data_muted(t, words.clone())
            .key("intercept-target")
            .tooltip(words)
            .max_lines(1)
            .w(room);
        bar = bar.start(Item::new(target, room));
    }
    let tab = s.tab;
    bar = bar
        .end(
            Item::new(mode, fixed[4]).fold(
                2,
                MenuOption::new(if tab == Tab::Queue {
                    "Show handled"
                } else {
                    "Show held"
                })
                .on_press(move |s: &mut App, a| {
                    set_tab(
                        s,
                        a,
                        if tab == Tab::Queue {
                            Tab::History
                        } else {
                            Tab::Queue
                        },
                    );
                }),
            ),
        )
        .end(Item::new(rules, fixed[5]).fold(
            1,
            MenuOption::new("Rules").on_press(|s: &mut App, _| open_rules(s)),
        ));
    let request = shown_http
        && s.queue
            .selected_held()
            .is_some_and(|h| h.item.phase == InterceptPhase::Request);
    bar = bar
        .more(
            MenuOption::new("Forward and hold response")
                .disabled(!queue_tab || !request || busy || queue::forward_blocked(app))
                .on_press(|s: &mut App, _| queue::forward_hold(s)),
        )
        .more(
            MenuOption::new("Drop all")
                .danger(true)
                .disabled(s.held == 0 || busy)
                .on_press(|s: &mut App, _| queue::drop_all(s)),
        )
        .more(MenuOption::separator())
        .more(
            MenuOption::new("Skip this host")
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
            MenuOption::new(format!("Skip .{ext}"))
                .disabled(busy)
                .on_press(|s: &mut App, _| queue::skip(s, QuickExclusion::Extension)),
        );
    }
    bar.more(MenuOption::separator())
        .more(
            MenuOption::new("Clear handled")
                .disabled(s.history.is_empty())
                .on_press(|s: &mut App, _| decisions::clear(s)),
        )
        .build(app, cx)
}

/// The queue with nothing held: why, and the one action that fills it.
fn idle(app: &App, cx: &Cx) -> El<App> {
    if app.proxy_addr.is_none() {
        let start = ui::button(cx, "intercept-start-proxy", "Start proxy", Kind::Primary)
            .disabled(app.proxy_busy)
            .on_press(|s: &mut App, _| s.toggle_proxy())
            .build(cx);
        return empty(
            "intercept-empty",
            "The proxy is not running",
            "Start it, then turn Intercept on to hold requests here.",
            cx,
            Some(start),
        );
    }
    if app.intercept.settings.enabled {
        return empty(
            "intercept-empty",
            "Waiting for matching messages",
            "Requests, responses and WebSocket frames that match your rules stack here, oldest first, until you forward or drop them.",
            cx,
            None,
        );
    }
    let turn_on = Switch::new("intercept-empty-enable", "Turn Intercept on")
        .on(false)
        .on_change(|s: &mut App, _, on| set_enabled(s, on))
        .build(cx);
    empty(
        "intercept-empty",
        "Intercept is off",
        "Turn it on to hold requests. Rules chooses what it holds.",
        cx,
        Some(turn_on),
    )
}

/// A raw message as React's `CodeEditor` shows it: `lang` colouring, line numbers and a Copy
/// button; read-only until it is given an `on_change`. Place it with [`ui::code_editor`].
fn code(key: &str, label: String, source: &str, lang: &str) -> CodeEditor<App> {
    CodeEditor::new(key.to_string(), label, source)
        .language(lang)
        .read_only(true)
}

/// `HH:MM:SS` (UTC) of a Unix-millisecond time.
fn clock(ms: u64) -> String {
    let secs = ms / 1000;
    format!(
        "{:02}:{:02}:{:02}",
        secs / 3600 % 24,
        secs / 60 % 60,
        secs % 60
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

/// The island header's actions: Send to Repeater for the shown request.
pub fn header_actions(app: &App, cx: &Cx) -> Vec<El<App>> {
    let request = matches!(queue::shown(&app.intercept), Some(queue::Entry::Http(_)))
        && app
            .intercept
            .queue
            .selected_held()
            .is_some_and(|h| h.item.phase == InterceptPhase::Request);
    vec![
        ui::chrome_button("intercept-repeater", "Send to Repeater", Builtin::Send)
            .disabled(!request || app.intercept.queue.busy)
            .on_press(queue::shown_to_repeater)
            .build(cx)
            .tooltip("Send to Repeater, with your edits"),
    ]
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
        "Resize queue and editor",
        &s.split,
        (
            app.pane_width(cx, Pane::Intercept),
            app.below_toolbar(cx, Pane::Intercept),
        ),
    )
    .axis(ui::Axis::Vertical)
    .build(
        cx,
        queue::table(app, cx, size),
        queue::editor(app, cx, size),
        |s| &mut s.intercept.split,
    )
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let width = app.pane_width(cx, Pane::Intercept);
    let size = Size::of(width);
    col()
        .key("intercept-pane")
        .w_full()
        .h_full()
        .child(action_bar(app, cx, width))
        .child(ui::divider(t))
        .child(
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
        .children(rules::dialog(app, cx))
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
        assert_eq!(clock(((13 * 60 + 5) * 60 + 9) * 1000 + 999), "13:05:09");
    }
}
