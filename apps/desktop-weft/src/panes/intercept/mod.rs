//! Intercept, as `apps/desktop/src/components/traffic/InterceptPane.tsx` lays it out: a header
//! with the sub-tabs (Queue, Rules, History, Rewrite, WebSockets, Luau hooks) at the left and
//! the master switch, the Requests and Responses toggles and "In scope only" at the right; the
//! body shows the chosen sub-tab.
//!
//! The intercept state is read the way `apps/desktop/src/lib/interceptQueue.ts` reads the
//! queue: one read in flight, at most one queued behind it, and a read started before a forward
//! or drop is ignored.

mod decisions;
mod frames;
mod hooks;
mod host;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod live;
mod queue;
mod rewrite;
mod rules;

use penta_core::{EventKind, WorkspaceEvent};
use penta_proxy::{InterceptController, InterceptDecision, InterceptPhase, InterceptRule};
use weft::kit::{CodeEditor, MenuOption, Switch, Tone};
use weft::{Act, Align, Cx, El, Family, Role, Theme, col, row};

use crate::App;
use crate::panes::Pane;
use crate::ui::{self, Item, Size, Tokens, grid, space, text as role, text_w};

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

/// The sub-tabs, in React's order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Tab {
    #[default]
    Queue,
    Rules,
    History,
    Rewrite,
    WebSockets,
    Hooks,
}

impl Tab {
    const ALL: [Tab; 6] = [
        Tab::Queue,
        Tab::Rules,
        Tab::History,
        Tab::Rewrite,
        Tab::WebSockets,
        Tab::Hooks,
    ];

    fn id(self) -> &'static str {
        match self {
            Tab::Queue => "queue",
            Tab::Rules => "rules",
            Tab::History => "history",
            Tab::Rewrite => "rewrite",
            Tab::WebSockets => "ws",
            Tab::Hooks => "luau",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Tab::Queue => "Queue",
            Tab::Rules => "Rules",
            Tab::History => "History",
            Tab::Rewrite => "Rewrite",
            Tab::WebSockets => "WebSockets",
            Tab::Hooks => "Luau hooks",
        }
    }
}

#[derive(Default)]
pub struct State {
    /// Messages the proxy holds; the top bar shows the count. Always `queue.items.len()`.
    pub held: usize,
    pub settings: Settings,
    pub tab: Tab,
    queue: queue::State,
    /// The ordered intercept rules (`intercept-rules.json`).
    rules: Vec<InterceptRule>,
    /// Resolved messages, newest first, for this proxy session.
    history: Vec<InterceptDecision>,
    /// `queue_full_forwarded` as last seen: a rise is toasted once.
    queue_full_seen: u64,
    rule_form: rules::Form,
    rewrite: rewrite::State,
    frames: frames::State,
    hooks: hooks::State,
    /// The sub-tab menu of a compact pane is open.
    tabs_open: bool,
    reading: bool,
    again: bool,
    /// Bumped by every resolve: a read that started before it is dropped.
    generation: u64,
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
                s.held = s.queue.items.len();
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

pub fn opened(app: &mut App, act: &mut Act) {
    refresh(app);
    rewrite::load(app);
    frames::load(app);
    if app.intercept.tab == Tab::Queue {
        act.focus("intercept-queue");
    }
}

/// Bus events: a message was held or resolved, a frame was captured.
pub fn on_event(app: &mut App, _act: &mut Act, ev: &WorkspaceEvent) {
    match ev.kind {
        EventKind::TrafficInterceptPaused | EventKind::TrafficInterceptResolved => refresh(app),
        EventKind::WebSocketFrameCaptured => frames::load(app),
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

fn set_tab(app: &mut App, act: &mut Act, tab: Tab) {
    app.intercept.tab = tab;
    match tab {
        Tab::Queue => act.focus("intercept-queue"),
        Tab::Rewrite => rewrite::load(app),
        Tab::WebSockets => frames::load(app),
        Tab::Hooks => hooks::load(app),
        Tab::Rules | Tab::History => refresh(app),
    }
}

/// The count beside a sub-tab's name; `None` hides it (React hides zero).
fn count(app: &App, tab: Tab) -> Option<usize> {
    let s = &app.intercept;
    let n = match tab {
        Tab::Queue => s.held,
        Tab::Rules => s.rules.len(),
        Tab::History => s.history.len(),
        Tab::Rewrite => s.rewrite.rules.len(),
        Tab::WebSockets => s.frames.ws.len(),
        Tab::Hooks => 0,
    };
    (n > 0).then_some(n)
}

/// How wide the sub-tabs are drawn, for the header's fold.
fn tabs_w(app: &App, t: &Theme) -> f32 {
    let size = Tokens::of(t).text.label.size;
    let segments: f32 = Tab::ALL
        .iter()
        .map(|&tab| {
            let n = count(app, tab).map_or(0.0, |n| space::XS + text_w(size, &n.to_string()));
            text_w(size, tab.label()) + 2.0 * space::MD + n
        })
        .sum();
    segments + space::XXS * (Tab::ALL.len() + 1) as f32
}

/// The sub-tabs: hugging segments on a sunken track (React's `.wb-seg`); a menu in a compact
/// pane.
fn tabs(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let c = &t.colors;
    if size == Size::Compact {
        let at = Tab::ALL.iter().position(|&x| x == app.intercept.tab);
        let words = Tab::ALL.iter().map(|&tab| match count(app, tab) {
            Some(n) => format!("{} {n}", tab.label()),
            None => tab.label().to_string(),
        });
        return ui::segmented("intercept-tabs", "Intercept view", words)
            .selected(at)
            .on_select(|s: &mut App, a, i| {
                s.intercept.tabs_open = false;
                if let Some(&tab) = Tab::ALL.get(i) {
                    set_tab(s, a, tab);
                }
            })
            .fold(size, app.intercept.tabs_open, |s: &mut App, open| {
                s.intercept.tabs_open = open;
            })
            .build(cx);
    }
    let mut track = row()
        .key("intercept-tabs")
        .role(Role::TabList)
        .label("Intercept view")
        .h(tk.control_h)
        .shrink(0.0)
        .pad(space::XXS)
        .gap(space::XXS)
        .radius(tk.radius.control)
        .fill(c.sunken);
    for tab in Tab::ALL {
        let on = app.intercept.tab == tab;
        let mut seg = row()
            .key(format!("intercept-tab-{}", tab.id()))
            .role(Role::Tab)
            .label(tab.label())
            .selected(on)
            .h_full()
            .pad_xy(space::MD, 0.0)
            .gap(space::XS)
            .align(Align::Center)
            .radius(tk.radius.control - space::XXS)
            .focusable()
            .focus_ring(c.focus_ring)
            .on_press_with(move |s: &mut App, a| set_tab(s, a, tab))
            .child(role::label(t, tab.label()).color(if on {
                c.text_strong
            } else {
                c.text_muted
            }));
        if let Some(n) = count(app, tab) {
            seg = seg.child(
                role::data_muted(t, n.to_string()).key(format!("intercept-tab-{}-count", tab.id())),
            );
        }
        seg = if on {
            seg.fill(c.raised)
        } else {
            seg.hover_fill(ui::color::hover(t))
        };
        track = track.child(seg);
    }
    track
}

/// How wide a button of `label` is drawn (`icon`: with a glyph before it), on the side of
/// too wide, for a toolbar's fold.
fn control_w(t: &Theme, label: &str, icon: bool) -> f32 {
    let tk = Tokens::of(t);
    let glyph = if icon { tk.icon + space::SM } else { 0.0 };
    text_w(tk.text.body.size, label) + 2.0 * space::MD + glyph
}

/// How wide a switch of the kit's size is, for the header's fold.
fn switch_w(tk: &Tokens) -> f32 {
    tk.control_h + space::XS
}

/// A switch with its words beside it (`.icp-master`): bright when on.
fn master(
    cx: &Cx,
    key: &str,
    label: &str,
    words: &str,
    on: bool,
    change: impl Fn(&mut App, bool) + 'static,
) -> (El<App>, f32) {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let el = row()
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            Switch::new(key.to_string(), label.to_string())
                .on(on)
                .hide_label()
                .on_change(move |s: &mut App, _, on| change(s, on))
                .build(cx),
        )
        .child(
            role::label(t, words.to_string())
                .key(format!("{key}-label"))
                .color(if on {
                    t.colors.text_strong
                } else {
                    t.colors.text_muted
                }),
        );
    (
        el,
        switch_w(&tk) + tk.gap + text_w(tk.text.label.size, words),
    )
}

fn set_phase(app: &mut App, phase: InterceptPhase, on: bool) {
    match phase {
        InterceptPhase::Request => app.intercept.settings.requests = on,
        InterceptPhase::Response => app.intercept.settings.responses = on,
    }
    control(app, move |c| c.set_phase_enabled(phase, on));
}

/// Requests or Responses (`.icp-phases`): a chip, on as the selection; "More" when narrow.
fn phase_item(cx: &Cx, key: &str, label: &str, on: bool, phase: InterceptPhase) -> Item {
    let chip = ui::chip_toggle(cx, key, label, on)
        .on_change(move |s: &mut App, _, next| set_phase(s, phase, next))
        .build(cx)
        .checked(on);
    let priority = match phase {
        InterceptPhase::Request => 3,
        InterceptPhase::Response => 2,
    };
    Item::new(chip, control_w(cx.theme(), label, false)).fold(
        priority,
        MenuOption::new(label)
            .checked(on)
            .on_press(move |s: &mut App, _| set_phase(s, phase, !on)),
    )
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

/// The header: the sub-tabs at the start; the master switch, the phase chips and "In scope
/// only" at the end, the last two leaving for "More" first when the pane is narrow.
fn header(app: &App, cx: &Cx, size: Size, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = app.intercept.settings;
    // The tabs fold into a menu in a compact pane, and wherever they, the master switch and
    // "More" do not fit side by side.
    let master_w = switch_w(&tk) + tk.gap + text_w(tk.text.label.size, "Intercept off");
    let room = width - 2.0 * tk.inset - 2.0 * tk.gap - tk.control_h - master_w;
    let tabs_size = if tabs_w(app, t) > room {
        Size::Compact
    } else {
        size
    };
    let tabs_w = if tabs_size == Size::Compact {
        let shown = Tab::ALL
            .iter()
            .map(|&tab| text_w(tk.text.label.size, tab.label()))
            .fold(0.0, f32::max);
        shown + 2.0 * tk.control_h
    } else {
        tabs_w(app, t)
    };
    let enabled_words = if st.enabled {
        "Intercept on"
    } else {
        "Intercept off"
    };
    let (on, on_w) = master(
        cx,
        "intercept-enabled",
        "Intercept",
        enabled_words,
        st.enabled,
        set_enabled,
    );
    let (scope, scope_w) = master(
        cx,
        "intercept-in-scope",
        "In scope only",
        "In scope only",
        st.in_scope_only,
        set_in_scope_only,
    );
    let in_scope = st.in_scope_only;
    ui::toolbar("intercept-toolbar", width)
        .start(Item::new(tabs(app, cx, tabs_size), tabs_w))
        .end(Item::new(on, on_w))
        .end(phase_item(
            cx,
            "intercept-requests",
            "Requests",
            st.requests,
            InterceptPhase::Request,
        ))
        .end(phase_item(
            cx,
            "intercept-responses",
            "Responses",
            st.responses,
            InterceptPhase::Response,
        ))
        .end(
            Item::new(scope, scope_w).fold(
                1,
                MenuOption::new("In scope only")
                    .checked(in_scope)
                    .on_press(move |s: &mut App, _| set_in_scope_only(s, !in_scope)),
            ),
        )
        .build(app, cx)
}

/// An empty region (`.wb-empty`): what belongs here and how it fills.
fn empty(key: &str, title: &str, words: &str, cx: &Cx) -> El<App> {
    ui::empty_state(cx, key, title, Some(words), None)
        .role(Role::Status)
        .label(title.to_string())
}

/// A muted hint line (`.pro-row-hint`): one line, its words in a tooltip when cut.
fn hint(key: &str, words: impl Into<String>, cx: &Cx) -> El<App> {
    let words = words.into();
    role::label(cx.theme(), words.clone())
        .key(key.to_string())
        .tooltip(words)
        .w(0.0)
        .grow(1.0)
}

/// The bar over a region: `start` (a hint, a count) taking the room, `end` controls after it,
/// one control high, on the inset.
fn bar(key: &str, cx: &Cx, start: El<App>, end: impl IntoIterator<Item = El<App>>) -> El<App> {
    let tk = Tokens::of(cx.theme());
    row()
        .key(key.to_string())
        .w_full()
        .h(tk.control_h + 2.0 * space::SM)
        .shrink(0.0)
        .pad_xy(tk.inset, 0.0)
        .gap(tk.gap)
        .align(Align::Center)
        .child(start)
        .children(end.into_iter().map(|e| e.shrink(0.0)))
}

/// A column's width: fixed, or a share of what the fixed ones leave.
#[derive(Clone, Copy, Debug, PartialEq)]
enum W {
    Px(f32),
    Share(f32),
}

/// The width of a column whose widest words are `widest`, on `ink`'s metrics.
fn fit(ink: &grid::Ink, column: usize, widest: &str) -> W {
    let before = if column == 0 { ink.inset } else { ink.pad };
    W::Px(ui::data_w(ink.size, widest) + before + ink.pad + space::XS)
}

fn sized(el: El<App>, w: W) -> El<App> {
    match w {
        W::Px(px) => el.w(px).shrink(0.0),
        W::Share(share) => el.w(0.0).grow(share).min_w(0.0),
    }
}

fn px(w: W) -> f32 {
    match w {
        W::Px(px) => px,
        W::Share(_) => 0.0,
    }
}

/// A table's head: label cells on the grid's metrics, the hairline under it.
fn table_head(key: &str, cx: &Cx, ink: &grid::Ink, cols: &[(&str, W)]) -> El<App> {
    col()
        .key(key.to_string())
        .w_full()
        .shrink(0.0)
        .child(
            row().w_full().h(ink.row_h).align(Align::Center).children(
                cols.iter().enumerate().map(|(i, (label, w))| {
                    sized(grid::header_cell(ink, i, px(*w), label, false), *w)
                }),
            ),
        )
        .child(ui::divider(cx.theme()))
}

/// A body cell holding `inner`.
fn cell(ink: &grid::Ink, column: usize, w: W, inner: El<App>) -> El<App> {
    sized(grid::cell(ink, column, px(w), Some(inner)), w)
}

/// A table row with the one selection style and the hairline under it.
fn table_row(
    key: impl Into<String>,
    ink: &grid::Ink,
    selected: bool,
    cells: impl IntoIterator<Item = El<App>>,
) -> El<App> {
    grid::row_of(ink, selected, None, 0.0, cells).key(key.into())
}

/// Words in a cell: sans, one line, cut with "…" under a tooltip.
fn words(ink: &grid::Ink, s: impl Into<String>, color: weft::Color) -> El<App> {
    let s = s.into();
    grid::data(ink, s.clone(), color)
        .family(Family::Text)
        .tooltip(s)
}

/// Data in a cell: mono, one line, cut with "…" under a tooltip.
fn data(ink: &grid::Ink, s: impl Into<String>, color: weft::Color) -> El<App> {
    let s = s.into();
    grid::data(ink, s.clone(), color).tooltip(s)
}

/// A raw message or a script as React's `CodeEditor` shows it: `lang` colouring, line numbers
/// and a Copy button; read-only until it is given an `on_change`. Place it with [`ui::code_editor`].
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

/// `scheme://host:port`-style URL of a host and path, as `buildTrafficUrl` makes it when no
/// scheme is known: port 443 means https.
fn traffic_url(host: &str, path: &str) -> String {
    let path = path.replace(['\r', '\n'], "");
    if path.starts_with("http://") || path.starts_with("https://") {
        return path;
    }
    let host = host.trim();
    let scheme = if host.ends_with(":443") {
        "https"
    } else {
        "http"
    };
    let slash = if !path.is_empty() && !path.starts_with('/') {
        "/"
    } else {
        ""
    };
    format!("{scheme}://{host}{slash}{path}")
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let width = app.pane_width(cx, Pane::Intercept);
    let size = Size::of(width);
    let body = match app.intercept.tab {
        Tab::Queue => queue::view(app, cx, size),
        Tab::Rules => rules::view(app, cx, size),
        Tab::History => decisions::view(app, cx, size),
        Tab::Rewrite => rewrite::view(app, cx, size),
        Tab::WebSockets => frames::view(app, cx, size),
        Tab::Hooks => hooks::view(app, cx),
    };
    let mut pane = col()
        .key("intercept-pane")
        .w_full()
        .h_full()
        .child(header(app, cx, size, width))
        .child(ui::divider(t))
        .child(
            col()
                .key(format!("intercept-body-{}", app.intercept.tab.id()))
                .w_full()
                .grow(1.0)
                .h(0.0)
                .child(body),
        );
    if app.intercept.tab == Tab::Rewrite {
        pane = pane.children(rewrite::dialog(app, cx, size));
    }
    pane
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_and_times_read_as_react_shows_them() {
        assert_eq!(
            traffic_url("shop.example:443", "/a?b"),
            "https://shop.example:443/a?b"
        );
        assert_eq!(
            traffic_url("shop.example:80", "x"),
            "http://shop.example:80/x"
        );
        assert_eq!(traffic_url("h:80", "http://h/p"), "http://h/p");
        assert_eq!(clock(((13 * 60 + 5) * 60 + 9) * 1000 + 999), "13:05:09");
    }
}
