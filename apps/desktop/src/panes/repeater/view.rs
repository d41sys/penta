//! The Repeater body: the request tabs (the pane's documents), one row for the target and the
//! send controls, then the request and response side by side in a resizable split (one over
//! the other in a narrow pane). New tab and From cURL are the island header's actions.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use penta_proxy::race::LastByteRaceReport;
use penta_proxy::replay::{HttpVersion, RedirectMode, RedirectStop};
use weft::kit::{Banner, ContextMenu, Dialog, MenuOption, Tone};
use weft::{
    Align, Builtin, Color, ContextEvent, Cx, El, Family, Shortcuts, col, el, memo, rich, row, text,
    wrap_row,
};

use super::groups::{self, TabGroup};
use super::message::{Run, hex_lines, message_bytes, parse_http, pretty_lines, raw_lines};
use super::wire::{content_length_mismatch, method_of};
use super::{
    Busy, Hop, Open, RACE_MAX, RACE_MIN, Restored, SAVE_DELAY, SNIPPETS, Sent, Tab, add_cookie,
    cancel, close_others, close_race, close_tab, commit_rename, copy_code, curl, duplicate_tab,
    flush, import_curl, move_tab, probe, race, race_count, refresh_session, run_macro, save_macro,
    select_tab, send, set_redirect, set_target, set_text, show_hop, show_send, start_rename, step,
    toggle_auto_length, toggle_http2, toggle_redirect_cookies, toggle_reuse_connection,
    toggle_unpack,
};
use crate::App;
use crate::http_text::response_text;
use crate::panes::Pane;
use crate::panes::message::{self, MenuKind, Message};
use crate::theme::{Syntax, status_color, syntax_color};
use crate::ui::{self, FadeScroll, Item, Kind, Size, Tokens, space};
use penta_proxy::group_send::GroupSendMode;

const HTTP2_TITLE: &str = "Send over HTTP/2. Over HTTPS the server picks the protocol via ALPN, so it may fall back to HTTP/1.1; plain http uses HTTP/2 prior knowledge. Not used for plain http through an HTTP upstream proxy, or with Auto Content-Length off (exact bytes go over HTTP/1).";
const AUTO_LENGTH_TITLE: &str = "On: Content-Length follows the body as you edit, and framing headers are recomputed on send. Off: the request is sent byte for byte as typed (request line, header case and order, duplicate or conflicting Content-Length and Transfer-Encoding), with CRLF line breaks.";
const EMPTY_TEXT: &str = "Press Send (⌘↵) to see the response here.";
const REDIRECTS: [(RedirectMode, &str); 4] = [
    (RedirectMode::Never, "Never"),
    (RedirectMode::SameHost, "On-site only"),
    (RedirectMode::InScope, "In-scope only"),
    (RedirectMode::Always, "Always"),
];
const COOKIES_TITLE: &str = "Send the cookies a redirect response sets on to the next request, while the redirect stays on the same origin (scheme, host and port). Secure cookies go only to https.";
const REDIRECT_NOTE: &str = "Credentials stay with their origin: a redirect to another scheme, host or port takes only Accept, Content-Type, User-Agent and similar headers, never Authorization, cookies or custom headers.";
const REUSE_TITLE: &str = "Send on the connection this tab's last send left open, when the server kept it and the target, TLS and proxy are the same. Off: every send opens a new connection. HTTP/2 and exact-bytes sends always use a new one. On a reused connection a response is matched to its request by order, so an extra response the server sends unasked would show as the next one.";
const UNPACK_TITLE: &str = "Show gzip, deflate, Brotli and zstd response bodies unpacked. Off: the body as it came over the wire (Hex shows it either way).";
/// A group's send modes, in its menu's order.
const GROUP_SENDS: [(GroupSendMode, &str); 3] = [
    (
        GroupSendMode::SingleConnection,
        "In sequence, one connection",
    ),
    (
        GroupSendMode::SeparateConnections,
        "In sequence, separate connections",
    ),
    (GroupSendMode::Parallel, "In parallel"),
];
/// The settings popover's width.
const SETTINGS_W: f32 = 320.0;
/// A target field never narrower than this before the toolbar folds the history.
const TARGET_MIN_W: f32 = 200.0;
const SETTINGS_KEY: &str = "repeater-settings";
const RESPONSE_VIEWS: [&str; 4] = ["Pretty", "Headers", "Raw", "Hex"];

fn version_text(v: Option<HttpVersion>) -> &'static str {
    match v {
        Some(HttpVersion::Http2) => "HTTP/2",
        _ => "HTTP/1.1",
    }
}

fn status_tone(code: u16) -> Tone {
    match code {
        500.. => Tone::Danger,
        400..=499 => Tone::Warning,
        300..=399 => Tone::Neutral,
        _ => Tone::Success,
    }
}

/// `HH:MM:SS` (UTC) of a millisecond timestamp.
fn clock(ms: i64) -> String {
    let secs = ms.div_euclid(1000).rem_euclid(86_400);
    format!("{:02}:{:02}:{:02}", secs / 3600, secs / 60 % 60, secs % 60)
}

/// A send in the history select (`formatRepeaterHistoryEntry`).
fn history_label(n: usize, sent: &Sent) -> String {
    let outcome = match sent.hops.last() {
        Some(hop) => format!("HTTP {}", hop.status),
        None => "failed".to_string(),
    };
    format!("#{n} {outcome} at {}", clock(sent.sent_at_ms))
}

/// The note under the response header about where the chain stopped.
fn chain_note(sent: &Sent) -> Option<String> {
    match sent.stop {
        RedirectStop::Failed if !sent.hops.is_empty() => Some(format!(
            "Next redirect failed: {}",
            sent.error.as_deref().unwrap_or("unknown error")
        )),
        RedirectStop::CrossHost => Some("Stopped: the next redirect leaves this host".into()),
        RedirectStop::OutOfScope => Some("Stopped: the next redirect is out of scope".into()),
        RedirectStop::HopLimit => Some("Stopped: redirect limit reached".into()),
        RedirectStop::InvalidLocation => {
            Some("Stopped: the Location header is not an HTTP URL".into())
        }
        _ => None,
    }
}

/// `host/path?query` of a hop's URL (`hopPath`).
fn hop_path(url: &str) -> &str {
    url.split_once("://").map_or(url, |(_, rest)| rest)
}

/// `1,234` (`toLocaleString`).
fn grouped(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// `10 requests released within 312 µs: 200×8, error×2` (`summarizeRace`).
fn race_summary(report: &LastByteRaceReport) -> String {
    let mut counts: Vec<(String, usize)> = report
        .status_histogram
        .iter()
        .map(|(code, n)| (code.to_string(), *n))
        .collect();
    counts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let failed = report
        .outcomes
        .iter()
        .filter(|o| o.status_code.is_none())
        .count();
    if failed > 0 {
        counts.push(("error".to_string(), failed));
    }
    let parts: Vec<String> = counts.iter().map(|(c, n)| format!("{c}×{n}")).collect();
    format!(
        "{} requests released within {} µs: {}",
        report.outcomes.len(),
        grouped(report.release_spread_us),
        parts.join(", ")
    )
}

/// What the response area shows. A message is built only when its memo is stale: the view
/// itself hashes just which message it is.
enum Shown {
    Empty(&'static str),
    /// The send failed before any response: its error.
    Failed(String),
    /// A response History no longer holds.
    Missing(u16, i64),
    Live(Arc<Hop>),
}

fn shown_response(tab: &Tab) -> Shown {
    let Some(sent) = tab.shown() else {
        return Shown::Empty(EMPTY_TEXT);
    };
    let Some(hop) = tab.shown_hop() else {
        return Shown::Failed(sent.error.clone().unwrap_or_else(|| "unknown error".into()));
    };
    match hop.restored {
        Restored::Pending => Shown::Empty("Reading this response back from History…"),
        Restored::Missing => Shown::Missing(hop.status, hop.traffic_id),
        Restored::Live => Shown::Live(Arc::clone(hop)),
    }
}

/// The response as text. `unpack` off shows a compressed body as it came, not decoded.
fn response_message(hop: &Hop, unpack: bool) -> String {
    let packed = !unpack && hop.headers.get("content-encoding").is_some();
    let body = if packed {
        match std::str::from_utf8(&hop.body) {
            Ok(text) => text.to_string(),
            Err(_) => format!(
                "Compressed body, {} bytes. Switch to Hex to see it, or turn on Unpack compressed responses.",
                hop.body.len()
            ),
        }
    } else if hop.body_text.is_empty() && !hop.body.is_empty() {
        format!(
            "Binary body, {} bytes. Switch to Hex to see it.",
            hop.body.len()
        )
    } else {
        hop.body_text.clone()
    };
    response_text(hop.status, version_text(hop.version), &hop.headers, &body)
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let r = &app.repeater;
    let width = app.pane_width(cx, Pane::Repeater);
    let mut pane = col()
        .key("repeater-pane")
        .w_full()
        .h_full()
        .shortcuts(Shortcuts::new().bind("mod+enter", "repeater-send", |s: &mut App, _| send(s)))
        .child(tab_strip(app, cx));
    if let Some(tab) = r.tab() {
        // Side by side, one over the other when the pane is narrow; the divider resizes.
        // Under the tab strip and the action bar.
        let tk = Tokens::of(t);
        let height = app.below_toolbar(cx, Pane::Repeater) - tk.control_h - 2.0 * space::XS;
        let split = ui::split(
            "repeater-split",
            "Resize request and response",
            &r.split,
            (width, height),
        )
        .stack(Size::of(width) == Size::Compact);
        let l = split.layout();
        let split = split.build(
            cx,
            request_side(app, tab, l.first.0, cx),
            response_side(app, tab, l.second.0, cx),
            |s| &mut s.repeater.split,
        );
        pane = pane
            .child(action_bar(app, tab, width, cx))
            .child(ui::divider(t))
            .child(col().w_full().grow(1.0).h(0.0).child(split));
    }
    if let Some(command) = &r.curl {
        pane = pane.children(curl_dialog(command, cx));
    }
    if r.pending_save {
        // Keyed by the edit count, so each edit restarts the wait.
        pane = pane.child(
            el().key(format!("repeater-save-{}", r.edit_rev))
                .on_interval(SAVE_DELAY, flush),
        );
    }
    pane
}

/// About how wide a button of `label` is (an icon adds its box): what a toolbar fits by.
fn button_w(tk: &Tokens, label: &str, icon: bool) -> f32 {
    let glyph = if icon { tk.icon + space::SM } else { 0.0 };
    ui::text_w(tk.text.body.size, label) + 2.0 * space::MD + glyph
}

/// About how wide a select of `options` is.
fn select_w<'a>(tk: &Tokens, options: impl IntoIterator<Item = &'a str>) -> f32 {
    let longest = options
        .into_iter()
        .map(|o| ui::text_w(tk.text.label.size, o))
        .fold(0.0, f32::max);
    longest + space::LG + space::XXL
}

/// About how wide segments of `labels` are.
fn segments_w(tk: &Tokens, labels: &[&str]) -> f32 {
    labels.iter().map(|l| button_w(tk, l, false)).sum::<f32>()
}

/// The request tabs: one compact strip that scrolls sideways when they do not fit.
fn tab_strip(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let r = &app.repeater;
    let many = r.tabs.len() > 1;
    let mut tabs = row()
        .role(weft::Role::TabList)
        .label("Repeater tabs")
        .h(tk.control_h)
        .shrink(0.0)
        .gap(space::XS)
        .align(Align::Center);
    let mut last_group: Option<&str> = None;
    for (at, tab) in r.tabs.iter().enumerate() {
        let group = tab
            .group
            .as_deref()
            .and_then(|g| r.groups.iter().find(|x| x.id == g));
        if let Some(g) = group
            && last_group != Some(g.id.as_str())
        {
            tabs = tabs.child(group_chip(app, g, cx));
        }
        last_group = group.map(|g| g.id.as_str());
        if group.is_some_and(|g| g.collapsed) && at != r.active {
            continue;
        }
        tabs = tabs.child(tab_pill_el(app, at, tab, many, cx));
    }
    row()
        .key("repeater-tab-strip")
        .w_full()
        .shrink(0.0)
        .h(tk.control_h + 2.0 * space::XS)
        .align(Align::Center)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .h_full()
                .pad_xy(tk.inset, 0.0)
                .align(Align::Center)
                .fade_scroll_x(cx, "repeater-tab-scroll", ui::Surface::Island)
                .child(tabs),
        )
}

fn tab_pill_el(app: &App, at: usize, tab: &Tab, many: bool, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let r = &app.repeater;
    let active = at == r.active;
    let method = method_of(&tab.text);
    let key = format!("repeater-tab-{}", tab.id);
    let gap = space::SM;
    let mut pill = row()
        .key(key.clone())
        .role(weft::Role::Tab)
        .label(tab.name.clone())
        .selected(active)
        .h(tk.control_h)
        .shrink(0.0)
        .gap(gap)
        .align(Align::Center)
        .pad_edges(weft::Edges {
            top: 0.0,
            right: if many { space::XS } else { space::MD },
            bottom: 0.0,
            left: space::MD,
        })
        .radius(tk.radius.control)
        .hover_fill(ui::color::hover(t))
        .child(ui::text::method(t, method));
    if active {
        pill = pill.fill(ui::color::selection(t));
    }
    let renaming = r
        .renaming
        .as_ref()
        .filter(|(id, _)| *id == tab.id)
        .map(|(_, name)| name.clone());
    pill = match renaming {
        Some(name) => pill.child(
            ui::field(cx, "repeater-rename", "Tab name", name)
                .on_change(|s: &mut App, _, v| {
                    if let Some((_, name)) = s.repeater.renaming.as_mut() {
                        *name = v;
                    }
                })
                .on_submit(|s: &mut App, _| commit_rename(s))
                .build(cx)
                .w(ui::text_w(tk.text.label.size, "Request name here"))
                // Leaving the field keeps the name typed, as Enter does.
                .on_focus_change(|s: &mut App, inside| {
                    if !inside {
                        commit_rename(s);
                    }
                }),
        ),
        None => pill.child(ui::text::label(t, tab.name.clone()).color(if active {
            t.colors.text_strong
        } else {
            t.colors.text_muted
        })),
    };
    if many {
        let id = tab.id.clone();
        let close_sz = tk.control_h - 2.0 * space::XS;
        pill = pill.child(
            ui::pill_close_button(
                cx,
                &format!("{key}-close"),
                &format!("Close {}", tab.name),
                close_sz,
                Builtin::Close,
            )
            .on_press(move |s: &mut App| close_tab(s, &id)),
        );
    }
    let rename_id = tab.id.clone();
    let menu_id = tab.id.clone();
    pill = pill
        .tooltip("Double-click to rename; right-click for tab actions")
        .on_press(move |s: &mut App| select_tab(s, at))
        .on_double_click_with(move |s: &mut App, act| start_rename(s, act, &rename_id))
        .on_context_menu(move |s: &mut App, ev: ContextEvent| {
            s.repeater.menu_tab = Some(menu_id.clone());
            s.repeater.tab_menu.open_at(ev.at);
        });
    if r.menu_tab.as_deref() != Some(tab.id.as_str()) {
        return pill;
    }
    let last = r.tabs.len() - 1;
    let item = |label: &str, f: fn(&mut App, &str)| {
        let id = tab.id.clone();
        MenuOption::new(label).on_press(move |s: &mut App, _| {
            s.repeater.tab_menu.close();
            f(s, &id);
        })
    };
    let rename_id = tab.id.clone();
    let busy = r.busy.is_some();
    let send_all = |label: &str, mode: GroupSendMode| {
        MenuOption::new(label)
            .disabled(busy || (mode == GroupSendMode::Parallel && r.tabs.len() > RACE_MAX))
            .on_press(move |s: &mut App, _| {
                s.repeater.tab_menu.close();
                let ids = groups::all_tabs(&s.repeater);
                groups::send_tabs(s, ids, mode);
            })
    };
    let items = vec![
        MenuOption::new("Rename").on_press(move |s: &mut App, act| {
            s.repeater.tab_menu.close();
            start_rename(s, act, &rename_id);
        }),
        item("Duplicate", duplicate_tab),
        item("Move left", |s, id| move_tab(s, id, -1)).disabled(at == 0),
        item("Move right", |s, id| move_tab(s, id, 1)).disabled(at == last),
        MenuOption::new("Add to group").submenu(group_choices(app, tab)),
        MenuOption::separator(),
        send_all(
            "Send all tabs in sequence",
            GroupSendMode::SeparateConnections,
        ),
        send_all("Send all tabs in parallel", GroupSendMode::Parallel),
        MenuOption::separator(),
        item("Close", close_tab).disabled(!many),
        item("Close tabs to the left", groups::close_left).disabled(at == 0),
        item("Close tabs to the right", groups::close_right).disabled(at == last),
        item("Close others", close_others)
            .disabled(!many)
            .danger(true),
        MenuOption::new("Close all")
            .danger(true)
            .on_press(|s: &mut App, _| {
                s.repeater.tab_menu.close();
                groups::close_all(s);
            }),
        MenuOption::new("Reopen closed tab")
            .disabled(r.closed.is_empty())
            .on_press(|s: &mut App, _| {
                s.repeater.tab_menu.close();
                groups::reopen_closed(s);
            }),
    ];
    ContextMenu::new("repeater-tab-menu", pill)
        .items(items)
        .bind(&r.tab_menu, |s: &mut App| &mut s.repeater.tab_menu)
        .build(cx)
}

/// Add to group › New group, then each other group, then Remove from group.
fn group_choices(app: &App, tab: &Tab) -> Vec<MenuOption<App>> {
    let new_id = tab.id.clone();
    let mut items = vec![
        MenuOption::new("New group").on_press(move |s: &mut App, _| {
            s.repeater.tab_menu.close();
            groups::new_group(s, &new_id);
        }),
    ];
    for g in &app.repeater.groups {
        let (id, gid) = (tab.id.clone(), g.id.clone());
        items.push(
            MenuOption::new(g.name.clone())
                .checked(tab.group.as_deref() == Some(g.id.as_str()))
                .on_press(move |s: &mut App, _| {
                    s.repeater.tab_menu.close();
                    groups::set_group(s, &id, Some(gid.clone()));
                }),
        );
    }
    let id = tab.id.clone();
    items.push(MenuOption::separator());
    items.push(
        MenuOption::new("Remove from group")
            .disabled(tab.group.is_none())
            .on_press(move |s: &mut App, _| {
                s.repeater.tab_menu.close();
                groups::set_group(s, &id, None);
            }),
    );
    items
}

/// A group's head in the strip: its colour, its name (and how many tabs it folds), pressed
/// to fold or unfold, double-clicked to rename, right-clicked for the group menu.
fn group_chip(app: &App, g: &TabGroup, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let r = &app.repeater;
    let key = format!("repeater-group-{}", g.id);
    let color = crate::theme::highlight_color(t, &g.color).unwrap_or(t.colors.text_faint);
    let count = groups::group_tabs(r, &g.id).len();
    let dot = tk.icon / 2.0;
    let mut chip = row()
        .key(key.clone())
        .role(weft::Role::Button)
        .label(format!(
            "{} group, {count} tabs, {}",
            g.name,
            if g.collapsed { "collapsed" } else { "expanded" }
        ))
        .h(tk.control_h)
        .shrink(0.0)
        .gap(space::SM)
        .align(Align::Center)
        .pad_xy(space::SM, 0.0)
        .radius(tk.radius.control)
        .hover_fill(ui::color::hover(t))
        .child(el().w(dot).h(dot).radius(dot / 2.0).fill(color));
    let renaming = r
        .renaming_group
        .as_ref()
        .filter(|(id, _)| *id == g.id)
        .map(|(_, name)| name.clone());
    chip = match renaming {
        Some(name) => chip.child(
            ui::field(cx, "repeater-group-rename", "Group name", name)
                .on_change(|s: &mut App, _, v| {
                    if let Some((_, name)) = s.repeater.renaming_group.as_mut() {
                        *name = v;
                    }
                })
                .on_submit(|s: &mut App, _| groups::commit_rename(s))
                .build(cx)
                .w(ui::text_w(tk.text.label.size, "Group name here"))
                .on_focus_change(|s: &mut App, inside| {
                    if !inside {
                        groups::commit_rename(s);
                    }
                }),
        ),
        None => chip.child(ui::text::label(t, g.name.clone()).color(color)),
    };
    if g.collapsed {
        chip = chip.child(ui::text::caption(t, count.to_string()).color(t.colors.text_muted));
    }
    let (fold_id, rename_id, menu_id) = (g.id.clone(), g.id.clone(), g.id.clone());
    chip = chip
        .tooltip("Press to fold or unfold; double-click to rename; right-click for group actions")
        .on_press(move |s: &mut App| groups::toggle_collapsed(s, &fold_id))
        .on_double_click_with(move |s: &mut App, act| groups::start_rename(s, act, &rename_id))
        .on_context_menu(move |s: &mut App, ev: ContextEvent| {
            s.repeater.menu_group = Some(menu_id.clone());
            s.repeater.group_menu.open_at(ev.at);
        });
    if r.menu_group.as_deref() != Some(g.id.as_str()) {
        return chip;
    }
    let busy = r.busy.is_some();
    let sends = GROUP_SENDS
        .iter()
        .map(|&(mode, label)| {
            let gid = g.id.clone();
            MenuOption::new(label)
                .disabled(busy || (mode == GroupSendMode::Parallel && count > RACE_MAX))
                .on_press(move |s: &mut App, _| {
                    s.repeater.group_menu.close();
                    let ids = groups::group_tabs(&s.repeater, &gid);
                    groups::send_tabs(s, ids, mode);
                })
        })
        .collect();
    let colors = crate::theme::HIGHLIGHTS
        .iter()
        .map(|&name| {
            let gid = g.id.clone();
            let mut title = name.to_string();
            title[..1].make_ascii_uppercase();
            MenuOption::new(title)
                .checked(g.color == name)
                .on_press(move |s: &mut App, _| {
                    s.repeater.group_menu.close();
                    groups::set_color(s, &gid, name);
                })
        })
        .collect();
    let (rename, fold, ungroup) = (g.id.clone(), g.id.clone(), g.id.clone());
    let items = vec![
        MenuOption::new("Send group").submenu(sends),
        MenuOption::separator(),
        MenuOption::new("Rename").on_press(move |s: &mut App, act| {
            s.repeater.group_menu.close();
            groups::start_rename(s, act, &rename);
        }),
        MenuOption::new("Colour").submenu(colors),
        MenuOption::new(if g.collapsed { "Expand" } else { "Collapse" }).on_press(
            move |s: &mut App, _| {
                s.repeater.group_menu.close();
                groups::toggle_collapsed(s, &fold);
            },
        ),
        MenuOption::separator(),
        MenuOption::new("Ungroup").on_press(move |s: &mut App, _| {
            s.repeater.group_menu.close();
            groups::ungroup(s, &ungroup);
        }),
    ];
    ContextMenu::new("repeater-group-menu", chip)
        .items(items)
        .bind(&r.group_menu, |s: &mut App| &mut s.repeater.group_menu)
        .build(cx)
}

/// Which select or folded segment is open, and the handler that opens or shuts it.
fn opener(which: Open) -> impl Fn(&mut App, bool) + 'static {
    move |s: &mut App, open: bool| s.repeater.open = open.then_some(which)
}

/// The request settings popover: how the request goes out, the race size, and Probe.
fn settings_panel(app: &App, tab: &Tab, cx: &Cx) -> El<App> {
    let r = &app.repeater;
    let busy = r.busy.is_some();
    let redirect = ui::select("repeater-redirect", "Follow redirects")
        .options(REDIRECTS.map(|(_, l)| l))
        .selected(REDIRECTS.iter().position(|(m, _)| *m == tab.redirect))
        .open(r.open == Some(Open::Redirect))
        .on_open(|s: &mut App, open| {
            s.repeater.open = Some(if open { Open::Redirect } else { Open::Settings });
        })
        .on_choose(|s: &mut App, i| {
            if let Some((mode, _)) = REDIRECTS.get(i) {
                set_redirect(s, *mode);
            }
            s.repeater.open = Some(Open::Settings);
        })
        .build(cx);
    let changed = tab.redirect != RedirectMode::Never
        || tab.http2
        || !tab.reuse_connection
        || !tab.auto_length
        || !tab.redirect_cookies
        || !tab.unpack;
    ui::popover_panel("repeater-settings-panel", SETTINGS_KEY, "Request settings")
        .width(SETTINGS_W)
        .child(ui::form::field(
            cx,
            "repeater-redirect-field",
            "Follow redirects",
            redirect,
        ))
        .child(
            ui::text::caption(cx.theme(), REDIRECT_NOTE)
                .key("repeater-redirect-note")
                .max_lines(4),
        )
        .child(
            ui::checkbox("repeater-redirect-cookies", "Process cookies in redirects")
                .state(tab.redirect_cookies)
                .disabled(tab.redirect == RedirectMode::Never)
                .on_change(|s: &mut App, _, _| toggle_redirect_cookies(s))
                .build(cx)
                .tooltip(COOKIES_TITLE),
        )
        .child(
            ui::checkbox("repeater-unpack", "Unpack compressed responses")
                .state(tab.unpack)
                .on_change(|s: &mut App, _, _| toggle_unpack(s))
                .build(cx)
                .tooltip(UNPACK_TITLE),
        )
        .child(
            ui::checkbox("repeater-http2", "Send over HTTP/2")
                .state(tab.http2)
                .on_change(|s: &mut App, _, _| toggle_http2(s))
                .build(cx)
                .tooltip(HTTP2_TITLE),
        )
        .child(
            ui::checkbox("repeater-reuse-connection", "Reuse connection")
                .state(tab.reuse_connection)
                .on_change(|s: &mut App, _, _| toggle_reuse_connection(s))
                .build(cx)
                .tooltip(REUSE_TITLE),
        )
        .child(
            ui::checkbox("repeater-auto-length", "Update Content-Length")
                .state(tab.auto_length)
                .on_change(|s: &mut App, _, _| toggle_auto_length(s))
                .build(cx)
                .tooltip(AUTO_LENGTH_TITLE),
        )
        .child(ui::form::field(
            cx,
            "repeater-race-count-field",
            &format!("Requests per race, {RACE_MIN} to {RACE_MAX}"),
            ui::field(
                cx,
                "repeater-race-count",
                "Race request count",
                r.race_count.clone(),
            )
            .on_change(|s: &mut App, _, v| s.repeater.race_count = v)
            .on_submit(|s: &mut App, _| race(s))
            .build(cx)
            .w(button_w(&Tokens::of(cx.theme()), "00000", false)),
        ))
        .child(
            row().w_full().child(
                ui::button(cx, "repeater-probe", "Probe target", Kind::Quiet)
                    .icon(Builtin::Compass)
                    .loading(r.busy == Some(Busy::Probe))
                    .disabled(busy)
                    .on_press(|s: &mut App, _| probe(s))
                    .build(cx)
                    .tooltip(
                        "Fingerprint the URL with the built-in HTTP prober and add it to the Attack Graph",
                    ),
            ),
        )
        .on_reset(changed, |s: &mut App, _| {
            set_redirect(s, RedirectMode::Never);
            if s.repeater.tab().is_some_and(|t| t.http2) {
                toggle_http2(s);
            }
            if s.repeater.tab().is_some_and(|t| !t.reuse_connection) {
                toggle_reuse_connection(s);
            }
            if s.repeater.tab().is_some_and(|t| !t.auto_length) {
                toggle_auto_length(s);
            }
            if s.repeater.tab().is_some_and(|t| !t.redirect_cookies) {
                toggle_redirect_cookies(s);
            }
            if s.repeater.tab().is_some_and(|t| !t.unpack) {
                toggle_unpack(s);
            }
        })
        .on_close(|s: &mut App, _| s.repeater.open = None)
        .build(cx)
}

/// The one row over the request and response: the target, Send (the pane's one primary),
/// the send history, the settings popover and More. The history leaves for More first.
fn action_bar(app: &App, tab: &Tab, width: f32, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let r = &app.repeater;
    let busy = r.busy.is_some();
    let sending = r.busy == Some(Busy::Send);
    let count = tab.sends.len();
    let can_back = tab.cursor.is_some_and(|c| c > 0);
    let can_forward = tab.cursor.is_some_and(|c| c + 1 < count);
    let open = |which: Open| r.open == Some(which);
    let labels: Vec<String> = tab
        .sends
        .iter()
        .enumerate()
        .map(|(i, sent)| history_label(i + 1, sent))
        .collect();
    let history_w = select_w(
        &tk,
        labels
            .iter()
            .map(String::as_str)
            .chain(std::iter::once("No sends yet")),
    );
    let history = ui::select("repeater-history", "No sends yet")
        .options(labels.iter().cloned())
        .selected(tab.cursor)
        .open(open(Open::History))
        .on_open(opener(Open::History))
        .on_choose(show_send)
        .build(cx);
    let sends_menu = labels
        .iter()
        .enumerate()
        .map(|(i, l)| {
            MenuOption::new(l.clone())
                .checked(tab.cursor == Some(i))
                .on_press(move |s: &mut App, _| show_send(s, i))
        })
        .collect();
    let snippet_menu = SNIPPETS
        .iter()
        .enumerate()
        .map(|(i, (_, l))| {
            MenuOption::new(*l)
                .checked(r.snippet == i)
                .on_press(move |s: &mut App, _| s.repeater.snippet = i)
        })
        .collect();
    let entry = |label: &str| MenuOption::new(label);

    let send_w = button_w(&tk, "Send", true);
    let cancel_w = if sending {
        button_w(&tk, "Cancel", false) + tk.gap
    } else {
        0.0
    };
    // The target takes what the always-shown items leave: Send, Cancel while sending, the
    // settings button and More; the history items fold away before it gets narrower.
    let fixed = send_w + cancel_w + 2.0 * tk.control_h + 3.0 * tk.gap;
    let history_all = history_w + 2.0 * tk.control_h + 3.0 * tk.gap;
    let room = width - 2.0 * tk.inset - fixed;
    let target_w = if room - history_all >= TARGET_MIN_W {
        room - history_all
    } else {
        room.max(TARGET_MIN_W)
    }
    .floor();
    let target = ui::field(
        cx,
        "repeater-target",
        "Replay target URL",
        tab.target.clone(),
    )
    .placeholder("https://example.com:8443")
    .on_change(|s: &mut App, _, v| set_target(s, &v))
    .on_submit(|s: &mut App, _| send(s))
    .build(cx)
    .w(target_w)
    .tooltip("Origin a request line with a path is sent to");

    let mut bar = ui::toolbar("repeater-toolbar", width).start(Item::new(target, target_w));
    if sending {
        bar = bar.start(Item::new(
            ui::button(cx, "repeater-cancel", "Cancel", Kind::Quiet)
                .on_press(|s: &mut App, _| cancel(s))
                .build(cx)
                .tooltip("Stop waiting for this request; hops already answered stay in History"),
            cancel_w - tk.gap,
        ));
    }
    let settings_open = open(Open::Settings) || open(Open::Redirect);
    let settings = ui::icon_button(cx, SETTINGS_KEY, "Request settings", Builtin::Settings)
        .selected(settings_open)
        .expanded(settings_open)
        .on_press(move |s: &mut App, _| {
            s.repeater.open = (!settings_open).then_some(Open::Settings);
        })
        .build(cx)
        .tooltip("Redirects, cookies, unpacking, HTTP/2, Content-Length, race size, probe")
        .children(settings_open.then(|| settings_panel(app, tab, cx)));
    bar.start(Item::new(
        ui::button(cx, "repeater-send", "Send", Kind::Primary)
            .icon(Builtin::Send)
            .loading(sending)
            .disabled(busy || app.host.is_none())
            .on_press(|s: &mut App, _| send(s))
            .build(cx)
            .tooltip("Send the request through the scope policy (⌘↵)"),
        send_w,
    ))
    .start(
        Item::new(
            ui::icon_button(cx, "repeater-back", "Previous send", Builtin::ChevronLeft)
                .disabled(!can_back)
                .on_press(|s: &mut App, _| step(s, -1))
                .build(cx),
            tk.control_h,
        )
        .fold(
            2,
            entry("Previous send")
                .disabled(!can_back)
                .on_press(|s: &mut App, _| step(s, -1)),
        ),
    )
    .start(
        Item::new(history, history_w)
            .fold(1, entry("Sends").disabled(count == 0).submenu(sends_menu)),
    )
    .start(
        Item::new(
            ui::icon_button(cx, "repeater-forward", "Next send", Builtin::ChevronRight)
                .disabled(!can_forward)
                .on_press(|s: &mut App, _| step(s, 1))
                .build(cx),
            tk.control_h,
        )
        .fold(
            2,
            entry("Next send")
                .disabled(!can_forward)
                .on_press(|s: &mut App, _| step(s, 1)),
        ),
    )
    .end(Item::new(settings, tk.control_h))
    .more(
        entry(&format!(
            "Copy as {}",
            SNIPPETS[r.snippet.min(SNIPPETS.len() - 1)].1
        ))
        .icon(Builtin::Copy)
        .on_press(copy_code),
    )
    .more(entry("Code language").submenu(snippet_menu))
    .more(
        entry(&format!("Race {} copies", race_count(&r.race_count)))
            .icon(Builtin::Play)
            .disabled(busy)
            .on_press(|s: &mut App, _| race(s)),
    )
    .build(app, cx)
}

/// Tags for a region's header, most important first: the ones that do not fit leave the row
/// for a `+N` tag that names them.
struct Badges {
    tags: Vec<(El<App>, f32, String)>,
}

impl Badges {
    fn new() -> Badges {
        Badges { tags: Vec::new() }
    }

    fn push(&mut self, cx: &Cx, key: &str, label: String, tone: Tone) -> &mut El<App> {
        let tk = Tokens::of(cx.theme());
        let w = ui::text_w(tk.text.label.size, &label) + space::LG + tk.gap;
        self.tags.push((
            ui::tag(cx, label.clone(), tone)
                .key(key.to_string())
                .label(label.clone())
                .shrink(0.0),
            w,
            label,
        ));
        let at = self.tags.len() - 1;
        &mut self.tags[at].0
    }
}

/// A region's one header row: `title`, then the `badges` that fit and `switch` at the end.
fn side_head(
    cx: &Cx,
    key: &str,
    title: &str,
    badges: Badges,
    switch: (El<App>, f32),
    width: f32,
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let (switch, switch_w) = switch;
    let mut room =
        width - 2.0 * tk.inset - ui::text_w(tk.text.body.size, title) - switch_w - 2.0 * tk.gap;
    let total: f32 = badges.tags.iter().map(|(_, w, _)| w).sum();
    let mut shown = Vec::new();
    let mut dropped = Vec::new();
    if total > room {
        // Keep room for the `+N` tag.
        room -= ui::text_w(tk.text.label.size, "+9") + space::LG + tk.gap;
    }
    for (tag, w, label) in badges.tags {
        if dropped.is_empty() && w <= room {
            room -= w;
            shown.push(tag);
        } else {
            dropped.push(label);
        }
    }
    if !dropped.is_empty() {
        let n = dropped.len();
        let names = dropped.join(", ");
        shown.push(
            ui::tag(cx, format!("+{n}"), Tone::Neutral)
                .key(format!("{key}-more-badges"))
                .label(names.clone())
                .tooltip(names)
                .shrink(0.0),
        );
    }
    ui::section_header(cx, key, title, shown.into_iter().chain([switch]))
}

fn request_side(app: &App, tab: &Tab, width: f32, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let r = &app.repeater;
    let mut badges = Badges::new();
    if !tab.auto_length
        && let Some((declared, actual)) = content_length_mismatch(&tab.text, tab.held.as_ref())
    {
        badges.push(
            cx,
            "repeater-length-mismatch",
            format!("Content-Length {declared} ≠ body {actual} B"),
            Tone::Warning,
        );
    }
    const VIEWS: [&str; 2] = ["Raw HTTP", "Session & Macros"];
    let size = Size::of(width);
    let switch = ui::segmented("repeater-request-view", "Request editor view", VIEWS)
        .selected(Some(usize::from(r.session_view)))
        .on_select(|s: &mut App, _, i| {
            s.repeater.session_view = i == 1;
            if i == 1 {
                refresh_session(s);
            }
        })
        .fold(
            size,
            r.open == Some(Open::RequestView),
            opener(Open::RequestView),
        )
        .build(cx);
    let switch_w = if size == Size::Compact {
        button_w(&tk, VIEWS[usize::from(r.session_view)], true)
    } else {
        segments_w(&tk, &VIEWS)
    };
    let body = if r.session_view {
        session_view(app, size, cx)
    } else {
        col().w_full().grow(1.0).h(0.0).child(
            ui::bounded_text_area("repeater-raw", "Raw HTTP request", &tab.id, &tab.text)
                .mono()
                .on_change(|s: &mut App, _, v: String| set_text(s, &v))
                .on_submit(|s: &mut App, _| send(s))
                .fill()
                .build(cx)
                .grow(1.0),
        )
    };
    col()
        .key("repeater-request-side")
        .w_full()
        .h_full()
        .child(side_head(
            cx,
            "repeater-request-head",
            "Request",
            badges,
            (switch, switch_w),
            width,
        ))
        .child(body)
}

/// A field with its name over it.
fn named(cx: &Cx, label: &str, input: El<App>) -> El<App> {
    col()
        .gap(space::XS)
        .min_w(0.0)
        .child(ui::text::label(cx.theme(), label))
        .child(input)
}

/// Fields side by side with `action` after them; one under the other in a narrow region.
fn field_row(size: Size, fields: Vec<(El<App>, f32)>, action: El<App>, cx: &Cx) -> El<App> {
    let tk = Tokens::of(cx.theme());
    if size == Size::Compact {
        return col()
            .w_full()
            .gap(tk.gap)
            .align(Align::Start)
            .children(fields.into_iter().map(|(f, _)| f.w_full()))
            .child(action);
    }
    row()
        .w_full()
        .gap(tk.gap)
        .align(Align::End)
        .children(fields.into_iter().map(|(f, share)| f.w(0.0).grow(share)))
        .child(action.shrink(0.0))
}

fn session_view(app: &App, size: Size, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.repeater.session;
    let input =
        |key: &str, label: &str, value: &str, placeholder: &str, set: fn(&mut App, String)| {
            named(
                cx,
                label,
                ui::field(cx, key, label, value.to_string())
                    .placeholder(placeholder.to_string())
                    .on_change(move |s: &mut App, _, v| set(s, v))
                    .build(cx)
                    .w_full(),
            )
        };
    let mut cookies = wrap_row().w_full().gap(space::XS);
    for (i, c) in s.cookies.iter().enumerate() {
        let value: String = c.value.chars().take(14).collect();
        let label = format!("{} {}={value}", c.domain, c.name);
        cookies = cookies.child(
            ui::tag(cx, label.clone(), Tone::Neutral)
                .key(format!("repeater-cookie-{i}"))
                .label(label),
        );
    }
    let mut out = col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "repeater-session", ui::Surface::Island)
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block)
        .child(ui::text::body_strong(
            t,
            format!("Session Cookie Jar ({})", s.cookies.len()),
        ))
        .child(field_row(
            size,
            vec![
                (
                    input(
                        "repeater-cookie-domain",
                        "Domain",
                        &s.cookie_domain,
                        "127.0.0.1",
                        |s, v| s.repeater.session.cookie_domain = v,
                    ),
                    1.0,
                ),
                (
                    input(
                        "repeater-cookie-name",
                        "Name",
                        &s.cookie_name,
                        "session",
                        |s, v| s.repeater.session.cookie_name = v,
                    ),
                    1.0,
                ),
                (
                    input(
                        "repeater-cookie-value",
                        "Value",
                        &s.cookie_value,
                        "cookie value",
                        |s, v| s.repeater.session.cookie_value = v,
                    ),
                    1.0,
                ),
            ],
            ui::button(cx, "repeater-cookie-add", "Add", Kind::Quiet)
                .icon(Builtin::Plus)
                .on_press(|s: &mut App, _| add_cookie(s))
                .build(cx),
            cx,
        ));
    if !s.cookies.is_empty() {
        out = out.child(cookies);
    }
    out = out
        .child(ui::text::body_strong(
            t,
            format!("Auth Refresh Macros ({})", s.macros.len()),
        ))
        .child(field_row(
            size,
            vec![
                (
                    input(
                        "repeater-macro-name",
                        "Macro name",
                        &s.macro_name,
                        "Macro name",
                        |s, v| s.repeater.session.macro_name = v,
                    ),
                    1.0,
                ),
                (
                    input(
                        "repeater-macro-url",
                        "Login URL",
                        &s.macro_url,
                        "http://127.0.0.1:3000/api/login",
                        |s, v| s.repeater.session.macro_url = v,
                    ),
                    2.0,
                ),
                (
                    input(
                        "repeater-macro-key",
                        "Token JSON key",
                        &s.macro_key,
                        "token",
                        |s, v| s.repeater.session.macro_key = v,
                    ),
                    1.0,
                ),
            ],
            ui::button(cx, "repeater-macro-save", "Save", Kind::Quiet)
                .on_press(|s: &mut App, _| save_macro(s))
                .build(cx),
            cx,
        ));
    for m in &s.macros {
        let id = m.id.clone();
        let words = format!("{} ({})", m.name, m.login_url);
        out = out.child(
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(
                    ui::text::data(t, words.clone())
                        .tooltip(words)
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(
                    ui::button(
                        cx,
                        &format!("repeater-macro-run-{}", m.id),
                        "Run Macro",
                        Kind::Quiet,
                    )
                    .on_press(move |s: &mut App, _| run_macro(s, id.clone()))
                    .build(cx)
                    .shrink(0.0),
                ),
        );
    }
    out
}

fn response_side(app: &App, tab: &Tab, width: f32, cx: &Cx) -> El<App> {
    let tk = Tokens::of(cx.theme());
    let r = &app.repeater;
    let sent = tab.shown();
    let hop = tab.shown_hop().filter(|h| h.restored != Restored::Pending);
    let mut badges = Badges::new();
    if let (Some(sent), Some(hop)) = (sent, hop) {
        badges.push(
            cx,
            "repeater-status-code",
            format!("HTTP {}", hop.status),
            status_tone(hop.status),
        );
        badges.push(
            cx,
            "repeater-duration",
            format!("{} ms", hop.duration_ms),
            Tone::Neutral,
        );
        let version = badges.push(
            cx,
            "repeater-version",
            version_text(hop.version).to_string(),
            Tone::Neutral,
        );
        *version = std::mem::replace(version, el()).tooltip(HTTP2_TITLE);
        if let Some(reused) = hop.reused {
            let connection = badges.push(
                cx,
                "repeater-connection",
                if reused {
                    "Reused connection"
                } else {
                    "New connection"
                }
                .to_string(),
                Tone::Neutral,
            );
            *connection = std::mem::replace(connection, el()).tooltip(REUSE_TITLE);
        }
        if sent.hops.len() > 1 {
            let total: u64 = sent.hops.iter().map(|h| h.duration_ms).sum();
            badges.push(
                cx,
                "repeater-chain",
                format!("chain {total} ms"),
                Tone::Neutral,
            );
        }
        badges.push(
            cx,
            "repeater-length",
            format!("{} B", hop.body_len),
            Tone::Neutral,
        );
    }
    let size = Size::of(width);
    let switch = ui::segmented("repeater-response-view", "Response view", RESPONSE_VIEWS)
        .selected(Some(r.response_view))
        .on_select(|s: &mut App, _, i| s.repeater.response_view = i)
        .fold(
            size,
            r.open == Some(Open::ResponseView),
            opener(Open::ResponseView),
        )
        .build(cx);
    let switch_w = if size == Size::Compact {
        button_w(&tk, RESPONSE_VIEWS[r.response_view.min(3)], true)
    } else {
        segments_w(&tk, &RESPONSE_VIEWS)
    };
    let mut side = col()
        .key("repeater-response-side")
        .w_full()
        .h_full()
        .child(side_head(
            cx,
            "repeater-response-head",
            "Response",
            badges,
            (switch, switch_w),
            width,
        ));
    if let Some(sent) = sent {
        let note = chain_note(sent);
        if sent.hops.len() > 1 || note.is_some() {
            side = side.child(hop_row(tab, sent, note, cx));
        }
    }
    if let Some(report) = &tab.race {
        side = side.child(race_panel(report, cx));
    }
    let body = response_body(app, tab, cx);
    let Some((sent, hop)) = sent.zip(hop.filter(|h| h.restored == Restored::Live)) else {
        return side.child(body);
    };
    let body = body.on_context_menu(|s: &mut App, ev: ContextEvent| {
        s.repeater.response_menu.open_at(ev.at);
    });
    if !r.response_menu.is_open() {
        return side.child(body);
    }
    let mut msg = Message::from_raw(
        &hop.url,
        sent.raw.clone(),
        Some(response_message(hop, tab.unpack)),
        "Repeater",
    );
    msg.method = hop.method.clone();
    msg.record = Some(hop.traffic_id);
    side.child(
        ContextMenu::new("repeater-response-menu", body)
            .items(message::menu(app, cx, &msg, MenuKind::default()))
            .bind(&r.response_menu, |s: &mut App| {
                &mut s.repeater.response_menu
            })
            .build(cx),
    )
}

fn hop_row(tab: &Tab, sent: &Sent, note: Option<String>, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let shown = tab.hop.unwrap_or(sent.hops.len().saturating_sub(1));
    let mut hops = wrap_row()
        .key("repeater-hops")
        .w_full()
        .gap(space::XS)
        .align(Align::Center);
    for (i, h) in sent.hops.iter().enumerate() {
        if i > 0 {
            hops = hops.child(ui::text::label(t, "→"));
        }
        hops = hops.child(
            ui::button(
                cx,
                &format!("repeater-hop-{i}"),
                &format!("{} {}", h.status, hop_path(&h.url)),
                Kind::Ghost,
            )
            .selected(i == shown)
            .on_press(move |s: &mut App, _| show_hop(s, i))
            .build(cx)
            .tooltip(format!("{} {}", h.method, h.url)),
        );
    }
    if let Some(note) = note {
        hops = hops.child(
            ui::tag(cx, note.clone(), Tone::Warning)
                .key("repeater-chain-note")
                .label(note),
        );
    }
    col()
        .w_full()
        .shrink(0.0)
        .child(hops.pad_xy(tk.inset, space::SM))
}

fn race_panel(report: &LastByteRaceReport, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let size = ui::text::data_size(t);
    // Each column as wide as its head or its widest figure.
    let w = |sample: &str| ui::data_w(size, sample);
    let cols = [
        w("###"),
        w("Status"),
        w("Length 00"),
        w("ms 000"),
        w("Traffic 00"),
    ];
    // Heads of figures sit right, over their figures.
    let head = |words: &str, at: usize| {
        ui::text::label(t, words)
            .text_align(weft::TextAlign::End)
            .w(cols[at])
            .shrink(0.0)
    };
    let cell = |words: String, at: usize| ui::text::figure(t, words).w(cols[at]).shrink(0.0);
    let mut rows = col().w_full().gap(space::XXS).child(
        row()
            .gap(tk.gap)
            .child(head("#", 0))
            .child(head("Status", 1))
            .child(head("Length", 2))
            .child(head("ms", 3))
            .child(head("Traffic", 4))
            .child(ui::text::label(t, "Error")),
    );
    for o in &report.outcomes {
        let error = o.error.clone().unwrap_or_default();
        rows = rows.child(
            row()
                .key(format!("repeater-race-row-{}", o.index))
                .gap(tk.gap)
                .child(cell(format!("{}", o.index + 1), 0))
                .child(
                    cell(
                        o.status_code.map_or_else(|| "—".into(), |c| c.to_string()),
                        1,
                    )
                    .color(status_color(t, o.status_code)),
                )
                .child(cell(o.body_len.to_string(), 2))
                .child(cell(o.response_ms.to_string(), 3))
                .child(cell(
                    o.traffic_id
                        .map_or_else(|| "—".into(), |id| format!("#{id}")),
                    4,
                ))
                .child(
                    ui::text::data(t, error.clone())
                        .tooltip(error)
                        .color(t.colors.danger)
                        .grow(1.0)
                        .min_w(0.0),
                ),
        );
    }
    let summary = race_summary(report);
    col().key("repeater-race-panel").w_full().shrink(0.0).child(
        col()
            .w_full()
            .gap(space::SM)
            .pad_xy(tk.inset, space::SM)
            .child(
                row()
                    .w_full()
                    .gap(tk.gap)
                    .align(Align::Center)
                    .child(ui::text::body_strong(t, "Race").shrink(0.0))
                    .child(
                        ui::text::label(t, summary.clone())
                            .key("repeater-race-summary")
                            .tooltip(summary)
                            .grow(1.0)
                            .min_w(0.0),
                    )
                    .child(
                        ui::icon_button(
                            cx,
                            "repeater-race-close",
                            "Close race results",
                            Builtin::Close,
                        )
                        .on_press(|s: &mut App, _| close_race(s))
                        .build(cx),
                    ),
            )
            .child(rows.max_h(tk.row_h * 7.0).fade_scroll_y(
                cx,
                "repeater-race-rows",
                ui::Surface::Island,
            )),
    )
}

/// The colours a response view draws with, copied so a memoised build owns them.
#[derive(Clone, Copy)]
struct Palette {
    body: Color,
    faint: Color,
    muted: Color,
    size: f32,
    syntax: [Color; 10],
}

impl Palette {
    fn of(cx: &Cx) -> Palette {
        let t = cx.theme();
        let all = [
            Syntax::Key,
            Syntax::Val,
            Syntax::Str,
            Syntax::Num,
            Syntax::Kw,
            Syntax::Cmd,
            Syntax::Flag,
            Syntax::Url,
            Syntax::Punct,
            Syntax::Comment,
        ];
        Palette {
            body: t.colors.text_body,
            faint: t.colors.text_faint,
            muted: t.colors.text_muted,
            size: ui::text::data_size(t),
            syntax: all.map(|s| syntax_color(t, s)),
        }
    }

    fn color(&self, s: Option<Syntax>) -> Color {
        let i = match s {
            None => return self.body,
            Some(Syntax::Key) => 0,
            Some(Syntax::Val) => 1,
            Some(Syntax::Str) => 2,
            Some(Syntax::Num) => 3,
            Some(Syntax::Kw) => 4,
            Some(Syntax::Cmd) => 5,
            Some(Syntax::Flag) => 6,
            Some(Syntax::Url) => 7,
            Some(Syntax::Punct) => 8,
            Some(Syntax::Comment) => 9,
        };
        self.syntax[i]
    }

    fn version(&self, h: &mut DefaultHasher) {
        for c in [self.body, self.faint, self.syntax[0]] {
            for v in [c.r, c.g, c.b, c.a] {
                v.to_bits().hash(h);
            }
        }
        self.size.to_bits().hash(h);
    }
}

fn response_body(app: &App, tab: &Tab, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let shown = shown_response(tab);
    let pal = Palette::of(cx);
    let mode = app.repeater.response_view;
    let tk = Tokens::of(t);
    let (pad_x, pad_y) = (tk.inset, tk.block);
    let unpack = tab.unpack;
    let mut h = DefaultHasher::new();
    mode.hash(&mut h);
    unpack.hash(&mut h);
    pal.version(&mut h);
    match &shown {
        Shown::Empty(words) => {
            return col()
                .key("repeater-response")
                .w_full()
                .grow(1.0)
                .h(0.0)
                .pad_xy(pad_x, pad_y)
                .child(
                    ui::text::body(t, *words)
                        .key("repeater-response-empty")
                        .color(t.colors.text_muted),
                );
        }
        Shown::Failed(error) => error.hash(&mut h),
        Shown::Missing(status, id) => (status, id).hash(&mut h),
        // A restored hop is a new `Arc` (`Arc::make_mut`), so its address names its content.
        Shown::Live(hop) => (Arc::as_ptr(hop) as usize).hash(&mut h),
    }
    // Find's matches over the lines (not the Headers table, whose cells are cut to columns).
    let marks = crate::shell::find::marks(app, Pane::Repeater, 1).filter(|_| mode != 1);
    if let Some(m) = &marks {
        m.ranges.hash(&mut h);
        m.current.hash(&mut h);
    }
    let theme = t.clone();
    let body = memo("repeater-response", h.finish(), move || {
        let (raw, body): (String, &[u8]) = match &shown {
            Shown::Failed(error) => (format!("Request failed: {error}"), &[]),
            Shown::Missing(status, id) => (
                format!("HTTP {status}: this response is no longer in History (item #{id})."),
                &[],
            ),
            Shown::Live(hop) => (response_message(hop, unpack), &hop.body),
            Shown::Empty(_) => (String::new(), &[]),
        };
        let content = match (&shown, mode) {
            // A failure is words, not a message: no view of HTTP reads it.
            (Shown::Failed(_) | Shown::Missing(..), _) | (_, 2) => {
                code_lines(&theme, raw_lines(&raw), &pal, marks.as_ref())
            }
            (_, 1) => headers_table(&raw, &pal),
            (_, 3) => hex_view(&theme, &message_bytes(&raw, body), &pal, marks.as_ref()),
            _ => code_lines(&theme, pretty_lines(&raw), &pal, marks.as_ref()),
        };
        col().w_full().pad_xy(pad_x, pad_y).child(content)
    });
    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "repeater-response-scroll", ui::Surface::Well)
        .child(body)
}

/// Numbered lines of coloured runs, as React's `CodeViewer`, find's `marks` over them.
fn code_lines(
    t: &weft::Theme,
    lines: Vec<Vec<Run>>,
    pal: &Palette,
    marks: Option<&ui::Marks>,
) -> El<App> {
    // The number in a column of its own: a long line wraps beside it, not under it.
    let digits = lines.len().to_string().len();
    let gutter = ui::data_w(pal.size, &"0".repeat(digits + 3));
    let spans_of = ui::line_ranges(
        lines
            .iter()
            .map(|runs| runs.iter().map(|(_, s)| s.len()).sum()),
    );
    let mut out = col().w_full();
    for (i, runs) in lines.into_iter().enumerate() {
        let words: String = runs.iter().map(|(_, s)| s.as_str()).collect();
        let on = marks
            .zip(spans_of.get(i))
            .map(|(m, r)| m.within(r.clone()))
            .unwrap_or_default();
        let spans: Vec<_> = ui::marked_spans(
            t,
            runs.iter().map(|(k, s)| (s.as_str(), pal.color(*k))),
            &on,
        )
        .into_iter()
        .map(|s| s.mono().size(pal.size))
        .collect();
        out = out.child(
            row()
                .w_full()
                .align(Align::Start)
                .child(
                    text(format!("{:>digits$}", i + 1))
                        .family(Family::Mono)
                        .font_size(pal.size)
                        .color(pal.faint)
                        .w(gutter)
                        .shrink(0.0),
                )
                .child(
                    rich(spans)
                        .key(format!("repeater-response-line-{}", i + 1))
                        .label(words)
                        .wrap(true)
                        .break_words(true)
                        .selectable()
                        .grow(1.0)
                        .min_w(0.0),
                ),
        );
    }
    out
}

fn headers_table(raw: &str, pal: &Palette) -> El<App> {
    let normalized = raw.replace("\r\n", "\n");
    let parsed = parse_http(&normalized);
    let cell = |words: &str, color: Color| {
        text(words.to_string())
            .family(Family::Mono)
            .font_size(pal.size)
            .color(color)
            .selectable()
    };
    // The name column fits a long common header name.
    let name_w = ui::data_w(pal.size, "Content-Security-Policy");
    let pair = |key: String, name: &str, value: &str| {
        row()
            .key(key)
            .label(format!("{name}: {value}"))
            .w_full()
            .gap(space::MD)
            .pad_xy(0.0, space::XS)
            .child(
                cell(name, pal.color(Some(Syntax::Key)))
                    .w(name_w)
                    .shrink(0.0),
            )
            .child(
                cell(value, pal.body)
                    .wrap(true)
                    .break_words(true)
                    .grow(1.0)
                    .min_w(0.0),
            )
    };
    let mut out = col()
        .w_full()
        .child(
            row()
                .w_full()
                .gap(space::MD)
                .pad_xy(0.0, space::XS)
                .child(cell("Header", pal.muted).w(name_w).shrink(0.0))
                .child(cell("Value", pal.muted)),
        )
        .child(pair(
            "repeater-header-start".into(),
            "Start line",
            parsed.start,
        ));
    if parsed.headers.is_empty() {
        out = out.child(cell("No headers parsed.", pal.muted));
    }
    for (i, (name, value)) in parsed.headers.iter().enumerate() {
        out = out.child(pair(format!("repeater-header-{i}"), name, value));
    }
    out
}

/// The dump at its own width, scrolling sideways where the region is narrower: a cut line
/// would hide bytes.
fn hex_view(t: &weft::Theme, bytes: &[u8], pal: &Palette, marks: Option<&ui::Marks>) -> El<App> {
    let lines = hex_lines(bytes);
    let spans_of = ui::line_ranges(lines.iter().map(String::len));
    let mut dump = col().gap(space::XXS);
    for (i, l) in lines.into_iter().enumerate() {
        let on = marks
            .zip(spans_of.get(i))
            .map(|(m, r)| m.within(r.clone()))
            .unwrap_or_default();
        let line = if on.is_empty() {
            text(l.clone())
                .family(Family::Mono)
                .font_size(pal.size)
                .color(pal.body)
        } else {
            rich(
                ui::marked_spans(t, [(l.as_str(), pal.body)], &on)
                    .into_iter()
                    .map(|s| s.mono().size(pal.size)),
            )
        };
        dump = dump.child(
            line.key(format!("repeater-response-line-{}", i + 1))
                .label(l)
                .max_lines(1)
                .shrink(0.0)
                .selectable(),
        );
    }
    // Built inside the response's memo, where `cx.scroll` is out of reach: no fade, no bar.
    let mut out = col().w_full().gap(space::XXS).child(
        row()
            .key("repeater-hex")
            .w_full()
            .scroll_x()
            .hide_bar_x()
            .child(dump),
    );
    if bytes.len() > super::message::MAX_HEX_BYTES {
        out = out.child(
            text(format!(
                "Showing the first {} of {} bytes.",
                super::message::MAX_HEX_BYTES,
                bytes.len()
            ))
            .font_size(pal.size)
            .color(pal.muted),
        );
    }
    out
}

fn curl_dialog(command: &str, cx: &Cx) -> [El<App>; 2] {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let parsed = (!command.trim().is_empty()).then(|| curl::parse_curl(command));
    let mut dialog = Dialog::new("repeater-curl", "New Repeater tab from cURL")
        .initial_focus("repeater-curl-command")
        .on_dismiss(|s: &mut App, _| s.repeater.curl = None)
        .child(
            ui::text_area("repeater-curl-command", "curl command", command.to_string())
                .placeholder(
                    "curl 'https://example.com/api' -H 'Accept: application/json' --data-raw '…'",
                )
                .min_height(tk.control_h * 5.0)
                .on_change(|s: &mut App, _, v| s.repeater.curl = Some(v))
                .build(cx),
        );
    let ok = match &parsed {
        Some(Err(e)) => {
            dialog = dialog.child(
                Banner::callout("repeater-curl-error", Tone::Danger, e.clone())
                    .title("Cannot import")
                    .build(cx),
            );
            false
        }
        Some(Ok(import)) => {
            if !import.warnings.is_empty() {
                dialog = dialog.child(
                    Banner::callout(
                        "repeater-curl-warnings",
                        Tone::Warning,
                        import.warnings.join("\n"),
                    )
                    .title("Imported with warnings")
                    .build(cx),
                );
            }
            let req = &import.request;
            let summary = format!(
                "{} {}, {} headers, {} byte body",
                req.method,
                req.url,
                req.headers.len(),
                req.body.len()
            );
            dialog = dialog.child(
                ui::text::data_muted(t, summary.clone())
                    .key("repeater-curl-summary")
                    .max_lines(3)
                    .wrap(true)
                    .break_words(true)
                    .tooltip(summary),
            );
            true
        }
        None => false,
    };
    dialog
        .child(
            row()
                .w_full()
                .gap(tk.gap)
                .child(el().grow(1.0))
                .child(
                    ui::button(cx, "repeater-curl-cancel", "Cancel", Kind::Quiet)
                        .on_press(|s: &mut App, _| s.repeater.curl = None)
                        .build(cx),
                )
                .child(
                    ui::button(cx, "repeater-curl-open", "Open in Repeater", Kind::Primary)
                        .disabled(!ok)
                        .on_press(|s: &mut App, _| import_curl(s))
                        .build(cx),
                ),
        )
        .build(cx)
}

/// The shown response as find reads it, built when called: the lines its view shows, one per
/// line, so line `n` is the view's line `n`. `None` while no response is shown.
pub(crate) fn find_response(app: &App) -> Option<impl Fn() -> String + '_> {
    let Shown::Live(hop) = shown_response(app.repeater.tab()?) else {
        return None;
    };
    Some(move || find_response_text(app, &hop))
}

fn find_response_text(app: &App, hop: &Hop) -> String {
    let raw = response_message(hop, app.repeater.tab().is_none_or(|t| t.unpack));
    let join = |lines: Vec<Vec<Run>>| {
        lines
            .iter()
            .map(|runs| runs.iter().map(|(_, s)| s.as_str()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    };
    match app.repeater.response_view {
        1 => {
            let normalized = raw.replace("\r\n", "\n");
            let parsed = parse_http(&normalized);
            std::iter::once(parsed.start.to_string())
                .chain(parsed.headers.iter().map(|(n, v)| format!("{n}: {v}")))
                .collect::<Vec<_>>()
                .join("\n")
        }
        2 => join(raw_lines(&raw)),
        3 => hex_lines(&message_bytes(&raw, &hop.body)).join("\n"),
        _ => join(pretty_lines(&raw)),
    }
}

/// Brings line `line` of [`find_response`]'s text into view.
pub(crate) fn find_reveal_response(app: &App, act: &mut weft::Act, line: usize) {
    act.scroll_into_view(match (app.repeater.response_view, line) {
        (1, 0) => "repeater-header-start".to_string(),
        (1, n) => format!("repeater-header-{}", n - 1),
        (_, n) => format!("repeater-response-line-{}", n + 1),
    });
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn labels() {
        assert_eq!(clock(1_796_119_535_000), "10:05:35");
        assert_eq!(grouped(1234567), "1,234,567");
        assert_eq!(grouped(12), "12");
        assert_eq!(hop_path("https://a.test/x?y"), "a.test/x?y");
    }
}
