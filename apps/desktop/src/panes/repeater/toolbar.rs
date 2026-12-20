//! The one row over the request and response: the target (as wide as its address, up to a
//! ceiling) with Send beside it, the send history, the settings popover and More. The history
//! leaves for More first.

use weft::Builtin;
use weft::kit::MenuOption;
use weft::{Cx, El, col};

use super::settings;
use super::{
    Busy, Open, SNIPPETS, Sent, Tab, cancel, copy_code, race, race_count, refresh_session, send,
    set_target, show_send, step,
};
use crate::App;
use ui::{self, Item, Kind, Tokens, space};

/// The target field's room besides its words, and its floor and ceiling.
const TARGET_PAD: f32 = 40.0;
const TARGET_MIN_W: f32 = 200.0;
const TARGET_MAX_W: f32 = 420.0;

/// A send in the history select (`formatRepeaterHistoryEntry`).
fn history_label(n: usize, sent: &Sent) -> String {
    let outcome = match sent.hops.last() {
        Some(hop) => format!("HTTP {}", hop.status),
        None => "failed".to_string(),
    };
    format!("#{n} {outcome} at {}", ui::clock(sent.sent_at_ms))
}

/// About how wide a button of `label` is (an icon adds its box): what a toolbar fits by.
pub(super) fn button_w(tk: &Tokens, label: &str, icon: bool) -> f32 {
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

/// Whether the target gets a row of its own over the buttons: what Send, Settings and More leave
/// is under the target's floor.
pub(super) fn two_rows(tk: &Tokens, width: f32, sending: bool) -> bool {
    let cancel_w = if sending {
        button_w(tk, "Cancel", false) + tk.gap
    } else {
        0.0
    };
    let fixed = button_w(tk, "Send", true) + cancel_w + 2.0 * tk.control_h + 3.0 * tk.gap;
    width - 2.0 * tk.inset - fixed < TARGET_MIN_W
}

/// The height of that second row.
pub(super) fn row_h(tk: &Tokens) -> f32 {
    tk.control_h + 2.0 * space::SM
}

/// Which select or folded segment is open, and the handler that opens or shuts it.
fn opener(which: Open) -> impl Fn(&mut App, bool) + 'static {
    move |s: &mut App, open: bool| s.repeater.open = open.then_some(which)
}

/// The one row over the request and response: the target, Send (the pane's one primary),
/// the send history, the settings popover and More. The history leaves for More first.
pub(super) fn action_bar(app: &App, tab: &Tab, width: f32, cx: &Cx) -> El<App> {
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
    // The target is as wide as what it holds, between a floor and a ceiling, and Send sits
    // right after it. What the always-shown items leave is the most it can have.
    let fixed = send_w + cancel_w + 2.0 * tk.control_h + 3.0 * tk.gap;
    let history_all = history_w + 2.0 * tk.control_h + 3.0 * tk.gap;
    let room = width - 2.0 * tk.inset - fixed;
    let wanted =
        (ui::text_w(tk.text.body.size, &tab.target) + TARGET_PAD).clamp(TARGET_MIN_W, TARGET_MAX_W);
    let target_w = if room - history_all >= wanted {
        wanted
    } else {
        room.clamp(TARGET_MIN_W.min(wanted), wanted)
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

    let two = two_rows(&tk, width, sending);
    let mut bar = ui::toolbar("repeater-toolbar", width);
    let target_row = if two {
        Some(
            ui::toolbar("repeater-target-bar", width)
                .start(Item::fill(target, 80.0))
                .build(app, cx),
        )
    } else {
        bar = bar.start(Item::new(target, target_w));
        None
    };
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
    let settings = ui::icon_button(cx, settings::KEY, "Request settings", Builtin::Settings)
        .selected(settings_open)
        .expanded(settings_open)
        .on_press(move |s: &mut App, _| {
            s.repeater.open = (!settings_open).then_some(Open::Settings);
            if !settings_open {
                refresh_session(s);
            }
        })
        .build(cx)
        .tooltip("Redirects, connection, Content-Length, race, probe, session cookies and macros")
        .children(settings_open.then(|| settings::panel(app, tab, cx)));
    let bar = bar
        .start(Item::new(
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
        .build(app, cx);
    match target_row {
        Some(first) => col().w_full().child(first).child(bar),
        None => bar,
    }
}
