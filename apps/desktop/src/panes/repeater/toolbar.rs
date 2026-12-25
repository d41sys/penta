//! Repeater's tools in the island header: the target (as wide as its address, up to a
//! ceiling), the send history, the settings popover, More and Send.

use weft::Builtin;
use weft::kit::MenuOption;
use weft::Cx;

use super::settings;
use super::{
    Busy, Open, SNIPPETS, Sent, cancel, copy_code, race, race_count, refresh_session, send,
    new_tab, set_target, show_send, step,
};
use crate::App;
use crate::panes::Pane;
use ui::{self, Size, Tokens, space};

/// The target field's room besides its words, and its floor and ceiling.
const TARGET_PAD: f32 = 40.0;
const TARGET_MIN_W: f32 = 180.0;
const TARGET_MAX_W: f32 = 320.0;
const TARGET_NARROW_W: f32 = 130.0;
/// The pane width under which the header's full set of tools no longer fits.
const NARROW: f32 = 620.0;

/// A send in the history select (`formatRepeaterHistoryEntry`).
fn history_label(n: usize, sent: &Sent) -> String {
    let outcome = match sent.hops.last() {
        Some(hop) => format!("HTTP {}", hop.status),
        None => "failed".to_string(),
    };
    format!("#{n} {outcome} at {}", ui::clock(sent.sent_at_ms))
}

/// About how wide a select of `options` is.
fn select_w<'a>(tk: &Tokens, options: impl IntoIterator<Item = &'a str>) -> f32 {
    let longest = options
        .into_iter()
        .map(|o| ui::text_w(tk.text.label.size, o))
        .fold(0.0, f32::max);
    longest + space::LG + space::XXL
}

/// Which select or folded segment is open, and the handler that opens or shuts it.
fn opener(which: Open) -> impl Fn(&mut App, bool) + 'static {
    move |s: &mut App, open: bool| s.repeater.open = open.then_some(which)
}

/// The island header's tools: New tab and From cURL; with a tab open, its target, the send
/// history, the request settings, More, and Send (Cancel while one is on its way). A narrow
/// pane keeps the history in More.
pub(super) fn header_tools(app: &App, cx: &Cx) -> ui::HeaderTools<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let r = &app.repeater;
    let compact = Size::of(app.pane_width(cx, Pane::Repeater)) == Size::Compact;
    let mut bar = ui::header_tools("repeater-toolbar");
    let new = |bar: ui::HeaderTools<App>| {
        bar.tool(
            "repeater-new",
            "New tab",
            Builtin::Plus,
            false,
            |s: &mut App, _| new_tab(s),
        )
        .tool(
            "repeater-from-curl",
            "New tab from a curl command (bash, cmd or Firefox)",
            Builtin::SquareTerminal,
            false,
            |s: &mut App, _| s.repeater.curl = Some(String::new()),
        )
    };
    let Some(tab) = r.tab() else {
        return new(bar);
    };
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

    // The target is as wide as what it holds, between a floor and a ceiling.
    // Under `NARROW` the island header would drop every tool, Send too: the target shrinks
    // and the send steps go to More.
    let narrow = app.pane_width(cx, Pane::Repeater) < NARROW;
    let most = match (narrow, compact) {
        (true, _) => TARGET_NARROW_W,
        (false, true) => TARGET_MIN_W,
        (false, false) => TARGET_MAX_W,
    };
    let target_w = (ui::text_w(tk.text.body.size, &tab.target) + TARGET_PAD)
        .clamp(TARGET_MIN_W.min(most), most)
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
    .h(tk.chrome_h)
    .w(target_w)
    .tooltip("Origin a request line with a path is sent to");
    bar = new(bar.control(target, target_w));

    if count > 0 && !narrow {
        let step_button = |key: &str, label: &str, glyph, on: bool, by: isize| {
            ui::chrome_button(key, label, glyph)
                .disabled(!on)
                .on_press(move |s: &mut App, _| step(s, by))
                .build(cx)
        };
        let back = step_button(
            "repeater-back",
            "Previous send",
            Builtin::ChevronLeft,
            can_back,
            -1,
        );
        let forward = step_button(
            "repeater-forward",
            "Next send",
            Builtin::ChevronRight,
            can_forward,
            1,
        );
        bar = bar.control(back, tk.control_h);
        if !compact {
            let history_w = select_w(&tk, labels.iter().map(String::as_str));
            let history = ui::select("repeater-history", "No sends yet")
                .options(labels.iter().cloned())
                .selected(tab.cursor)
                .open(open(Open::History))
                .on_open(opener(Open::History))
                .on_choose(show_send)
                .chrome()
                .build(cx)
                .w(history_w);
            bar = bar.control(history, history_w);
        }
        bar = bar.control(forward, tk.control_h);
    }

    let settings_open = open(Open::Settings) || open(Open::Redirect);
    let settings = ui::chrome_button(settings::KEY, "Request settings", Builtin::Settings)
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
    bar = bar.control(settings, tk.control_h);

    if compact && count > 0 {
        let sends = labels
            .iter()
            .enumerate()
            .map(|(i, l)| {
                MenuOption::new(l.clone())
                    .checked(tab.cursor == Some(i))
                    .on_press(move |s: &mut App, _| show_send(s, i))
            })
            .collect();
        bar = bar.more(MenuOption::new("Sends").submenu(sends));
    }
    if narrow && count > 0 {
        bar = bar
            .more(
                MenuOption::new("Previous send")
                    .disabled(!can_back)
                    .on_press(|s: &mut App, _| step(s, -1)),
            )
            .more(
                MenuOption::new("Next send")
                    .disabled(!can_forward)
                    .on_press(|s: &mut App, _| step(s, 1)),
            );
    }
    let snippet_menu = SNIPPETS
        .iter()
        .enumerate()
        .map(|(i, (_, l))| {
            MenuOption::new(*l)
                .checked(r.snippet == i)
                .on_press(move |s: &mut App, _| s.repeater.snippet = i)
        })
        .collect();
    bar = bar
        .more(
            MenuOption::new(format!(
                "Copy as {}",
                SNIPPETS[r.snippet.min(SNIPPETS.len() - 1)].1
            ))
            .icon(Builtin::Copy)
            .on_press(copy_code),
        )
        .more(MenuOption::new("Code language").submenu(snippet_menu))
        .more(
            MenuOption::new(format!("Race {} copies", race_count(&r.race_count)))
                .icon(Builtin::Play)
                .disabled(busy)
                .on_press(|s: &mut App, _| race(s)),
        );
    if sending {
        bar.primary(
            "repeater-cancel",
            "Cancel",
            Some(Builtin::Stop),
            false,
            |s: &mut App, _| cancel(s),
        )
    } else {
        bar.primary(
            "repeater-send",
            "Send",
            Some(Builtin::Send),
            busy || app.host.is_none(),
            |s: &mut App, _| send(s),
        )
    }
}
