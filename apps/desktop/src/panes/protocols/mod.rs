//! The Protocols sub-tab of Dynamic RE & Protocols: load a capture, see its messages, fields
//! and bytes, and replay or fuzz what you chose.
//!
//! - **Load**: a pcap or pcapng file the native panel picked (never more than 16 MiB, read
//!   off the UI thread through `penta-policy`), pasted hex, base64, candump or BLE GATT text,
//!   or the frames of a stored WebSocket connection.
//! - **Messages**: the shared virtual list; the framing (length prefix, TLV, delimiter, fixed
//!   size) is inferred and explained, or set by hand.
//! - **Fields and bytes**: decoded where the crate has a decoder (Modbus TCP, HTTP/1), else
//!   guessed from the messages going the same way; a field lights its bytes and a byte
//!   chooses its field.
//! - **Replay and fuzz**: to a host in scope, through the egress pacer, one press per run.
//!
//! Not supported, and said in the pane: live capture, TLS decryption, IP fragment
//! reassembly, repair of lost or reordered TCP segments, raw TCP streams from History (Penta
//! does not store them), Kaitai or Wireshark import.

mod detail;
mod findings;
mod list;
mod load;
mod model;
mod replay;
mod run;
#[cfg(test)]
mod tests;

use std::rc::Rc;

use weft::kit::MenuOption;
use weft::{Act, Builtin, Cx, El, OpenOptions, col, row};

use self::load::{Load, PASTE_FORMATS, Source};
use self::model::{Analysis, Choice, FramingForm, WIDTHS, field_at};
use crate::App;
use crate::panes::Pane;
use ui::{self, FadeScroll, Held, Item, Kind, Size, Tokens, form};

/// The native file panel's tag (`panes::on_file_choice`).
pub const FILE_TAG: &str = "protocols-open";
/// Most stored WebSocket connections offered.
const MAX_CONNECTIONS: usize = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Panel {
    #[default]
    None,
    Framing,
    Paste,
    Limits,
}

pub struct State {
    /// Where each split's divider was left.
    splits: ui::Splits,
    load: Load,
    /// The number of the latest load asked for: an older answer is dropped.
    token: u64,
    analysis: Option<Rc<Held<Analysis>>>,
    selected: Option<usize>,
    view: Option<Rc<Held<detail::View>>>,
    field: Option<usize>,
    /// 0 messages, 1 findings.
    left: usize,
    finding: Option<usize>,
    panel: Panel,
    form: FramingForm,
    form_error: Option<String>,
    paste: String,
    paste_format: usize,
    paste_format_open: bool,
    /// Stored WebSocket connections, newest first: id and a line for the menu.
    connections: Vec<(i64, String)>,
    run: run::State,
}

impl Default for State {
    fn default() -> Self {
        State {
            splits: ui::Splits::default(),
            load: Load::Idle,
            token: 0,
            analysis: None,
            selected: None,
            view: None,
            field: None,
            left: 0,
            finding: None,
            panel: Panel::None,
            form: FramingForm::default(),
            form_error: None,
            paste: String::new(),
            paste_format: 0,
            paste_format_open: false,
            connections: Vec::new(),
            run: run::State::new(),
        }
    }
}

/// The sub-tab's header actions: none.
pub fn header_actions(_app: &App, _cx: &Cx) -> Vec<El<App>> {
    Vec::new()
}

/// The sub-tab opened: read which WebSocket connections are stored.
pub fn opened(app: &mut App, _act: &mut Act) {
    let Some(host) = app.host.clone() else {
        return;
    };
    app.spawn(host.ws_connections(), |app, _, result| {
        if let Ok(list) = result {
            app.dynamic_re.protocols.connections = list
                .into_iter()
                .take(MAX_CONNECTIONS)
                .map(|c| {
                    let frames = c.frames_to_server + c.frames_to_client;
                    (c.id, format!("#{} {} ({frames} frames)", c.id, c.url))
                })
                .collect();
        }
    });
}

/// The native file panel answered with a capture to open.
pub fn on_file_choice(app: &mut App, _act: &mut Act, choice: &weft::FileChoice) {
    if choice.tag != FILE_TAG {
        return;
    }
    if let Some(path) = choice.paths.first() {
        load::start(app, Source::File(path.clone()), Choice::Auto);
    }
}

fn open_file(act: &mut Act) {
    act.open_panel(FILE_TAG, OpenOptions::new().title("Open a capture"));
}

// ---- Choosing ------------------------------------------------------------------------

/// Choose message `at`: read its fields once.
fn select_message(app: &mut App, at: usize) {
    let st = &mut app.dynamic_re.protocols;
    let Some(a) = &st.analysis else { return };
    let view = detail::View::of(a, at).map(Held::new);
    st.selected = view.as_ref().map(|v| v.at);
    st.view = view;
    st.field = None;
    st.run.reset_for_message();
}

fn select_field(app: &mut App, i: usize) {
    app.dynamic_re.protocols.field = Some(i);
}

/// A byte of the dump was pressed: choose the field that holds it.
fn select_byte(app: &mut App, offset: usize) {
    let st = &mut app.dynamic_re.protocols;
    if let Some(view) = &st.view
        && let Some(i) = field_at(&view.fields, offset)
    {
        st.field = Some(i);
    }
}

fn reframe(app: &mut App, choice: Choice) {
    load::start(app, Source::Reframe(choice.clone()), choice);
}

fn apply_form(app: &mut App) {
    let st = &mut app.dynamic_re.protocols;
    match st.form.framing() {
        Ok(f) => {
            st.form_error = None;
            st.panel = Panel::None;
            reframe(app, Choice::Set(f));
        }
        Err(e) => st.form_error = Some(e),
    }
}

fn retry(app: &mut App) {
    if let Load::Failed {
        source: Some(source),
        ..
    } = app.dynamic_re.protocols.load.clone()
    {
        let choice = match &source {
            Source::Reframe(c) => c.clone(),
            _ => Choice::Auto,
        };
        load::start(app, source, choice);
    }
}

// ---- View ------------------------------------------------------------------------------

/// The whole Protocols body, toolbar included.
pub fn view(app: &App, cx: &Cx, pane_w: f32) -> El<App> {
    col()
        .key("protocols-root")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(toolbar(app, cx, pane_w))
        .child(body(app, cx))
        .children(overlays(app, cx))
}

fn toolbar(app: &App, cx: &Cx, pane_w: f32) -> El<App> {
    let st = &app.dynamic_re.protocols;
    let open = ui::button(cx, "protocols-open-file", "Open capture", Kind::Primary)
        .icon(Builtin::Folder)
        .on_press(|_: &mut App, act| open_file(act))
        .build(cx);
    let open_w = ui::control_w(cx.theme(), "Open capture", true);
    let paste = ui::icon_button(cx, "protocols-paste", "Paste a capture", Builtin::Clipboard)
        .on_press(|s: &mut App, _| s.dynamic_re.protocols.panel = Panel::Paste)
        .build(cx);
    let paste_w = Tokens::of(cx.theme()).control_h;
    let mut bar = ui::toolbar("protocols-toolbar", pane_w)
        .start(Item::new(open, open_w))
        .start(Item::new(paste, paste_w));
    if let Some(a) = &st.analysis
        && !a.messages.is_empty()
    {
        let count = format!(
            "{} from {}, {}",
            ui::count_label(a.messages.len(), "message", "messages"),
            a.source,
            ui::count_label(a.packets, "packet", "packets"),
        );
        let w = ui::text_w(cx.theme().text.sm.size, &count) + 8.0;
        bar = bar.end(Item::new(
            ui::text::caption(cx.theme(), count.clone()).tooltip(count),
            w,
        ));
    }
    bar = bar.more(
        MenuOption::new("What is not supported").on_press(|s: &mut App, _| {
            s.dynamic_re.protocols.panel = Panel::Limits;
        }),
    );
    if st.connections.is_empty() {
        bar = bar.more(MenuOption::new("No stored WebSocket connection").disabled(true));
    }
    for (id, label) in &st.connections {
        let (id, shown) = (*id, label.clone());
        bar = bar.more(MenuOption::new(format!("Load WebSocket {label}")).on_press(
            move |s: &mut App, _| {
                load::start(
                    s,
                    Source::WebSocket {
                        id,
                        label: format!("WebSocket #{id}"),
                    },
                    Choice::Auto,
                );
                let _ = &shown;
            },
        ));
    }
    bar.build(app, cx)
}

fn body(app: &App, cx: &Cx) -> El<App> {
    let st = &app.dynamic_re.protocols;
    match &st.load {
        Load::Running { name, .. } => {
            return ui::loading_state(cx, "protocols-loading", &format!("Reading {name}…"));
        }
        Load::Failed { message, .. } => {
            return ui::error_state(cx, "protocols-error", message, |s: &mut App, _| retry(s));
        }
        Load::Idle => {}
    }
    let Some(a) = &st.analysis else {
        let open = ui::button(cx, "protocols-empty-open", "Open capture", Kind::Primary)
            .icon(Builtin::Folder)
            .on_press(|_: &mut App, act| open_file(act))
            .build(cx);
        return ui::empty_state(
            cx,
            "protocols-empty",
            "No capture loaded",
            Some(
                "Open a pcap or pcapng file, paste hex, base64, a candump or BLE GATT text, or load a stored WebSocket connection from More. The list of what is not supported is in More.",
            ),
            Some(open),
        );
    };
    let size = app.pane_size(cx, Pane::DynamicRe);
    let compact = size == Size::Compact;
    let span = (
        app.pane_width(cx, Pane::DynamicRe),
        app.below_toolbar(cx, Pane::DynamicRe),
    );
    if span.0 < SIDE_BY_SIDE_W {
        return compact_body(app, cx, a, span.0);
    }
    let bottom = place(app, cx, "protocols-bottom", compact, span).over(0.62);
    let rows = bottom.layout();
    let main = place(app, cx, "protocols-main", compact, rows.first).list_detail(340.0, 380.0);
    let cols = main.layout();
    let run = place(app, cx, "protocols-run", compact, rows.second).list_detail(320.0, 320.0);
    let main = main.build(
        cx,
        messages_part(app, cx, a, cols.first.0),
        detail_split(app, cx, cols.second, compact),
        |s| s.dynamic_re.protocols.splits.at("protocols-main"),
    );
    let results = results_part(app, cx, run.layout().second);
    let run = run.build(cx, send_part(app, cx), results, |s| {
        s.dynamic_re.protocols.splits.at("protocols-run")
    });
    bottom
        .build(cx, main, run, |s| {
            s.dynamic_re.protocols.splits.at("protocols-bottom")
        })
        .grow(1.0)
        .h(0.0)
}

/// The room one part gets in a compact pane, where the parts follow one another in a scroll
/// instead of sharing a height too short for all five.
const COMPACT_PART_H: f32 = 320.0;
/// Under this pane width the list and its detail would stack, and five stacked parts have no room: they scroll.
const SIDE_BY_SIDE_W: f32 = 780.0;

fn compact_body(app: &App, cx: &Cx, a: &Rc<Held<Analysis>>, width: f32) -> El<App> {
    let part = |el: El<App>| {
        col()
            .w_full()
            .h(COMPACT_PART_H)
            .shrink(0.0)
            .child(el.w_full().h_full())
    };
    let (fields, bytes) = detail_parts(app, cx, (width, COMPACT_PART_H), width);
    col()
        .key("protocols-compact")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "protocols-compact-scroll", ui::Surface::Island)
        .child(part(messages_part(app, cx, a, width)))
        .child(part(fields))
        .child(part(bytes))
        .child(part(send_part(app, cx)))
        .child(part(results_part(app, cx, (width, COMPACT_PART_H))))
}

/// A split of this pane under its toolbar (stacked when compact), its divider kept in the
/// pane's state.
fn place(app: &App, _cx: &Cx, key: &'static str, compact: bool, span: (f32, f32)) -> ui::Split {
    ui::split(
        key,
        "Resize",
        &app.dynamic_re.protocols.splits.get(key),
        span,
    )
    .stack(compact)
}

fn messages_part(app: &App, cx: &Cx, a: &Rc<Held<Analysis>>, width: f32) -> El<App> {
    let t = cx.theme();
    let st = &app.dynamic_re.protocols;
    let findings = a.report.as_ref().map_or(0, |r| r.findings.len());
    let tabs = ui::segmented(
        "protocols-left-tab",
        "Messages or findings",
        [
            format!("Messages {}", a.messages.len()),
            format!("Findings {findings}"),
        ],
    )
    .selected(Some(st.left))
    .on_select(|s: &mut App, _, i| s.dynamic_re.protocols.left = i)
    .build(cx);
    let content = if st.left == 1 {
        findings::view(app, cx, a.report.as_ref())
    } else if a.messages.is_empty() {
        ui::empty_state(
            cx,
            "protocols-no-messages",
            "No messages",
            Some("This input has a findings report but no messages to list."),
            None,
        )
    } else {
        let mut c = col().w_full().grow(1.0).h(0.0);
        let mut note = a.framing_note.clone();
        for n in &a.notes {
            note.push(' ');
            note.push_str(n);
        }
        c = c.child(
            ui::strip(cx, "protocols-framing-note")
                .child(
                    ui::text::caption(t, note.clone())
                        .max_lines(3)
                        .tooltip(note),
                )
                // The strip is a column: the button sits on a row of its own, as wide as its words.
                .child(
                    row().child(
                        ui::button(cx, "protocols-framing", "Change framing", Kind::Quiet)
                            .on_press(|s: &mut App, _| {
                                let st = &mut s.dynamic_re.protocols;
                                st.panel = if st.panel == Panel::Framing {
                                    Panel::None
                                } else {
                                    Panel::Framing
                                };
                            })
                            .build(cx),
                    ),
                ),
        );
        c.child(
            col()
                .w_full()
                .grow(1.0)
                .h(0.0)
                .child(list::messages(app, cx, a, width)),
        )
    };
    let status = a
        .report
        .as_ref()
        .filter(|_| st.left == 1)
        .map(findings::summary);
    ui::part("protocols-messages-part")
        .title("Capture")
        .actions([tabs])
        .body([content])
        .build(t)
        .tooltip(status.unwrap_or_default())
}

fn detail_split(app: &App, cx: &Cx, span: (f32, f32), compact: bool) -> El<App> {
    let split = place(app, cx, "protocols-detail", compact, span).over(0.5);
    let lay = split.layout();
    let (fields, bytes) = detail_parts(app, cx, lay.first, lay.second.0);
    split.build(cx, fields, bytes, |s| {
        s.dynamic_re.protocols.splits.at("protocols-detail")
    })
}

/// The chosen message's fields and bytes, each a part: `room` is the fields' box, `bytes_w`
/// the bytes' width.
fn detail_parts(app: &App, cx: &Cx, room: (f32, f32), bytes_w: f32) -> (El<App>, El<App>) {
    let t = cx.theme();
    let st = &app.dynamic_re.protocols;
    match &st.view {
        Some(v) => {
            let (words, tone) = detail::provenance(v);
            let strip = ui::part::title_strip(
                t,
                "protocols-fields-part-strip",
                Some("Fields"),
                None,
                Some((words, tone)),
                Vec::new(),
            );
            (
                ui::part("protocols-fields-part")
                    .bar(strip)
                    .body([detail::fields_view(app, cx, v, room)])
                    .build(t),
                ui::part("protocols-bytes-part")
                    .title("Bytes")
                    .body([detail::hex_view(app, cx, v, bytes_w)])
                    .build(t),
            )
        }
        None => (
            ui::part("protocols-fields-part")
                .title("Fields")
                .body([ui::empty_state(
                    cx,
                    "protocols-fields-empty",
                    "No message chosen",
                    Some("Choose a message to see its fields."),
                    None,
                )])
                .build(t),
            ui::part("protocols-bytes-part")
                .title("Bytes")
                .body([ui::empty_state(
                    cx,
                    "protocols-bytes-empty",
                    "No message chosen",
                    Some("Its bytes appear here."),
                    None,
                )])
                .build(t),
        ),
    }
}

fn send_part(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let status = run::tone_of(app);
    let strip = ui::part::title_strip(
        t,
        "protocols-send-part-strip",
        Some("Replay and fuzz"),
        None,
        status,
        Vec::new(),
    );
    ui::part("protocols-send-part")
        .bar(strip)
        .body([run::form_view(app, cx)])
        .build(t)
}

fn results_part(app: &App, cx: &Cx, span: (f32, f32)) -> El<App> {
    let t = cx.theme();
    let body = (span.0, (span.1 - Tokens::of(t).bar_h).max(0.0));
    let n = app.dynamic_re.protocols.run.rows.len();
    let count = (n > 0).then(|| n.to_string());
    let strip = ui::part::title_strip(
        t,
        "protocols-results-part-strip",
        Some("Results"),
        count.as_deref(),
        None,
        Vec::new(),
    );
    ui::part("protocols-results-part")
        .bar(strip)
        .body([run::results_view(app, cx, body)])
        .build(t)
}

fn overlays(app: &App, cx: &Cx) -> Vec<El<App>> {
    let st = &app.dynamic_re.protocols;
    let mut out = run::confirm_dialog(app, cx);
    out.extend(match st.panel {
        Panel::None => Vec::new(),
        Panel::Framing => vec![framing_panel(app, cx)],
        Panel::Paste => paste_dialog(app, cx),
        Panel::Limits => limits_dialog(cx),
    });
    out
}

fn framing_panel(app: &App, cx: &Cx) -> El<App> {
    let st = &app.dynamic_re.protocols;
    let f = &st.form;
    let t = cx.theme();
    let tk = Tokens::of(t);
    let kinds = ui::segmented(
        "protocols-form-kind",
        "Kind of framing",
        ["Length", "TLV", "Delimiter", "Fixed"],
    )
    .selected(Some(f.kind))
    .on_select(|s: &mut App, _, i| s.dynamic_re.protocols.form.kind = i)
    .build(cx);
    let number =
        |key: &'static str, label: &'static str, value: &str, set: fn(&mut FramingForm, String)| {
            form::field(
                cx,
                &format!("{key}-field"),
                label,
                ui::field(cx, key, label, value.to_string())
                    .on_change(move |s: &mut App, _, v| set(&mut s.dynamic_re.protocols.form, v))
                    .build(cx)
                    .w_full(),
            )
        };
    let widths = ui::segmented(
        "protocols-form-width",
        "Length field width",
        WIDTHS.map(|w| format!("{w} byte{}", if w == 1 { "" } else { "s" })),
    )
    .selected(Some(f.width))
    .on_select(|s: &mut App, _, i| s.dynamic_re.protocols.form.width = i)
    .build(cx);
    let endian = ui::segmented(
        "protocols-form-endian",
        "Byte order",
        ["Big endian", "Little endian"],
    )
    .selected(Some(usize::from(!f.big)))
    .on_select(|s: &mut App, _, i| s.dynamic_re.protocols.form.big = i == 0)
    .build(cx);
    let counts = ui::segmented(
        "protocols-form-counts",
        "What the length counts",
        ["Bytes after the field", "Whole message"],
    )
    .selected(Some(usize::from(f.whole)))
    .on_select(|s: &mut App, _, i| s.dynamic_re.protocols.form.whole = i == 1)
    .build(cx);
    let mut panel = ui::popover_panel("protocols-framing-panel", "protocols-framing", "Framing")
        .width(420.0)
        .child(kinds);
    match f.kind {
        0 => {
            panel = panel
                .child(number(
                    "protocols-form-offset",
                    "Length field at byte",
                    &f.offset,
                    |f, v| f.offset = v,
                ))
                .child(form::field(
                    cx,
                    "protocols-form-width-field",
                    "Length field width",
                    widths,
                ))
                .child(endian)
                .child(counts);
        }
        1 => {
            panel = panel
                .child(number(
                    "protocols-form-type",
                    "Type width in bytes",
                    &f.type_width,
                    |f, v| f.type_width = v,
                ))
                .child(form::field(
                    cx,
                    "protocols-form-width-field",
                    "Length field width",
                    widths,
                ))
                .child(endian);
        }
        2 => {
            panel = panel.child(number(
                "protocols-form-delimiter",
                "Delimiter (hex bytes)",
                &f.delimiter,
                |f, v| f.delimiter = v,
            ));
        }
        _ => {
            panel = panel.child(number(
                "protocols-form-size",
                "Message size in bytes",
                &f.size,
                |f, v| f.size = v,
            ));
        }
    }
    if let Some(e) = &st.form_error {
        panel = panel.child(
            ui::text::caption(t, e.clone())
                .color(t.colors.danger)
                .max_lines(3),
        );
    }
    let apply = ui::button(cx, "protocols-form-apply", "Apply", Kind::Primary)
        .on_press(|s: &mut App, _| apply_form(s))
        .build(cx);
    let captured = ui::button(
        cx,
        "protocols-form-captured",
        "One message per packet",
        Kind::Quiet,
    )
    .on_press(|s: &mut App, _| {
        s.dynamic_re.protocols.panel = Panel::None;
        reframe(s, Choice::AsCaptured);
    })
    .build(cx);
    let guessed = st
        .analysis
        .as_ref()
        .is_some_and(|a| a.choice == Choice::Auto);
    panel
        .child(
            col().w_full().gap(tk.gap).child(row().gap(tk.gap).child(apply).child(captured)).child(
                ui::text::caption(t, "TLV is a length prefix after a type; a datagram or WebSocket frame needs no framing.")
                    .max_lines(3),
            ),
        )
        .on_reset(!guessed, |s: &mut App, _| {
            s.dynamic_re.protocols.panel = Panel::None;
            reframe(s, Choice::Auto);
        })
        .on_close(|s: &mut App, _| s.dynamic_re.protocols.panel = Panel::None)
        .build(cx)
}

fn paste_dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    let st = &app.dynamic_re.protocols;
    let select = ui::select("protocols-paste-format", "Format")
        .options(PASTE_FORMATS)
        .selected(Some(st.paste_format))
        .open(st.paste_format_open)
        .on_open(|s: &mut App, open| s.dynamic_re.protocols.paste_format_open = open)
        .on_choose(|s, i| {
            let st = &mut s.dynamic_re.protocols;
            st.paste_format = i;
            st.paste_format_open = false;
        })
        .build(cx);
    let text = ui::text_area("protocols-paste-text", "Capture text", st.paste.clone())
        .placeholder("Paste hex like 00 06 00 01 …, base64, a candump log or BLE GATT text")
        .mono()
        .height(200.0)
        .on_change(|s: &mut App, _, v| s.dynamic_re.protocols.paste = v)
        .build(cx);
    ui::dialog("protocols-paste-dialog", "Paste a capture")
        .width(560.0)
        .field(form::field(
            cx,
            "protocols-paste-format-field",
            "Format",
            select,
        ))
        .field(text)
        .focus("protocols-paste-text:area")
        .primary("Load", |s: &mut App, _| {
            let st = &mut s.dynamic_re.protocols;
            st.panel = Panel::None;
            let source = Source::Paste {
                text: st.paste.clone(),
                format: st.paste_format,
            };
            load::start(s, source, Choice::Auto);
        })
        .primary_enabled(!st.paste.trim().is_empty())
        .on_dismiss(|s: &mut App, _| s.dynamic_re.protocols.panel = Panel::None)
        .build(cx)
}

/// What the sub-tab does not do, in plain words.
fn limits_dialog(cx: &Cx) -> Vec<El<App>> {
    let t = cx.theme();
    const LIMITS: [&str; 7] = [
        "Live capture: Penta reads files and pasted text, it does not sniff a network.",
        "TLS decryption: encrypted streams are listed as bytes you cannot read.",
        "IP fragments are skipped, not reassembled.",
        "TCP segments that are lost or out of order are noted, not repaired.",
        "Raw TCP streams from History: Penta stores HTTP exchanges and WebSocket frames, not raw TCP.",
        "Fields are guessed from the messages going the same way; only Modbus TCP and HTTP/1 are decoded by name.",
        "Replay and fuzz go to hosts in scope only, at the workspace's pace, one press per run. Penta never starts the target.",
    ];
    let mut body = col().w_full().gap(8.0);
    for line in LIMITS {
        body = body.child(ui::text::body(t, line));
    }
    ui::dialog("protocols-limits-dialog", "What is not supported")
        .width(520.0)
        .field(body)
        .close_only("Close")
        .on_dismiss(|s: &mut App, _| s.dynamic_re.protocols.panel = Panel::None)
        .build(cx)
}
