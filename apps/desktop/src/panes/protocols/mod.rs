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

use std::fmt::Display;
use std::rc::Rc;

use weft::kit::MenuOption;
use weft::{Act, Builtin, Cx, El, OpenOptions, col, row};

use self::load::{Load, PASTE_FORMATS, Source};
use self::model::{Analysis, Choice, FramingForm, WIDTHS, field_at};
use crate::App;
use crate::panes::Pane;
use ui::{self, FadeScroll, Held, Kind, Size, Tokens, form};

/// The window's words for a key with its `{name}` places filled, for code with no `Cx`.
pub(super) type Say<'a> = dyn Fn(&str, &[(&str, &dyn Display)]) -> String + 'a;

/// A severity a report was given, as a tag says it.
pub(super) fn severity_word(cx: &Cx, severity: &str) -> String {
    match severity.to_ascii_lowercase().as_str() {
        "critical" => cx.text("dynamic_re.severity.critical").to_string(),
        "high" => cx.text("dynamic_re.severity.high").to_string(),
        "medium" => cx.text("dynamic_re.severity.medium").to_string(),
        "low" => cx.text("dynamic_re.severity.low").to_string(),
        other => ui::text::capitalize(other),
    }
}

fn packets(cx: &Cx, count: usize) -> String {
    cx.plural(
        "dynamic_re.protocols.packets",
        count as f64,
        &[("count", &count)],
    )
}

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
    /// Stored WebSocket connections, newest first: id, URL and how many frames.
    connections: Vec<(i64, String, i64)>,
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
                    (c.id, c.url, frames)
                })
                .collect();
        }
    });
}

/// The name of a capture's source, as the window says it.
fn source_name<'a>(cx: &'a Cx, source: &'a str) -> &'a str {
    if source == load::PASTED {
        cx.text("dynamic_re.protocols.pasted_text")
    } else {
        source
    }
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

fn open_file(app: &App, act: &mut Act) {
    act.open_panel(
        FILE_TAG,
        OpenOptions::new().title(app.text("dynamic_re.protocols.open_title")),
    );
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
    let framing = app
        .dynamic_re
        .protocols
        .form
        .framing(&|key, args| app.format(key, args));
    let st = &mut app.dynamic_re.protocols;
    match framing {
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

/// The whole Protocols body.
pub fn view(app: &App, cx: &Cx) -> El<App> {
    col()
        .key("protocols-root")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(body(app, cx))
        .children(overlays(app, cx))
}

/// Open a capture, paste one, and the stored WebSocket connections.
pub fn header_tools(app: &App, cx: &Cx, mut tools: ui::HeaderTools<App>) -> ui::HeaderTools<App> {
    let st = &app.dynamic_re.protocols;
    if let Some(a) = &st.analysis
        && !a.messages.is_empty()
    {
        let messages = cx.plural(
            "dynamic_re.protocols.message_count",
            a.messages.len() as f64,
            &[("count", &a.messages.len())],
        );
        tools = tools.count(cx.format(
            "dynamic_re.protocols.header_count",
            &[
                ("messages", &messages),
                ("source", &source_name(cx, &a.source)),
                ("packets", &packets(cx, a.packets)),
            ],
        ));
    }
    tools = tools
        .tool(
            "protocols-paste",
            cx.text("dynamic_re.protocols.paste_title"),
            Builtin::Clipboard,
            false,
            |s, _| s.dynamic_re.protocols.panel = Panel::Paste,
        )
        .primary(
            "protocols-open-file",
            cx.text("dynamic_re.protocols.open_capture"),
            Some(Builtin::Folder),
            false,
            |s, act| open_file(s, act),
        );
    tools = tools.more(
        MenuOption::new(cx.text("dynamic_re.protocols.not_supported")).on_press(
            |s: &mut App, _| {
                s.dynamic_re.protocols.panel = Panel::Limits;
            },
        ),
    );
    if st.connections.is_empty() {
        tools = tools
            .more(MenuOption::new(cx.text("dynamic_re.protocols.no_websocket")).disabled(true));
    }
    for (id, url, frames) in &st.connections {
        let id = *id;
        let option = cx.plural(
            "dynamic_re.protocols.load_websocket",
            *frames as f64,
            &[("id", &id), ("url", url), ("count", frames)],
        );
        tools = tools.more(MenuOption::new(option).on_press(move |s: &mut App, _| {
            load::start(
                s,
                Source::WebSocket {
                    id,
                    label: format!("WebSocket #{id}"),
                },
                Choice::Auto,
            );
        }));
    }
    tools
}

fn body(app: &App, cx: &Cx) -> El<App> {
    let st = &app.dynamic_re.protocols;
    match &st.load {
        Load::Running { name, .. } => {
            let words = cx.format(
                "dynamic_re.protocols.reading",
                &[("name", &source_name(cx, name))],
            );
            return ui::loading_state(cx, "protocols-loading", &words);
        }
        Load::Failed { message, .. } if st.analysis.is_none() => {
            return ui::error_state(cx, "protocols-error", message, |s: &mut App, _| retry(s));
        }
        Load::Idle | Load::Failed { .. } => {}
    }
    let Some(a) = &st.analysis else {
        let open = ui::button(
            cx,
            "protocols-empty-open",
            cx.text("dynamic_re.protocols.open_capture"),
            Kind::Quiet,
        )
        .icon(Builtin::Folder)
        .on_press(|s: &mut App, act| open_file(s, act))
        .build(cx);
        return ui::empty_state(
            cx,
            "protocols-empty",
            cx.text("dynamic_re.protocols.empty_title"),
            Some(cx.text("dynamic_re.protocols.empty_help")),
            Some(open),
        );
    };
    let size = app.pane_size(cx, Pane::DynamicRe);
    let compact = size == Size::Compact;
    let span = (
        app.pane_width(cx, Pane::DynamicRe),
        app.body_box(cx, Pane::DynamicRe).1,
    );
    if span.0 < SIDE_BY_SIDE_W || span.1 < SIDE_BY_SIDE_H {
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
/// Under this height the lower parts lose the buttons at their feet: they scroll.
const SIDE_BY_SIDE_H: f32 = 560.0;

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
fn place(app: &App, cx: &Cx, key: &'static str, compact: bool, span: (f32, f32)) -> ui::Split {
    ui::split(
        key,
        cx.text("dynamic_re.protocols.resize"),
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
        cx.text("dynamic_re.protocols.left_tabs"),
        [
            cx.format(
                "dynamic_re.protocols.tab_messages",
                &[("count", &a.messages.len())],
            ),
            cx.format("dynamic_re.protocols.tab_findings", &[("count", &findings)]),
        ],
    )
    .selected(Some(st.left))
    .on_select(|s: &mut App, _, i| s.dynamic_re.protocols.left = i)
    .build(cx);
    let content =
        if st.left == 1 {
            findings::view(app, cx, a.report.as_ref())
        } else if a.messages.is_empty() {
            ui::empty_state(
                cx,
                "protocols-no-messages",
                cx.text("dynamic_re.protocols.no_messages"),
                Some(cx.text("dynamic_re.protocols.no_messages_help")),
                None,
            )
        } else {
            let mut c = col().w_full().grow(1.0).h(0.0);
            // A new input that failed leaves the capture on screen, with why over it.
            if let Load::Failed { message, .. } = &st.load {
                let tk = ui::Tokens::of(t);
                c = c.child(col().w_full().shrink(0.0).pad_xy(tk.inset, tk.gap).child(
                    ui::error_line(cx, "protocols-error", message, |s: &mut App, _| retry(s)),
                ));
            }
            let mut note = a.framing_note(&|key, args| cx.format(key, args));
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
                            ui::button(
                                cx,
                                "protocols-framing",
                                cx.text("dynamic_re.protocols.change_framing"),
                                Kind::Quiet,
                            )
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
        .map(|r| findings::summary(cx, r));
    ui::part("protocols-messages-part")
        .title(cx.text("dynamic_re.protocols.capture"))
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
        Some(v) => (
            detail::fields_part(app, cx, v, room),
            ui::part("protocols-bytes-part")
                .title(cx.text("dynamic_re.protocols.bytes"))
                .body([detail::hex_view(app, cx, v, bytes_w)])
                .build(t),
        ),
        None => (
            ui::part("protocols-fields-part")
                .title(cx.text("dynamic_re.protocols.fields"))
                .body([ui::empty_state(
                    cx,
                    "protocols-fields-empty",
                    cx.text("dynamic_re.protocols.no_message"),
                    Some(cx.text("dynamic_re.protocols.no_message_fields")),
                    None,
                )])
                .build(t),
            ui::part("protocols-bytes-part")
                .title(cx.text("dynamic_re.protocols.bytes"))
                .body([ui::empty_state(
                    cx,
                    "protocols-bytes-empty",
                    cx.text("dynamic_re.protocols.no_message"),
                    Some(cx.text("dynamic_re.protocols.no_message_bytes")),
                    None,
                )])
                .build(t),
        ),
    }
}

fn send_part(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let status = run::tone_of(cx, app);
    let strip = ui::part::title_strip(
        t,
        "protocols-send-part-strip",
        Some(cx.text("dynamic_re.protocols.replay_fuzz")),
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
        Some(cx.text("dynamic_re.tab.results")),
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
        cx.text("dynamic_re.protocols.framing_kind"),
        [
            cx.text("dynamic_re.protocols.length"),
            "TLV",
            cx.text("dynamic_re.protocols.delimiter"),
            cx.text("dynamic_re.protocols.fixed"),
        ],
    )
    .selected(Some(f.kind))
    .on_select(|s: &mut App, _, i| s.dynamic_re.protocols.form.kind = i)
    .build(cx);
    let number =
        |key: &'static str, label: &str, value: &str, set: fn(&mut FramingForm, String)| {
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
        cx.text("dynamic_re.protocols.width"),
        WIDTHS.map(|w| {
            cx.plural(
                "dynamic_re.protocols.bytes_wide",
                f64::from(w),
                &[("count", &w)],
            )
        }),
    )
    .selected(Some(f.width))
    .on_select(|s: &mut App, _, i| s.dynamic_re.protocols.form.width = i)
    .build(cx);
    let endian = ui::segmented(
        "protocols-form-endian",
        cx.text("dynamic_re.protocols.byte_order"),
        ["Big endian", "Little endian"],
    )
    .selected(Some(usize::from(!f.big)))
    .on_select(|s: &mut App, _, i| s.dynamic_re.protocols.form.big = i == 0)
    .build(cx);
    let counts = ui::segmented(
        "protocols-form-counts",
        cx.text("dynamic_re.protocols.counts"),
        [
            cx.text("dynamic_re.protocols.after_field"),
            cx.text("dynamic_re.protocols.whole_message"),
        ],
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
                    cx.text("dynamic_re.protocols.length_at"),
                    &f.offset,
                    |f, v| f.offset = v,
                ))
                .child(form::field(
                    cx,
                    "protocols-form-width-field",
                    cx.text("dynamic_re.protocols.width"),
                    widths,
                ))
                .child(endian)
                .child(counts);
        }
        1 => {
            panel = panel
                .child(number(
                    "protocols-form-type",
                    cx.text("dynamic_re.protocols.type_width"),
                    &f.type_width,
                    |f, v| f.type_width = v,
                ))
                .child(form::field(
                    cx,
                    "protocols-form-width-field",
                    cx.text("dynamic_re.protocols.width"),
                    widths,
                ))
                .child(endian);
        }
        2 => {
            panel = panel.child(number(
                "protocols-form-delimiter",
                cx.text("dynamic_re.protocols.delimiter_bytes"),
                &f.delimiter,
                |f, v| f.delimiter = v,
            ));
        }
        _ => {
            panel = panel.child(number(
                "protocols-form-size",
                cx.text("dynamic_re.protocols.message_size"),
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
    let apply = ui::button(
        cx,
        "protocols-form-apply",
        cx.text("dynamic_re.protocols.apply"),
        Kind::Quiet,
    )
    .on_press(|s: &mut App, _| apply_form(s))
    .build(cx);
    let captured = ui::button(
        cx,
        "protocols-form-captured",
        cx.text("dynamic_re.protocols.per_packet"),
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
            col()
                .w_full()
                .gap(tk.gap)
                .child(row().gap(tk.gap).child(apply).child(captured))
                .child(ui::text::caption(t, cx.text("dynamic_re.protocols.tlv_help")).max_lines(3)),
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
    let select = ui::select(
        "protocols-paste-format",
        cx.text("dynamic_re.protocols.format"),
    )
    .options(PASTE_FORMATS.map(|key| cx.text(key).to_string()))
    .selected(Some(st.paste_format))
    .open(st.paste_format_open)
    .on_open(|s: &mut App, open| s.dynamic_re.protocols.paste_format_open = open)
    .on_choose(|s, i| {
        let st = &mut s.dynamic_re.protocols;
        st.paste_format = i;
        st.paste_format_open = false;
    })
    .build(cx);
    let text = ui::text_area(
        "protocols-paste-text",
        cx.text("dynamic_re.protocols.capture_text"),
        st.paste.clone(),
    )
    .placeholder(cx.text("dynamic_re.protocols.paste_hint"))
    .mono()
    .height(200.0)
    .on_change(|s: &mut App, _, v| s.dynamic_re.protocols.paste = v)
    .build(cx);
    ui::dialog(
        "protocols-paste-dialog",
        cx.text("dynamic_re.protocols.paste_title"),
    )
    .width(560.0)
    .field(form::field(
        cx,
        "protocols-paste-format-field",
        cx.text("dynamic_re.protocols.format"),
        select,
    ))
    .field(text)
    .focus("protocols-paste-text:area")
    .primary(cx.text("dynamic_re.protocols.load"), |s: &mut App, _| {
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
        "dynamic_re.protocols.limit_live",
        "dynamic_re.protocols.limit_tls",
        "dynamic_re.protocols.limit_fragments",
        "dynamic_re.protocols.limit_tcp",
        "dynamic_re.protocols.limit_raw",
        "dynamic_re.protocols.limit_fields",
        "dynamic_re.protocols.limit_send",
    ];
    let mut body = col().w_full().gap(8.0);
    for line in LIMITS {
        body = body.child(ui::text::body(t, cx.text(line)));
    }
    ui::dialog(
        "protocols-limits-dialog",
        cx.text("dynamic_re.protocols.not_supported"),
    )
    .width(520.0)
    .field(body)
    .close_only(cx.text("ui.close"))
    .on_dismiss(|s: &mut App, _| s.dynamic_re.protocols.panel = Panel::None)
    .build(cx)
}
