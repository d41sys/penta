//! The chosen message: its field tree and its bytes. A field chosen in the tree lights its
//! bytes; a byte pressed in the dump chooses its field.

use std::rc::Rc;

use domain::protocols::fields::{self, Field, Kind};
use weft::{Align, Cx, El, Justify, Role, col, el, list, row};

use super::model::{Analysis, edit_schema, message_fields};
use crate::App;
use ui::{self, Held, grid};

/// The chosen message, read once when it is chosen.
pub(super) struct View {
    pub(super) at: usize,
    /// The known protocol that decoded it, if any.
    pub(super) protocol: Option<&'static str>,
    pub(super) fields: Vec<Field>,
    pub(super) data: Vec<u8>,
    /// How many messages the guess was made from.
    pub(super) sample: usize,
}

impl View {
    pub(super) fn of(analysis: &Analysis, at: usize) -> Option<View> {
        let m = analysis.messages.get(at)?;
        let (protocol, fields) = message_fields(analysis, at);
        let sample = if protocol.is_some() {
            0
        } else {
            edit_schema(analysis, at).sample
        };
        Some(View {
            at,
            protocol,
            fields,
            data: m.data.clone(),
            sample,
        })
    }
}

/// Most fields drawn; a message with more shows the first of them and says so.
const MAX_FIELDS: usize = 500;

fn kind_key(kind: &Kind) -> &'static str {
    match kind {
        Kind::Constant => "dynamic_re.protocols.kind_constant",
        Kind::Counter { .. } => "dynamic_re.protocols.kind_counter",
        Kind::Length { .. } => "dynamic_re.protocols.kind_length",
        Kind::Checksum(_) => "dynamic_re.protocols.kind_checksum",
        Kind::Enum => "dynamic_re.protocols.kind_enum",
        Kind::Text => "dynamic_re.protocols.kind_text",
        Kind::Variable => "dynamic_re.protocols.kind_variable",
        Kind::Known => "dynamic_re.protocols.kind_decoded",
    }
}

/// The field tree of the chosen message.
pub(super) fn fields_part(app: &App, cx: &Cx, view: &Rc<Held<View>>, room: (f32, f32)) -> El<App> {
    let ink = grid::Ink::under_strip(cx.theme(), ui::Surface::Island);
    let st = &app.dynamic_re.protocols;
    let cols = [
        grid::Col::fill(cx.text("dynamic_re.protocols.field"), 120.0),
        grid::Col::text(cx.text("ui.kind"), 80.0).drops(2),
        grid::Col::num(cx.text("dynamic_re.protocols.offset"), 60.0),
        grid::Col::num(cx.text("dynamic_re.protocols.length"), 60.0),
        grid::Col::text(cx.text("dynamic_re.protocols.field_type"), 120.0).drops(1),
        grid::Col::fill(cx.text("ui.value"), 140.0),
    ];
    let table = grid::Table::new(&ink, &cols).fit(room.0);
    let rows: Vec<El<App>> = view
        .fields
        .iter()
        .take(MAX_FIELDS)
        .enumerate()
        .map(|(i, f)| {
            let edited = st.run.edit_at(f.offset);
            let value = match edited {
                Some(e) => cx.format(
                    "dynamic_re.protocols.edited",
                    &[("hex", &fields::hex(&e.with))],
                ),
                None => f.value.clone(),
            };
            let name = if f.inferred {
                grid::words(&ink, f.name.clone(), ink.body)
            } else {
                grid::words(&ink, f.name.clone(), ink.strong)
            };
            table
                .row(
                    st.field == Some(i),
                    vec![
                        Some(name),
                        Some(grid::words(
                            &ink,
                            cx.text(kind_key(&f.kind)).to_string(),
                            ink.muted,
                        )),
                        Some(grid::figure(&ink, f.offset.to_string())),
                        Some(grid::figure(&ink, f.len.to_string())),
                        Some(grid::words(&ink, f.type_guess.clone(), ink.muted)),
                        Some(grid::mono(&ink, value, ink.body)),
                    ],
                )
                .key(format!("protocols-field-{i}"))
                .on_press(move |s: &mut App| super::select_field(s, i))
        })
        .collect();
    let words = provenance(cx, view);
    let note = if view.fields.len() > MAX_FIELDS {
        cx.format(
            "dynamic_re.protocols.fields_shown",
            &[
                ("shown", &MAX_FIELDS),
                ("total", &view.fields.len()),
                ("words", &words),
            ],
        )
    } else {
        words
    };
    let tree = table.body(
        cx,
        "protocols-fields",
        "protocols-fields-scroll",
        rows,
        Some(note),
    );
    // The strip needs room for rows above it; a short part leaves the reasons to the tooltips.
    let why = st
        .field
        .and_then(|i| view.fields.get(i))
        .filter(|_| room.1 >= 300.0);
    let t = cx.theme();
    let body = match why {
        Some(f) => col().w_full().grow(1.0).h(0.0).child(tree).child(
            ui::strip(cx, "protocols-field-why")
                .child(
                    ui::text::body_strong(t, format!("{}: {}", f.name, cx.text(kind_key(&f.kind))))
                        .min_w(0.0),
                )
                .child(ui::text::body(
                    t,
                    if f.why.is_empty() {
                        cx.text("dynamic_re.protocols.not_guessed").to_string()
                    } else {
                        f.why.clone()
                    },
                )),
        ),
        None => tree,
    };
    ui::part("protocols-fields-part")
        .bar(table.strip(t, "protocols-fields-part-strip"))
        .body([body])
        .build(t)
}

/// What the fields' note says about where they came from.
fn provenance(cx: &Cx, view: &View) -> String {
    match view.protocol {
        Some(name) => cx.format("dynamic_re.protocols.decoded_as", &[("name", &name)]),
        None if view.sample >= 2 => cx.plural(
            "dynamic_re.protocols.guessed_from",
            view.sample as f64,
            &[("count", &view.sample)],
        ),
        None => cx.text("dynamic_re.protocols.too_few").to_string(),
    }
}

// ---- Hex ------------------------------------------------------------------------------

/// A byte's cell width at the dump's text size.
fn cell_w(ink: &grid::Ink) -> f32 {
    ui::text_w(ink.size, "00") + 10.0
}

/// How many bytes a dump row holds in `room` px.
pub(super) fn per_row(ink: &grid::Ink, room: f32) -> usize {
    let cw = cell_w(ink);
    let ascii = ui::text_w(ink.size, "0");
    let fixed = OFFSET_W + 2.0 * ink.inset;
    if room >= fixed + 16.0 * (cw + ascii) {
        16
    } else {
        8
    }
}

const OFFSET_W: f32 = 64.0;

/// The dump of the chosen message, a row of `per_row` bytes at a time, the chosen field's
/// bytes tinted.
pub(super) fn hex_view(app: &App, cx: &Cx, view: &Rc<Held<View>>, room: f32) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let n = per_row(&ink, room);
    let rows = view.data.len().div_ceil(n).max(1);
    let marked = app
        .dynamic_re
        .protocols
        .field
        .and_then(|i| view.fields.get(i))
        .map(Field::range);
    let held = Rc::clone(view);
    let cw = cell_w(&ink);
    let row_h = ink.row_h;
    let body = list(
        "protocols-hex",
        rows,
        |i| format!("protocols-hex-row-{i}"),
        move |_: &App, cx: &Cx, r| {
            let t = cx.theme();
            let ink = grid::Ink::of(t);
            let start = r * n;
            let end = (start + n).min(held.data.len());
            let mut line = row()
                .role(Role::Row)
                .w_full()
                .h(row_h)
                .align(Align::Center)
                .pad_start(ink.inset);
            line = line.child(
                el().w(OFFSET_W)
                    .shrink(0.0)
                    .child(grid::data(&ink, format!("{start:06x}"), ink.muted).w_full()),
            );
            for at in start..start + n {
                let Some(&b) = held.data.get(at) else {
                    line = line.child(el().w(cw).shrink(0.0));
                    continue;
                };
                let lit = marked.as_ref().is_some_and(|m| m.contains(&at));
                let mut cell = el()
                    .key(format!("protocols-byte-{at}"))
                    .w(cw)
                    .h(row_h)
                    .shrink(0.0)
                    .align(Align::Center)
                    .justify(Justify::Center)
                    .cursor(weft::Cursor::Pointer)
                    .on_press(move |s: &mut App| super::select_byte(s, at));
                if lit {
                    cell = cell.fill(ink.selection);
                }
                let color = if lit { ink.strong } else { ink.body };
                cell = cell.child(
                    grid::data(&ink, format!("{b:02x}"), color)
                        .w_full()
                        .grow(0.0)
                        .text_align(weft::TextAlign::Center),
                );
                line = line.child(cell);
            }
            let ascii: String = held.data[start..end]
                .iter()
                .map(|&b| {
                    if (0x20..0x7f).contains(&b) {
                        b as char
                    } else {
                        '.'
                    }
                })
                .collect();
            line.child(el().w(8.0).shrink(0.0))
                .child(grid::data(&ink, ascii, ink.muted).w(0.0).grow(1.0))
        },
    )
    .role(Role::Grid)
    .label(cx.text("dynamic_re.protocols.bytes"))
    .estimate(move |_| row_h)
    .w_full()
    .h_full()
    .scroll()
    .hide_bar_x()
    .hide_bar_y();
    col().w_full().h_full().child(body).children(ui::fades_over(
        cx,
        "protocols-hex",
        ui::Surface::Island,
        0.0,
    ))
}
