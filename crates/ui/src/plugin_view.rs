//! Native Weft renderer for bounded plugin `UiNode` trees (`penta-protocol`), used by
//! custom Luau plugin panes, HTTP message inspectors, and Terminal Security Command Lenses.

use protocol::{UiKind, UiLimits, UiNode, UiTone};
use weft::kit::Tone;
use weft::{Align, Cx, El, col, el, row};

use crate::{self as ui, Tokens, space, text};

fn map_tone(tone: UiTone) -> Tone {
    match tone {
        UiTone::Neutral | UiTone::Muted => Tone::Neutral,
        UiTone::Accent | UiTone::Info => Tone::Accent,
        UiTone::Success => Tone::Success,
        UiTone::Warning => Tone::Warning,
        UiTone::Danger => Tone::Danger,
    }
}

/// Render a validated [`UiNode`] tree onto native Weft elements (`El<App>`).
/// Refuses trees exceeding [`UiLimits::default`] bounds fail-closed with a warning banner.
pub fn render_ui_node<S: ui::UiState>(node: &UiNode, cx: &Cx) -> El<S> {
    if let Err(err) = node.validate_bounds(UiLimits::default()) {
        return ui::empty_state(
            cx,
            "plugin-ui-bounds-error",
            cx.text("ui.plugin_rejected"),
            Some(&err.to_string()),
            None,
        );
    }
    render_inner(node, cx)
}

fn render_inner<S: ui::UiState>(node: &UiNode, cx: &Cx) -> El<S> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let label = node.label.as_deref().unwrap_or_default();

    match node.kind {
        UiKind::Col | UiKind::Section | UiKind::List | UiKind::Tabs => {
            let mut box_el = col().w_full().gap(space::SM);
            if !label.is_empty() {
                box_el = box_el.child(text::label(t, label));
            }
            for child in &node.children {
                box_el = box_el.child(render_inner(child, cx));
            }
            box_el
        }
        UiKind::Row | UiKind::Split => {
            let mut box_el = row().w_full().gap(space::SM).align(Align::Center);
            for child in &node.children {
                box_el = box_el.child(render_inner(child, cx));
            }
            box_el
        }
        UiKind::Card => {
            let mut box_el = col()
                .w_full()
                .pad_xy(space::MD, space::SM)
                .gap(space::SM)
                .radius(tk.radius.control)
                .fill(t.colors.raised)
                .border(1.0, t.colors.line);
            if !label.is_empty() {
                box_el = box_el.child(text::label(t, label).color(t.colors.text_strong));
            }
            for child in &node.children {
                box_el = box_el.child(render_inner(child, cx));
            }
            box_el
        }
        UiKind::Text | UiKind::Markdown => {
            let mut line = text::body(t, label);
            if node.tone == UiTone::Muted {
                line = line.color(t.colors.text_muted);
            } else if node.tone == UiTone::Danger {
                line = line.color(t.colors.danger);
            }
            line
        }
        UiKind::Code => el()
            .w_full()
            .pad_xy(space::SM, space::XS)
            .radius(tk.radius.control)
            .fill(ui::color::well(t))
            .child(text::data(t, label).selectable()),
        UiKind::Badge => ui::tag(cx, label, map_tone(node.tone)),
        UiKind::KeyValue => {
            let val = node
                .props
                .get("value")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            row()
                .w_full()
                .gap(space::SM)
                .align(Align::Center)
                .child(text::label(t, label).color(t.colors.text_muted))
                .child(text::data(t, val).grow(1.0).min_w(0.0))
        }
        UiKind::Table | UiKind::VirtualTable => {
            let columns: Vec<String> = node
                .props
                .get("columns")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            let rows: Vec<Vec<String>> = node
                .props
                .get("rows")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .take(200)
                        .filter_map(|r| {
                            r.as_array().map(|cells| {
                                cells
                                    .iter()
                                    .map(|c| c.as_str().unwrap_or_default().to_string())
                                    .collect()
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            let mut tbl = col().w_full().gap(space::XXS);
            if !columns.is_empty() {
                let mut hdr = row().w_full().gap(space::MD).pad_xy(space::XS, space::XXS);
                for col_name in &columns {
                    hdr = hdr.child(
                        text::label(t, col_name.as_str())
                            .color(t.colors.text_muted)
                            .grow(1.0)
                            .min_w(0.0),
                    );
                }
                tbl = tbl.child(hdr).child(ui::divider(t));
            }
            for r in rows {
                let mut line = row().w_full().gap(space::MD).pad_xy(space::XS, space::XXS);
                for cell in r {
                    line = line.child(text::data(t, cell).max_lines(1).grow(1.0).min_w(0.0));
                }
                tbl = tbl.child(line);
            }
            tbl
        }
        UiKind::Button => {
            let key = node.key.as_deref().unwrap_or("plugin-btn");
            let action_label = node
                .on_click
                .as_ref()
                .map(|a| a.id.clone())
                .unwrap_or_else(|| label.to_string());
            let said = cx.format("ui.plugin_action", &[("action", &action_label)]);
            ui::button(cx, key, label, ui::Kind::Quiet)
                .on_press(move |s: &mut S, _| {
                    s.toast(Tone::Neutral, said.clone());
                })
                .build(cx)
        }
        UiKind::Empty => ui::empty_state(
            cx,
            node.key.as_deref().unwrap_or("plugin-empty"),
            if label.is_empty() {
                cx.text("ui.empty")
            } else {
                label
            },
            None,
            None,
        ),
        UiKind::Input | UiKind::Select | UiKind::Switch | UiKind::Progress => text::label(t, label),
    }
}
