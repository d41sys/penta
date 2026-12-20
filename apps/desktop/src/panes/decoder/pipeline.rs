//! The Pipeline: the input beside the output on the first row, the chain's steps below, and
//! "Add step" directly under the last step.

use proxy::DecoderStep;
use proxy::decoder::is_printable_text;
use proxy::decoder_crypto::AesMode;
use weft::kit::Tone;
use weft::{Align, Builtin, Cx, El, col, row, wrap_row};

use super::{
    ByteView, Field, MAX_OUTPUT_PREVIEW_BYTES, Open, STEP_SPECS, StepKind, format_hex_spaced,
    input_size_label, move_step, muted_label, opener, preview_text, remove_step, render_bytes,
    set_input, set_step_field, set_step_op, toggle_expanded, toggle_step_padding,
    use_bytes_as_input,
};
use crate::App;
use crate::panes::Pane;
use ui::part::title_strip;
use ui::{self, FadeScroll, Kind, Size, Tokens, space};

/// The room a step's number takes, and the widest its operation select grows.
const STEP_NUM_W: f32 = 24.0;
const STEP_OP_MAX_W: f32 = 200.0;
/// The bytes of a step's output looked at to tell text from binary, and the most of it a step's
/// preview draws before its ellipsis.
const PROBE_BYTES: usize = 4096;
const PREVIEW_BYTES: usize = 256;
/// The whole output of an open step grows with its text up to this, then scrolls.
const OPEN_MAX_H: f32 = 160.0;

pub(super) fn view(app: &App, size: Size, cx: &Cx) -> El<App> {
    let d = &app.decoder;
    let rows = ui::split(
        "decoder-rows",
        "Resize the input and output and the steps",
        &d.rows_split,
        app.body_span(cx, Pane::Decoder),
    )
    .over(if size == Size::Compact { 0.6 } else { 0.42 });
    let io = ui::split(
        "decoder-io",
        "Resize the input and the output",
        &d.io_split,
        rows.layout().first,
    )
    .min(240.0, 240.0)
    .stack(size == Size::Compact);
    let room = io.layout();
    let io = io.build(
        cx,
        input_part(app, room.first.0, cx),
        output_part(app, room.second.0, cx),
        |s| &mut s.decoder.io_split,
    );
    rows.build(cx, io, steps_part(app, size, cx), |s| {
        &mut s.decoder.rows_split
    })
    .w_full()
    .grow(1.0)
    .h(0.0)
}

/// A part narrower than this keeps its size out of its strip.
const COUNT_MIN_W: f32 = 460.0;

/// Text or Hex for the input (`Open::InputView`) or the output (`Open::OutputView`).
fn format_toggle(
    key: &str,
    label: &str,
    view: ByteView,
    size: Size,
    open: Open,
    app: &App,
    cx: &Cx,
) -> El<App> {
    ui::segmented(key, label, ["Text", "Hex"])
        .selected(Some(usize::from(view == ByteView::Hex)))
        .on_select(move |s: &mut App, _, i| {
            let next = if i == 1 {
                ByteView::Hex
            } else {
                ByteView::Text
            };
            if open == Open::InputView {
                super::switch_input_view(s, next);
            } else {
                s.decoder.output_view = Some(next);
                s.decoder.open = None;
            }
        })
        .fold(size, app.decoder.open == Some(open), opener(open))
        .build(cx)
}

fn input_part(app: &App, room: f32, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let d = &app.decoder;
    let size = Size::of(room);
    let strip = title_strip(
        t,
        "decoder-input-strip",
        Some("Input"),
        (room >= COUNT_MIN_W)
            .then(|| input_size_label(d))
            .as_deref(),
        None,
        [
            format_toggle(
                "decoder-input-view",
                "Input format",
                d.input_view,
                size,
                Open::InputView,
                app,
                cx,
            ),
            ui::icon_button(cx, "decoder-copy-input", "Copy input", Builtin::Copy)
                .on_press(|s: &mut App, act| {
                    act.copy(s.decoder.input.clone());
                    s.toast(Tone::Neutral, "Copied decoder input.");
                })
                .build(cx),
        ],
    );
    let mut well = col().w_full().grow(1.0).min_h(0.0);
    if let Some(err) = &d.pipeline_error {
        well = well.child(
            ui::text::label(t, err.clone())
                .key("decoder-input-error")
                .color(t.colors.danger)
                .pad_xy(Tokens::of(t).inset, space::SM),
        );
    }
    let editor = ui::text_area("decoder-input", "Decoder input", &d.input)
        .placeholder(if d.input_view == ByteView::Hex {
            "48 65 6c 6c 6f"
        } else {
            "Paste text to encode, decode, or hash"
        })
        .mono()
        .fill()
        .on_change(|s: &mut App, _, v: String| set_input(s, &v))
        .build(cx);
    ui::part("decoder-input")
        .bar(strip)
        .well(well.child(editor))
        .build(t)
}

fn output_part(app: &App, room: f32, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let d = &app.decoder;
    let size = Size::of(room);
    let view = d.effective_output_view();
    let bytes = &d.pipeline_result.final_output.0;
    let (mut text, shown) = preview_text(bytes, view, MAX_OUTPUT_PREVIEW_BYTES);
    if view == ByteView::Hex {
        text = hex_rows(&bytes[..shown]);
    }
    let count = if shown < bytes.len() {
        format!("first {shown} of {} B", bytes.len())
    } else {
        format!("{} B", bytes.len())
    };
    let strip = title_strip(
        t,
        "decoder-output-strip",
        Some("Output"),
        (room >= COUNT_MIN_W).then_some(count.as_str()),
        None,
        [
            format_toggle(
                "decoder-output-view",
                "Output format",
                view,
                size,
                Open::OutputView,
                app,
                cx,
            ),
            use_output(cx, room, bytes.is_empty()),
            ui::icon_button(cx, "decoder-copy-output", "Copy output", Builtin::Copy)
                .disabled(bytes.is_empty())
                .on_press(|s: &mut App, act| {
                    let d = &s.decoder;
                    act.copy(render_bytes(
                        &d.pipeline_result.final_output.0,
                        d.effective_output_view(),
                    ));
                    s.toast(Tone::Neutral, "Copied decoder output.");
                })
                .build(cx),
        ],
    );
    let well = if text.is_empty() {
        col()
            .key("decoder-output-empty")
            .w_full()
            .grow(1.0)
            .pad_xy(Tokens::of(t).inset, space::MD)
            .child(
                muted_label(
                    t,
                    "The output appears here as you edit the input or the steps.",
                )
                .w_full()
                .max_lines(3)
                .wrap(true),
            )
    } else {
        let version = ui::text_version(&text);
        col()
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .child(ui::code_view("decoder-output", text, version).build(cx))
    };
    ui::part("decoder-output").bar(strip).well(well).build(t)
}

/// Make the output the input: a button with words where there is room, else an icon with a
/// tooltip.
fn use_output(cx: &Cx, room: f32, empty: bool) -> El<App> {
    let press = |s: &mut App, _: &mut weft::Act| {
        let bytes = s.decoder.pipeline_result.final_output.0.clone();
        use_bytes_as_input(s, bytes);
    };
    if room >= 560.0 {
        ui::button(cx, "decoder-use-output", "Use as input", Kind::Ghost)
            .disabled(empty)
            .on_press(press)
            .build(cx)
    } else {
        ui::icon_button(cx, "decoder-use-output", "Use as input", Builtin::Upload)
            .disabled(empty)
            .on_press(press)
            .build(cx)
    }
}

fn steps_part(app: &App, size: Size, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let d = &app.decoder;
    let count = d.steps.len();
    let strip = title_strip(
        t,
        "decoder-steps-strip",
        Some("Steps"),
        Some(&format!(
            "{count} {}",
            if count == 1 { "step" } else { "steps" }
        )),
        None,
        [],
    );
    let mut chain = col()
        .key("decoder-step-chain")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "decoder-steps-scroll", ui::Surface::Island)
        .pad_xy(tk.inset, space::SM)
        .gap(tk.gap);
    if d.steps.is_empty() {
        chain = chain.child(
            muted_label(
                t,
                "No steps yet. Add a step below, or press Smart decode to find the layers.",
            )
            .key("decoder-chain-empty")
            .shrink(1.0),
        );
    }
    for (idx, step) in d.steps.iter().enumerate() {
        if idx > 0 {
            chain = chain.child(ui::divider(t));
        }
        chain = chain.child(step_block(app, idx, step, size, cx));
    }
    let add = ui::select("decoder-add-step", "Add step")
        .options(STEP_SPECS.iter().map(|(_, l)| *l))
        .selected(None)
        .open(d.open == Some(Open::AddStep))
        .on_open(opener(Open::AddStep))
        .on_choose(|s: &mut App, op| super::add_step(s, op))
        .max_w(STEP_OP_MAX_W)
        .build(cx);
    ui::part("decoder-steps")
        .bar(strip)
        .body([chain.child(add)])
        .build(t)
}

/// One step: its number, operation, the actions on it, its fields, and under them what the step
/// put out (or why it failed), bounded to a line or two.
fn step_block(app: &App, idx: usize, step: &DecoderStep, size: Size, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let d = &app.decoder;
    let n = idx + 1;
    let last = d.steps.len().saturating_sub(1);
    let traced = d
        .pipeline_result
        .steps
        .iter()
        .find(|st| st.step_index == idx);

    let op = ui::select(
        &format!("decoder-step-op-{idx}"),
        &format!("Step {n} operation"),
    )
    .options(STEP_SPECS.iter().map(|(_, l)| *l))
    .selected(Some(StepKind::of(step).index()))
    .open(d.open == Some(Open::StepOp(idx)))
    .on_open(opener(Open::StepOp(idx)))
    .on_choose(move |s: &mut App, op| set_step_op(&mut s.decoder, idx, op))
    .max_w(STEP_OP_MAX_W)
    .build(cx);

    let use_btn = ui::icon_button(
        cx,
        &format!("decoder-step-use-{idx}"),
        &format!("Use step {n} output as input"),
        Builtin::Upload,
    )
    .disabled(traced.is_none_or(|st| st.error.is_some()))
    .on_press(move |s: &mut App, _| {
        let bytes = s
            .decoder
            .pipeline_result
            .steps
            .iter()
            .find(|st| st.step_index == idx)
            .map(|st| st.output.0.clone());
        if let Some(bytes) = bytes {
            use_bytes_as_input(s, bytes);
        }
    })
    .build(cx);

    let stacked = size != Size::Wide;
    let size_figure = traced.map(|st| {
        ui::text::figure(t, format!("{} B", st.output.0.len()))
            .color(t.colors.text_muted)
            .shrink(0.0)
    });
    let up = ui::icon_button(
        cx,
        &format!("decoder-step-up-{idx}"),
        &format!("Move step {n} up"),
        Builtin::ArrowUp,
    )
    .disabled(idx == 0)
    .on_press(move |s: &mut App, _| move_step(&mut s.decoder, idx, true))
    .build(cx);
    let down = ui::icon_button(
        cx,
        &format!("decoder-step-down-{idx}"),
        &format!("Move step {n} down"),
        Builtin::ArrowDown,
    )
    .disabled(idx >= last)
    .on_press(move |s: &mut App, _| move_step(&mut s.decoder, idx, false))
    .build(cx);
    let remove = ui::icon_button(
        cx,
        &format!("decoder-remove-step-{idx}"),
        &format!("Remove step {n}"),
        Builtin::Close,
    )
    .on_press(move |s: &mut App, _| remove_step(s, idx))
    .build(cx);

    let mut line = row()
        .key(format!("decoder-step-{idx}"))
        .w_full()
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            ui::text::figure(t, n.to_string())
                .color(t.colors.text_muted)
                .w(STEP_NUM_W)
                .shrink(0.0),
        )
        .child(col().w(0.0).grow(1.0).min_w(0.0).child(op));
    let mut actions = None;
    if stacked {
        let mut more = wrap_row()
            .key(format!("decoder-step-actions-{idx}"))
            .w_full()
            .gap(tk.gap)
            .align(Align::Center);
        if let Some(f) = size_figure {
            more = more.child(f);
        }
        actions = Some(more.child(use_btn).child(up).child(down).child(remove));
    } else {
        if let Some(f) = size_figure {
            line = line.child(f);
        }
        line = line.child(use_btn).child(up).child(down).child(remove);
    }

    let mut block = col()
        .key(format!("decoder-step-block-{idx}"))
        .w_full()
        .gap(space::XS)
        .child(line)
        .children(actions);
    if let Some(fields) = step_fields(idx, step, size, cx) {
        block = block.child(fields);
    }
    block.child(preview(app, idx, size, cx))
}

/// The HMAC secret, or the AES key, IV and padding, on a line under the operation.
fn step_fields(idx: usize, step: &DecoderStep, size: Size, cx: &Cx) -> Option<El<App>> {
    let tk = Tokens::of(cx.theme());
    let field = |key: &str, label: &str, value: &str, which: Field| {
        ui::field(
            cx,
            &format!("decoder-step-{key}-{idx}"),
            label,
            value.to_string(),
        )
        .placeholder(label)
        .on_change(move |s: &mut App, _, v| set_step_field(&mut s.decoder, idx, which, v))
        .build(cx)
        .w(0.0)
        .grow(1.0)
        .min_w(0.0)
    };
    let mut line = if size == Size::Compact {
        col().w_full().gap(tk.gap)
    } else {
        row().w_full().gap(tk.gap).align(Align::Center)
    }
    .key(format!("decoder-step-fields-{idx}"))
    .pad_start(STEP_NUM_W + tk.gap);
    match step {
        DecoderStep::HmacSha256 { secret } | DecoderStep::Hmac { secret, .. } => {
            line = line.child(field("secret", "HMAC secret", secret, Field::Secret));
        }
        DecoderStep::Aes {
            mode,
            key_hex,
            iv_hex,
            padding,
            ..
        } => {
            line = line.child(field("key", "Key (hex)", key_hex, Field::Key));
            if *mode != AesMode::Ecb {
                let label = if *mode == AesMode::Gcm {
                    "Nonce, 12 bytes (hex)"
                } else {
                    "IV, 16 bytes (hex)"
                };
                line = line.child(field("iv", label, iv_hex, Field::Iv));
            }
            if *mode != AesMode::Gcm {
                line = line.child(
                    ui::checkbox(format!("decoder-step-padding-{idx}"), "PKCS#7 padding")
                        .state(*padding)
                        .on_change(move |s: &mut App, _, _| {
                            toggle_step_padding(&mut s.decoder, idx);
                        })
                        .build(cx)
                        .shrink(0.0),
                );
            }
        }
        _ => return None,
    }
    Some(line)
}

/// What step `idx` put out: a line or two cut with an ellipsis (binary as hex), Copy and a way
/// to open the whole value under it; or why it failed.
fn preview(app: &App, idx: usize, size: Size, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let d = &app.decoder;
    let key = format!("decoder-trace-step-{idx}");
    let indent = STEP_NUM_W + tk.gap;
    let traced = d
        .pipeline_result
        .steps
        .iter()
        .find(|st| st.step_index == idx);
    let words = |e: El<App>| {
        e.w(0.0)
            .grow(1.0)
            .min_w(0.0)
            .max_lines(2)
            .wrap(true)
            .break_words(true)
    };
    let Some(st) = traced else {
        return row().key(key).w_full().pad_start(indent).child(words(
            ui::text::label(t, "No output: the input or an earlier step failed.")
                .color(t.colors.text_muted),
        ));
    };
    if let Some(err) = &st.error {
        return row().key(key).w_full().pad_start(indent).child(words(
            ui::text::label(t, err.clone()).color(t.colors.danger),
        ));
    }
    let bytes = &st.output.0;
    let view = classify(bytes);
    let (head, used) = preview_text(bytes, view, PREVIEW_BYTES);
    let cut = if used < bytes.len() { "…" } else { "" };
    let one_line: String = head
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .chain(cut.chars())
        .collect();
    let shown = if bytes.is_empty() {
        ui::text::data_muted(t, "Empty output")
    } else {
        ui::text::data_muted(t, one_line)
    };
    let open = d.expanded == Some(idx);
    let copy = bytes.clone();
    let mut line = row()
        .key(key)
        .w_full()
        .pad_start(indent)
        .gap(tk.gap)
        .align(Align::Center)
        .child(words(shown))
        .child(
            ui::icon_button(
                cx,
                &format!("decoder-step-expand-{idx}"),
                if open {
                    "Hide the whole output"
                } else {
                    "Show the whole output"
                },
                if open {
                    Builtin::ChevronUp
                } else {
                    Builtin::ChevronDown
                },
            )
            .disabled(bytes.is_empty())
            .on_press(move |s: &mut App, _| toggle_expanded(&mut s.decoder, idx))
            .build(cx)
            .shrink(0.0),
        )
        .child(
            ui::icon_button(
                cx,
                &format!("decoder-step-copy-{idx}"),
                "Copy the whole output",
                Builtin::Copy,
            )
            .disabled(bytes.is_empty())
            .on_press(move |s: &mut App, act| {
                act.copy(render_bytes(&copy, classify(&copy)));
                s.toast(Tone::Neutral, "Copied the step's output.");
            })
            .build(cx)
            .shrink(0.0),
        );
    if size == Size::Compact {
        line = line.pad_end(0.0);
    }
    if !open {
        return line;
    }
    let (full, _) = preview_text(bytes, view, MAX_OUTPUT_PREVIEW_BYTES);
    let version = ui::text_version(&full);
    col().w_full().gap(space::XS).child(line).child(
        row().w_full().pad_start(indent).child(
            ui::code_view(format!("decoder-step-full-{idx}"), full, version)
                .max_height(OPEN_MAX_H)
                .build(cx),
        ),
    )
}

/// Hex in rows of 16 bytes, so a long value reads down the well instead of along one line.
fn hex_rows(bytes: &[u8]) -> String {
    bytes
        .chunks(16)
        .map(format_hex_spaced)
        .collect::<Vec<_>>()
        .join("\n")
}

/// Text when the start of `bytes` is printable text, else hex: binary is never drawn as text.
fn classify(bytes: &[u8]) -> ByteView {
    let mut head = &bytes[..bytes.len().min(PROBE_BYTES)];
    if head.len() < bytes.len()
        && let Err(e) = std::str::from_utf8(head)
        && e.error_len().is_none()
    {
        head = &head[..e.valid_up_to()];
    }
    if is_printable_text(head) {
        ByteView::Text
    } else {
        ByteView::Hex
    }
}
