//! The Pipeline: the input beside the output on the first row, the chain's steps below, with
//! the common codecs one press away over the chain and every operation in the strip's select.

use proxy::DecoderStep;
use proxy::decoder::is_printable_text;
use proxy::decoder_crypto::AesMode;
use weft::kit::Tone;
use weft::{Align, Builtin, Cx, El, Role, col, row, wrap_row};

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
        cx.text("decoder.resize_rows"),
        &d.rows_split,
        app.body_span(cx, Pane::Decoder),
    )
    .over(if size == Size::Compact { 0.6 } else { 0.42 });
    let io = ui::split(
        "decoder-io",
        cx.text("decoder.resize_io"),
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
    let width = app.body_box(cx, Pane::Decoder).0;
    rows.build(cx, io, steps_part(app, size, width, cx), |s| {
        &mut s.decoder.rows_split
    })
    .w_full()
    .grow(1.0)
    .h(0.0)
}

/// A part narrower than this keeps its size out of its strip.
const COUNT_MIN_W: f32 = 300.0;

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
    ui::segmented(key, label, [cx.text("decoder.view_text"), "Hex"])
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
        Some(cx.text("decoder.input")),
        (room >= COUNT_MIN_W)
            .then(|| input_size_label(cx.strings(), d))
            .as_deref(),
        None,
        [
            format_toggle(
                "decoder-input-view",
                cx.text("decoder.input_format"),
                d.input_view,
                size,
                Open::InputView,
                app,
                cx,
            ),
            ui::icon_button(
                cx,
                "decoder-copy-input",
                cx.text("decoder.copy_input"),
                Builtin::Copy,
            )
            .on_press(|s: &mut App, act| {
                act.copy(s.decoder.input.clone());
                s.toast(Tone::Neutral, s.text("decoder.toast.copied_input"));
            })
            .build(cx),
        ],
    );
    let mut well = col().w_full().grow(1.0).min_h(0.0);
    if let Some(err) = &d.pipeline_error {
        well = well.child(
            ui::text::label(t, err.say(|key, args| cx.format(key, args)))
                .key("decoder-input-error")
                .color(t.colors.danger)
                .pad_xy(Tokens::of(t).inset, space::SM),
        );
    }
    let editor = ui::text_area("decoder-input", cx.text("decoder.input_name"), &d.input)
        .placeholder(if d.input_view == ByteView::Hex {
            "48 65 6c 6c 6f"
        } else {
            cx.text("decoder.paste")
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
    let bytes = d.output();
    let (mut text, shown) = preview_text(bytes, view, MAX_OUTPUT_PREVIEW_BYTES);
    if view == ByteView::Hex {
        text = hex_rows(&bytes[..shown]);
    }
    let failed = d.failed_step().map(|(i, err)| match d.steps.get(i) {
        Some(step) => {
            let op = STEP_SPECS[StepKind::of(step).index()].1;
            // The codec's message often opens with the words the sentence already says.
            let err = err.to_string();
            let err = err
                .strip_prefix(op)
                .and_then(|rest| rest.strip_prefix(" failed: "))
                .unwrap_or(&err);
            app.format(
                "decoder.output_failed",
                &[("n", &(i + 1)), ("op", &op), ("error", &err)],
            )
        }
        None => err.to_string(),
    });
    let count = if shown < bytes.len() {
        cx.format(
            "decoder.first_of",
            &[("shown", &shown), ("total", &bytes.len())],
        )
    } else {
        format!("{} B", bytes.len())
    };
    let strip = title_strip(
        t,
        "decoder-output-strip",
        Some(cx.text("decoder.output")),
        (room >= COUNT_MIN_W).then_some(count.as_str()),
        None,
        [
            format_toggle(
                "decoder-output-view",
                cx.text("decoder.output_format"),
                view,
                size,
                Open::OutputView,
                app,
                cx,
            ),
            use_output(cx, room, bytes.is_empty()),
            ui::icon_button(
                cx,
                "decoder-copy-output",
                cx.text("decoder.copy_output"),
                Builtin::Copy,
            )
            .disabled(bytes.is_empty())
            .on_press(|s: &mut App, act| {
                let d = &s.decoder;
                act.copy(render_bytes(d.output(), d.effective_output_view()));
                s.toast(Tone::Neutral, s.text("decoder.toast.copied_output"));
            })
            .build(cx),
        ],
    );
    let tk = Tokens::of(t);
    let words = |e: El<App>| e.w_full().wrap(true).break_words(true);
    let well = col()
        .key("decoder-output")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "decoder-output-scroll", ui::Surface::Well)
        .pad_xy(tk.inset, tk.block)
        .child(if let Some(failed) = failed {
            words(ui::text::body(t, failed))
                .key("decoder-output-error")
                .role(Role::Alert)
                .color(t.colors.danger)
        } else if text.is_empty() {
            words(muted_label(t, cx.text("decoder.output_empty")))
                .key("decoder-output-empty")
                .max_lines(3)
        } else {
            // Long base64 wraps in the well instead of running out of it.
            words(ui::text::data(t, text))
                .key("decoder-output-text")
                .max_lines(u32::MAX)
                .line_height(tk.text.label.line)
                .selectable()
        });
    ui::part("decoder-output").bar(strip).well(well).build(t)
}

/// Make the output the input: a button with words where there is room, else an icon with a
/// tooltip.
fn use_output(cx: &Cx, room: f32, empty: bool) -> El<App> {
    let press = |s: &mut App, _: &mut weft::Act| {
        let bytes = s.decoder.output().to_vec();
        use_bytes_as_input(s, bytes);
    };
    let name = cx.text("decoder.use_as_input");
    if room >= 560.0 {
        ui::button(cx, "decoder-use-output", name, Kind::Ghost)
            .disabled(empty)
            .on_press(press)
            .build(cx)
    } else {
        ui::icon_button(cx, "decoder-use-output", name, Builtin::Upload)
            .disabled(empty)
            .on_press(press)
            .build(cx)
    }
}

fn steps_part(app: &App, size: Size, width: f32, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let d = &app.decoder;
    let count = d.steps.len();
    let all = ui::select("decoder-add-step", cx.text("decoder.all_ops"))
        .options(STEP_SPECS.iter().map(|(_, l)| *l))
        .selected(None)
        .open(d.open == Some(Open::AddStep))
        .on_open(opener(Open::AddStep))
        .on_choose_with(|s: &mut App, act, op| super::add_step_shown(s, act, op))
        .max_w(STEP_OP_MAX_W)
        .build(cx)
        .shrink(1.0)
        .min_w(0.0);
    let strip = title_strip(
        t,
        "decoder-steps-strip",
        Some(cx.text("decoder.steps")),
        (width >= COUNT_MIN_W)
            .then(|| cx.plural("decoder.step_count", count as f64, &[("n", &count)]))
            .as_deref(),
        None,
        [all],
    );
    let mut chain = col()
        .key("decoder-step-chain")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "decoder-steps-scroll", ui::Surface::Island)
        .pad_xy(tk.inset, space::SM)
        .gap(tk.gap);
    // Where the codecs wrap to more than a row each, they scroll with the chain.
    let fixed = (width >= QUICK_FIXED_W).then(|| quick_add(app, cx));
    if fixed.is_none() {
        chain = chain.child(quick_add(app, cx).pad_xy(0.0, 0.0));
    }
    if d.steps.is_empty() {
        chain = chain.child(
            muted_label(t, cx.text("decoder.no_steps"))
                .key("decoder-chain-empty")
                .w_full()
                .wrap(true)
                .max_lines(3),
        );
    }
    for (idx, step) in d.steps.iter().enumerate() {
        if idx > 0 {
            chain = chain.child(ui::divider(t));
        }
        chain = chain.child(step_block(app, idx, step, size, cx));
    }
    ui::part("decoder-steps")
        .bar(strip)
        .body(fixed.into_iter().chain([chain]))
        .build(t)
}

/// The least width at which each direction's codecs stand in one row.
const QUICK_FIXED_W: f32 = 600.0;

/// The common codecs, both ways, one press each and always in view over the chain.
const QUICK: [(&str, StepKind, StepKind); 6] = [
    ("Base64", StepKind::Base64Decode, StepKind::Base64Encode),
    (
        "Base64URL",
        StepKind::Base64UrlDecode,
        StepKind::Base64UrlEncode,
    ),
    ("URL", StepKind::UrlDecode, StepKind::UrlEncode),
    ("Hex", StepKind::HexDecode, StepKind::HexEncode),
    ("HTML", StepKind::HtmlDecode, StepKind::HtmlEncode),
    ("Gzip", StepKind::GzipDecompress, StepKind::GzipCompress),
];

fn quick_add(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    // As wide as the longer of the two direction words, so the buttons line up in columns.
    let words = [app.text("decoder.decode"), app.text("decoder.encode")];
    let label_w = words
        .iter()
        .map(|w| ui::text_w(tk.text.label.size, w))
        .fold(0.0, f32::max)
        .ceil();
    let group = |key: &str, word: &str, decode: bool| {
        let mut buttons = wrap_row().grow(1.0).min_w(0.0).gap(tk.gap);
        for (name, de, en) in QUICK {
            let kind = if decode { de } else { en };
            let at = kind.index();
            buttons = buttons.child(
                ui::button(
                    cx,
                    &format!("decoder-add-{key}-{}", name.to_ascii_lowercase()),
                    name,
                    Kind::Quiet,
                )
                .on_press(move |s: &mut App, act| super::add_step_shown(s, act, at))
                .build(cx)
                .label(STEP_SPECS[at].1),
            );
        }
        row()
            .key(format!("decoder-quick-{key}"))
            .gap(tk.gap)
            .align(Align::Start)
            .child(
                muted_label(t, word)
                    .w(label_w)
                    .h(tk.control_h)
                    .line_height(tk.control_h),
            )
            .child(buttons)
    };
    col()
        .key("decoder-quick-add")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, space::SM)
        .gap(tk.block)
        .child(group("decode", &words[0], true))
        .child(group("encode", &words[1], false))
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
        &cx.format("decoder.step.op", &[("n", &n)]),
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
        &cx.format("decoder.step.use", &[("n", &n)]),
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
        ui::text::label(t, format!("{} B", st.output.0.len()))
            .color(t.colors.text_muted)
            .shrink(0.0)
    });
    let up = ui::icon_button(
        cx,
        &format!("decoder-step-up-{idx}"),
        &cx.format("decoder.step.up", &[("n", &n)]),
        Builtin::ArrowUp,
    )
    .disabled(idx == 0)
    .on_press(move |s: &mut App, _| move_step(&mut s.decoder, idx, true))
    .build(cx);
    let down = ui::icon_button(
        cx,
        &format!("decoder-step-down-{idx}"),
        &cx.format("decoder.step.down", &[("n", &n)]),
        Builtin::ArrowDown,
    )
    .disabled(idx >= last)
    .on_press(move |s: &mut App, _| move_step(&mut s.decoder, idx, false))
    .build(cx);
    let remove = ui::icon_button(
        cx,
        &format!("decoder-remove-step-{idx}"),
        &cx.format("decoder.step.remove", &[("n", &n)]),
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
            .pad_start(STEP_NUM_W + tk.gap)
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
            line = line.child(field(
                "secret",
                cx.text("decoder.step.secret"),
                secret,
                Field::Secret,
            ));
        }
        DecoderStep::Aes {
            mode,
            key_hex,
            iv_hex,
            padding,
            ..
        } => {
            line = line.child(field(
                "key",
                cx.text("decoder.step.key"),
                key_hex,
                Field::Key,
            ));
            if *mode != AesMode::Ecb {
                let label = cx.text(if *mode == AesMode::Gcm {
                    "decoder.step.nonce"
                } else {
                    "decoder.step.iv"
                });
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
            ui::text::label(t, cx.text("decoder.step.no_output")).color(t.colors.text_muted),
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
        ui::text::data_muted(t, cx.text("decoder.step.empty"))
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
                cx.text(if open {
                    "decoder.step.hide"
                } else {
                    "decoder.step.show"
                }),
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
                cx.text("decoder.step.copy"),
                Builtin::Copy,
            )
            .disabled(bytes.is_empty())
            .on_press(move |s: &mut App, act| {
                act.copy(render_bytes(&copy, classify(&copy)));
                s.toast(Tone::Neutral, s.text("decoder.step.copied"));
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
