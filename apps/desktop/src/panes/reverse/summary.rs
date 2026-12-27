//! The file summary part (what the file is, how it is protected, where its bytes are random)
//! and the Headers tab (the same in full: protections, signature, libraries, entitlements).

use domain::re::{Arch, Format, Protection, SignatureKind};
use weft::kit::Tone;
use weft::{Align, Cx, El, col, el, row, wrap_row};

use super::{Doc, choose_slice};
use crate::App;
use ui::{self, FadeScroll, Tokens, form, grid, space, text};

pub(super) fn hex(addr: u64) -> String {
    format!("0x{addr:x}")
}

pub(super) fn format_words(f: Format) -> &'static str {
    match f {
        Format::Elf => "ELF",
        Format::MachO => "Mach-O",
        Format::Pe => "PE",
    }
}

pub(super) fn arch_words<'a>(cx: &'a Cx, a: Arch) -> &'a str {
    match a {
        Arch::X86_64 => "x86-64",
        Arch::X86 => "x86",
        Arch::Aarch64 => "AArch64",
        Arch::Other => cx.text("reverse.summary.not_disassembled"),
    }
}

pub(super) fn bytes_words(n: u64) -> String {
    match n {
        n if n >= 1 << 30 => format!("{:.1} GiB", n as f64 / f64::from(1u32 << 30)),
        n if n >= 1 << 20 => format!("{:.1} MiB", n as f64 / f64::from(1u32 << 20)),
        n if n >= 1 << 10 => format!("{:.1} KiB", n as f64 / 1024.0),
        n => format!("{n} B"),
    }
}

/// How a protection reads in a tag: on is good news, off a warning, not checked neutral.
fn protection_tag(cx: &Cx, p: &Protection) -> El<App> {
    let (label, tone) = match p.on {
        Some(true) => (p.name.to_string(), Tone::Success),
        Some(false) => (
            cx.format("reverse.summary.protection_off", &[("name", &p.name)]),
            Tone::Warning,
        ),
        None => (
            cx.format("reverse.summary.protection_unchecked", &[("name", &p.name)]),
            Tone::Neutral,
        ),
    };
    ui::tag(cx, label, tone).tooltip(p.detail.clone())
}

/// The mean entropy of the file, bits per byte.
fn mean_entropy(doc: &Doc) -> f64 {
    let map = doc.bin.entropy_map();
    if map.is_empty() {
        return 0.0;
    }
    map.iter().map(|&e| f64::from(e)).sum::<f64>() / map.len() as f64 / 1000.0
}

/// A strip of the file from first byte to last, a cell for each block, warmer where the bytes
/// are closer to random.
fn entropy_strip(cx: &Cx, doc: &Doc) -> El<App> {
    let t = cx.theme();
    let (calm, hot) = (ui::color::hairline(t), t.colors.warning);
    let cells = doc.bin.entropy_map().iter().map(|&e| {
        el().grow(1.0)
            .h_full()
            .fill(calm.lerp(hot, (f32::from(e) / 8000.0).clamp(0.0, 1.0)))
    });
    row()
        .key("reverse-entropy")
        .w_full()
        .h(10.0)
        .shrink(0.0)
        .gap(0.0)
        .radius(ui::Tokens::of(t).radius.control)
        .clip()
        .children(cells)
        .tooltip(cx.text("reverse.summary.entropy_tip"))
}

/// The summary part: the file's name and facts, the slice picker, the protections.
pub(super) fn part(cx: &Cx, doc: &Doc) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let sum = &doc.summary;
    let name = doc.path.file_name().map_or_else(
        || doc.path.display().to_string(),
        |n| n.to_string_lossy().into(),
    );
    let mut facts = vec![
        ui::tag(cx, format_words(sum.format), Tone::Neutral),
        ui::tag(
            cx,
            format!("{} ({})", sum.machine, arch_words(cx, sum.arch)),
            Tone::Neutral,
        ),
        ui::tag(
            cx,
            cx.format("reverse.summary.bits", &[("bits", &sum.bits)]),
            Tone::Neutral,
        ),
        ui::tag(
            cx,
            cx.text(if sum.big_endian {
                "reverse.summary.big_endian"
            } else {
                "reverse.summary.little_endian"
            })
            .to_string(),
            Tone::Neutral,
        ),
        ui::tag(cx, bytes_words(sum.size), Tone::Neutral),
    ];
    if let Some(e) = sum.entry {
        facts.push(ui::tag(
            cx,
            cx.format("reverse.summary.entry_at", &[("address", &hex(e))]),
            Tone::Neutral,
        ));
    }
    let mut body = col()
        .key("reverse-summary-body")
        .w_full()
        .pad_xy(tk.inset, tk.block)
        .gap(space::SM)
        .child(
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(text::body_strong(t, name).max_lines(1).shrink(0.0))
                .child(
                    text::data_muted(t, doc.path.display().to_string())
                        .max_lines(1)
                        .tooltip(doc.path.display().to_string())
                        .min_w(0.0),
                ),
        );
    if sum.fat_slices.len() > 1 {
        let names: Vec<String> = sum.fat_slices.iter().map(|s| s.arch.clone()).collect();
        body = body.child(
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(text::label(t, cx.text("reverse.summary.universal")))
                .child(
                    ui::segmented("reverse-slice", cx.text("reverse.summary.slice"), names)
                        .selected(sum.selected_slice)
                        .on_select(|app: &mut App, _, i| choose_slice(app, i))
                        .build(cx),
                ),
        );
    }
    // The facts and the protections are one run of tags.
    facts.extend(sum.protections.iter().map(|p| protection_tag(cx, p)));
    body = body.child(
        wrap_row()
            .key("reverse-protections")
            .w_full()
            .gap(space::XS)
            .children(facts),
    );
    body = body.child(entropy_strip(cx, doc)).child(
        text::caption(
            t,
            cx.format(
                "reverse.summary.entropy_line",
                &[
                    ("mean", &format!("{:.2}", mean_entropy(doc))),
                    ("hash", &sum.binary_blake3),
                ],
            ),
        )
        .max_lines(2),
    );
    if doc.bin.signature().is_some() {
        body = body.child(text::caption(t, cx.text("reverse.summary.unverified")));
    }
    for note in &sum.notes {
        body = body.child(
            text::caption(t, note.clone())
                .color(t.colors.warning)
                .max_lines(3),
        );
    }
    ui::part("reverse-summary")
        .title(cx.text("reverse.summary.file"))
        .body([body.grow(1.0).h(0.0).fade_scroll_y(
            cx,
            "reverse-summary-scroll",
            ui::Surface::Island,
        )])
        .build(t)
}

/// The Headers tab: every protection with its detail, the code signature, the libraries.
pub(super) fn headers(cx: &Cx, doc: &Doc) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let ink = grid::Ink::of(t);
    let sum = &doc.summary;
    let mut page = col()
        .key("reverse-headers")
        .w_full()
        .pad_xy(tk.inset, tk.block)
        .gap(space::LG);
    let mut basics = col().w_full().gap(space::XS);
    for (label, value) in [
        (
            cx.text("reverse.headers.format"),
            format_words(sum.format).to_string(),
        ),
        (
            cx.text("reverse.headers.machine"),
            format!("{} ({})", sum.machine, arch_words(cx, sum.arch)),
        ),
        (
            cx.text("reverse.headers.word_size"),
            cx.format("reverse.summary.bits", &[("bits", &sum.bits)]),
        ),
        (
            cx.text("reverse.headers.size"),
            cx.format(
                "reverse.headers.size_bytes",
                &[("size", &bytes_words(sum.size)), ("count", &sum.size)],
            ),
        ),
        (cx.text("reverse.headers.base"), hex(sum.base)),
        (
            cx.text("reverse.headers.entry"),
            sum.entry
                .map_or_else(|| cx.text("reverse.headers.none").to_string(), hex),
        ),
        ("BLAKE3", sum.binary_blake3.clone()),
    ] {
        basics = basics.child(form::fact(t, label, value));
    }
    page = page.child(section(cx, cx.text("reverse.summary.file"), basics));
    let protections = col()
        .w_full()
        .gap(space::XS)
        .children(sum.protections.iter().map(|p| {
            let state = match p.on {
                Some(true) => "reverse.headers.on",
                Some(false) => "reverse.headers.off",
                None => "reverse.headers.not_checked",
            };
            let state = cx.text(state);
            row()
                .w_full()
                .gap(space::SM)
                .align(Align::Start)
                .child(text::label(t, p.name.clone()).w(112.0).shrink(0.0))
                .child(text::body(t, format!("{state}. {}", p.detail)).min_w(0.0))
        }));
    page = page.child(section(
        cx,
        cx.text("reverse.headers.protections"),
        protections,
    ));
    if let Some(sig) = doc.bin.signature() {
        let kind = match sig.kind {
            SignatureKind::AdHoc => cx.text("reverse.headers.adhoc"),
            SignatureKind::Signed => cx.text("reverse.headers.signed"),
        };
        let mut c = col().w_full().gap(space::XS);
        for (label, value) in [
            (cx.text("reverse.headers.kind"), kind.to_string()),
            (
                cx.text("reverse.headers.identifier"),
                sig.identifier.clone(),
            ),
            (
                cx.text("reverse.headers.team"),
                sig.team_id.clone().unwrap_or_default(),
            ),
            (
                cx.text("reverse.headers.flags"),
                format!("0x{:x}", sig.flags),
            ),
            (
                cx.text("reverse.headers.hardened"),
                yes(cx, sig.hardened_runtime).to_string(),
            ),
            (
                cx.text("reverse.headers.library_check"),
                yes(cx, sig.library_validation).to_string(),
            ),
        ] {
            if !value.is_empty() {
                c = c.child(form::fact(t, label, value));
            }
        }
        c = c.child(text::caption(t, cx.text("reverse.headers.read_only")));
        if let Some(xml) = &sig.entitlements {
            c = c.child(
                ui::code_view("reverse-entitlements", xml.as_str(), ui::text_version(xml))
                    .max_height(260.0)
                    .build(cx),
            );
            if sig.entitlements_cut {
                c = c.child(text::caption(t, cx.text("reverse.headers.cut")));
            }
        }
        page = page.child(section(cx, cx.text("reverse.headers.signature"), c));
    }
    if !sum.libraries.is_empty() {
        let libs = col().w_full().gap(space::XXS).children(
            sum.libraries
                .iter()
                .map(|l| grid::mono(&ink, l.clone(), ink.body).w_full()),
        );
        page = page.child(section(cx, cx.text("reverse.headers.libraries"), libs));
    }
    page
}

fn yes<'a>(cx: &'a Cx, on: bool) -> &'a str {
    cx.text(if on {
        "reverse.headers.yes"
    } else {
        "reverse.headers.no"
    })
}

/// A titled block of a page.
fn section(cx: &Cx, title: &str, content: El<App>) -> El<App> {
    col()
        .w_full()
        .gap(space::SM)
        .child(text::body_strong(cx.theme(), title))
        .child(content)
}
