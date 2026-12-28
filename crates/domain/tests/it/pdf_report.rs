//! The PDF report, read back by an independent PDF library (`pdf-extract`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::fmt::Write as _;

use domain::{
    BlobStore, EnrichedFinding, FindingRecord, ImageError, ImageSanitizer, MaskRect, PdfBlock,
    Sanitized, Screenshots, WorkspaceStore, export_findings_pdf, export_workspace_attestation,
    export_workspace_pdf, render_pdf,
};
use pdf_extract::content::Content;
use pdf_extract::{
    ColorSpace, Dictionary, Document, MediaBox, Object, OutputDev, OutputError, Transform,
    output_doc,
};
use ttf_parser::{Face, GlyphId};
use unicode_normalization::UnicodeNormalization;

/// A4 and the report's margin, in points.
const PAGE_W: f64 = 595.0;
const MARGIN: f64 = 56.0;

/// One glyph the reader puts on a page.
struct Glyph {
    page: u32,
    x: f64,
    y: f64,
    end: f64,
    text: String,
}

#[derive(Default)]
struct Glyphs {
    page: u32,
    all: Vec<Glyph>,
}

impl OutputDev for Glyphs {
    fn begin_page(
        &mut self,
        page: u32,
        _: &MediaBox,
        _: Option<(f64, f64, f64, f64)>,
    ) -> Result<(), OutputError> {
        self.page = page;
        Ok(())
    }
    fn end_page(&mut self) -> Result<(), OutputError> {
        Ok(())
    }
    fn output_character(
        &mut self,
        trm: &Transform,
        width: f64,
        _: f64,
        font_size: f64,
        text: &str,
    ) -> Result<(), OutputError> {
        self.all.push(Glyph {
            page: self.page,
            x: trm.m31,
            y: trm.m32,
            end: trm.m31 + width * font_size * trm.m11,
            text: text.to_string(),
        });
        Ok(())
    }
    fn begin_word(&mut self) -> Result<(), OutputError> {
        Ok(())
    }
    fn end_word(&mut self) -> Result<(), OutputError> {
        Ok(())
    }
    fn end_line(&mut self) -> Result<(), OutputError> {
        Ok(())
    }
    fn stroke(
        &mut self,
        _: &Transform,
        _: &ColorSpace,
        _: &[f64],
        _: &pdf_extract::Path,
    ) -> Result<(), OutputError> {
        Ok(())
    }
}

fn glyphs(pdf: &str) -> Vec<Glyph> {
    let doc = Document::load_mem(pdf.as_bytes()).expect("a PDF library reads the report");
    let mut out = Glyphs::default();
    output_doc(&doc, &mut out).expect("every page is read");
    out.all
}

/// The text of the glyphs, in the order drawn, with no line or word breaks of the reader's own.
fn text(pdf: &str) -> String {
    glyphs(pdf).iter().map(|g| g.text.as_str()).collect()
}

fn squeeze(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

fn unmasked(text: &str) -> String {
    text.to_string()
}

fn finding(title: &str, summary: &str, poc: &str) -> EnrichedFinding {
    EnrichedFinding {
        verdict: Default::default(),
        screenshots: Vec::new(),
        finding: FindingRecord {
            id: "F-1".into(),
            title: title.into(),
            severity: "high".into(),
            vuln_class: "CWE-79".into(),
            status: "verified".into(),
            asset_id: None,
            traffic_id: None,
            summary: summary.into(),
            poc_script: Some(poc.into()),
            created_at_ms: 1,
        },
        triage: None,
        evidence: Vec::new(),
        cvss4: None,
        retests: Vec::new(),
    }
}

fn report(workspace: &str, items: &[EnrichedFinding]) -> String {
    let report =
        export_findings_pdf(workspace, items, 0, &unmasked).expect("the report is written");
    report.pdf().to_string()
}

const VIETNAMESE: &str =
    "Lỗ hổng chèn mã độc: người dùng được xem hoá đơn của đơn vị khác ở Đà Nẵng";

#[test]
fn vietnamese_in_both_forms_and_latin_extended_read_back_whole() {
    let nfc: String = VIETNAMESE.nfc().collect();
    let nfd: String = VIETNAMESE.nfd().collect();
    assert_ne!(nfc, nfd);
    let latin = "Zażółć gęślą jaźń, Łódź, Œuvre, Ŧ ħ ŋ ș ț";
    let punctuation = "“quoted” ‘single’ – — … • → ← ≤ ≥ ≠ × € ₫ § © ® ™ ° ′ № µ │└─";
    let items = [finding(
        &nfc,
        &format!("{nfd}. {latin}. {punctuation}"),
        &format!("curl -d '{nfd}' https://api.lab/v1\n# {nfc} {latin} {punctuation}"),
    )];
    let pdf = report("lab", &items);
    let read = squeeze(&text(&pdf));
    assert!(!read.contains('?') && !read.contains('\u{fffd}'), "{read}");
    for wanted in [&nfc, &nfd, latin, punctuation] {
        assert!(read.contains(&squeeze(wanted)), "{wanted} in {read}");
    }
}

#[test]
fn long_vietnamese_lines_wrap_inside_the_margins_without_splitting_a_letter() {
    let nfd: String = VIETNAMESE.nfd().collect();
    let spaced = format!("{nfd} ").repeat(40);
    // No spaces: broken by characters.
    let unbroken = squeeze(&spaced);
    let wide = "W".repeat(300);
    let dashes = "— … ".repeat(120);
    let items = [finding(
        &spaced,
        &format!("{spaced}\n{unbroken}\n{wide}\n{dashes}"),
        &format!("{unbroken}\n{wide}"),
    )];
    let pdf = report("lab", &items);
    let all = glyphs(&pdf);
    for g in &all {
        assert!(
            g.x >= MARGIN - 0.1 && g.end <= PAGE_W - MARGIN + 0.1,
            "{:?} at {}..{} on page {}",
            g.text,
            g.x,
            g.end,
            g.page
        );
    }
    // The first glyph of a line is never a combining mark alone.
    let mut before: Option<(u32, f64)> = None;
    for g in &all {
        if before != Some((g.page, g.y)) {
            let first = g.text.chars().next().unwrap_or(' ');
            assert!(
                !unicode_normalization::char::is_combining_mark(first),
                "a line starts with {first:?}"
            );
        }
        before = Some((g.page, g.y));
    }
    assert!(squeeze(&text(&pdf)).contains(&squeeze(&format!("{wide}{dashes}"))));
}

#[test]
fn a_character_outside_the_fonts_is_drawn_as_a_box_and_still_reads_as_itself() {
    let outside = "漏洞 العربية ひら 🔓 ✓ a\u{200b}b \u{202e}c";
    let items = [finding(outside, "plain", "plain")];
    let pdf = report("lab", &items);
    let read = squeeze(&text(&pdf));
    assert!(read.contains(&squeeze(outside)), "{read}");
    assert!(!read.contains('?'));
    // Each takes room on the page, so none is missing from view.
    for g in glyphs(&pdf) {
        if ["漏", "ا", "🔓", "✓", "\u{200b}", "\u{202e}"].contains(&g.text.as_str()) {
            assert!(g.end - g.x > 2.0, "{:?} takes no room", g.text);
        }
    }
}

#[test]
fn the_same_input_gives_the_same_bytes() {
    let items = [finding(VIETNAMESE, "Ω Я → `id`", "curl https://api.lab")];
    let first = report("lab", &items);
    for _ in 0..3 {
        assert_eq!(report("lab", &items), first);
    }
}

// What is drawn, not what the text reads as: each code is followed into the embedded font.

const REGULAR: &[u8] = include_bytes!("../../fonts/NotoSans-Regular.ttf");
const BOLD: &[u8] = include_bytes!("../../fonts/NotoSans-Bold.ttf");
const MONO: &[u8] = include_bytes!("../../fonts/NotoSansMono-Regular.ttf");

/// A glyph's outline as written; empty for one that shows nothing.
#[derive(Default)]
struct Outline(String);

impl ttf_parser::OutlineBuilder for Outline {
    fn move_to(&mut self, x: f32, y: f32) {
        let _ = write!(self.0, "M{x} {y} ");
    }
    fn line_to(&mut self, x: f32, y: f32) {
        let _ = write!(self.0, "L{x} {y} ");
    }
    fn quad_to(&mut self, a: f32, b: f32, x: f32, y: f32) {
        let _ = write!(self.0, "Q{a} {b} {x} {y} ");
    }
    fn curve_to(&mut self, a: f32, b: f32, c: f32, d: f32, x: f32, y: f32) {
        let _ = write!(self.0, "C{a} {b} {c} {d} {x} {y} ");
    }
    fn close(&mut self) {
        self.0.push('Z');
    }
}

fn outline(face: &Face, glyph: GlyphId) -> String {
    let mut out = Outline::default();
    face.outline_glyph(glyph, &mut out);
    out.0
}

/// The outline a bundled font has for `c`.
fn source(font: &[u8], c: char) -> String {
    let face = Face::parse(font, 0).expect("font");
    outline(
        &face,
        face.glyph_index(c).expect("the font has the character"),
    )
}

/// The box a bundled font draws for what it lacks.
fn missing_box() -> String {
    let face = Face::parse(REGULAR, 0).expect("font");
    outline(&face, GlyphId(0))
}

/// One glyph as drawn: what it reads as, where, and its outline and advance (thousandths of
/// the type size) in the font embedded in the file.
struct Drawn {
    text: String,
    page: u32,
    x: f64,
    y: f64,
    end: f64,
    outline: String,
    advance: u16,
}

/// Every glyph the content streams draw, in order.
fn drawn(pdf: &str) -> Vec<Drawn> {
    let doc = Document::load_mem(pdf.as_bytes()).expect("a PDF library reads the report");
    let stream = |dict: &Dictionary, key: &[u8]| -> Vec<u8> {
        let id = dict.get(key).and_then(Object::as_reference).expect("ref");
        let stream = doc
            .get_object(id)
            .and_then(Object::as_stream)
            .expect("stream");
        stream
            .decompressed_content()
            .unwrap_or_else(|_| stream.content.clone())
    };
    let mut shapes = Vec::new();
    for page in doc.get_pages().into_values() {
        let fonts: BTreeMap<Vec<u8>, (Vec<u8>, Vec<u8>)> = doc
            .get_page_fonts(page)
            .expect("fonts")
            .into_iter()
            .map(|(name, font)| {
                let descendants = font.get(b"DescendantFonts").and_then(Object::as_array);
                let id = descendants.expect("descendants")[0]
                    .as_reference()
                    .expect("ref");
                let cid = doc.get_dictionary(id).expect("CID font");
                let descriptor = cid
                    .get(b"FontDescriptor")
                    .and_then(Object::as_reference)
                    .and_then(|id| doc.get_dictionary(id))
                    .expect("descriptor");
                let map = stream(cid, b"CIDToGIDMap");
                (name, (map, stream(descriptor, b"FontFile2")))
            })
            .collect();
        let content = doc.get_page_content(page).expect("content");
        let operations = Content::decode(&content).expect("operators").operations;
        let mut current = None;
        for op in operations {
            match op.operator.as_str() {
                "Tf" => current = Some(&fonts[op.operands[0].as_name().expect("name")]),
                "Tj" => {
                    let (map, font) = current.expect("a font is set");
                    let face = Face::parse(font, 0).expect("the embedded font parses");
                    for code in op.operands[0].as_str().expect("codes").chunks(2) {
                        let at = 2 * usize::from(u16::from_be_bytes([code[0], code[1]]));
                        let glyph = GlyphId(u16::from_be_bytes([map[at], map[at + 1]]));
                        shapes.push((
                            outline(&face, glyph),
                            face.glyph_hor_advance(glyph).unwrap_or(0),
                        ));
                    }
                }
                _ => {}
            }
        }
    }
    let read = glyphs(pdf);
    assert_eq!(read.len(), shapes.len());
    read.into_iter()
        .zip(shapes)
        .map(|(g, (outline, advance))| Drawn {
            text: g.text,
            page: g.page,
            x: g.x,
            y: g.y,
            end: g.end,
            outline,
            advance,
        })
        .collect()
}

/// The glyphs drawn for `text`, which is drawn somewhere with no space in it.
fn drawn_as<'a>(all: &'a [Drawn], wanted: &str) -> Vec<&'a Drawn> {
    let found: Vec<&Drawn> = all.iter().filter(|g| g.text == wanted).collect();
    assert!(!found.is_empty(), "{wanted:?} is not drawn");
    found
}

#[test]
fn what_no_font_has_is_a_visible_box_in_every_style_a_proof_of_concept_included() {
    let outside = ["漏", "ا", "🔓", "✓", "\u{200b}", "\u{202e}"];
    let text = format!("x {} y", outside.join(" "));
    // Title and heading (bold), body and cells (regular), proof of concept (mono).
    let pdf = report("lab", &[finding(&text, &text, &text)]);
    let all = drawn(&pdf);
    let boxed = missing_box();
    assert!(!boxed.is_empty());
    for c in outside {
        let found = drawn_as(&all, c);
        assert!(found.len() >= 4, "{c:?} drawn {} times", found.len());
        let mut sizes = std::collections::BTreeSet::new();
        for g in found {
            assert_eq!(g.outline, boxed, "{c:?} at {},{} is not a box", g.x, g.y);
            // Laid out at the width of the box drawn: 8pt mono, 9.5pt body and so on.
            let size = (g.end - g.x) * 1000.0 / f64::from(g.advance);
            sizes.insert((size * 2.0).round() as i64);
        }
        assert!(
            sizes.contains(&16),
            "{c:?} in no 8pt proof of concept: {sizes:?}"
        );
    }
}

#[test]
fn the_right_glyph_is_drawn_and_decomposed_vietnamese_draws_the_composed_one() {
    let nfd: String = "Ể".nfd().collect();
    let arrows = "→ │ ├ └ ─";
    let pdf = report(
        "lab",
        &[finding(
            "Zed",
            &format!("Q {nfd} {arrows}"),
            &format!("K {nfd}"),
        )],
    );
    let all = drawn(&pdf);
    // The title's cell is set regular, its heading bold.
    let z = drawn_as(&all, "Z");
    assert_eq!(z[0].outline, source(REGULAR, 'Z'));
    assert_eq!(z[1].outline, source(BOLD, 'Z'));
    assert_eq!(drawn_as(&all, "Q")[0].outline, source(REGULAR, 'Q'));
    assert_eq!(drawn_as(&all, "K")[0].outline, source(MONO, 'K'));
    let composed = drawn_as(&all, &nfd);
    assert_eq!(composed[0].outline, source(REGULAR, 'Ể'));
    assert_eq!(composed[1].outline, source(MONO, 'Ể'));
    // Noto Sans lacks these; the mono face draws them.
    for c in arrows.chars().filter(|c| *c != ' ') {
        let found = drawn_as(&all, &c.to_string());
        assert_eq!(found[0].outline, source(MONO, c), "{c}");
    }
}

#[test]
fn a_mark_stays_on_the_line_of_its_letter() {
    // q with a dot below has no composed form; the column is narrower than the letter.
    let cell = "q\u{323}".repeat(5);
    let block = PdfBlock::Table {
        head: vec![String::new(), String::new()],
        widths: vec![0.001, 1.0],
        rows: vec![vec![cell, String::new()]],
    };
    let body = PdfBlock::Paragraph("q\u{323}".repeat(400));
    let report = render_pdf("marks", &[block, body]).expect("written");
    let all = drawn(report.pdf());
    let marks: Vec<usize> = (0..all.len())
        .filter(|&i| all[i].text == "\u{323}")
        .collect();
    assert_eq!(marks.len(), 405);
    for i in marks {
        let (letter, mark) = (&all[i - 1], &all[i]);
        assert_eq!(letter.text, "q");
        assert_eq!((letter.page, letter.y), (mark.page, mark.y), "glyph {i}");
    }
}

#[test]
fn control_characters_are_not_drawn() {
    let text = "a\u{1b}[31m\u{7}b\u{0}c\r";
    let pdf = report("lab", &[finding(text, text, text)]);
    let all = drawn(&pdf);
    assert!(
        all.iter().all(|g| !g.text.chars().any(char::is_control)),
        "a control character is drawn"
    );
    assert!(squeeze(&self::text(&pdf)).contains("a[31mbc"));
}

/// Masks a two-line value only when it sees both lines, and a one-line one.
fn mask(text: &str) -> String {
    text.replace("first-half\nsecond-half", "[MASKED]")
        .replace("hunter2", "[MASKED]")
}

#[test]
fn every_line_is_masked_as_laid_out_and_the_check_refuses_what_is_not() {
    let items = [finding("T hunter2", "S hunter2", "P hunter2")];
    let masked = export_findings_pdf("lab", &items, 0, &mask).expect("written");
    assert!(!text(masked.pdf()).contains("hunter2"));
    assert_eq!(masked.checked(&mask), Ok(masked.pdf()));

    let open = export_findings_pdf("lab", &items, 0, &unmasked).expect("written");
    assert!(open.checked(&mask).is_err());
}

fn store_with(summary: &str) -> WorkspaceStore {
    let store = WorkspaceStore::open_in_memory().expect("store");
    let mut record = finding("T", summary, "P").finding;
    record.asset_id = Some("origin:lab.local".into());
    store
        .upsert_finding(&record, domain::VerdictSource::Scan)
        .expect("finding");
    store
}

/// For workspaces with no screenshot: asked to read one, it fails.
struct NoImages;

impl ImageSanitizer for NoImages {
    fn sanitize(&self, _: &[u8], _: &[MaskRect]) -> Result<Sanitized, ImageError> {
        Err(ImageError::new("no screenshot expected"))
    }
}

#[test]
fn a_value_over_two_lines_is_masked_before_layout_in_fields_and_workspace_name() {
    let store = store_with("key first-half\nsecond-half end");
    let blobs =
        BlobStore::open(std::env::temp_dir().join("penta-pdf-report-blobs")).expect("blobs");
    let screenshots = Screenshots {
        blobs: &blobs,
        sanitizer: &NoImages,
    };
    let out = export_workspace_pdf(&store, "lab first-half\nsecond-half", &mask, 0, screenshots)
        .expect("written");
    let read = text(out.content.pdf());
    assert!(!read.contains("half"), "{read}");
    assert_eq!(out.secrets_redacted, 2);
}

#[test]
fn the_attestation_masks_what_is_not_a_finding_field() {
    let store = store_with("plain");
    let scope = ["hunter2.lab.local".to_string()];
    let out = export_workspace_attestation(&store, "lab", &scope, &mask, 0).expect("written");
    assert!(!out.content.contains("hunter2"), "{}", out.content);
    assert!(out.content.contains("[MASKED]"), "{}", out.content);
    assert_eq!(out.secrets_redacted, 1);
}

#[test]
fn the_text_of_a_report_has_no_footers_and_a_table_row_on_one_line() {
    let items: Vec<EnrichedFinding> = (0..20)
        .map(|_| finding("T", &"long summary ".repeat(60), "P"))
        .collect();
    let out = export_findings_pdf("lab", &items, 0, &unmasked).expect("written");
    let shown = out.text();
    assert!(!shown.contains("Page 1 of"), "{shown}");
    assert_eq!(shown.matches("Penta findings report").count(), 1);
    assert!(
        shown.contains("\nSeverity | Findings | Exploited | Open\n"),
        "{shown}"
    );
    // The twenty alike findings are one.
    assert!(shown.contains("\nHigh | 1 | 0 | 1\n"), "{shown}");
    assert!(shown.contains("long summary long summary"));
}

#[test]
fn page_content_is_compressed() {
    let items = [finding("T", &"the same words again ".repeat(10_000), "P")];
    let pdf = report("lab", &items);
    // Four hex digits a glyph would be 800 kB.
    assert!(pdf.len() < 150_000, "{} bytes", pdf.len());
    assert_eq!(report("lab", &items), pdf);
    assert!(squeeze(&text(&pdf)).contains("thesamewordsagain"));
}

#[test]
fn a_heading_is_never_the_last_thing_on_a_page() {
    let table = PdfBlock::Table {
        head: vec!["Head".into()],
        widths: vec![1.0],
        rows: vec![vec!["cell".into()]],
    };
    for filler in 0..70 {
        for next in [PdfBlock::Paragraph("cell".into()), table.clone()] {
            let mut blocks = vec![PdfBlock::Paragraph("x".into()); filler];
            blocks.push(PdfBlock::Heading("Heading".into()));
            blocks.push(PdfBlock::Subheading("Sub".into()));
            blocks.push(next);
            let report = render_pdf("headings", &blocks).expect("written");
            let all = glyphs(report.pdf());
            let page_of = |c: &str| all.iter().find(|g| g.text == c).map(|g| g.page);
            // "H" starts the heading, "S" the subheading, "c" the block under them.
            assert_eq!(page_of("S"), page_of("c"), "{filler}");
            assert_eq!(page_of("H"), page_of("S"), "{filler}");
        }
    }
}
