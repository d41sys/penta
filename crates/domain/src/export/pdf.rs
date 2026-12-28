//! A minimal PDF 1.7 writer for reports, and the findings report laid out with it.
//!
//! The file is ASCII: the content streams, which draw glyph codes, and the fonts of [`font`],
//! embedded as the glyphs used, are compressed and ASCII85-encoded. The same input gives the same
//! bytes. Pages are A4 with a footer holding the document title and "Page n of m".
//!
//! A check of what a report says reads [`PdfReport::paragraphs`], kept as the text was laid out,
//! never the file.

mod font;

use std::collections::HashMap;
use std::fmt::Write as _;

use self::font::{Faces, Glyph, Style, Used, deflated_stream, packed_stream};
use super::{
    EnrichedFinding, ExportRedactor, deduplicate_enriched_findings, lookup_living_remediation,
};
use crate::screenshot::CleanPng;
use crate::store::{FindingLane, given_by_words, triage_label};

/// Why a report could not be written: a fault in the bundled fonts or in compressing them.
#[derive(Debug, thiserror::Error)]
pub enum PdfError {
    #[error("read a report font: {0}")]
    Font(#[from] ttf_parser::FaceParsingError),
    #[error("cut a report font to the glyphs used: {0}")]
    Subset(#[from] subsetter::Error),
    #[error("compress a report font: {0}")]
    Compress(#[from] std::io::Error),
}

/// A finished PDF and the text drawn in it. Only [`render_pdf`] makes one, from one layout, so
/// the two cannot disagree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PdfReport {
    pdf: String,
    paragraphs: Vec<String>,
    text: String,
}

impl PdfReport {
    /// The file.
    #[must_use]
    pub fn pdf(&self) -> &str {
        &self.pdf
    }

    /// The report's text to read: what is drawn but the page footers, each table row on one
    /// line with its cells apart by `|`.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Every string drawn, each as it was before wrapping.
    #[must_use]
    pub fn paragraphs(&self) -> &[String] {
        &self.paragraphs
    }

    /// The file, unless `redactor` still finds something to mask in the text drawn. It cannot be
    /// masked here: the cross-reference table records byte offsets.
    pub fn checked<R: ExportRedactor + ?Sized>(&self, redactor: &R) -> Result<&str, &'static str> {
        if self.paragraphs.iter().any(|t| redactor.redact(t).1 > 0) {
            return Err("The PDF still holds secret-like text after redaction; export it again.");
        }
        Ok(&self.pdf)
    }
}

const PAGE_W: f32 = 595.0;
const PAGE_H: f32 = 842.0;
const MARGIN: f32 = 56.0;
const FOOTER_Y: f32 = 32.0;
const BODY_W: f32 = PAGE_W - 2.0 * MARGIN;
const CELL_PAD: f32 = 4.0;
/// Room a heading needs under it, so that it does not end a page: a subheading with what that
/// needs, or the start of a table.
const HEADING_KEEP: f32 = 112.0;
const SUBHEADING_KEEP: f32 = 66.0;

/// Points a screenshot's pixel is drawn at unless the page is too small: 96 pixels to the inch.
const POINTS_PER_PIXEL: f32 = 0.75;
/// The size, line height and space above of a screenshot's caption.
const CAPTION_SIZE: f32 = 8.5;
const CAPTION_LEAD: f32 = 11.0;
const CAPTION_GAP: f32 = 2.0;

/// One block of a report, laid out top to bottom.
#[derive(Debug, Clone, PartialEq)]
pub enum PdfBlock {
    Title(String),
    Heading(String),
    Subheading(String),
    Paragraph(String),
    /// Monospaced text kept line for line (a PoC or a request).
    Mono(String),
    /// A screenshot, shrunk to the page, with its caption (drawn when it has one) under it.
    Image {
        png: CleanPng,
        caption: String,
    },
    /// A table: column titles, each column's share of the text width, then the rows.
    Table {
        head: Vec<String>,
        widths: Vec<f32>,
        rows: Vec<Vec<String>>,
    },
}

/// A line as it is drawn: its words with one space between, tabs counted as spaces and other
/// control characters dropped.
fn words(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut space = false;
    for c in line.chars() {
        if c == ' ' || c == '\t' {
            space = !out.is_empty();
        } else if !c.is_control() {
            if std::mem::take(&mut space) {
                out.push(' ');
            }
            out.push(c);
        }
    }
    out
}

/// The width of `glyphs` at `size`, in points.
fn width_of(glyphs: &[Glyph], size: f32) -> f32 {
    let units: u32 = glyphs.iter().map(|g| u32::from(g.advance)).sum();
    // A line is far below f32's exact range.
    units as f32 * size / 1000.0
}

/// `text`, one paragraph of single-spaced words, as lines no wider than `width` points: broken
/// between words, a word longer than a line between letters.
fn wrap(faces: &Faces, style: Style, size: f32, text: &str, width: f32) -> Vec<Vec<Glyph>> {
    let limit = width * 1000.0 / size;
    let mut space = Vec::new();
    faces.glyphs(style, " ", &mut space);
    let space_w: f32 = space.iter().map(|g| f32::from(g.advance)).sum();
    let mut lines = Vec::new();
    let mut line: Vec<Glyph> = Vec::new();
    let mut used = 0.0;
    let mut word = Vec::new();
    for text in text.split(' ').filter(|w| !w.is_empty()) {
        faces.glyphs(style, text, &mut word);
        let word_w: f32 = word.iter().map(|g| f32::from(g.advance)).sum();
        if !line.is_empty() {
            if used + space_w + word_w <= limit {
                faces.glyphs(style, " ", &mut line);
                used += space_w;
            } else {
                lines.push(std::mem::take(&mut line));
                used = 0.0;
            }
        }
        for glyph in word.drain(..) {
            let advance = f32::from(glyph.advance);
            // A mark has no width, so it never leaves its letter.
            if !line.is_empty() && advance > 0.0 && used + advance > limit {
                lines.push(std::mem::take(&mut line));
                used = 0.0;
            }
            used += advance;
            line.push(glyph);
        }
    }
    lines.push(line);
    lines
}

/// Pages being filled: each page's content-stream operators.
struct Layout<'a> {
    faces: Faces,
    used: Used,
    /// The screenshots drawn so far, named `Im0`, `Im1`, … in this order.
    images: Vec<&'a CleanPng>,
    pages: Vec<String>,
    y: f32,
    /// What has been drawn, for [`PdfReport::paragraphs`].
    paragraphs: Vec<String>,
    /// Lines of [`PdfReport::text`].
    text: Vec<String>,
}

impl<'a> Layout<'a> {
    fn new() -> Result<Self, PdfError> {
        Ok(Layout {
            faces: Faces::load()?,
            used: Used::default(),
            images: Vec::new(),
            pages: vec![String::new()],
            y: PAGE_H - MARGIN,
            paragraphs: Vec::new(),
            text: Vec::new(),
        })
    }

    fn page(&mut self) -> &mut String {
        if self.pages.is_empty() {
            self.pages.push(String::new());
        }
        let last = self.pages.len() - 1;
        &mut self.pages[last]
    }

    fn new_page(&mut self) {
        self.pages.push(String::new());
        self.y = PAGE_H - MARGIN;
    }

    /// Room for `h` points more on this page, or a new page.
    fn ensure(&mut self, h: f32) {
        if self.y - h < MARGIN && self.y < PAGE_H - MARGIN {
            self.new_page();
        }
    }

    /// [`wrap`] of each line of `text`, which is recorded as drawn.
    fn wrapped(&mut self, style: Style, size: f32, text: &str, width: f32) -> Vec<Vec<Glyph>> {
        let mut out = Vec::new();
        for para in text.split('\n') {
            let para = words(para);
            out.extend(wrap(&self.faces, style, size, &para, width));
            if !para.is_empty() {
                self.paragraphs.push(para);
            }
        }
        out
    }

    fn text(&mut self, size: f32, x: f32, y: f32, line: &[Glyph]) {
        if line.is_empty() {
            return;
        }
        let mut op = format!("BT {x:.2} {y:.2} Td ");
        self.used.show(line, size, &mut op);
        op.push_str(" ET\n");
        self.page().push_str(&op);
    }

    /// Draws `text`, on a page with `keep` points left under it when it is a heading.
    fn lines(&mut self, font: Style, size: f32, lead: f32, text: &str, before: f32, keep: f32) {
        let from = self.paragraphs.len();
        let lines = self.wrapped(font, size, text, BODY_W);
        self.text.extend_from_slice(&self.paragraphs[from..]);
        // A heading moves as a whole; other text breaks between any two lines.
        let together = if keep > 0.0 { lines.len() } else { 1 };
        // Lines are counted in f32 only for layout.
        self.ensure(before + together as f32 * lead + keep);
        self.y -= before;
        for line in lines {
            self.ensure(lead);
            self.y -= lead;
            let y = self.y + (lead - size) * 0.5;
            self.text(size, MARGIN, y, &line);
        }
    }

    fn image(&mut self, png: &'a CleanPng, caption: &str) {
        // Both sides are bounded far below f32's exact range.
        let (w, h) = (png.width() as f32, png.height() as f32);
        // The caption is kept whole with its picture: it is measured first.
        let keep = if caption.is_empty() {
            0.0
        } else {
            let lines = self.wrapped(Style::Regular, CAPTION_SIZE, caption, BODY_W);
            // Counted in f32 only for layout.
            CAPTION_GAP + lines.len() as f32 * CAPTION_LEAD
        };
        let tallest = PAGE_H - 2.0 * MARGIN - 6.0 - keep;
        let scale = POINTS_PER_PIXEL.min(BODY_W / w).min(tallest / h);
        let (w, h) = (w * scale, h * scale);
        self.ensure(6.0 + h + keep);
        self.y -= 6.0 + h;
        let op = format!(
            "q {w:.2} 0 0 {h:.2} {MARGIN:.2} {:.2} cm /Im{} Do Q\n",
            self.y,
            self.images.len()
        );
        self.page().push_str(&op);
        self.images.push(png);
        if !caption.is_empty() {
            self.lines(
                Style::Regular,
                CAPTION_SIZE,
                CAPTION_LEAD,
                caption,
                CAPTION_GAP,
                0.0,
            );
        }
    }

    fn table(&mut self, head: &[String], widths: &[f32], rows: &[Vec<String>]) {
        const SIZE: f32 = 8.5;
        const LEAD: f32 = 11.0;
        let total: f32 = widths.iter().sum::<f32>().max(f32::EPSILON);
        let cols: Vec<f32> = widths.iter().map(|w| w / total * BODY_W).collect();
        let lay_row = |l: &mut Layout, cells: &[String], font: Style| -> Vec<Vec<Vec<Glyph>>> {
            cols.iter()
                .enumerate()
                .map(|(i, w)| {
                    let cell = cells.get(i).map_or("", String::as_str);
                    l.wrapped(font, SIZE, cell, w - 2.0 * CELL_PAD)
                })
                .collect()
        };
        let row_text = |cells: &[String]| -> String {
            let one_line = |cell: &String| {
                let lines: Vec<String> = cell.split('\n').map(words).collect();
                lines.join(" ").trim().to_string()
            };
            cells.iter().map(one_line).collect::<Vec<_>>().join(" | ")
        };
        self.text.push(row_text(head));
        self.text.extend(rows.iter().map(|row| row_text(row)));
        let head_cells = lay_row(self, head, Style::Bold);
        let height = |cells: &[Vec<Vec<Glyph>>]| -> f32 {
            let n = cells.iter().map(Vec::len).max().unwrap_or(1).max(1);
            // Lines are counted in f32 only for layout; a cell never holds millions of lines.
            n as f32 * LEAD + 2.0 * CELL_PAD
        };
        let head_h = height(&head_cells);
        let draw = |l: &mut Layout, cells: &[Vec<Vec<Glyph>>], h: f32, shade: bool| {
            let top = l.y;
            if shade {
                let op = format!(
                    "0.93 g {MARGIN:.2} {:.2} {BODY_W:.2} {h:.2} re f 0 g\n",
                    top - h
                );
                l.page().push_str(&op);
            }
            let mut x = MARGIN;
            for (i, w) in cols.iter().enumerate() {
                for (n, line) in cells.get(i).into_iter().flatten().enumerate() {
                    let y = top - CELL_PAD - (n as f32 + 1.0) * LEAD + (LEAD - SIZE) * 0.5;
                    l.text(SIZE, x + CELL_PAD, y, line);
                }
                x += w;
            }
            let op = format!(
                "0.8 G 0.5 w {MARGIN:.2} {y:.2} m {:.2} {y:.2} l S 0 G\n",
                MARGIN + BODY_W,
                y = top - h
            );
            l.page().push_str(&op);
            l.y = top - h;
        };
        self.ensure(head_h + LEAD * 2.0 + 6.0);
        self.y -= 6.0;
        draw(self, &head_cells, head_h, true);
        // Text lines a row part can hold above the bottom margin at `y`.
        let room = |y: f32| ((y - MARGIN - 2.0 * CELL_PAD) / LEAD).floor().max(0.0) as usize;
        for row in rows {
            let mut cells = lay_row(self, row, Style::Regular);
            loop {
                let h = height(&cells);
                if self.y - h >= MARGIN {
                    draw(self, &cells, h, false);
                    break;
                }
                if h <= PAGE_H - 2.0 * MARGIN - head_h {
                    self.new_page();
                    draw(self, &head_cells, head_h, true);
                    draw(self, &cells, h, false);
                    break;
                }
                // Taller than a page: fill this page, then carry the rest of every cell over.
                let fit = room(self.y);
                if fit > 0 {
                    let rest: Vec<Vec<Vec<Glyph>>> = cells
                        .iter_mut()
                        .map(|c| {
                            if c.len() > fit {
                                c.split_off(fit)
                            } else {
                                Vec::new()
                            }
                        })
                        .collect();
                    let part_h = height(&cells);
                    draw(self, &cells, part_h, false);
                    cells = rest;
                }
                self.new_page();
                draw(self, &head_cells, head_h, true);
            }
        }
    }
}

/// Write `blocks` as a PDF document titled `title`.
pub fn render_pdf(title: &str, blocks: &[PdfBlock]) -> Result<PdfReport, PdfError> {
    let mut l = Layout::new()?;
    for block in blocks {
        match block {
            PdfBlock::Title(s) => l.lines(Style::Bold, 18.0, 24.0, s, 0.0, 0.0),
            PdfBlock::Heading(s) => l.lines(Style::Bold, 13.0, 18.0, s, 12.0, HEADING_KEEP),
            PdfBlock::Subheading(s) => l.lines(Style::Bold, 10.5, 15.0, s, 8.0, SUBHEADING_KEEP),
            PdfBlock::Paragraph(s) => l.lines(Style::Regular, 9.5, 13.0, s, 3.0, 0.0),
            PdfBlock::Mono(s) => l.lines(Style::Mono, 8.0, 10.5, s, 3.0, 0.0),
            PdfBlock::Image { png, caption } => l.image(png, caption),
            PdfBlock::Table { head, widths, rows } => l.table(head, widths, rows),
        }
    }

    let total = l.pages.len();
    let footer_title = words(title);
    for i in 0..total {
        let number = format!("Page {} of {total}", i + 1);
        let mut name = Vec::new();
        l.faces.glyphs(Style::Regular, &footer_title, &mut name);
        let mut count = Vec::new();
        l.faces.glyphs(Style::Regular, &number, &mut count);
        let x = PAGE_W - MARGIN - width_of(&count, 8.0);
        let mut op = format!("0.4 g BT {MARGIN:.2} {FOOTER_Y:.2} Td ");
        l.used.show(&name, 8.0, &mut op);
        let _ = write!(op, " ET BT {x:.2} {FOOTER_Y:.2} Td ");
        l.used.show(&count, 8.0, &mut op);
        op.push_str(" ET 0 g\n");
        l.pages[i].push_str(&op);
        l.paragraphs.push(footer_title.clone());
        l.paragraphs.push(number);
    }

    // Objects: 1 catalog, 2 page tree, 3 info, then the fonts, then a page and its content per
    // page.
    let title_hex: String = footer_title
        .encode_utf16()
        .map(|unit| format!("{unit:04X}"))
        .collect();
    let mut objects = vec![
        "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
        String::new(),
        format!("<< /Title <FEFF{title_hex}> /Producer (Penta) >>"),
    ];
    let fonts = l.used.embed(&mut objects)?;
    let mut xobjects = String::new();
    for (i, png) in l.images.iter().enumerate() {
        let (width, height) = (png.width(), png.height());
        // The PNG's own compressed rows, which `Predictor 15` reads: nothing is encoded twice.
        objects.push(deflated_stream(
            &png.pixel_stream(),
            &format!(
                "/Type /XObject /Subtype /Image /Width {width} /Height {height} \
                 /ColorSpace /DeviceRGB /BitsPerComponent 8 /DecodeParms [null << /Predictor 15 \
                 /Colors 3 /BitsPerComponent 8 /Columns {width} >>]"
            ),
        ));
        let _ = write!(xobjects, "/Im{i} {} 0 R ", objects.len());
    }
    if !xobjects.is_empty() {
        xobjects = format!("/XObject << {xobjects}>> ");
    }
    let first_page = objects.len() + 1;
    let kids: Vec<String> = (0..total)
        .map(|i| format!("{} 0 R", first_page + 2 * i))
        .collect();
    objects[1] = format!(
        "<< /Type /Pages /Kids [{}] /Count {total} >>",
        kids.join(" ")
    );
    for (i, content) in l.pages.iter().enumerate() {
        objects.push(format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_W:.0} {PAGE_H:.0}] \
             /Resources << /Font << {fonts}>> {xobjects}>> /Contents {} 0 R >>",
            first_page + 2 * i + 1
        ));
        objects.push(packed_stream(content.as_bytes(), "")?);
    }

    let mut out = String::from("%PDF-1.7\n");
    let mut offsets = Vec::with_capacity(objects.len());
    for (i, body) in objects.iter().enumerate() {
        offsets.push(out.len());
        let _ = write!(out, "{} 0 obj\n{body}\nendobj\n", i + 1);
    }
    let xref_at = out.len();
    let _ = write!(out, "xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1);
    for off in offsets {
        // Each entry is exactly 20 bytes: the trailing space then the newline.
        let _ = writeln!(out, "{off:010} 00000 n ");
    }
    let _ = write!(
        out,
        "trailer\n<< /Size {} /Root 1 0 R /Info 3 0 R >>\nstartxref\n{xref_at}\n%%EOF\n",
        objects.len() + 1
    );
    Ok(PdfReport {
        pdf: out,
        paragraphs: l.paragraphs,
        text: l.text.join("\n"),
    })
}

/// `ms` since the epoch as `YYYY-MM-DD HH:MM UTC`.
#[must_use]
pub fn utc_minute(ms: i64) -> String {
    let secs = ms.max(0) / 1000;
    let days = secs / 86_400;
    let rem = secs % 86_400;
    // Howard Hinnant's civil-from-days (days since 1970-01-01).
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        rem / 3600,
        (rem % 3600) / 60
    )
}

fn lane_of(lanes: &HashMap<String, FindingLane>, id: &str) -> FindingLane {
    lanes.get(id).copied().unwrap_or_default()
}

fn triage_of(item: &EnrichedFinding) -> &str {
    item.triage
        .as_ref()
        .map(|t| t.triage_status.as_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("pending")
}

/// The findings report as PDF: a summary by severity, the finding list, then each finding with
/// its description, PoC, remediation and retest history. `workspace_name` and `items` must
/// already be redacted.
///
/// `redactor` then reads every line of every paragraph and cell as it will be drawn, before it
/// is wrapped, so that [`PdfReport::checked`] with it finds nothing.
pub fn export_findings_pdf<R: ExportRedactor + ?Sized>(
    workspace_name: &str,
    items: &[EnrichedFinding],
    lanes: &HashMap<String, FindingLane>,
    generated_at_ms: i64,
    redactor: &R,
) -> Result<PdfReport, PdfError> {
    let deduped = deduplicate_enriched_findings(items);
    let mut blocks = vec![
        PdfBlock::Title("Penta findings report".to_string()),
        PdfBlock::Paragraph(format!(
            "Workspace {workspace_name}. Generated {}. {} finding{}.",
            utc_minute(generated_at_ms),
            deduped.len(),
            if deduped.len() == 1 { "" } else { "s" }
        )),
    ];

    const SEVERITIES: [&str; 5] = ["critical", "high", "medium", "low", "info"];
    let bucket = |sev: &str| -> usize {
        let s = sev.trim().to_ascii_lowercase();
        SEVERITIES.iter().position(|&x| x == s).unwrap_or(4)
    };
    let mut counts = [[0usize; 3]; 5];
    for item in &deduped {
        let b = bucket(&item.finding.severity);
        counts[b][0] += 1;
        if lane_of(lanes, &item.finding.id) == FindingLane::Exploited {
            counts[b][1] += 1;
        }
        if crate::store::finding_is_open(
            &item.finding.status,
            triage_of(item),
            lane_of(lanes, &item.finding.id),
        ) {
            counts[b][2] += 1;
        }
    }
    blocks.push(PdfBlock::Heading("Summary".to_string()));
    blocks.push(PdfBlock::Table {
        head: ["Severity", "Findings", "Exploited", "Open"]
            .map(String::from)
            .to_vec(),
        widths: vec![2.0, 1.0, 1.0, 1.0],
        rows: SEVERITIES
            .iter()
            .zip(counts)
            .map(|(sev, [n, exploited, open])| {
                vec![
                    capitalised(sev),
                    n.to_string(),
                    exploited.to_string(),
                    open.to_string(),
                ]
            })
            .collect(),
    });

    if deduped.is_empty() {
        blocks.push(PdfBlock::Paragraph(
            "No findings are recorded in this workspace.".to_string(),
        ));
        return render_masked(blocks, redactor);
    }

    blocks.push(PdfBlock::Heading("Findings".to_string()));
    blocks.push(PdfBlock::Table {
        head: ["#", "Severity", "Title", "State", "Status", "CWE"]
            .map(String::from)
            .to_vec(),
        widths: vec![0.4, 1.0, 3.6, 1.1, 1.2, 1.1],
        rows: deduped
            .iter()
            .enumerate()
            .map(|(i, item)| {
                vec![
                    (i + 1).to_string(),
                    capitalised(&item.finding.severity),
                    item.finding.title.clone(),
                    lane_of(lanes, &item.finding.id).label().to_string(),
                    triage_label(triage_of(item)).to_string(),
                    item.finding.vuln_class.clone(),
                ]
            })
            .collect(),
    });

    for (i, item) in deduped.iter().enumerate() {
        let f = &item.finding;
        blocks.push(PdfBlock::Heading(format!("{}. {}", i + 1, f.title)));
        let mut facts = format!(
            "Severity {}. State {}. Status {}.",
            capitalised(&f.severity),
            lane_of(lanes, &f.id).label(),
            triage_label(triage_of(item)),
        );
        if let Some(cvss) = &item.cvss4 {
            let _ = write!(facts, " CVSS v4.0 {:.1}.", cvss.score);
        }
        if !f.vuln_class.trim().is_empty() {
            let _ = write!(facts, " {}.", f.vuln_class);
        }
        if let Some(asset) = f.asset_id.as_deref().filter(|a| !a.trim().is_empty()) {
            let _ = write!(facts, " Asset {asset}.");
        }
        blocks.push(PdfBlock::Paragraph(facts));
        if !f.summary.trim().is_empty() {
            blocks.push(PdfBlock::Subheading("Description".to_string()));
            blocks.push(PdfBlock::Paragraph(f.summary.clone()));
        }
        if let Some(poc) = f.poc_script.as_deref().filter(|p| !p.trim().is_empty()) {
            blocks.push(PdfBlock::Subheading("Proof of concept".to_string()));
            blocks.push(PdfBlock::Mono(poc.to_string()));
        }
        if !item.evidence.is_empty() {
            let refs: Vec<String> = item
                .evidence
                .iter()
                .map(|e| format!("#{} ({})", e.traffic_id, e.poe_level))
                .collect();
            blocks.push(PdfBlock::Paragraph(format!(
                "Recorded evidence: {}.",
                refs.join(", ")
            )));
        }
        if !item.screenshots.is_empty() {
            blocks.push(PdfBlock::Subheading("Screenshots".to_string()));
            blocks.extend(item.screenshots.iter().map(|shot| PdfBlock::Image {
                png: shot.image.clone(),
                caption: shot.caption.clone(),
            }));
        }
        let rem = lookup_living_remediation(&f.vuln_class).plain();
        blocks.push(PdfBlock::Subheading("Remediation".to_string()));
        blocks.push(PdfBlock::Paragraph(rem.remediation.to_string()));
        if !item.retests.is_empty() {
            blocks.push(PdfBlock::Subheading("Retest history".to_string()));
            blocks.push(PdfBlock::Table {
                head: ["Time", "Verdict", "HTTP", "Summary"]
                    .map(String::from)
                    .to_vec(),
                widths: vec![1.6, 1.0, 0.6, 3.8],
                rows: item
                    .retests
                    .iter()
                    .map(|rt| {
                        vec![
                            utc_minute(rt.timestamp_ms),
                            given_by_words(&rt.given_by).map_or_else(
                                || rt.verdict.clone(),
                                |by| format!("{}, {by}", rt.verdict),
                            ),
                            rt.status_code.map_or_else(String::new, |c| c.to_string()),
                            rt.summary.clone(),
                        ]
                    })
                    .collect(),
            });
        }
    }
    render_masked(blocks, redactor)
}

/// The findings report of `blocks`, every line in it masked as it will be drawn.
fn render_masked<R: ExportRedactor + ?Sized>(
    mut blocks: Vec<PdfBlock>,
    redactor: &R,
) -> Result<PdfReport, PdfError> {
    let settle = |text: &mut String| {
        let lines: Vec<String> = text
            .split('\n')
            .map(|line| redactor.redact(&words(line)).0)
            .collect();
        *text = lines.join("\n");
    };
    for block in &mut blocks {
        match block {
            PdfBlock::Title(s)
            | PdfBlock::Heading(s)
            | PdfBlock::Subheading(s)
            | PdfBlock::Paragraph(s)
            | PdfBlock::Mono(s) => settle(s),
            PdfBlock::Table { rows, .. } => rows.iter_mut().flatten().for_each(&settle),
            PdfBlock::Image { caption, .. } => settle(caption),
        }
    }
    render_pdf("Penta findings report", &blocks)
}

pub(super) fn capitalised(s: &str) -> String {
    let s = s.trim().to_ascii_lowercase();
    let mut chars = s.chars();
    chars
        .next()
        .map(|c| c.to_uppercase().chain(chars).collect())
        .unwrap_or_default()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::store::{FindingRecord, FindingRetestRecord};

    fn unmasked(text: &str) -> String {
        text.to_string()
    }

    /// The page count a PDF library finds.
    pub(crate) fn pages(report: &PdfReport) -> usize {
        pdf_extract::Document::load_mem(report.pdf().as_bytes())
            .expect("a PDF library reads the report")
            .get_pages()
            .len()
    }

    /// Each page's text, as a PDF library extracts it, without spaces and line breaks.
    fn page_texts(report: &PdfReport) -> Vec<String> {
        pdf_extract::extract_text_from_mem_by_pages(report.pdf().as_bytes())
            .expect("a PDF library reads the report")
            .iter()
            .map(|page| page.split_whitespace().collect())
            .collect()
    }

    /// Every xref offset lands on its object.
    fn assert_offsets(pdf: &str) {
        let tail = pdf.rfind("startxref\n").expect("startxref");
        let xref_at: usize = pdf[tail + 10..]
            .lines()
            .next()
            .and_then(|l| l.parse().ok())
            .expect("offset");
        let mut lines = pdf[xref_at..].lines().skip(1);
        let count: usize = lines
            .next()
            .and_then(|h| h.split_whitespace().nth(1))
            .and_then(|n| n.parse().ok())
            .expect("count");
        for (n, entry) in lines.skip(1).take(count - 1).enumerate() {
            let off: usize = entry[..10].parse().expect("offset");
            assert!(
                pdf[off..].starts_with(&format!("{} 0 obj", n + 1)),
                "object {}",
                n + 1
            );
        }
    }

    fn finding(id: &str, title: &str, severity: &str) -> EnrichedFinding {
        EnrichedFinding {
            finding: FindingRecord {
                id: id.to_string(),
                title: title.to_string(),
                severity: severity.to_string(),
                vuln_class: format!("CWE-{}", id.len() * 100),
                status: "candidate".to_string(),
                asset_id: Some(format!("origin:{id}.test")),
                traffic_id: None,
                summary: "Cross-tenant read (with parentheses) and a backslash \\ — and é. "
                    .repeat(12),
                poc_script: Some(format!("curl -i https://{id}.test/api/invoices/102")),
                created_at_ms: 1_700_000_000_000,
            },
            triage: None,
            evidence: Vec::new(),
            cvss4: None,
            screenshots: Vec::new(),
            retests: vec![FindingRetestRecord {
                id: 1,
                finding_id: id.to_string(),
                timestamp_ms: 1_700_000_100_000,
                verdict: "still_vulnerable".to_string(),
                status_code: Some(200),
                summary: "Still 200".to_string(),
                evidence_blob_hash: None,
                given_by: String::new(),
            }],
        }
    }

    #[test]
    fn findings_pdf_parses_with_pages_numbered_and_every_title() -> Result<(), PdfError> {
        let items: Vec<EnrichedFinding> = (0..14)
            .map(|i| {
                finding(
                    &format!("f{i:02}x"),
                    &format!("Finding title number {i}"),
                    ["critical", "high", "low"][i % 3],
                )
            })
            .collect();
        let mut lanes = HashMap::new();
        lanes.insert("f00x".to_string(), FindingLane::Exploited);
        let report = export_findings_pdf("demo", &items, &lanes, 1_700_000_000_000, &unmasked)?;
        assert!(report.pdf().is_ascii());
        assert_offsets(report.pdf());
        let total = pages(&report);
        assert!(total > 1, "fourteen long findings span pages, got {total}");
        let texts = page_texts(&report);
        let all = texts.concat();
        for i in 0..14 {
            assert!(
                all.contains(&format!("Findingtitlenumber{i}")),
                "title {i} missing"
            );
        }
        for (i, page) in texts.iter().enumerate() {
            assert!(page.contains(&format!("Page{}of{total}", i + 1)), "{page}");
        }
        assert!(all.contains("(withparentheses)andabackslash\\—andé."));
        Ok(())
    }

    /// Every text position the PDF draws, as `(x, y)`.
    fn text_positions(pdf: &str) -> Vec<(f32, f32)> {
        let doc = pdf_extract::Document::load_mem(pdf.as_bytes()).unwrap();
        doc.get_pages()
            .into_values()
            .flat_map(|page| {
                let content = doc.get_page_content(page).unwrap();
                pdf_extract::content::Content::decode(&content)
                    .unwrap()
                    .operations
            })
            .filter(|op| op.operator == "Td")
            .map(|op| {
                let at = |i: usize| op.operands[i].as_float().unwrap();
                (at(0), at(1))
            })
            .collect()
    }

    #[test]
    fn a_table_row_taller_than_a_page_continues_on_the_next_pages() -> Result<(), PdfError> {
        let long: String = (0..400).map(|i| format!("line-{i:03}\n")).collect();
        let blocks = [PdfBlock::Table {
            head: vec!["When".to_string(), "Summary".to_string()],
            widths: vec![1.0, 3.0],
            rows: vec![
                vec!["first".to_string(), long],
                vec!["after".to_string(), "the next row".to_string()],
            ],
        }];
        let report = render_pdf("tall", &blocks)?;
        assert_offsets(report.pdf());
        assert!(pages(&report) >= 6, "400 lines of 11pt need several pages");
        let all = page_texts(&report).concat();
        for i in [0, 199, 399] {
            assert!(all.contains(&format!("line-{i:03}")), "line {i} missing");
        }
        assert!(all.contains("thenextrow"));
        // Only the footer sits under the bottom margin; no table text runs off the page.
        let positions = text_positions(report.pdf());
        assert!(positions.len() > 400);
        let below: Vec<f32> = positions
            .into_iter()
            .map(|(_, y)| y)
            .filter(|&y| y < MARGIN && (y - FOOTER_Y).abs() > 0.01)
            .collect();
        assert!(below.is_empty(), "table text under the margin at {below:?}");
        Ok(())
    }

    #[test]
    fn refuted_and_resolved_findings_are_not_counted_open() -> Result<(), PdfError> {
        let mut fixed = finding("fx", "Fixed one", "high");
        fixed.finding.status = "fixed".to_string();
        let items = [
            finding("op", "Open one", "high"),
            finding("rf", "Refuted one", "high"),
            fixed,
        ];
        let lanes = HashMap::from([("rf".to_string(), FindingLane::Refuted)]);
        let report = export_findings_pdf("demo", &items, &lanes, 0, &unmasked)?;
        // The summary's High row reads 3 findings, 0 exploited, 1 open.
        let drawn = report.paragraphs();
        let at = drawn.iter().position(|p| p == "High").unwrap_or(0);
        assert_eq!(drawn[at + 1..at + 4], ["3", "0", "1"], "{drawn:?}");
        Ok(())
    }

    #[test]
    fn findings_pdf_of_an_empty_workspace_is_one_valid_page() -> Result<(), PdfError> {
        let report = export_findings_pdf("empty", &[], &HashMap::new(), 0, &unmasked)?;
        assert_eq!(pages(&report), 1);
        assert!(page_texts(&report)[0].contains("Nofindingsarerecorded"));
        Ok(())
    }

    #[test]
    fn utc_minute_reads_as_a_date() {
        assert_eq!(utc_minute(0), "1970-01-01 00:00 UTC");
        assert_eq!(utc_minute(1_700_000_000_000), "2023-11-14 22:13 UTC");
    }
}
