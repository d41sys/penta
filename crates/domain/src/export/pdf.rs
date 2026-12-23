//! A minimal PDF 1.4 writer for reports, and the findings report laid out with it.
//!
//! The writer emits only ASCII: the three standard fonts (Helvetica, Helvetica-Bold, Courier)
//! in `WinAnsiEncoding`, uncompressed content streams, and octal escapes for Latin-1 and the
//! common typographic characters. Characters outside `WinAnsiEncoding` become `?`. Pages are A4
//! with a footer holding the document title and "Page n of m".

use std::collections::HashMap;
use std::fmt::Write as _;

use super::{
    EnrichedFinding, ExportRedactor, deduplicate_enriched_findings, lookup_living_remediation,
};
use crate::store::FindingLane;

const PAGE_W: f32 = 595.0;
const PAGE_H: f32 = 842.0;
const MARGIN: f32 = 56.0;
const FOOTER_Y: f32 = 32.0;
const BODY_W: f32 = PAGE_W - 2.0 * MARGIN;
const CELL_PAD: f32 = 4.0;

/// One block of a report, laid out top to bottom.
#[derive(Debug, Clone, PartialEq)]
pub enum PdfBlock {
    Title(String),
    Heading(String),
    Subheading(String),
    Paragraph(String),
    /// Monospaced text kept line for line (a PoC or a request).
    Mono(String),
    /// A table: column titles, each column's share of the text width, then the rows.
    Table {
        head: Vec<String>,
        widths: Vec<f32>,
        rows: Vec<Vec<String>>,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Font {
    Regular,
    Bold,
    Mono,
}

impl Font {
    const fn name(self) -> &'static str {
        match self {
            Font::Regular => "F1",
            Font::Bold => "F2",
            Font::Mono => "F3",
        }
    }
}

/// Helvetica advance widths (1/1000 em) for ASCII 32..=126, from the Adobe core font metrics.
const HELVETICA_W: [u16; 95] = [
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556,
    556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667,
    611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667,
    667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500,
    222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584,
];

fn char_w(font: Font, c: char) -> f32 {
    let em = match font {
        Font::Mono => 600.0,
        Font::Regular | Font::Bold => {
            let base = u32::from(c)
                .checked_sub(32)
                .and_then(|i| HELVETICA_W.get(usize::try_from(i).ok()?))
                .map_or(556.0, |w| f32::from(*w));
            // Helvetica-Bold runs a few percent wider; measuring it wide never overflows a line.
            if font == Font::Bold {
                base * 1.08
            } else {
                base
            }
        }
    };
    em / 1000.0
}

fn text_w(font: Font, size: f32, s: &str) -> f32 {
    s.chars().map(|c| char_w(font, c)).sum::<f32>() * size
}

/// What `WinAnsiEncoding` has above ASCII and outside Latin-1.
const WIN_ANSI: [(char, u8); 9] = [
    ('€', 0x80),
    ('…', 0x85),
    ('‘', 0x91),
    ('’', 0x92),
    ('“', 0x93),
    ('”', 0x94),
    ('•', 0x95),
    ('–', 0x96),
    ('—', 0x97),
];

/// The `WinAnsiEncoding` code of `c`, a character above ASCII.
fn win_ansi(c: char) -> Option<u8> {
    match c {
        '\u{a0}'..='\u{ff}' => u8::try_from(u32::from(c)).ok(),
        _ => WIN_ANSI
            .iter()
            .find(|(known, _)| *known == c)
            .map(|(_, code)| *code),
    }
}

/// `s` as the body of a PDF string literal in `WinAnsiEncoding`.
fn pdf_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '(' | ')' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            ' '..='~' => out.push(c),
            _ => match win_ansi(c) {
                Some(code) => {
                    let _ = write!(out, "\\{code:03o}");
                }
                None => out.push('?'),
            },
        }
    }
    out
}

/// The strings `pdf`, as [`render_pdf`] writes it, draws, each as it was before wrapping: the
/// lines of one paragraph or table cell are joined again. A string with no paragraph mark, such
/// as the footer's, stands alone. For a check of what a finished report says.
#[must_use]
pub fn pdf_paragraphs(pdf: &str) -> Vec<String> {
    let mut paragraphs: Vec<String> = Vec::new();
    let mut known: HashMap<&str, usize> = HashMap::new();
    let mut rest = pdf;
    while let Some(open) = rest.find('(') {
        let mut chars = rest[open + 1..].char_indices();
        let mut text = String::new();
        let mut end = rest.len();
        while let Some((at, c)) = chars.next() {
            match c {
                ')' => {
                    end = open + 2 + at;
                    break;
                }
                '\\' => match chars.next() {
                    Some((_, first @ '0'..='7')) => {
                        let code = [
                            Some(first),
                            chars.next().map(|d| d.1),
                            chars.next().map(|d| d.1),
                        ]
                        .into_iter()
                        .flatten()
                        .filter_map(|d| d.to_digit(8))
                        .fold(0, |code, digit| code * 8 + digit);
                        let code = u8::try_from(code).unwrap_or(b'?');
                        text.push(
                            WIN_ANSI
                                .iter()
                                .find(|(_, known)| *known == code)
                                .map_or(char::from(code), |(c, _)| *c),
                        );
                    }
                    Some((_, escaped)) => text.push(escaped),
                    None => {}
                },
                c => text.push(c),
            }
        }
        rest = &rest[end..];
        // ` Tj ET %12+`: paragraph 12, joined to its line before with a space.
        let mark = rest
            .strip_prefix(" Tj ET %")
            .and_then(|mark| mark.lines().next())
            .and_then(|mark| Some((mark.get(..mark.len().checked_sub(1)?)?, mark.ends_with('+'))));
        match mark {
            Some((id, spaced)) => match known.get(id) {
                Some(&at) => {
                    if spaced {
                        paragraphs[at].push(' ');
                    }
                    paragraphs[at].push_str(&text);
                }
                None => {
                    known.insert(id, paragraphs.len());
                    paragraphs.push(text);
                }
            },
            None => paragraphs.push(text),
        }
    }
    paragraphs
}

/// Text without control characters; tabs become spaces.
fn clean(s: &str) -> String {
    s.chars()
        .filter_map(|c| match c {
            '\t' => Some(' '),
            c if c.is_control() => None,
            c => Some(c),
        })
        .collect()
}

/// One line of a wrapped paragraph.
struct Line {
    text: String,
    /// A space stood between it and the line before; a word broken in two has none.
    spaced: bool,
}

/// Each line of `text`, wrapped to `width` points: by words, a word longer than a line broken by
/// characters.
fn wrap(font: Font, size: f32, text: &str, width: f32) -> Vec<Vec<Line>> {
    let mut paragraphs = Vec::new();
    for para in text.split('\n') {
        let para = clean(para);
        let mut lines = Vec::new();
        let mut line = String::new();
        let mut spaced = false;
        for word in para.split(' ').filter(|w| !w.is_empty()) {
            let candidate = if line.is_empty() {
                word.to_string()
            } else {
                format!("{line} {word}")
            };
            if text_w(font, size, &candidate) <= width {
                line = candidate;
                continue;
            }
            if !line.is_empty() {
                let text = std::mem::take(&mut line);
                lines.push(Line { text, spaced });
                spaced = true;
            }
            for c in word.chars() {
                let mut next = line.clone();
                next.push(c);
                if !line.is_empty() && text_w(font, size, &next) > width {
                    let text = std::mem::take(&mut line);
                    lines.push(Line { text, spaced });
                    spaced = false;
                    line.push(c);
                } else {
                    line = next;
                }
            }
        }
        lines.push(Line { text: line, spaced });
        paragraphs.push(lines);
    }
    paragraphs
}

/// Pages being filled: each page's content-stream operators.
struct Layout {
    pages: Vec<String>,
    y: f32,
    /// How many paragraphs have been laid out: each marks its lines with its number.
    paragraphs: u32,
}

impl Layout {
    fn new() -> Layout {
        Layout {
            pages: vec![String::new()],
            y: PAGE_H - MARGIN,
            paragraphs: 0,
        }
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

    /// [`wrap`], each line with the number of its paragraph.
    fn wrapped(&mut self, font: Font, size: f32, text: &str, width: f32) -> Vec<(u32, Line)> {
        let mut out = Vec::new();
        for lines in wrap(font, size, text, width) {
            self.paragraphs += 1;
            out.extend(lines.into_iter().map(|line| (self.paragraphs, line)));
        }
        out
    }

    fn text(&mut self, font: Font, size: f32, x: f32, y: f32, (para, line): &(u32, Line)) {
        let op = format!(
            "BT /{} {size:.1} Tf {x:.2} {y:.2} Td ({}) Tj ET %{para}{}\n",
            font.name(),
            pdf_string(&line.text),
            if line.spaced { '+' } else { '-' }
        );
        self.page().push_str(&op);
    }

    fn lines(&mut self, font: Font, size: f32, lead: f32, text: &str, before: f32) {
        self.ensure(before + lead);
        self.y -= before;
        for line in self.wrapped(font, size, text, BODY_W) {
            self.ensure(lead);
            self.y -= lead;
            let y = self.y + (lead - size) * 0.5;
            self.text(font, size, MARGIN, y, &line);
        }
    }

    fn table(&mut self, head: &[String], widths: &[f32], rows: &[Vec<String>]) {
        const SIZE: f32 = 8.5;
        const LEAD: f32 = 11.0;
        let total: f32 = widths.iter().sum::<f32>().max(f32::EPSILON);
        let cols: Vec<f32> = widths.iter().map(|w| w / total * BODY_W).collect();
        let lay_row = |l: &mut Layout, cells: &[String], font: Font| -> Vec<Vec<(u32, Line)>> {
            cols.iter()
                .enumerate()
                .map(|(i, w)| {
                    let cell = cells.get(i).map_or("", String::as_str);
                    l.wrapped(font, SIZE, cell, w - 2.0 * CELL_PAD)
                })
                .collect()
        };
        let head_cells = lay_row(self, head, Font::Bold);
        let height = |cells: &[Vec<(u32, Line)>]| -> f32 {
            let n = cells.iter().map(Vec::len).max().unwrap_or(1).max(1);
            // Lines are counted in f32 only for layout; a cell never holds millions of lines.
            n as f32 * LEAD + 2.0 * CELL_PAD
        };
        let head_h = height(&head_cells);
        let draw = |l: &mut Layout, cells: &[Vec<(u32, Line)>], h: f32, font: Font, shade: bool| {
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
                    l.text(font, SIZE, x + CELL_PAD, y, line);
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
        draw(self, &head_cells, head_h, Font::Bold, true);
        // Text lines a row part can hold above the bottom margin at `y`.
        let room = |y: f32| ((y - MARGIN - 2.0 * CELL_PAD) / LEAD).floor().max(0.0) as usize;
        for row in rows {
            let mut cells = lay_row(self, row, Font::Regular);
            loop {
                let h = height(&cells);
                if self.y - h >= MARGIN {
                    draw(self, &cells, h, Font::Regular, false);
                    break;
                }
                if h <= PAGE_H - 2.0 * MARGIN - head_h {
                    self.new_page();
                    draw(self, &head_cells, head_h, Font::Bold, true);
                    draw(self, &cells, h, Font::Regular, false);
                    break;
                }
                // Taller than a page: fill this page, then carry the rest of every cell over.
                let fit = room(self.y);
                if fit > 0 {
                    let rest: Vec<Vec<(u32, Line)>> = cells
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
                    draw(self, &cells, part_h, Font::Regular, false);
                    cells = rest;
                }
                self.new_page();
                draw(self, &head_cells, head_h, Font::Bold, true);
            }
        }
    }
}

/// Write `blocks` as a PDF document titled `title`. The result is ASCII text.
#[must_use]
pub fn render_pdf(title: &str, blocks: &[PdfBlock]) -> String {
    let mut l = Layout::new();
    for block in blocks {
        match block {
            PdfBlock::Title(s) => l.lines(Font::Bold, 18.0, 24.0, s, 0.0),
            PdfBlock::Heading(s) => l.lines(Font::Bold, 13.0, 18.0, s, 12.0),
            PdfBlock::Subheading(s) => l.lines(Font::Bold, 10.5, 15.0, s, 8.0),
            PdfBlock::Paragraph(s) => l.lines(Font::Regular, 9.5, 13.0, s, 3.0),
            PdfBlock::Mono(s) => l.lines(Font::Mono, 8.0, 10.5, s, 3.0),
            PdfBlock::Table { head, widths, rows } => l.table(head, widths, rows),
        }
    }

    let total = l.pages.len();
    let footer_title = clean(title);
    for (i, page) in l.pages.iter_mut().enumerate() {
        let words = format!("Page {} of {total}", i + 1);
        let x = PAGE_W - MARGIN - text_w(Font::Regular, 8.0, &words);
        let _ = writeln!(
            page,
            "0.4 g BT /F1 8.0 Tf {MARGIN:.2} {FOOTER_Y:.2} Td ({}) Tj ET BT /F1 8.0 Tf {x:.2} {FOOTER_Y:.2} Td ({}) Tj ET 0 g",
            pdf_string(&footer_title),
            pdf_string(&words)
        );
    }

    // Objects: 1 catalog, 2 page tree, 3-5 fonts, 6 info, then a page and its content per page.
    let mut objects: Vec<String> = Vec::with_capacity(6 + 2 * total);
    let kids: Vec<String> = (0..total).map(|i| format!("{} 0 R", 7 + 2 * i)).collect();
    objects.push("<< /Type /Catalog /Pages 2 0 R >>".to_string());
    objects.push(format!(
        "<< /Type /Pages /Kids [{}] /Count {total} >>",
        kids.join(" ")
    ));
    for base in ["Helvetica", "Helvetica-Bold", "Courier"] {
        objects.push(format!(
            "<< /Type /Font /Subtype /Type1 /BaseFont /{base} /Encoding /WinAnsiEncoding >>"
        ));
    }
    objects.push(format!(
        "<< /Title ({}) /Producer (Penta) >>",
        pdf_string(&footer_title)
    ));
    for (i, content) in l.pages.iter().enumerate() {
        objects.push(format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_W:.0} {PAGE_H:.0}] \
             /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents {} 0 R >>",
            8 + 2 * i
        ));
        objects.push(format!(
            "<< /Length {} >>\nstream\n{content}endstream",
            content.len()
        ));
    }

    let mut out = String::from("%PDF-1.4\n");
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
        "trailer\n<< /Size {} /Root 1 0 R /Info 6 0 R >>\nstartxref\n{xref_at}\n%%EOF\n",
        objects.len() + 1
    );
    out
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
/// its description, PoC, remediation and retest history. `items` must already be redacted.
///
/// `redactor` then reads every line of every paragraph and cell as it will be drawn, before it
/// is wrapped, so that a check of [`pdf_paragraphs`] with it finds nothing.
#[must_use]
pub fn export_findings_pdf<R: ExportRedactor + ?Sized>(
    workspace_name: &str,
    items: &[EnrichedFinding],
    lanes: &HashMap<String, FindingLane>,
    generated_at_ms: i64,
    redactor: &R,
) -> String {
    let (workspace_name, _) = redactor.redact(workspace_name);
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
        head: ["#", "Severity", "Title", "Lane", "Status", "CWE"]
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
                    triage_of(item).replace('_', " "),
                    item.finding.vuln_class.clone(),
                ]
            })
            .collect(),
    });

    for (i, item) in deduped.iter().enumerate() {
        let f = &item.finding;
        blocks.push(PdfBlock::Heading(format!("{}. {}", i + 1, f.title)));
        let mut facts = format!(
            "Severity {}. Lane {}. Status {}.",
            capitalised(&f.severity),
            lane_of(lanes, &f.id).label(),
            triage_of(item).replace('_', " "),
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
        let rem = lookup_living_remediation(&f.vuln_class);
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
                            rt.verdict.clone(),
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
fn render_masked<R: ExportRedactor + ?Sized>(mut blocks: Vec<PdfBlock>, redactor: &R) -> String {
    let settle = |text: &mut String| {
        let lines: Vec<String> = text
            .split('\n')
            .map(|line| {
                // Only what the font can draw, one space between words: what `wrap` draws.
                let drawn: String = clean(line)
                    .chars()
                    .map(|c| match c {
                        ' '..='~' => c,
                        c if win_ansi(c).is_some() => c,
                        _ => '?',
                    })
                    .collect();
                let words: Vec<&str> = drawn.split(' ').filter(|w| !w.is_empty()).collect();
                redactor.redact(&words.join(" ")).0
            })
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
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::store::{FindingRecord, FindingRetestRecord};

    fn unmasked(text: &str) -> String {
        text.to_string()
    }

    /// The page count from a parsed PDF: header, `startxref` -> `xref`, every xref offset lands
    /// on its object, and the page tree's `/Count` matches the page objects.
    pub(crate) fn parse_pdf(pdf: &str) -> Result<usize, String> {
        if !pdf.starts_with("%PDF-1.") {
            return Err("no %PDF header".into());
        }
        if !pdf.trim_end().ends_with("%%EOF") {
            return Err("no %%EOF".into());
        }
        let tail = pdf.rfind("startxref\n").ok_or("no startxref")?;
        let xref_at: usize = pdf[tail + 10..]
            .lines()
            .next()
            .ok_or("no xref offset")?
            .trim()
            .parse()
            .map_err(|e| format!("xref offset: {e}"))?;
        let xref = pdf.get(xref_at..).ok_or("xref offset out of range")?;
        if !xref.starts_with("xref\n") {
            return Err("startxref does not point at xref".into());
        }
        let mut lines = xref.lines().skip(1);
        let header = lines.next().ok_or("no xref subsection")?;
        let count: usize = header
            .split_whitespace()
            .nth(1)
            .ok_or("bad subsection")?
            .parse()
            .map_err(|e| format!("xref count: {e}"))?;
        lines.next();
        for n in 1..count {
            let entry = lines.next().ok_or("short xref")?;
            let off: usize = entry[..10].parse().map_err(|e| format!("offset: {e}"))?;
            if !pdf[off..].starts_with(&format!("{n} 0 obj")) {
                return Err(format!("object {n} not at {off}"));
            }
        }
        let pages = pdf.matches("/Type /Page /Parent").count();
        let declared = pdf
            .split("/Count ")
            .nth(1)
            .and_then(|s| s.split_whitespace().next())
            .ok_or("no /Count")?
            .parse::<usize>()
            .map_err(|e| format!("count: {e}"))?;
        if pages != declared {
            return Err(format!("{pages} page objects, /Count {declared}"));
        }
        Ok(pages)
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
            retests: vec![FindingRetestRecord {
                id: 1,
                finding_id: id.to_string(),
                timestamp_ms: 1_700_000_100_000,
                verdict: "reproduced".to_string(),
                status_code: Some(200),
                summary: "Still 200".to_string(),
                evidence_blob_hash: None,
            }],
        }
    }

    #[test]
    fn findings_pdf_parses_with_pages_numbered_and_every_title() -> Result<(), String> {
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
        let pdf = export_findings_pdf("demo", &items, &lanes, 1_700_000_000_000, &unmasked);
        assert!(pdf.is_ascii());
        let pages = parse_pdf(&pdf)?;
        assert!(pages > 1, "fourteen long findings span pages, got {pages}");
        for i in 0..14 {
            assert!(
                pdf.contains(&format!("(Finding title number {i})")),
                "title {i} missing"
            );
        }
        assert!(pdf.contains(&format!("(Page 1 of {pages})")));
        assert!(pdf.contains(&format!("(Page {pages} of {pages})")));
        assert!(pdf.contains("\\(with parentheses\\)"));
        assert!(
            pdf.contains("\\351"),
            "é is written as a WinAnsi octal escape"
        );
        Ok(())
    }

    /// Every text position the PDF draws, as `(x, y)`.
    fn text_positions(pdf: &str) -> Vec<(f32, f32)> {
        pdf.split(" Tf ")
            .skip(1)
            .filter_map(|s| {
                let mut it = s.split_whitespace();
                let x = it.next()?.parse().ok()?;
                let y = it.next()?.parse().ok()?;
                (it.next()? == "Td").then_some((x, y))
            })
            .collect()
    }

    #[test]
    fn a_table_row_taller_than_a_page_continues_on_the_next_pages() -> Result<(), String> {
        let long: String = (0..400).map(|i| format!("line-{i:03}\n")).collect();
        let blocks = [PdfBlock::Table {
            head: vec!["When".to_string(), "Summary".to_string()],
            widths: vec![1.0, 3.0],
            rows: vec![
                vec!["first".to_string(), long],
                vec!["after".to_string(), "the next row".to_string()],
            ],
        }];
        let pdf = render_pdf("tall", &blocks);
        assert!(
            parse_pdf(&pdf)? >= 6,
            "400 lines of 11pt need several pages"
        );
        for i in [0, 199, 399] {
            assert!(pdf.contains(&format!("(line-{i:03})")), "line {i} missing");
        }
        assert!(pdf.contains("(the next row)"));
        // Only the footer sits under the bottom margin; no table text runs off the page.
        let below: Vec<f32> = text_positions(&pdf)
            .into_iter()
            .map(|(_, y)| y)
            .filter(|&y| y < MARGIN && (y - FOOTER_Y).abs() > 0.01)
            .collect();
        assert!(below.is_empty(), "table text under the margin at {below:?}");
        Ok(())
    }

    #[test]
    fn refuted_and_resolved_findings_are_not_counted_open() -> Result<(), String> {
        let mut fixed = finding("fx", "Fixed one", "high");
        fixed.finding.status = "fixed".to_string();
        let items = [
            finding("op", "Open one", "high"),
            finding("rf", "Refuted one", "high"),
            fixed,
        ];
        let lanes = HashMap::from([("rf".to_string(), FindingLane::Refuted)]);
        let pdf = export_findings_pdf("demo", &items, &lanes, 0, &unmasked);
        // The summary's High row reads 3 findings, 0 exploited, 1 open: the cells after the
        // column head "Findings" and the row's "High" label.
        let summary = pdf.split("(Findings)").nth(1).unwrap_or("");
        let high_row: Vec<&str> = summary
            .split("(High)")
            .nth(1)
            .unwrap_or("")
            .split(" Tj")
            .take(4)
            .collect();
        let values: Vec<String> = high_row
            .iter()
            .filter_map(|s| {
                s.rsplit('(')
                    .next()
                    .map(|v| v.trim_end_matches(')').to_string())
            })
            .collect();
        assert_eq!(values[1..4], ["3", "0", "1"], "{values:?}");
        Ok(())
    }

    #[test]
    fn findings_pdf_of_an_empty_workspace_is_one_valid_page() -> Result<(), String> {
        let pdf = export_findings_pdf("empty", &[], &HashMap::new(), 0, &unmasked);
        assert_eq!(parse_pdf(&pdf)?, 1);
        assert!(pdf.contains("No findings are recorded"));
        Ok(())
    }

    #[test]
    fn wrap_breaks_words_and_overlong_tokens_within_the_width() {
        let lines = wrap(Font::Regular, 10.0, &"x".repeat(400), 100.0)
            .into_iter()
            .flatten()
            .collect::<Vec<_>>();
        assert!(lines.len() > 1);
        assert!(
            lines
                .iter()
                .all(|l| text_w(Font::Regular, 10.0, &l.text) <= 100.0)
        );
        assert_eq!(utc_minute(0), "1970-01-01 00:00 UTC");
        assert_eq!(utc_minute(1_700_000_000_000), "2023-11-14 22:13 UTC");
    }
}
