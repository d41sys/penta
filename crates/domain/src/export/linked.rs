//! An HTML or Markdown report whose screenshots are still to be put in. The report is held as
//! its text, cut where each figure goes, and the figures: a mask judges the pieces of text and
//! each caption and alternative text on their own, and the link to the image is written after
//! the last mask, so no mask can lose or change it. The image itself goes into the file (HTML,
//! and Markdown kept as one string) or into the report's asset directory (Markdown on disk).

use std::fmt::Write as _;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use super::{EnrichedFinding, html_escape};
use crate::screenshot::Screenshot;

/// What a preview writes where the link to a screenshot goes, followed by the attachment's id.
const PREVIEW_LINK: &str = "penta-screenshot:";

/// What a report's text is written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReportFormat {
    /// Any format that carries no screenshot.
    #[default]
    Text,
    Html,
    Markdown,
}

/// What a renderer writes where `shot` goes, for [`LinkedReport::new`] to cut at.
pub(super) fn mark(shot: &Screenshot) -> String {
    format!("\0{}\0", shot.attachment_id)
}

/// A report's text and the screenshots it shows.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LinkedReport {
    format: ReportFormat,
    /// Each figure, and the text before it.
    figures: Vec<(String, Screenshot)>,
    tail: String,
    /// The whole report, its links standing for the images.
    preview: String,
}

impl LinkedReport {
    /// A report that shows no screenshot.
    #[must_use]
    pub fn plain(text: String) -> Self {
        Self {
            preview: text.clone(),
            tail: text,
            ..Self::default()
        }
    }

    /// `marked`, rendered in `format` from `findings` with [`mark`] where their screenshots go.
    pub(super) fn new(format: ReportFormat, marked: String, findings: &[EnrichedFinding]) -> Self {
        let mut figures = Vec::new();
        let mut pieces = marked.split('\0').peekable();
        let mut text = pieces.next().unwrap_or_default().to_string();
        while let Some(piece) = pieces.next() {
            let shot = findings
                .iter()
                .flat_map(|f| &f.screenshots)
                .find(|s| s.attachment_id == piece);
            match shot {
                Some(shot) if pieces.peek().is_some() => {
                    let after = pieces.next().unwrap_or_default().to_string();
                    figures.push((std::mem::replace(&mut text, after), shot.clone()));
                }
                // A NUL that was in a finding's own text.
                _ => {
                    text.push('\0');
                    text.push_str(piece);
                }
            }
        }
        let mut report = Self {
            format,
            figures,
            tail: text,
            preview: String::new(),
        };
        report.preview = report.written(|shot| format!("{PREVIEW_LINK}{}", shot.attachment_id));
        report
    }

    #[must_use]
    pub const fn format(&self) -> ReportFormat {
        self.format
    }

    /// The report with a name in place of each image: what a person previews.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.preview
    }

    /// Change what follows the last screenshot.
    pub(super) fn map_tail(mut self, change: impl FnOnce(&mut String)) -> Self {
        change(&mut self.tail);
        self.preview = self.written(|shot| format!("{PREVIEW_LINK}{}", shot.attachment_id));
        self
    }

    /// The same report with `mask` applied to every piece of its text and to every caption and
    /// alternative text. The links are not among them.
    #[must_use]
    pub fn map_text(mut self, mut mask: impl FnMut(&str) -> String) -> Self {
        for (before, shot) in &mut self.figures {
            *before = mask(before);
            shot.caption = mask(&shot.caption);
            shot.alt_text = mask(&shot.alt_text);
        }
        self.tail = mask(&self.tail);
        self.preview = self.written(|shot| format!("{PREVIEW_LINK}{}", shot.attachment_id));
        self
    }

    /// How many screenshots the report shows.
    #[must_use]
    pub fn screenshot_count(&self) -> usize {
        self.unique().count()
    }

    fn unique(&self) -> impl Iterator<Item = &Screenshot> {
        self.figures
            .iter()
            .enumerate()
            .filter(|(i, (_, shot))| {
                self.figures[..*i]
                    .iter()
                    .all(|(_, seen)| seen.attachment_id != shot.attachment_id)
            })
            .map(|(_, (_, shot))| shot)
    }

    /// The report with each figure linking `source` of its screenshot.
    fn written(&self, mut source: impl FnMut(&Screenshot) -> String) -> String {
        let mut out = String::new();
        for (before, shot) in &self.figures {
            out.push_str(before);
            let link = source(shot);
            if self.format == ReportFormat::Html {
                html_figure(&mut out, shot, &link);
            } else {
                markdown_figure(&mut out, shot, &link);
            }
        }
        out.push_str(&self.tail);
        out
    }

    /// One self-contained file: every link is the image as a `data:` URI.
    #[must_use]
    pub fn inline(&self) -> String {
        self.written(|shot| {
            format!(
                "data:image/png;base64,{}",
                STANDARD.encode(shot.image.bytes())
            )
        })
    }

    /// The report linking the files of [`Self::assets`] in the directory `dir` beside it.
    #[must_use]
    pub fn linked(&self, dir: &str) -> String {
        let dir = url_segment(dir);
        self.written(|shot| format!("{dir}/{}", asset_name(shot)))
    }

    /// The files of the asset directory: name and PNG.
    pub fn assets(&self) -> impl Iterator<Item = (String, &[u8])> {
        self.unique()
            .map(|shot| (asset_name(shot), shot.image.bytes()))
    }
}

/// The text a screenshot goes by where its picture is not seen.
fn alt_of(shot: &Screenshot) -> &str {
    [&shot.alt_text, &shot.caption]
        .into_iter()
        .find(|t| !t.trim().is_empty())
        .map_or("Screenshot", String::as_str)
}

fn html_figure(out: &mut String, shot: &Screenshot, source: &str) {
    let _ = write!(
        out,
        "<figure><img src=\"{source}\" alt=\"{}\" width=\"{}\" />",
        html_escape(alt_of(shot)),
        shot.image.width(),
    );
    if !shot.caption.is_empty() {
        let _ = write!(
            out,
            "<figcaption>{}</figcaption>",
            html_escape(&shot.caption)
        );
    }
    out.push_str("</figure>");
}

fn markdown_figure(out: &mut String, shot: &Screenshot, source: &str) {
    let _ = write!(out, "![{}]({source})\n\n", md_text(alt_of(shot)));
    if !shot.caption.is_empty() {
        let _ = write!(out, "*{}*\n\n", md_text(&shot.caption));
    }
}

/// `text` as one line of Markdown that reads as itself: no link, image, emphasis or HTML in it.
fn md_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if matches!(c, '\r' | '\n') {
            out.push(' ');
            continue;
        }
        if "\\`*_[]()<>#!|&".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// A file named for its attachment and for what is in it, so that writing a report never
/// changes a picture an earlier report links.
fn asset_name(shot: &Screenshot) -> String {
    let digest = blake3::hash(shot.image.bytes());
    format!(
        "{}-{}.png",
        shot.attachment_id,
        crate::screenshot::letters(&digest.as_bytes()[..4])
    )
}

/// Whether `name` is a file a report's asset directory holds for a screenshot.
#[must_use]
pub fn is_screenshot_asset(name: &str) -> bool {
    let letters =
        |s: &str, len: usize| s.len() == len && s.bytes().all(|b| (b'a'..=b'p').contains(&b));
    name.strip_prefix("shot-")
        .and_then(|rest| rest.strip_suffix(".png"))
        .and_then(|rest| rest.split_once('-'))
        .is_some_and(|(id, content)| letters(id, 16) && letters(content, 8))
}

/// `name` as one segment of a relative URL.
fn url_segment(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for b in name.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}
