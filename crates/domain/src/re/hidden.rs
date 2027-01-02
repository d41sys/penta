//! Secrets in what is shown as bytes: no masking rule knows a secret written in hex, so the text
//! the bytes are is masked instead, and a line that holds any of a secret is hidden whole.

use std::ops::Range;

use super::disasm::MAX_INSN_BYTES;
use super::{Binary, ListingLine, SearchHit, SearchKind};
use crate::masked::{Mask, is_text, text_runs};

/// What stands in place of a hidden line or hit.
const HIDDEN: &str = "[REDACTED]";
/// How far around the bytes shown a secret is looked for, so that a page of the middle of a
/// private key is known for what it is.
const REACH: usize = 16 * 1024;
/// Shortest text looked at: shorter runs are all over code.
const MIN_TEXT_CHARS: usize = 8;

impl Binary {
    /// Hides each of `lines` whose bytes hold a part of what `mask` hides in the text there.
    pub fn hide_lines(&self, lines: &mut [ListingLine], mask: Mask<'_>) {
        let spans: Vec<_> = lines
            .iter()
            .map(|line| (line.addr, hex_len(&line.bytes)))
            .collect();
        for (line, hidden) in lines.iter_mut().zip(self.hold_secrets(&spans, mask)) {
            if hidden {
                line.bytes = HIDDEN.to_string();
                // The instruction says its bytes as well.
                line.mnemonic = HIDDEN.to_string();
                line.operands.clear();
                line.auto_comment = None;
                line.target = None;
                line.data = None;
            }
        }
    }

    /// Hides each of `hits` of a search for `kind` as [`Self::hide_lines`] does. A string found
    /// is text, which is masked with the rest of the answer.
    pub fn hide_hits(&self, hits: &mut [SearchHit], kind: SearchKind, mask: Mask<'_>) {
        let spans: Vec<_> = hits
            .iter()
            .map(|hit| match kind {
                SearchKind::Bytes => (hit.addr, hex_len(&hit.text)),
                SearchKind::Instruction => (hit.addr, MAX_INSN_BYTES),
                SearchKind::String => (hit.addr, 0),
            })
            .collect();
        for (hit, hidden) in hits.iter_mut().zip(self.hold_secrets(&spans, mask)) {
            if hidden {
                hit.text = HIDDEN.to_string();
            }
        }
    }

    /// Whether each of `spans`, an address and a number of bytes, holds a part of a secret.
    pub(super) fn hold_secrets(&self, spans: &[(u64, usize)], mask: Mask<'_>) -> Vec<bool> {
        let data = self.image.slice(&self.file);
        let mut out = Vec::with_capacity(spans.len());
        // The part of the file looked at last, and the secrets in it. Spans come in order, so
        // most lie in it.
        let (mut window, mut secrets) = (0..0, Vec::new());
        for &(addr, len) in spans {
            let Some(at) = self
                .image
                .file_offset_of(addr)
                .and_then(|(off, _)| usize::try_from(off).ok())
            else {
                out.push(false);
                continue;
            };
            let end = at.saturating_add(len).min(data.len());
            let wanted =
                at.saturating_sub(REACH / 2)..end.saturating_add(REACH / 2).min(data.len());
            if wanted.start < window.start || wanted.end > window.end {
                window = at.saturating_sub(REACH)..end.saturating_add(REACH).min(data.len());
                secrets = secret_spans(data.get(window.clone()).unwrap_or_default(), mask);
            }
            let hidden =
                |s: &Range<usize>| window.start + s.start < end && at < window.start + s.end;
            out.push(len > 0 && secrets.iter().any(hidden));
        }
        out
    }
}

/// How many bytes `hex` shows: pairs of digits with a space between.
const fn hex_len(hex: &str) -> usize {
    hex.len().div_ceil(3)
}

/// Where in `bytes` the secrets of its ASCII and UTF-16LE texts lie. Two in one text are one
/// stretch.
fn secret_spans(bytes: &[u8], mask: Mask<'_>) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    for run in text_runs(bytes) {
        if run.len() >= MIN_TEXT_CHARS
            && let Some(found) = changed(&String::from_utf8_lossy(&bytes[run.clone()]), mask)
        {
            out.push(run.start + found.start..run.start + found.end);
        }
    }
    for odd in 0..2 {
        let units = bytes.get(odd..).unwrap_or_default().as_chunks::<2>().0;
        let mut at = 0;
        while at < units.len() {
            let text: String = units[at..]
                .iter()
                .take_while(|unit| unit[1] == 0 && is_text(unit[0]))
                .map(|unit| char::from(unit[0]))
                .collect();
            if text.len() >= MIN_TEXT_CHARS
                && let Some(found) = changed(&text, mask)
            {
                let start = odd + 2 * at;
                out.push(start + 2 * found.start..start + 2 * found.end);
            }
            at += text.len().max(1);
        }
    }
    out
}

/// The part of `text` that `mask` changes.
fn changed(text: &str, mask: Mask<'_>) -> Option<Range<usize>> {
    let masked = mask(text);
    if masked == text {
        return None;
    }
    let same = |(a, b): &(u8, u8)| a == b;
    let head = text.bytes().zip(masked.bytes()).take_while(same).count();
    let most = text.len().min(masked.len()) - head;
    let tail = text.bytes().rev().zip(masked.bytes().rev());
    let tail = tail.take(most).take_while(same).count();
    Some(head..text.len() - tail)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_is_found_in_ascii_and_in_utf16_at_any_byte() {
        let mask = |text: &str| text.replace("s3cret", "[REDACTED]");
        let text = "key = s3cret;";
        let wide: Vec<u8> = text.bytes().flat_map(|b| [b, 0]).collect();
        for (bytes, width) in [(text.as_bytes(), 1), (&wide[..], 2)] {
            for shift in 1..3 {
                let file = [&vec![0xff; shift][..], bytes, &[0xff]].concat();
                let at = shift + 6 * width;
                assert_eq!(
                    secret_spans(&file, &mask),
                    vec![at..at + 6 * width],
                    "{width} {shift}"
                );
            }
        }
    }
}
