//! Cutting a text that may hold secrets, or splitting it into lines: masked first, cut after. A
//! cut made before leaves half of a secret, which no masking rule knows any more.

use std::ops::{Deref, Range};

/// Hides the secrets of a text. It has to be given a text whole.
pub type Mask<'a> = &'a dyn Fn(&str) -> String;

/// What [`lines`] splits a text at, and so what a text must not hold to stay unmasked. A tab ends
/// a line too, as it does in the lists of a file's strings.
const LINE_ENDS: [char; 3] = ['\n', '\r', '\t'];

/// A text whose secrets were hidden while it was whole, so any part of it can be shown.
#[derive(Debug, Clone)]
pub struct Masked(String);

impl Masked {
    #[must_use]
    pub fn new(text: &str, mask: Mask<'_>) -> Self {
        Self(mask(text))
    }

    /// [`Self::new`] for one of many short texts: a single line of at most `uncut` bytes is
    /// neither split nor cut, so it stays as it is, for whoever shows it to mask.
    #[must_use]
    pub fn before_cut(uncut: usize, text: &str, mask: Mask<'_>) -> Self {
        if text.len() <= uncut && !text.contains(LINE_ENDS) {
            Self(text.to_string())
        } else {
            Self::new(text, mask)
        }
    }

    /// The first `max` bytes, or a little less so that no character is cut.
    #[must_use]
    pub fn cut(&self, max: usize) -> &str {
        &self.0[..self.0.floor_char_boundary(max)]
    }
}

impl Deref for Masked {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

/// Whether `b` is a printable ASCII character, a tab or a line break.
pub(crate) const fn is_text(b: u8) -> bool {
    matches!(b, 0x20..=0x7e | b'\t' | b'\n' | b'\r')
}

/// The longest runs of text in `bytes`, over line breaks: a private key is one run.
pub(crate) fn text_runs(bytes: &[u8]) -> impl Iterator<Item = Range<usize>> + '_ {
    let mut at = 0;
    std::iter::from_fn(move || {
        let start = at + bytes.get(at..)?.iter().position(|&b| is_text(b))?;
        let len = bytes[start..].iter().position(|&b| !is_text(b));
        at = len.map_or(bytes.len(), |len| start + len);
        Some(start..at)
    })
}

/// The lines of `text` and where each starts in it.
pub(crate) fn lines(text: &str) -> impl Iterator<Item = (usize, &str)> {
    let mut at = 0;
    text.split(LINE_ENDS).map(move |line| {
        let start = at;
        at += line.len() + 1;
        (start, line)
    })
}
