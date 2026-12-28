//! Screenshots attached to findings: what a mask is, the one kind of image a report may embed
//! ([`CleanPng`]), and the decoder a report is handed ([`ImageSanitizer`], made by `protect`).
//!
//! The workspace keeps the file as attached. Only what [`ImageSanitizer::sanitize`] returns ever
//! goes into a report: upright pixels with the masked rectangles painted over, written afresh.

use serde::{Deserialize, Serialize};

/// The largest file taken as an attachment.
pub const MAX_ATTACHMENT_BYTES: usize = 16 * 1024 * 1024;
/// The most pixels an attached image may hold (an 8K screen is 33 million).
pub const MAX_IMAGE_PIXELS: u64 = 40_000_000;
/// The longest side of an attached image, in pixels.
pub const MAX_IMAGE_SIDE: u32 = 16_384;

/// A rectangle of the upright image that leaves the workspace painted over.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaskRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

impl MaskRect {
    /// Whether the rectangle is not empty and lies inside a `width` x `height` image.
    #[must_use]
    pub fn fits(self, width: u32, height: u32) -> bool {
        self.width > 0
            && self.height > 0
            && self.x.checked_add(self.width).is_some_and(|r| r <= width)
            && self.y.checked_add(self.height).is_some_and(|b| b <= height)
    }
}

/// Why an image could not be taken in or made fit to leave the workspace.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ImageError(pub String);

impl ImageError {
    pub fn new(reason: impl Into<String>) -> Self {
        Self(reason.into())
    }
}

/// `bytes` as letters `a` to `p`, two each. Names made of them hold no digit, so no mask ever
/// reads one as a card or account number.
pub(crate) fn letters(bytes: &[u8]) -> String {
    bytes
        .iter()
        .flat_map(|b| [b >> 4, b & 15])
        .map(|n| char::from(b'a' + n))
        .collect()
}

const PNG_SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

/// A PNG of nothing but pixels: 8-bit RGB, not interlaced, and only the `IHDR`, `IDAT` and
/// `IEND` chunks, so it has no text, EXIF, colour profile or time in it.
#[derive(Clone, PartialEq, Eq)]
pub struct CleanPng {
    bytes: Vec<u8>,
    width: u32,
    height: u32,
}

impl std::fmt::Debug for CleanPng {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "CleanPng({}x{}, {} bytes)",
            self.width,
            self.height,
            self.bytes.len()
        )
    }
}

impl CleanPng {
    /// `bytes`, refused unless they are a PNG of the shape above.
    pub fn new(bytes: Vec<u8>) -> Result<Self, ImageError> {
        let bad = || ImageError::new("the image written is not a plain PNG");
        let mut rest = bytes.strip_prefix(PNG_SIGNATURE).ok_or_else(bad)?;
        let mut size = None;
        let mut pixels = false;
        loop {
            let (head, tail) = rest.split_at_checked(8).ok_or_else(bad)?;
            let len = u32::from_be_bytes([head[0], head[1], head[2], head[3]]) as usize;
            let (data, tail) = tail.split_at_checked(len).ok_or_else(bad)?;
            rest = tail.get(4..).ok_or_else(bad)?;
            match (&head[4..], size) {
                (b"IHDR", None) if len == 13 && data[8..] == [8, 2, 0, 0, 0] => {
                    let side = |at: usize| {
                        u32::from_be_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]])
                    };
                    size = Some((side(0), side(4)));
                }
                (b"IDAT", Some(_)) => pixels = true,
                (b"IEND", Some(_)) if len == 0 && rest.is_empty() && pixels => break,
                _ => return Err(bad()),
            }
        }
        let (width, height) = size.ok_or_else(bad)?;
        Ok(Self {
            bytes,
            width,
            height,
        })
    }

    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    #[must_use]
    pub const fn width(&self) -> u32 {
        self.width
    }

    #[must_use]
    pub const fn height(&self) -> u32 {
        self.height
    }

    /// The `IDAT` data joined: the pixels as a zlib stream of PNG-filtered rows.
    #[must_use]
    pub(crate) fn pixel_stream(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.bytes.len());
        let mut at = PNG_SIGNATURE.len();
        // The chunks were walked by `new`, so every length fits.
        while let Some(head) = self.bytes.get(at..at + 8) {
            let len = u32::from_be_bytes([head[0], head[1], head[2], head[3]]) as usize;
            if &head[4..] == b"IDAT" {
                out.extend_from_slice(&self.bytes[at + 8..at + 8 + len]);
            }
            at += 12 + len;
        }
        out
    }
}

/// The format of an attached file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageFormat {
    Png,
    Jpeg,
}

impl ImageFormat {
    #[must_use]
    pub const fn media_type(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
        }
    }
}

/// What [`ImageSanitizer::sanitize`] made of an attached file.
#[derive(Debug, Clone)]
pub struct Sanitized {
    /// What the file was.
    pub format: ImageFormat,
    /// The upright image, masked.
    pub image: CleanPng,
}

/// Turns an attached file into the image that may leave the workspace.
pub trait ImageSanitizer {
    /// Decode `source` (a PNG or JPEG file), paint over `masks` (rectangles of the upright
    /// image) and write what is left as a fresh PNG.
    ///
    /// # Errors
    /// When the file cannot be decoded whole, is past the size limits, or a mask does not lie
    /// inside the image. Nothing of the file is returned then.
    fn sanitize(&self, source: &[u8], masks: &[MaskRect]) -> Result<Sanitized, ImageError>;
}

/// A sanitized screenshot as a report embeds it, its caption and alternative text to be masked
/// with the finding's other text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Screenshot {
    pub attachment_id: String,
    pub caption: String,
    pub alt_text: String,
    pub image: CleanPng,
}
