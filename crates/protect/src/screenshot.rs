//! Screenshots made fit to leave the workspace: the attached PNG or JPEG is decoded whole, the
//! masked rectangles are painted black, the picture is turned upright and written as a new PNG
//! holding pixels and nothing else. Every failure is an error; no part of the file is passed on.
//!
//! A JPEG is coded in blocks of pixels (8 to 32 a side, colour shared between neighbours), so
//! what stood under a mask also shaped the pixels around it. Its masks therefore grow to whole
//! blocks, and two pixels more for the colour drawn from the next one.

use std::io::Cursor;
use std::path::Path;

use domain::{
    CleanPng, ImageError, ImageFormat, ImageSanitizer, LinkedReport, MAX_ATTACHMENT_BYTES,
    MAX_IMAGE_PIXELS, MAX_IMAGE_SIDE, MaskRect, Sanitized, is_screenshot_asset,
};
use policy::{EntryKind, FsConfinementError, WorkspaceRoot};
use zune_core::bytestream::ZCursor;
use zune_core::colorspace::ColorSpace;
use zune_core::options::DecoderOptions;
use zune_jpeg::JpegDecoder;

/// The colour under a mask, whatever stood there.
const FILL: [u8; 3] = [0, 0, 0];
/// The most memory the PNG decoder may take beside the picture itself.
const PNG_DECODER_BYTES: usize = 64 * 1024 * 1024;
/// The most entries of an asset directory looked through.
const ASSET_LISTING_CAP: usize = 100_000;

/// The one [`ImageSanitizer`]: reports and the app's preview both take their pixels from it.
#[derive(Debug, Clone, Copy, Default)]
pub struct ScreenshotSanitizer;

/// A decoded picture as its file stores it: rows of RGB, not yet turned.
struct Stored {
    width: u32,
    height: u32,
    rgb: Vec<u8>,
    /// The EXIF orientation, 1 to 8.
    orientation: u16,
    format: ImageFormat,
    /// Masks grow to multiples of this, then by two pixels (1 and none for a lossless file).
    block: (u32, u32),
}

impl ImageSanitizer for ScreenshotSanitizer {
    fn sanitize(&self, source: &[u8], masks: &[MaskRect]) -> Result<Sanitized, ImageError> {
        if source.len() > MAX_ATTACHMENT_BYTES {
            return Err(ImageError::new(format!(
                "the file is over {MAX_ATTACHMENT_BYTES} bytes"
            )));
        }
        let mut stored = if source.starts_with(b"\x89PNG\r\n\x1a\n") {
            read_png(source)?
        } else if source.starts_with(&[0xFF, 0xD8, 0xFF]) {
            read_jpeg(source)?
        } else {
            return Err(ImageError::new("only PNG and JPEG images can be attached"));
        };
        let turned = stored.orientation >= 5;
        let (width, height) = if turned {
            (stored.height, stored.width)
        } else {
            (stored.width, stored.height)
        };
        for &mask in masks {
            if !mask.fits(width, height) {
                return Err(ImageError::new("a mask is not inside the image"));
            }
            paint(&mut stored, mask);
        }
        let format = stored.format;
        let rgb = upright(stored);
        Ok(Sanitized {
            format,
            image: write_png(width, height, &rgb)?,
        })
    }
}

fn check_size(width: usize, height: usize) -> Result<(u32, u32), ImageError> {
    let pixels = width as u64 * height as u64;
    let side = MAX_IMAGE_SIDE as usize;
    if width == 0 || height == 0 || width > side || height > side || pixels > MAX_IMAGE_PIXELS {
        return Err(ImageError::new(format!(
            "the image is {width}x{height}; the most taken is {MAX_IMAGE_SIDE} a side and \
             {MAX_IMAGE_PIXELS} pixels"
        )));
    }
    // Both are at most MAX_IMAGE_SIDE.
    Ok((width as u32, height as u32))
}

fn read_png(source: &[u8]) -> Result<Stored, ImageError> {
    let bad = |e: png::DecodingError| ImageError::new(format!("the PNG cannot be read: {e}"));
    let mut decoder = png::Decoder::new_with_limits(
        Cursor::new(source),
        png::Limits {
            bytes: PNG_DECODER_BYTES,
        },
    );
    decoder.ignore_checksums(false);
    // Palettes and low depths are widened to 8 bits, 16-bit cut to its high bytes.
    decoder.set_transformations(png::Transformations::normalize_to_color8());
    let header = decoder.read_header_info().map_err(bad)?;
    let (width, height) = check_size(header.width as usize, header.height as usize)?;
    let mut reader = decoder.read_info().map_err(bad)?;
    if reader.info().animation_control.is_some() {
        return Err(ImageError::new("animated images cannot be attached"));
    }
    let size = reader
        .output_buffer_size()
        .ok_or_else(|| ImageError::new("the PNG is too large"))?;
    let mut pixels = vec![0; size];
    let frame = reader.next_frame(&mut pixels).map_err(bad)?;
    // Reads to the end chunk: a file cut short is not taken.
    reader.finish().map_err(bad)?;
    pixels.truncate(frame.buffer_size());
    let channels = frame.color_type.samples();
    // Transparent pixels are laid over white, so no colour hidden behind them is written.
    let over_white = |colour: u8, alpha: u8| {
        let (c, a) = (u16::from(colour), u16::from(alpha));
        // At most 255.
        ((c * a + 255 * (255 - a) + 127) / 255) as u8
    };
    let rgb = match channels {
        3 => pixels,
        1 => pixels.iter().flat_map(|&g| [g, g, g]).collect(),
        2 => pixels
            .as_chunks::<2>()
            .0
            .iter()
            .flat_map(|&[v, a]| {
                let g = over_white(v, a);
                [g, g, g]
            })
            .collect(),
        4 => pixels
            .as_chunks::<4>()
            .0
            .iter()
            .flat_map(|&[r, g, b, a]| [over_white(r, a), over_white(g, a), over_white(b, a)])
            .collect(),
        _ => return Err(ImageError::new("the PNG's colour form is not known")),
    };
    let orientation = reader
        .info()
        .exif_metadata
        .as_deref()
        .map_or(1, orientation_of);
    Ok(Stored {
        width,
        height,
        rgb,
        orientation,
        format: ImageFormat::Png,
        block: (1, 1),
    })
}

fn read_jpeg(source: &[u8]) -> Result<Stored, ImageError> {
    let bad = |e: zune_jpeg::errors::DecodeErrors| {
        ImageError::new(format!("the JPEG cannot be read: {e}"))
    };
    let options = DecoderOptions::default()
        // A file cut short or damaged is an error, not a picture with grey in it.
        .set_strict_mode(true)
        .set_max_width(MAX_IMAGE_SIDE as usize)
        .set_max_height(MAX_IMAGE_SIDE as usize)
        .jpeg_set_out_colorspace(ColorSpace::RGB);
    let mut decoder = JpegDecoder::new_with_options(ZCursor::new(source), options);
    decoder.decode_headers().map_err(bad)?;
    let (w, h) = decoder
        .dimensions()
        .ok_or_else(|| ImageError::new("the JPEG has no size"))?;
    let (width, height) = check_size(w, h)?;
    let rgb = decoder.decode().map_err(bad)?;
    let orientation = decoder.exif().map_or(1, |e| orientation_of(e));
    Ok(Stored {
        width,
        height,
        rgb,
        orientation,
        format: ImageFormat::Jpeg,
        block: block_of(source),
    })
}

/// The pixels one coding block of the JPEG covers: 8 times the largest sampling factors of its
/// frame header, or the largest there can be when that is not found.
fn block_of(jpeg: &[u8]) -> (u32, u32) {
    let largest = (32, 32);
    let mut at = 2;
    while let Some(&[0xFF, marker, high, low]) = jpeg.get(at..at + 4) {
        if marker == 0xFF {
            at += 1;
            continue;
        }
        let len = usize::from(u16::from_be_bytes([high, low]));
        // The frame headers, not the Huffman, arithmetic or reserved tables among them.
        if matches!(marker, 0xC0..=0xCF) && !matches!(marker, 0xC4 | 0xC8 | 0xCC) {
            let Some(count) = jpeg.get(at + 9) else {
                return largest;
            };
            let factors = (0..usize::from(*count)).filter_map(|i| jpeg.get(at + 11 + 3 * i));
            let (h, v) = factors.fold((1, 1), |(h, v), &f| {
                (h.max(u32::from(f >> 4)), v.max(u32::from(f & 15)))
            });
            return (8 * h.min(4), 8 * v.min(4));
        }
        at += 2 + len;
    }
    largest
}

/// The orientation (tag `0x0112`) of a TIFF header's first directory; 1, as stored, without one.
fn orientation_of(tiff: &[u8]) -> u16 {
    let tiff = tiff.strip_prefix(b"Exif\0\0").unwrap_or(tiff);
    let big = tiff.starts_with(b"MM");
    let read = |at: usize, len: usize| -> Option<u32> {
        let bytes = tiff.get(at..at.checked_add(len)?)?;
        let fold = |v: u32, &b: &u8| (v << 8) | u32::from(b);
        Some(if big {
            bytes.iter().fold(0, fold)
        } else {
            bytes.iter().rev().fold(0, fold)
        })
    };
    let found = || {
        let ifd = read(4, 4)? as usize;
        let count = read(ifd, 2)? as usize;
        (0..count)
            .map(|i| ifd + 2 + 12 * i)
            .find(|&entry| read(entry, 2) == Some(0x0112))
            .and_then(|entry| read(entry + 8, 2))
    };
    match found() {
        Some(o @ 1..=8) => o as u16,
        _ => 1,
    }
}

/// The stored pixel shown at `(u, v)` of the upright picture, for a `width` x `height` file.
fn stored_at(orientation: u16, width: u32, height: u32, u: u32, v: u32) -> (u32, u32) {
    match orientation {
        2 => (width - 1 - u, v),
        3 => (width - 1 - u, height - 1 - v),
        4 => (u, height - 1 - v),
        5 => (v, u),
        6 => (v, height - 1 - u),
        7 => (width - 1 - v, height - 1 - u),
        8 => (width - 1 - v, u),
        _ => (u, v),
    }
}

/// Paint `mask`, a rectangle of the upright picture that lies inside it, on the stored pixels.
fn paint(stored: &mut Stored, mask: MaskRect) {
    let (w, h) = (stored.width, stored.height);
    let a = stored_at(stored.orientation, w, h, mask.x, mask.y);
    let b = stored_at(
        stored.orientation,
        w,
        h,
        mask.x + mask.width - 1,
        mask.y + mask.height - 1,
    );
    let mut x = (a.0.min(b.0), a.0.max(b.0) + 1);
    let mut y = (a.1.min(b.1), a.1.max(b.1) + 1);
    let (bw, bh) = stored.block;
    if (bw, bh) != (1, 1) {
        let grow = |(from, to): (u32, u32), block: u32, end: u32| {
            (
                (from / block * block).saturating_sub(2),
                (to.div_ceil(block) * block + 2).min(end),
            )
        };
        x = grow(x, bw, w);
        y = grow(y, bh, h);
    }
    let row = w as usize * 3;
    for line in y.0..y.1 {
        let start = line as usize * row;
        let covered = &mut stored.rgb[start + x.0 as usize * 3..start + x.1 as usize * 3];
        covered.as_chunks_mut::<3>().0.fill(FILL);
    }
}

/// The pixels turned as the file says they are to be shown.
fn upright(stored: Stored) -> Vec<u8> {
    let (w, h, orientation) = (stored.width, stored.height, stored.orientation);
    if orientation == 1 {
        return stored.rgb;
    }
    let (width, height) = if orientation >= 5 { (h, w) } else { (w, h) };
    let mut out = Vec::with_capacity(stored.rgb.len());
    for v in 0..height {
        for u in 0..width {
            let (x, y) = stored_at(orientation, w, h, u, v);
            let at = (y as usize * w as usize + x as usize) * 3;
            out.extend_from_slice(&stored.rgb[at..at + 3]);
        }
    }
    out
}

fn write_png(width: u32, height: u32, rgb: &[u8]) -> Result<CleanPng, ImageError> {
    let bad = |e: png::EncodingError| ImageError::new(format!("the PNG cannot be written: {e}"));
    let mut out = Vec::new();
    let mut encoder = png::Encoder::new(&mut out, width, height);
    encoder.set_color(png::ColorType::Rgb);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header().map_err(bad)?;
    writer.write_image_data(rgb).map_err(bad)?;
    writer.finish().map_err(bad)?;
    CleanPng::new(out)
}

/// Write a Markdown report that links screenshots, as `file` under `root`: first the files it
/// links into the directory `dir`, then the report, and only then remove the screenshot files
/// an earlier writing left there. A writing that fails leaves the earlier report and its
/// pictures as they were. Both are owner-only. No other file is touched; a `dir` that is or
/// passes through a symbolic link is refused.
pub fn write_markdown_report(
    root: &WorkspaceRoot,
    file: &Path,
    dir: &Path,
    report: &LinkedReport,
) -> Result<(), FsConfinementError> {
    let held = match root.read_dir(Some(dir), ASSET_LISTING_CAP) {
        Ok(entries) => entries,
        Err(FsConfinementError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e),
    };
    let mut written = Vec::new();
    for (name, png) in report.assets() {
        root.write_private_atomic(dir.join(&name), png)?;
        written.push(name);
    }
    let dir_name = dir.file_name().and_then(|n| n.to_str()).unwrap_or_default();
    root.write_private_atomic(file, report.linked(dir_name).as_bytes())?;
    for entry in held {
        if entry.kind == EntryKind::File
            && is_screenshot_asset(&entry.name)
            && !written.contains(&entry.name)
        {
            root.remove_file(dir.join(&entry.name))?;
        }
    }
    Ok(())
}
