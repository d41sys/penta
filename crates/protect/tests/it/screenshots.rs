//! Screenshots attached to findings, read back from what leaves the workspace by readers of
//! this file's own (PNG with `flate2`, PDF with `pdf-extract`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use domain::{
    AttachmentError, BlobStore, CleanPng, FindingAttachment, FindingRecord, ImageFormat,
    ImageSanitizer, LinkedReport, MaskRect, NewAttachment, PdfBlock, Screenshots, WorkspaceStore,
    enrich_findings, export_executive_report_html_linked, export_findings_csv,
    export_findings_json, export_findings_markdown_linked, export_findings_sarif,
    export_workspace_archive, export_workspace_attestation, export_workspace_pdf,
    is_screenshot_asset, redact_enriched_findings, render_pdf, restore_workspace_archive,
    verify_workspace_archive,
};
use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use pdf_extract::{Document, Object};
use policy::WorkspaceRoot;
use protect::screenshot::{ScreenshotSanitizer, write_markdown_report};

const SECRET_A: &[u8] = include_bytes!("../fixtures/secret_a.jpg");
const SECRET_B: &[u8] = include_bytes!("../fixtures/secret_b.jpg");
const BLOCKS_444: &[u8] = include_bytes!("../fixtures/blocks_444.jpg");
const BLOCKS_422: &[u8] = include_bytes!("../fixtures/blocks_422.jpg");
const BLOCKS_411: &[u8] = include_bytes!("../fixtures/blocks_411.jpg");
const RED_BLUE: &[u8] = include_bytes!("../fixtures/red_blue.jpg");
const RED_BLUE_CMYK: &[u8] = include_bytes!("../fixtures/red_blue_cmyk.jpg");

// ---- Writing and reading PNG without the code under test --------------------------------

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0_u32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & 0_u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}

fn chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(data.len()).unwrap().to_be_bytes().to_vec();
    let mut body = kind.to_vec();
    body.extend_from_slice(data);
    out.extend_from_slice(&body);
    out.extend_from_slice(&crc32(&body).to_be_bytes());
    out
}

fn zlib(data: &[u8]) -> Vec<u8> {
    let mut z = ZlibEncoder::new(Vec::new(), Compression::fast());
    z.write_all(data).unwrap();
    z.finish().unwrap()
}

/// A PNG of `depth` bits and `color` type over the raw (unfiltered) rows, with `extra` chunks
/// before the pixels.
fn png_of(w: u32, h: u32, depth: u8, color: u8, rows: &[u8], extra: &[Vec<u8>]) -> Vec<u8> {
    let mut ihdr = w.to_be_bytes().to_vec();
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[depth, color, 0, 0, 0]);
    let stride = rows.len() / h as usize;
    let mut raw = Vec::new();
    for row in rows.chunks(stride) {
        raw.push(0);
        raw.extend_from_slice(row);
    }
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    out.extend(chunk(b"IHDR", &ihdr));
    extra.iter().for_each(|c| out.extend_from_slice(c));
    out.extend(chunk(b"IDAT", &zlib(&raw)));
    out.extend(chunk(b"IEND", &[]));
    out
}

/// An RGB picture: `pixel(x, y)` row by row.
fn rgb_of(w: u32, h: u32, pixel: impl Fn(u32, u32) -> [u8; 3]) -> Vec<u8> {
    (0..h)
        .flat_map(|y| (0..w).map(move |x| (x, y)))
        .flat_map(|(x, y)| pixel(x, y))
        .collect()
}

struct Read8 {
    width: u32,
    height: u32,
    rgb: Vec<u8>,
    chunks: Vec<String>,
}

impl Read8 {
    fn at(&self, x: u32, y: u32) -> [u8; 3] {
        let i = ((y * self.width + x) * 3) as usize;
        [self.rgb[i], self.rgb[i + 1], self.rgb[i + 2]]
    }
}

/// Undo PNG row filtering of 8-bit RGB rows.
fn unfilter(raw: &[u8], w: u32) -> Vec<u8> {
    let stride = w as usize * 3;
    let mut out: Vec<u8> = Vec::new();
    for row in raw.chunks(stride + 1) {
        let filter = row[0];
        let start = out.len();
        for (i, &v) in row[1..].iter().enumerate() {
            let a = if i >= 3 { out[start + i - 3] } else { 0 };
            let b = if start >= stride {
                out[start + i - stride]
            } else {
                0
            };
            let c = if i >= 3 && start >= stride {
                out[start + i - stride - 3]
            } else {
                0
            };
            let predicted = match filter {
                0 => 0,
                1 => a,
                2 => b,
                3 => u8::try_from((u16::from(a) + u16::from(b)) / 2).unwrap(),
                4 => {
                    let p = i16::from(a) + i16::from(b) - i16::from(c);
                    let (pa, pb, pc) = (
                        (p - i16::from(a)).abs(),
                        (p - i16::from(b)).abs(),
                        (p - i16::from(c)).abs(),
                    );
                    if pa <= pb && pa <= pc {
                        a
                    } else if pb <= pc {
                        b
                    } else {
                        c
                    }
                }
                other => panic!("filter {other}"),
            };
            out.push(v.wrapping_add(predicted));
        }
    }
    out
}

fn read_png(bytes: &[u8]) -> Read8 {
    let mut rest = bytes.strip_prefix(b"\x89PNG\r\n\x1a\n").expect("a PNG");
    let (mut width, mut height) = (0, 0);
    let mut data = Vec::new();
    let mut chunks = Vec::new();
    while !rest.is_empty() {
        let len = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
        let kind = String::from_utf8(rest[4..8].to_vec()).unwrap();
        let body = &rest[8..8 + len];
        if kind == "IHDR" {
            width = u32::from_be_bytes(body[..4].try_into().unwrap());
            height = u32::from_be_bytes(body[4..8].try_into().unwrap());
            assert_eq!(body[8..], [8, 2, 0, 0, 0], "8-bit RGB, not interlaced");
        }
        if kind == "IDAT" {
            data.extend_from_slice(body);
        }
        chunks.push(kind);
        rest = &rest[12 + len..];
    }
    let mut raw = Vec::new();
    ZlibDecoder::new(&data[..]).read_to_end(&mut raw).unwrap();
    Read8 {
        width,
        height,
        rgb: unfilter(&raw, width),
        chunks,
    }
}

/// A TIFF header saying how the picture is turned, with a comment in it.
fn exif_of(orientation: u16) -> Vec<u8> {
    let mut tiff = b"MM\0*\0\0\0\x08\0\x01\x01\x12\0\x03\0\0\0\x01".to_vec();
    tiff.extend_from_slice(&orientation.to_be_bytes());
    tiff.extend_from_slice(b"\0\0\0\0\0\0PLANTED-GPS");
    tiff
}

/// `jpeg` with its EXIF segment replaced by one saying `orientation`, and a comment.
fn jpeg_with(jpeg: &[u8], orientation: u16) -> Vec<u8> {
    let segment = |marker: u8, body: &[u8]| {
        let mut out = vec![0xFF, marker];
        out.extend_from_slice(&u16::try_from(body.len() + 2).unwrap().to_be_bytes());
        out.extend_from_slice(body);
        out
    };
    let mut exif = b"Exif\0\0".to_vec();
    exif.extend(exif_of(orientation));
    let mut out = jpeg[..2].to_vec();
    out.extend(segment(0xE1, &exif));
    out.extend(segment(0xFE, b"PLANTED-COMMENT"));
    // Its own segments but the APP1 the writer of the fixture put there.
    let mut at = 2;
    while jpeg[at + 1] != 0xDA {
        let end = at + 2 + usize::from(u16::from_be_bytes([jpeg[at + 2], jpeg[at + 3]]));
        if jpeg[at + 1] != 0xE1 {
            out.extend_from_slice(&jpeg[at..end]);
        }
        at = end;
    }
    out.extend_from_slice(&jpeg[at..]);
    out
}

fn mask(x: u32, y: u32, width: u32, height: u32) -> MaskRect {
    MaskRect {
        x,
        y,
        width,
        height,
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn sanitized(source: &[u8], masks: &[MaskRect]) -> Read8 {
    read_png(
        ScreenshotSanitizer
            .sanitize(source, masks)
            .expect("sanitized")
            .image
            .bytes(),
    )
}

fn refused(source: &[u8], masks: &[MaskRect]) -> String {
    ScreenshotSanitizer
        .sanitize(source, masks)
        .expect_err("refused")
        .0
}

// ---- The image that may leave ------------------------------------------------------------

/// A PNG of a ramp with a red secret at 4..12 x 3..9, carrying every kind of metadata chunk.
fn planted_png() -> Vec<u8> {
    let rows = rgb_of(24, 16, |x, y| {
        if (4..12).contains(&x) && (3..9).contains(&y) {
            [213, 17, 29]
        } else {
            [
                u8::try_from(x * 9).unwrap(),
                u8::try_from(y * 13).unwrap(),
                90,
            ]
        }
    });
    let mut profile = b"icc\0\0".to_vec();
    profile.extend(zlib(b"PLANTED-ICC"));
    png_of(
        24,
        16,
        8,
        2,
        &rows,
        &[
            chunk(b"tEXt", b"Comment\0PLANTED-TEXT"),
            chunk(b"eXIf", &exif_of(1)),
            chunk(b"iCCP", &profile),
            chunk(b"tIME", &[7, 232, 1, 2, 3, 4, 5]),
            chunk(b"prVt", b"PLANTED-PRIVATE"),
        ],
    )
}

#[test]
fn the_exported_png_is_pixels_only_and_the_mask_is_one_flat_colour() {
    let source = planted_png();
    let original = read_png_source(&source);
    let out = ScreenshotSanitizer
        .sanitize(&source, &[mask(4, 3, 8, 6)])
        .expect("sanitized");
    assert_eq!(out.format, ImageFormat::Png);
    let bytes = out.image.bytes();
    let read = read_png(bytes);
    assert!(
        read.chunks
            .iter()
            .all(|c| ["IHDR", "IDAT", "IEND"].contains(&c.as_str())),
        "{:?}",
        read.chunks
    );
    assert!(!contains(bytes, b"PLANTED"));
    for y in 0..16 {
        for x in 0..24 {
            if (4..12).contains(&x) && (3..9).contains(&y) {
                assert_eq!(read.at(x, y), [0, 0, 0], "under the mask at {x},{y}");
            } else {
                assert_eq!(read.at(x, y), original.at(x, y), "outside at {x},{y}");
            }
        }
    }
}

/// [`read_png`] of a fixture, whose metadata chunks it passes over.
fn read_png_source(bytes: &[u8]) -> Read8 {
    read_png(bytes)
}

#[test]
fn what_a_jpeg_holds_under_a_mask_leaves_no_trace_in_or_around_it() {
    // The two files differ only in what stands in the block the mask covers.
    let masks = [mask(20, 18, 16, 12)];
    let a = ScreenshotSanitizer.sanitize(SECRET_A, &masks).unwrap();
    let b = ScreenshotSanitizer.sanitize(SECRET_B, &masks).unwrap();
    assert_eq!(a.format, ImageFormat::Jpeg);
    assert_ne!(
        sanitized(SECRET_A, &[]).rgb,
        sanitized(SECRET_B, &[]).rgb,
        "the fixtures differ"
    );
    assert!(
        a.image == b.image,
        "what stood under the mask shows in the pixels written"
    );
    let read = read_png(a.image.bytes());
    for y in 18..30 {
        for x in 20..36 {
            assert_eq!(read.at(x, y), [0, 0, 0]);
        }
    }
    // The mask grows to the JPEG's blocks, not over the picture.
    assert_ne!(read.at(2, 2), [0, 0, 0]);
    assert_ne!(read.at(60, 45), [0, 0, 0]);
    for planted in [&b"Exif"[..], b"Photoshop", b"JFIF"] {
        assert!(!contains(a.image.bytes(), planted));
    }
}

#[test]
fn the_orientation_of_the_file_is_applied_and_masks_are_of_the_upright_image() {
    // Red on the left, blue on the right, 32x16; turned a quarter clockwise it is 16x32 with
    // red on top.
    let turned = jpeg_with(RED_BLUE, 6);
    let read = sanitized(&turned, &[]);
    assert_eq!((read.width, read.height), (16, 32));
    let red = |p: [u8; 3]| p[0] > 150 && p[2] < 90;
    let blue = |p: [u8; 3]| p[2] > 150 && p[0] < 90;
    assert!(red(read.at(8, 4)), "{:?}", read.at(8, 4));
    assert!(blue(read.at(8, 27)), "{:?}", read.at(8, 27));
    // A mask of the top of the upright picture covers the red, not the blue.
    let masked = sanitized(&turned, &[mask(0, 0, 16, 8)]);
    assert_eq!(masked.at(8, 4), [0, 0, 0]);
    assert!(blue(masked.at(8, 27)));
    assert!(!contains(
        ScreenshotSanitizer
            .sanitize(&turned, &[])
            .unwrap()
            .image
            .bytes(),
        b"PLANTED"
    ));

    // Every orientation of a 3x2 PNG, told apart by its corner.
    let rows = rgb_of(3, 2, |x, y| [u8::try_from(x + 3 * y).unwrap() * 40, 0, 0]);
    let corners = |orientation: u16| {
        let source = png_of(3, 2, 8, 2, &rows, &[chunk(b"eXIf", &exif_of(orientation))]);
        let read = sanitized(&source, &[]);
        let (w, h) = (read.width, read.height);
        [
            read.at(0, 0),
            read.at(w - 1, 0),
            read.at(0, h - 1),
            read.at(w - 1, h - 1),
        ]
        .map(|p| p[0] / 40)
    };
    assert_eq!(corners(1), [0, 2, 3, 5]);
    assert_eq!(corners(2), [2, 0, 5, 3]);
    assert_eq!(corners(3), [5, 3, 2, 0]);
    assert_eq!(corners(4), [3, 5, 0, 2]);
    assert_eq!(corners(5), [0, 3, 2, 5]);
    assert_eq!(corners(6), [3, 0, 5, 2]);
    assert_eq!(corners(7), [5, 2, 3, 0]);
    assert_eq!(corners(8), [2, 5, 0, 3]);
}

#[test]
fn every_colour_form_becomes_opaque_rgb_and_hidden_colour_does_not_survive() {
    // 16-bit RGB keeps the high bytes.
    let deep = png_of(1, 1, 16, 2, &[10, 99, 20, 99, 30, 99], &[]);
    assert_eq!(sanitized(&deep, &[]).at(0, 0), [10, 20, 30]);
    let grey = png_of(2, 1, 8, 0, &[7, 200], &[]);
    assert_eq!(sanitized(&grey, &[]).at(1, 0), [200, 200, 200]);
    let palette = png_of(
        2,
        1,
        8,
        3,
        &[0, 1],
        &[
            chunk(b"PLTE", &[1, 2, 3, 4, 5, 6]),
            chunk(b"tRNS", &[255, 0]),
        ],
    );
    let read = sanitized(&palette, &[]);
    assert_eq!(read.at(0, 0), [1, 2, 3]);
    assert_eq!(read.at(1, 0), [255, 255, 255]);
    // A transparent pixel keeps its colour in the file; it must not come out.
    let clear = png_of(1, 1, 8, 6, &[213, 17, 29, 0], &[]);
    assert_eq!(sanitized(&clear, &[]).at(0, 0), [255, 255, 255]);
    let cmyk = sanitized(RED_BLUE_CMYK, &[]);
    assert!(
        cmyk.at(4, 8)[0] > 120 && cmyk.at(4, 8)[2] < 110,
        "{:?}",
        cmyk.at(4, 8)
    );
    assert!(
        cmyk.at(28, 8)[2] > 100 && cmyk.at(28, 8)[0] < 110,
        "{:?}",
        cmyk.at(28, 8)
    );
}

#[test]
fn what_cannot_be_decoded_whole_and_safely_is_refused() {
    let good = planted_png();
    refused(&good[..good.len() / 2], &[]);
    refused(&SECRET_A[..SECRET_A.len() / 2], &[]);
    // Cut short and closed with an end marker: only strict decoding tells.
    let mut closed = BLOCKS_444[..700].to_vec();
    closed.extend_from_slice(&[0xFF, 0xD9]);
    refused(&closed, &[]);
    refused(b"GIF89a\x01\0\x01\0\0\0\0;", &[]);
    refused(b"", &[]);
    let mut flipped = good.clone();
    let at = flipped.len() - 30;
    flipped[at] ^= 0x55;
    refused(&flipped, &[]);
    // A bomb: the header alone claims ten billion pixels.
    let huge = png_of(100_000, 100_000, 8, 2, &[0; 100_000], &[]);
    assert!(refused(&huge, &[]).contains("pixels"));
    let wide = png_of(20_000, 1, 8, 0, &[0; 20_000], &[]);
    refused(&wide, &[]);
    let animated = png_of(
        1,
        1,
        8,
        2,
        &[1, 2, 3],
        &[chunk(b"acTL", &[0, 0, 0, 2, 0, 0, 0, 0])],
    );
    assert!(refused(&animated, &[]).contains("animated"));
    let big = vec![0; domain::MAX_ATTACHMENT_BYTES + 1];
    refused(&big, &[]);
    // A mask that is not inside the image is an error, never skipped.
    refused(&good, &[mask(20, 0, 5, 1)]);
    refused(&good, &[mask(0, 0, 0, 1)]);
}

// ---- Reports -------------------------------------------------------------------------------

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("penta-shots-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct Workspace {
    dir: PathBuf,
    store: WorkspaceStore,
    blobs: BlobStore,
}

fn finding(id: &str, title: &str) -> FindingRecord {
    FindingRecord {
        id: id.into(),
        title: title.into(),
        severity: "high".into(),
        vuln_class: "CWE-639".into(),
        status: "verified".into(),
        asset_id: Some(format!("origin:{id}.lab")),
        traffic_id: None,
        summary: "Cross-tenant read.".into(),
        poc_script: None,
        created_at_ms: 1,
    }
}

impl Workspace {
    fn new(name: &str) -> Self {
        let dir = temp(name);
        let store = WorkspaceStore::open(dir.join("workspace.sqlite")).unwrap();
        let blobs = BlobStore::open(dir.join("blobs")).unwrap();
        store
            .upsert_finding(&finding("F-1", "Invoice leak"), domain::VerdictSource::Scan)
            .unwrap();
        Self { dir, store, blobs }
    }

    fn attach(&self, finding: &str, name: &str, bytes: &[u8]) -> FindingAttachment {
        self.store
            .add_finding_attachment(
                NewAttachment {
                    finding_id: finding,
                    file_name: name,
                    bytes,
                },
                &self.blobs,
                &ScreenshotSanitizer,
                2,
            )
            .unwrap()
    }

    fn screenshots(&self) -> Screenshots<'_> {
        Screenshots {
            blobs: &self.blobs,
            sanitizer: &ScreenshotSanitizer,
        }
    }

    fn blob_path(&self, hash: &str) -> PathBuf {
        self.dir.join("blobs").join(&hash[..2]).join(hash)
    }

    /// The HTML and Markdown reports, made as the CLI and the desktop make them.
    fn linked(&self, markdown: bool) -> Result<LinkedReport, String> {
        let mut items = enrich_findings(&self.store.list_findings().unwrap(), &[], &[], &[]);
        self.screenshots()
            .add_to(&self.store, &mut items)
            .map_err(|e| e.to_string())?;
        let (items, _) = redact_enriched_findings(&items, &mask_secrets);
        Ok(if markdown {
            export_findings_markdown_linked(&items)
        } else {
            export_executive_report_html_linked("lab", &items, &[], &[])
        })
    }
}

fn mask_secrets(text: &str) -> String {
    protect::SecretScanner::new().redact_safe(text).0
}

/// Every `data:` PNG of an HTML report.
fn inline_images(html: &str) -> Vec<Vec<u8>> {
    html.split("data:image/png;base64,")
        .skip(1)
        .map(|rest| STANDARD.decode(rest.split('"').next().unwrap()).unwrap())
        .collect()
}

/// The image XObjects of a PDF: width and the pixels, decoded here.
fn pdf_images(pdf: &str) -> Vec<(u32, Vec<u8>)> {
    let doc = Document::load_mem(pdf.as_bytes()).expect("a PDF library reads the report");
    doc.objects
        .values()
        .filter_map(|o| match o {
            Object::Stream(s) => Some(s),
            _ => None,
        })
        .filter(|s| {
            s.dict
                .get(b"Subtype")
                .and_then(Object::as_name)
                .is_ok_and(|n| n == b"Image")
        })
        .map(|s| {
            let width = u32::try_from(s.dict.get(b"Width").unwrap().as_i64().unwrap()).unwrap();
            let mut raw = Vec::new();
            ZlibDecoder::new(&ascii85(&s.content)[..])
                .read_to_end(&mut raw)
                .unwrap();
            (width, unfilter(&raw, width))
        })
        .collect()
}

fn ascii85(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut group = Vec::new();
    let flush = |group: &mut Vec<u8>, out: &mut Vec<u8>| {
        if group.is_empty() {
            return;
        }
        let n = group.len();
        group.resize(5, 84);
        let value = group.iter().fold(0_u64, |v, &d| v * 85 + u64::from(d));
        out.extend_from_slice(&u32::try_from(value).unwrap().to_be_bytes()[..n - 1]);
        group.clear();
    };
    for &c in text.iter().take_while(|&&c| c != b'~') {
        match c {
            b'z' => out.extend_from_slice(&[0; 4]),
            b'!'..=b'u' => {
                group.push(c - b'!');
                if group.len() == 5 {
                    flush(&mut group, &mut out);
                }
            }
            _ => {}
        }
    }
    flush(&mut group, &mut out);
    out
}

const PASSWORD: &str = "Zq7Lm2Xa4Kp9";

/// Attaches a planted PNG to F-1 with a mask over its secret and a secret in its texts.
fn planted(ws: &Workspace) -> (FindingAttachment, Vec<u8>) {
    let source = planted_png();
    let shot = ws.attach("F-1", "../../login page.png", &source);
    ws.store
        .set_attachment_masks(&shot.id, &[mask(4, 3, 8, 6)])
        .unwrap();
    ws.store
        .set_attachment_text(
            &shot.id,
            &format!("Signed in with password={PASSWORD} <b>](x)"),
            &format!("The form, password={PASSWORD}"),
        )
        .unwrap();
    (shot, source)
}

/// Nothing of the file as attached is in `out`, in any of the ways a report writes bytes.
fn assert_no_source(out: &[u8], source: &[u8]) {
    for part in [source, &source[33..source.len() - 12]] {
        assert!(!contains(out, part));
        assert!(!contains(
            out,
            STANDARD.encode(part).trim_end_matches('=').as_bytes()
        ));
    }
    assert!(!contains(out, b"PLANTED"));
    assert!(
        !contains(out, PASSWORD.as_bytes()),
        "the caption was not masked"
    );
}

fn assert_masked(rgb: &[u8], width: u32) {
    for y in 0..16_u32 {
        for x in 0..width {
            let i = ((y * width + x) * 3) as usize;
            let black = rgb[i..i + 3] == [0, 0, 0];
            assert_eq!(
                black,
                (4..12).contains(&x) && (3..9).contains(&y),
                "{x},{y}"
            );
        }
    }
    assert!(!rgb.chunks(3).any(|p| p == [213, 17, 29]));
}

#[test]
fn the_html_report_holds_the_masked_image_inside_itself() {
    let ws = Workspace::new("html");
    let (shot, source) = planted(&ws);
    assert_eq!(shot.file_name, "login page.png");
    let report = ws.linked(false).unwrap();
    assert_eq!(report.screenshot_count(), 1);
    let html = report.inline();
    assert!(!html.contains("penta-screenshot:"));
    assert!(!html.contains("<b>"), "the caption is text");
    assert_no_source(html.as_bytes(), &source);
    let images = inline_images(&html);
    assert_eq!(images.len(), 1);
    assert_masked(&read_png(&images[0]).rgb, 24);
    assert!(html.contains("Signed in with password="));
}

#[test]
fn the_markdown_report_links_a_masked_file_in_its_own_directory() {
    let ws = Workspace::new("markdown");
    let (shot, source) = planted(&ws);
    let report = ws.linked(true).unwrap();
    let out = temp("markdown-out");
    std::fs::write(out.join("keep.txt"), "mine").unwrap();
    let root = WorkspaceRoot::open(&out).unwrap();
    let write = |report: &LinkedReport| {
        write_markdown_report(
            &root,
            Path::new("my report.md"),
            Path::new("my report.assets"),
            report,
        )
    };
    write(&report).unwrap();
    let md = std::fs::read_to_string(out.join("my report.md")).unwrap();
    assert_eq!(md, report.linked("my report.assets"));
    let name = report.assets().next().unwrap().0;
    assert!(
        name.starts_with(&shot.id) && is_screenshot_asset(&name),
        "{name}"
    );
    assert!(
        md.contains(&format!("](my%20report.assets/{name})")),
        "{md}"
    );
    assert!(!md.contains("<b>") && !md.contains("](x)"), "{md}");
    assert_no_source(md.as_bytes(), &source);
    let written = std::fs::read(out.join("my report.assets").join(&name)).unwrap();
    assert_no_source(&written, &source);
    assert_masked(&read_png(&written).rgb, 24);
    assert_eq!(
        std::fs::read_to_string(out.join("keep.txt")).unwrap(),
        "mine"
    );

    // A writing that fails leaves the earlier report and every picture it links as they were.
    let assets = out.join("my report.assets");
    ws.store
        .set_attachment_masks(&shot.id, &[mask(0, 0, 4, 4)])
        .unwrap();
    std::fs::rename(out.join("my report.md"), out.join("kept.md")).unwrap();
    std::fs::create_dir(out.join("my report.md")).unwrap();
    assert!(write(&ws.linked(true).unwrap()).is_err());
    assert_eq!(std::fs::read(assets.join(&name)).unwrap(), written);
    std::fs::remove_dir(out.join("my report.md")).unwrap();

    // Written again after the screenshot is gone, its files go too; nothing else does.
    std::fs::write(assets.join("notes.png"), "mine").unwrap();
    ws.store
        .remove_finding_attachment(&shot.id, &ws.blobs)
        .unwrap();
    write(&ws.linked(true).unwrap()).unwrap();
    assert!(!assets.join(&name).exists());
    assert_eq!(
        std::fs::read_to_string(assets.join("notes.png")).unwrap(),
        "mine"
    );
}

#[cfg(unix)]
#[test]
fn an_asset_directory_that_is_a_link_is_refused() {
    let ws = Workspace::new("link");
    planted(&ws);
    let out = temp("link-out");
    std::fs::create_dir(out.join("elsewhere")).unwrap();
    std::os::unix::fs::symlink("elsewhere", out.join("r.assets")).unwrap();
    let root = WorkspaceRoot::open(&out).unwrap();
    let report = ws.linked(true).unwrap();
    assert!(
        write_markdown_report(&root, Path::new("r.md"), Path::new("r.assets"), &report).is_err()
    );
    assert_eq!(std::fs::read_dir(out.join("elsewhere")).unwrap().count(), 0);
    assert!(!out.join("r.md").exists());
}

#[test]
fn the_pdf_report_draws_the_masked_image_the_same_way_every_time() {
    let ws = Workspace::new("pdf");
    let (_, source) = planted(&ws);
    let make = || {
        export_workspace_pdf(&ws.store, "lab", &mask_secrets, 0, ws.screenshots())
            .unwrap()
            .content
    };
    let report = make();
    assert_eq!(report.pdf(), make().pdf());
    assert!(report.checked(&mask_secrets).is_ok());
    assert!(report.text().contains("Signed in with password="));
    assert_no_source(report.pdf().as_bytes(), &source);
    let images = pdf_images(report.pdf());
    assert_eq!(images.len(), 1);
    assert_eq!(images[0].0, 24);
    assert_masked(&images[0].1, 24);
    let page = Document::load_mem(report.pdf().as_bytes()).unwrap();
    let pages = page.get_pages();
    let drawn = pages.values().any(|&id| {
        String::from_utf8_lossy(&page.get_page_content(id).unwrap()).contains("/Im0 Do")
    });
    assert!(drawn, "the image is placed on a page");
}

#[test]
fn the_formats_that_carry_no_image_hold_nothing_of_it() {
    let ws = Workspace::new("other");
    let (shot, source) = planted(&ws);
    let mut items = enrich_findings(&ws.store.list_findings().unwrap(), &[], &[], &[]);
    ws.screenshots().add_to(&ws.store, &mut items).unwrap();
    let attestation = export_workspace_attestation(&ws.store, "lab", &[], &mask_secrets, 0)
        .unwrap()
        .content;
    for out in [
        export_findings_json(&items),
        export_findings_csv(&items),
        export_findings_sarif(&items),
        attestation,
    ] {
        assert!(!out.contains(&shot.id), "{out}");
        assert!(!out.contains("iVBORw0KGgo"), "{out}");
        assert_no_source(out.as_bytes(), &source);
    }
}

#[test]
fn an_attachment_that_cannot_be_read_stops_every_report_and_is_named() {
    let ws = Workspace::new("broken");
    let (shot, _) = planted(&ws);
    let path = ws.blob_path(&shot.blob_hash);
    let named = |error: String| {
        assert!(
            error.contains(&shot.id) && error.contains("login page.png") && error.contains("F-1"),
            "{error}"
        );
    };
    let every = || {
        named(ws.linked(false).unwrap_err());
        named(ws.linked(true).unwrap_err());
        named(
            export_workspace_pdf(&ws.store, "lab", &mask_secrets, 0, ws.screenshots())
                .unwrap_err()
                .to_string(),
        );
    };
    let kept = std::fs::read(&path).unwrap();
    std::fs::write(&path, &kept[..kept.len() - 7]).unwrap();
    every();
    std::fs::remove_file(&path).unwrap();
    every();
    // So does a file that reads as another size than the masks were drawn on.
    std::fs::write(&path, &kept).unwrap();
    let db = rusqlite::Connection::open(ws.dir.join("workspace.sqlite")).unwrap();
    db.execute("UPDATE finding_attachments SET width = width + 1", [])
        .unwrap();
    every();
    db.execute("UPDATE finding_attachments SET width = width - 1", [])
        .unwrap();
    // A stored mask that no longer lies in the image stops the export too.
    db.execute(
        "UPDATE finding_attachments SET masks_json = '[{\"x\":900,\"y\":0,\"width\":1,\"height\":1}]'",
        [],
    )
    .unwrap();
    every();
}

#[test]
fn masks_and_texts_are_bounded_when_they_are_set() {
    let ws = Workspace::new("bounds");
    let (shot, _) = planted(&ws);
    for bad in [
        mask(0, 0, 25, 1),
        mask(0, 16, 1, 1),
        mask(u32::MAX, 0, 2, 1),
    ] {
        assert!(ws.store.set_attachment_masks(&shot.id, &[bad]).is_err());
    }
    assert!(
        ws.store
            .set_attachment_text(&shot.id, &"c".repeat(501), "")
            .is_err()
    );
    assert!(
        ws.store
            .set_attachment_text(&shot.id, "", &"d".repeat(1001))
            .is_err()
    );
    let many = vec![mask(0, 0, 1, 1); 201];
    assert!(ws.store.set_attachment_masks(&shot.id, &many).is_err());
    assert!(
        ws.store
            .set_attachment_masks(&shot.id, &many[..200])
            .is_ok()
    );
    let missing = ws.store.add_finding_attachment(
        NewAttachment {
            finding_id: "nobody",
            file_name: "a.png",
            bytes: &planted_png(),
        },
        &ws.blobs,
        &ScreenshotSanitizer,
        0,
    );
    assert!(matches!(missing, Err(AttachmentError::Store(_))));
    assert!(
        ws.store
            .add_finding_attachment(
                NewAttachment {
                    finding_id: "F-1",
                    file_name: "a.txt",
                    bytes: b"not an image",
                },
                &ws.blobs,
                &ScreenshotSanitizer,
                0,
            )
            .is_err()
    );
    assert_eq!(ws.store.list_finding_attachments(None).unwrap().len(), 1);
}

// ---- Storage ---------------------------------------------------------------------------------

/// Set the write time of a blob back past the grace a clean-up keeps.
fn age(path: &Path) {
    let file = std::fs::File::options().write(true).open(path).unwrap();
    file.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(3600))
        .unwrap();
}

fn collect_garbage(ws: &Workspace) {
    let gate = domain::blobs::removal_gate();
    let referenced = ws.store.referenced_blob_hashes(&ws.blobs).unwrap();
    ws.blobs
        .gc_unreferenced(&referenced, gate.release())
        .unwrap();
}

#[test]
fn active_screenshots_survive_clean_up_and_archive_and_removed_ones_are_reclaimed() {
    let ws = Workspace::new("gc");
    ws.store
        .upsert_finding(&finding("F-2", "Another"), domain::VerdictSource::Scan)
        .unwrap();
    let (kept, source) = planted(&ws);
    let removed = ws.attach("F-1", "removed.jpg", SECRET_A);
    let gone_with_finding = ws.attach("F-2", "finding.jpg", SECRET_B);
    for shot in [&kept, &removed, &gone_with_finding] {
        age(&ws.blob_path(&shot.blob_hash));
    }

    collect_garbage(&ws);
    for shot in [&kept, &removed, &gone_with_finding] {
        assert!(ws.blob_path(&shot.blob_hash).exists(), "{}", shot.file_name);
    }

    ws.store
        .remove_finding_attachment(&removed.id, &ws.blobs)
        .unwrap();
    assert!(!ws.blob_path(&removed.blob_hash).exists());
    ws.store.delete_findings(&["F-2".to_string()]).unwrap();
    assert!(
        ws.store
            .list_finding_attachments(Some("F-2"))
            .unwrap()
            .is_empty()
    );
    // Queued with the finding's deletion, and gone at the next clean-up of any kind.
    ws.store.finish_blob_removals(&ws.blobs).unwrap();
    assert!(!ws.blob_path(&gone_with_finding.blob_hash).exists());
    collect_garbage(&ws);
    assert!(ws.blob_path(&kept.blob_hash).exists());

    let out = temp("gc-out");
    let archive = out.join("ws.tar.gz");
    export_workspace_archive(&ws.dir, &archive, 1).unwrap();
    verify_workspace_archive(&archive).unwrap();
    let restored = out.join("restored");
    restore_workspace_archive(&archive, &restored).unwrap();
    let store = WorkspaceStore::open(restored.join("workspace.sqlite")).unwrap();
    let blobs = BlobStore::open(restored.join("blobs")).unwrap();
    let shots = store.list_finding_attachments(None).unwrap();
    assert_eq!(shots.len(), 1);
    assert_eq!(blobs.get(&shots[0].blob_hash).unwrap(), source);
    assert_eq!(shots[0].masks, [mask(4, 3, 8, 6)]);
    for hash in [&removed.blob_hash, &gone_with_finding.blob_hash] {
        assert!(
            blobs.get(hash).is_err(),
            "an unreferenced file was archived"
        );
    }
}

#[test]
fn a_screenshot_file_something_else_names_stays() {
    let ws = Workspace::new("shared");
    ws.store
        .upsert_finding(&finding("F-2", "Another"), domain::VerdictSource::Scan)
        .unwrap();
    let one = ws.attach("F-1", "a.jpg", SECRET_A);
    let two = ws.attach("F-2", "a.jpg", SECRET_A);
    age(&ws.blob_path(&one.blob_hash));
    ws.store
        .remove_finding_attachment(&one.id, &ws.blobs)
        .unwrap();
    assert!(ws.blob_path(&two.blob_hash).exists());
    assert!(ws.store.is_attachment_blob(&two.blob_hash).unwrap());
}

#[test]
fn a_caption_is_on_the_page_of_its_picture() {
    let source = planted_png();
    let png = ScreenshotSanitizer.sanitize(&source, &[]).unwrap().image;
    let tall = png_of(8, 400, 8, 2, &rgb_of(8, 400, |_, _| [9, 9, 9]), &[]);
    let tall = ScreenshotSanitizer.sanitize(&tall, &[]).unwrap().image;
    // Several lines, the first and last of them told apart.
    let caption = format!("captionfirst {}captionlast", "evidence words ".repeat(30));
    for png in [png, tall] {
        for before in 0..60 {
            let mut blocks: Vec<PdfBlock> = (0..before)
                .map(|i| PdfBlock::Paragraph(format!("filler {i}")))
                .collect();
            blocks.push(PdfBlock::Image {
                png: png.clone(),
                caption: caption.clone(),
            });
            let report = render_pdf("t", &blocks).unwrap();
            let doc = Document::load_mem(report.pdf().as_bytes()).unwrap();
            let page = doc
                .get_pages()
                .into_iter()
                .find(|(_, id)| {
                    String::from_utf8_lossy(&doc.get_page_content(*id).unwrap()).contains(" Do")
                })
                .map(|(number, _)| number)
                .unwrap();
            let pages =
                pdf_extract::extract_text_from_mem_by_pages(report.pdf().as_bytes()).unwrap();
            let text = &pages[page as usize - 1];
            assert!(
                text.contains("captionfirst") && text.contains("captionlast"),
                "after {before} paragraphs: {pages:?}"
            );
        }
    }
}

#[test]
fn a_jpeg_mask_grows_to_the_blocks_of_its_sampling_and_no_further() {
    // The mask is (20, 18) to (36, 30) of 64 x 48; two pixels more than its blocks are painted.
    for (jpeg, black_x, black_y) in [
        (BLOCKS_444, 14..42, 14..34),
        (BLOCKS_422, 14..50, 14..34),
        (BLOCKS_411, 0..64, 14..34),
    ] {
        let out = sanitized(jpeg, &[mask(20, 18, 16, 12)]);
        for y in 0..48 {
            for x in 0..64 {
                assert_eq!(
                    out.at(x, y) == [0, 0, 0],
                    black_x.contains(&x) && black_y.contains(&y),
                    "{x},{y} with {black_x:?}"
                );
            }
        }
    }
}

#[test]
fn a_png_without_its_end_and_a_size_past_the_limits_are_refused() {
    let good = planted_png();
    // Every pixel is there; the end chunk is cut, partly or wholly.
    for short in 1..=12 {
        refused(&good[..good.len() - short], &[]);
    }
    // 48 million pixels, each side within bounds: refused on the header alone.
    let many = png_of(8000, 6000, 8, 2, &[0; 6000], &[]);
    assert!(refused(&many, &[]).contains("8000x6000"));
    let long = png_of(16_385, 1, 8, 0, &[0; 16_385], &[]);
    assert!(refused(&long, &[]).contains("16385x1"));
    let mut claims = BLOCKS_444.to_vec();
    let frame = claims.windows(2).position(|w| w == [0xFF, 0xC0]).unwrap();
    claims[frame + 5..frame + 9].copy_from_slice(&[0x17, 0x70, 0x1F, 0x40]);
    assert!(refused(&claims, &[]).contains("8000x6000"));
    let big = vec![0; domain::MAX_ATTACHMENT_BYTES + 1];
    assert!(refused(&big, &[]).contains("over"));
}

#[test]
fn only_a_png_of_bare_pixels_passes_for_one() {
    let clean = ScreenshotSanitizer
        .sanitize(&planted_png(), &[])
        .unwrap()
        .image;
    assert!(CleanPng::new(clean.bytes().to_vec()).is_ok());
    // The same file with one more chunk, after the header.
    for extra in [chunk(b"tEXt", b"Comment\0secret"), chunk(b"eXIf", b"MM\0*")] {
        let mut bytes = clean.bytes()[..33].to_vec();
        bytes.extend_from_slice(&extra);
        bytes.extend_from_slice(&clean.bytes()[33..]);
        assert!(CleanPng::new(bytes).is_err());
    }
}

#[test]
fn a_description_is_text_in_the_html_report() {
    let ws = Workspace::new("escape");
    let (shot, _) = planted(&ws);
    ws.store
        .set_attachment_text(&shot.id, "", "\"><script>alert(1)</script>")
        .unwrap();
    let html = ws.linked(false).unwrap().inline();
    assert!(!html.contains("<script>"), "{html}");
    assert!(html.contains("alt=\"&quot;&gt;&lt;script&gt;"), "{html}");
}

#[test]
fn findings_merged_as_duplicates_keep_all_their_screenshots() {
    let ws = Workspace::new("merged");
    // The same class at the same endpoint: one finding in a report.
    for id in ["F-2", "F-3"] {
        ws.store
            .upsert_finding(
                &FindingRecord {
                    asset_id: Some("endpoint:https://shop.lab/api/invoices/1".into()),
                    ..finding(id, "Invoice leak")
                },
                domain::VerdictSource::Scan,
            )
            .unwrap();
    }
    ws.attach("F-2", "one.png", &planted_png());
    ws.attach("F-3", "two.jpg", BLOCKS_444);
    let report = ws.linked(false).unwrap();
    // Beside the workspace's own F-1.
    assert_eq!(report.text().matches("<article").count(), 2, "merged");
    assert_eq!(report.screenshot_count(), 2);
    assert_eq!(inline_images(&report.inline()).len(), 2);
}
