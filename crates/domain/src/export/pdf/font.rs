//! The fonts bundled with the report: which glyph draws a text, how wide it is, and the PDF
//! objects that embed the glyphs a report used.
//!
//! Noto Sans and Noto Sans Mono cover Latin (with Vietnamese), Greek, Cyrillic and common
//! punctuation; each stands in for what the other lacks (arrows and box drawing come from the
//! mono face). A character neither covers, CJK, Arabic and emoji included, and one that would not
//! show (a zero-width space, a direction override) is drawn as the font's empty box. The box
//! still reads as that character when the text is copied or searched. Nothing is shaped.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::Write as _;

use flate2::Compression;
use flate2::write::ZlibEncoder;
use subsetter::GlyphRemapper;
use ttf_parser::{Face, GlyphId};
use unicode_normalization::UnicodeNormalization;
use unicode_normalization::char::is_combining_mark;

use super::PdfError;

/// The face a text is set in. A face's number is its index in [`FILES`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Style {
    Regular = 0,
    Bold = 1,
    Mono = 2,
}

/// Each face's PostScript name and file (see `fonts/SOURCES.txt`).
const FILES: [(&str, &[u8]); 3] = [
    (
        "NotoSans-Regular",
        include_bytes!("../../../fonts/NotoSans-Regular.ttf"),
    ),
    (
        "NotoSans-Bold",
        include_bytes!("../../../fonts/NotoSans-Bold.ttf"),
    ),
    (
        "NotoSansMono-Regular",
        include_bytes!("../../../fonts/NotoSansMono-Regular.ttf"),
    ),
];

/// The characters a glyph stands for, as a reader extracts them: more than one for a letter
/// written with combining marks that the font draws as one.
#[derive(Clone, PartialEq, Eq, Hash)]
enum Source {
    Char(char),
    Cluster(Box<str>),
}

/// One glyph on a line.
pub(super) struct Glyph {
    face: u8,
    gid: u16,
    /// In thousandths of the type size.
    pub(super) advance: u16,
    source: Source,
}

/// Characters that show as nothing, or change how others show.
fn is_invisible(c: char) -> bool {
    matches!(c,
        '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
        | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}'
        | '\u{ffa0}' | '\u{fff0}'..='\u{fff8}' | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}')
}

pub(super) struct Faces([Face<'static>; 3]);

impl Faces {
    pub(super) fn load() -> Result<Faces, PdfError> {
        let [regular, bold, mono] = FILES.map(|(_, data)| Face::parse(data, 0));
        Ok(Faces([regular?, bold?, mono?]))
    }

    /// The face and glyph that draw `c` in `style`, if a bundled face has one.
    fn find(&self, style: Style, c: char) -> Option<(u8, u16)> {
        if is_invisible(c) {
            return None;
        }
        [style, Style::Mono, Style::Regular]
            .into_iter()
            .find_map(|s| Some((s as u8, self.0[s as usize].glyph_index(c)?.0)))
    }

    fn glyph(&self, face: u8, gid: u16, source: Source) -> Glyph {
        let font = &self.0[usize::from(face)];
        let units = u32::from(font.glyph_hor_advance(GlyphId(gid)).unwrap_or(0));
        let advance = units * 1000 / u32::from(font.units_per_em());
        Glyph {
            face,
            gid,
            advance: u16::try_from(advance).unwrap_or(u16::MAX),
            source,
        }
    }

    /// The glyphs of `text` in `style`. A letter and the combining marks after it are one glyph
    /// where a font has the composed letter, so decomposed text looks like composed text; a mark
    /// left over has no width and sits on the glyph before it.
    pub(super) fn glyphs(&self, style: Style, text: &str, out: &mut Vec<Glyph>) {
        let mut rest = text;
        while !rest.is_empty() {
            let end = rest
                .char_indices()
                .skip(1)
                .find(|&(_, c)| !is_combining_mark(c))
                .map_or(rest.len(), |(at, _)| at);
            let (cluster, after) = rest.split_at(end);
            rest = after;
            let mut chars = cluster.chars();
            let single = chars.next().filter(|_| chars.next().is_none());
            let mut composed = cluster.nfc();
            let one = composed.next().filter(|_| composed.next().is_none());
            if let Some((face, gid)) = one.and_then(|c| self.find(style, c)) {
                let source = single.map_or_else(|| Source::Cluster(cluster.into()), Source::Char);
                out.push(self.glyph(face, gid, source));
                continue;
            }
            for c in cluster.chars() {
                // One box for every style: the mono face's glyph 0 is blank.
                let (face, gid) = self.find(style, c).unwrap_or((Style::Regular as u8, 0));
                out.push(self.glyph(face, gid, Source::Char(c)));
            }
        }
    }
}

/// A font object of the PDF: codes (CIDs) of one face, given out as glyphs are drawn. The same
/// glyph drawn for other characters gets another code, so each reads back as it was written.
struct CidFont {
    face: u8,
    codes: HashMap<Source, u16>,
    /// Code `i + 1` draws `glyphs[i]`: its glyph, width and characters.
    glyphs: Vec<(u16, u16, Source)>,
}

/// The glyphs a report has drawn.
#[derive(Default)]
pub(super) struct Used(Vec<CidFont>);

impl Used {
    /// The font number and code to draw `glyph` with.
    fn code(&mut self, glyph: &Glyph) -> (usize, u16) {
        let open = self.0.iter().rposition(|f| f.face == glyph.face);
        if let Some(at) = open
            && let Some(&code) = self.0[at].codes.get(&glyph.source)
        {
            return (at, code);
        }
        // Code 0 is the missing glyph; a font holds the others of two bytes.
        let at = match open.filter(|&at| self.0[at].glyphs.len() < usize::from(u16::MAX)) {
            Some(at) => at,
            None => {
                self.0.push(CidFont {
                    face: glyph.face,
                    codes: HashMap::new(),
                    glyphs: Vec::new(),
                });
                self.0.len() - 1
            }
        };
        let font = &mut self.0[at];
        font.glyphs
            .push((glyph.gid, glyph.advance, glyph.source.clone()));
        let code = u16::try_from(font.glyphs.len()).unwrap_or(u16::MAX);
        font.codes.insert(glyph.source.clone(), code);
        (at, code)
    }

    /// Appends the operators that show `line` at `size`, after a `Td`, to `out`.
    pub(super) fn show(&mut self, line: &[Glyph], size: f32, out: &mut String) {
        let mut current = None;
        for glyph in line {
            let (font, code) = self.code(glyph);
            if current != Some(font) {
                if current.is_some() {
                    out.push_str("> Tj ");
                }
                let _ = write!(out, "/F{} {size:.1} Tf <", font + 1);
                current = Some(font);
            }
            let _ = write!(out, "{code:04X}");
        }
        if current.is_some() {
            out.push_str("> Tj");
        }
    }

    /// Appends the fonts' objects to `objects`, whose numbers start at 1; returns the page
    /// resources' `/Font` entries. Each face is embedded once, cut to the glyphs drawn.
    pub(super) fn embed(&self, objects: &mut Vec<String>) -> Result<String, PdfError> {
        let mut add = |body: String| {
            objects.push(body);
            objects.len()
        };
        // Per face: the subset's glyph numbers, its file's object and its descriptor.
        let mut faces = Vec::new();
        for (face, (name, data)) in (0u8..).zip(FILES) {
            let mut remapper = GlyphRemapper::new();
            let mut drawn = false;
            for font in self.0.iter().filter(|f| f.face == face) {
                for (gid, _, _) in &font.glyphs {
                    remapper.remap(*gid);
                    drawn = true;
                }
            }
            if !drawn {
                faces.push(None);
                continue;
            }
            let subset = subsetter::subset(data, 0, &remapper)?;
            let tag: String = blake3::hash(&subset).as_bytes()[..6]
                .iter()
                .map(|b| char::from(b'A' + b % 26))
                .collect();
            let file = add(packed_stream(
                &subset,
                &format!("/Length1 {}", subset.len()),
            )?);
            let font = Face::parse(data, 0)?;
            let em = i32::from(font.units_per_em());
            let at = |v: i16| i32::from(v) * 1000 / em;
            let bbox = font.global_bounding_box();
            let flags = if face == Style::Mono as u8 { 5 } else { 4 };
            let descriptor = add(format!(
                "<< /Type /FontDescriptor /FontName /{tag}+{name} /Flags {flags} \
                 /FontBBox [{} {} {} {}] /ItalicAngle 0 /Ascent {} /Descent {} /CapHeight {} \
                 /StemV 80 /FontFile2 {file} 0 R >>",
                at(bbox.x_min),
                at(bbox.y_min),
                at(bbox.x_max),
                at(bbox.y_max),
                at(font.ascender()),
                at(font.descender()),
                at(font.capital_height().unwrap_or_else(|| font.ascender())),
            ));
            faces.push(Some((remapper, format!("{tag}+{name}"), descriptor)));
        }

        let mut resources = String::new();
        for (i, font) in self.0.iter().enumerate() {
            let Some((remapper, name, descriptor)) = &faces[usize::from(font.face)] else {
                continue;
            };
            let mut map = vec![0, 0];
            let mut widths = String::new();
            for (gid, advance, _) in &font.glyphs {
                map.extend_from_slice(&remapper.get(*gid).unwrap_or(0).to_be_bytes());
                let _ = write!(widths, "{advance} ");
            }
            let map = add(packed_stream(&map, "")?);
            let descendant = add(format!(
                "<< /Type /Font /Subtype /CIDFontType2 /BaseFont /{name} \
                 /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> \
                 /FontDescriptor {descriptor} 0 R /CIDToGIDMap {map} 0 R /W [1 [{widths}]] >>"
            ));
            let to_unicode = add(stream(&to_unicode(&font.glyphs), ""));
            let id = add(format!(
                "<< /Type /Font /Subtype /Type0 /BaseFont /{name} /Encoding /Identity-H \
                 /DescendantFonts [{descendant} 0 R] /ToUnicode {to_unicode} 0 R >>"
            ));
            let _ = write!(resources, "/F{} {id} 0 R ", i + 1);
        }
        Ok(resources)
    }
}

/// The CMap a reader turns codes back into characters with.
fn to_unicode(glyphs: &[(u16, u16, Source)]) -> String {
    let mut out = String::from(
        "/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n\
         /CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n\
         /CMapName /Adobe-Identity-UCS def\n/CMapType 2 def\n\
         1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n",
    );
    // A block of a CMap holds at most 100 entries.
    for (block, chunk) in glyphs.chunks(100).enumerate() {
        let _ = writeln!(out, "{} beginbfchar", chunk.len());
        for (i, (_, _, source)) in chunk.iter().enumerate() {
            let _ = write!(out, "<{:04X}> <", block * 100 + i + 1);
            let mut unit = |unit: u16| {
                let _ = write!(out, "{unit:04X}");
            };
            match source {
                Source::Char(c) => c
                    .encode_utf16(&mut [0; 2])
                    .iter()
                    .copied()
                    .for_each(&mut unit),
                Source::Cluster(text) => text.encode_utf16().for_each(&mut unit),
            }
            out.push_str(">\n");
        }
        out.push_str("endbfchar\n");
    }
    out.push_str("endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend\n");
    out
}

/// A stream object of `content`, which is ASCII, with `entries` added to its dictionary.
fn stream(content: &str, entries: &str) -> String {
    format!(
        "<< /Length {} {entries}>>\nstream\n{content}endstream",
        content.len()
    )
}

/// A compressed stream of bytes, kept ASCII so that the whole file is text.
pub(super) fn packed_stream(data: &[u8], entries: &str) -> Result<String, PdfError> {
    let mut zlib = ZlibEncoder::new(Vec::new(), Compression::best());
    zlib.write_all(data)?;
    Ok(deflated_stream(&zlib.finish()?, entries))
}

/// A stream of bytes already in the zlib format, kept ASCII like [`packed_stream`].
pub(super) fn deflated_stream(zlib: &[u8], entries: &str) -> String {
    let mut text = ascii85(zlib);
    text.push('\n');
    stream(
        &text,
        &format!("/Filter [/ASCII85Decode /FlateDecode] {entries} "),
    )
}

/// `data` in the `ASCII85Decode` encoding, in lines of 75, with its end mark.
fn ascii85(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 5 / 4 + data.len() / 60 + 8);
    let mut column = 0;
    let mut push = |out: &mut String, c: char| {
        if column == 75 {
            out.push('\n');
            column = 0;
        }
        out.push(c);
        column += 1;
    };
    for chunk in data.chunks(4) {
        let mut word = [0u8; 4];
        word[..chunk.len()].copy_from_slice(chunk);
        let mut n = u32::from_be_bytes(word);
        if n == 0 && chunk.len() == 4 {
            push(&mut out, 'z');
            continue;
        }
        let mut digits = [0u8; 5];
        for digit in digits.iter_mut().rev() {
            *digit = b'!' + (n % 85) as u8;
            n /= 85;
        }
        for &digit in &digits[..=chunk.len()] {
            push(&mut out, char::from(digit));
        }
    }
    out.push_str("~>");
    out
}
