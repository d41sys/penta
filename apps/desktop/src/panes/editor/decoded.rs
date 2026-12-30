//! Edit a selection decoded: the encodings smart decode finds in it (URL, HTML entities, hex,
//! Base64, Base64URL) are undone, the value is edited in a dialog, and the same steps are done
//! again in reverse over the same range, each as the original wrote it. A selection that does
//! not come back byte for byte when nothing is changed is refused.

use std::collections::HashMap;
use std::ops::Range;
use std::sync::Arc;

use proxy::decoder::{DecoderStep, is_printable_text, run_decoder_pipeline, smart_decode};
use weft::kit::Tone;
use weft::{Act, Cx, El, Strings, col, row};

use super::OnText;
use crate::App;
use ui::{self, Kind, form};

/// The longest selection decoded here.
const MAX_SELECTION: usize = 64 * 1024;

/// Why a selection cannot be edited decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    TooLong,
    Nothing,
    NotText,
    NotSame,
    /// The value mixes line endings, which the field would make one.
    Endings,
}

impl Refusal {
    pub fn key(self) -> &'static str {
        match self {
            Refusal::TooLong => "editor.decoded.too_long",
            Refusal::Nothing => "editor.decoded.nothing",
            Refusal::NotText => "editor.decoded.not_text",
            Refusal::NotSame => "editor.decoded.not_same",
            Refusal::Endings => "editor.decoded.endings",
        }
    }
}

/// How one encoding layer was written, enough to write another value the same way.
#[derive(Clone, Debug)]
pub enum Layer {
    /// How URL escapes wrote each byte, or HTML entities each character.
    Url(Spelling<u8>),
    Html(Spelling<char>),
    Hex {
        upper: bool,
    },
    Base64 {
        url: bool,
        pad: bool,
    },
}

impl Layer {
    fn name(&self) -> &'static str {
        match self {
            Layer::Url(_) => "URL",
            Layer::Html(_) => "HTML",
            Layer::Hex { .. } => "hex",
            Layer::Base64 { url: false, .. } => "Base64",
            Layer::Base64 { url: true, .. } => "Base64URL",
        }
    }

    fn of(step: &DecoderStep, written: &str) -> Option<Layer> {
        Some(match step {
            DecoderStep::UrlDecode => Layer::Url(Spelling::of_url(written)),
            DecoderStep::HtmlDecode => Layer::Html(Spelling::of_html(written)),
            DecoderStep::HexDecode => Layer::Hex {
                upper: written.bytes().any(|b| b.is_ascii_uppercase()),
            },
            DecoderStep::Base64Decode | DecoderStep::Base64UrlDecode => {
                // Without padding, a length Base64 would have padded is Base64URL's habit.
                let url = *step == DecoderStep::Base64UrlDecode
                    || (!written.ends_with('=')
                        && !written.len().is_multiple_of(4)
                        && !written.contains(['+', '/']));
                Layer::Base64 {
                    url,
                    // Where no padding was needed, the alphabet's habit is kept.
                    pad: written.ends_with('=') || (!url && written.len().is_multiple_of(4)),
                }
            }
            _ => return None,
        })
    }

    fn encode(&self, value: &str) -> String {
        match self {
            Layer::Url(spelling) => spelling.url(value),
            Layer::Html(spelling) => spelling.html(value),
            Layer::Hex { upper } => {
                let hex = step(value, DecoderStep::HexEncode);
                if *upper { hex.to_uppercase() } else { hex }
            }
            Layer::Base64 { url, pad } => {
                let mut out = step(
                    value,
                    if *url {
                        DecoderStep::Base64UrlEncode
                    } else {
                        DecoderStep::Base64Encode
                    },
                );
                out.truncate(out.trim_end_matches('=').len());
                while *pad && !out.len().is_multiple_of(4) {
                    out.push('=');
                }
                out
            }
        }
    }
}

fn step(value: &str, step: DecoderStep) -> String {
    let out = run_decoder_pipeline(value.as_bytes(), std::slice::from_ref(&step));
    String::from_utf8(out.final_output.0).unwrap_or_default()
}

/// How each unit was written the first time it appeared.
#[derive(Clone, Debug)]
pub struct Spelling<T> {
    seen: HashMap<T, String>,
    /// Nothing was written as itself: a new unit is escaped too.
    all: bool,
    upper: bool,
    decimal: bool,
}

impl<T: std::hash::Hash + Eq + Copy> Spelling<T> {
    fn new() -> Self {
        Spelling {
            seen: HashMap::new(),
            all: true,
            upper: true,
            decimal: true,
        }
    }

    fn add(&mut self, unit: T, written: &str, itself: bool) {
        self.all &= !itself;
        self.seen.entry(unit).or_insert_with(|| written.to_string());
    }
}

impl Spelling<u8> {
    fn of_url(text: &str) -> Self {
        let mut out = Spelling::new();
        let bytes = text.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            let escape = bytes
                .get(i + 1..i + 3)
                .filter(|h| bytes[i] == b'%' && h.iter().all(u8::is_ascii_hexdigit))
                .and_then(|h| std::str::from_utf8(h).ok())
                .and_then(|h| Some((h, u8::from_str_radix(h, 16).ok()?)));
            match escape {
                Some((hex, byte)) => {
                    if hex.bytes().any(|b| b.is_ascii_lowercase()) {
                        out.upper = false;
                    }
                    out.add(byte, &text[i..i + 3], false);
                    i += 3;
                }
                None if bytes[i] == b'+' => {
                    out.add(b' ', "+", false);
                    i += 1;
                }
                None => {
                    // One byte of the text as it is; what is not ASCII is never escaped here.
                    if bytes[i].is_ascii() {
                        out.add(bytes[i], &text[i..i + 1], true);
                    } else {
                        out.all = false;
                    }
                    i += 1;
                }
            }
        }
        out
    }

    fn url(&self, value: &str) -> String {
        let mut out = Vec::with_capacity(value.len());
        for &byte in value.as_bytes() {
            match self.seen.get(&byte) {
                Some(written) => out.extend_from_slice(written.as_bytes()),
                None if !self.all
                    && (byte.is_ascii_alphanumeric() || b"-._~!*()".contains(&byte)) =>
                {
                    out.push(byte);
                }
                None => {
                    let escape = if self.upper {
                        format!("%{byte:02X}")
                    } else {
                        format!("%{byte:02x}")
                    };
                    out.extend_from_slice(escape.as_bytes());
                }
            }
        }
        // Spellings are ASCII, and any other byte is escaped unless it was never seen as one.
        String::from_utf8_lossy(&out).into_owned()
    }
}

impl Spelling<char> {
    fn of_html(text: &str) -> Self {
        let mut out = Spelling::new();
        let mut at = 0;
        while let Some(c) = text[at..].chars().next() {
            let entity = (c == '&')
                .then(|| text[at..].find(';'))
                .flatten()
                .filter(|&semi| semi <= 13)
                .and_then(|semi| {
                    let written = &text[at..=at + semi];
                    let read = step(written, DecoderStep::HtmlDecode);
                    let mut chars = read.chars();
                    let first = chars.next()?;
                    (read != written && chars.next().is_none()).then_some((written, first))
                });
            match entity {
                Some((written, read)) => {
                    if let Some(number) = written.strip_prefix("&#") {
                        out.decimal &= !number.starts_with(['x', 'X']);
                        out.upper &= !written.bytes().any(|b| (b'a'..=b'f').contains(&b));
                    }
                    out.add(read, written, false);
                    at += written.len();
                }
                None => {
                    out.add(c, &text[at..at + c.len_utf8()], true);
                    at += c.len_utf8();
                }
            }
        }
        out
    }

    fn html(&self, value: &str) -> String {
        let mut out = String::with_capacity(value.len());
        let mut buf = [0_u8; 4];
        for c in value.chars() {
            match self.seen.get(&c) {
                Some(written) => out.push_str(written),
                None if self.all && self.decimal => out.push_str(&format!("&#{};", u32::from(c))),
                None if self.all && self.upper => out.push_str(&format!("&#x{:X};", u32::from(c))),
                None if self.all => out.push_str(&format!("&#x{:x};", u32::from(c))),
                None => out.push_str(&step(c.encode_utf8(&mut buf), DecoderStep::HtmlEncode)),
            }
        }
        out
    }
}

/// A selection with its encodings undone.
#[derive(Clone, Debug)]
pub struct Decoded {
    /// Outermost first, the order they were undone in.
    pub layers: Vec<Layer>,
    pub value: String,
}

impl Decoded {
    /// The steps undone, in order.
    pub fn steps(&self) -> Vec<&'static str> {
        self.layers.iter().map(Layer::name).collect()
    }

    /// `value` encoded again, innermost step first.
    pub fn encode(&self, value: &str) -> String {
        self.layers
            .iter()
            .rev()
            .fold(value.to_string(), |v, layer| layer.encode(&v))
    }
}

/// `selection` decoded, as far in as it can be written back exactly.
pub fn decode(selection: &str) -> Result<Decoded, Refusal> {
    if selection.len() > MAX_SELECTION {
        return Err(Refusal::TooLong);
    }
    let found = smart_decode(selection.as_bytes());
    let mut layers = Vec::new();
    let mut written = selection.to_string();
    let mut best = None;
    let mut refusal = None;
    for (decoder, output) in found.detected.iter().zip(&found.pipeline.steps) {
        let Some(layer) = Layer::of(decoder, &written) else {
            break;
        };
        let value = String::from_utf8(output.output.0.clone())
            .ok()
            .filter(|v| is_printable_text(v.as_bytes()));
        let Some(value) = value else {
            refusal = Some(Refusal::NotText);
            break;
        };
        layers.push(layer);
        let next = Decoded {
            layers: layers.clone(),
            value: value.clone(),
        };
        if next.encode(&value) != selection {
            refusal = Some(Refusal::NotSame);
            break;
        }
        best = Some(next);
        written = value;
    }
    if best.as_ref().is_some_and(|d| endings(&d.value).is_none()) {
        return Err(Refusal::Endings);
    }
    best.ok_or_else(|| {
        refusal.unwrap_or_else(|| {
            // Smart decode takes Base64 and hex only when they give text: say so when the
            // selection is one of them and gives bytes.
            let binary = [DecoderStep::HexDecode, DecoderStep::Base64Decode]
                .into_iter()
                .any(|s| {
                    let out = run_decoder_pipeline(selection.as_bytes(), &[s]);
                    out.steps.iter().all(|s| s.error.is_none())
                        && !out.final_output.0.is_empty()
                        && !is_printable_text(&out.final_output.0)
                });
            if binary {
                Refusal::NotText
            } else {
                Refusal::Nothing
            }
        })
    })
}

/// How `value` ends its lines: `Some(true)` by `\r\n`, `Some(false)` by `\n`; `None` for a mix
/// or a lone `\r`, which a field would not give back.
fn endings(value: &str) -> Option<bool> {
    if !value.contains('\r') {
        return Some(false);
    }
    let rest = value.replace("\r\n", "");
    (!rest.contains(['\r', '\n'])).then_some(true)
}

/// The text the dialog was opened on, as it stands now; `None` once its owner is gone.
pub type Current = Arc<dyn for<'a> Fn(&'a App) -> Option<&'a str> + Send + Sync>;

/// The open dialog: what was selected, where, and the value as edited.
pub struct Open {
    /// The whole text the selection is part of.
    text: String,
    range: Range<usize>,
    decoded: Decoded,
    value: String,
    /// The field to select the written range in, and who takes the new text.
    field: String,
    apply: OnText,
    current: Current,
    /// The value ends its lines with `\r\n`, which the field gives back as `\n`.
    crlf: bool,
}

impl Open {
    fn stale(&self, app: &App) -> bool {
        (self.current)(app) != Some(self.text.as_str())
    }
}

/// Opens the dialog for `range` of `text` (the field keyed `field`), or says why not.
pub fn open(
    app: &mut App,
    (text, field, range): (&str, &str, Range<usize>),
    (apply, current): (OnText, Current),
) {
    match decode(&text[range.clone()]) {
        Ok(decoded) => {
            app.decoded = Some(Open {
                text: text.to_string(),
                range,
                value: decoded.value.clone(),
                crlf: endings(&decoded.value) == Some(true),
                decoded,
                field: field.to_string(),
                apply,
                current,
            });
        }
        Err(why) => app.toast(Tone::Warning, app.text(why.key())),
    }
}

fn save(app: &mut App, act: &mut Act) {
    // Nothing is written over a text that changed; the value stays in the dialog.
    if app.decoded.as_ref().is_none_or(|o| o.stale(app)) {
        return;
    }
    let Some(open) = app.decoded.take() else {
        return;
    };
    // An untouched value writes nothing.
    if open.value == open.decoded.value {
        return;
    }
    let written = open.decoded.encode(&open.value);
    let mut next = open.text;
    let at = open.range.start;
    next.replace_range(open.range, &written);
    let written = at..at + written.len();
    super::write_and_select(
        app,
        act,
        (&open.apply, &open.current),
        next,
        written,
        &open.field,
    );
}

fn steps_words(decoded: &Decoded, words: &Strings) -> String {
    words.format(
        "editor.decoded.undone",
        &[("steps", &decoded.steps().join(" → "))],
    )
}

/// The dialog, while it is open.
pub fn dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    let Some(open) = &app.decoded else {
        return Vec::new();
    };
    let t = cx.theme();
    let tk = ui::Tokens::of(t);
    let stale = open.stale(app);
    let gone = stale.then(|| {
        col()
            .key("editor-decoded-gone")
            .w_full()
            .gap(tk.gap)
            .child(form::error(
                t,
                "editor-decoded-gone-words",
                cx.text("editor.decoded.gone"),
            ))
            .child(
                row().child(
                    ui::button(
                        cx,
                        "editor-decoded-copy",
                        cx.text("editor.decoded.copy"),
                        Kind::Quiet,
                    )
                    .on_press(|s: &mut App, act| {
                        if let Some(open) = &s.decoded {
                            act.copy(open.value.clone());
                        }
                    })
                    .build(cx),
                ),
            )
    });
    let mut dialog = ui::dialog("editor-decoded", cx.text("editor.decoded.title"))
        .field(
            ui::text::data_muted(t, steps_words(&open.decoded, cx.strings()))
                .key("editor-decoded-steps")
                .w_full()
                .wrap(true),
        )
        .field(form::field(
            cx,
            "editor-decoded-field",
            cx.text("editor.decoded.value"),
            ui::text_area(
                "editor-decoded-value",
                cx.text("editor.decoded.value"),
                open.value.clone(),
            )
            .mono()
            .height(tk.control_h * 5.0)
            .on_change(|s: &mut App, _, v| {
                if let Some(open) = &mut s.decoded {
                    open.value = if open.crlf {
                        v.replace('\n', "\r\n")
                    } else {
                        v
                    };
                }
            })
            .build(cx),
        ));
    if let Some(gone) = gone {
        dialog = dialog.field(gone);
    }
    dialog
        .focus("editor-decoded-value:area")
        .on_dismiss(|s: &mut App, _| s.decoded = None)
        .primary(cx.text("editor.decoded.apply"), save)
        .primary_enabled(!stale)
        .build(cx)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// Decoding and encoding the untouched value gives the selection back, and an edited value
    /// is written by the same steps as the original.
    fn round(selection: &str, steps: &[&str], value: &str, edited: &str, written: &str) {
        let d = decode(selection).unwrap_or_else(|e| panic!("{selection}: {e:?}"));
        assert_eq!(d.steps(), steps, "{selection}");
        assert_eq!(d.value, value);
        assert_eq!(d.encode(&d.value), selection);
        assert_eq!(d.encode(edited), written);
    }

    #[test]
    fn nested_encodings_come_back_as_they_were_written() {
        // {"a":1} as Base64 with its padding escaped for a URL.
        round(
            "eyJhIjoxfQ%3D%3D",
            &["URL", "Base64"],
            r#"{"a":1}"#,
            r#"{"a":2}"#,
            "eyJhIjoyfQ%3D%3D",
        );
        // Base64URL of hex of text.
        let hex = "68656c6c6f";
        let outer = step(hex, DecoderStep::Base64UrlEncode);
        let outer = outer.trim_end_matches('=');
        let d = decode(outer).unwrap();
        assert_eq!(d.steps().len(), 2, "{:?}", d.steps());
        assert_eq!(d.value, "hello");
        assert_eq!(d.encode("hello"), outer);
        round("48656C6C6F", &["hex"], "Hello", "Help", "48656C70");
        round("a+b%2bc", &["URL"], "a b+c", "a b+d e", "a+b%2bd+e");
        round(
            "&lt;b&gt;hi",
            &["HTML"],
            "<b>hi",
            "<i>\"x\"",
            "&lt;i&gt;&quot;x&quot;",
        );
        round("%61%62", &["URL"], "ab", "abc", "%61%62%63");
    }

    #[test]
    fn what_would_not_come_back_or_is_not_text_is_refused_with_why() {
        // The same character escaped two ways: one of them would be rewritten.
        assert_eq!(decode("%2f/%2F").unwrap_err(), Refusal::NotSame);
        // Bytes that are not text.
        assert_eq!(decode("%ff%fe").unwrap_err(), Refusal::NotText);
        assert_eq!(decode("/w7/AAECAw==").unwrap_err(), Refusal::NotText);
        assert_eq!(decode("plain text").unwrap_err(), Refusal::Nothing);
        assert_eq!(
            decode(&"a".repeat(MAX_SELECTION + 1)).unwrap_err(),
            Refusal::TooLong
        );
    }

    #[test]
    fn unpadded_text_is_read_as_base64url_and_mixed_line_ends_are_refused() {
        // `{"a":"?"}` without padding: an edit that needs `-` or `_` keeps to that alphabet.
        let d = decode("eyJhIjoiPyJ9eA").unwrap();
        assert_eq!(d.steps(), ["Base64URL"]);
        assert!(!d.encode("??>>??>>").contains(['+', '/', '=']));
        assert_eq!(decode("a%0D%0Ab%0Ac").unwrap_err(), Refusal::Endings);
        assert_eq!(decode("a%0D%0Ab").unwrap().value, "a\r\nb");
    }
}
