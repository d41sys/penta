//! Convert selection (Open Suite's `Convert.java`, Burp's message editor menu): each conversion
//! maps the selected text to its replacement, and [`decodings`] is the Inspector's live view of
//! what a selection decodes to.
//!
//! Text is UTF-8 throughout. An encoder reads the selection's UTF-8 bytes (or, for the
//! `%uXXXX` and construct-string forms, its UTF-16 code units, as the browser and the database
//! functions do). A decoder whose bytes are not UTF-8 text refuses rather than replacing bytes,
//! so a conversion never silently corrupts a binary value.

use proxy::decoder::{DecoderStep, run_decoder_pipeline};

/// The characters "key characters" encodes: those with a meaning in a URL or a form, plus
/// quotes and brackets. Control characters, spaces and anything outside ASCII are encoded too.
const URL_KEY: &str = " \"<>#%{}|\\^~[]`&=+?;/:@$,'";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Conversion {
    UrlDecode,
    UrlEncodeKey,
    UrlEncodeKeyUnicode,
    UrlEncodeAll,
    UrlEncodeAllUnicode,
    HtmlDecode,
    HtmlEncodeKey,
    HtmlEncodeNumeric,
    HtmlEncodeHex,
    Base64Decode,
    Base64Encode,
    Base64UrlDecode,
    Base64UrlEncode,
    JavaScript,
    MsSql,
    Oracle,
    MySql,
}

/// The menu's groups, each a submenu of Convert selection, in Open Suite's order.
pub const GROUPS: [(&str, &[Conversion]); 4] = [
    (
        "URL",
        &[
            Conversion::UrlDecode,
            Conversion::UrlEncodeKey,
            Conversion::UrlEncodeKeyUnicode,
            Conversion::UrlEncodeAll,
            Conversion::UrlEncodeAllUnicode,
        ],
    ),
    (
        "HTML",
        &[
            Conversion::HtmlDecode,
            Conversion::HtmlEncodeKey,
            Conversion::HtmlEncodeNumeric,
            Conversion::HtmlEncodeHex,
        ],
    ),
    (
        "Base64",
        &[
            Conversion::Base64Decode,
            Conversion::Base64Encode,
            Conversion::Base64UrlDecode,
            Conversion::Base64UrlEncode,
        ],
    ),
    (
        "Construct string",
        &[
            Conversion::JavaScript,
            Conversion::MsSql,
            Conversion::Oracle,
            Conversion::MySql,
        ],
    ),
];

impl Conversion {
    /// The catalog key of the conversion's name.
    pub const fn key(self) -> &'static str {
        match self {
            Self::UrlDecode => "editor.convert.url_decode",
            Self::UrlEncodeKey => "editor.convert.url_encode_key",
            Self::UrlEncodeKeyUnicode => "editor.convert.url_encode_key_unicode",
            Self::UrlEncodeAll => "editor.convert.url_encode_all",
            Self::UrlEncodeAllUnicode => "editor.convert.url_encode_all_unicode",
            Self::HtmlDecode => "editor.convert.html_decode",
            Self::HtmlEncodeKey => "editor.convert.html_encode_key",
            Self::HtmlEncodeNumeric => "editor.convert.html_encode_numeric",
            Self::HtmlEncodeHex => "editor.convert.html_encode_hex",
            Self::Base64Decode => "editor.convert.base64_decode",
            Self::Base64Encode => "editor.convert.base64_encode",
            Self::Base64UrlDecode => "editor.convert.base64_url_decode",
            Self::Base64UrlEncode => "editor.convert.base64_url_encode",
            Self::JavaScript => "editor.convert.java_script",
            Self::MsSql => "editor.convert.ms_sql",
            Self::Oracle => "editor.convert.oracle",
            Self::MySql => "editor.convert.my_sql",
        }
    }

    /// `text` converted, or why it cannot be.
    pub fn apply(self, text: &str) -> Result<String, String> {
        Ok(match self {
            Self::UrlDecode => url_decode(text)?,
            Self::UrlEncodeKey => url_encode(text, true),
            Self::UrlEncodeKeyUnicode => url_encode_unicode(text, true),
            Self::UrlEncodeAll => url_encode(text, false),
            Self::UrlEncodeAllUnicode => url_encode_unicode(text, false),
            Self::HtmlDecode => html_decode(text),
            Self::HtmlEncodeKey => html_encode_key(text),
            Self::HtmlEncodeNumeric => text
                .chars()
                .map(|c| format!("&#{};", u32::from(c)))
                .collect(),
            Self::HtmlEncodeHex => text
                .chars()
                .map(|c| format!("&#x{:x};", u32::from(c)))
                .collect(),
            Self::Base64Decode => base64(text.trim(), DecoderStep::Base64Decode)?,
            Self::Base64Encode => base64(text, DecoderStep::Base64Encode)?,
            Self::Base64UrlDecode => base64(text.trim(), DecoderStep::Base64UrlDecode)?,
            Self::Base64UrlEncode => base64(text, DecoderStep::Base64UrlEncode)?
                .trim_end_matches('=')
                .to_string(),
            Self::JavaScript => format!("String.fromCharCode({})", units(text, ",")),
            Self::MySql => format!("CHAR({})", units(text, ",")),
            Self::MsSql => wrapped(text, "CHAR(", ")", "+"),
            Self::Oracle => wrapped(text, "CHR(", ")", "||"),
        })
    }
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn hex4(s: &[u8]) -> Option<u16> {
    if s.len() < 4 {
        return None;
    }
    s[..4]
        .iter()
        .try_fold(0_u16, |acc, &b| Some(acc * 16 + u16::from(hex(b)?)))
}

/// `%XX` bytes and `%uXXXX` code units decoded; `+` is left alone (it is a space only in a
/// form, and Form parameters are decoded as forms by the Inspector). Refused when the decoded
/// bytes are not UTF-8 text or a `%u` escape is half a surrogate pair.
pub fn url_decode(text: &str) -> Result<String, String> {
    let b = text.as_bytes();
    let mut bytes = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            if matches!(b.get(i + 1), Some(b'u' | b'U'))
                && let Some(unit) = hex4(&b[i + 2..])
            {
                let mut units = vec![unit];
                let mut j = i + 6;
                // A surrogate pair is two `%u` escapes.
                if (0xD800..0xDC00).contains(&unit)
                    && b.get(j) == Some(&b'%')
                    && matches!(b.get(j + 1), Some(b'u' | b'U'))
                    && let Some(low) = hex4(&b[j + 2..])
                {
                    units.push(low);
                    j += 6;
                }
                let unit = String::from_utf16(&units)
                    .map_err(|_| crate::i18n::text("editor.convert.half_character"))?;
                bytes.extend(unit.as_bytes());
                i = j;
                continue;
            }
            if let (Some(h), Some(l)) = (
                b.get(i + 1).copied().and_then(hex),
                b.get(i + 2).copied().and_then(hex),
            ) {
                bytes.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        bytes.push(b[i]);
        i += 1;
    }
    String::from_utf8(bytes).map_err(|_| crate::i18n::text("editor.convert.not_utf8"))
}

fn keeps(c: char, key_only: bool) -> bool {
    key_only && c.is_ascii() && !c.is_ascii_control() && !URL_KEY.contains(c)
}

/// `%XX` for each UTF-8 byte (every byte, or only those of key characters).
pub fn url_encode(text: &str, key_only: bool) -> String {
    let mut out = String::with_capacity(text.len() * 3);
    for c in text.chars() {
        if keeps(c, key_only) {
            out.push(c);
            continue;
        }
        let mut buf = [0_u8; 4];
        for byte in c.encode_utf8(&mut buf).bytes() {
            out.push_str(&format!("%{byte:02x}"));
        }
    }
    out
}

/// `%uXXXX` for each UTF-16 code unit (every one, or only those of key characters).
pub fn url_encode_unicode(text: &str, key_only: bool) -> String {
    let mut out = String::with_capacity(text.len() * 6);
    for c in text.chars() {
        if keeps(c, key_only) {
            out.push(c);
            continue;
        }
        let mut buf = [0_u16; 2];
        for unit in c.encode_utf16(&mut buf) {
            out.push_str(&format!("%u{unit:04x}"));
        }
    }
    out
}

pub fn html_encode_key(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

fn entity(name: &str) -> Option<char> {
    if let Some(num) = name.strip_prefix('#') {
        let code = match num.strip_prefix(['x', 'X']) {
            Some(h) => u32::from_str_radix(h, 16).ok()?,
            None => num.parse().ok()?,
        };
        return char::from_u32(code);
    }
    Some(match name {
        "lt" => '<',
        "gt" => '>',
        "amp" => '&',
        "quot" => '"',
        "apos" => '\'',
        "nbsp" => '\u{a0}',
        "copy" => '©',
        "reg" => '®',
        _ => return None,
    })
}

/// Named (`&lt;` and the few common ones), decimal and hex entities decoded; anything else is
/// left as written.
pub fn html_decode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        let tail = &rest[at..];
        let decoded = tail[1..]
            .find(';')
            .filter(|&semi| semi <= 12)
            .and_then(|semi| entity(&tail[1..=semi]).map(|c| (c, semi + 2)));
        match decoded {
            Some((c, used)) => {
                out.push(c);
                rest = &tail[used..];
            }
            None => {
                out.push('&');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

fn base64(text: &str, step: DecoderStep) -> Result<String, String> {
    let done = run_decoder_pipeline(text.as_bytes(), std::slice::from_ref(&step));
    if let Some(err) = done.steps.iter().find_map(|s| s.error.clone()) {
        return Err(err);
    }
    String::from_utf8(done.final_output.0).map_err(|e| {
        crate::i18n::format("editor.convert.not_text", &[("bytes", &e.as_bytes().len())])
    })
}

fn units(text: &str, sep: &str) -> String {
    text.encode_utf16()
        .map(|u| u.to_string())
        .collect::<Vec<_>>()
        .join(sep)
}

fn wrapped(text: &str, pre: &str, post: &str, sep: &str) -> String {
    text.encode_utf16()
        .map(|u| format!("{pre}{u}{post}"))
        .collect::<Vec<_>>()
        .join(sep)
}

/// What the Inspector's Selected text shows: each decoding that changes the text and works.
pub fn decodings(text: &str) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    if text.is_empty() {
        return out;
    }
    let mut push = |label: &'static str, decoded: Option<String>| {
        if let Some(d) = decoded.filter(|d| d != text && !d.is_empty()) {
            out.push((label, d));
        }
    };
    push("URL", url_decode(text).ok());
    push("HTML", Some(html_decode(text)));
    let looks_b64 = |t: &str| {
        let t = t.trim();
        t.len() >= 4
            && t.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_' | b'='))
    };
    if looks_b64(text) {
        push("Base64", Conversion::Base64Decode.apply(text).ok());
        push("Base64URL", Conversion::Base64UrlDecode.apply(text).ok());
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn conv(c: Conversion, s: &str) -> String {
        c.apply(s).unwrap()
    }

    #[test]
    fn url_key_characters_encode_and_the_rest_stays() {
        assert_eq!(
            conv(Conversion::UrlEncodeKey, "a b&c=d/é"),
            "a%20b%26c%3dd%2f%c3%a9"
        );
        assert_eq!(conv(Conversion::UrlEncodeAll, "ab"), "%61%62");
        assert_eq!(
            conv(Conversion::UrlEncodeKeyUnicode, "a<é"),
            "a%u003c%u00e9"
        );
        assert_eq!(conv(Conversion::UrlEncodeAllUnicode, "😀"), "%ud83d%ude00");
    }

    #[test]
    fn url_decode_reads_bytes_unicode_escapes_and_pairs() {
        assert_eq!(url_decode("a%20b%c3%a9").unwrap(), "a bé");
        assert_eq!(url_decode("%u003c%ud83d%ude00").unwrap(), "<😀");
        // Broken escapes stay as written; `+` is not a space here.
        assert_eq!(url_decode("100%+%zz%u12").unwrap(), "100%+%zz%u12");
    }

    #[test]
    fn url_decode_refuses_bytes_that_are_not_text() {
        assert!(url_decode("%ff%fe").is_err());
        assert!(url_decode("caf%c3").is_err());
        assert!(url_decode("%ud83d").is_err());
        assert!(Conversion::UrlDecode.apply("%ff").is_err());
        assert!(decodings("%ff").iter().all(|(label, _)| *label != "URL"));
    }

    #[test]
    fn every_url_encoding_round_trips() {
        let s = "q=<script>&x=\"é😀\" /";
        for c in [
            Conversion::UrlEncodeKey,
            Conversion::UrlEncodeAll,
            Conversion::UrlEncodeKeyUnicode,
            Conversion::UrlEncodeAllUnicode,
        ] {
            assert_eq!(url_decode(&conv(c, s)).unwrap(), s, "{c:?}");
        }
    }

    #[test]
    fn html_encodings_and_decode() {
        assert_eq!(
            conv(Conversion::HtmlEncodeKey, "<a href='x'>&"),
            "&lt;a href=&#39;x&#39;&gt;&amp;"
        );
        assert_eq!(conv(Conversion::HtmlEncodeNumeric, "<é"), "&#60;&#233;");
        assert_eq!(conv(Conversion::HtmlEncodeHex, "<é"), "&#x3c;&#xe9;");
        assert_eq!(html_decode("&lt;&#60;&#x3C;&amp;&bogus;&"), "<<<&&bogus;&");
        assert_eq!(html_decode(&conv(Conversion::HtmlEncodeHex, "é😀")), "é😀");
    }

    #[test]
    fn base64_both_alphabets_and_binary_refused() {
        assert_eq!(conv(Conversion::Base64Encode, "hi?>"), "aGk/Pg==");
        assert_eq!(conv(Conversion::Base64UrlEncode, "hi?>"), "aGk_Pg");
        assert_eq!(conv(Conversion::Base64Decode, " aGk/Pg== "), "hi?>");
        assert_eq!(conv(Conversion::Base64UrlDecode, "aGk_Pg"), "hi?>");
        assert!(Conversion::Base64Decode.apply("/w==").is_err());
        assert!(Conversion::Base64Decode.apply("!!!").is_err());
    }

    #[test]
    fn construct_strings_use_utf16_units() {
        assert_eq!(
            conv(Conversion::JavaScript, "ab"),
            "String.fromCharCode(97,98)"
        );
        assert_eq!(conv(Conversion::MySql, "ab"), "CHAR(97,98)");
        assert_eq!(conv(Conversion::MsSql, "ab"), "CHAR(97)+CHAR(98)");
        assert_eq!(conv(Conversion::Oracle, "ab"), "CHR(97)||CHR(98)");
        assert_eq!(
            conv(Conversion::JavaScript, "😀"),
            "String.fromCharCode(55357,56832)"
        );
    }

    #[test]
    fn decodings_show_only_what_changes_and_works() {
        assert_eq!(decodings("a%20b"), vec![("URL", "a b".to_string())]);
        let d = decodings("aGk/Pg==");
        assert!(d.contains(&("Base64", "hi?>".to_string())), "{d:?}");
        assert!(decodings("plain").is_empty());
        assert!(decodings("").is_empty());
    }
}
