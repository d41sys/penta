//! Byte-preserving Decoder engine: an ordered chain of encode, decode, compress and hash
//! steps over raw bytes, a smart decoder that peels recognised layers, and the JWT inspector.

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::alphabet;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use flate2::Compression;
use flate2::read::{DeflateDecoder, MultiGzDecoder, ZlibDecoder};
use flate2::write::{GzEncoder, ZlibEncoder};
use md5::Md5;
use serde::ser::SerializeStruct as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};

use crate::decoder_crypto::{self, AesMode, HmacAlgorithm, Sha3Bits};

const MAX_DECODER_STEPS: usize = 32;
pub(crate) const MAX_DECODER_OUTPUT_BYTES: usize = 2 * 1024 * 1024;
/// Layers smart decode peels before it stops, so a self-similar input cannot loop.
const MAX_SMART_DECODE_LAYERS: usize = 16;

const LENIENT_PADDING: GeneralPurposeConfig = GeneralPurposeConfig::new()
    .with_decode_padding_mode(DecodePaddingMode::Indifferent)
    .with_decode_allow_trailing_bits(true);
const B64_STD_LENIENT: GeneralPurpose = GeneralPurpose::new(&alphabet::STANDARD, LENIENT_PADDING);
const B64_URL_LENIENT: GeneralPurpose = GeneralPurpose::new(&alphabet::URL_SAFE, LENIENT_PADDING);
const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DecoderStep {
    UrlEncode,
    /// `%XX` for every byte, letters and digits too.
    UrlEncodeAll,
    UrlDecode,
    HtmlEncode,
    HtmlDecode,
    Base64Encode,
    Base64Decode,
    Base64UrlEncode,
    Base64UrlDecode,
    Base32Encode,
    Base32Decode,
    /// Compact lowercase hex (`48656c6c6f`).
    HexEncode,
    /// Accepts compact, spaced, `0x41` and `\x41` forms.
    HexDecode,
    /// Space-separated hex bytes (`48 65 6c 6c 6f`).
    AsciiHexEncode,
    AsciiHexDecode,
    GzipCompress,
    GzipDecompress,
    /// zlib-wrapped deflate, as HTTP `Content-Encoding: deflate` uses.
    DeflateCompress,
    /// Accepts zlib-wrapped or raw deflate streams.
    DeflateDecompress,
    UnicodeEscape,
    UnicodeUnescape,
    /// The text as it is written inside a JSON string, without the quotes round it.
    JsonEncode,
    /// The inside of a JSON string, with its escapes read; anything else is an error.
    JsonDecode,
    Md5,
    Sha1,
    Sha256,
    Sha512,
    HmacSha256 {
        secret: String,
    },
    /// Space-separated three-digit octal bytes (`150 145`).
    OctalEncode,
    /// Octal bytes separated by spaces or commas, optionally written `\150` or `0o150`.
    OctalDecode,
    /// Space-separated eight-bit groups (`01101000 01100101`).
    BinaryEncode,
    /// Bit groups separated by whitespace, or one run of bits read eight at a time.
    BinaryDecode,
    BrotliCompress,
    BrotliDecompress,
    Sha384,
    Sha3 {
        bits: Sha3Bits,
    },
    Hmac {
        algorithm: HmacAlgorithm,
        secret: String,
    },
    /// AES with a hex key and IV; see [`crate::decoder_crypto::aes`].
    Aes {
        mode: AesMode,
        encrypt: bool,
        key_hex: String,
        #[serde(default)]
        iv_hex: String,
        #[serde(default = "pkcs7")]
        padding: bool,
    },
}

fn pkcs7() -> bool {
    true
}

impl DecoderStep {
    /// Short human-readable name shown in step traces.
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::UrlEncode => "URL encode",
            Self::UrlEncodeAll => "URL encode, every character",
            Self::UrlDecode => "URL decode",
            Self::HtmlEncode => "HTML encode",
            Self::HtmlDecode => "HTML decode",
            Self::Base64Encode => "Base64 encode",
            Self::Base64Decode => "Base64 decode",
            Self::Base64UrlEncode => "Base64URL encode",
            Self::Base64UrlDecode => "Base64URL decode",
            Self::Base32Encode => "Base32 encode",
            Self::Base32Decode => "Base32 decode",
            Self::HexEncode => "Hex encode",
            Self::HexDecode => "Hex decode",
            Self::AsciiHexEncode => "ASCII hex encode",
            Self::AsciiHexDecode => "ASCII hex decode",
            Self::GzipCompress => "Gzip compress",
            Self::GzipDecompress => "Gzip decompress",
            Self::DeflateCompress => "Deflate compress",
            Self::DeflateDecompress => "Deflate decompress",
            Self::UnicodeEscape => "Unicode escape",
            Self::UnicodeUnescape => "Unicode unescape",
            Self::JsonEncode => "JSON string encode",
            Self::JsonDecode => "JSON string decode",
            Self::Md5 => "MD5",
            Self::Sha1 => "SHA-1",
            Self::Sha256 => "SHA-256",
            Self::Sha512 => "SHA-512",
            Self::HmacSha256 { .. } => "HMAC-SHA256",
            Self::OctalEncode => "Octal encode",
            Self::OctalDecode => "Octal decode",
            Self::BinaryEncode => "Binary encode",
            Self::BinaryDecode => "Binary decode",
            Self::BrotliCompress => "Brotli compress",
            Self::BrotliDecompress => "Brotli decompress",
            Self::Sha384 => "SHA-384",
            Self::Sha3 { bits } => match bits {
                Sha3Bits::B224 => "SHA3-224",
                Sha3Bits::B256 => "SHA3-256",
                Sha3Bits::B384 => "SHA3-384",
                Sha3Bits::B512 => "SHA3-512",
            },
            Self::Hmac { algorithm, .. } => algorithm.label(),
            Self::Aes { encrypt: true, .. } => "AES encrypt",
            Self::Aes { .. } => "AES decrypt",
        }
    }
}

/// Raw bytes in or out of a decoder step. On the wire it is `{ b64, len, printable }`: Base64
/// plus a printable-text hint, so the UI can show text or hex without lossy conversion.
/// Deserializing reads only `b64`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DecoderBytes(pub Vec<u8>);

impl DecoderBytes {
    /// The bytes as text, replacing invalid UTF-8 sequences. For text-only consumers.
    #[must_use]
    pub fn into_text_lossy(self) -> String {
        match String::from_utf8(self.0) {
            Ok(text) => text,
            Err(err) => String::from_utf8_lossy(err.as_bytes()).into_owned(),
        }
    }
}

impl Serialize for DecoderBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut out = serializer.serialize_struct("DecoderBytes", 3)?;
        out.serialize_field("b64", &B64_STD.encode(&self.0))?;
        out.serialize_field("len", &self.0.len())?;
        out.serialize_field("printable", &is_printable_text(&self.0))?;
        out.end()
    }
}

impl<'de> Deserialize<'de> for DecoderBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Wire {
            b64: String,
        }
        let wire = Wire::deserialize(deserializer)?;
        B64_STD
            .decode(wire.b64)
            .map(Self)
            .map_err(|e| serde::de::Error::custom(format!("invalid Base64 bytes: {e}")))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DecoderStepOutput {
    pub step_index: usize,
    pub label: String,
    pub output: DecoderBytes,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DecoderPipelineResult {
    pub final_output: DecoderBytes,
    pub steps: Vec<DecoderStepOutput>,
}

/// Layers smart decode recognised, in the order it removed them, with the per-layer trace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SmartDecodeResult {
    pub detected: Vec<DecoderStep>,
    pub pipeline: DecoderPipelineResult,
}

/// True for valid UTF-8 without control characters other than tab, CR and LF.
#[must_use]
pub fn is_printable_text(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes).is_ok_and(|text| {
        text.chars()
            .all(|c| !c.is_control() || matches!(c, '\t' | '\r' | '\n'))
    })
}

fn limit_error(len: usize) -> String {
    format!("Decoder input size ({len} bytes) exceeds maximum of {MAX_DECODER_OUTPUT_BYTES} bytes")
}

/// Run an ordered chain of transforms over raw bytes, recording each intermediate output.
/// The chain stops at the first failing step; `final_output` is the last good value.
#[must_use]
pub fn run_decoder_pipeline(input: &[u8], steps: &[DecoderStep]) -> DecoderPipelineResult {
    if input.len() > MAX_DECODER_OUTPUT_BYTES {
        return DecoderPipelineResult {
            final_output: DecoderBytes::default(),
            steps: vec![DecoderStepOutput {
                step_index: 0,
                label: "Input limit".to_string(),
                output: DecoderBytes::default(),
                error: Some(limit_error(input.len())),
            }],
        };
    }
    if steps.len() > MAX_DECODER_STEPS {
        return DecoderPipelineResult {
            final_output: DecoderBytes(input.to_vec()),
            steps: vec![DecoderStepOutput {
                step_index: 0,
                label: "Step limit".to_string(),
                output: DecoderBytes(input.to_vec()),
                error: Some(format!(
                    "Decoder pipeline length ({}) exceeds maximum of {MAX_DECODER_STEPS} steps",
                    steps.len()
                )),
            }],
        };
    }

    let mut current = input.to_vec();
    let mut trace = Vec::with_capacity(steps.len());
    for (idx, step) in steps.iter().enumerate() {
        let label = step.label().to_string();
        match apply_step(&current, step) {
            Ok(next) => {
                trace.push(DecoderStepOutput {
                    step_index: idx,
                    label,
                    output: DecoderBytes(next.clone()),
                    error: None,
                });
                current = next;
            }
            Err(err) => {
                trace.push(DecoderStepOutput {
                    step_index: idx,
                    label,
                    output: DecoderBytes(current.clone()),
                    error: Some(err),
                });
                break;
            }
        }
    }

    DecoderPipelineResult {
        final_output: DecoderBytes(current),
        steps: trace,
    }
}

/// Repeatedly detect and remove a recognised encoding layer (gzip, zlib, URL, HTML entities,
/// unicode escapes, hex, Base64, Base64URL, Base32) until nothing recognisable is left.
#[must_use]
pub fn smart_decode(input: &[u8]) -> SmartDecodeResult {
    if input.len() > MAX_DECODER_OUTPUT_BYTES {
        return SmartDecodeResult {
            detected: Vec::new(),
            pipeline: run_decoder_pipeline(input, &[]),
        };
    }
    let mut detected = Vec::new();
    let mut steps = Vec::new();
    let mut current = input.to_vec();
    while detected.len() < MAX_SMART_DECODE_LAYERS {
        let Some((step, next)) = peel_one_layer(&current) else {
            break;
        };
        steps.push(DecoderStepOutput {
            step_index: detected.len(),
            label: step.label().to_string(),
            output: DecoderBytes(next.clone()),
            error: None,
        });
        detected.push(step);
        current = next;
    }
    SmartDecodeResult {
        detected,
        pipeline: DecoderPipelineResult {
            final_output: DecoderBytes(current),
            steps,
        },
    }
}

fn peel_one_layer(data: &[u8]) -> Option<(DecoderStep, Vec<u8>)> {
    candidate_layers(data).into_iter().find_map(|step| {
        let out = apply_step(data, &step).ok()?;
        let plausible = match step {
            DecoderStep::HexDecode
            | DecoderStep::Base64Decode
            | DecoderStep::Base64UrlDecode
            | DecoderStep::Base32Decode => is_printable_text(&out) || has_compression_magic(&out),
            _ => true,
        };
        (plausible && out != data && !out.is_empty()).then_some((step, out))
    })
}

fn candidate_layers(data: &[u8]) -> Vec<DecoderStep> {
    let mut out = Vec::new();
    if data.starts_with(&[0x1f, 0x8b]) {
        out.push(DecoderStep::GzipDecompress);
    }
    if is_zlib_header(data) {
        out.push(DecoderStep::DeflateDecompress);
    }
    let Ok(text) = std::str::from_utf8(data) else {
        return out;
    };
    let trimmed = text.trim();
    if has_percent_escape(trimmed.as_bytes()) {
        out.push(DecoderStep::UrlDecode);
    }
    if trimmed.contains('&') && trimmed.contains(';') {
        out.push(DecoderStep::HtmlDecode);
    }
    if trimmed.contains("\\u") || trimmed.contains("\\x") {
        out.push(DecoderStep::UnicodeUnescape);
    }
    let compact: String = trimmed.split_whitespace().collect();
    if compact.len() >= 4
        && compact.len().is_multiple_of(2)
        && compact.bytes().all(|b| b.is_ascii_hexdigit())
    {
        out.push(DecoderStep::HexDecode);
    }
    if trimmed.len() >= 4 && !trimmed.contains(char::is_whitespace) {
        let body = trimmed.trim_end_matches('=');
        if trimmed.len() - body.len() <= 2 {
            let std_chars = body
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/');
            let url_chars = body
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
            if std_chars {
                out.push(DecoderStep::Base64Decode);
            } else if url_chars {
                out.push(DecoderStep::Base64UrlDecode);
            }
        }
        if trimmed.len() >= 8
            && body
                .bytes()
                .all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b))
        {
            out.push(DecoderStep::Base32Decode);
        }
    }
    out
}

fn has_percent_escape(data: &[u8]) -> bool {
    data.windows(3)
        .any(|w| w[0] == b'%' && w[1].is_ascii_hexdigit() && w[2].is_ascii_hexdigit())
}

fn is_zlib_header(data: &[u8]) -> bool {
    data.len() >= 2
        && data[0] & 0x0f == 8
        && data[0] >> 4 <= 7
        && (u16::from(data[0]) << 8 | u16::from(data[1])) % 31 == 0
}

fn has_compression_magic(data: &[u8]) -> bool {
    data.starts_with(&[0x1f, 0x8b]) || is_zlib_header(data)
}

fn check_len(len: usize) -> Result<(), String> {
    if len > MAX_DECODER_OUTPUT_BYTES {
        return Err(format!(
            "Decoder step output would exceed maximum of {MAX_DECODER_OUTPUT_BYTES} bytes"
        ));
    }
    Ok(())
}

/// `input` put through `step`. The caller bounds `input`; what is made is at most
/// [`MAX_DECODER_OUTPUT_BYTES`].
pub(crate) fn apply_step(input: &[u8], step: &DecoderStep) -> Result<Vec<u8>, String> {
    let out = match step {
        DecoderStep::UrlEncode => url_encode(input)?,
        DecoderStep::UrlEncodeAll => {
            check_len(input.len().saturating_mul(3))?;
            let mut out = String::with_capacity(input.len() * 3);
            for b in input {
                let _ = write!(out, "%{b:02X}");
            }
            out.into_bytes()
        }
        DecoderStep::UrlDecode => url_decode(input),
        DecoderStep::HtmlEncode => html_encode(input)?,
        DecoderStep::HtmlDecode => html_decode(input),
        DecoderStep::Base64Encode => {
            check_len(input.len().div_ceil(3).saturating_mul(4))?;
            B64_STD.encode(input).into_bytes()
        }
        DecoderStep::Base64Decode => B64_STD_LENIENT
            .decode(strip_ascii_whitespace(input))
            .map_err(|e| format!("Base64 decode failed: {e}"))?,
        DecoderStep::Base64UrlEncode => {
            check_len(input.len().div_ceil(3).saturating_mul(4))?;
            B64_URL.encode(input).into_bytes()
        }
        DecoderStep::Base64UrlDecode => B64_URL_LENIENT
            .decode(strip_ascii_whitespace(input))
            .map_err(|e| format!("Base64URL decode failed: {e}"))?,
        DecoderStep::Base32Encode => {
            check_len(input.len().div_ceil(5).saturating_mul(8))?;
            base32_encode(input)
        }
        DecoderStep::Base32Decode => base32_decode(input)?,
        DecoderStep::HexEncode => {
            check_len(input.len().saturating_mul(2))?;
            hex::encode(input).into_bytes()
        }
        DecoderStep::AsciiHexEncode => {
            check_len(input.len().saturating_mul(3))?;
            let mut out = String::with_capacity(input.len() * 3);
            for (i, b) in input.iter().enumerate() {
                if i > 0 {
                    out.push(' ');
                }
                let _ = write!(out, "{b:02x}");
            }
            out.into_bytes()
        }
        DecoderStep::HexDecode | DecoderStep::AsciiHexDecode => hex_decode_lenient(input)?,
        DecoderStep::GzipCompress => {
            let mut enc = GzEncoder::new(Vec::new(), Compression::default());
            enc.write_all(input)
                .and_then(|()| enc.finish())
                .map_err(|e| format!("Gzip compress failed: {e}"))?
        }
        DecoderStep::GzipDecompress => read_bounded(MultiGzDecoder::new(input), "Gzip decompress")?,
        DecoderStep::DeflateCompress => {
            let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
            enc.write_all(input)
                .and_then(|()| enc.finish())
                .map_err(|e| format!("Deflate compress failed: {e}"))?
        }
        DecoderStep::DeflateDecompress => {
            if is_zlib_header(input) {
                read_bounded(ZlibDecoder::new(input), "Deflate decompress")?
            } else {
                read_bounded(DeflateDecoder::new(input), "Deflate decompress")?
            }
        }
        DecoderStep::UnicodeEscape => unicode_escape(input)?,
        DecoderStep::UnicodeUnescape => unicode_unescape(input),
        DecoderStep::JsonEncode => {
            let text =
                std::str::from_utf8(input).map_err(|_| "JSON encode: the input is not text")?;
            let mut out = serde_json::to_vec(text).map_err(|e| format!("JSON encode: {e}"))?;
            out.pop();
            out.remove(0);
            out
        }
        DecoderStep::JsonDecode => {
            let text =
                std::str::from_utf8(input).map_err(|_| "JSON decode: the input is not text")?;
            serde_json::from_str::<String>(&format!("\"{text}\""))
                .map_err(|_| "JSON decode: the input is not the inside of a JSON string")?
                .into_bytes()
        }
        DecoderStep::Md5 => Md5::digest(input).to_vec(),
        DecoderStep::Sha1 => Sha1::digest(input).to_vec(),
        DecoderStep::Sha256 => Sha256::digest(input).to_vec(),
        DecoderStep::Sha512 => Sha512::digest(input).to_vec(),
        DecoderStep::HmacSha256 { secret } => hmac_sha256(secret.as_bytes(), input).to_vec(),
        DecoderStep::OctalEncode => {
            check_len(input.len().saturating_mul(4))?;
            let words: Vec<String> = input.iter().map(|b| format!("{b:03o}")).collect();
            words.join(" ").into_bytes()
        }
        DecoderStep::OctalDecode => octal_decode(input)?,
        DecoderStep::BinaryEncode => {
            check_len(input.len().saturating_mul(9))?;
            let words: Vec<String> = input.iter().map(|b| format!("{b:08b}")).collect();
            words.join(" ").into_bytes()
        }
        DecoderStep::BinaryDecode => binary_decode(input)?,
        DecoderStep::BrotliCompress => {
            let mut enc = brotli::CompressorWriter::new(Vec::new(), 4096, 9, 22);
            enc.write_all(input)
                .and_then(|()| enc.flush())
                .map_err(|e| format!("Brotli compress failed: {e}"))?;
            enc.into_inner()
        }
        DecoderStep::BrotliDecompress => read_bounded(
            brotli_decompressor::Decompressor::new(input, 4096),
            "Brotli decompress",
        )?,
        DecoderStep::Sha384 => decoder_crypto::sha384(input),
        DecoderStep::Sha3 { bits } => decoder_crypto::sha3(*bits, input),
        DecoderStep::Hmac { algorithm, secret } => {
            decoder_crypto::hmac_digest(*algorithm, secret.as_bytes(), input)
        }
        DecoderStep::Aes {
            mode,
            encrypt,
            key_hex,
            iv_hex,
            padding,
        } => {
            let key = hex_field(key_hex, "key")?;
            let iv = hex_field(iv_hex, "IV")?;
            decoder_crypto::aes(*mode, *encrypt, &key, &iv, *padding, input)
                .map_err(|e| format!("AES: {e}"))?
        }
    };
    check_len(out.len())?;
    Ok(out)
}

/// A key or IV typed as hex (spaces allowed).
fn hex_field(text: &str, what: &str) -> Result<Vec<u8>, String> {
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    hex::decode(compact).map_err(|_| format!("AES: the {what} is not hex"))
}

fn octal_decode(input: &[u8]) -> Result<Vec<u8>, String> {
    let text = std::str::from_utf8(input).map_err(|_| "Octal decode: the input is not text")?;
    text.split(|c: char| c.is_whitespace() || c == ',')
        .flat_map(|word| word.split('\\'))
        .filter(|word| !word.is_empty())
        .map(|word| {
            let digits = word.strip_prefix("0o").unwrap_or(word);
            u8::from_str_radix(digits, 8)
                .map_err(|_| format!("Octal decode: `{word}` is not an octal byte (0 to 377)"))
        })
        .collect()
}

fn binary_decode(input: &[u8]) -> Result<Vec<u8>, String> {
    let text = std::str::from_utf8(input).map_err(|_| "Binary decode: the input is not text")?;
    let words: Vec<&str> = text.split_whitespace().collect();
    if let Some(bad) = words
        .iter()
        .find(|w| !w.bytes().all(|b| b == b'0' || b == b'1'))
    {
        return Err(format!("Binary decode: `{bad}` is not binary"));
    }
    let groups: Vec<&str> = if words.len() == 1 {
        let run = words[0];
        if !run.len().is_multiple_of(8) {
            return Err(format!(
                "Binary decode: {} bits is not a whole number of bytes",
                run.len()
            ));
        }
        (0..run.len()).step_by(8).map(|i| &run[i..i + 8]).collect()
    } else {
        words
    };
    groups
        .into_iter()
        .map(|g| {
            if g.len() > 8 {
                return Err(format!("Binary decode: `{g}` is longer than 8 bits"));
            }
            u8::from_str_radix(g, 2).map_err(|_| format!("Binary decode: `{g}` is not binary"))
        })
        .collect()
}

fn strip_ascii_whitespace(input: &[u8]) -> Vec<u8> {
    input
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect()
}

fn read_bounded(reader: impl Read, what: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    reader
        .take(MAX_DECODER_OUTPUT_BYTES as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|e| format!("{what} failed: {e}"))?;
    if out.len() > MAX_DECODER_OUTPUT_BYTES {
        return Err(format!(
            "{what} payload exceeded maximum of {MAX_DECODER_OUTPUT_BYTES} bytes"
        ));
    }
    Ok(out)
}

fn hex_decode_lenient(input: &[u8]) -> Result<Vec<u8>, String> {
    let text = std::str::from_utf8(input)
        .map_err(|_| "Hex decode failed: input is not text".to_string())?;
    let mut digits = String::with_capacity(text.len());
    for token in text.split(|c: char| c.is_whitespace() || c == ':' || c == ',') {
        let token = token
            .strip_prefix("0x")
            .or_else(|| token.strip_prefix("0X"))
            .unwrap_or(token);
        for piece in token.split("\\x") {
            digits.push_str(piece);
        }
    }
    hex::decode(digits).map_err(|e| format!("Hex decode failed: {e}"))
}

fn base32_encode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len().div_ceil(5) * 8);
    for chunk in input.chunks(5) {
        let mut block = [0_u8; 5];
        block[..chunk.len()].copy_from_slice(chunk);
        let value = block
            .iter()
            .fold(0_u64, |acc, &b| (acc << 8) | u64::from(b));
        let symbols = match chunk.len() {
            1 => 2,
            2 => 4,
            3 => 5,
            4 => 7,
            _ => 8,
        };
        for i in 0..8 {
            if i < symbols {
                out.push(BASE32_ALPHABET[((value >> (35 - i * 5)) & 0x1f) as usize]);
            } else {
                out.push(b'=');
            }
        }
    }
    out
}

fn base32_decode(input: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(input.len() * 5 / 8);
    let mut acc = 0_u64;
    let mut bits = 0_u32;
    let mut symbols = 0_usize;
    for &c in input {
        if c.is_ascii_whitespace() || c == b'=' {
            continue;
        }
        let upper = c.to_ascii_uppercase();
        let value = match upper {
            b'A'..=b'Z' => upper - b'A',
            b'2'..=b'7' => upper - b'2' + 26,
            _ => {
                return Err(format!(
                    "Base32 decode failed: invalid character {:?}",
                    char::from(c)
                ));
            }
        };
        symbols += 1;
        acc = (acc << 5) | u64::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    // RFC 4648: eight symbols are five bytes, and a last group of 1, 3 or 6 symbols is none.
    if matches!(symbols % 8, 1 | 3 | 6) {
        return Err(format!(
            "Base32 decode failed: {symbols} characters is not a possible Base32 length"
        ));
    }
    Ok(out)
}

fn url_encode(input: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = String::with_capacity(input.len());
    for &b in input {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
        check_len(out.len())?;
    }
    Ok(out.into_bytes())
}

fn url_decode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'%'
            && let Some(byte) = input.get(i + 1..i + 3).and_then(parse_hex_u8)
        {
            out.push(byte);
            i += 3;
            continue;
        }
        out.push(if input[i] == b'+' { b' ' } else { input[i] });
        i += 1;
    }
    out
}

fn html_encode(input: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(input.len());
    for &b in input {
        match b {
            b'&' => out.extend_from_slice(b"&amp;"),
            b'<' => out.extend_from_slice(b"&lt;"),
            b'>' => out.extend_from_slice(b"&gt;"),
            b'"' => out.extend_from_slice(b"&quot;"),
            b'\'' => out.extend_from_slice(b"&#39;"),
            _ => out.push(b),
        }
        check_len(out.len())?;
    }
    Ok(out)
}

/// Single-pass HTML entity decoder supporting named entities (`&amp;`, `&lt;`, `&gt;`,
/// `&quot;`, `&apos;`, `&nbsp;`), decimal `&#NNN;`, and hex `&#xHHH;` without double-decoding.
/// Bytes outside entities pass through unchanged.
fn html_decode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'&'
            && let Some(semi) = input[i + 1..].iter().take(13).position(|&b| b == b';')
            && semi > 0
            && let Ok(entity) = std::str::from_utf8(&input[i + 1..i + 1 + semi])
            && let Some(decoded) = decode_html_entity(entity)
        {
            let mut buf = [0_u8; 4];
            out.extend_from_slice(decoded.encode_utf8(&mut buf).as_bytes());
            i += semi + 2;
            continue;
        }
        out.push(input[i]);
        i += 1;
    }
    out
}

fn decode_html_entity(entity: &str) -> Option<char> {
    match entity {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        "nbsp" => Some('\u{00A0}'),
        _ => {
            let num_part = entity.strip_prefix('#')?;
            let code = if let Some(hex_part) = num_part
                .strip_prefix('x')
                .or_else(|| num_part.strip_prefix('X'))
            {
                if hex_part.is_empty() || hex_part.len() > 6 {
                    return None;
                }
                u32::from_str_radix(hex_part, 16).ok()?
            } else {
                if num_part.is_empty() || num_part.len() > 7 {
                    return None;
                }
                num_part.parse::<u32>().ok()?
            };
            char::from_u32(code)
        }
    }
}

/// Escape non-printable and non-ASCII characters as `\uXXXX` (UTF-16 units) and bytes that are
/// not valid UTF-8 as `\xHH`, so [`unicode_unescape`] restores the exact input.
fn unicode_escape(input: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = String::with_capacity(input.len());
    for chunk in input.utf8_chunks() {
        for ch in chunk.valid().chars() {
            if ch.is_ascii() && !ch.is_control() && ch != '\\' {
                out.push(ch);
            } else {
                let mut units = [0_u16; 2];
                for unit in ch.encode_utf16(&mut units) {
                    let _ = write!(out, "\\u{unit:04x}");
                }
            }
        }
        for b in chunk.invalid() {
            let _ = write!(out, "\\x{b:02x}");
        }
        check_len(out.len())?;
    }
    Ok(out.into_bytes())
}

fn unicode_unescape(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'\\' {
            match input.get(i + 1) {
                Some(b'u') if input.get(i + 2) == Some(&b'{') => {
                    if let Some(rel) = input[i + 3..].iter().take(7).position(|&c| c == b'}')
                        && let Some(ch) =
                            parse_hex(&input[i + 3..i + 3 + rel]).and_then(char::from_u32)
                    {
                        push_char(&mut out, ch);
                        i += 4 + rel;
                        continue;
                    }
                }
                Some(b'u') => {
                    if let Some(unit) = input.get(i + 2..i + 6).and_then(parse_hex) {
                        if (0xD800..=0xDBFF).contains(&unit) {
                            if input.get(i + 6..i + 8) == Some(b"\\u")
                                && let Some(low) = input.get(i + 8..i + 12).and_then(parse_hex)
                                && (0xDC00..=0xDFFF).contains(&low)
                                && let Some(ch) = char::from_u32(
                                    0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00),
                                )
                            {
                                push_char(&mut out, ch);
                                i += 12;
                                continue;
                            }
                        } else if let Some(ch) = char::from_u32(unit) {
                            push_char(&mut out, ch);
                            i += 6;
                            continue;
                        }
                    }
                }
                Some(b'x') => {
                    if let Some(byte) = input.get(i + 2..i + 4).and_then(parse_hex_u8) {
                        out.push(byte);
                        i += 4;
                        continue;
                    }
                }
                // The rest of JSON's string escapes (RFC 8259 §7). Reading `\\` as one byte
                // keeps `\\u0041` the text `\u0041`.
                Some(&escape) => {
                    let byte = match escape {
                        b'"' | b'\\' | b'/' => Some(escape),
                        b'b' => Some(0x08),
                        b'f' => Some(0x0c),
                        b'n' => Some(b'\n'),
                        b'r' => Some(b'\r'),
                        b't' => Some(b'\t'),
                        _ => None,
                    };
                    if let Some(byte) = byte {
                        out.push(byte);
                        i += 2;
                        continue;
                    }
                }
                None => {}
            }
        }
        out.push(input[i]);
        i += 1;
    }
    out
}

fn push_char(out: &mut Vec<u8>, ch: char) {
    let mut buf = [0_u8; 4];
    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
}

fn parse_hex(digits: &[u8]) -> Option<u32> {
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    u32::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok()
}

fn parse_hex_u8(digits: &[u8]) -> Option<u8> {
    parse_hex(digits).and_then(|v| u8::try_from(v).ok())
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = [0_u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36_u8; 64];
    let mut opad = [0x5c_u8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let ih = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(ih);
    let mut out = [0_u8; 32];
    out.copy_from_slice(&outer.finalize());
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwtAuditFinding {
    pub severity: String,
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JwtInspectionResult {
    pub valid_structure: bool,
    pub algorithm: String,
    pub header_json: Value,
    pub payload_json: Value,
    pub signature_b64: String,
    pub expired: Option<bool>,
    pub findings: Vec<JwtAuditFinding>,
}

fn strip_bearer_prefix(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.len() >= 7
        && trimmed.as_bytes()[..6].eq_ignore_ascii_case(b"bearer")
        && trimmed.as_bytes()[6].is_ascii_whitespace()
    {
        trimmed[6..].trim()
    } else {
        trimmed
    }
}

/// Inspect a JWT string (`header.payload.signature`) and run defensive claim/header checks.
pub fn inspect_jwt(raw_token: &str) -> Result<JwtInspectionResult, String> {
    let token = strip_bearer_prefix(raw_token);
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(
            "JWT must have 3 dot-separated segments (header.payload.signature)".to_string(),
        );
    }
    let header_bytes = B64_URL
        .decode(parts[0].trim_end_matches('='))
        .map_err(|e| format!("Invalid JWT header base64url: {e}"))?;
    let payload_bytes = B64_URL
        .decode(parts[1].trim_end_matches('='))
        .map_err(|e| format!("Invalid JWT payload base64url: {e}"))?;
    if !parts[2].is_empty() {
        let sig_clean = parts[2].trim_end_matches('=');
        if !sig_clean
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err("Invalid JWT signature base64url characters".to_string());
        }
        B64_URL
            .decode(sig_clean)
            .map_err(|e| format!("Invalid JWT signature base64url: {e}"))?;
    }

    let header_json: Value = serde_json::from_slice(&header_bytes)
        .map_err(|e| format!("Invalid JWT header JSON: {e}"))?;
    if !header_json.is_object() {
        return Err("JWT header must be a JSON object".to_string());
    }
    let payload_json: Value = serde_json::from_slice(&payload_bytes)
        .map_err(|e| format!("Invalid JWT payload JSON: {e}"))?;
    if !payload_json.is_object() {
        return Err("JWT payload must be a JSON object".to_string());
    }

    let alg = header_json["alg"].as_str().unwrap_or("missing").to_string();
    let mut findings = Vec::new();

    if alg.eq_ignore_ascii_case("none") || alg == "missing" {
        findings.push(JwtAuditFinding {
            severity: "high".to_string(),
            code: "JWT-ALG-NONE".to_string(),
            message: format!("JWT uses insecure or missing signing algorithm ('{alg}')."),
        });
    }
    if parts[2].is_empty() {
        findings.push(JwtAuditFinding {
            severity: "high".to_string(),
            code: "JWT-EMPTY-SIG".to_string(),
            message: "JWT signature segment is empty.".to_string(),
        });
    }
    if header_json.get("jku").is_some() || header_json.get("x5u").is_some() {
        findings.push(JwtAuditFinding {
            severity: "medium".to_string(),
            code: "JWT-REMOTE-KEY-HEADER".to_string(),
            message: "Header contains remote key URI (jku/x5u); verify allowlist enforcement."
                .to_string(),
        });
    }
    if header_json.get("jwk").is_some() {
        findings.push(JwtAuditFinding {
            severity: "high".to_string(),
            code: "JWT-EMBEDDED-JWK".to_string(),
            message:
                "Header embeds inline 'jwk' key; verify server ignores untrusted embedded keys."
                    .to_string(),
        });
    }

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0);

    let expired = match payload_json.get("exp") {
        Some(val) => {
            if let Some(exp) = val.as_f64().filter(|v| v.is_finite()) {
                let is_exp = exp < now_secs;
                if is_exp {
                    findings.push(JwtAuditFinding {
                        severity: "low".to_string(),
                        code: "JWT-EXPIRED".to_string(),
                        message: format!(
                            "Token exp ({exp}) is in the past; test whether server enforces expiry."
                        ),
                    });
                }
                Some(is_exp)
            } else {
                findings.push(JwtAuditFinding {
                    severity: "medium".to_string(),
                    code: "JWT-INVALID-EXP".to_string(),
                    message: "Token payload contains non-numeric 'exp' claim.".to_string(),
                });
                None
            }
        }
        None => {
            findings.push(JwtAuditFinding {
                severity: "medium".to_string(),
                code: "JWT-MISSING-EXP".to_string(),
                message: "Token payload omits 'exp' expiration claim.".to_string(),
            });
            None
        }
    };

    if let Some(nbf_val) = payload_json.get("nbf") {
        if let Some(nbf) = nbf_val.as_f64().filter(|v| v.is_finite()) {
            if nbf > now_secs {
                findings.push(JwtAuditFinding {
                    severity: "low".to_string(),
                    code: "JWT-NOT-YET-VALID".to_string(),
                    message: format!(
                        "Token nbf ({nbf}) is in the future; verify server enforces not-before."
                    ),
                });
            }
        } else {
            findings.push(JwtAuditFinding {
                severity: "low".to_string(),
                code: "JWT-INVALID-NBF".to_string(),
                message: "Token payload contains non-numeric 'nbf' claim.".to_string(),
            });
        }
    }

    if let Some(obj) = payload_json.as_object() {
        for sensitive in ["password", "secret", "api_key", "ssn", "private_key"] {
            if obj
                .keys()
                .any(|k| k.to_ascii_lowercase().contains(sensitive))
            {
                findings.push(JwtAuditFinding {
                    severity: "medium".to_string(),
                    code: "JWT-SENSITIVE-CLAIM".to_string(),
                    message: format!("Unencrypted JWT payload contains sensitive-looking key matching '{sensitive}'."),
                });
            }
        }
    }

    Ok(JwtInspectionResult {
        valid_structure: true,
        algorithm: alg,
        header_json,
        payload_json,
        signature_b64: parts[2].to_string(),
        expired,
        findings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(input: &[u8], steps: &[DecoderStep]) -> DecoderPipelineResult {
        run_decoder_pipeline(input, steps)
    }

    #[test]
    fn binary_decode_refuses_anything_but_bits() {
        assert_eq!(binary_decode(b"01000001 01000010"), Ok(b"AB".to_vec()));
        assert_eq!(binary_decode(b"0100000101000010"), Ok(b"AB".to_vec()));
        for bad in [
            "0100000é01000010".as_bytes(),
            b"+1000001",
            b"01000001 0100002",
            b"0100000101000x10",
        ] {
            assert!(
                binary_decode(bad).is_err(),
                "{:?} must not decode",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn decoder_pipeline_and_jwt_inspector_work() -> Result<(), Box<dyn std::error::Error>> {
        let res = run(
            b"hello world",
            &[
                DecoderStep::UrlEncode,
                DecoderStep::Base64Encode,
                DecoderStep::Base64Decode,
                DecoderStep::UrlDecode,
            ],
        );
        assert_eq!(res.final_output.0, b"hello world");
        assert_eq!(res.steps.len(), 4);

        let h = B64_URL.encode(r#"{"alg":"none","typ":"JWT"}"#);
        let p = B64_URL.encode(r#"{"sub":"101","role":"admin"}"#);
        let jwt = format!("{h}.{p}.");
        let inspected = inspect_jwt(&jwt)?;
        assert_eq!(inspected.algorithm, "none");
        assert!(inspected.findings.iter().any(|f| f.code == "JWT-ALG-NONE"));
        assert!(
            inspected
                .findings
                .iter()
                .any(|f| f.code == "JWT-MISSING-EXP")
        );
        Ok(())
    }

    #[test]
    fn binary_bytes_round_trip_through_every_reversible_step() {
        let mut binary: Vec<u8> = (0..=255).collect();
        binary.extend_from_slice(&[0xff, 0xfe, 0x00, 0xc3, 0x28, b'&', b'%', b'\\', b'x']);
        let res = run(
            &binary,
            &[
                DecoderStep::Base64Encode,
                DecoderStep::Base64Decode,
                DecoderStep::HexEncode,
                DecoderStep::HexDecode,
                DecoderStep::AsciiHexEncode,
                DecoderStep::AsciiHexDecode,
                DecoderStep::GzipCompress,
                DecoderStep::GzipDecompress,
                DecoderStep::DeflateCompress,
                DecoderStep::DeflateDecompress,
                DecoderStep::Base32Encode,
                DecoderStep::Base32Decode,
                DecoderStep::Base64UrlEncode,
                DecoderStep::Base64UrlDecode,
                DecoderStep::UrlEncode,
                DecoderStep::UrlDecode,
                DecoderStep::UnicodeEscape,
                DecoderStep::UnicodeUnescape,
                DecoderStep::HtmlEncode,
                DecoderStep::HtmlDecode,
            ],
        );
        assert!(res.steps.iter().all(|s| s.error.is_none()), "{res:?}");
        assert_eq!(res.final_output.0, binary);

        // Raw deflate (no zlib header) also inflates.
        let mut raw = flate2::write::DeflateEncoder::new(Vec::new(), Compression::default());
        assert!(raw.write_all(&binary).is_ok());
        let raw = raw.finish().unwrap_or_default();
        assert_eq!(
            run(&raw, &[DecoderStep::DeflateDecompress]).final_output.0,
            binary
        );
    }

    #[test]
    fn reads_every_gzip_member_every_json_escape_and_no_impossible_base32() {
        let member = |text: &[u8]| run(text, &[DecoderStep::GzipCompress]).final_output.0;
        let two = [member(b"one "), member(b"two")].concat();
        assert_eq!(
            run(&two, &[DecoderStep::GzipDecompress]).final_output.0,
            b"one two"
        );
        assert_eq!(
            run(
                br#"a\n\tb \\u0041 \/ \" \u0041"#,
                &[DecoderStep::UnicodeUnescape]
            )
            .final_output
            .0,
            b"a\n\tb \\u0041 / \" A"
        );
        for input in ["A", "MZX", "MZXW6Y"] {
            let decoded = run(input.as_bytes(), &[DecoderStep::Base32Decode]);
            assert!(decoded.steps[0].error.is_some(), "{input}");
        }
        assert_eq!(
            run(b"MZXQ", &[DecoderStep::Base32Decode]).final_output.0,
            b"fo"
        );
    }

    #[test]
    fn covers_text_steps_unicode_surrogates_and_html_entities() {
        let text = "café 🔥 <tag attr='1'>&\"ok\"";
        let round_trip = run(
            text.as_bytes(),
            &[
                DecoderStep::HtmlEncode,
                DecoderStep::HtmlDecode,
                DecoderStep::UnicodeEscape,
                DecoderStep::UnicodeUnescape,
            ],
        );
        assert!(round_trip.steps.iter().all(|s| s.error.is_none()));
        assert_eq!(round_trip.final_output.0, text.as_bytes());

        let esc = run("🔥".as_bytes(), &[DecoderStep::UnicodeEscape]);
        assert_eq!(esc.final_output.0, b"\\ud83d\\udd25");
        let braced = run(b"\\u{1f525}", &[DecoderStep::UnicodeUnescape]);
        assert_eq!(braced.final_output.0, "🔥".as_bytes());

        let html = run(
            b"&apos;&#60;&#x3E;&#x1F525;&amp;lt;",
            &[DecoderStep::HtmlDecode],
        );
        assert_eq!(html.final_output.0, "'<>🔥&lt;".as_bytes());

        assert_eq!(
            run(b"foobar", &[DecoderStep::Base32Encode]).final_output.0,
            b"MZXW6YTBOI======"
        );
        assert_eq!(
            run(b"48 65\n0x6c \\x6c\\x6f", &[DecoderStep::HexDecode])
                .final_output
                .0,
            b"Hello"
        );
    }

    #[test]
    fn hashes_produce_raw_digests() {
        let hex_of = |step: DecoderStep| {
            run(b"abc", &[step, DecoderStep::HexEncode])
                .final_output
                .into_text_lossy()
        };
        assert_eq!(hex_of(DecoderStep::Md5), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            hex_of(DecoderStep::Sha1),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex_of(DecoderStep::Sha256),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex_of(DecoderStep::Sha512),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        let hmac = run(
            b"The quick brown fox jumps over the lazy dog",
            &[
                DecoderStep::HmacSha256 {
                    secret: "key".to_string(),
                },
                DecoderStep::HexEncode,
            ],
        );
        assert_eq!(
            hmac.final_output.into_text_lossy(),
            "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"
        );
    }

    #[test]
    fn smart_decode_peels_url_then_base64() {
        let secret = b"session=admin; role=owner";
        let wrapped = run(secret, &[DecoderStep::Base64Encode, DecoderStep::UrlEncode]);
        let smart = smart_decode(&wrapped.final_output.0);
        assert_eq!(
            smart.detected,
            vec![DecoderStep::UrlDecode, DecoderStep::Base64Decode]
        );
        assert_eq!(smart.pipeline.final_output.0, secret);

        let gz = run(
            secret,
            &[DecoderStep::GzipCompress, DecoderStep::Base64Encode],
        );
        let smart = smart_decode(&gz.final_output.0);
        assert_eq!(
            smart.detected,
            vec![DecoderStep::Base64Decode, DecoderStep::GzipDecompress]
        );
        assert_eq!(smart.pipeline.final_output.0, secret);

        let plain = smart_decode(b"just some words");
        assert!(plain.detected.is_empty());
        assert_eq!(plain.pipeline.final_output.0, b"just some words");
    }

    #[test]
    fn enforces_pipeline_step_cap_output_cap_and_rejects_gzip_bomb()
    -> Result<(), Box<dyn std::error::Error>> {
        let too_many_steps = vec![DecoderStep::HexEncode; MAX_DECODER_STEPS + 1];
        let step_err = run(b"a", &too_many_steps);
        assert!(step_err.steps[0].error.is_some());

        let chain = vec![DecoderStep::HexEncode; 24];
        let oom_guard = run(b"aaaaaaaaaaaaaaaa", &chain);
        assert!(oom_guard.steps.iter().any(|s| s.error.is_some()));

        let mut enc = GzEncoder::new(Vec::new(), Compression::best());
        enc.write_all(&vec![b'A'; MAX_DECODER_OUTPUT_BYTES + 4096])?;
        let bomb = enc.finish()?;
        let bomb_res = run(&bomb, &[DecoderStep::GzipDecompress]);
        assert!(
            bomb_res.steps[0]
                .error
                .as_deref()
                .unwrap_or("")
                .contains("exceeded maximum")
        );
        Ok(())
    }

    #[test]
    fn jwt_inspector_hardens_bearer_objects_floats_signatures_jwk_and_nbf() -> Result<(), String> {
        let h = B64_URL.encode(r#"{"alg":"RS256","jwk":{"kty":"RSA","n":"abc","e":"AQAB"}}"#);
        let p = B64_URL.encode(r#"{"sub":"u1","exp":1000.5,"nbf":9999999999}"#);
        let sig = B64_URL.encode(b"valid-sig-bytes");
        let res = inspect_jwt(&format!("BeArEr   {h}.{p}.{sig}"))?;
        assert_eq!(res.expired, Some(true));
        assert!(res.findings.iter().any(|f| f.code == "JWT-EMBEDDED-JWK"));
        assert!(res.findings.iter().any(|f| f.code == "JWT-EXPIRED"));
        assert!(res.findings.iter().any(|f| f.code == "JWT-NOT-YET-VALID"));

        let arr_h = B64_URL.encode("[1,2,3]");
        assert!(inspect_jwt(&format!("{arr_h}.{p}.{sig}")).is_err());
        let num_p = B64_URL.encode("42");
        assert!(inspect_jwt(&format!("{h}.{num_p}.{sig}")).is_err());

        assert!(inspect_jwt(&format!("{h}.{p}.not!valid@sig")).is_err());
        Ok(())
    }

    fn failed(result: &DecoderPipelineResult) -> bool {
        result.steps.iter().any(|s| s.error.is_some())
    }

    #[test]
    fn octal_and_binary_round_trip_and_accept_common_spellings() {
        let octal = run(b"hi\n", &[DecoderStep::OctalEncode]);
        assert_eq!(octal.final_output.0, b"150 151 012");
        for written in ["150 151 012", "\\150\\151\\12", "0o150,0o151,0o12"] {
            let back = run(written.as_bytes(), &[DecoderStep::OctalDecode]);
            assert_eq!(back.final_output.0, b"hi\n", "{written}");
        }
        assert!(failed(&run(b"400", &[DecoderStep::OctalDecode])));
        let binary = run(b"hi", &[DecoderStep::BinaryEncode]);
        assert_eq!(binary.final_output.0, b"01101000 01101001");
        for written in ["01101000 01101001", "0110100001101001", "1101000\n1101001"] {
            let back = run(written.as_bytes(), &[DecoderStep::BinaryDecode]);
            assert_eq!(back.final_output.0, b"hi", "{written}");
        }
        assert!(failed(&run(b"0110", &[DecoderStep::BinaryDecode])));
        assert!(failed(&run(b"012 1", &[DecoderStep::BinaryDecode])));
    }

    #[test]
    fn brotli_compresses_and_decompresses_and_reads_a_reference_stream() {
        let text = b"brotli brotli brotli brotli brotli brotli brotli";
        let done = run(
            text,
            &[DecoderStep::BrotliCompress, DecoderStep::BrotliDecompress],
        );
        assert!(!failed(&done));
        assert!(done.steps[0].output.0.len() < text.len());
        assert_eq!(done.final_output.0, text);
        // RFC 7932's empty stream (one byte, 0x06) decodes to nothing; garbage fails.
        assert!(!failed(&run(&[0x06], &[DecoderStep::BrotliDecompress])));
        assert!(failed(&run(
            b"not brotli",
            &[DecoderStep::BrotliDecompress]
        )));
    }

    #[test]
    fn keyed_and_sha3_steps_run_in_the_pipeline() {
        let hmac = run(
            b"what do ya want for nothing?",
            &[
                DecoderStep::Hmac {
                    algorithm: HmacAlgorithm::Sha384,
                    secret: "Jefe".into(),
                },
                DecoderStep::HexEncode,
            ],
        );
        assert_eq!(
            hmac.final_output.0,
            b"af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649"
        );
        let sha3 = run(
            b"abc",
            &[
                DecoderStep::Sha3 {
                    bits: Sha3Bits::B256,
                },
                DecoderStep::HexEncode,
            ],
        );
        assert_eq!(
            sha3.final_output.0,
            b"3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
        let aes = |encrypt| DecoderStep::Aes {
            mode: AesMode::Cbc,
            encrypt,
            key_hex: "2b7e1516 28aed2a6 abf71588 09cf4f3c".into(),
            iv_hex: "000102030405060708090a0b0c0d0e0f".into(),
            padding: true,
        };
        let round = run(b"secret message", &[aes(true), aes(false)]);
        assert_eq!(round.final_output.0, b"secret message");
        let bad_key = run(
            b"x",
            &[DecoderStep::Aes {
                mode: AesMode::Ecb,
                encrypt: true,
                key_hex: "zz".into(),
                iv_hex: String::new(),
                padding: true,
            }],
        );
        assert!(failed(&bad_key));
    }
}
