//! Decoder & JWT pane. The Pipeline is a byte-preserving chain of transforms with smart decode;
//! the JWT Workbench is a token with its editable header and claims, its signature, and the
//! attack helpers that forge tokens from it.

mod forge;
mod jwt;
mod pipeline;

use std::fmt::Display;

use proxy::decoder::is_printable_text;
use proxy::decoder_crypto::{AesMode, HmacAlgorithm, Sha3Bits};
use proxy::{DecoderBytes, DecoderPipelineResult, DecoderStep, run_decoder_pipeline, smart_decode};
use weft::kit::Tone;
use weft::{Act, Builtin, Cx, El, Strings, col};

use crate::App;
use crate::panes::Pane;
use crate::panes::message::{Message, Part};

pub(crate) use jwt::set_jwt_input;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecoderTab {
    Pipeline,
    Jwt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteView {
    Text,
    Hex,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Open {
    StepOp(usize),
    AddStep,
    InputView,
    OutputView,
    JwtKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StepKind {
    UrlEncode,
    UrlDecode,
    HtmlEncode,
    HtmlDecode,
    Base64Encode,
    Base64Decode,
    Base64UrlEncode,
    Base64UrlDecode,
    Base32Encode,
    Base32Decode,
    HexEncode,
    HexDecode,
    AsciiHexEncode,
    AsciiHexDecode,
    OctalEncode,
    OctalDecode,
    BinaryEncode,
    BinaryDecode,
    GzipCompress,
    GzipDecompress,
    DeflateCompress,
    DeflateDecompress,
    BrotliCompress,
    BrotliDecompress,
    UnicodeEscape,
    UnicodeUnescape,
    Md5,
    Sha1,
    Sha256,
    Sha384,
    Sha512,
    Sha3(Sha3Bits),
    HmacSha256,
    Hmac(HmacAlgorithm),
    Aes(AesMode, bool),
    UrlEncodeAll,
    JsonEncode,
    JsonDecode,
}

const STEP_SPECS: &[(StepKind, &str)] = &[
    (StepKind::UrlEncode, "URL encode"),
    (StepKind::UrlDecode, "URL decode"),
    (StepKind::HtmlEncode, "HTML encode"),
    (StepKind::HtmlDecode, "HTML decode"),
    (StepKind::Base64Encode, "Base64 encode"),
    (StepKind::Base64Decode, "Base64 decode"),
    (StepKind::Base64UrlEncode, "Base64URL encode"),
    (StepKind::Base64UrlDecode, "Base64URL decode"),
    (StepKind::Base32Encode, "Base32 encode"),
    (StepKind::Base32Decode, "Base32 decode"),
    (StepKind::HexEncode, "Hex encode"),
    (StepKind::HexDecode, "Hex decode"),
    (StepKind::AsciiHexEncode, "ASCII hex encode (spaced)"),
    (StepKind::AsciiHexDecode, "ASCII hex decode"),
    (StepKind::OctalEncode, "Octal encode"),
    (StepKind::OctalDecode, "Octal decode"),
    (StepKind::BinaryEncode, "Binary encode"),
    (StepKind::BinaryDecode, "Binary decode"),
    (StepKind::GzipCompress, "Gzip compress"),
    (StepKind::GzipDecompress, "Gzip decompress"),
    (StepKind::DeflateCompress, "Deflate compress"),
    (StepKind::DeflateDecompress, "Deflate decompress"),
    (StepKind::BrotliCompress, "Brotli compress"),
    (StepKind::BrotliDecompress, "Brotli decompress"),
    (StepKind::UnicodeEscape, "Unicode escape"),
    (StepKind::UnicodeUnescape, "Unicode unescape"),
    (StepKind::Md5, "MD5"),
    (StepKind::Sha1, "SHA-1"),
    (StepKind::Sha256, "SHA-256"),
    (StepKind::Sha384, "SHA-384"),
    (StepKind::Sha512, "SHA-512"),
    (StepKind::Sha3(Sha3Bits::B224), "SHA3-224"),
    (StepKind::Sha3(Sha3Bits::B256), "SHA3-256"),
    (StepKind::Sha3(Sha3Bits::B384), "SHA3-384"),
    (StepKind::Sha3(Sha3Bits::B512), "SHA3-512"),
    (StepKind::Hmac(HmacAlgorithm::Sha1), "HMAC-SHA1"),
    (StepKind::HmacSha256, "HMAC-SHA256"),
    (StepKind::Hmac(HmacAlgorithm::Sha384), "HMAC-SHA384"),
    (StepKind::Hmac(HmacAlgorithm::Sha512), "HMAC-SHA512"),
    (StepKind::Aes(AesMode::Ecb, true), "AES-ECB encrypt"),
    (StepKind::Aes(AesMode::Ecb, false), "AES-ECB decrypt"),
    (StepKind::Aes(AesMode::Cbc, true), "AES-CBC encrypt"),
    (StepKind::Aes(AesMode::Cbc, false), "AES-CBC decrypt"),
    (StepKind::Aes(AesMode::Gcm, true), "AES-GCM encrypt"),
    (StepKind::Aes(AesMode::Gcm, false), "AES-GCM decrypt"),
    (StepKind::UrlEncodeAll, "URL encode, every character"),
    (StepKind::JsonEncode, "JSON string encode"),
    (StepKind::JsonDecode, "JSON string decode"),
];

/// What a step's fields hold, carried over when its operation changes.
#[derive(Debug, Default)]
struct StepFields {
    secret: String,
    key_hex: String,
    iv_hex: String,
    padding: bool,
}

impl StepFields {
    fn take(step: &mut DecoderStep) -> StepFields {
        match step {
            DecoderStep::HmacSha256 { secret } | DecoderStep::Hmac { secret, .. } => StepFields {
                secret: std::mem::take(secret),
                padding: true,
                ..StepFields::default()
            },
            DecoderStep::Aes {
                key_hex,
                iv_hex,
                padding,
                ..
            } => StepFields {
                key_hex: std::mem::take(key_hex),
                iv_hex: std::mem::take(iv_hex),
                padding: *padding,
                ..StepFields::default()
            },
            _ => StepFields {
                padding: true,
                ..StepFields::default()
            },
        }
    }
}

impl StepKind {
    fn of(step: &DecoderStep) -> StepKind {
        match step {
            DecoderStep::UrlEncode => Self::UrlEncode,
            DecoderStep::UrlEncodeAll => Self::UrlEncodeAll,
            DecoderStep::JsonEncode => Self::JsonEncode,
            DecoderStep::JsonDecode => Self::JsonDecode,
            DecoderStep::UrlDecode => Self::UrlDecode,
            DecoderStep::HtmlEncode => Self::HtmlEncode,
            DecoderStep::HtmlDecode => Self::HtmlDecode,
            DecoderStep::Base64Encode => Self::Base64Encode,
            DecoderStep::Base64Decode => Self::Base64Decode,
            DecoderStep::Base64UrlEncode => Self::Base64UrlEncode,
            DecoderStep::Base64UrlDecode => Self::Base64UrlDecode,
            DecoderStep::Base32Encode => Self::Base32Encode,
            DecoderStep::Base32Decode => Self::Base32Decode,
            DecoderStep::HexEncode => Self::HexEncode,
            DecoderStep::HexDecode => Self::HexDecode,
            DecoderStep::AsciiHexEncode => Self::AsciiHexEncode,
            DecoderStep::AsciiHexDecode => Self::AsciiHexDecode,
            DecoderStep::OctalEncode => Self::OctalEncode,
            DecoderStep::OctalDecode => Self::OctalDecode,
            DecoderStep::BinaryEncode => Self::BinaryEncode,
            DecoderStep::BinaryDecode => Self::BinaryDecode,
            DecoderStep::GzipCompress => Self::GzipCompress,
            DecoderStep::GzipDecompress => Self::GzipDecompress,
            DecoderStep::DeflateCompress => Self::DeflateCompress,
            DecoderStep::DeflateDecompress => Self::DeflateDecompress,
            DecoderStep::BrotliCompress => Self::BrotliCompress,
            DecoderStep::BrotliDecompress => Self::BrotliDecompress,
            DecoderStep::UnicodeEscape => Self::UnicodeEscape,
            DecoderStep::UnicodeUnescape => Self::UnicodeUnescape,
            DecoderStep::Md5 => Self::Md5,
            DecoderStep::Sha1 => Self::Sha1,
            DecoderStep::Sha256 => Self::Sha256,
            DecoderStep::Sha384 => Self::Sha384,
            DecoderStep::Sha512 => Self::Sha512,
            DecoderStep::Sha3 { bits } => Self::Sha3(*bits),
            DecoderStep::HmacSha256 { .. }
            | DecoderStep::Hmac {
                algorithm: HmacAlgorithm::Sha256,
                ..
            } => Self::HmacSha256,
            DecoderStep::Hmac { algorithm, .. } => Self::Hmac(*algorithm),
            DecoderStep::Aes { mode, encrypt, .. } => Self::Aes(*mode, *encrypt),
        }
    }

    fn index(self) -> usize {
        STEP_SPECS.iter().position(|(k, _)| *k == self).unwrap_or(0)
    }

    fn to_step(self, fields: StepFields) -> DecoderStep {
        match self {
            Self::UrlEncode => DecoderStep::UrlEncode,
            Self::UrlEncodeAll => DecoderStep::UrlEncodeAll,
            Self::JsonEncode => DecoderStep::JsonEncode,
            Self::JsonDecode => DecoderStep::JsonDecode,
            Self::UrlDecode => DecoderStep::UrlDecode,
            Self::HtmlEncode => DecoderStep::HtmlEncode,
            Self::HtmlDecode => DecoderStep::HtmlDecode,
            Self::Base64Encode => DecoderStep::Base64Encode,
            Self::Base64Decode => DecoderStep::Base64Decode,
            Self::Base64UrlEncode => DecoderStep::Base64UrlEncode,
            Self::Base64UrlDecode => DecoderStep::Base64UrlDecode,
            Self::Base32Encode => DecoderStep::Base32Encode,
            Self::Base32Decode => DecoderStep::Base32Decode,
            Self::HexEncode => DecoderStep::HexEncode,
            Self::HexDecode => DecoderStep::HexDecode,
            Self::AsciiHexEncode => DecoderStep::AsciiHexEncode,
            Self::AsciiHexDecode => DecoderStep::AsciiHexDecode,
            Self::OctalEncode => DecoderStep::OctalEncode,
            Self::OctalDecode => DecoderStep::OctalDecode,
            Self::BinaryEncode => DecoderStep::BinaryEncode,
            Self::BinaryDecode => DecoderStep::BinaryDecode,
            Self::GzipCompress => DecoderStep::GzipCompress,
            Self::GzipDecompress => DecoderStep::GzipDecompress,
            Self::DeflateCompress => DecoderStep::DeflateCompress,
            Self::DeflateDecompress => DecoderStep::DeflateDecompress,
            Self::BrotliCompress => DecoderStep::BrotliCompress,
            Self::BrotliDecompress => DecoderStep::BrotliDecompress,
            Self::UnicodeEscape => DecoderStep::UnicodeEscape,
            Self::UnicodeUnescape => DecoderStep::UnicodeUnescape,
            Self::Md5 => DecoderStep::Md5,
            Self::Sha1 => DecoderStep::Sha1,
            Self::Sha256 => DecoderStep::Sha256,
            Self::Sha384 => DecoderStep::Sha384,
            Self::Sha512 => DecoderStep::Sha512,
            Self::Sha3(bits) => DecoderStep::Sha3 { bits },
            Self::HmacSha256 => DecoderStep::HmacSha256 {
                secret: fields.secret,
            },
            Self::Hmac(algorithm) => DecoderStep::Hmac {
                algorithm,
                secret: fields.secret,
            },
            Self::Aes(mode, encrypt) => DecoderStep::Aes {
                mode,
                encrypt,
                key_hex: fields.key_hex,
                iv_hex: fields.iv_hex,
                padding: fields.padding,
            },
        }
    }
}

pub struct State {
    tab: DecoderTab,
    open: Option<Open>,
    // Pipeline
    input: String,
    input_view: ByteView,
    steps: Vec<DecoderStep>,
    output_view: Option<ByteView>,
    pipeline_error: Option<HexError>,
    pipeline_result: DecoderPipelineResult,
    /// The step whose whole output is open under it, if one is.
    expanded: Option<usize>,
    /// The input and output row over the steps.
    rows_split: ui::SplitState,
    /// The input beside the output.
    io_split: ui::SplitState,
    // JWT Workbench
    jwt: jwt::Workbench,
    forge: forge::Forge,
}

impl Default for State {
    fn default() -> Self {
        let pipeline_result = run_decoder_pipeline(b"", &[]);
        Self {
            tab: DecoderTab::Pipeline,
            open: None,
            input: String::new(),
            input_view: ByteView::Text,
            steps: Vec::new(),
            output_view: None,
            pipeline_error: None,
            pipeline_result,
            expanded: None,
            rows_split: ui::SplitState::default(),
            io_split: ui::SplitState::default(),
            jwt: jwt::Workbench::default(),
            forge: forge::Forge::default(),
        }
    }
}

impl State {
    fn input_bytes(&self) -> Result<Vec<u8>, HexError> {
        match self.input_view {
            ByteView::Text => Ok(self.input.as_bytes().to_vec()),
            ByteView::Hex => parse_hex_bytes(&self.input),
        }
    }

    fn recompute_pipeline(&mut self) {
        match self.input_bytes() {
            Ok(bytes) => {
                self.pipeline_error = None;
                self.pipeline_result = run_decoder_pipeline(&bytes, &self.steps);
            }
            Err(err) => {
                self.pipeline_error = Some(err);
                self.pipeline_result = DecoderPipelineResult {
                    final_output: DecoderBytes::default(),
                    steps: Vec::new(),
                };
            }
        }
        self.expanded = self.expanded.filter(|&i| i < self.steps.len());
    }

    /// The first step that failed (the input's size limit counts as step 0) and why.
    fn failed_step(&self) -> Option<(usize, &str)> {
        self.pipeline_result
            .steps
            .iter()
            .find_map(|st| Some((st.step_index, st.error.as_deref()?)))
    }

    /// What the chain put out: nothing when a step failed, never the value before the failure.
    fn output(&self) -> &[u8] {
        if self.failed_step().is_some() {
            &[]
        } else {
            &self.pipeline_result.final_output.0
        }
    }

    fn effective_output_view(&self) -> ByteView {
        self.output_view.unwrap_or_else(|| {
            if is_printable_text(self.output()) {
                ByteView::Text
            } else {
                ByteView::Hex
            }
        })
    }
}

/// Runs when the pane becomes active: the first time, read the workspace's JWT keys.
pub fn opened(app: &mut App, _act: &mut Act) {
    jwt::opened(app);
}

// ---- Pure helpers -------------------------------------------------------------------------

pub fn format_hex_spaced(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(3));
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        let hi = HEX_DIGITS[usize::from(b >> 4)];
        let lo = HEX_DIGITS[usize::from(b & 0x0f)];
        out.push(char::from(hi));
        out.push(char::from(lo));
    }
    out
}

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Why a hex input does not stand for bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HexError {
    Token(String),
    Odd,
    Digits,
    Byte(std::num::ParseIntError),
}

impl HexError {
    fn say(&self, format: impl Fn(&str, &[(&str, &dyn Display)]) -> String) -> String {
        match self {
            Self::Token(token) => format("decoder.hex.token", &[("token", token)]),
            Self::Odd => format("decoder.hex.odd", &[]),
            Self::Digits => format("decoder.hex.digits", &[]),
            Self::Byte(e) => format("decoder.hex.byte", &[("error", e)]),
        }
    }
}

fn toast_hex_error(app: &mut App, why: &HexError) {
    let words = why.say(|key, args| app.format(key, args));
    app.toast(Tone::Danger, words);
}

pub fn parse_hex_bytes(text: &str) -> Result<Vec<u8>, HexError> {
    let mut nibbles = String::with_capacity(text.len());
    for token in text.split(|c: char| c.is_whitespace() || c == ':' || c == ',') {
        let token = token
            .strip_prefix("0x")
            .or_else(|| token.strip_prefix("0X"))
            .or_else(|| token.strip_prefix("\\x"))
            .unwrap_or(token);
        if token.is_empty() {
            continue;
        }
        if !token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(HexError::Token(token.to_string()));
        }
        nibbles.push_str(token);
    }
    if !nibbles.len().is_multiple_of(2) {
        return Err(HexError::Odd);
    }
    let mut out = Vec::with_capacity(nibbles.len() / 2);
    let raw = nibbles.as_bytes();
    for pair in raw.as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair).map_err(|_| HexError::Digits)?;
        let byte = u8::from_str_radix(s, 16).map_err(HexError::Byte)?;
        out.push(byte);
    }
    Ok(out)
}

/// How much of the pipeline's output is drawn; Copy and "Use as input" take all of it.
const MAX_OUTPUT_PREVIEW_BYTES: usize = 64 * 1024;

/// At most the first `max` bytes of `bytes` as `view` shows them (text ends on a whole
/// character), and how many bytes that is.
pub fn preview_text(bytes: &[u8], view: ByteView, max: usize) -> (String, usize) {
    let mut head = &bytes[..bytes.len().min(max)];
    if head.len() < bytes.len()
        && view == ByteView::Text
        && let Err(e) = std::str::from_utf8(head)
        && e.error_len().is_none()
    {
        head = &head[..e.valid_up_to()];
    }
    (render_bytes(head, view), head.len())
}

/// The input's size in bytes: in the hex view, the bytes the digits stand for, not the digits.
fn input_size_label(words: &Strings, d: &State) -> String {
    let len = match d.input_view {
        ByteView::Text => Ok(d.input.len()),
        ByteView::Hex => parse_hex_bytes(&d.input).map(|b| b.len()),
    };
    match len {
        Ok(n) => format!("{n} B"),
        Err(_) => words.get("decoder.invalid_hex").to_string(),
    }
}

pub fn render_bytes(bytes: &[u8], view: ByteView) -> String {
    match view {
        ByteView::Text => String::from_utf8_lossy(bytes).into_owned(),
        ByteView::Hex => format_hex_spaced(bytes),
    }
}

// ---- Actions ------------------------------------------------------------------------------

pub(crate) fn set_input(app: &mut App, value: &str) {
    app.decoder.input = value.to_string();
    app.decoder.recompute_pipeline();
}

fn switch_input_view(app: &mut App, next: ByteView) {
    let d = &mut app.decoder;
    d.open = None;
    if d.input_view == next {
        return;
    }
    match next {
        ByteView::Hex => {
            d.input = format_hex_spaced(d.input.as_bytes());
            d.input_view = ByteView::Hex;
            d.recompute_pipeline();
        }
        ByteView::Text => match parse_hex_bytes(&d.input) {
            Ok(bytes) if is_printable_text(&bytes) => {
                d.input = String::from_utf8_lossy(&bytes).into_owned();
                d.input_view = ByteView::Text;
                d.recompute_pipeline();
            }
            Ok(_) => {
                app.toast(Tone::Warning, app.text("decoder.stays_hex"));
            }
            Err(err) => toast_hex_error(app, &err),
        },
    }
}

/// A new step at the chain's end running `STEP_SPECS[op]`.
fn add_step(app: &mut App, op: usize) {
    let Some(&(kind, _)) = STEP_SPECS.get(op) else {
        return;
    };
    let d = &mut app.decoder;
    d.steps.push(kind.to_step(StepFields {
        padding: true,
        ..StepFields::default()
    }));
    d.open = None;
    d.output_view = None;
    d.recompute_pipeline();
}

/// [`add_step`], with the new step brought into view.
fn add_step_shown(app: &mut App, act: &mut Act, op: usize) {
    add_step(app, op);
    if let Some(last) = app.decoder.steps.len().checked_sub(1) {
        act.scroll_into_view(format!("decoder-step-block-{last}"));
    }
}

fn remove_step(app: &mut App, index: usize) {
    let d = &mut app.decoder;
    if index < d.steps.len() {
        d.steps.remove(index);
        d.open = None;
        d.expanded = None;
        d.recompute_pipeline();
    }
}

/// Move step `index` one place earlier (`up`) or later in the chain.
fn move_step(d: &mut State, index: usize, up: bool) {
    let to = if up {
        index.checked_sub(1)
    } else {
        Some(index + 1).filter(|&to| to < d.steps.len())
    };
    if let Some(to) = to
        && index < d.steps.len()
    {
        d.steps.swap(index, to);
        d.expanded = None;
        d.recompute_pipeline();
    }
}

/// Step `index` runs the operation `STEP_SPECS[op]`; an HMAC step keeps its secret and an
/// AES step its key, IV and padding.
fn set_step_op(d: &mut State, index: usize, op: usize) {
    let Some(&(kind, _)) = STEP_SPECS.get(op) else {
        return;
    };
    d.open = None;
    if let Some(step) = d.steps.get_mut(index) {
        let fields = StepFields::take(step);
        *step = kind.to_step(fields);
        d.output_view = None;
        d.recompute_pipeline();
    }
}

/// Which field of a step an edit is for.
#[derive(Debug, Clone, Copy)]
enum Field {
    Secret,
    Key,
    Iv,
}

fn set_step_field(d: &mut State, index: usize, field: Field, value: String) {
    let slot = match (d.steps.get_mut(index), field) {
        (
            Some(DecoderStep::HmacSha256 { secret } | DecoderStep::Hmac { secret, .. }),
            Field::Secret,
        ) => secret,
        (Some(DecoderStep::Aes { key_hex, .. }), Field::Key) => key_hex,
        (Some(DecoderStep::Aes { iv_hex, .. }), Field::Iv) => iv_hex,
        _ => return,
    };
    *slot = value;
    d.recompute_pipeline();
}

fn toggle_step_padding(d: &mut State, index: usize) {
    if let Some(DecoderStep::Aes { padding, .. }) = d.steps.get_mut(index) {
        *padding = !*padding;
        d.recompute_pipeline();
    }
}

/// Open step `index`'s whole output under it, or close it.
fn toggle_expanded(d: &mut State, index: usize) {
    d.expanded = if d.expanded == Some(index) {
        None
    } else {
        Some(index)
    };
}

fn clear_steps(app: &mut App) {
    let d = &mut app.decoder;
    d.steps.clear();
    d.output_view = None;
    d.expanded = None;
    d.recompute_pipeline();
}

fn run_smart_decode(app: &mut App) {
    let bytes = match app.decoder.input_bytes() {
        Ok(b) => b,
        Err(err) => {
            toast_hex_error(app, &err);
            return;
        }
    };
    let res = smart_decode(&bytes);
    let found = res.detected.len();
    if found == 0 {
        // The chain the user built stays.
        app.toast(Tone::Neutral, app.text("decoder.smart_none"));
        return;
    }
    let d = &mut app.decoder;
    d.steps = res.detected;
    d.pipeline_result = res.pipeline;
    d.pipeline_error = None;
    d.output_view = None;
    d.expanded = None;
    let words = app.plural("decoder.smart_peeled", found as f64, &[("n", &found)]);
    app.toast(Tone::Success, words);
}

fn use_bytes_as_input(app: &mut App, bytes: Vec<u8>) {
    let d = &mut app.decoder;
    if is_printable_text(&bytes) {
        d.input = String::from_utf8_lossy(&bytes).into_owned();
        d.input_view = ByteView::Text;
    } else {
        d.input = format_hex_spaced(&bytes);
        d.input_view = ByteView::Hex;
    }
    d.steps.clear();
    d.output_view = None;
    d.expanded = None;
    d.recompute_pipeline();
}

// ---- View ---------------------------------------------------------------------------------

/// What a check found, said at its place: a title in `tone`'s ink over one sentence.
fn verdict(t: &weft::Theme, key: &str, tone: Tone, title: &str, words: String) -> El<App> {
    col()
        .key(key)
        .w_full()
        .gap(ui::space::XXS)
        .role(weft::Role::Alert)
        .child(ui::text::body_strong(t, title).color(ui::tool::tone_ink(t, tone)))
        .child(
            ui::text::body(t, words)
                .color(t.colors.text_muted)
                .w_full()
                .wrap(true)
                .break_words(true),
        )
}

fn muted_label(t: &weft::Theme, words: impl Into<String>) -> El<App> {
    ui::text::label(t, words)
        .color(t.colors.text_muted)
        .shrink(0.0)
}

fn opener(which: Open) -> impl Fn(&mut App, bool) + 'static {
    move |s: &mut App, open: bool| s.decoder.open = open.then_some(which)
}

/// The island header's tools: Clear steps and Smart decode, on the Pipeline.
pub fn header_tools(app: &App, cx: &Cx) -> ui::HeaderTools<App> {
    let d = &app.decoder;
    let tools = ui::header_tools("decoder-toolbar");
    if d.tab != DecoderTab::Pipeline {
        return tools;
    }
    tools
        .tool(
            "decoder-clear-steps",
            cx.text("decoder.clear_steps"),
            Builtin::Trash,
            d.steps.is_empty(),
            |s: &mut App, _| clear_steps(s),
        )
        .primary(
            "decoder-smart",
            cx.text("decoder.smart_decode"),
            None,
            d.input.is_empty(),
            |s: &mut App, _| run_smart_decode(s),
        )
}

/// Load one part of `msg` into this tool and show it (`panes::message::send`): the part's text
/// becomes the Pipeline's input, run through the chain already set up.
pub fn receive(app: &mut App, act: &mut Act, msg: &Message, part: Part) {
    let text = match part {
        Part::Request => msg.request.clone(),
        Part::Response => msg.response.clone().unwrap_or_default(),
    };
    let d = &mut app.decoder;
    d.tab = DecoderTab::Pipeline;
    d.open = None;
    d.input = text;
    d.input_view = ByteView::Text;
    d.output_view = None;
    d.recompute_pipeline();
    app.open_pane(act, Pane::Decoder);
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let size = app.pane_size(cx, Pane::Decoder);
    let pane = col().key("decoder-pane").w_full().h_full();
    match app.decoder.tab {
        DecoderTab::Pipeline => pane.child(pipeline::view(app, size, cx)),
        DecoderTab::Jwt => pane.child(jwt::view(app, size, cx)),
    }
}

/// The header's sub-tabs (`panes::subtabs`).
pub fn subtabs(app: &App) -> Vec<ui::SubTab> {
    super::sections(
        "decoder-tab",
        ["Pipeline", "JWT Workbench"],
        usize::from(app.decoder.tab == DecoderTab::Jwt),
    )
}

/// The header's sub-tab at `index` was chosen.
pub fn select_section(app: &mut App, index: usize) {
    app.decoder.tab = if index == 1 {
        DecoderTab::Jwt
    } else {
        DecoderTab::Pipeline
    };
    app.decoder.open = None;
}

/// The text the shown section edits, for find and replace: the Pipeline's input, or the JWT
/// Workbench's token (`jwt` true).
pub(crate) fn find_input(app: &App) -> (&str, bool) {
    let d = &app.decoder;
    match d.tab {
        DecoderTab::Pipeline => (&d.input, false),
        DecoderTab::Jwt => (&d.jwt.input, true),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn pipeline_transforms_chain_and_round_trip() {
        let input = b"hello world & <test>";
        let encoded = run_decoder_pipeline(
            input,
            &[
                DecoderStep::HtmlEncode,
                DecoderStep::UrlEncode,
                DecoderStep::Base64Encode,
            ],
        );
        assert_eq!(encoded.steps.len(), 3);
        assert!(encoded.steps.iter().all(|s| s.error.is_none()));

        let decoded = run_decoder_pipeline(
            &encoded.final_output.0,
            &[
                DecoderStep::Base64Decode,
                DecoderStep::UrlDecode,
                DecoderStep::HtmlDecode,
            ],
        );
        assert_eq!(decoded.final_output.0, input);
    }

    #[test]
    fn pipeline_gzip_and_hash_steps_work() {
        let compressed = run_decoder_pipeline(
            b"repeatable data data data",
            &[DecoderStep::GzipCompress, DecoderStep::GzipDecompress],
        );
        assert_eq!(compressed.final_output.0, b"repeatable data data data");

        let sha = run_decoder_pipeline(b"abc", &[DecoderStep::Sha256, DecoderStep::HexEncode]);
        assert_eq!(
            String::from_utf8(sha.final_output.0).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn smart_decode_peels_nested_layers() {
        let encoded = run_decoder_pipeline(
            b"secret-payload-value",
            &[DecoderStep::Base64Encode, DecoderStep::UrlEncode],
        );
        let smart = smart_decode(&encoded.final_output.0);
        assert!(!smart.detected.is_empty());
        assert_eq!(smart.pipeline.final_output.0, b"secret-payload-value");
    }

    #[test]
    fn previews_cut_on_a_whole_character_and_say_how_much() {
        let text = "é".repeat(3); // 6 bytes
        let (shown, len) = preview_text(text.as_bytes(), ByteView::Text, 5);
        assert_eq!((shown.as_str(), len), ("éé", 4));
        let (shown, len) = preview_text(text.as_bytes(), ByteView::Hex, 2);
        assert_eq!((shown.as_str(), len), ("c3 a9", 2));
        let (shown, len) = preview_text(b"ab", ByteView::Text, 5);
        assert_eq!((shown.as_str(), len), ("ab", 2));
        // Bytes that are not UTF-8 at the cut are shown, not dropped.
        let (_, len) = preview_text(&[0xff, 0xfe, 0xfd], ByteView::Text, 2);
        assert_eq!(len, 2);
    }

    #[test]
    fn hex_input_size_counts_bytes_not_digits() {
        let words = crate::i18n::catalogs().unwrap().strings_for::<&str>(&[]);
        let input_size_label = |d: &State| super::input_size_label(&words, d);
        let mut d = State {
            input: "48 65 6c".to_string(),
            input_view: ByteView::Hex,
            ..State::default()
        };
        assert_eq!(input_size_label(&d), "3 B");
        d.input = "4".to_string();
        assert_eq!(input_size_label(&d), "invalid hex");
        d.input_view = ByteView::Text;
        d.input = "é".to_string();
        assert_eq!(input_size_label(&d), "2 B");
    }

    #[test]
    fn transforms_on_empty_invalid_unpadded_and_binary_input() {
        let one = |input: &[u8], step: DecoderStep| run_decoder_pipeline(input, &[step]);
        // Empty input passes through every step without error, except the decompressors, for
        // which empty input is no stream and must say so.
        for (kind, _) in STEP_SPECS {
            let iv = if matches!(kind, StepKind::Aes(AesMode::Gcm, _)) {
                "00".repeat(12)
            } else {
                "00".repeat(16)
            };
            let fields = StepFields {
                secret: "k".into(),
                key_hex: "00".repeat(16),
                iv_hex: iv,
                padding: true,
            };
            let res = one(b"", kind.to_step(fields));
            // Decrypting nothing has no padding block (ECB, CBC) or tag (GCM) to check.
            let decompress = matches!(
                kind,
                StepKind::GzipDecompress
                    | StepKind::DeflateDecompress
                    | StepKind::BrotliDecompress
                    | StepKind::Aes(_, false)
            );
            assert_eq!(
                res.steps[0].error.is_some(),
                decompress,
                "{kind:?} on empty input"
            );
        }
        // Base64 with and without padding, standard and URL alphabets.
        assert_eq!(
            one(b"aGk=", DecoderStep::Base64Decode).final_output.0,
            b"hi"
        );
        assert_eq!(one(b"aGk", DecoderStep::Base64Decode).final_output.0, b"hi");
        assert_eq!(
            one(b"-_8", DecoderStep::Base64UrlDecode).final_output.0,
            [0xfb, 0xff]
        );
        assert_eq!(
            one(b"-_8=", DecoderStep::Base64UrlDecode).final_output.0,
            [0xfb, 0xff]
        );
        assert!(
            one(b"not base64 !!", DecoderStep::Base64Decode).steps[0]
                .error
                .is_some()
        );
        // Non-UTF-8 bytes survive the text escapes both ways.
        let raw = [0xffu8, b'<', 0x00, 0xc3];
        let back = run_decoder_pipeline(
            &raw,
            &[
                DecoderStep::UnicodeEscape,
                DecoderStep::UnicodeUnescape,
                DecoderStep::UrlEncode,
                DecoderStep::UrlDecode,
            ],
        );
        assert_eq!(back.final_output.0, raw);
        // Malformed escapes pass through unchanged instead of failing.
        for (input, step) in [
            (&b"%zz%4"[..], DecoderStep::UrlDecode),
            (b"&#xFFFFFF; &bogus;", DecoderStep::HtmlDecode),
            (b"\\uD800 \\u{110000} \\x", DecoderStep::UnicodeUnescape),
        ] {
            assert_eq!(one(input, step).final_output.0, input);
        }
        assert!(
            one(b"\x1f\x8b junk", DecoderStep::GzipDecompress).steps[0]
                .error
                .is_some()
        );
    }

    #[test]
    fn hex_parsing_and_formatting_round_trip() {
        let raw = b"Hi\x00\xff";
        let hex = format_hex_spaced(raw);
        assert_eq!(hex, "48 69 00 ff");
        assert_eq!(parse_hex_bytes(&hex).unwrap(), raw);
        assert!(parse_hex_bytes("48 6").is_err());
        assert!(parse_hex_bytes("zz").is_err());
    }

    #[test]
    fn a_received_response_becomes_the_input_and_runs_through_the_chain() {
        let ws = tempfile::tempdir().unwrap();
        let mut app = App::new(ws.path(), true);
        let mut act = Act::default();
        app.decoder.tab = DecoderTab::Jwt;
        app.decoder.steps = vec![DecoderStep::Base64Decode];
        let msg = Message {
            request: "GET / HTTP/1.1\n\n".to_string(),
            response: Some("aGk=".to_string()),
            ..Message::default()
        };
        receive(&mut app, &mut act, &msg, Part::Response);
        assert_eq!(app.decoder.tab, DecoderTab::Pipeline);
        assert_eq!(app.shell.tabs[app.shell.active].focus, Pane::Decoder.into());
        assert_eq!(app.decoder.input, "aGk=");
        assert_eq!(app.decoder.pipeline_result.final_output.0, b"hi");

        receive(&mut app, &mut act, &msg, Part::Request);
        assert_eq!(app.decoder.input, "GET / HTTP/1.1\n\n");
    }

    #[test]
    fn steps_reorder_and_change_operation_keeping_an_hmac_secret() {
        let mut d = State {
            input: "a b".to_string(),
            steps: vec![DecoderStep::UrlEncode, DecoderStep::Base64Encode],
            ..State::default()
        };
        d.recompute_pipeline();
        let encoded = d.pipeline_result.final_output.0.clone();
        move_step(&mut d, 1, true);
        assert_eq!(
            d.steps,
            vec![DecoderStep::Base64Encode, DecoderStep::UrlEncode]
        );
        assert_ne!(d.pipeline_result.final_output.0, encoded);
        // The ends do not move past themselves.
        move_step(&mut d, 0, true);
        move_step(&mut d, 1, false);
        assert_eq!(d.steps[0], DecoderStep::Base64Encode);

        let hmac = StepKind::HmacSha256.index();
        set_step_op(&mut d, 0, hmac);
        set_step_field(&mut d, 0, Field::Secret, "k".to_string());
        set_step_op(&mut d, 0, hmac);
        assert_eq!(
            d.steps[0],
            DecoderStep::HmacSha256 {
                secret: "k".to_string()
            }
        );
        assert_eq!(StepKind::of(&d.steps[1]), StepKind::UrlEncode);
        // HMAC-SHA512 keeps the secret; AES keeps its key, IV and padding across modes.
        set_step_op(&mut d, 0, StepKind::Hmac(HmacAlgorithm::Sha512).index());
        assert_eq!(
            d.steps[0],
            DecoderStep::Hmac {
                algorithm: HmacAlgorithm::Sha512,
                secret: "k".to_string()
            }
        );
        set_step_op(&mut d, 0, StepKind::Aes(AesMode::Cbc, true).index());
        set_step_field(
            &mut d,
            0,
            Field::Key,
            "2b7e151628aed2a6abf7158809cf4f3c".into(),
        );
        set_step_field(
            &mut d,
            0,
            Field::Iv,
            "000102030405060708090a0b0c0d0e0f".into(),
        );
        toggle_step_padding(&mut d, 0);
        set_step_op(&mut d, 0, StepKind::Aes(AesMode::Cbc, false).index());
        assert_eq!(
            d.steps[0],
            DecoderStep::Aes {
                mode: AesMode::Cbc,
                encrypt: false,
                key_hex: "2b7e151628aed2a6abf7158809cf4f3c".into(),
                iv_hex: "000102030405060708090a0b0c0d0e0f".into(),
                padding: false,
            }
        );
    }
}
