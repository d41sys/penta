//! Decoder & JWT pane: byte-preserving transform pipeline with smart decode, plus live JWT
//! inspection, claim/secret forging, and active JWT variant attack execution.

use std::collections::HashSet;

use penta_proxy::active::AuditRequest;
use penta_proxy::decoder::is_printable_text;
use penta_proxy::decoder_crypto::{
    AesMode, HmacAlgorithm, JwtKey, JwtVerification, Sha3Bits, jwt_sign, jwt_verify, load_jwt_keys,
    save_jwt_keys,
};
use penta_proxy::intruder::{AttackContext, AttackControl};
use penta_proxy::jwt_attack::{
    JwtAttackReport, JwtForgeOptions, JwtForgeResult, JwtProbeSummary, JwtVariant,
    forge_jwt_variants, run_jwt_attack,
};
use penta_proxy::{
    DecoderBytes, DecoderPipelineResult, DecoderStep, JwtInspectionResult, inspect_jwt,
    run_decoder_pipeline, smart_decode,
};
use serde_json::{Map, Value};
use weft::kit::{Banner, MenuOption, Tone};
use weft::{Act, Align, Builtin, Cx, El, col, el, row};

use crate::App;
use crate::http_text::parse_request;
use crate::panes::Pane;
use crate::panes::message::{Message, Part};
use crate::ui::{self, FadeScroll, Item, Kind, Size, Tokens, form, space};

const SAMPLE_JWT: &str =
    "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJ1c2VyLTEwMSIsInJvbGUiOiJhdWRpdG9yIn0.";
const DEFAULT_INPUT: &str = r#"{"role":"auditor","scope":"lab"}"#;
const MAX_ATTACK_VARIANTS: usize = 64;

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
    // Pipeline state
    input: String,
    input_view: ByteView,
    steps: Vec<DecoderStep>,
    output_view: Option<ByteView>,
    pipeline_error: Option<String>,
    pipeline_result: DecoderPipelineResult,
    // JWT Workbench state
    jwt_input: String,
    jwt_result: Result<JwtInspectionResult, String>,
    claim_overrides: String,
    public_key_pem: String,
    extra_secrets: String,
    callback_url: String,
    resign_secret: String,
    resigned_token: Option<String>,
    forged: Option<JwtForgeResult>,
    forge_error: Option<String>,
    excluded_variants: HashSet<String>,
    attack_origin: String,
    attack_raw: String,
    attack_busy: bool,
    attack_report: Option<JwtAttackReport>,
    // Sign and verify, with the workspace's key list
    keys: Keys,
    sign_header: String,
    sign_payload: String,
    /// The key signing and verifying use: one of `keys`, else `pasted_key`.
    key_choice: Option<usize>,
    pasted_key: String,
    new_key_name: String,
    new_key_material: String,
    /// A changed key list is being written; the list takes no other change until it is.
    keys_saving: bool,
    signed: Option<Result<String, String>>,
    verified: Option<Result<JwtVerification, String>>,
}

/// The workspace's JWT key list (`.penta-vault-jwt-keys.json`, through `WorkspaceRoot`).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Keys {
    Idle,
    Loading,
    Loaded(Vec<JwtKey>),
    Failed(String),
}

impl Keys {
    fn list(&self) -> &[JwtKey] {
        match self {
            Keys::Loaded(keys) => keys,
            _ => &[],
        }
    }
}

impl Default for State {
    fn default() -> Self {
        let input = DEFAULT_INPUT.to_string();
        let steps = vec![DecoderStep::Base64Encode];
        let pipeline_result = run_decoder_pipeline(input.as_bytes(), &steps);
        let jwt_input = SAMPLE_JWT.to_string();
        let jwt_result = inspect_jwt(&jwt_input);
        Self {
            tab: DecoderTab::Pipeline,
            open: None,
            input,
            input_view: ByteView::Text,
            steps,
            output_view: None,
            pipeline_error: None,
            pipeline_result,
            jwt_input,
            jwt_result,
            claim_overrides: String::new(),
            public_key_pem: String::new(),
            extra_secrets: String::new(),
            callback_url: String::new(),
            resign_secret: String::new(),
            resigned_token: None,
            forged: None,
            forge_error: None,
            excluded_variants: HashSet::new(),
            attack_origin: String::new(),
            attack_raw: String::new(),
            attack_busy: false,
            attack_report: None,
            keys: Keys::Idle,
            sign_header: r#"{"alg":"HS256","typ":"JWT"}"#.to_string(),
            sign_payload: r#"{"sub":"user-101","role":"auditor"}"#.to_string(),
            key_choice: None,
            pasted_key: String::new(),
            new_key_name: String::new(),
            new_key_material: String::new(),
            keys_saving: false,
            signed: None,
            verified: None,
        }
    }
}

impl State {
    fn input_bytes(&self) -> Result<Vec<u8>, String> {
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
    }

    fn recompute_jwt(&mut self) {
        self.jwt_result = inspect_jwt(&self.jwt_input);
        self.verified = None;
    }

    /// The key material signing and verifying use.
    fn chosen_key(&self) -> &str {
        self.key_choice
            .and_then(|i| self.keys.list().get(i))
            .map_or(self.pasted_key.as_str(), |k| k.material.as_str())
    }

    fn effective_output_view(&self) -> ByteView {
        self.output_view.unwrap_or_else(|| {
            if is_printable_text(&self.pipeline_result.final_output.0) {
                ByteView::Text
            } else {
                ByteView::Hex
            }
        })
    }

    fn chosen_variants(&self) -> Vec<JwtVariant> {
        self.forged
            .as_ref()
            .map(|f| {
                f.variants
                    .iter()
                    .filter(|v| !self.excluded_variants.contains(&v.id))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// Runs when the pane becomes active: the first time, read the workspace's JWT keys.
pub fn opened(app: &mut App, _act: &mut Act) {
    if app.decoder.keys == Keys::Idle {
        load_keys(app);
    }
}

fn workspace_dir(app: &App) -> Option<std::path::PathBuf> {
    app.host.as_ref().map(|h| h.workspace_dir.clone())
}

fn load_keys(app: &mut App) {
    let Some(dir) = workspace_dir(app) else {
        return;
    };
    app.decoder.keys = Keys::Loading;
    let read = async move {
        tokio::task::spawn_blocking(move || {
            let root = penta_policy::WorkspaceRoot::open(&dir).map_err(|e| e.to_string())?;
            load_jwt_keys(&root)
        })
        .await
    };
    app.spawn(read, |app, _, result| {
        app.decoder.keys = match result.map_err(|e| e.to_string()).and_then(|r| r) {
            Ok(keys) => Keys::Loaded(keys),
            Err(e) => Keys::Failed(e),
        };
    });
}

/// Write `keys` as the workspace's key list, then show it.
/// Write `keys`; once written they are the list and `choose` moves the chosen key to match.
fn store_keys(
    app: &mut App,
    keys: Vec<JwtKey>,
    choose: impl FnOnce(Option<usize>) -> Option<usize> + Send + 'static,
) {
    let Some(dir) = workspace_dir(app) else {
        return;
    };
    app.decoder.keys_saving = true;
    let shown = keys.clone();
    let write = async move {
        tokio::task::spawn_blocking(move || {
            let root = penta_policy::WorkspaceRoot::open(&dir).map_err(|e| e.to_string())?;
            save_jwt_keys(&root, &keys)
        })
        .await
    };
    app.spawn(write, move |app, _, result| {
        app.decoder.keys_saving = false;
        match result.map_err(|e| e.to_string()).and_then(|r| r) {
            Ok(()) => {
                let d = &mut app.decoder;
                d.key_choice = choose(d.key_choice).filter(|&i| i < shown.len());
                d.keys = Keys::Loaded(shown);
            }
            Err(e) => app.toast(Tone::Danger, e),
        }
    });
}

impl State {
    /// The key list a change starts from: only a loaded list with no save running, so a list
    /// still loading (or that failed to) is never written over.
    fn editable_keys(&self) -> Option<Vec<JwtKey>> {
        match &self.keys {
            Keys::Loaded(keys) if !self.keys_saving => Some(keys.clone()),
            _ => None,
        }
    }

    /// The list with the New key fields' key added (one of the same name replaced), and its
    /// index; the fields are emptied. `None` when the list cannot change or the fields are empty.
    fn with_new_key(&mut self) -> Option<(Vec<JwtKey>, usize)> {
        let name = self.new_key_name.trim().to_string();
        let material = self.new_key_material.trim().to_string();
        if name.is_empty() || material.is_empty() {
            return None;
        }
        let mut keys = self.editable_keys()?;
        keys.retain(|k| k.name != name);
        keys.push(JwtKey { name, material });
        self.new_key_name.clear();
        self.new_key_material.clear();
        let at = keys.len() - 1;
        Some((keys, at))
    }
}

/// Where the chosen key is once the key at `removed` is gone.
fn choice_after_removal(choice: Option<usize>, removed: usize) -> Option<usize> {
    match choice {
        Some(i) if i == removed => None,
        Some(i) if i > removed => Some(i - 1),
        other => other,
    }
}

fn add_key(app: &mut App) {
    if let Some((keys, at)) = app.decoder.with_new_key() {
        store_keys(app, keys, move |_| Some(at));
    }
}

fn remove_key(app: &mut App, index: usize) {
    let Some(mut keys) = app.decoder.editable_keys() else {
        return;
    };
    if index >= keys.len() {
        return;
    }
    keys.remove(index);
    store_keys(app, keys, move |choice| choice_after_removal(choice, index));
}

fn sign_token(d: &mut State) {
    d.signed = Some(jwt_sign(&d.sign_header, &d.sign_payload, d.chosen_key()));
}

fn verify_token(d: &mut State) {
    d.verified = Some(jwt_verify(&d.jwt_input, d.chosen_key()));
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

pub fn parse_hex_bytes(text: &str) -> Result<Vec<u8>, String> {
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
            return Err(format!("Invalid hex token '{token}'."));
        }
        nibbles.push_str(token);
    }
    if !nibbles.len().is_multiple_of(2) {
        return Err("Hex input must have an even number of hex digits.".to_string());
    }
    let mut out = Vec::with_capacity(nibbles.len() / 2);
    let raw = nibbles.as_bytes();
    for pair in raw.as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair).map_err(|_| "Invalid hex digits.".to_string())?;
        let byte = u8::from_str_radix(s, 16).map_err(|e| format!("Invalid hex byte: {e}"))?;
        out.push(byte);
    }
    Ok(out)
}

/// How much of the pipeline's output, and of each step's, is drawn; Copy and "Use as input"
/// take all of it.
const MAX_OUTPUT_PREVIEW_BYTES: usize = 64 * 1024;
const MAX_STEP_PREVIEW_BYTES: usize = 4 * 1024;
/// The JWT header and claims wells grow with their JSON up to this, then scroll.
const JSON_MAX_H: f32 = 240.0;
/// The output well grows with its text up to this, then scrolls.
const OUTPUT_MAX_H: f32 = 240.0;
/// A step row: the room its number takes, and the widest its operation select grows.
const STEP_NUM_W: f32 = 24.0;
const STEP_OP_MAX_W: f32 = 240.0;
/// A step field (HMAC secret, AES key or IV).
const STEP_FIELD_W: f32 = 160.0;
/// A single-line field at the end of a form row.
const FIELD_W: f32 = 260.0;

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

fn cut_note(t: &weft::Theme, shown: usize, total: usize) -> El<App> {
    ui::text::caption(t, format!("Showing the first {shown} of {total} B."))
}

/// The input's size in bytes: in the hex view, the bytes the digits stand for, not the digits.
fn input_size_label(d: &State) -> String {
    let len = match d.input_view {
        ByteView::Text => Ok(d.input.len()),
        ByteView::Hex => parse_hex_bytes(&d.input).map(|b| b.len()),
    };
    match len {
        Ok(n) => format!("{n} B"),
        Err(_) => "invalid hex".to_string(),
    }
}

pub fn render_bytes(bytes: &[u8], view: ByteView) -> String {
    match view {
        ByteView::Text => String::from_utf8_lossy(bytes).into_owned(),
        ByteView::Hex => format_hex_spaced(bytes),
    }
}

pub fn strip_bearer(raw: &str) -> &str {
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

pub fn is_insecure_alg(alg: &str) -> bool {
    let lower = alg.trim().to_ascii_lowercase();
    lower.is_empty() || lower == "none" || lower == "missing"
}

pub fn parse_claim_overrides(raw: &str) -> Result<Map<String, Value>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Map::new());
    }
    let val: Value =
        serde_json::from_str(trimmed).map_err(|e| format!("Claim overrides JSON error: {e}"))?;
    match val {
        Value::Object(map) => Ok(map),
        _ => Err("Claim overrides must be a JSON object, e.g. {\"role\": \"admin\"}.".to_string()),
    }
}

/// Edit claims and re-sign a JWT with HS256 using `secret`, leveraging `penta_proxy`'s
/// byte-preserving `Base64UrlEncode` and `HmacSha256` pipeline steps.
pub fn resign_jwt_hs256(
    raw_token: &str,
    overrides: &Map<String, Value>,
    secret: &str,
) -> Result<String, String> {
    let inspected = inspect_jwt(raw_token)?;
    let mut header = inspected
        .header_json
        .as_object()
        .cloned()
        .ok_or_else(|| "JWT header is not a JSON object.".to_string())?;
    header.insert("alg".to_string(), Value::String("HS256".to_string()));
    let mut payload = inspected
        .payload_json
        .as_object()
        .cloned()
        .ok_or_else(|| "JWT payload is not a JSON object.".to_string())?;
    for (k, v) in overrides {
        payload.insert(k.clone(), v.clone());
    }
    let header_json =
        serde_json::to_vec(&Value::Object(header)).map_err(|e| format!("Header error: {e}"))?;
    let payload_json =
        serde_json::to_vec(&Value::Object(payload)).map_err(|e| format!("Payload error: {e}"))?;
    let b64 = |bytes: &[u8]| -> Result<String, String> {
        let res = run_decoder_pipeline(bytes, &[DecoderStep::Base64UrlEncode]);
        if let Some(err) = res.steps.iter().find_map(|s| s.error.clone()) {
            return Err(err);
        }
        String::from_utf8(res.final_output.0).map_err(|e| e.to_string())
    };
    let signing_input = format!("{}.{}", b64(&header_json)?, b64(&payload_json)?);
    let sig_res = run_decoder_pipeline(
        signing_input.as_bytes(),
        &[
            DecoderStep::HmacSha256 {
                secret: secret.to_string(),
            },
            DecoderStep::Base64UrlEncode,
        ],
    );
    if let Some(err) = sig_res.steps.iter().find_map(|s| s.error.clone()) {
        return Err(err);
    }
    let sig = String::from_utf8(sig_res.final_output.0).map_err(|e| e.to_string())?;
    Ok(format!("{signing_input}.{sig}"))
}

fn severity_tone(severity: &str) -> Tone {
    match severity.to_ascii_lowercase().as_str() {
        "critical" | "high" => Tone::Danger,
        "medium" => Tone::Warning,
        _ => Tone::Neutral,
    }
}

fn build_audit_request(origin: &str, raw: &str) -> Result<AuditRequest, String> {
    let parsed = parse_request(raw)?;
    let url = if parsed.target.starts_with("http://") || parsed.target.starts_with("https://") {
        parsed.target
    } else {
        let origin = origin.trim().trim_end_matches('/');
        if !(origin.starts_with("http://") || origin.starts_with("https://")) {
            return Err(
                "Enter a target origin starting with http:// or https://, e.g. https://app.example."
                    .to_string(),
            );
        }
        if parsed.target.starts_with('/') {
            format!("{origin}{}", parsed.target)
        } else {
            format!("{origin}/{}", parsed.target)
        }
    };
    Ok(AuditRequest {
        method: parsed.method,
        url,
        headers: parsed.headers,
        body: parsed.body,
    })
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
                app.toast(
                    Tone::Warning,
                    "These bytes are not printable text, so the input stays in hex.",
                );
            }
            Err(err) => {
                app.toast(Tone::Danger, err);
            }
        },
    }
}

/// A new step at the chain's end: the operation of the last one, else Base64 decode.
fn add_step(app: &mut App) {
    let d = &mut app.decoder;
    let step = d.steps.last().cloned().unwrap_or(DecoderStep::Base64Decode);
    d.steps.push(step);
    d.open = None;
    d.recompute_pipeline();
}

fn remove_step(app: &mut App, index: usize) {
    let d = &mut app.decoder;
    if index < d.steps.len() {
        d.steps.remove(index);
        d.open = None;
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

fn clear_steps(app: &mut App) {
    let d = &mut app.decoder;
    d.steps.clear();
    d.output_view = None;
    d.recompute_pipeline();
}

fn run_smart_decode(app: &mut App) {
    let bytes = match app.decoder.input_bytes() {
        Ok(b) => b,
        Err(err) => {
            app.toast(Tone::Danger, err);
            return;
        }
    };
    let res = smart_decode(&bytes);
    let found = res.detected.len();
    let d = &mut app.decoder;
    d.steps = res.detected;
    d.pipeline_result = res.pipeline;
    d.pipeline_error = None;
    d.output_view = None;
    if found == 0 {
        app.toast(Tone::Neutral, "No recognised encoding layer was found.");
    } else {
        app.toast(
            Tone::Success,
            format!(
                "Smart decode peeled {found} {}.",
                if found == 1 { "layer" } else { "layers" }
            ),
        );
    }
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
    d.recompute_pipeline();
}

pub(crate) fn set_jwt_input(app: &mut App, value: &str) {
    let d = &mut app.decoder;
    d.jwt_input = value.to_string();
    d.recompute_jwt();
}

fn run_jwt_forge(app: &mut App) {
    let overrides = match parse_claim_overrides(&app.decoder.claim_overrides) {
        Ok(m) => m,
        Err(err) => {
            app.decoder.forge_error = Some(err.clone());
            app.toast(Tone::Danger, err);
            return;
        }
    };
    let token = strip_bearer(&app.decoder.jwt_input).to_string();
    let opts = JwtForgeOptions {
        public_key_pem: (!app.decoder.public_key_pem.trim().is_empty())
            .then(|| app.decoder.public_key_pem.trim().to_string()),
        secret_wordlist: app
            .decoder
            .extra_secrets
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect(),
        claim_overrides: overrides,
        callback_url: (!app.decoder.callback_url.trim().is_empty())
            .then(|| app.decoder.callback_url.trim().to_string()),
    };
    match forge_jwt_variants(&token, &opts) {
        Ok(res) => {
            let count = res.variants.len();
            let cracked = res.cracked_secret.clone();
            app.decoder.forged = Some(res);
            app.decoder.forge_error = None;
            app.decoder.excluded_variants.clear();
            app.decoder.attack_report = None;
            if let Some(secret) = cracked {
                app.toast(
                    Tone::Warning,
                    format!("Cracked HMAC secret '{secret}' and forged {count} variants."),
                );
            } else {
                app.toast(Tone::Success, format!("Forged {count} JWT variants."));
            }
        }
        Err(err) => {
            app.decoder.forge_error = Some(err.clone());
            app.toast(Tone::Danger, err);
        }
    }
}

fn run_jwt_resign(app: &mut App) {
    let overrides = match parse_claim_overrides(&app.decoder.claim_overrides) {
        Ok(m) => m,
        Err(err) => {
            app.decoder.forge_error = Some(err.clone());
            app.toast(Tone::Danger, err);
            return;
        }
    };
    let token = strip_bearer(&app.decoder.jwt_input).to_string();
    let secret = app.decoder.resign_secret.clone();
    match resign_jwt_hs256(&token, &overrides, &secret) {
        Ok(signed) => {
            app.decoder.resigned_token = Some(signed);
            app.decoder.forge_error = None;
            app.toast(Tone::Success, "Re-signed JWT with HS256.");
        }
        Err(err) => {
            app.decoder.forge_error = Some(err.clone());
            app.toast(Tone::Danger, err);
        }
    }
}

fn run_jwt_attack_cmd(app: &mut App) {
    if app.decoder.attack_busy {
        return;
    }
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, "No workspace is open.");
        return;
    };
    let chosen = app.decoder.chosen_variants();
    if chosen.is_empty() || chosen.len() > MAX_ATTACK_VARIANTS {
        app.toast(
            Tone::Danger,
            format!("Pick 1 to {MAX_ATTACK_VARIANTS} variants to send."),
        );
        return;
    }
    let request = match build_audit_request(&app.decoder.attack_origin, &app.decoder.attack_raw) {
        Ok(req) => req,
        Err(err) => {
            app.toast(Tone::Danger, err);
            return;
        }
    };
    let token = strip_bearer(&app.decoder.jwt_input).to_string();
    app.decoder.attack_busy = true;
    app.decoder.attack_report = None;
    app.spawn(
        async move {
            let policy = host.scope.lock().await.for_operator();
            let pacer = host.pacer.lock().await.clone();
            let ctx = AttackContext {
                policy: &policy,
                pacer: &pacer,
                store: &host.store,
                blobs: Some(&host.blobs),
                bus: Some(&host.bus),
            };
            run_jwt_attack(&request, &token, &chosen, ctx, &AttackControl::default()).await
        },
        |app, _, report| {
            app.decoder.attack_busy = false;
            if let Some(err) = &report.error {
                app.toast(Tone::Danger, err.clone());
            } else {
                let accepted = report.results.iter().filter(|r| r.accepted).count();
                let tone = if accepted > 0 {
                    Tone::Danger
                } else {
                    Tone::Neutral
                };
                app.toast(
                    tone,
                    format!(
                        "JWT attack finished: {accepted}/{} variants accepted.",
                        report.results.len()
                    ),
                );
            }
            app.decoder.attack_report = Some(report);
        },
    );
}

// ---- Sizing helpers -----------------------------------------------------------------------

fn button_w(tk: &Tokens, label: &str, icon: bool) -> f32 {
    let glyph = if icon { tk.icon + space::SM } else { 0.0 };
    ui::text_w(tk.text.body.size, label) + 2.0 * space::MD + glyph
}

fn opener(which: Open) -> impl Fn(&mut App, bool) + 'static {
    move |s: &mut App, open: bool| s.decoder.open = open.then_some(which)
}

// ---- View ---------------------------------------------------------------------------------

/// The island header's actions (`panes::header_actions`): Decoder's actions sit in its
/// toolbar beside what they act on.
pub fn header_actions(_app: &App, _cx: &Cx) -> Vec<El<App>> {
    Vec::new()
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
    let width = app.pane_width(cx, Pane::Decoder);
    let size = Size::of(width);
    let body = match app.decoder.tab {
        DecoderTab::Pipeline => pipeline_view(app, size, cx),
        DecoderTab::Jwt => jwt_view(app, size, cx),
    };
    col()
        .key("decoder-pane")
        .w_full()
        .h_full()
        .child(toolbar(app, width, cx))
        .child(body)
}

/// The header's sub-tabs (`panes::subtabs`).
pub fn subtabs(app: &App) -> Vec<super::SubTab> {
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

fn toolbar(app: &App, width: f32, cx: &Cx) -> El<App> {
    let tk = Tokens::of(cx.theme());
    let d = &app.decoder;
    let mut tb = ui::toolbar("decoder-toolbar", width);

    match d.tab {
        DecoderTab::Pipeline => {
            let add_btn = ui::button(cx, "decoder-add-step", "Add step", Kind::Quiet)
                .icon(Builtin::Plus)
                .on_press(|s: &mut App, _| add_step(s))
                .build(cx);
            let smart_btn = ui::button(cx, "decoder-smart", "Smart decode", Kind::Primary)
                .icon(Builtin::Search)
                .on_press(|s: &mut App, _| run_smart_decode(s))
                .build(cx);
            let clear_btn = ui::button(cx, "decoder-clear-steps", "Clear steps", Kind::Ghost)
                .disabled(d.steps.is_empty())
                .on_press(|s: &mut App, _| clear_steps(s))
                .build(cx);
            tb = tb
                .start(Item::new(smart_btn, button_w(&tk, "Smart decode", true)))
                .start(Item::new(add_btn, button_w(&tk, "Add step", true)).fold(
                    2,
                    MenuOption::new("Add step").on_press(|s: &mut App, _| add_step(s)),
                ))
                .end(
                    Item::new(clear_btn, button_w(&tk, "Clear steps", false)).fold(
                        1,
                        MenuOption::new("Clear steps")
                            .disabled(d.steps.is_empty())
                            .on_press(|s: &mut App, _| clear_steps(s)),
                    ),
                );
        }
        DecoderTab::Jwt => {
            let override_err = parse_claim_overrides(&d.claim_overrides).is_err();
            let forge_btn = ui::button(cx, "decoder-jwt-forge", "Forge variants", Kind::Primary)
                .icon(Builtin::Play)
                .disabled(override_err || strip_bearer(&d.jwt_input).is_empty())
                .on_press(|s: &mut App, _| run_jwt_forge(s))
                .build(cx);
            tb = tb.start(Item::new(forge_btn, button_w(&tk, "Forge variants", true)));
        }
    }

    tb.build(app, cx)
}

fn format_toggle(
    key: &str,
    label: &str,
    view: ByteView,
    size: Size,
    open: Open,
    app: &App,
    cx: &Cx,
) -> El<App> {
    ui::segmented(key, label, ["Text", "Hex"])
        .selected(Some(usize::from(view == ByteView::Hex)))
        .on_select(move |s: &mut App, _, i| {
            let next = if i == 1 {
                ByteView::Hex
            } else {
                ByteView::Text
            };
            if open == Open::InputView {
                switch_input_view(s, next);
            } else {
                s.decoder.output_view = Some(next);
                s.decoder.open = None;
            }
        })
        .fold(size, app.decoder.open == Some(open), opener(open))
        .build(cx)
}

fn muted_label(t: &weft::Theme, words: impl Into<String>) -> El<App> {
    ui::text::label(t, words)
        .color(t.colors.text_muted)
        .shrink(0.0)
}

fn pipeline_view(app: &App, size: Size, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let d = &app.decoder;
    let out_view = d.effective_output_view();
    let out_bytes = &d.pipeline_result.final_output.0;
    let (out_text, out_shown) = preview_text(out_bytes, out_view, MAX_OUTPUT_PREVIEW_BYTES);

    let mut content = col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "decoder-pipeline-scroll", ui::Surface::Island)
        .child(ui::section_header(
            cx,
            "decoder-input-head",
            "Input",
            [
                muted_label(t, input_size_label(d)),
                format_toggle(
                    "decoder-input-view",
                    "Input format",
                    d.input_view,
                    size,
                    Open::InputView,
                    app,
                    cx,
                ),
            ],
        ))
        .child(
            ui::text_area("decoder-input", "Decoder input", &d.input)
                .placeholder(if d.input_view == ByteView::Hex {
                    "48 65 6c 6c 6f"
                } else {
                    "Paste text to encode, decode, or hash"
                })
                .mono()
                .height(140.0)
                .on_change(|s: &mut App, _, v: String| set_input(s, &v))
                .build(cx),
        );

    if let Some(err) = &d.pipeline_error {
        content = content.child(
            col()
                .w_full()
                .shrink(0.0)
                .pad_xy(tk.inset, space::SM)
                .child(
                    Banner::callout("decoder-input-error", Tone::Danger, err.clone())
                        .title("Input error")
                        .build(cx),
                ),
        );
    }

    let count = d.steps.len();
    content = content.child(ui::section_header(
        cx,
        "decoder-chain-head",
        "Steps",
        [muted_label(
            t,
            format!("{count} {}", if count == 1 { "step" } else { "steps" }),
        )],
    ));

    let mut chain = col().key("decoder-step-chain").w_full().shrink(0.0);
    if d.steps.is_empty() {
        chain = chain.child(
            row()
                .key("decoder-chain-empty")
                .w_full()
                .h(tk.row_h)
                .pad_xy(tk.inset, 0.0)
                .align(Align::Center)
                .child(
                    ui::text::label(
                        t,
                        "No steps yet. Add a step, or press Smart decode to find the layers.",
                    )
                    .color(t.colors.text_muted),
                ),
        );
    }
    for (idx, step) in d.steps.iter().enumerate() {
        chain = chain.child(step_row(app, idx, step, cx));
    }
    content = content.child(chain);

    let out_head = ui::section_header(
        cx,
        "decoder-output-head",
        "Output",
        [
            muted_label(t, format!("{} B", out_bytes.len())),
            format_toggle(
                "decoder-output-view",
                "Output format",
                out_view,
                size,
                Open::OutputView,
                app,
                cx,
            ),
            ui::button(cx, "decoder-use-output", "Use as input", Kind::Ghost)
                .disabled(out_bytes.is_empty())
                .on_press(|s: &mut App, _| {
                    let bytes = s.decoder.pipeline_result.final_output.0.clone();
                    use_bytes_as_input(s, bytes);
                })
                .build(cx),
            ui::icon_button(cx, "decoder-copy-output", "Copy output", Builtin::Copy)
                .disabled(out_bytes.is_empty())
                .on_press(|s: &mut App, act| {
                    let d = &s.decoder;
                    act.copy(render_bytes(
                        &d.pipeline_result.final_output.0,
                        d.effective_output_view(),
                    ));
                    s.toast(Tone::Neutral, "Copied decoder output.");
                })
                .build(cx)
                .tooltip("Copy output"),
        ],
    );
    content = content.child(out_head);
    content = if out_text.is_empty() {
        content.child(
            row()
                .key("decoder-output-empty")
                .w_full()
                .h(tk.row_h)
                .pad_xy(tk.inset, 0.0)
                .align(Align::Center)
                .child(muted_label(
                    t,
                    "The output appears here as you edit the input or the steps.",
                )),
        )
    } else {
        let version = ui::text_version(&out_text);
        content
            .child(
                ui::code_view("decoder-output", out_text, version)
                    .max_height(OUTPUT_MAX_H)
                    .build(cx),
            )
            .children((out_shown < out_bytes.len()).then(|| {
                row().w_full().pad_xy(tk.inset, space::SM).child(cut_note(
                    t,
                    out_shown,
                    out_bytes.len(),
                ))
            }))
    };
    content
}

/// One step of the chain: its number, operation, HMAC secret, size, reorder and remove, and
/// under it what the step put out (or why it failed).
fn step_row(app: &App, idx: usize, step: &DecoderStep, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let d = &app.decoder;
    let n = idx + 1;
    let last = d.steps.len().saturating_sub(1);
    let traced = d
        .pipeline_result
        .steps
        .iter()
        .find(|st| st.step_index == idx);

    let op = ui::select(
        &format!("decoder-step-op-{idx}"),
        &format!("Step {n} operation"),
    )
    .options(STEP_SPECS.iter().map(|(_, l)| *l))
    .selected(Some(StepKind::of(step).index()))
    .open(d.open == Some(Open::StepOp(idx)))
    .on_open(opener(Open::StepOp(idx)))
    .on_choose(move |s: &mut App, op| set_step_op(&mut s.decoder, idx, op))
    .max_w(STEP_OP_MAX_W)
    .build(cx);

    let mut line = row()
        .key(format!("decoder-step-{idx}"))
        .w_full()
        .h(tk.control_h + 2.0 * space::XS)
        .pad_xy(tk.inset, 0.0)
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            ui::text::figure(t, n.to_string())
                .color(t.colors.text_muted)
                .w(STEP_NUM_W)
                .shrink(0.0),
        )
        .child(op);
    let field = |key: &str, label: &str, value: &str, which: Field| {
        ui::field(
            cx,
            &format!("decoder-step-{key}-{idx}"),
            label,
            value.to_string(),
        )
        .placeholder(label)
        .on_change(move |s: &mut App, _, v| set_step_field(&mut s.decoder, idx, which, v))
        .build(cx)
        .w(STEP_FIELD_W)
    };
    match step {
        DecoderStep::HmacSha256 { secret } | DecoderStep::Hmac { secret, .. } => {
            line = line.child(field("secret", "HMAC secret", secret, Field::Secret));
        }
        DecoderStep::Aes {
            mode,
            key_hex,
            iv_hex,
            padding,
            ..
        } => {
            line = line.child(field("key", "Key (hex)", key_hex, Field::Key));
            if *mode != AesMode::Ecb {
                let label = if *mode == AesMode::Gcm {
                    "Nonce, 12 bytes (hex)"
                } else {
                    "IV, 16 bytes (hex)"
                };
                line = line.child(field("iv", label, iv_hex, Field::Iv));
            }
            if *mode != AesMode::Gcm {
                line = line.child(
                    ui::checkbox(format!("decoder-step-padding-{idx}"), "PKCS#7 padding")
                        .state(*padding)
                        .on_change(move |s: &mut App, _, _| {
                            toggle_step_padding(&mut s.decoder, idx);
                        })
                        .build(cx),
                );
            }
        }
        _ => {}
    }
    line = line.child(el().grow(1.0));
    if let Some(st) = traced {
        line = line.child(muted_label(t, format!("{} B", st.output.0.len())));
    }
    line = line
        .child(
            ui::button(
                cx,
                &format!("decoder-step-use-{idx}"),
                "Use as input",
                Kind::Ghost,
            )
            .disabled(traced.is_none_or(|st| st.error.is_some()))
            .on_press(move |s: &mut App, _| {
                let bytes = s
                    .decoder
                    .pipeline_result
                    .steps
                    .iter()
                    .find(|st| st.step_index == idx)
                    .map(|st| st.output.0.clone());
                if let Some(bytes) = bytes {
                    use_bytes_as_input(s, bytes);
                }
            })
            .build(cx),
        )
        .child(
            ui::icon_button(
                cx,
                &format!("decoder-step-up-{idx}"),
                &format!("Move step {n} up"),
                Builtin::ArrowUp,
            )
            .disabled(idx == 0)
            .on_press(move |s: &mut App, _| move_step(&mut s.decoder, idx, true))
            .build(cx)
            .tooltip("Move up"),
        )
        .child(
            ui::icon_button(
                cx,
                &format!("decoder-step-down-{idx}"),
                &format!("Move step {n} down"),
                Builtin::ArrowDown,
            )
            .disabled(idx >= last)
            .on_press(move |s: &mut App, _| move_step(&mut s.decoder, idx, false))
            .build(cx)
            .tooltip("Move down"),
        )
        .child(
            ui::icon_button(
                cx,
                &format!("decoder-remove-step-{idx}"),
                &format!("Remove step {n}"),
                Builtin::Close,
            )
            .on_press(move |s: &mut App, _| remove_step(s, idx))
            .build(cx)
            .tooltip("Remove step"),
        );

    // What the step put out, one line, under its operation.
    let preview = traced.map(|st| match &st.error {
        Some(err) => ui::text::label(t, err.clone()).color(t.colors.danger),
        None => {
            let bytes = &st.output.0;
            let view = if is_printable_text(bytes) {
                ByteView::Text
            } else {
                ByteView::Hex
            };
            let (shown, _) = preview_text(bytes, view, MAX_STEP_PREVIEW_BYTES);
            let one_line: String = shown.lines().next().unwrap_or("").to_string();
            ui::text::data_muted(t, one_line)
        }
    });
    let mut out = col().w_full().shrink(0.0).child(line);
    if let Some(preview) = preview {
        out = out.child(
            row()
                .key(format!("decoder-trace-step-{idx}"))
                .w_full()
                .pad_start(tk.inset + STEP_NUM_W + tk.gap)
                .pad_end(tk.inset)
                .child(preview.max_lines(1).w(0.0).grow(1.0).min_w(0.0))
                .h(tk.text.label.line + space::SM),
        );
    }
    out
}

fn jwt_view(app: &App, size: Size, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let d = &app.decoder;

    let mut content = col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "decoder-jwt-scroll", ui::Surface::Island)
        .child(ui::section_header(
            cx,
            "decoder-jwt-input-head",
            "Token",
            [muted_label(t, "Raw, or with a Bearer prefix")],
        ))
        .child(
            ui::text_area("decoder-jwt-input", "JWT token input", &d.jwt_input)
                .placeholder("eyJhbGciOi…")
                .mono()
                .height(96.0)
                .on_change(|s: &mut App, _, v: String| set_jwt_input(s, &v))
                .build(cx),
        );

    match &d.jwt_result {
        Err(err) => {
            content = content.child(
                col().w_full().shrink(0.0).pad_xy(tk.inset, tk.block).child(
                    Banner::callout("decoder-jwt-error", Tone::Danger, err.clone())
                        .title("Not a JWT")
                        .build(cx),
                ),
            );
        }
        Ok(res) => {
            content = content.child(jwt_parts(res, size, cx));
            content = content.child(
                col()
                    .w_full()
                    .shrink(0.0)
                    .pad_xy(tk.inset, tk.block)
                    .child(jwt_verification(res, size, cx)),
            );
        }
    }

    content.child(
        col()
            .w_full()
            .shrink(0.0)
            .pad_xy(tk.inset, tk.block)
            .child(form::sections(
                "decoder-jwt-sections",
                [
                    jwt_sign_section(app, size, cx),
                    jwt_forge_section(app, size, cx),
                    jwt_attack_section(app, size, cx),
                ],
            )),
    )
}

/// The token's header and claims, side by side where there is room.
fn jwt_parts(res: &JwtInspectionResult, size: Size, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let part = |key: &str, title: &str, json: &Value, toast: &'static str| {
        let pretty = serde_json::to_string_pretty(json).unwrap_or_else(|_| "{}".to_string());
        let copy = pretty.clone();
        let version = ui::text_version(&pretty);
        col()
            .key(format!("{key}-box"))
            .w_full()
            .child(ui::section_header(
                cx,
                &format!("{key}-head"),
                title,
                [ui::icon_button(
                    cx,
                    &format!("{key}-copy"),
                    &format!("Copy {title}"),
                    Builtin::Copy,
                )
                .on_press(move |s: &mut App, act| {
                    act.copy(copy.clone());
                    s.toast(Tone::Neutral, toast);
                })
                .build(cx)
                .tooltip(format!("Copy {}", title.to_ascii_lowercase()))],
            ))
            .child(
                ui::code_view(format!("{key}-json"), pretty, version)
                    .max_height(JSON_MAX_H)
                    .build(cx),
            )
    };
    let header = part(
        "decoder-jwt-header",
        "Header",
        &res.header_json,
        "Copied JWT header JSON.",
    );
    let claims = part(
        "decoder-jwt-payload",
        "Claims",
        &res.payload_json,
        "Copied JWT claims JSON.",
    );
    if size == Size::Compact {
        col().w_full().shrink(0.0).child(header).child(claims)
    } else {
        // Two rounded wells: a gap between them, not a line that would run into their corners.
        row()
            .w_full()
            .shrink(0.0)
            .gap(Tokens::of(t).block)
            .child(header.w(0.0).grow(1.0))
            .child(claims.w(0.0).grow(1.0))
    }
}

fn jwt_verification(res: &JwtInspectionResult, size: Size, cx: &Cx) -> El<App> {
    let alg_tone = if is_insecure_alg(&res.algorithm) {
        Tone::Danger
    } else {
        Tone::Neutral
    };
    let (sig, sig_tone) = if res.signature_b64.is_empty() {
        ("Empty", Tone::Danger)
    } else {
        ("Present", Tone::Neutral)
    };
    let (exp, exp_tone) = match res.expired {
        None => ("No exp claim", Tone::Warning),
        Some(true) => ("Expired", Tone::Warning),
        Some(false) => ("Active", Tone::Success),
    };
    let mut rows = vec![
        form::row(
            cx,
            "decoder-jwt-alg",
            size,
            "Algorithm",
            "none, or no alg at all, passes a verifier that trusts the header.",
            ui::tag(cx, res.algorithm.clone(), alg_tone),
        ),
        form::row(
            cx,
            "decoder-jwt-sig",
            size,
            "Signature",
            "",
            ui::tag(cx, sig, sig_tone),
        ),
        form::row(
            cx,
            "decoder-jwt-exp",
            size,
            "Expiry",
            "",
            ui::tag(cx, exp, exp_tone),
        ),
    ];
    for (i, f) in res.findings.iter().enumerate() {
        rows.push(form::row(
            cx,
            &format!("decoder-jwt-finding-{i}"),
            size,
            &f.code,
            &f.message,
            ui::tag(cx, sentence(&f.severity), severity_tone(&f.severity)),
        ));
    }
    let flagged = res.findings.len();
    let description = if flagged == 0 {
        "No audit check flagged this token.".to_string()
    } else {
        format!(
            "{flagged} audit {} flagged this token.",
            if flagged == 1 { "check" } else { "checks" }
        )
    };
    form::section(
        cx,
        "decoder-jwt-verify",
        "Verification",
        Some(&description),
        [form::sections("decoder-jwt-verify-stack", rows)],
    )
}

/// `high` as `High`.
fn sentence(word: &str) -> String {
    let mut c = word.chars();
    c.next().map_or_else(String::new, |f| {
        f.to_uppercase()
            .chain(c.flat_map(char::to_lowercase))
            .collect()
    })
}

/// Sign a header and claims, or verify the token above, with a key from the workspace's list
/// (or one pasted here); the list is kept in the workspace and its keys are never shown in
/// messages.
fn jwt_sign_section(app: &App, size: Size, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let d = &app.decoder;
    let well = |key: &str, label: &str, value: &str, ph: &str, set: fn(&mut State, String)| {
        ui::text_area(key, label, value)
            .placeholder(ph)
            .mono()
            .height(64.0)
            .on_change(move |s: &mut App, _, v: String| set(&mut s.decoder, v))
            .build(cx)
    };
    let keys = d.keys.list();
    let mut choices: Vec<String> = keys.iter().map(|k| k.name.clone()).collect();
    choices.push("Pasted key".to_string());
    let chosen = d
        .key_choice
        .filter(|&i| i < keys.len())
        .unwrap_or(keys.len());
    let key_select = ui::select("decoder-jwt-key", "Signing key")
        .options(choices.iter().map(String::as_str))
        .selected(Some(chosen))
        .open(d.open == Some(Open::JwtKey))
        .on_open(opener(Open::JwtKey))
        .on_choose(|s: &mut App, i| {
            let d = &mut s.decoder;
            d.open = None;
            d.key_choice = (i < d.keys.list().len()).then_some(i);
        })
        .max_w(FIELD_W)
        .build(cx);
    let key_empty = d.chosen_key().trim().is_empty();
    let mut rows = vec![
        form::stacked(
            cx,
            "decoder-jwt-sign-header-row",
            "Header",
            "JSON. Its alg picks the algorithm: HS256, HS384, HS512, RS256 or ES256.",
            well(
                "decoder-jwt-sign-header",
                "JWT header to sign",
                &d.sign_header,
                r#"{"alg":"HS256"}"#,
                |d, v| d.sign_header = v,
            ),
        ),
        form::stacked(
            cx,
            "decoder-jwt-sign-payload-row",
            "Claims",
            "JSON, signed as typed.",
            well(
                "decoder-jwt-sign-payload",
                "JWT claims to sign",
                &d.sign_payload,
                r#"{"sub":"user-101"}"#,
                |d, v| d.sign_payload = v,
            ),
        ),
        form::row(
            cx,
            "decoder-jwt-key-row",
            size,
            "Key",
            "An HMAC secret, or an RSA or P-256 key as PEM or JWK. Verifying takes a public key too.",
            key_select,
        ),
    ];
    if d.key_choice.is_none() {
        rows.push(form::stacked(
            cx,
            "decoder-jwt-pasted-key-row",
            "Pasted key",
            "Used for this session only; add it to the list to keep it.",
            well(
                "decoder-jwt-pasted-key",
                "Pasted JWT key",
                &d.pasted_key,
                "-----BEGIN PRIVATE KEY-----",
                |d, v| d.pasted_key = v,
            ),
        ));
    }
    rows.push(form::row(
        cx,
        "decoder-jwt-sign-actions-row",
        size,
        "Sign or verify",
        "Verify checks the token in the Token field above.",
        ui::controls(
            cx,
            [
                ui::button(cx, "decoder-jwt-sign-btn", "Sign", Kind::Quiet)
                    .disabled(key_empty)
                    .on_press(|s: &mut App, _| sign_token(&mut s.decoder))
                    .build(cx),
                ui::button(cx, "decoder-jwt-verify-btn", "Verify", Kind::Quiet)
                    .disabled(key_empty || strip_bearer(&d.jwt_input).is_empty())
                    .on_press(|s: &mut App, _| verify_token(&mut s.decoder))
                    .build(cx),
            ],
        ),
    ));
    match &d.verified {
        Some(Ok(v)) => rows.push(
            Banner::callout(
                "decoder-jwt-verified",
                if v.valid { Tone::Success } else { Tone::Danger },
                if v.valid {
                    format!("The {} signature is valid for this key.", v.algorithm)
                } else {
                    format!("The {} signature does not match this key.", v.algorithm)
                },
            )
            .title(if v.valid {
                "Signature valid"
            } else {
                "Signature invalid"
            })
            .build(cx),
        ),
        Some(Err(e)) => rows.push(
            Banner::callout("decoder-jwt-verified", Tone::Danger, e.clone())
                .title("Could not verify")
                .build(cx),
        ),
        None => {}
    }
    match &d.signed {
        Some(Ok(token)) => {
            let (copy_tok, load_tok) = (token.clone(), token.clone());
            rows.push(
                col()
                    .key("decoder-jwt-signed")
                    .w_full()
                    .pad_xy(0.0, tk.block)
                    .gap(tk.gap)
                    .child(
                        row()
                            .w_full()
                            .gap(tk.gap)
                            .align(Align::Center)
                            .child(ui::text::body_strong(t, "Signed token").w(0.0).grow(1.0))
                            .child(
                                ui::button(cx, "decoder-jwt-signed-load", "Inspect", Kind::Ghost)
                                    .on_press(move |s: &mut App, _| set_jwt_input(s, &load_tok))
                                    .build(cx),
                            )
                            .child(
                                ui::icon_button(
                                    cx,
                                    "decoder-jwt-signed-copy",
                                    "Copy signed token",
                                    Builtin::Copy,
                                )
                                .on_press(move |s: &mut App, act| {
                                    act.copy(copy_tok.clone());
                                    s.toast(Tone::Neutral, "Copied signed JWT.");
                                })
                                .build(cx)
                                .tooltip("Copy token"),
                            ),
                    )
                    .child(
                        ui::code_view(
                            "decoder-jwt-signed-token",
                            token.clone(),
                            ui::text_version(token),
                        )
                        .max_height(96.0)
                        .build(cx),
                    ),
            );
        }
        Some(Err(e)) => rows.push(
            Banner::callout("decoder-jwt-sign-error", Tone::Danger, e.clone())
                .title("Could not sign")
                .build(cx),
        ),
        None => {}
    }
    rows.push(jwt_keys_list(app, size, cx));
    form::section(
        cx,
        "decoder-jwt-sign-section",
        "Sign and verify",
        Some("HS256, HS384, HS512, RS256 and ES256."),
        [form::sections("decoder-jwt-sign-section-stack", rows)],
    )
}

/// The workspace's key list: loading, failed, empty, or the keys by name; and the add form.
fn jwt_keys_list(app: &App, size: Size, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let d = &app.decoder;
    let mut list = col()
        .key("decoder-jwt-keys")
        .w_full()
        .gap(tk.gap)
        .pad_xy(0.0, tk.block);
    list = match &d.keys {
        Keys::Idle | Keys::Loading => list.child(
            ui::text::label(t, "Reading the workspace's keys…")
                .key("decoder-jwt-keys-loading")
                .color(t.colors.text_muted),
        ),
        Keys::Failed(e) => list.child(
            Banner::callout("decoder-jwt-keys-error", Tone::Danger, e.clone())
                .title("Could not read the key list")
                .build(cx),
        ),
        Keys::Loaded(keys) if keys.is_empty() => list.child(
            ui::text::label(
                t,
                "No saved keys. Add one below to keep it in this workspace.",
            )
            .key("decoder-jwt-keys-empty")
            .color(t.colors.text_muted),
        ),
        Keys::Loaded(keys) => keys.iter().enumerate().fold(list, |list, (i, key)| {
            list.child(
                row()
                    .key(format!("decoder-jwt-key-{i}"))
                    .w_full()
                    .h(tk.control_h)
                    .gap(tk.gap)
                    .align(Align::Center)
                    .child(ui::text::label(t, key.name.clone()).w(0.0).grow(1.0))
                    .child(
                        ui::icon_button(
                            cx,
                            &format!("decoder-jwt-key-remove-{i}"),
                            &format!("Remove key {}", key.name),
                            Builtin::Close,
                        )
                        .disabled(d.keys_saving)
                        .on_press(move |s: &mut App, _| remove_key(s, i))
                        .build(cx)
                        .tooltip("Remove key"),
                    ),
            )
        }),
    };
    let can_add = matches!(d.keys, Keys::Loaded(_))
        && !d.keys_saving
        && !d.new_key_name.trim().is_empty()
        && !d.new_key_material.trim().is_empty();
    list.child(form::row(
        cx,
        "decoder-jwt-key-name-row",
        size,
        "New key",
        "A name, then the secret or key below. A key of the same name is replaced.",
        ui::controls(
            cx,
            [
                ui::field(
                    cx,
                    "decoder-jwt-key-name",
                    "Key name",
                    d.new_key_name.clone(),
                )
                .placeholder("Staging HS256")
                .on_change(|s: &mut App, _, v| s.decoder.new_key_name = v)
                .build(cx)
                .w(160.0),
                ui::button(cx, "decoder-jwt-key-add", "Add key", Kind::Quiet)
                    .disabled(!can_add)
                    .on_press(|s: &mut App, _| add_key(s))
                    .build(cx),
            ],
        ),
    ))
    .child(
        ui::text_area(
            "decoder-jwt-key-material",
            "New key material",
            &d.new_key_material,
        )
        .placeholder("Secret, PEM or JWK")
        .mono()
        .height(64.0)
        .on_change(|s: &mut App, _, v: String| s.decoder.new_key_material = v)
        .build(cx),
    )
}

fn jwt_forge_section(app: &App, size: Size, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let d = &app.decoder;
    let override_problem = parse_claim_overrides(&d.claim_overrides).err();

    let well = |key: &str, label: &str, value: &str, ph: &str, set: fn(&mut State, String)| {
        ui::text_area(key, label, value)
            .placeholder(ph)
            .mono()
            .height(84.0)
            .on_change(move |s: &mut App, _, v: String| set(&mut s.decoder, v))
            .build(cx)
    };

    let mut rows = vec![
        form::stacked(
            cx,
            "decoder-jwt-overrides-row",
            "Claim overrides",
            "A JSON object merged into the claims of every variant.",
            well(
                "decoder-jwt-overrides",
                "JWT claim overrides",
                &d.claim_overrides,
                r#"{"role": "admin"}"#,
                |d, v| d.claim_overrides = v,
            ),
        ),
        form::stacked(
            cx,
            "decoder-jwt-pem-row",
            "Public key",
            "PEM, for the RS or ES to HS256 key confusion variant.",
            well(
                "decoder-jwt-pem",
                "JWT public key PEM",
                &d.public_key_pem,
                "-----BEGIN PUBLIC KEY-----",
                |d, v| d.public_key_pem = v,
            ),
        ),
        form::stacked(
            cx,
            "decoder-jwt-secrets-row",
            "HMAC secrets to try",
            "One per line, tried with the built-in list.",
            well(
                "decoder-jwt-secrets",
                "JWT extra HMAC secrets",
                &d.extra_secrets,
                "my-secret\nstaging-jwt-key",
                |d, v| d.extra_secrets = v,
            ),
        ),
        form::row(
            cx,
            "decoder-jwt-callback-row",
            size,
            "Callback URL",
            "Where the jku and x5u variants point.",
            ui::field(
                cx,
                "decoder-jwt-callback",
                "Callback URL",
                d.callback_url.clone(),
            )
            .placeholder("https://…")
            .on_change(|s: &mut App, _, v| s.decoder.callback_url = v)
            .build(cx)
            .w(FIELD_W),
        ),
        form::row(
            cx,
            "decoder-jwt-resign-row",
            size,
            "Re-sign with HS256",
            "Signs the token with its claims and the overrides, using this secret.",
            ui::controls(
                cx,
                [
                    ui::field(
                        cx,
                        "decoder-jwt-resign-secret",
                        "HS256 secret",
                        d.resign_secret.clone(),
                    )
                    .placeholder("Secret")
                    .on_change(|s: &mut App, _, v| s.decoder.resign_secret = v)
                    .build(cx)
                    .w(160.0),
                    ui::button(cx, "decoder-jwt-resign-btn", "Re-sign", Kind::Quiet)
                        .disabled(
                            override_problem.is_some() || strip_bearer(&d.jwt_input).is_empty(),
                        )
                        .on_press(|s: &mut App, _| run_jwt_resign(s))
                        .build(cx),
                ],
            ),
        ),
    ];

    if let Some(err) = override_problem.or_else(|| d.forge_error.clone()) {
        rows.push(
            col().w_full().pad_xy(0.0, tk.block).child(
                Banner::callout("decoder-jwt-forge-error", Tone::Danger, err)
                    .title("Forge error")
                    .build(cx),
            ),
        );
    }

    if let Some(resigned) = &d.resigned_token {
        let copy_tok = resigned.clone();
        let load_tok = resigned.clone();
        let version = ui::text_version(resigned);
        rows.push(
            col()
                .key("decoder-jwt-resigned")
                .w_full()
                .pad_xy(0.0, tk.block)
                .gap(tk.gap)
                .child(
                    row()
                        .w_full()
                        .gap(tk.gap)
                        .align(Align::Center)
                        .child(ui::text::body_strong(t, "Re-signed token").w(0.0).grow(1.0))
                        .child(
                            ui::button(cx, "decoder-jwt-resigned-load", "Inspect", Kind::Ghost)
                                .on_press(move |s: &mut App, _| set_jwt_input(s, &load_tok))
                                .build(cx),
                        )
                        .child(
                            ui::icon_button(
                                cx,
                                "decoder-jwt-resigned-copy",
                                "Copy re-signed token",
                                Builtin::Copy,
                            )
                            .on_press(move |s: &mut App, act| {
                                act.copy(copy_tok.clone());
                                s.toast(Tone::Neutral, "Copied re-signed JWT.");
                            })
                            .build(cx)
                            .tooltip("Copy token"),
                        ),
                )
                .child(
                    ui::code_view("decoder-jwt-resigned-token", resigned.clone(), version)
                        .max_height(96.0)
                        .build(cx),
                ),
        );
    }

    if let Some(forged) = &d.forged {
        if let Some(secret) = &forged.cracked_secret {
            rows.push(
                col().w_full().pad_xy(0.0, tk.block).child(
                    Banner::callout(
                        "decoder-jwt-cracked",
                        Tone::Danger,
                        format!("The token is signed with HMAC secret \"{secret}\"."),
                    )
                    .title("Signing secret cracked")
                    .build(cx),
                ),
            );
        }
        rows.push(variants_list(app, forged, cx));
    }

    form::section(
        cx,
        "decoder-jwt-forge-section",
        "Forge and re-sign",
        Some("Forge variants builds every attack token; pick the ones to send below."),
        [form::sections("decoder-jwt-forge-section-stack", rows)],
    )
}

fn variants_list(app: &App, forged: &JwtForgeResult, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let d = &app.decoder;
    let chosen_count = d.chosen_variants().len();
    let jwks_copy = forged.jwks_json.clone();
    let mut head = row()
        .key("decoder-jwt-variants-head")
        .w_full()
        .h(tk.control_h + 2.0 * space::XS)
        .gap(tk.gap)
        .align(Align::Center)
        .child(ui::text::body_strong(t, "Forged variants").shrink(0.0))
        .child(
            muted_label(
                t,
                format!("{chosen_count} of {} chosen", forged.variants.len()),
            )
            .w(0.0)
            .grow(1.0),
        );
    if !forged.jwks_json.is_empty() {
        head = head.child(
            ui::button(cx, "decoder-jwt-copy-jwks", "Copy JWKS", Kind::Quiet)
                .icon(Builtin::Copy)
                .on_press(move |s: &mut App, act| {
                    act.copy(jwks_copy.clone());
                    s.toast(Tone::Neutral, "Copied JWKS JSON.");
                })
                .build(cx),
        );
    }

    let mut list = col().key("decoder-jwt-variants").w_full().child(head);
    for (i, variant) in forged.variants.iter().enumerate() {
        let included = !d.excluded_variants.contains(&variant.id);
        let vid = variant.id.clone();
        let copy_tok = variant.token.clone();
        let load_tok = variant.token.clone();
        list = list.child(
            row()
                .key(format!("decoder-jwt-variant-{i}"))
                .w_full()
                .pad_xy(0.0, space::SM)
                .gap(tk.gap)
                .align(Align::Center)
                .child(
                    ui::checkbox(
                        format!("decoder-jwt-var-check-{i}"),
                        format!("Send {}", variant.id),
                    )
                    .state(included)
                    .hide_label()
                    .on_change(move |s: &mut App, _, check| {
                        if check.is_on() {
                            s.decoder.excluded_variants.remove(&vid);
                        } else {
                            s.decoder.excluded_variants.insert(vid.clone());
                        }
                    })
                    .build(cx),
                )
                .child(
                    col()
                        .w(0.0)
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(space::XXS)
                        .child(
                            ui::text::data(t, variant.id.clone())
                                .tooltip(variant.id.clone())
                                .min_w(0.0),
                        )
                        .child(
                            ui::text::label(t, variant.description.clone())
                                .color(t.colors.text_muted)
                                .tooltip(variant.description.clone())
                                .min_w(0.0),
                        ),
                )
                .child(
                    ui::button(
                        cx,
                        &format!("decoder-jwt-var-inspect-{i}"),
                        "Inspect",
                        Kind::Ghost,
                    )
                    .on_press(move |s: &mut App, _| set_jwt_input(s, &load_tok))
                    .build(cx)
                    .shrink(0.0),
                )
                .child(
                    ui::icon_button(
                        cx,
                        &format!("decoder-jwt-var-copy-{i}"),
                        "Copy token",
                        Builtin::Copy,
                    )
                    .on_press(move |s: &mut App, act| {
                        act.copy(copy_tok.clone());
                        s.toast(Tone::Neutral, "Copied forged JWT token.");
                    })
                    .build(cx)
                    .tooltip("Copy token")
                    .shrink(0.0),
                ),
        );
    }
    list.pad_xy(0.0, tk.block)
}

fn jwt_attack_section(app: &App, size: Size, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let d = &app.decoder;
    let chosen_len = d.chosen_variants().len();

    let mut rows = vec![
        form::row(
            cx,
            "decoder-jwt-origin-row",
            size,
            "Target origin",
            "Used when the request line has only a path.",
            ui::field(
                cx,
                "decoder-jwt-origin",
                "Target origin",
                d.attack_origin.clone(),
            )
            .placeholder("https://app.example")
            .on_change(|s: &mut App, _, v| s.decoder.attack_origin = v)
            .build(cx)
            .w(FIELD_W),
        ),
        form::stacked(
            cx,
            "decoder-jwt-raw-request-row",
            "Request",
            "The raw request whose token each variant replaces.",
            ui::text_area(
                "decoder-jwt-raw-request",
                "JWT target raw request",
                &d.attack_raw,
            )
            .placeholder("GET /api/me HTTP/1.1\nHost: app.example\nAuthorization: Bearer eyJ…")
            .mono()
            .height(120.0)
            .on_change(|s: &mut App, _, v: String| s.decoder.attack_raw = v)
            .build(cx),
        ),
        row()
            .key("decoder-jwt-run-row")
            .w_full()
            .pad_xy(0.0, tk.block)
            .gap(tk.gap)
            .align(Align::Center)
            .child(
                ui::button(cx, "decoder-jwt-run-attack", "Run attack", Kind::Quiet)
                    .icon(Builtin::Play)
                    .loading(d.attack_busy)
                    .disabled(
                        d.attack_busy
                            || chosen_len == 0
                            || d.attack_raw.trim().is_empty()
                            || app.host.is_none(),
                    )
                    .on_press(|s: &mut App, _| run_jwt_attack_cmd(s))
                    .build(cx),
            )
            .child(muted_label(
                t,
                if chosen_len == 0 {
                    "Forge variants first to send them."
                } else {
                    "Accepted variants are saved as workspace findings."
                },
            )),
    ];

    if let Some(report) = &d.attack_report {
        if let Some(err) = &report.error {
            rows.push(
                col().w_full().pad_xy(0.0, tk.block).child(
                    Banner::callout("decoder-jwt-attack-err", Tone::Danger, err.clone())
                        .title("Attack error")
                        .build(cx),
                ),
            );
        }
        if report.inconclusive {
            rows.push(
                col().w_full().pad_xy(0.0, tk.block).child(
                    Banner::callout(
                        "decoder-jwt-attack-inconclusive",
                        Tone::Warning,
                        "The endpoint answers the same with a tampered signature; pick a request that needs the token.",
                    )
                    .title("Inconclusive")
                    .build(cx),
                ),
            );
        }
        let probe = |p: Option<&JwtProbeSummary>| {
            p.map_or_else(
                || "no response".to_string(),
                |p| format!("{}, {} B", p.status, p.length),
            )
        };
        let accepted = report.results.iter().filter(|r| r.accepted).count();
        rows.push(form::row(
            cx,
            "decoder-jwt-baseline",
            size,
            "Valid token",
            "",
            ui::text::data(t, probe(report.baseline.as_ref())),
        ));
        rows.push(form::row(
            cx,
            "decoder-jwt-control",
            size,
            "Tampered signature",
            "",
            ui::text::data(t, probe(report.control.as_ref())),
        ));
        rows.push(form::row(
            cx,
            "decoder-jwt-accepted",
            size,
            "Accepted",
            format!("{} findings saved.", report.findings.len()),
            ui::tag(
                cx,
                format!("{accepted} of {}", report.results.len()),
                if accepted > 0 {
                    Tone::Danger
                } else {
                    Tone::Success
                },
            ),
        ));
        let mut table = col().key("decoder-jwt-attack-results").w_full();
        for (i, res) in report.results.iter().enumerate() {
            let status = res
                .response
                .as_ref()
                .map_or_else(|| "—".to_string(), |p| p.status.to_string());
            let len = res
                .response
                .as_ref()
                .map_or_else(|| "—".to_string(), |p| format!("{} B", p.length));
            table = table.child(
                row()
                    .key(format!("decoder-jwt-attack-row-{i}"))
                    .w_full()
                    .h(tk.row_h)
                    .gap(tk.gap)
                    .align(Align::Center)
                    .child(
                        ui::text::data(t, res.id.clone())
                            .tooltip(res.description.clone())
                            .w(0.0)
                            .grow(1.0)
                            .min_w(0.0),
                    )
                    .child(ui::text::figure(t, status).w(56.0))
                    .child(ui::text::figure(t, len).w(72.0))
                    .child(ui::tag(
                        cx,
                        if res.accepted { "Accepted" } else { "Rejected" },
                        if res.accepted {
                            Tone::Danger
                        } else {
                            Tone::Neutral
                        },
                    )),
            );
        }
        rows.push(table);
    }

    form::section(
        cx,
        "decoder-jwt-attack-section",
        "Send to a target",
        Some(
            "Each chosen variant replaces the token in this request, within workspace scope and pacing.",
        ),
        [form::sections("decoder-jwt-attack-section-stack", rows)],
    )
}

/// The text the shown section edits, for find and replace: the Pipeline's input, or the JWT
/// Workbench's token (`jwt` true).
pub(crate) fn find_input(app: &App) -> (&str, bool) {
    let d = &app.decoder;
    match d.tab {
        DecoderTab::Pipeline => (&d.input, false),
        DecoderTab::Jwt => (&d.jwt_input, true),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn the_key_list_changes_only_when_loaded_and_not_saving() {
        let key = |n: &str| JwtKey {
            name: n.into(),
            material: "s".into(),
        };
        let mut d = State {
            new_key_name: "new".into(),
            new_key_material: "secret".into(),
            ..State::default()
        };
        for keys in [Keys::Idle, Keys::Loading, Keys::Failed("unreadable".into())] {
            d.keys = keys;
            assert!(d.with_new_key().is_none());
            assert_eq!(d.new_key_name, "new", "the typed key is kept");
        }
        d.keys = Keys::Loaded(vec![key("a"), key("new")]);
        d.keys_saving = true;
        assert!(d.with_new_key().is_none());
        assert!(d.editable_keys().is_none());
        d.keys_saving = false;
        let (keys, at) = d.with_new_key().unwrap_or_default();
        assert_eq!(
            keys.iter().map(|k| k.name.as_str()).collect::<Vec<_>>(),
            ["a", "new"]
        );
        assert_eq!(at, 1);
        assert!(d.new_key_name.is_empty());
        assert_eq!(
            d.key_choice, None,
            "the choice moves only once the save succeeds"
        );

        assert_eq!(choice_after_removal(Some(2), 0), Some(1));
        assert_eq!(choice_after_removal(Some(0), 0), None);
        assert_eq!(choice_after_removal(Some(0), 1), Some(0));
    }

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
    fn jwt_alg_none_verify_and_bearer_prefix() {
        let res = inspect_jwt(&format!("Bearer {SAMPLE_JWT}")).unwrap();
        assert!(is_insecure_alg(&res.algorithm));
        assert!(inspect_jwt("a.b").is_err());
        assert!(inspect_jwt("").is_err());
        assert_eq!(strip_bearer("  bearer\tx.y.z "), "x.y.z");
        assert_eq!(strip_bearer("Bearé"), "Bearé");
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
    fn jwt_inspection_flags_insecure_sample_token() {
        let res = inspect_jwt(SAMPLE_JWT).unwrap();
        assert_eq!(res.algorithm, "none");
        assert!(res.signature_b64.is_empty());
        assert!(res.findings.iter().any(|f| f.code == "JWT-ALG-NONE"));
        assert!(res.findings.iter().any(|f| f.code == "JWT-EMPTY-SIG"));
        assert!(res.findings.iter().any(|f| f.code == "JWT-MISSING-EXP"));
    }

    #[test]
    fn jwt_resign_and_forge_cracks_weak_secret() {
        let mut overrides = Map::new();
        overrides.insert("role".to_string(), Value::String("admin".to_string()));
        let signed = resign_jwt_hs256(SAMPLE_JWT, &overrides, "secret").unwrap();

        let inspected = inspect_jwt(&signed).unwrap();
        assert_eq!(inspected.algorithm, "HS256");
        assert_eq!(inspected.payload_json["role"], "admin");
        assert!(!inspected.signature_b64.is_empty());

        let forged = forge_jwt_variants(&signed, &JwtForgeOptions::default()).unwrap();
        assert_eq!(forged.cracked_secret.as_deref(), Some("secret"));
        assert!(forged.variants.iter().any(|v| v.id == "alg-none-none"));
        assert!(
            forged
                .variants
                .iter()
                .any(|v| v.id == "weak-secret-resigned")
        );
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
        assert_eq!(app.shell.tabs[app.shell.active].focus, Pane::Decoder);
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

    #[test]
    fn claim_overrides_parser_validates_object() {
        assert!(parse_claim_overrides("").unwrap().is_empty());
        let map = parse_claim_overrides(r#"{"admin":true}"#).unwrap();
        assert_eq!(map.get("admin"), Some(&Value::Bool(true)));
        assert!(parse_claim_overrides("[1, 2]").is_err());
        assert!(parse_claim_overrides("{bad").is_err());
    }
}
