//! Decoder & JWT pane: byte-preserving transform pipeline with smart decode, plus live JWT
//! inspection, claim/secret forging, and active JWT variant attack execution.

use std::collections::{HashMap, HashSet};

use penta_proxy::active::AuditRequest;
use penta_proxy::decoder::is_printable_text;
use penta_proxy::intruder::{AttackContext, AttackControl};
use penta_proxy::jwt_attack::{
    JwtAttackReport, JwtForgeOptions, JwtForgeResult, JwtVariant, forge_jwt_variants,
    run_jwt_attack,
};
use penta_proxy::{
    DecoderBytes, DecoderPipelineResult, DecoderStep, JwtAuditFinding, JwtInspectionResult,
    inspect_jwt, run_decoder_pipeline, smart_decode,
};
use serde_json::{Map, Value};
use weft::kit::{Banner, Checkbox, MenuOption, Tone};
use weft::{Act, Align, Builtin, Cx, El, Family, col, el, row, text, text_area, wrap_row};

use crate::App;
use crate::http_text::parse_request;
use crate::panes::Pane;
use crate::ui::{self, Item, Kind, Size, Tokens, space};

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
    Tab,
    StepOp,
    InputView,
    OutputView,
    StepView(usize),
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
    GzipCompress,
    GzipDecompress,
    DeflateCompress,
    DeflateDecompress,
    UnicodeEscape,
    UnicodeUnescape,
    Md5,
    Sha1,
    Sha256,
    Sha512,
    HmacSha256,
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
    (StepKind::GzipCompress, "Gzip compress"),
    (StepKind::GzipDecompress, "Gzip decompress"),
    (StepKind::DeflateCompress, "Deflate compress"),
    (StepKind::DeflateDecompress, "Deflate decompress"),
    (StepKind::UnicodeEscape, "Unicode escape"),
    (StepKind::UnicodeUnescape, "Unicode unescape"),
    (StepKind::Md5, "MD5"),
    (StepKind::Sha1, "SHA-1"),
    (StepKind::Sha256, "SHA-256"),
    (StepKind::Sha512, "SHA-512"),
    (StepKind::HmacSha256, "HMAC-SHA256"),
];

impl StepKind {
    fn to_step(self, hmac_secret: &str) -> DecoderStep {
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
            Self::GzipCompress => DecoderStep::GzipCompress,
            Self::GzipDecompress => DecoderStep::GzipDecompress,
            Self::DeflateCompress => DecoderStep::DeflateCompress,
            Self::DeflateDecompress => DecoderStep::DeflateDecompress,
            Self::UnicodeEscape => DecoderStep::UnicodeEscape,
            Self::UnicodeUnescape => DecoderStep::UnicodeUnescape,
            Self::Md5 => DecoderStep::Md5,
            Self::Sha1 => DecoderStep::Sha1,
            Self::Sha256 => DecoderStep::Sha256,
            Self::Sha512 => DecoderStep::Sha512,
            Self::HmacSha256 => DecoderStep::HmacSha256 {
                secret: hmac_secret.to_string(),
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
    next_op: usize,
    hmac_secret: String,
    output_view: Option<ByteView>,
    step_views: HashMap<usize, ByteView>,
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
            next_op: 0,
            hmac_secret: "lab-secret".to_string(),
            output_view: None,
            step_views: HashMap::new(),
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
    }

    fn selected_step_kind(&self) -> StepKind {
        STEP_SPECS
            .get(self.next_op)
            .map_or(StepKind::UrlEncode, |(k, _)| *k)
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

    fn step_view(&self, index: usize, bytes: &[u8]) -> ByteView {
        self.step_views.get(&index).copied().unwrap_or_else(|| {
            if is_printable_text(bytes) {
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

pub fn opened(_app: &mut App, _act: &mut Act) {}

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

fn set_input(app: &mut App, value: &str) {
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

fn add_step(app: &mut App) {
    let d = &mut app.decoder;
    let step = d.selected_step_kind().to_step(&d.hmac_secret);
    d.steps.push(step);
    d.recompute_pipeline();
}

fn remove_step(app: &mut App, index: usize) {
    let d = &mut app.decoder;
    if index < d.steps.len() {
        d.steps.remove(index);
        d.step_views.clear();
        d.recompute_pipeline();
    }
}

fn clear_steps(app: &mut App) {
    let d = &mut app.decoder;
    d.steps.clear();
    d.step_views.clear();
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
    d.step_views.clear();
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
    d.step_views.clear();
    d.output_view = None;
    d.recompute_pipeline();
}

fn set_jwt_input(app: &mut App, value: &str) {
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

fn select_w<'a>(tk: &Tokens, options: impl IntoIterator<Item = &'a str>) -> f32 {
    let longest = options
        .into_iter()
        .map(|o| ui::text_w(tk.text.label.size, o))
        .fold(0.0, f32::max);
    (longest + space::LG + space::XXL).min(240.0)
}

fn segments_w(tk: &Tokens, labels: &[&str]) -> f32 {
    labels.iter().map(|l| button_w(tk, l, false)).sum::<f32>()
}

fn opener(which: Open) -> impl Fn(&mut App, bool) + 'static {
    move |s: &mut App, open: bool| s.decoder.open = open.then_some(which)
}

// ---- View ---------------------------------------------------------------------------------

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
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
        .child(toolbar(app, width, size, cx))
        .child(ui::divider(t))
        .child(body)
}

fn toolbar(app: &App, width: f32, size: Size, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let d = &app.decoder;
    const TABS: [&str; 2] = ["Pipeline", "JWT Workbench"];
    let active_tab = match d.tab {
        DecoderTab::Pipeline => 0,
        DecoderTab::Jwt => 1,
    };
    let tabs = ui::segmented("decoder-tab", "Decoder mode", TABS)
        .selected(Some(active_tab))
        .on_select(|s: &mut App, _, i| {
            s.decoder.tab = if i == 1 {
                DecoderTab::Jwt
            } else {
                DecoderTab::Pipeline
            };
            s.decoder.open = None;
        })
        .fold(size, d.open == Some(Open::Tab), opener(Open::Tab))
        .build(cx);
    let tabs_w = if size == Size::Compact {
        button_w(&tk, TABS[active_tab], true)
    } else {
        segments_w(&tk, &TABS)
    };

    let mut tb = ui::toolbar("decoder-toolbar", width).start(Item::new(tabs, tabs_w));

    match d.tab {
        DecoderTab::Pipeline => {
            let op_labels = STEP_SPECS.iter().map(|(_, l)| *l);
            let op_select = ui::select("decoder-op", "Transform step")
                .options(op_labels.clone())
                .selected(Some(d.next_op))
                .open(d.open == Some(Open::StepOp))
                .on_open(opener(Open::StepOp))
                .on_choose(|s: &mut App, i| {
                    s.decoder.next_op = i.min(STEP_SPECS.len().saturating_sub(1));
                })
                .max_w(220.0)
                .build(cx);
            let op_menu: Vec<MenuOption<App>> = STEP_SPECS
                .iter()
                .enumerate()
                .map(|(i, (_, label))| {
                    MenuOption::new(*label)
                        .checked(d.next_op == i)
                        .on_press(move |s: &mut App, _| s.decoder.next_op = i)
                })
                .collect();
            tb = tb.start(
                Item::new(op_select, select_w(&tk, op_labels))
                    .fold(2, MenuOption::new("Transform step").submenu(op_menu)),
            );

            if d.selected_step_kind() == StepKind::HmacSha256 {
                let secret_field = ui::field(
                    cx,
                    "decoder-hmac-secret",
                    "HMAC secret",
                    d.hmac_secret.clone(),
                )
                .placeholder("HMAC secret")
                .on_change(|s: &mut App, _, v| s.decoder.hmac_secret = v)
                .build(cx)
                .w(140.0);
                tb = tb.start(Item::new(secret_field, 140.0));
            }

            let add_btn = ui::button(cx, "decoder-add-step", "Add step", Kind::Quiet)
                .icon(Builtin::Plus)
                .on_press(|s: &mut App, _| add_step(s))
                .build(cx);
            tb = tb.start(Item::new(add_btn, button_w(&tk, "Add step", true)).fold(
                3,
                MenuOption::new("Add step").on_press(|s: &mut App, _| add_step(s)),
            ));

            let clear_btn = ui::button(cx, "decoder-clear-steps", "Clear steps", Kind::Ghost)
                .icon(Builtin::Trash)
                .disabled(d.steps.is_empty())
                .on_press(|s: &mut App, _| clear_steps(s))
                .build(cx);
            tb = tb.start(
                Item::new(clear_btn, button_w(&tk, "Clear steps", true)).fold(
                    1,
                    MenuOption::new("Clear steps")
                        .disabled(d.steps.is_empty())
                        .on_press(|s: &mut App, _| clear_steps(s)),
                ),
            );

            let smart_btn = ui::button(cx, "decoder-smart", "Smart Decode", Kind::Primary)
                .icon(Builtin::Search)
                .on_press(|s: &mut App, _| run_smart_decode(s))
                .build(cx);
            tb = tb.end(Item::new(smart_btn, button_w(&tk, "Smart Decode", true)));
        }
        DecoderTab::Jwt => {
            let override_err = parse_claim_overrides(&d.claim_overrides).is_err();
            let forge_btn = ui::button(cx, "decoder-jwt-forge", "Forge variants", Kind::Primary)
                .icon(Builtin::Play)
                .disabled(override_err || strip_bearer(&d.jwt_input).is_empty())
                .on_press(|s: &mut App, _| run_jwt_forge(s))
                .build(cx);
            tb = tb.end(Item::new(forge_btn, button_w(&tk, "Forge variants", true)));
        }
    }

    tb.build(app, cx)
}

fn pipeline_view(app: &App, size: Size, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let d = &app.decoder;
    let out_view = d.effective_output_view();
    let out_bytes = &d.pipeline_result.final_output.0;
    let (out_text, out_shown) = preview_text(out_bytes, out_view, MAX_OUTPUT_PREVIEW_BYTES);

    let input_toggle = ui::segmented("decoder-input-view", "Input format", ["Text", "Hex"])
        .selected(Some(usize::from(d.input_view == ByteView::Hex)))
        .on_select(|s: &mut App, _, i| {
            switch_input_view(
                s,
                if i == 1 {
                    ByteView::Hex
                } else {
                    ByteView::Text
                },
            );
        })
        .fold(
            size,
            d.open == Some(Open::InputView),
            opener(Open::InputView),
        )
        .build(cx);

    let input_region = col()
        .key("decoder-input-region")
        .w_full()
        .child(ui::section_header(
            cx,
            "decoder-input-head",
            "Input",
            [
                ui::tag(cx, input_size_label(d), Tone::Neutral),
                input_toggle,
            ],
        ))
        .child(
            text_area("decoder-input")
                .label("Decoder input")
                .value(&d.input)
                .placeholder(if d.input_view == ByteView::Hex {
                    "48 65 6c 6c 6f"
                } else {
                    "Paste text to encode, decode, or hash"
                })
                .family(Family::Mono)
                .font_size(ui::text::data_size(t))
                .color(t.colors.text_body)
                .spellcheck(false)
                .on_change(|s: &mut App, _, v: &str| set_input(s, v))
                .w_full()
                .h(140.0)
                .pad_xy(tk.inset, tk.block)
                .fill(ui::color::well(t)),
        );

    let output_toggle = ui::segmented("decoder-output-view", "Output format", ["Text", "Hex"])
        .selected(Some(usize::from(out_view == ByteView::Hex)))
        .on_select(|s: &mut App, _, i| {
            s.decoder.output_view = Some(if i == 1 {
                ByteView::Hex
            } else {
                ByteView::Text
            });
            s.decoder.open = None;
        })
        .fold(
            size,
            d.open == Some(Open::OutputView),
            opener(Open::OutputView),
        )
        .build(cx);

    let output_region = col()
        .key("decoder-output-region")
        .w_full()
        .child(ui::section_header(
            cx,
            "decoder-output-head",
            "Output",
            [
                ui::tag(cx, format!("{} B", out_bytes.len()), Tone::Neutral),
                output_toggle,
                ui::button(cx, "decoder-use-output", "Use as input", Kind::Ghost)
                    .disabled(out_bytes.is_empty())
                    .on_press(|s: &mut App, _| {
                        let bytes = s.decoder.pipeline_result.final_output.0.clone();
                        use_bytes_as_input(s, bytes);
                    })
                    .build(cx),
                ui::button(cx, "decoder-copy-output", "Copy", Kind::Quiet)
                    .icon(Builtin::Copy)
                    .disabled(out_bytes.is_empty())
                    .on_press(|s: &mut App, act| {
                        let d = &s.decoder;
                        act.copy(render_bytes(
                            &d.pipeline_result.final_output.0,
                            d.effective_output_view(),
                        ));
                        s.toast(Tone::Neutral, "Copied decoder output.");
                    })
                    .build(cx),
            ],
        ))
        .child(
            col()
                .key("decoder-output-well")
                .gap(space::SM)
                .w_full()
                .h(140.0)
                .scroll_y()
                .pad_xy(tk.inset, tk.block)
                .fill(ui::color::well(t))
                .child(if out_text.is_empty() {
                    ui::text::data_muted(t, "Output will appear here as you edit or add steps.")
                } else {
                    text(out_text)
                        .family(Family::Mono)
                        .font_size(ui::text::data_size(t))
                        .line_height(tk.text.label.line)
                        .color(t.colors.text_body)
                        .wrap(true)
                        .break_words(true)
                        .selectable()
                        .w_full()
                })
                .children(
                    (out_shown < out_bytes.len()).then(|| cut_note(t, out_shown, out_bytes.len())),
                ),
        );

    let io_pair = if size == Size::Compact {
        col()
            .w_full()
            .shrink(0.0)
            .child(input_region)
            .child(ui::divider(t))
            .child(output_region)
    } else {
        row()
            .w_full()
            .shrink(0.0)
            .child(input_region.w(0.0).grow(1.0))
            .child(ui::vdivider(t))
            .child(output_region.w(0.0).grow(1.0))
    };

    let mut content = col()
        .key("decoder-pipeline-scroll")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .child(io_pair)
        .child(ui::divider(t));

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

    // The transform chain: one row per step, its name on the inset and its remove at the end.
    let mut chain_bar = col().key("decoder-step-chain").w_full().shrink(0.0);

    if d.steps.is_empty() {
        chain_bar = chain_bar.child(row().w_full().pad_xy(tk.inset, tk.block).child(
            ui::text::label(
                t,
                "No transform steps in chain — add a step or click Smart Decode.",
            ),
        ));
    } else {
        for (idx, step) in d.steps.iter().enumerate() {
            let label = format!("{}. {}", idx + 1, step.label());
            if idx > 0 {
                chain_bar = chain_bar.child(ui::divider(t));
            }
            chain_bar = chain_bar.child(
                row()
                    .key(format!("decoder-chain-chip-{idx}"))
                    .w_full()
                    .h(tk.control_h + 2.0 * space::XS)
                    .pad_xy(tk.inset, 0.0)
                    .gap(tk.gap)
                    .align(Align::Center)
                    .child(
                        ui::text::body(t, label.clone())
                            .max_lines(1)
                            .tooltip(label)
                            .w(0.0)
                            .grow(1.0)
                            .min_w(0.0),
                    )
                    .child(
                        ui::icon_button(
                            cx,
                            &format!("decoder-remove-step-{idx}"),
                            &format!("Remove step {}", idx + 1),
                            Builtin::Close,
                        )
                        .on_press(move |s: &mut App, _| remove_step(s, idx))
                        .build(cx),
                    ),
            );
        }
    }

    content = content
        .child(ui::section_header(
            cx,
            "decoder-chain-head",
            "Transform chain",
            [ui::tag(
                cx,
                format!(
                    "{} {}",
                    d.steps.len(),
                    if d.steps.len() == 1 { "step" } else { "steps" }
                ),
                Tone::Neutral,
            )],
        ))
        .child(chain_bar);

    // Step-by-step intermediate preview
    if !d.pipeline_result.steps.is_empty() {
        content = content.child(ui::divider(t)).child(ui::section_header(
            cx,
            "decoder-trace-head",
            "Step-by-step preview",
            [],
        ));
        for st in &d.pipeline_result.steps {
            let idx = st.step_index;
            let bytes = &st.output.0;
            let sview = d.step_view(idx, bytes);
            let title = format!("Step {}: {}", idx + 1, st.label);

            let mut head_row = row()
                .w_full()
                .h(tk.control_h + 2.0 * space::XS)
                .pad_xy(tk.inset, 0.0)
                .gap(tk.gap)
                .align(Align::Center)
                .child(
                    ui::text::body_strong(t, title.clone())
                        .tooltip(title)
                        .min_w(0.0),
                )
                .child(ui::tag(cx, format!("{} B", bytes.len()), Tone::Neutral))
                .child(el().grow(1.0));

            if st.error.is_some() {
                head_row = head_row.child(ui::tag(cx, "error", Tone::Danger));
            } else {
                let toggle = ui::segmented(
                    &format!("decoder-step-view-{idx}"),
                    "Step format",
                    ["Text", "Hex"],
                )
                .selected(Some(usize::from(sview == ByteView::Hex)))
                .on_select(move |s: &mut App, _, i| {
                    s.decoder.step_views.insert(
                        idx,
                        if i == 1 {
                            ByteView::Hex
                        } else {
                            ByteView::Text
                        },
                    );
                    s.decoder.open = None;
                })
                .fold(
                    size,
                    d.open == Some(Open::StepView(idx)),
                    opener(Open::StepView(idx)),
                )
                .build(cx);
                head_row = head_row.child(toggle).child(
                    ui::button(
                        cx,
                        &format!("decoder-step-use-{idx}"),
                        "Use as input",
                        Kind::Ghost,
                    )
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
                );
            }

            let mut preview = col()
                .w_full()
                .pad_xy(tk.inset, tk.block)
                .gap(space::SM)
                .fill(ui::color::well(t));
            if let Some(err) = &st.error {
                preview = preview.child(
                    text(err.clone())
                        .family(Family::Mono)
                        .font_size(ui::text::data_size(t))
                        .line_height(tk.text.label.line)
                        .color(t.colors.danger)
                        .wrap(true)
                        .break_words(true)
                        .w_full(),
                );
            } else {
                let (shown, shown_len) = preview_text(bytes, sview, MAX_STEP_PREVIEW_BYTES);
                preview = preview
                    .child(
                        text(shown)
                            .family(Family::Mono)
                            .font_size(ui::text::data_size(t))
                            .line_height(tk.text.label.line)
                            .color(t.colors.text_muted)
                            .wrap(true)
                            .break_words(true)
                            .selectable()
                            .w_full(),
                    )
                    .children(
                        (shown_len < bytes.len()).then(|| cut_note(t, shown_len, bytes.len())),
                    );
            }

            content = content
                .child(
                    col()
                        .key(format!("decoder-trace-step-{idx}"))
                        .w_full()
                        .shrink(0.0)
                        .child(head_row)
                        .child(preview),
                )
                .child(ui::divider(t));
        }
    }

    content
}

fn jwt_view(app: &App, size: Size, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let d = &app.decoder;

    let mut content = col()
        .key("decoder-jwt-scroll")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .child(ui::section_header(
            cx,
            "decoder-jwt-input-head",
            "JWT token (raw or Bearer prefix)",
            [],
        ))
        .child(
            text_area("decoder-jwt-input")
                .label("JWT token input")
                .value(&d.jwt_input)
                .placeholder("eyJhbGciOi...")
                .family(Family::Mono)
                .font_size(ui::text::data_size(t))
                .color(t.colors.text_body)
                .spellcheck(false)
                .on_change(|s: &mut App, _, v: &str| set_jwt_input(s, v))
                .w_full()
                .h(96.0)
                .pad_xy(tk.inset, tk.block)
                .fill(ui::color::well(t)),
        )
        .child(ui::divider(t));

    match &d.jwt_result {
        Err(err) => {
            content = content.child(
                col().w_full().shrink(0.0).pad_xy(tk.inset, tk.block).child(
                    Banner::callout("decoder-jwt-error", Tone::Danger, err.clone())
                        .title("Invalid JWT")
                        .build(cx),
                ),
            );
        }
        Ok(res) => {
            content = content.child(jwt_inspection_section(res, size, cx));
        }
    }

    content = content
        .child(ui::divider(t))
        .child(jwt_forge_section(app, size, cx))
        .child(ui::divider(t))
        .child(jwt_attack_section(app, cx));

    content
}

fn jwt_inspection_section(res: &JwtInspectionResult, size: Size, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);

    let alg_tone = if is_insecure_alg(&res.algorithm) {
        Tone::Danger
    } else {
        Tone::Accent
    };
    let sig_status = if res.signature_b64.is_empty() {
        ("empty signature", Tone::Danger)
    } else {
        ("signed", Tone::Success)
    };
    let exp_status = match res.expired {
        None => ("exp: none", Tone::Warning),
        Some(true) => ("expired", Tone::Warning),
        Some(false) => ("active", Tone::Success),
    };
    let findings_tone = if res.findings.is_empty() {
        Tone::Success
    } else if res.findings.iter().any(|f| f.severity == "high") {
        Tone::Danger
    } else {
        Tone::Warning
    };

    let status_strip = wrap_row()
        .key("decoder-jwt-badges")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.block)
        .gap(tk.gap)
        .align(Align::Center)
        .child(ui::tag(cx, format!("alg: {}", res.algorithm), alg_tone))
        .child(ui::tag(cx, sig_status.0, sig_status.1))
        .child(ui::tag(cx, exp_status.0, exp_status.1))
        .child(ui::tag(
            cx,
            format!("{} audit checks flagged", res.findings.len()),
            findings_tone,
        ));

    let mut out = col().w_full().shrink(0.0).child(status_strip);

    if !res.findings.is_empty() {
        let mut findings_col = col()
            .key("decoder-jwt-findings")
            .w_full()
            .shrink(0.0)
            .pad_xy(tk.inset, space::SM)
            .gap(space::SM);
        for (i, finding) in res.findings.iter().enumerate() {
            findings_col = findings_col.child(jwt_finding_row(finding, i, cx));
        }
        out = out.child(findings_col);
    }

    let header_pretty =
        serde_json::to_string_pretty(&res.header_json).unwrap_or_else(|_| "{}".to_string());
    let payload_pretty =
        serde_json::to_string_pretty(&res.payload_json).unwrap_or_else(|_| "{}".to_string());

    let header_copy = header_pretty.clone();
    let payload_copy = payload_pretty.clone();

    let header_box = col()
        .key("decoder-jwt-header-box")
        .w_full()
        .child(ui::section_header(
            cx,
            "decoder-jwt-header-head",
            "Header JSON",
            [
                ui::button(cx, "decoder-jwt-copy-header", "Copy", Kind::Ghost)
                    .icon(Builtin::Copy)
                    .on_press(move |s: &mut App, act| {
                        act.copy(header_copy.clone());
                        s.toast(Tone::Neutral, "Copied JWT header JSON.");
                    })
                    .build(cx),
            ],
        ))
        .child(
            col()
                .w_full()
                .pad_xy(tk.inset, tk.block)
                .fill(ui::color::well(t))
                .child(
                    text(header_pretty)
                        .family(Family::Mono)
                        .font_size(ui::text::data_size(t))
                        .line_height(tk.text.label.line)
                        .color(t.colors.text_body)
                        .wrap(true)
                        .break_words(true)
                        .selectable()
                        .w_full(),
                ),
        );

    let payload_box = col()
        .key("decoder-jwt-payload-box")
        .w_full()
        .child(ui::section_header(
            cx,
            "decoder-jwt-payload-head",
            "Payload Claims JSON",
            [
                ui::button(cx, "decoder-jwt-copy-payload", "Copy", Kind::Ghost)
                    .icon(Builtin::Copy)
                    .on_press(move |s: &mut App, act| {
                        act.copy(payload_copy.clone());
                        s.toast(Tone::Neutral, "Copied JWT payload JSON.");
                    })
                    .build(cx),
            ],
        ))
        .child(
            col()
                .w_full()
                .pad_xy(tk.inset, tk.block)
                .fill(ui::color::well(t))
                .child(
                    text(payload_pretty)
                        .family(Family::Mono)
                        .font_size(ui::text::data_size(t))
                        .line_height(tk.text.label.line)
                        .color(t.colors.text_body)
                        .wrap(true)
                        .break_words(true)
                        .selectable()
                        .w_full(),
                ),
        );

    let json_pair = if size == Size::Compact {
        col()
            .w_full()
            .child(header_box)
            .child(ui::divider(t))
            .child(payload_box)
    } else {
        row()
            .w_full()
            .child(header_box.w(0.0).grow(1.0))
            .child(ui::vdivider(t))
            .child(payload_box.w(0.0).grow(1.0))
    };

    out.child(ui::divider(t)).child(json_pair)
}

fn jwt_finding_row(finding: &JwtAuditFinding, index: usize, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let tone = severity_tone(&finding.severity);
    let tint = match tone {
        Tone::Danger => t.colors.danger.with_alpha(0.08),
        Tone::Warning => t.colors.warning.with_alpha(0.10),
        _ => ui::color::well(t),
    };
    row()
        .key(format!("decoder-jwt-finding-{index}"))
        .w_full()
        .pad_xy(space::MD, space::SM)
        .gap(tk.gap)
        .align(Align::Center)
        .fill(tint)
        .radius(tk.radius.control)
        .child(ui::tag(
            cx,
            format!("{} · {}", finding.code, finding.severity),
            tone,
        ))
        .child(ui::text::body(t, finding.message.clone()).w(0.0).grow(1.0))
}

fn jwt_forge_section(app: &App, size: Size, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let d = &app.decoder;
    let override_problem = parse_claim_overrides(&d.claim_overrides).err();

    let mut out = col()
        .key("decoder-jwt-forge-section")
        .w_full()
        .shrink(0.0)
        .child(ui::section_header(
            cx,
            "decoder-jwt-forge-head",
            "Forge & Re-sign",
            [],
        ));

    let overrides_col = col()
        .w_full()
        .gap(space::XS)
        .child(ui::text::label(t, "Claim overrides (JSON object)"))
        .child(
            text_area("decoder-jwt-overrides")
                .label("JWT claim overrides")
                .value(&d.claim_overrides)
                .placeholder(r#"{"role": "admin"}"#)
                .family(Family::Mono)
                .font_size(ui::text::data_size(t))
                .color(t.colors.text_body)
                .spellcheck(false)
                .on_change(|s: &mut App, _, v: &str| s.decoder.claim_overrides = v.to_string())
                .w_full()
                .h(84.0)
                .pad_xy(space::MD, space::SM)
                .fill(ui::color::well(t))
                .radius(tk.radius.control),
        );

    let pem_col = col()
        .w_full()
        .gap(space::XS)
        .child(ui::text::label(
            t,
            "Public key PEM (RS/ES → HS256 confusion)",
        ))
        .child(
            text_area("decoder-jwt-pem")
                .label("JWT public key PEM")
                .value(&d.public_key_pem)
                .placeholder("-----BEGIN PUBLIC KEY-----")
                .family(Family::Mono)
                .font_size(ui::text::data_size(t))
                .color(t.colors.text_body)
                .spellcheck(false)
                .on_change(|s: &mut App, _, v: &str| s.decoder.public_key_pem = v.to_string())
                .w_full()
                .h(84.0)
                .pad_xy(space::MD, space::SM)
                .fill(ui::color::well(t))
                .radius(tk.radius.control),
        );

    let secrets_col = col()
        .w_full()
        .gap(space::XS)
        .child(ui::text::label(
            t,
            "Extra HMAC secrets to brute-force (one per line)",
        ))
        .child(
            text_area("decoder-jwt-secrets")
                .label("JWT extra HMAC secrets")
                .value(&d.extra_secrets)
                .placeholder("my-secret\nstaging-jwt-key")
                .family(Family::Mono)
                .font_size(ui::text::data_size(t))
                .color(t.colors.text_body)
                .spellcheck(false)
                .on_change(|s: &mut App, _, v: &str| s.decoder.extra_secrets = v.to_string())
                .w_full()
                .h(84.0)
                .pad_xy(space::MD, space::SM)
                .fill(ui::color::well(t))
                .radius(tk.radius.control),
        );

    let callback_and_resign = col()
        .w_full()
        .gap(space::SM)
        .child(
            col()
                .w_full()
                .gap(space::XS)
                .child(ui::text::label(t, "Callback URL (jku / x5u)"))
                .child(
                    ui::field(
                        cx,
                        "decoder-jwt-callback",
                        "Callback URL",
                        d.callback_url.clone(),
                    )
                    .placeholder("https://…")
                    .on_change(|s: &mut App, _, v| s.decoder.callback_url = v)
                    .build(cx)
                    .w_full(),
                ),
        )
        .child(
            col()
                .w_full()
                .gap(space::XS)
                .child(ui::text::label(t, "Direct HS256 re-sign secret"))
                .child(
                    row()
                        .w_full()
                        .gap(tk.gap)
                        .align(Align::Center)
                        .child(
                            ui::field(
                                cx,
                                "decoder-jwt-resign-secret",
                                "HS256 secret",
                                d.resign_secret.clone(),
                            )
                            .placeholder("secret")
                            .on_change(|s: &mut App, _, v| s.decoder.resign_secret = v)
                            .build(cx)
                            .w(0.0)
                            .grow(1.0),
                        )
                        .child(
                            ui::button(cx, "decoder-jwt-resign-btn", "Re-sign HS256", Kind::Quiet)
                                .disabled(
                                    override_problem.is_some()
                                        || strip_bearer(&d.jwt_input).is_empty(),
                                )
                                .on_press(|s: &mut App, _| run_jwt_resign(s))
                                .build(cx)
                                .shrink(0.0),
                        ),
                ),
        );

    let pair1 = if size == Size::Compact {
        col()
            .w_full()
            .gap(tk.block)
            .child(overrides_col)
            .child(pem_col)
    } else {
        row()
            .w_full()
            .gap(tk.block)
            .child(overrides_col.w(0.0).grow(1.0))
            .child(pem_col.w(0.0).grow(1.0))
    };
    let pair2 = if size == Size::Compact {
        col()
            .w_full()
            .gap(tk.block)
            .child(secrets_col)
            .child(callback_and_resign)
    } else {
        row()
            .w_full()
            .gap(tk.block)
            .child(secrets_col.w(0.0).grow(1.0))
            .child(callback_and_resign.w(0.0).grow(1.0))
    };

    let mut form_body = col()
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block)
        .child(pair1)
        .child(pair2);

    if let Some(err) = override_problem.or_else(|| d.forge_error.clone()) {
        form_body = form_body.child(
            Banner::callout("decoder-jwt-forge-error", Tone::Danger, err)
                .title("Forge error")
                .build(cx),
        );
    }

    if let Some(resigned) = &d.resigned_token {
        let copy_tok = resigned.clone();
        let load_tok = resigned.clone();
        form_body = form_body.child(
            col()
                .key("decoder-jwt-resigned")
                .w_full()
                .pad_xy(space::MD, space::SM)
                .gap(space::SM)
                .fill(ui::color::well(t))
                .radius(tk.radius.control)
                .child(
                    row()
                        .w_full()
                        .gap(tk.gap)
                        .align(Align::Center)
                        .child(ui::tag(cx, "Re-signed HS256 token", Tone::Success))
                        .child(el().grow(1.0))
                        .child(
                            ui::button(cx, "decoder-jwt-resigned-load", "Inspect", Kind::Ghost)
                                .on_press(move |s: &mut App, _| set_jwt_input(s, &load_tok))
                                .build(cx),
                        )
                        .child(
                            ui::button(cx, "decoder-jwt-resigned-copy", "Copy token", Kind::Quiet)
                                .icon(Builtin::Copy)
                                .on_press(move |s: &mut App, act| {
                                    act.copy(copy_tok.clone());
                                    s.toast(Tone::Neutral, "Copied re-signed JWT.");
                                })
                                .build(cx),
                        ),
                )
                .child(
                    text(resigned.clone())
                        .family(Family::Mono)
                        .font_size(ui::text::data_size(t))
                        .line_height(tk.text.label.line)
                        .color(t.colors.text_body)
                        .wrap(true)
                        .break_words(true)
                        .selectable()
                        .w_full(),
                ),
        );
    }

    if let Some(forged) = &d.forged {
        if let Some(secret) = &forged.cracked_secret {
            form_body = form_body.child(
                Banner::callout(
                    "decoder-jwt-cracked",
                    Tone::Danger,
                    format!("The token is signed with HMAC secret \"{secret}\"."),
                )
                .title("Signing secret cracked")
                .build(cx),
            );
        }
        let chosen_count = d.chosen_variants().len();
        let jwks_copy = forged.jwks_json.clone();
        let mut variants_head = row()
            .w_full()
            .gap(tk.gap)
            .align(Align::Center)
            .child(ui::text::body_strong(
                t,
                format!(
                    "Forged variants · {chosen_count} of {} selected",
                    forged.variants.len()
                ),
            ))
            .child(el().grow(1.0));
        if !forged.jwks_json.is_empty() {
            variants_head = variants_head.child(
                ui::button(cx, "decoder-jwt-copy-jwks", "Copy JWKS", Kind::Quiet)
                    .icon(Builtin::Copy)
                    .on_press(move |s: &mut App, act| {
                        act.copy(jwks_copy.clone());
                        s.toast(Tone::Neutral, "Copied JWKS JSON.");
                    })
                    .build(cx),
            );
        }
        form_body = form_body.child(variants_head);

        let mut list = col().key("decoder-jwt-variants").w_full();
        for (i, variant) in forged.variants.iter().enumerate() {
            let included = !d.excluded_variants.contains(&variant.id);
            let vid = variant.id.clone();
            let copy_tok = variant.token.clone();
            let load_tok = variant.token.clone();
            list = list
                .child(
                    row()
                        .key(format!("decoder-jwt-variant-{i}"))
                        .w_full()
                        .pad_xy(0.0, space::SM)
                        .gap(tk.gap)
                        .align(Align::Center)
                        .child(
                            Checkbox::new(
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
                                    ui::text::caption(t, variant.description.clone())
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
                            ui::button(
                                cx,
                                &format!("decoder-jwt-var-copy-{i}"),
                                "Copy token",
                                Kind::Quiet,
                            )
                            .icon(Builtin::Copy)
                            .on_press(move |s: &mut App, act| {
                                act.copy(copy_tok.clone());
                                s.toast(Tone::Neutral, "Copied forged JWT token.");
                            })
                            .build(cx)
                            .shrink(0.0),
                        ),
                )
                .child(ui::divider(t));
        }
        form_body = form_body.child(list);
    }

    out = out.child(form_body);
    out
}

fn jwt_attack_section(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let d = &app.decoder;
    let chosen_len = d.chosen_variants().len();

    let mut body = col()
        .key("decoder-jwt-attack-body")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block)
        .child(ui::text::body(
            t,
            "Each selected forged variant replaces the token in this request through workspace scope and pacing.",
        ))
        .child(
            col()
                .w_full()
                .gap(space::XS)
                .child(ui::text::label(
                    t,
                    "Target origin (used when the request line has only a path)",
                ))
                .child(
                    ui::field(
                        cx,
                        "decoder-jwt-origin",
                        "Target origin",
                        d.attack_origin.clone(),
                    )
                    .placeholder("https://app.example")
                    .on_change(|s: &mut App, _, v| s.decoder.attack_origin = v)
                    .build(cx)
                    .w_full(),
                ),
        )
        .child(
            col()
                .w_full()
                .gap(space::XS)
                .child(ui::text::label(t, "Raw HTTP target request"))
                .child(
                    text_area("decoder-jwt-raw-request")
                        .label("JWT target raw request")
                        .value(&d.attack_raw)
                        .placeholder("GET /api/me HTTP/1.1\nHost: app.example\nAuthorization: Bearer eyJ…")
                        .family(Family::Mono)
                        .font_size(ui::text::data_size(t))
                        .color(t.colors.text_body)
                        .spellcheck(false)
                        .on_change(|s: &mut App, _, v: &str| s.decoder.attack_raw = v.to_string())
                        .w_full()
                        .h(120.0)
                        .pad_xy(space::MD, space::SM)
                        .fill(ui::color::well(t))
                        .radius(tk.radius.control),
                ),
        )
        .child(
            row()
                .w_full()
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
                .child(ui::text::caption(
                    t,
                    if chosen_len == 0 {
                        "Forge variants above first to enable active replay."
                    } else {
                        "Accepted variants are saved as workspace findings."
                    },
                )),
        );

    if let Some(report) = &d.attack_report {
        if let Some(err) = &report.error {
            body = body.child(
                Banner::callout("decoder-jwt-attack-err", Tone::Danger, err.clone())
                    .title("Attack error")
                    .build(cx),
            );
        }
        if report.inconclusive {
            body = body.child(
                Banner::callout(
                    "decoder-jwt-attack-inconclusive",
                    Tone::Warning,
                    "The endpoint answers the same with a tampered signature; pick a request that needs the token.",
                )
                .title("Inconclusive")
                .build(cx),
            );
        }
        let accepted = report.results.iter().filter(|r| r.accepted).count();
        let baseline_str = report.baseline.as_ref().map_or_else(
            || "Valid token: no response".to_string(),
            |p| format!("Valid token: {} · {} B", p.status, p.length),
        );
        let control_str = report.control.as_ref().map_or_else(
            || "Tampered signature: no response".to_string(),
            |p| format!("Tampered signature: {} · {} B", p.status, p.length),
        );
        body = body.child(
            wrap_row()
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(ui::tag(cx, baseline_str, Tone::Neutral))
                .child(ui::tag(cx, control_str, Tone::Neutral))
                .child(ui::tag(
                    cx,
                    format!("{accepted} accepted · {} findings", report.findings.len()),
                    if accepted > 0 {
                        Tone::Danger
                    } else {
                        Tone::Success
                    },
                )),
        );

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
            table = table
                .child(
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
                            if res.accepted { "accepted" } else { "rejected" },
                            if res.accepted {
                                Tone::Danger
                            } else {
                                Tone::Neutral
                            },
                        )),
                )
                .child(ui::divider(t));
        }
        body = body.child(table);
    }

    col()
        .key("decoder-jwt-attack-section")
        .w_full()
        .shrink(0.0)
        .child(ui::section_header(
            cx,
            "decoder-jwt-attack-head",
            "Target request attack",
            [],
        ))
        .child(body)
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
            let res = one(b"", kind.to_step("k"));
            let decompress = matches!(kind, StepKind::GzipDecompress | StepKind::DeflateDecompress);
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
    fn claim_overrides_parser_validates_object() {
        assert!(parse_claim_overrides("").unwrap().is_empty());
        let map = parse_claim_overrides(r#"{"admin":true}"#).unwrap();
        assert_eq!(map.get("admin"), Some(&Value::Bool(true)));
        assert!(parse_claim_overrides("[1, 2]").is_err());
        assert!(parse_claim_overrides("{bad").is_err());
    }
}
