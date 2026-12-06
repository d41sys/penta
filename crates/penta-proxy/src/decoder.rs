//! Multi-step Decoder / Encoder / Cryptographic Hash / JWT Inspector engine
//! (Burp Decoder + CyberChef + jwt_tool parity).

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

const MAX_DECODER_STEPS: usize = 32;
const MAX_DECODER_OUTPUT_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DecoderStep {
    UrlEncode,
    UrlDecode,
    Base64Encode,
    Base64Decode,
    Base64UrlEncode,
    Base64UrlDecode,
    HexEncode,
    HexDecode,
    HtmlEncode,
    HtmlDecode,
    UnicodeEscape,
    UnicodeUnescape,
    GzipBase64Compress,
    GzipBase64Decompress,
    Sha256Hex,
    HmacSha256Hex { secret: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecoderStepOutput {
    pub step_index: usize,
    pub label: String,
    pub output: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecoderPipelineResult {
    pub final_output: String,
    pub steps: Vec<DecoderStepOutput>,
}

/// Run a multi-step chain of encoding/decoding/hashing transforms, recording each intermediate output.
#[must_use]
pub fn run_decoder_pipeline(input: &str, steps: &[DecoderStep]) -> DecoderPipelineResult {
    if input.len() > MAX_DECODER_OUTPUT_BYTES {
        return DecoderPipelineResult {
            final_output: String::new(),
            steps: vec![DecoderStepOutput {
                step_index: 0,
                label: "InputLimit".to_string(),
                output: String::new(),
                error: Some(format!(
                    "Decoder input size ({} bytes) exceeds maximum of {MAX_DECODER_OUTPUT_BYTES} bytes",
                    input.len()
                )),
            }],
        };
    }
    if steps.len() > MAX_DECODER_STEPS {
        return DecoderPipelineResult {
            final_output: input.to_string(),
            steps: vec![DecoderStepOutput {
                step_index: 0,
                label: "StepLimit".to_string(),
                output: input.to_string(),
                error: Some(format!(
                    "Decoder pipeline length ({}) exceeds maximum of {MAX_DECODER_STEPS} steps",
                    steps.len()
                )),
            }],
        };
    }

    let mut current = input.to_string();
    let mut trace = Vec::with_capacity(steps.len());

    for (idx, step) in steps.iter().enumerate() {
        let label = format!("{step:?}");
        match apply_step(&current, step) {
            Ok(next) if next.len() > MAX_DECODER_OUTPUT_BYTES => {
                trace.push(DecoderStepOutput {
                    step_index: idx,
                    label,
                    output: current.clone(),
                    error: Some(format!(
                        "Decoder step output exceeded maximum of {MAX_DECODER_OUTPUT_BYTES} bytes"
                    )),
                });
                break;
            }
            Ok(next) => {
                current = next;
                trace.push(DecoderStepOutput {
                    step_index: idx,
                    label,
                    output: current.clone(),
                    error: None,
                });
            }
            Err(err) => {
                trace.push(DecoderStepOutput {
                    step_index: idx,
                    label,
                    output: current.clone(),
                    error: Some(err),
                });
                break;
            }
        }
    }

    DecoderPipelineResult {
        final_output: current,
        steps: trace,
    }
}

fn check_projected_len(projected: usize) -> Result<(), String> {
    if projected > MAX_DECODER_OUTPUT_BYTES {
        return Err(format!(
            "Decoder step output would exceed maximum of {MAX_DECODER_OUTPUT_BYTES} bytes"
        ));
    }
    Ok(())
}

fn apply_step(input: &str, step: &DecoderStep) -> Result<String, String> {
    match step {
        DecoderStep::UrlEncode => url_encode_bounded(input),
        DecoderStep::UrlDecode => Ok(url_decode(input)),
        DecoderStep::Base64Encode => {
            check_projected_len(input.len().div_ceil(3).saturating_mul(4))?;
            Ok(B64_STD.encode(input.as_bytes()))
        }
        DecoderStep::Base64Decode => {
            let bytes = B64_STD
                .decode(input.trim())
                .map_err(|e| format!("Base64 decode failed: {e}"))?;
            check_projected_len(bytes.len())?;
            Ok(String::from_utf8_lossy(&bytes).into_owned())
        }
        DecoderStep::Base64UrlEncode => {
            check_projected_len(input.len().div_ceil(3).saturating_mul(4))?;
            Ok(B64_URL.encode(input.as_bytes()))
        }
        DecoderStep::Base64UrlDecode => {
            let cleaned = input.trim().trim_end_matches('=');
            let bytes = B64_URL
                .decode(cleaned)
                .map_err(|e| format!("Base64URL decode failed: {e}"))?;
            check_projected_len(bytes.len())?;
            Ok(String::from_utf8_lossy(&bytes).into_owned())
        }
        DecoderStep::HexEncode => {
            check_projected_len(input.len().saturating_mul(2))?;
            Ok(hex::encode(input.as_bytes()))
        }
        DecoderStep::HexDecode => {
            let clean: String = input.chars().filter(|c| !c.is_whitespace()).collect();
            let bytes = hex::decode(clean).map_err(|e| format!("Hex decode failed: {e}"))?;
            check_projected_len(bytes.len())?;
            Ok(String::from_utf8_lossy(&bytes).into_owned())
        }
        DecoderStep::HtmlEncode => html_encode_bounded(input),
        DecoderStep::HtmlDecode => Ok(html_decode(input)),
        DecoderStep::UnicodeEscape => unicode_escape_bounded(input),
        DecoderStep::UnicodeUnescape => Ok(unicode_unescape(input)),
        DecoderStep::GzipBase64Compress => {
            let mut enc = GzEncoder::new(Vec::new(), Compression::default());
            enc.write_all(input.as_bytes())
                .map_err(|e| format!("Gzip compress failed: {e}"))?;
            let bytes = enc
                .finish()
                .map_err(|e| format!("Gzip finish failed: {e}"))?;
            check_projected_len(bytes.len().div_ceil(3).saturating_mul(4))?;
            Ok(B64_STD.encode(bytes))
        }
        DecoderStep::GzipBase64Decompress => {
            let raw = B64_STD
                .decode(input.trim())
                .map_err(|e| format!("Base64 input invalid: {e}"))?;
            let dec = GzDecoder::new(raw.as_slice());
            let mut out = Vec::new();
            let limit_plus_one = (MAX_DECODER_OUTPUT_BYTES + 1) as u64;
            dec.take(limit_plus_one)
                .read_to_end(&mut out)
                .map_err(|e| format!("Gzip decompress failed: {e}"))?;
            if out.len() > MAX_DECODER_OUTPUT_BYTES {
                return Err(format!(
                    "Gzip decompressed payload exceeded maximum of {MAX_DECODER_OUTPUT_BYTES} bytes"
                ));
            }
            Ok(String::from_utf8_lossy(&out).into_owned())
        }
        DecoderStep::Sha256Hex => {
            let mut h = Sha256::new();
            h.update(input.as_bytes());
            Ok(hex::encode(h.finalize()))
        }
        DecoderStep::HmacSha256Hex { secret } => Ok(hex::encode(hmac_sha256(
            secret.as_bytes(),
            input.as_bytes(),
        ))),
    }
}

fn html_encode_bounded(input: &str) -> Result<String, String> {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        let piece = match ch {
            '&' => "&amp;",
            '<' => "&lt;",
            '>' => "&gt;",
            '"' => "&quot;",
            '\'' => "&#39;",
            _ => {
                check_projected_len(out.len().saturating_add(ch.len_utf8()))?;
                out.push(ch);
                continue;
            }
        };
        check_projected_len(out.len().saturating_add(piece.len()))?;
        out.push_str(piece);
    }
    Ok(out)
}

/// Single-pass HTML entity decoder supporting named entities (`&amp;`, `&lt;`, `&gt;`,
/// `&quot;`, `&apos;`, `&nbsp;`), decimal `&#NNN;`, and hex `&#xHHH;` without double-decoding.
fn html_decode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp_idx) = rest.find('&') {
        out.push_str(&rest[..amp_idx]);
        let after_amp = &rest[amp_idx + 1..];
        if let Some(semi_idx) = after_amp.find(';')
            && semi_idx > 0
            && semi_idx <= 12
            && let Some(decoded) = decode_html_entity(&after_amp[..semi_idx])
        {
            out.push(decoded);
            rest = &after_amp[semi_idx + 1..];
            continue;
        }
        out.push('&');
        rest = after_amp;
    }
    out.push_str(rest);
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

fn unicode_escape_bounded(input: &str) -> Result<String, String> {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if ch.is_ascii() && !ch.is_control() {
            check_projected_len(out.len().saturating_add(1))?;
            out.push(ch);
        } else if u32::from(ch) <= 0xFFFF {
            check_projected_len(out.len().saturating_add(6))?;
            let _ = write!(out, "\\u{:04x}", u32::from(ch));
        } else {
            check_projected_len(out.len().saturating_add(12))?;
            let mut units = [0_u16; 2];
            for unit in ch.encode_utf16(&mut units) {
                let _ = write!(out, "\\u{unit:04x}");
            }
        }
    }
    Ok(out)
}

fn unicode_unescape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\\' && chars.get(i + 1) == Some(&'u') {
            // Support braced form: \u{1f525}
            if chars.get(i + 2) == Some(&'{') {
                if let Some(rel_end) = chars[i + 3..].iter().take(7).position(|&c| c == '}') {
                    let hex_digits: String = chars[i + 3..i + 3 + rel_end].iter().collect();
                    if !hex_digits.is_empty()
                        && let Ok(code) = u32::from_str_radix(&hex_digits, 16)
                        && let Some(ch) = char::from_u32(code)
                    {
                        out.push(ch);
                        i += 4 + rel_end;
                        continue;
                    }
                }
            } else if i + 5 < chars.len() {
                let hex_digits: String = chars[i + 2..i + 6].iter().collect();
                if let Ok(unit) = u16::from_str_radix(&hex_digits, 16) {
                    // Check UTF-16 surrogate pair: \uD800..\uDBFF followed by \uDC00..\uDFFF
                    if (0xD800..=0xDBFF).contains(&unit)
                        && i + 11 < chars.len()
                        && chars[i + 6] == '\\'
                        && chars[i + 7] == 'u'
                    {
                        let low_hex: String = chars[i + 8..i + 12].iter().collect();
                        if let Ok(low) = u16::from_str_radix(&low_hex, 16)
                            && (0xDC00..=0xDFFF).contains(&low)
                        {
                            let code = 0x10000
                                + ((u32::from(unit) - 0xD800) << 10)
                                + (u32::from(low) - 0xDC00);
                            if let Some(ch) = char::from_u32(code) {
                                out.push(ch);
                                i += 12;
                                continue;
                            }
                        }
                    } else if let Some(ch) = char::from_u32(u32::from(unit)) {
                        out.push(ch);
                        i += 6;
                        continue;
                    }
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = [0_u8; 64];
    if key.len() > 64 {
        let mut h = Sha256::new();
        h.update(key);
        k[..32].copy_from_slice(&h.finalize());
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
    let oh = outer.finalize();
    let mut out = [0_u8; 32];
    out.copy_from_slice(&oh);
    out
}

fn url_encode_bounded(input: &str) -> Result<String, String> {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            check_projected_len(out.len().saturating_add(1))?;
            out.push(char::from(b));
        } else {
            check_projected_len(out.len().saturating_add(3))?;
            let _ = write!(out, "%{b:02X}");
        }
    }
    Ok(out)
}

fn url_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(h) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(v) = u8::from_str_radix(h, 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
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

    #[test]
    fn decoder_pipeline_and_jwt_inspector_work() -> Result<(), Box<dyn std::error::Error>> {
        let res = run_decoder_pipeline(
            "hello world",
            &[
                DecoderStep::UrlEncode,
                DecoderStep::Base64Encode,
                DecoderStep::Base64Decode,
                DecoderStep::UrlDecode,
            ],
        );
        assert_eq!(res.final_output, "hello world");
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
    fn covers_all_decoder_steps_unicode_surrogates_and_html_entities() {
        let round_trip = run_decoder_pipeline(
            "café 🔥 <tag attr='1'>&\"ok\"",
            &[
                DecoderStep::Base64UrlEncode,
                DecoderStep::Base64UrlDecode,
                DecoderStep::HexEncode,
                DecoderStep::HexDecode,
                DecoderStep::HtmlEncode,
                DecoderStep::HtmlDecode,
                DecoderStep::UnicodeEscape,
                DecoderStep::UnicodeUnescape,
                DecoderStep::GzipBase64Compress,
                DecoderStep::GzipBase64Decompress,
            ],
        );
        assert!(round_trip.steps.iter().all(|s| s.error.is_none()));
        assert_eq!(round_trip.final_output, "café 🔥 <tag attr='1'>&\"ok\"");

        // Braced unicode unescape and surrogate pair check
        let esc = run_decoder_pipeline("🔥", &[DecoderStep::UnicodeEscape]);
        assert_eq!(esc.final_output, "\\ud83d\\udd25");
        let unesc_braced = run_decoder_pipeline("\\u{1f525}", &[DecoderStep::UnicodeUnescape]);
        assert_eq!(unesc_braced.final_output, "🔥");

        // HTML entities: &apos;, decimal, hex, and no double-decoding
        let html = run_decoder_pipeline(
            "&apos;&#60;&#x3E;&#x1F525;&amp;lt;",
            &[DecoderStep::HtmlDecode],
        );
        assert_eq!(html.final_output, "'<>🔥&lt;");

        // SHA-256 and HMAC-SHA256
        let sha = run_decoder_pipeline("abc", &[DecoderStep::Sha256Hex]);
        assert_eq!(
            sha.final_output,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let hmac = run_decoder_pipeline(
            "The quick brown fox jumps over the lazy dog",
            &[DecoderStep::HmacSha256Hex {
                secret: "key".to_string(),
            }],
        );
        assert_eq!(
            hmac.final_output,
            "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"
        );
    }

    #[test]
    fn enforces_pipeline_step_cap_output_cap_and_rejects_gzip_bomb()
    -> Result<(), Box<dyn std::error::Error>> {
        // 1. Step count cap
        let too_many_steps = vec![DecoderStep::HexEncode; MAX_DECODER_STEPS + 1];
        let step_err = run_decoder_pipeline("a", &too_many_steps);
        assert!(step_err.steps[0].error.is_some());

        // 2. Exponential expansion blocked before OOM
        let chain = vec![DecoderStep::HexEncode; 24];
        let oom_guard = run_decoder_pipeline("aaaaaaaaaaaaaaaa", &chain);
        assert!(oom_guard.steps.iter().any(|s| s.error.is_some()));

        // 3. Gzip bomb (> 2 MiB decompressed) returns explicit error instead of truncating
        let mut enc = GzEncoder::new(Vec::new(), Compression::best());
        enc.write_all(&vec![b'A'; MAX_DECODER_OUTPUT_BYTES + 4096])?;
        let bomb_b64 = B64_STD.encode(enc.finish()?);
        let bomb_res = run_decoder_pipeline(&bomb_b64, &[DecoderStep::GzipBase64Decompress]);
        assert!(bomb_res.steps[0].error.is_some());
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
        // Case-insensitive Bearer prefix, float exp, embedded jwk, future nbf
        let h = B64_URL.encode(r#"{"alg":"RS256","jwk":{"kty":"RSA","n":"abc","e":"AQAB"}}"#);
        let p = B64_URL.encode(r#"{"sub":"u1","exp":1000.5,"nbf":9999999999}"#);
        let sig = B64_URL.encode(b"valid-sig-bytes");
        let res = inspect_jwt(&format!("BeArEr   {h}.{p}.{sig}"))?;
        assert_eq!(res.expired, Some(true));
        assert!(res.findings.iter().any(|f| f.code == "JWT-EMBEDDED-JWK"));
        assert!(res.findings.iter().any(|f| f.code == "JWT-EXPIRED"));
        assert!(res.findings.iter().any(|f| f.code == "JWT-NOT-YET-VALID"));

        // Non-object header or payload rejected
        let arr_h = B64_URL.encode("[1,2,3]");
        assert!(inspect_jwt(&format!("{arr_h}.{p}.{sig}")).is_err());
        let num_p = B64_URL.encode("42");
        assert!(inspect_jwt(&format!("{h}.{num_p}.{sig}")).is_err());

        // Malformed signature base64url chars rejected
        assert!(inspect_jwt(&format!("{h}.{p}.not!valid@sig")).is_err());
        Ok(())
    }
}
