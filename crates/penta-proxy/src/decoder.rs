//! Multi-step Decoder / Encoder / Cryptographic Hash / JWT Inspector engine
//! (Burp Decoder + CyberChef + jwt_tool parity).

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
    let mut current = input.to_string();
    let mut trace = Vec::with_capacity(steps.len());

    for (idx, step) in steps.iter().enumerate() {
        let label = format!("{step:?}");
        match apply_step(&current, step) {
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

fn apply_step(input: &str, step: &DecoderStep) -> Result<String, String> {
    match step {
        DecoderStep::UrlEncode => Ok(url_encode(input)),
        DecoderStep::UrlDecode => Ok(url_decode(input)),
        DecoderStep::Base64Encode => Ok(B64_STD.encode(input.as_bytes())),
        DecoderStep::Base64Decode => {
            let bytes = B64_STD
                .decode(input.trim())
                .map_err(|e| format!("Base64 decode failed: {e}"))?;
            Ok(String::from_utf8_lossy(&bytes).into_owned())
        }
        DecoderStep::Base64UrlEncode => Ok(B64_URL.encode(input.as_bytes())),
        DecoderStep::Base64UrlDecode => {
            let cleaned = input.trim().trim_end_matches('=');
            let bytes = B64_URL
                .decode(cleaned)
                .map_err(|e| format!("Base64URL decode failed: {e}"))?;
            Ok(String::from_utf8_lossy(&bytes).into_owned())
        }
        DecoderStep::HexEncode => Ok(hex::encode(input.as_bytes())),
        DecoderStep::HexDecode => {
            let clean: String = input.chars().filter(|c| !c.is_whitespace()).collect();
            let bytes = hex::decode(clean).map_err(|e| format!("Hex decode failed: {e}"))?;
            Ok(String::from_utf8_lossy(&bytes).into_owned())
        }
        DecoderStep::HtmlEncode => Ok(input
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\'', "&#39;")),
        DecoderStep::HtmlDecode => Ok(input
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&#39;", "'")
            .replace("&amp;", "&")),
        DecoderStep::UnicodeEscape => {
            let mut out = String::new();
            for ch in input.chars() {
                if ch.is_ascii() && !ch.is_control() {
                    out.push(ch);
                } else {
                    out.push_str(&format!("\\u{:04x}", u32::from(ch)));
                }
            }
            Ok(out)
        }
        DecoderStep::UnicodeUnescape => {
            let mut out = String::new();
            let chars: Vec<char> = input.chars().collect();
            let mut i = 0;
            while i < chars.len() {
                if chars[i] == '\\' && chars.get(i + 1) == Some(&'u') && i + 5 < chars.len() {
                    let hex_digits: String = chars[i + 2..i + 6].iter().collect();
                    if let Ok(code) = u32::from_str_radix(&hex_digits, 16)
                        && let Some(ch) = char::from_u32(code)
                    {
                        out.push(ch);
                        i += 6;
                        continue;
                    }
                }
                out.push(chars[i]);
                i += 1;
            }
            Ok(out)
        }
        DecoderStep::GzipBase64Compress => {
            let mut enc = GzEncoder::new(Vec::new(), Compression::default());
            enc.write_all(input.as_bytes())
                .map_err(|e| format!("Gzip compress failed: {e}"))?;
            let bytes = enc
                .finish()
                .map_err(|e| format!("Gzip finish failed: {e}"))?;
            Ok(B64_STD.encode(bytes))
        }
        DecoderStep::GzipBase64Decompress => {
            let raw = B64_STD
                .decode(input.trim())
                .map_err(|e| format!("Base64 input invalid: {e}"))?;
            let dec = GzDecoder::new(raw.as_slice());
            let mut out = Vec::new();
            dec.take(2 * 1024 * 1024)
                .read_to_end(&mut out)
                .map_err(|e| format!("Gzip decompress failed: {e}"))?;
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

fn url_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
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

/// Inspect a JWT string (`header.payload.signature`) and run defensive claim/header checks.
pub fn inspect_jwt(raw_token: &str) -> Result<JwtInspectionResult, String> {
    let token = raw_token
        .trim()
        .strip_prefix("Bearer ")
        .or_else(|| raw_token.trim().strip_prefix("bearer "))
        .unwrap_or(raw_token.trim())
        .trim();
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
    let header_json: Value = serde_json::from_slice(&header_bytes)
        .map_err(|e| format!("Invalid JWT header JSON: {e}"))?;
    let payload_json: Value = serde_json::from_slice(&payload_bytes)
        .map_err(|e| format!("Invalid JWT payload JSON: {e}"))?;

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

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(0))
        .unwrap_or(0);
    let expired = if let Some(exp) = payload_json["exp"].as_i64() {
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
            code: "JWT-MISSING-EXP".to_string(),
            message: "Token payload omits 'exp' expiration claim.".to_string(),
        });
        None
    };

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
}
