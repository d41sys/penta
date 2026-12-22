//! W3C HAR 1.2 export and import for captured HTTP traffic exchanges.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use thiserror::Error;

use crate::blobs::{BlobError, BlobStore};
use crate::export::ExportRedactor;
use crate::headers::HeaderList;
use crate::store::{StoreError, TrafficRecord, TrafficScheme, TrafficTool, WorkspaceStore};

/// The HAR `comment` of a message whose body was left out of a redacted export.
const BODY_LEFT_OUT: &str = "Body left out: it is compressed in a way Penta cannot unpack, so it was not checked for secrets.";

#[derive(Debug, Error)]
pub enum HarError {
    #[error("invalid HAR JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("missing HAR field: {0}")]
    MissingField(&'static str),
    #[error("store error during HAR import: {0}")]
    Store(#[from] StoreError),
    #[error(
        "HAR import stopped after {imported} exchange(s): a body could not be stored: {source}"
    )]
    Blob { imported: usize, source: BlobError },
}

/// Export recorded traffic exchanges (and optional BLAKE3 request/response bodies) into HAR 1.2 JSON.
#[must_use]
pub fn export_traffic_har(records: &[TrafficRecord], blobs: Option<&BlobStore>) -> Value {
    build_har(records, blobs, |_, body| Some(body))
}

/// The HAR document, each body passed with its message's headers through `read` first; a body
/// `read` gives nothing for is left out and marked so.
fn build_har(
    records: &[TrafficRecord],
    blobs: Option<&BlobStore>,
    read: impl Fn(&str, Vec<u8>) -> Option<Vec<u8>>,
) -> Value {
    let entries: Vec<Value> = records
        .iter()
        .map(|rec| {
            let req_headers = json_map_to_har_headers(&rec.request_headers_json);
            let resp_headers = json_map_to_har_headers(&rec.response_headers_json);

            let req_bytes = rec
                .request_blob_hash
                .as_deref()
                .and_then(|h| blobs.and_then(|b| b.get(h).ok()))
                .unwrap_or_default();
            let req_read = read(&rec.request_headers_json, req_bytes);
            let req_left_out = req_read.is_none();
            let req_bytes = req_read.unwrap_or_default();
            let resp_bytes = rec
                .response_blob_hash
                .as_deref()
                .and_then(|h| blobs.and_then(|b| b.get(h).ok()))
                .unwrap_or_default();
            let resp_read = read(&rec.response_headers_json, resp_bytes);
            let resp_left_out = resp_read.is_none();
            let resp_bytes = resp_read.unwrap_or_default();

            let (resp_text, resp_encoding) = match String::from_utf8(resp_bytes.clone()) {
                Ok(text) => (text, None),
                Err(_) => (STANDARD.encode(&resp_bytes), Some("base64")),
            };

            let req_post = if req_bytes.is_empty() {
                Value::Null
            } else {
                let text = String::from_utf8_lossy(&req_bytes).into_owned();
                json!({
                    "mimeType": header_value(&rec.request_headers_json, "content-type")
                        .unwrap_or_else(|| "application/octet-stream".to_string()),
                    "text": text,
                })
            };

            let scheme = rec.scheme.as_http_str().unwrap_or_else(|| {
                if rec.host.ends_with(":443") {
                    "https"
                } else {
                    "http"
                }
            });
            let url = format!("{scheme}://{}{}", rec.host, rec.path);

            let mut content = json!({
                "size": resp_bytes.len(),
                "mimeType": header_value(&rec.response_headers_json, "content-type")
                    .unwrap_or_else(|| "application/octet-stream".to_string()),
                "text": resp_text,
            });
            if let Some(enc) = resp_encoding
                && let Some(obj) = content.as_object_mut()
            {
                obj.insert("encoding".to_string(), json!(enc));
            }
            if resp_left_out && let Some(obj) = content.as_object_mut() {
                obj.insert("comment".to_string(), json!(BODY_LEFT_OUT));
            }

            let http_version = if rec.http_version.is_empty() {
                "HTTP/1.1"
            } else {
                rec.http_version.as_str()
            };
            let mut request_obj = json!({
                "method": rec.method,
                "url": url,
                "httpVersion": http_version,
                "headers": req_headers,
                "queryString": [],
                "cookies": [],
                "headersSize": -1,
                "bodySize": req_bytes.len(),
            });
            if !req_post.is_null()
                && let Some(obj) = request_obj.as_object_mut()
            {
                obj.insert("postData".to_string(), req_post);
            }
            if req_left_out && let Some(obj) = request_obj.as_object_mut() {
                obj.insert("comment".to_string(), json!(BODY_LEFT_OUT));
            }

            json!({
                "startedDateTime": format_epoch_ms_iso8601(rec.timestamp_ms),
                "time": 0,
                "request": request_obj,
                "response": {
                    "status": rec.status_code,
                    "statusText": "",
                    "httpVersion": http_version,
                    "headers": resp_headers,
                    "cookies": [],
                    "content": content,
                    "redirectURL": "",
                    "headersSize": -1,
                    "bodySize": resp_bytes.len(),
                },
                "cache": {},
                "timings": { "send": 0, "wait": 0, "receive": 0 },
                "_pentaTrafficId": rec.id,
            })
        })
        .collect();

    json!({
        "log": {
            "version": "1.2",
            "creator": {
                "name": "Penta",
                "version": env!("CARGO_PKG_VERSION"),
            },
            "entries": entries,
        }
    })
}

/// Export recorded traffic exchanges into HAR 1.2 JSON and pass every URL, header, request body,
/// and response body (including decoding, scrubbing, and re-encoding `"encoding": "base64"` bodies)
/// through the supplied [`ExportRedactor`].
///
/// A redactor finds nothing in compressed bytes, so a body with a `Content-Encoding` is written
/// unpacked: `unpack` gets the header and the body, and a body it cannot unpack is left out.
#[must_use]
pub fn export_traffic_har_redacted<R: ExportRedactor + ?Sized>(
    records: &[TrafficRecord],
    blobs: Option<&BlobStore>,
    redactor: &R,
    unpack: impl Fn(&str, &[u8]) -> Option<Vec<u8>>,
) -> (Value, usize) {
    let mut har = build_har(records, blobs, |headers_json, body| {
        let encoding = HeaderList::from_json(headers_json)
            .ok()
            .and_then(|h| h.get_joined("content-encoding"));
        match encoding {
            Some(encoding) if !body.is_empty() => unpack(&encoding, &body)
                // Text under a leftover header was never compressed: it can be searched as it is.
                .or_else(|| std::str::from_utf8(&body).is_ok().then_some(body)),
            _ => Some(body),
        }
    });
    let count = redact_har_value(&mut har, redactor);
    (har, count)
}

/// Scrub secrets and PII in-place across a HAR 1.2 JSON document, including decoding,
/// scrubbing, and re-encoding `"encoding": "base64"` response bodies so secrets inside
/// binary or base64-encoded payloads never leak.
pub fn redact_har_value<R: ExportRedactor + ?Sized>(har: &mut Value, redactor: &R) -> usize {
    let mut total = 0usize;
    let Some(entries) = har
        .get_mut("log")
        .and_then(|log| log.get_mut("entries"))
        .and_then(Value::as_array_mut)
    else {
        return 0;
    };

    for entry in entries {
        if let Some(req) = entry.get_mut("request").and_then(Value::as_object_mut) {
            if let Some(url) = req.get_mut("url")
                && let Some(s) = url.as_str()
            {
                let (next, c) = redactor.redact(s);
                *url = json!(next);
                total += c;
            }
            total += redact_har_header_array(req.get_mut("headers"), redactor);
            let mut updated_req_len = None;
            if let Some(post) = req.get_mut("postData").and_then(Value::as_object_mut)
                && let Some(text) = post.get_mut("text")
                && let Some(s) = text.as_str()
            {
                let (next, c) = redactor.redact(s);
                updated_req_len = Some(next.len());
                *text = json!(next);
                total += c;
            }
            if let Some(len) = updated_req_len {
                req.insert("bodySize".to_string(), json!(len));
            }
        }

        if let Some(resp) = entry.get_mut("response").and_then(Value::as_object_mut) {
            total += redact_har_header_array(resp.get_mut("headers"), redactor);
            if let Some(redir) = resp.get_mut("redirectURL")
                && let Some(s) = redir.as_str()
            {
                let (next, c) = redactor.redact(s);
                *redir = json!(next);
                total += c;
            }
            let mut updated_resp_len = None;
            if let Some(content) = resp.get_mut("content").and_then(Value::as_object_mut) {
                let is_base64 = content
                    .get("encoding")
                    .and_then(Value::as_str)
                    .is_some_and(|e| e.eq_ignore_ascii_case("base64"));
                if let Some(text_val) = content.get("text").and_then(Value::as_str) {
                    if is_base64 {
                        if let Ok(decoded) = STANDARD.decode(text_val) {
                            let (scrubbed_bytes, c) = redactor.redact_bytes(&decoded);
                            let reencoded = STANDARD.encode(&scrubbed_bytes);
                            updated_resp_len = Some(scrubbed_bytes.len());
                            content.insert("text".to_string(), json!(reencoded));
                            content.insert("size".to_string(), json!(scrubbed_bytes.len()));
                            total += c;
                        } else {
                            let (next, c) = redactor.redact(text_val);
                            updated_resp_len = Some(next.len());
                            content.insert("text".to_string(), json!(next));
                            content.insert("size".to_string(), json!(next.len()));
                            total += c;
                        }
                    } else {
                        let (next, c) = redactor.redact(text_val);
                        updated_resp_len = Some(next.len());
                        content.insert("text".to_string(), json!(next));
                        content.insert("size".to_string(), json!(next.len()));
                        total += c;
                    }
                }
            }
            if let Some(len) = updated_resp_len {
                resp.insert("bodySize".to_string(), json!(len));
            }
        }
    }

    total
}

fn redact_har_header_array<R: ExportRedactor + ?Sized>(
    headers: Option<&mut Value>,
    redactor: &R,
) -> usize {
    let mut total = 0usize;
    let Some(arr) = headers.and_then(Value::as_array_mut) else {
        return 0;
    };
    for hdr in arr {
        // A header entry is a name and a value apart, so no text pattern sees them together.
        let credential = hdr
            .get("name")
            .and_then(Value::as_str)
            .is_some_and(crate::is_credential_header);
        if credential && let Some(val) = hdr.get_mut("value") {
            *val = json!("[REDACTED]");
            total += 1;
        } else if let Some(val) = hdr.get_mut("value")
            && let Some(s) = val.as_str()
        {
            let (next, c) = redactor.redact(s);
            *val = json!(next);
            total += c;
        }
    }
    total
}

/// Import a W3C HAR 1.2 document into a workspace SQLite ledger, BLAKE3 blob store, and FTS5 index.
pub fn import_traffic_har(
    har_json: &str,
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
) -> Result<usize, HarError> {
    let root: Value = serde_json::from_str(har_json)?;
    let entries = root
        .get("log")
        .and_then(|l| l.get("entries"))
        .and_then(Value::as_array)
        .ok_or(HarError::MissingField("log.entries"))?;

    let mut imported = 0;
    for entry in entries {
        let Some(req) = entry.get("request") else {
            continue;
        };
        let Some(resp) = entry.get("response") else {
            continue;
        };
        let method = req
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("GET")
            .to_string();
        let raw_url = req.get("url").and_then(Value::as_str).unwrap_or("/");
        let (scheme, host, path) = split_traffic_url(raw_url);
        let status_code = resp
            .get("status")
            .and_then(Value::as_u64)
            .and_then(|s| u16::try_from(s).ok())
            .unwrap_or(0);

        let req_headers = har_header_list(req.get("headers"));
        let resp_headers = har_header_list(resp.get("headers"));

        let req_body_text = req
            .get("postData")
            .and_then(|p| p.get("text"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let resp_content = resp.get("content");
        let resp_encoding = resp_content
            .and_then(|c| c.get("encoding"))
            .and_then(Value::as_str);
        let resp_raw_text = resp_content
            .and_then(|c| c.get("text"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let resp_bytes = if resp_encoding == Some("base64") {
            STANDARD
                .decode(resp_raw_text)
                .unwrap_or_else(|_| resp_raw_text.as_bytes().to_vec())
        } else {
            resp_raw_text.as_bytes().to_vec()
        };

        // Held until the row naming the bodies is stored.
        let pin = crate::blobs::pin();
        let mut unstored = Vec::new();
        let mut put = |which: &str, body: &[u8]| {
            put_body(blobs, which, body, &pin, &mut unstored)
                .map_err(|source| HarError::Blob { imported, source })
        };
        let request_blob_hash = put("request", req_body_text.as_bytes())?;
        let response_blob_hash = put("response", &resp_bytes)?;

        let ts_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_millis()).unwrap_or(0))
            .unwrap_or(0);

        let record = TrafficRecord {
            id: 0,
            timestamp_ms: ts_ms,
            method,
            host,
            path,
            status_code,
            request_blob_hash,
            response_blob_hash,
            request_headers_json: req_headers.to_json(),
            response_headers_json: resp_headers.to_json(),
            scheme,
            tool: TrafficTool::Import,
            http_version: har_http_version(
                resp.get("httpVersion").or_else(|| req.get("httpVersion")),
            ),
            state: crate::TrafficState::Complete,
            state_reason: unstored.join("; "),
        };
        let id = store.record_traffic_with_fts(
            &record,
            req_body_text,
            &String::from_utf8_lossy(&resp_bytes),
        )?;
        drop(pin);
        if id > 0 {
            imported += 1;
        }
    }
    Ok(imported)
}

/// Store one body of an entry; `None` when it is empty, without a blob store, or too large
/// for it, which `unstored` then says.
fn put_body(
    blobs: Option<&BlobStore>,
    which: &str,
    body: &[u8],
    pin: &crate::blobs::BlobPin,
    unstored: &mut Vec<String>,
) -> Result<Option<String>, BlobError> {
    let Some(blobs) = blobs.filter(|_| !body.is_empty()) else {
        return Ok(None);
    };
    match blobs.put(body, pin) {
        Ok(hash) => Ok(Some(hash)),
        Err(err @ BlobError::TooLarge { .. }) => {
            unstored.push(format!("{which} body not stored: {err}"));
            Ok(None)
        }
        Err(err) => Err(err),
    }
}

fn json_map_to_har_headers(headers_json: &str) -> Vec<Value> {
    HeaderList::from_json(headers_json)
        .unwrap_or_default()
        .iter()
        .map(|(name, value)| json!({ "name": name, "value": value }))
        .collect()
}

/// Normalise a HAR `httpVersion` ("HTTP/1.1", "h2", "HTTP/2.0", ...) to the History form;
/// "" when absent or unrecognised.
fn har_http_version(val: Option<&Value>) -> String {
    let raw = val.and_then(Value::as_str).unwrap_or("").trim();
    let version = if raw.eq_ignore_ascii_case("h2")
        || raw.eq_ignore_ascii_case("http/2")
        || raw.eq_ignore_ascii_case("http/2.0")
    {
        "HTTP/2"
    } else if raw.eq_ignore_ascii_case("http/1.1") {
        "HTTP/1.1"
    } else if raw.eq_ignore_ascii_case("http/1.0") {
        "HTTP/1.0"
    } else {
        ""
    };
    version.to_string()
}

fn har_header_list(val: Option<&Value>) -> HeaderList {
    val.and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|item| {
            Some((
                item.get("name").and_then(Value::as_str)?,
                item.get("value").and_then(Value::as_str)?,
            ))
        })
        .collect()
}

fn header_value(headers_json: &str, wanted: &str) -> Option<String> {
    HeaderList::from_json(headers_json)
        .ok()?
        .get(wanted)
        .map(str::to_string)
}

fn split_traffic_url(raw: &str) -> (TrafficScheme, String, String) {
    let (prefix, rest) = raw.split_once("://").unwrap_or(("", raw));
    let scheme = TrafficScheme::from_scheme(prefix);
    let without_scheme = if scheme == TrafficScheme::Unknown {
        raw
    } else {
        rest
    };
    match without_scheme.find('/') {
        Some(idx) => (
            scheme,
            without_scheme[..idx].to_string(),
            without_scheme[idx..].to_string(),
        ),
        None => (scheme, without_scheme.to_string(), "/".to_string()),
    }
}

/// Pure-Rust UTC ISO-8601 formatter (zero external date crates needed).
fn format_epoch_ms_iso8601(ms: i64) -> String {
    let clamped = ms.max(0);
    let secs = clamped / 1000;
    let millis = clamped % 1000;
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}.{millis:03}Z")
}

/// Howard Hinnant's civil-from-days algorithm (days since 1970-01-01).
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::export::ExportRedactionGate;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn a_compressed_body_is_redacted_unpacked_or_left_out() -> Result<(), Box<dyn std::error::Error>>
    {
        use std::io::{Read, Write};
        let dir = std::env::temp_dir().join(format!("penta-har-packed-{}", std::process::id()));
        let blobs = BlobStore::open(&dir)?;
        let key = format!("AKIA{}", "Z9Q2M8K7P4W1X6R3");
        let text = format!("key={key}&page=1");
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(text.as_bytes())?;
        let packed = blobs.put(&gz.finish()?, &crate::blobs::pin())?;
        let plain = blobs.put(text.as_bytes(), &crate::blobs::pin())?;
        let unpack = |encoding: &str, body: &[u8]| {
            let mut out = Vec::new();
            (encoding == "gzip").then_some(())?;
            flate2::read::GzDecoder::new(body)
                .read_to_end(&mut out)
                .ok()?;
            Some(out)
        };
        let export = |encoding: &str, hash: &String| {
            let headers = json!({ "Content-Encoding": encoding }).to_string();
            let record = TrafficRecord {
                request_blob_hash: Some(hash.clone()),
                response_blob_hash: Some(hash.clone()),
                request_headers_json: headers.clone(),
                response_headers_json: headers,
                ..TrafficRecord::default()
            };
            let gate = ExportRedactionGate::default();
            export_traffic_har_redacted(&[record], Some(&blobs), &gate, unpack).0["log"]["entries"]
                [0]
            .clone()
        };
        // Unpacked, and plain text under a leftover header.
        for (encoding, hash) in [("gzip", &packed), ("gzip", &plain), ("zstd", &plain)] {
            let entry = export(encoding, hash);
            for body in [
                &entry["request"]["postData"]["text"],
                &entry["response"]["content"]["text"],
            ] {
                let body = body.as_str().unwrap_or_default();
                assert!(body.contains("page=1") && !body.contains(&key), "{body}");
            }
        }
        // Bytes nothing here can read.
        let entry = export("zstd", &packed);
        assert_eq!(entry["response"]["content"]["text"], "");
        assert_eq!(entry["response"]["content"]["comment"], BODY_LEFT_OUT);
        assert_eq!(entry["request"]["comment"], BODY_LEFT_OUT);
        assert!(entry["request"].get("postData").is_none());
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn har_redaction_scrubs_headers_urls_plaintext_and_base64_binary_bodies()
    -> Result<(), Box<dyn std::error::Error>> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("penta-har-redact-{nanos}"));
        let blobs = BlobStore::open(&dir)?;

        let vault_secret = "vlt_super/secret+token=42";
        let aws_key = format!("AKIA{}", "Z9Q2M8K7P4W1X6R3");
        let ssn = format!("{}-{}-{}", "123", "45", "6789");
        let pan = format!("4111{}", "111111111111");
        let bearer = "live_har_bearer_token_99887766";

        // Non-UTF-8 binary payload containing raw secrets -> triggers `"encoding": "base64"` in HAR 1.2
        let mut binary_resp = vec![0x89, 0x50, 0x4E, 0x47, 0xFF, 0xFE, 0x00];
        binary_resp.extend_from_slice(
            format!("secret={vault_secret} aws={aws_key} pan={pan} ssn={ssn}").as_bytes(),
        );
        binary_resp.extend_from_slice(&[0x00, 0xDE, 0xAD, 0xBE, 0xEF]);

        let req_hash = blobs.put(
            format!("token={vault_secret}&card={pan}").as_bytes(),
            &crate::blobs::pin(),
        )?;
        let resp_hash = blobs.put(&binary_resp, &crate::blobs::pin())?;

        let record = TrafficRecord {
            id: 1,
            timestamp_ms: 1_700_000_000_000,
            method: "POST".to_string(),
            host: "api.lab.local:443".to_string(),
            path: format!("/upload?api_key={aws_key}"),
            status_code: 200,
            request_blob_hash: Some(req_hash),
            response_blob_hash: Some(resp_hash),
            request_headers_json: serde_json::to_string(&json!({
                "Authorization": format!("Bearer {bearer}"),
                "Content-Type": "application/x-www-form-urlencoded"
            }))?,
            response_headers_json: serde_json::to_string(&json!({
                "X-Leaked-Key": aws_key,
                "Content-Type": "application/octet-stream"
            }))?,
            ..TrafficRecord::default()
        };

        let gate = ExportRedactionGate::with_known_secrets([vault_secret.to_string()]);
        let (har, count) = export_traffic_har_redacted(&[record], Some(&blobs), &gate, |_, _| None);
        assert!(count >= 6);

        let serialized = serde_json::to_string_pretty(&har)?;
        for secret in [
            vault_secret,
            aws_key.as_str(),
            ssn.as_str(),
            pan.as_str(),
            bearer,
        ] {
            assert!(
                !serialized.contains(secret),
                "raw secret '{secret}' leaked into serialized HAR"
            );
        }

        // Decode base64 HAR response body and prove secrets were scrubbed BEFORE re-encoding
        let content = &har["log"]["entries"][0]["response"]["content"];
        assert_eq!(content["encoding"], "base64");
        let b64_text = content["text"].as_str().ok_or("missing base64 text")?;
        let decoded = STANDARD.decode(b64_text)?;
        // Binary header & trailer preserved
        assert!(decoded.starts_with(&[0x89, 0x50, 0x4E, 0x47, 0xFF, 0xFE, 0x00]));
        assert!(decoded.ends_with(&[0x00, 0xDE, 0xAD, 0xBE, 0xEF]));
        let lossy = String::from_utf8_lossy(&decoded);
        assert!(!lossy.contains(vault_secret));
        assert!(!lossy.contains(&aws_key));
        assert!(!lossy.contains(&pan));
        assert!(!lossy.contains(&ssn));
        assert!(lossy.contains("[REDACTED:VAULT-SECRET]"));
        assert!(lossy.contains("[REDACTED:SEC-AWS-ACCESS-KEY]"));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
