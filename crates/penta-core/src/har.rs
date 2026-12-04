//! W3C HAR 1.2 export and import for captured HTTP traffic exchanges.

use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use thiserror::Error;

use crate::blobs::BlobStore;
use crate::store::{StoreError, TrafficRecord, WorkspaceStore};

#[derive(Debug, Error)]
pub enum HarError {
    #[error("invalid HAR JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("missing HAR field: {0}")]
    MissingField(&'static str),
    #[error("store error during HAR import: {0}")]
    Store(#[from] StoreError),
}

/// Export recorded traffic exchanges (and optional BLAKE3 request/response bodies) into HAR 1.2 JSON.
#[must_use]
pub fn export_traffic_har(records: &[TrafficRecord], blobs: Option<&BlobStore>) -> Value {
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
            let resp_bytes = rec
                .response_blob_hash
                .as_deref()
                .and_then(|h| blobs.and_then(|b| b.get(h).ok()))
                .unwrap_or_default();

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

            let scheme = if rec.host.ends_with(":443") {
                "https"
            } else {
                "http"
            };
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

            let mut request_obj = json!({
                "method": rec.method,
                "url": url,
                "httpVersion": "HTTP/1.1",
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

            json!({
                "startedDateTime": format_epoch_ms_iso8601(rec.timestamp_ms),
                "time": 0,
                "request": request_obj,
                "response": {
                    "status": rec.status_code,
                    "statusText": "",
                    "httpVersion": "HTTP/1.1",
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
        let (host, path) = split_url_host_path(raw_url);
        let status_code = resp
            .get("status")
            .and_then(Value::as_u64)
            .and_then(|s| u16::try_from(s).ok())
            .unwrap_or(0);

        let req_headers_map = har_headers_to_map(req.get("headers"));
        let resp_headers_map = har_headers_to_map(resp.get("headers"));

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

        let request_blob_hash = if req_body_text.is_empty() {
            None
        } else {
            blobs.and_then(|b| b.put(req_body_text.as_bytes()).ok())
        };
        let response_blob_hash = if resp_bytes.is_empty() {
            None
        } else {
            blobs.and_then(|b| b.put(&resp_bytes).ok())
        };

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
            request_headers_json: serde_json::to_string(&req_headers_map)?,
            response_headers_json: serde_json::to_string(&resp_headers_map)?,
        };
        let id = store.record_traffic_with_fts(
            &record,
            req_body_text,
            &String::from_utf8_lossy(&resp_bytes),
        )?;
        if id > 0 {
            imported += 1;
        }
    }
    Ok(imported)
}

fn json_map_to_har_headers(headers_json: &str) -> Vec<Value> {
    let map: BTreeMap<String, String> = serde_json::from_str(headers_json).unwrap_or_default();
    map.into_iter()
        .map(|(name, value)| json!({ "name": name, "value": value }))
        .collect()
}

fn har_headers_to_map(val: Option<&Value>) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    if let Some(arr) = val.and_then(Value::as_array) {
        for item in arr {
            if let (Some(k), Some(v)) = (
                item.get("name").and_then(Value::as_str),
                item.get("value").and_then(Value::as_str),
            ) {
                map.insert(k.to_string(), v.to_string());
            }
        }
    }
    map
}

fn header_value(headers_json: &str, wanted: &str) -> Option<String> {
    let map: BTreeMap<String, String> = serde_json::from_str(headers_json).ok()?;
    map.into_iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(wanted))
        .map(|(_, v)| v)
}

fn split_url_host_path(raw: &str) -> (String, String) {
    let without_scheme = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))
        .unwrap_or(raw);
    match without_scheme.find('/') {
        Some(idx) => (
            without_scheme[..idx].to_string(),
            without_scheme[idx..].to_string(),
        ),
        None => (without_scheme.to_string(), "/".to_string()),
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
