//! What the Scripts, Checks and Check runs sections keep in the workspace store, and the
//! pure logic over it: saved Luau scripts, YAML checks, offline check runs, bench requests.

use super::*;

pub(super) const CHECK_RESULTS_KV: &str = "extensibility_check_results";
pub const MAX_SCRIPTS: usize = 200;
pub const MAX_SCRIPT_BYTES: usize = 64 * 1024;
pub(super) const MAX_CHECK_EXCHANGES: usize = 20_000;
pub(super) const MAX_STORED_MATCHES: usize = 5_000;
pub(super) const CHECK_PAGE: usize = 200;
pub(super) const HISTORY_PICKER_LIMIT: usize = 50;

pub(super) const SAMPLE_LUAU_SCRIPT: &str = r#"-- Inspect a captured HTTP message in the sandboxed Luau runtime.
-- Return any JSON-serializable table, string, number, or boolean.
function run(msg)
    return {
        url = msg.url,
        method = msg.method,
        status = msg.statusCode,
        responseBytes = #(msg.responseBody or ""),
    }
end
"#;

pub(super) const DEFAULT_BENCH_RAW: &str =
    "GET /?q=test HTTP/1.1\nHost: 127.0.0.1:3000\nAccept: */*\n\n";

pub(super) static KV_WRITE_LOCK: StdMutex<()> = StdMutex::new(());

pub(super) fn kv_lock() -> std::sync::MutexGuard<'static, ()> {
    KV_WRITE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

// ---- Persisted extension models -----------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScriptRecord {
    pub id: String,
    pub name: String,
    pub source: String,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckMatch {
    pub run_id: u64,
    pub template_id: String,
    pub template_name: String,
    pub severity: String,
    pub traffic_id: i64,
    pub method: String,
    pub host: String,
    pub path: String,
    pub status_code: u16,
    pub evidence: String,
}

#[derive(Debug, Clone)]
pub struct ScriptRunOutput {
    pub output_pretty: String,
    pub duration_ms: u64,
    pub failed: bool,
}

#[derive(Debug, Clone)]
pub struct CheckRunOutcome {
    pub done: usize,
    pub matched: usize,
    pub stopped: bool,
}

#[derive(Debug, Clone)]
pub struct HistoryChoice {
    pub label: String,
    pub raw_request: String,
    pub origin: String,
    pub message_json: Value,
}

/// Why a script was not saved. It is raised off the UI thread and said on it.
#[derive(Debug)]
pub enum ScriptError {
    NoName,
    TooLarge,
    Full,
    Other(String),
}

impl ScriptError {
    /// The failure in the window's language; call it on the UI thread.
    pub fn say(self) -> String {
        match self {
            Self::NoName => crate::i18n::text("extensions.script.no_name"),
            Self::TooLarge => crate::i18n::format(
                "extensions.script.too_large",
                &[("limit", &(MAX_SCRIPT_BYTES / 1024))],
            ),
            Self::Full => crate::i18n::format("extensions.script.full", &[("limit", &MAX_SCRIPTS)]),
            Self::Other(e) => e,
        }
    }
}

impl From<String> for ScriptError {
    fn from(e: String) -> Self {
        Self::Other(e)
    }
}

// ---- Pure storage & domain logic ---------------------------------------------------------

pub fn load_scripts(store: &WorkspaceStore) -> Result<Vec<ScriptRecord>, String> {
    match store.get_kv(SCRIPTS_KV).map_err(|e| e.to_string())? {
        Some(raw) => serde_json::from_str(&raw).map_err(|e| e.to_string()),
        None => Ok(Vec::new()),
    }
}

pub(super) fn save_scripts_raw(
    store: &WorkspaceStore,
    scripts: &[ScriptRecord],
) -> Result<(), String> {
    let raw = serde_json::to_string(scripts).map_err(|e| e.to_string())?;
    store
        .set_kv(SCRIPTS_KV, &raw, now_ms())
        .map_err(|e| e.to_string())
}

/// Create a script (`id = None`) or replace an existing one; enforces 200-script & 64 KiB caps.
pub fn upsert_script(
    store: &WorkspaceStore,
    id: Option<String>,
    name: &str,
    source: String,
) -> Result<ScriptRecord, ScriptError> {
    let name = name.trim();
    if name.is_empty() {
        return Err(ScriptError::NoName);
    }
    if source.len() > MAX_SCRIPT_BYTES {
        return Err(ScriptError::TooLarge);
    }
    let _guard = kv_lock();
    let mut scripts = load_scripts(store)?;
    let now = now_ms();
    let record = match id.and_then(|target_id| scripts.iter_mut().find(|s| s.id == target_id)) {
        Some(existing) => {
            existing.name = name.to_string();
            existing.source = source;
            existing.updated_at_ms = now;
            existing.clone()
        }
        None => {
            if scripts.len() >= MAX_SCRIPTS {
                return Err(ScriptError::Full);
            }
            let mut seq = now;
            while scripts.iter().any(|s| s.id == format!("script-{seq}")) {
                seq += 1;
            }
            let rec = ScriptRecord {
                id: format!("script-{seq}"),
                name: name.to_string(),
                source,
                updated_at_ms: now,
            };
            scripts.push(rec.clone());
            rec
        }
    };
    save_scripts_raw(store, &scripts)?;
    Ok(record)
}

pub fn delete_script(store: &WorkspaceStore, id: &str) -> Result<bool, String> {
    let _guard = kv_lock();
    let mut scripts = load_scripts(store)?;
    let before = scripts.len();
    scripts.retain(|s| s.id != id);
    if scripts.len() == before {
        return Ok(false);
    }
    save_scripts_raw(store, &scripts)?;
    Ok(true)
}

pub fn load_check_matches(store: &WorkspaceStore) -> Vec<CheckMatch> {
    store
        .get_kv(CHECK_RESULTS_KV)
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

pub fn save_check_matches(store: &WorkspaceStore, matches: &[CheckMatch]) -> Result<(), String> {
    let raw = serde_json::to_string(matches).map_err(|e| e.to_string())?;
    store
        .set_kv(CHECK_RESULTS_KV, &raw, now_ms())
        .map_err(|e| e.to_string())
}

pub fn append_check_matches(
    store: &WorkspaceStore,
    new: &[CheckMatch],
) -> Result<Vec<CheckMatch>, String> {
    let _guard = kv_lock();
    let mut all = load_check_matches(store);
    all.extend_from_slice(new);
    let excess = all.len().saturating_sub(MAX_STORED_MATCHES);
    if excess > 0 {
        all.drain(..excess);
    }
    save_check_matches(store, &all)?;
    Ok(all)
}

pub fn clear_check_matches(store: &WorkspaceStore) -> Result<usize, String> {
    let _guard = kv_lock();
    let existing = load_check_matches(store);
    let count = existing.len();
    save_check_matches(store, &[])?;
    Ok(count)
}

/// Evaluate passive YAML templates offline over stored workspace traffic (newest first).
pub fn evaluate_history_offline(
    store: &WorkspaceStore,
    blobs: &BlobStore,
    templates: &[AuditTemplate],
    hosts: &[String],
    limit: usize,
    run_id: u64,
    cancel: &AtomicBool,
) -> Result<(Vec<CheckMatch>, usize, bool), String> {
    let filter = TrafficQueryFilter {
        hosts: (!hosts.is_empty()).then(|| hosts.to_vec()),
        hide_without_response: true,
        ..TrafficQueryFilter::default()
    };
    let cap = limit.clamp(1, MAX_CHECK_EXCHANGES);
    let mut matches = Vec::new();
    let mut done = 0_usize;
    let mut total = cap;
    let mut offset = 0_u64;

    while done < total {
        let page = store
            .query_traffic(
                &filter,
                TrafficSort::default(),
                TrafficPage {
                    offset,
                    limit: CHECK_PAGE.min(total - done),
                },
            )
            .map_err(|e| e.to_string())?;
        total = total.min(usize::try_from(page.total).unwrap_or(usize::MAX));
        if page.rows.is_empty() {
            break;
        }
        offset += page.rows.len() as u64;
        for row in page.rows {
            if cancel.load(Ordering::Relaxed) {
                return Ok((matches, done, true));
            }
            let rec = row.record;
            let resp_headers =
                HeaderList::from_json(&rec.response_headers_json).unwrap_or_default();
            let raw_body = rec
                .response_blob_hash
                .as_deref()
                .and_then(|h| blobs.get(h).ok())
                .unwrap_or_default();
            let body_text = decode_body_for_text(
                resp_headers.get_joined("content-encoding").as_deref(),
                &raw_body,
            );
            for tpl in templates {
                let eval = evaluate_yaml_template(tpl, rec.status_code, &resp_headers, &body_text)?;
                if eval.matched {
                    matches.push(CheckMatch {
                        run_id,
                        template_id: tpl.id.clone(),
                        template_name: tpl.name.clone(),
                        severity: tpl.severity.clone(),
                        traffic_id: rec.id,
                        method: rec.method.clone(),
                        host: rec.host.clone(),
                        path: rec.path.clone(),
                        status_code: rec.status_code,
                        evidence: eval.evidence,
                    });
                }
            }
            done += 1;
        }
    }
    Ok((matches, done, false))
}

/// Parse raw HTTP text + optional target origin into an `AuditRequest` for Active Check Bench.
pub fn build_audit_request(raw: &str, target_origin: &str) -> Result<AuditRequest, String> {
    let parsed = parse_request(raw)?;
    let url = if parsed.target.starts_with("http://") || parsed.target.starts_with("https://") {
        parsed.target.clone()
    } else {
        let origin = target_origin.trim().trim_end_matches('/');
        let base = if !origin.is_empty() {
            if origin.starts_with("http://") || origin.starts_with("https://") {
                origin.to_string()
            } else {
                format!("http://{origin}")
            }
        } else {
            let host = parsed
                .headers
                .get("host")
                .map(str::trim)
                .filter(|h| !h.is_empty())
                .ok_or_else(|| crate::i18n::text("extensions.bench.no_origin"))?;
            let scheme = if host.ends_with(":443") {
                "https"
            } else {
                "http"
            };
            format!("{scheme}://{host}")
        };
        let path = if parsed.target.starts_with('/') {
            parsed.target.clone()
        } else {
            format!("/{}", parsed.target)
        };
        format!("{base}{path}")
    };

    Ok(AuditRequest {
        method: parsed.method,
        url,
        headers: parsed.headers,
        body: parsed.body.into_bytes(),
    })
}

pub(super) fn history_choice_from_record(blobs: &BlobStore, rec: TrafficRecord) -> HistoryChoice {
    let url = record_url(&rec);
    let req_headers = HeaderList::from_json(&rec.request_headers_json).unwrap_or_default();
    let resp_headers = HeaderList::from_json(&rec.response_headers_json).unwrap_or_default();
    let req_raw = rec
        .request_blob_hash
        .as_deref()
        .and_then(|h| blobs.get(h).ok())
        .unwrap_or_default();
    let resp_raw = rec
        .response_blob_hash
        .as_deref()
        .and_then(|h| blobs.get(h).ok())
        .unwrap_or_default();
    let req_body = decode_body_for_text(
        req_headers.get_joined("content-encoding").as_deref(),
        &req_raw,
    );
    let resp_body = decode_body_for_text(
        resp_headers.get_joined("content-encoding").as_deref(),
        &resp_raw,
    );

    let version = if rec.http_version.is_empty() {
        "HTTP/1.1"
    } else {
        rec.http_version.as_str()
    };
    let path = if rec.path.is_empty() {
        "/"
    } else {
        rec.path.as_str()
    };
    let mut raw_lines = vec![format!("{} {path} {version}", rec.method)];
    if !req_headers.contains("host") {
        raw_lines.push(format!("Host: {}", rec.host));
    }
    for (k, v) in req_headers.iter() {
        raw_lines.push(format!("{k}: {v}"));
    }
    let raw_request = format!("{}\n\n{req_body}", raw_lines.join("\n"));

    let scheme = if url.starts_with("https://") {
        "https"
    } else {
        "http"
    };
    let origin = format!("{scheme}://{}", rec.host);
    let req_hdr_map: serde_json::Map<String, Value> = req_headers
        .iter()
        .map(|(k, v)| (k.to_string(), Value::String(v.to_string())))
        .collect();
    let resp_hdr_map: serde_json::Map<String, Value> = resp_headers
        .iter()
        .map(|(k, v)| (k.to_string(), Value::String(v.to_string())))
        .collect();

    let message_json = json!({
        "id": rec.id,
        "url": url,
        "method": rec.method,
        "host": rec.host,
        "path": rec.path,
        "statusCode": rec.status_code,
        "headers": req_hdr_map,
        "requestHeaders": req_hdr_map,
        "responseHeaders": resp_hdr_map,
        "body": resp_body,
        "requestBody": req_body,
        "responseBody": resp_body,
    });

    let label = format!(
        "#{} {} {}{} ({})",
        rec.id, rec.method, rec.host, rec.path, rec.status_code
    );
    HistoryChoice {
        label,
        raw_request,
        origin,
        message_json,
    }
}

pub(super) fn sample_script_message() -> Value {
    json!({
        "id": 0,
        "url": "http://127.0.0.1:3000/api/invoices/101",
        "method": "GET",
        "host": "127.0.0.1:3000",
        "path": "/api/invoices/101",
        "statusCode": 200,
        "headers": { "Accept": "application/json" },
        "requestHeaders": { "Accept": "application/json" },
        "responseHeaders": { "Content-Type": "application/json" },
        "body": "{\"id\":101,\"owner\":\"alice\",\"amount\":42}",
        "requestBody": "",
        "responseBody": "{\"id\":101,\"owner\":\"alice\",\"amount\":42}",
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use domain::{TrafficScheme, TrafficState, TrafficTool};

    #[test]
    fn luau_script_storage_enforces_caps_and_executes_sandboxed() {
        let store = WorkspaceStore::open_in_memory().expect("store");
        assert!(load_scripts(&store).expect("empty").is_empty());

        // Rejects empty name and oversized script (> 64 KiB).
        assert!(upsert_script(&store, None, "   ", "function run(m) return 1 end".into()).is_err());
        assert!(upsert_script(&store, None, "big", "a".repeat(MAX_SCRIPT_BYTES + 1)).is_err());

        // Create, update, list, delete round-trip.
        let saved = upsert_script(
            &store,
            None,
            " Inspect URL ",
            "function run(m) return { url = m.url, n = #(m.body or '') } end".into(),
        )
        .expect("create");
        assert_eq!(saved.name, "Inspect URL");

        let updated = upsert_script(
            &store,
            Some(saved.id.clone()),
            "Inspect URL v2",
            saved.source.clone(),
        )
        .expect("update");
        assert_eq!(updated.id, saved.id);
        assert_eq!(load_scripts(&store).expect("list").len(), 1);

        // Execute Luau hook against sample message.
        let msg = sample_script_message();
        let out = run_luau_http_hook(&updated.source, "run", &msg).expect("run luau");
        assert_eq!(out["url"], "http://127.0.0.1:3000/api/invoices/101");
        assert!(out["n"].as_u64().unwrap_or(0) > 0);

        // Infinite loop is terminated by instruction budget.
        let hang = "function run(m) while true do end end";
        assert!(run_luau_http_hook(hang, "run", &msg).is_err());

        assert!(delete_script(&store, &saved.id).expect("delete"));
        assert!(load_scripts(&store).expect("empty after delete").is_empty());
    }

    #[test]
    fn yaml_templates_validate_and_passive_check_run_persists_matches() {
        let passive = parse_yaml_template(sample_audit_template_yaml()).expect("passive sample");
        assert!(passive.active.is_none());

        let active = parse_yaml_template(sample_active_template_yaml()).expect("active sample");
        assert!(active.active.is_some());

        assert!(parse_yaml_template("not: [valid: yaml").is_err());

        // Offline check evaluation over stored traffic + KV persistence.
        let dir = tempfile::tempdir().expect("tempdir");
        let store = WorkspaceStore::open_in_memory().expect("store");
        let blobs = BlobStore::open(dir.path().join("blobs")).expect("blobs");

        let mk = |path: &str, body: &str| TrafficRecord {
            request_body_missing: false,
            id: 0,
            timestamp_ms: 1,
            method: "GET".to_string(),
            host: "shop.test:443".to_string(),
            path: path.to_string(),
            status_code: 500,
            request_blob_hash: None,
            response_blob_hash: Some(
                blobs
                    .put(body.as_bytes(), &domain::blobs::pin())
                    .expect("blob"),
            ),
            request_headers_json: "{}".to_string(),
            response_headers_json: "{}".to_string(),
            scheme: TrafficScheme::Https,
            tool: TrafficTool::Proxy,
            http_version: "HTTP/1.1".to_string(),
            state: TrafficState::Complete,
            state_reason: String::new(),
        };
        let hit_id = store
            .record_traffic(&mk("/debug", "Error: Werkzeug Debugger active"))
            .expect("hit");
        store.record_traffic(&mk("/ok", "All good")).expect("miss");

        let (matches, done, stopped) = evaluate_history_offline(
            &store,
            &blobs,
            std::slice::from_ref(&passive),
            &[],
            100,
            42,
            &AtomicBool::new(false),
        )
        .expect("eval");
        assert!(!stopped);
        assert_eq!(done, 2);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].traffic_id, hit_id);

        let persisted = append_check_matches(&store, &matches).expect("append");
        assert_eq!(persisted.len(), 1);
        assert_eq!(load_check_matches(&store).len(), 1);
        assert_eq!(clear_check_matches(&store).expect("clear"), 1);
        assert!(load_check_matches(&store).is_empty());

        // Active Check Bench request parser resolves relative path + Host header.
        let req = build_audit_request(DEFAULT_BENCH_RAW, "").expect("audit req");
        assert_eq!(req.method, "GET");
        assert_eq!(req.url, "http://127.0.0.1:3000/?q=test");
    }
}
