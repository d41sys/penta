//! Scope-gated, egress-paced Parameterized Batch Replay / Intruder engine
//! (Burp Intruder / Caido Automate parity for authorized testing).
//!
//! Enforces `ScopePolicy`, `PinnedResolver`, and `EgressPacer` (with 429/503 backoff) on
//! every generated request and flags anomalous responses by status or body-length delta.

use std::collections::BTreeMap;

use penta_core::{BlobStore, EventBus, WorkspaceStore};
use penta_policy::{EgressPacer, ScopePolicy};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::replay::{ReplayRequest, replay_request};

pub const MAX_INTRUDER_REQUESTS: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntruderMode {
    Sniper,
    Pitchfork,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntruderConfig {
    pub method: String,
    pub url_template: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body_template: String,
    pub mode: IntruderMode,
    /// One payload list per marker position (Sniper uses list 0 across each marker in turn).
    pub payload_lists: Vec<Vec<String>>,
    #[serde(default = "default_max_requests")]
    pub max_requests: usize,
}

fn default_max_requests() -> usize {
    50
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntruderRow {
    pub index: usize,
    pub payloads: Vec<String>,
    pub url: String,
    pub status_code: Option<u16>,
    pub response_bytes: usize,
    pub duration_ms: u64,
    pub traffic_id: Option<i64>,
    pub anomaly: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntruderRunResult {
    pub total_sent: usize,
    pub baseline_status: Option<u16>,
    pub baseline_bytes: usize,
    pub rows: Vec<IntruderRow>,
}

/// Built-in benign diagnostic payload presets for authorized route/parameter testing.
#[must_use]
pub fn builtin_intruder_presets() -> BTreeMap<String, Vec<String>> {
    let mut map = BTreeMap::new();
    map.insert(
        "numeric_1_20".to_string(),
        (1..=20).map(|n| n.to_string()).collect(),
    );
    map.insert(
        "http_methods".to_string(),
        vec!["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"]
            .into_iter()
            .map(ToString::to_string)
            .collect(),
    );
    map.insert(
        "common_api_paths".to_string(),
        vec![
            "health",
            "status",
            "metrics",
            "version",
            "openapi.json",
            "swagger.json",
            "graphql",
            "robots.txt",
            "api/v1",
            "api/v2",
        ]
        .into_iter()
        .map(ToString::to_string)
        .collect(),
    );
    map.insert(
        "content_types".to_string(),
        vec![
            "application/json",
            "application/x-www-form-urlencoded",
            "application/xml",
            "text/plain",
        ]
        .into_iter()
        .map(ToString::to_string)
        .collect(),
    );
    map
}

/// Parse `§default§` markers and generate `(payload_values, rendered_url, rendered_body)` tuples.
#[must_use]
pub fn expand_intruder_requests(cfg: &IntruderConfig) -> Vec<(Vec<String>, String, String)> {
    let combined = format!(
        "{}\n---PENTA-SPLIT---\n{}",
        cfg.url_template, cfg.body_template
    );
    let markers = find_markers(&combined);
    let cap = cfg.max_requests.clamp(1, MAX_INTRUDER_REQUESTS);

    if markers.is_empty() {
        return vec![(
            vec!["(no markers)".to_string()],
            cfg.url_template.clone(),
            cfg.body_template.clone(),
        )];
    }

    let mut generated = Vec::new();
    match cfg.mode {
        IntruderMode::Sniper => {
            let list = cfg.payload_lists.first().cloned().unwrap_or_default();
            for (pos_idx, _) in markers.iter().enumerate() {
                for payload in &list {
                    if generated.len() >= cap {
                        return generated;
                    }
                    let rendered = render_with_replacements(&combined, &markers, |i, def| {
                        if i == pos_idx { payload.as_str() } else { def }
                    });
                    if let Some((u, b)) = rendered.split_once("\n---PENTA-SPLIT---\n") {
                        generated.push((vec![payload.clone()], u.to_string(), b.to_string()));
                    }
                }
            }
        }
        IntruderMode::Pitchfork => {
            let min_len = (0..markers.len())
                .map(|i| cfg.payload_lists.get(i).map_or(0, Vec::len))
                .min()
                .unwrap_or(0);
            for row_idx in 0..min_len.min(cap) {
                let row_vals: Vec<String> = (0..markers.len())
                    .map(|i| {
                        cfg.payload_lists
                            .get(i)
                            .and_then(|l| l.get(row_idx))
                            .cloned()
                            .unwrap_or_default()
                    })
                    .collect();
                let rendered = render_with_replacements(&combined, &markers, |i, _| {
                    row_vals.get(i).map_or("", String::as_str)
                });
                if let Some((u, b)) = rendered.split_once("\n---PENTA-SPLIT---\n") {
                    generated.push((row_vals, u.to_string(), b.to_string()));
                }
            }
        }
    }
    generated
}

fn find_markers(text: &str) -> Vec<(usize, usize, String)> {
    let mut markers = Vec::new();
    let mut cursor = 0;
    while let Some(start_rel) = text[cursor..].find('§') {
        let start = cursor + start_rel;
        let after_start = start + '§'.len_utf8();
        let Some(end_rel) = text[after_start..].find('§') else {
            break;
        };
        let end = after_start + end_rel;
        let default_val = text[after_start..end].to_string();
        markers.push((start, end + '§'.len_utf8(), default_val));
        cursor = end + '§'.len_utf8();
    }
    markers
}

fn render_with_replacements<'a, F>(
    text: &str,
    markers: &[(usize, usize, String)],
    mut pick: F,
) -> String
where
    F: FnMut(usize, &'a str) -> &'a str,
{
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    for (idx, (start, end, def)) in markers.iter().enumerate() {
        out.push_str(&text[last..*start]);
        // Safety: borrow def only for matching lifetime via temporary closure call
        let replacement = pick(idx, "");
        if replacement.is_empty() && !def.is_empty() {
            out.push_str(def);
        } else {
            out.push_str(replacement);
        }
        last = *end;
    }
    out.push_str(&text[last..]);
    out
}

/// Execute an authorized, scope-gated, egress-paced Intruder batch replay run.
pub async fn run_intruder_batch(
    cfg: &IntruderConfig,
    policy: &ScopePolicy,
    pacer: &EgressPacer,
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
    bus: Option<&EventBus>,
) -> IntruderRunResult {
    let items = expand_intruder_requests(cfg);
    let mut rows = Vec::with_capacity(items.len());
    let mut baseline_status: Option<u16> = None;
    let mut baseline_bytes: usize = 0;

    for (idx, (payloads, url, body)) in items.into_iter().enumerate() {
        let host = Url::parse(&url)
            .ok()
            .and_then(|u| u.host_str().map(ToString::to_string))
            .unwrap_or_default();
        if !host.is_empty() {
            pacer.acquire(&host).await;
        }
        let req = ReplayRequest {
            method: cfg.method.clone(),
            url: url.clone(),
            headers: cfg.headers.clone(),
            body: body.into_bytes(),
        };
        match replay_request(&req, policy, store, blobs, bus).await {
            Ok(resp) => {
                if !host.is_empty() {
                    pacer.record_status(&host, resp.status_code);
                }
                let len = resp.body.len();
                if baseline_status.is_none() {
                    baseline_status = Some(resp.status_code);
                    baseline_bytes = len;
                }
                let len_delta = len.abs_diff(baseline_bytes);
                let threshold = (baseline_bytes / 6).max(32);
                let anomaly = baseline_status != Some(resp.status_code) || len_delta > threshold;
                rows.push(IntruderRow {
                    index: idx + 1,
                    payloads,
                    url,
                    status_code: Some(resp.status_code),
                    response_bytes: len,
                    duration_ms: resp.duration_ms,
                    traffic_id: Some(resp.traffic_id),
                    anomaly,
                    error: None,
                });
            }
            Err(err) => {
                rows.push(IntruderRow {
                    index: idx + 1,
                    payloads,
                    url,
                    status_code: None,
                    response_bytes: 0,
                    duration_ms: 0,
                    traffic_id: None,
                    anomaly: true,
                    error: Some(err.to_string()),
                });
            }
        }
    }

    IntruderRunResult {
        total_sent: rows.len(),
        baseline_status,
        baseline_bytes,
        rows,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_sniper_and_pitchfork_markers() {
        let sniper = IntruderConfig {
            method: "GET".to_string(),
            url_template: "http://127.0.0.1:3000/api/invoices/§101§".to_string(),
            headers: BTreeMap::new(),
            body_template: String::new(),
            mode: IntruderMode::Sniper,
            payload_lists: vec![vec!["101".into(), "102".into(), "103".into()]],
            max_requests: 10,
        };
        let rows = expand_intruder_requests(&sniper);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[1].1, "http://127.0.0.1:3000/api/invoices/102");

        let pitch = IntruderConfig {
            method: "POST".to_string(),
            url_template: "http://127.0.0.1:3000/api/§a§".to_string(),
            headers: BTreeMap::new(),
            body_template: "{\"id\":§b§}".to_string(),
            mode: IntruderMode::Pitchfork,
            payload_lists: vec![
                vec!["users".into(), "orders".into()],
                vec!["1".into(), "2".into()],
            ],
            max_requests: 10,
        };
        let p_rows = expand_intruder_requests(&pitch);
        assert_eq!(p_rows.len(), 2);
        assert_eq!(p_rows[1].1, "http://127.0.0.1:3000/api/orders");
        assert_eq!(p_rows[1].2, "{\"id\":2}");
    }
}
