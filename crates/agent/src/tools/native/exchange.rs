//! `exchange_view` and `exchange_replay`: read a stored exchange by id, a page of its body at a
//! time, and send it again with edits through the same scope check, pacing and recording as
//! the agent's `http_request`.

use domain::{HeaderList, TrafficAnnotationRecord, TrafficRecord};
use plugins::{
    TargetKind, TargetParam, ToolCx, ToolDescriptor, ToolEffect, ToolError, ToolFuture, ToolOrigin,
    ToolOutput,
};
use policy::{ActionRisk, EffectAction, EffectClass, ToolAction, evaluate_effect};
use proxy::{ReplayOptions, ToolSource, replay_with_options};
use serde_json::{Value, json};

use super::{
    NativeEngine, clip, failed, headers_arg, invalid, now_ms, opt_str_arg, record_url,
    request_of_traffic, require_in_scope, str_arg, string_list,
};

/// Largest decoded body either tool unpacks.
const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_PAGE_BYTES: usize = 4096;
const MAX_PAGE_BYTES: usize = 8192;
/// Bytes of a binary body shown per page (the page is twice as long in hex).
const MAX_BINARY_PAGE_BYTES: usize = 2048;
const MAX_REMOVED_HEADERS: usize = 32;

fn id_arg(args: &Value) -> Result<i64, ToolError> {
    args.get("id")
        .and_then(Value::as_i64)
        .filter(|id| *id > 0)
        .ok_or_else(|| invalid("'id' is required and must be a History item id"))
}

fn load_record(cx: &ToolCx<'_>, id: i64) -> Result<TrafficRecord, ToolError> {
    cx.store
        .get_traffic_by_id(id)
        .map_err(failed)?
        .ok_or_else(|| invalid(format!("no History item with id {id}")))
}

/// The body a stored side of an exchange holds, unpacked when its encoding allows.
fn stored_body(
    cx: &ToolCx<'_>,
    id: i64,
    hash: Option<&String>,
    headers: &HeaderList,
) -> Result<Vec<u8>, ToolError> {
    let raw = match (hash, cx.blobs) {
        (Some(hash), Some(blobs)) => blobs.get(hash).map_err(|e| {
            failed(format!(
                "the body of History item {id} is missing from the blob store: {e}"
            ))
        })?,
        (Some(_), None) => {
            return Err(failed(format!(
                "History item {id} has a stored body but this workspace has no blob store to read it from"
            )));
        }
        (None, _) => Vec::new(),
    };
    Ok(proxy::encoding::decode_http_body(
        headers.get_joined("content-encoding").as_deref(),
        &raw,
        MAX_BODY_BYTES,
    )
    .map_or(raw, |decoded| decoded.bytes))
}

/// `text[start..end]` moved inward to character boundaries: `start` up, `end` down (but never
/// to less than one character, so a tiny limit still makes progress).
fn text_window(text: &str, offset: usize, limit: usize) -> (usize, usize) {
    let mut start = offset.min(text.len());
    while !text.is_char_boundary(start) {
        start += 1;
    }
    let mut end = start.saturating_add(limit).min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    if end <= start && start < text.len() {
        end = start + 1;
        while !text.is_char_boundary(end) {
            end += 1;
        }
    }
    (start, end)
}

pub(super) struct ExchangeView;

impl NativeEngine for ExchangeView {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            name: "exchange_view".to_string(),
            description: format!(
                "Read one stored History exchange by `id` (as returned by http_request, search_traffic and the scanners): \
                 its request line, status and headers, and one page of the request or response `part` body. A body longer \
                 than `limit` (default {DEFAULT_PAGE_BYTES}, at most {MAX_PAGE_BYTES}) continues at the `next offset` the \
                 result names. Credential headers are shown as ****. Binary bodies are shown as hex."
            ),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "id": { "type": "integer", "description": "History item id." },
                    "part": { "type": "string", "enum": ["request", "response"], "description": "Which side to read; default response." },
                    "offset": { "type": "integer", "description": "Byte offset into the body; default 0." },
                    "limit": { "type": "integer", "description": "Bytes of body to return." }
                },
                "required": ["id"],
                "additionalProperties": false
            }),
            effect: ToolEffect {
                risk: ActionRisk::Passive,
                class: EffectClass::Read,
                reaches_target: false,
                writes_workspace: false,
            },
            origin: ToolOrigin::Native,
            tags: plugins::tags(["web", "api"]),
            targets: Vec::new(),
        }
    }

    fn run<'a>(&'a self, args: &'a Value, cx: &'a ToolCx<'a>) -> ToolFuture<'a> {
        Box::pin(async move {
            let id = id_arg(args)?;
            let request_side = match opt_str_arg(args, "part")?.unwrap_or("response") {
                "request" => true,
                "response" => false,
                other => {
                    return Err(invalid(format!(
                        "'part' must be request or response, not '{other}'"
                    )));
                }
            };
            let offset = super::int_arg(args, "offset", 0, 0, usize::MAX)?;
            let limit = super::int_arg(args, "limit", DEFAULT_PAGE_BYTES, 1, MAX_PAGE_BYTES)?;
            let record = load_record(cx, id)?;
            let (headers_json, hash) = if request_side {
                (
                    &record.request_headers_json,
                    record.request_blob_hash.as_ref(),
                )
            } else {
                (
                    &record.response_headers_json,
                    record.response_blob_hash.as_ref(),
                )
            };
            let headers = HeaderList::from_json(headers_json).unwrap_or_default();
            let body = stored_body(cx, id, hash, &headers)?;

            let mut text = format!(
                "exchange {id}: {} {} -> {} ({:?}, sent by {})\n{} headers:\n",
                record.method,
                record_url(&record),
                record.status_code,
                record.state,
                format!("{:?}", record.tool).to_ascii_lowercase(),
                if request_side { "request" } else { "response" },
            );
            for (name, value) in &headers {
                if crate::verifier::is_sensitive_header(name) {
                    text.push_str(&format!("{name}: ****\n"));
                } else {
                    text.push_str(&format!(
                        "{name}: {}\n",
                        value
                            .chars()
                            .filter(|c| !c.is_control())
                            .collect::<String>()
                    ));
                }
            }
            if body.is_empty() {
                text.push_str("\n(no body)");
            } else if let Ok(body_text) = std::str::from_utf8(&body) {
                let (start, end) = text_window(body_text, offset, limit);
                text.push_str(&format!(
                    "\nbody bytes {start}-{end} of {}{}:\n{}",
                    body.len(),
                    if end < body.len() {
                        format!("; next offset {end}")
                    } else {
                        String::new()
                    },
                    &body_text[start..end]
                ));
            } else {
                let start = offset.min(body.len());
                let end = start
                    .saturating_add(limit.min(MAX_BINARY_PAGE_BYTES))
                    .min(body.len());
                text.push_str(&format!(
                    "\nbinary body, bytes {start}-{end} of {}{} (hex):\n{}",
                    body.len(),
                    if end < body.len() {
                        format!("; next offset {end}")
                    } else {
                        String::new()
                    },
                    hex::encode(&body[start..end])
                ));
            }
            Ok(ToolOutput::text(clip(text)))
        })
    }
}

pub(super) struct ExchangeReplay;

impl NativeEngine for ExchangeReplay {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            name: "exchange_replay".to_string(),
            description: "Send a stored History exchange again, by `id`, with optional edits: a different `method`, `url`, \
                          `body`, headers to `set_headers` (an object) or `remove_headers` (a list of names). The request \
                          is checked against the scope and paced like http_request, the stored credentials ride along \
                          untouched, and the new exchange is stored as a new History item (sent by the agent, annotated with \
                          the id it repeats). Returns the new id, the status and the start of the response; read the rest \
                          with exchange_view."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "id": { "type": "integer", "description": "History item id to repeat." },
                    "method": { "type": "string" },
                    "url": { "type": "string", "format": "uri", "description": "Send to this address instead of the stored one." },
                    "set_headers": { "type": "object", "additionalProperties": { "type": "string" } },
                    "remove_headers": { "type": "array", "items": { "type": "string" } },
                    "body": { "type": "string", "description": "Replace the request body with this text." }
                },
                "required": ["id"],
                "additionalProperties": false
            }),
            effect: ToolEffect {
                risk: ActionRisk::Active,
                class: EffectClass::Mutate,
                reaches_target: true,
                writes_workspace: true,
            },
            origin: ToolOrigin::Native,
            tags: plugins::tags(["web", "api"]),
            targets: vec![TargetParam {
                name: "url".to_string(),
                kind: TargetKind::Url,
            }],
        }
    }

    fn run<'a>(&'a self, args: &'a Value, cx: &'a ToolCx<'a>) -> ToolFuture<'a> {
        Box::pin(async move {
            let id = id_arg(args)?;
            let mut req = request_of_traffic(cx, id)?;
            let stored_origin = origin_of(&req.url);
            if let Some(method) = opt_str_arg(args, "method")? {
                let method = method.trim().to_ascii_uppercase();
                if method.is_empty() || !method.bytes().all(|b| b.is_ascii_alphabetic()) {
                    return Err(invalid("'method' must be an HTTP method name"));
                }
                req.method = method;
            }
            if opt_str_arg(args, "url")?.is_some() {
                req.url = str_arg(args, "url")?.to_string();
            }
            for (name, value) in &headers_arg(args, "set_headers")? {
                req.headers.set(name, value.to_string());
            }
            for name in string_list(args, "remove_headers", MAX_REMOVED_HEADERS)? {
                req.headers.remove(&name);
            }
            if let Some(body) = opt_str_arg(args, "body")? {
                req.body = body.as_bytes().to_vec();
            }
            // Stored credentials belong to the server they came from.
            let mut dropped = Vec::new();
            if origin_of(&req.url) != stored_origin {
                for name in ["cookie", "authorization", "proxy-authorization"] {
                    if req.headers.remove(name) > 0 {
                        dropped.push(name);
                    }
                }
            }
            require_in_scope(cx, &req.url, ActionRisk::from_http_method(&req.method))?;

            // What goes out is judged like an `http_request` of the same line: a stored
            // DELETE, a method override or a destructive path is blocked or asked about here,
            // whatever the tool's own class.
            let sent_headers: Vec<(String, String)> = req
                .headers
                .iter()
                .map(|(n, v)| (n.to_string(), v.to_string()))
                .collect();
            let verdict = evaluate_effect(
                &ToolAction::Http {
                    method: &req.method,
                    url: &req.url,
                    headers: &sent_headers,
                    body: (!req.body.is_empty()).then_some(req.body.as_slice()),
                },
                cx.effects,
                cx.policy,
            );
            match verdict.action {
                EffectAction::Block => return Err(ToolError::PolicyDenied(verdict.reason)),
                EffectAction::Ask if !cx.approved => {
                    return Err(ToolError::ApprovalRequired(verdict.reason));
                }
                EffectAction::Ask | EffectAction::Allow | EffectAction::Warn => {}
            }

            let host = reqwest::Url::parse(&req.url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_string));
            if let Some(host) = &host {
                cx.pacer.acquire(host).await;
            }
            let resp = replay_with_options(
                &req,
                cx.policy,
                cx.store,
                ReplayOptions {
                    blobs: cx.blobs,
                    bus: cx.bus,
                    actor_label: "autonomous-agent",
                    tool_source: ToolSource::Agent,
                    ..ReplayOptions::default()
                },
            )
            .await
            .map_err(failed)?;
            if let Some(host) = &host {
                cx.pacer.record_status(host, resp.status_code);
            }
            let annotated = cx
                .store
                .upsert_traffic_annotation(&TrafficAnnotationRecord {
                    traffic_id: resp.traffic_id,
                    color: String::new(),
                    bookmarked: false,
                    tags: vec![format!("replay-of:{id}")],
                    note: format!("Sent again by the agent from History item {id}."),
                    updated_at_ms: now_ms(),
                })
                .is_ok();
            let snippet: String = resp.body_utf8.chars().take(2048).collect();
            Ok(ToolOutput::text(clip(format!(
                "traffic_id={} (repeats {id}{}{}) status={} duration_ms={}\n{snippet}",
                resp.traffic_id,
                if annotated {
                    ""
                } else {
                    ", annotation not saved"
                },
                if dropped.is_empty() {
                    String::new()
                } else {
                    format!(
                        ", the address is on another host so the stored {} header was not sent",
                        dropped.join(" and ")
                    )
                },
                resp.status_code,
                resp.duration_ms,
            ))))
        })
    }
}

/// Scheme, host and port of an address: what a credential is tied to.
fn origin_of(url: &str) -> Option<(String, String, Option<u16>)> {
    let parsed = reqwest::Url::parse(url).ok()?;
    Some((
        parsed.scheme().to_string(),
        parsed.host_str()?.to_ascii_lowercase(),
        parsed.port_or_known_default(),
    ))
}

#[cfg(test)]
mod tests {
    use super::text_window;

    #[test]
    fn a_window_never_splits_a_character_and_always_advances() {
        let text = "aé漢b";
        // `é` is two bytes (1..3) and `漢` three (3..6).
        assert_eq!(text_window(text, 2, 10), (3, 7));
        assert_eq!(text_window(text, 0, 2), (0, 1));
        assert_eq!(text_window(text, 1, 1), (1, 3));
        assert_eq!(text_window(text, 99, 4), (7, 7));
    }
}
