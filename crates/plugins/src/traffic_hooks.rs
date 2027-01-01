//! The saved settings that change live traffic (Luau hooks, asset rules, the assessment
//! User-Agent, the noise pacer and host leases) as the controls the proxy and every replay
//! send through: [`saved_pipeline`].

use std::path::Path;
use std::sync::Arc;

use domain::{
    Actor, AssetInterceptRuleRecord, BlobStore, EventBus, EventKind, HeaderList, LuauHookRecord,
    TrafficRecord, WorkspaceStore,
};
use policy::{AssetInterceptRule, EgressPacer, NoiseProfile, StatefulLeaseRegistry};
use proxy::encoding::{DEFAULT_MAX_DECODED_BYTES, unpack_body};
use proxy::viewers::{Head, MAX_LINES, Plain, Unpacked, plain_body};
use proxy::{
    HookHttpRequest, HookHttpResponse, ProxyPipelineControls, RequestResponseHook,
    saved_host_rules, saved_identity,
};
use serde_json::{Value, json};
use url::Url;

use crate::luau::{run_luau_http_hook, run_luau_view_hook, validate_luau_http_hook};
use crate::luau_runtime::MAX_HOOK_BODY_BYTES;

/// The phases a hook runs in, each with the function its script defines. A `view` hook only
/// reads: it adds a view to a message in the window, and the proxy never runs it.
pub const HOOK_PHASES: [(&str, &str); 3] = [
    ("request", "on_request"),
    ("response", "on_response"),
    ("view", "on_view"),
];

/// The text a view hook may return.
const MAX_VIEW_BYTES: usize = 256 * 1024;
/// Characters of one of its lines, and of its error, at most.
const MAX_VIEW_LINE: usize = 2_000;

/// The function a `phase` hook's script has to define.
///
/// # Errors
/// `phase` is not one of [`HOOK_PHASES`].
pub fn hook_function(phase: &str) -> Result<&'static str, String> {
    HOOK_PHASES
        .iter()
        .find(|(name, _)| *name == phase)
        .map(|(_, function)| *function)
        .ok_or_else(|| format!("a hook's phase is request, response or view, not '{phase}'"))
}

/// Check `hook` and save it, as a new one or over the one with its id.
///
/// # Errors
/// No name, an unknown phase, a script that does not compile or lacks the phase's function, or
/// the store refused.
pub fn save_hook(store: &WorkspaceStore, hook: &LuauHookRecord) -> Result<(), String> {
    if hook.name.trim().is_empty() {
        return Err("a hook needs a name".to_string());
    }
    validate_luau_http_hook(&hook.script, &[hook_function(&hook.phase)?])
        .map_err(|e| e.to_string())?;
    store.upsert_luau_hook(hook).map_err(|e| e.to_string())
}

/// Turn a saved hook on or off. Off always works, also for a script that no longer compiles.
///
/// # Errors
/// There is no such hook, it cannot run, it came with the workspace and was not allowed on this
/// computer, or the store refused.
pub fn switch_hook(store: &WorkspaceStore, id: &str, on: bool) -> Result<(), String> {
    let grant = format!("hook:{id}");
    // Grants are listed with such characters written out, so the id cannot be compared.
    let plain = id.chars().all(|c| c.is_ascii_graphic() || c == ' ');
    if on
        && store
            .inactive_grants()
            .map_err(|e| e.to_string())?
            .iter()
            .any(|g| g.id == grant || (!plain && g.id.starts_with("hook:")))
    {
        return Err(
            "this hook came with the workspace: read it and allow it in Settings › Agents, or \
             with `penta-cli trust`"
                .to_string(),
        );
    }
    let mut hook = store
        .list_luau_hooks()
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|h| h.id == id)
        .ok_or("this hook is no longer saved")?;
    hook.enabled = on;
    if on {
        save_hook(store, &hook)
    } else {
        store.upsert_luau_hook(&hook).map_err(|e| e.to_string())
    }
}

/// The enabled hooks, run in the order saved, oldest change first.
#[derive(Debug)]
pub struct SavedHooks {
    request: Vec<LuauHookRecord>,
    response: Vec<LuauHookRecord>,
    bus: EventBus,
}

impl SavedHooks {
    /// The hooks of `store` that are on; `None` when there are none.
    ///
    /// # Errors
    /// The store could not be read.
    pub fn load(store: &WorkspaceStore, bus: EventBus) -> Result<Option<Self>, String> {
        let mut all = store.list_luau_hooks().map_err(|e| e.to_string())?;
        all.retain(|h| h.enabled && h.phase != "view");
        if all.is_empty() {
            return Ok(None);
        }
        // Listed newest first.
        all.reverse();
        let (request, rest): (Vec<_>, Vec<_>) = all.into_iter().partition(|h| h.phase == "request");
        Ok(Some(Self {
            request,
            response: rest.into_iter().filter(|h| h.phase == "response").collect(),
            bus,
        }))
    }

    fn tell(&self, message: String) {
        self.bus
            .publish(Actor::System, EventKind::AssetUpdated, message);
    }

    /// `false`, and said so, when a body is too large to hand to a script.
    fn fits(&self, phase: &str, host: &str, len: usize) -> bool {
        let fits = len <= MAX_HOOK_BODY_BYTES;
        if !fits {
            self.tell(format!(
                "{host}: {phase} hooks skipped, the body is over {MAX_HOOK_BODY_BYTES} bytes"
            ));
        }
        fits
    }
}

impl RequestResponseHook for SavedHooks {
    fn on_request(&self, req: &mut HookHttpRequest) -> Result<(), String> {
        if self.request.is_empty() || !self.fits("request", &req.host, req.body.len()) {
            return Ok(());
        }
        for hook in &self.request {
            run_request_hook(&hook.script, req).map_err(|why| {
                let message = format!("Luau request hook `{}` {why}", hook.name);
                self.tell(format!("{message}; the request was not sent"));
                message
            })?;
        }
        Ok(())
    }

    fn on_response(&self, resp: &mut HookHttpResponse) -> Result<(), String> {
        if !self.fits("response", &resp.host, resp.body.len()) {
            return Ok(());
        }
        for hook in &self.response {
            run_response_hook(&hook.script, resp).map_err(|why| {
                let message = format!("Luau response hook `{}` {why}", hook.name);
                self.tell(format!("{message}; the response was not passed on"));
                message
            })?;
        }
        Ok(())
    }

    fn handles_responses(&self) -> bool {
        !self.response.is_empty()
    }
}

fn header_pairs(headers: &HeaderList) -> Vec<[&str; 2]> {
    headers.iter().map(|(k, v)| [k, v]).collect()
}

/// The headers a script returned, or `None` when it returned none.
fn returned_headers(out: &Value) -> Result<Option<HeaderList>, String> {
    let Some(pairs) = out.get("headers").and_then(Value::as_array) else {
        return Ok(None);
    };
    let mut headers = HeaderList::default();
    for pair in pairs {
        let (Some(name), Some(value)) = (
            pair.get(0).and_then(Value::as_str),
            pair.get(1).and_then(Value::as_str),
        ) else {
            continue;
        };
        if name.is_empty()
            || name.chars().any(char::is_control)
            || value.chars().any(|c| matches!(c, '\r' | '\n' | '\0'))
        {
            return Err("emitted invalid header characters".to_string());
        }
        headers.push(name, value);
    }
    Ok(Some(headers))
}

/// The body a script returned, when it is not the text it was handed: a body that is not
/// UTF-8 keeps its bytes unless the script writes another one.
fn returned_body(out: &Value, handed: &str) -> Result<Option<Vec<u8>>, String> {
    match out.get("body").and_then(Value::as_str) {
        Some(body) if body != handed => {
            if body.len() > MAX_HOOK_BODY_BYTES {
                return Err(format!(
                    "exceeded the {MAX_HOOK_BODY_BYTES} byte body limit"
                ));
            }
            Ok(Some(body.as_bytes().to_vec()))
        }
        _ => Ok(None),
    }
}

/// Run one `on_request` over `req`. The script may change the method, the path or the path of
/// `url`, the headers and the body; it may not send the request to another origin.
///
/// # Errors
/// The script failed, ran over its budget, or returned something that cannot be sent. `req`
/// is then not to be sent.
pub fn run_request_hook(script: &str, req: &mut HookHttpRequest) -> Result<(), String> {
    let url = format!("{}://{}{}", req.scheme, req.host, req.path);
    let body = String::from_utf8_lossy(&req.body);
    let message = json!({
        "method": req.method,
        "url": url,
        "host": req.host,
        "path": req.path,
        "headers": header_pairs(&req.headers),
        "body": body,
    });
    let out =
        run_luau_http_hook(script, "on_request", &message).map_err(|e| format!("failed: {e}"))?;
    let body = returned_body(&out, &body)?;
    let headers = returned_headers(&out)?;
    let changed = |key: &str, was: &str| {
        out.get(key)
            .and_then(Value::as_str)
            .filter(|now| *now != was)
            .map(str::to_string)
    };
    if let Some(next) = changed("url", &url) {
        if next.chars().any(char::is_control) {
            return Err("produced control characters in the URL".to_string());
        }
        let was = Url::parse(&url).map_err(|e| format!("cannot read the request URL: {e}"))?;
        let next = Url::parse(&next).map_err(|e| format!("produced an invalid URL: {e}"))?;
        if next.origin() != was.origin() {
            return Err("attempted to change request origin (blocked by policy)".to_string());
        }
        req.path = next.path().to_string();
        if let Some(query) = next.query() {
            req.path = format!("{}?{query}", req.path);
        }
    } else if let Some(path) = changed("path", &req.path) {
        req.path = path;
    }
    if let Some(method) = changed("method", &req.method) {
        if method.is_empty()
            || method
                .chars()
                .any(|c| !c.is_ascii_alphanumeric() && c != '-')
        {
            return Err("produced an invalid HTTP method".to_string());
        }
        req.method = method;
    }
    if let Some(headers) = headers {
        req.headers = headers;
    }
    if let Some(body) = body {
        req.body = body;
    }
    Ok(())
}

/// Run one `on_response` over `resp`. The script may change the status, headers and body.
///
/// # Errors
/// The script failed, ran over its budget, or returned something that is not a response.
pub fn run_response_hook(script: &str, resp: &mut HookHttpResponse) -> Result<(), String> {
    let body = String::from_utf8_lossy(&resp.body);
    let message = json!({
        "method": resp.method,
        "host": resp.host,
        "path": resp.path,
        "status": resp.status_code,
        "headers": header_pairs(&resp.headers),
        "body": body,
    });
    let out =
        run_luau_http_hook(script, "on_response", &message).map_err(|e| format!("failed: {e}"))?;
    let body = returned_body(&out, &body)?;
    let headers = returned_headers(&out)?;
    if let Some(status) = out.get("status").and_then(Value::as_f64) {
        if status.fract() != 0.0 || !(100.0..=599.0).contains(&status) {
            return Err(format!("produced an invalid status {status}"));
        }
        resp.status_code = status as u16;
    }
    if let Some(headers) = headers {
        resp.headers = headers;
    }
    if let Some(body) = body {
        resp.body = body;
    }
    Ok(())
}

/// Check `rule` and save it, as a new one or over the one with its id.
///
/// # Errors
/// No name, a kind, pattern or action that cannot be applied, or the store refused.
pub fn save_asset_rule(
    store: &WorkspaceStore,
    rule: &AssetInterceptRuleRecord,
) -> Result<(), String> {
    if rule.name.trim().is_empty() {
        return Err("a host rule needs a name".to_string());
    }
    AssetInterceptRule::parse(
        &rule.id,
        &rule.name,
        rule.enabled,
        &rule.match_kind,
        &rule.pattern,
        &rule.action,
    )?;
    store
        .upsert_asset_intercept_rule(rule)
        .map_err(|e| e.to_string())
}

/// Turn a saved host rule on or off. Off always works, also for a rule that cannot be applied.
///
/// # Errors
/// There is no such rule, it cannot be applied, or the store refused.
pub fn switch_asset_rule(store: &WorkspaceStore, id: &str, on: bool) -> Result<(), String> {
    let mut rule = store
        .list_asset_intercept_rules()
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|r| r.id == id)
        .ok_or("this host rule is no longer saved")?;
    rule.enabled = on;
    if on {
        save_asset_rule(store, &rule)
    } else {
        store
            .upsert_asset_intercept_rule(&rule)
            .map_err(|e| e.to_string())
    }
}

/// Where Settings keeps the workspace's noise profile.
pub const NOISE_PROFILE_KV: &str = "noise_profile";

/// The workspace's pacer: one with every process of `workspace`, under the noise profile
/// saved at the time of each send.
///
/// # Errors
/// The saved profile cannot be read.
pub fn workspace_pacer(store: &WorkspaceStore, workspace: &Path) -> Result<EgressPacer, String> {
    let read = |store: &WorkspaceStore| {
        store
            .get_kv(NOISE_PROFILE_KV)
            .map(|raw| raw.map(|raw| NoiseProfile::from_str_lossy(&raw)))
            .map_err(|e| e.to_string())
    };
    let profile = read(store)?.unwrap_or_default();
    let store = store.clone();
    Ok(EgressPacer::from_profile(profile)
        .shared(workspace)
        .following(move || read(&store).ok().flatten()))
}

/// The controls the saved settings ask of every send, with `pacer` and `leases` shared by all
/// of them. A sender that takes its own room on the host gives no `pacer`.
///
/// # Errors
/// A saved setting cannot be read: sending without it is not the same as not having it.
pub fn saved_pipeline(
    store: &WorkspaceStore,
    bus: &EventBus,
    pacer: Option<Arc<EgressPacer>>,
    leases: Arc<StatefulLeaseRegistry>,
) -> Result<ProxyPipelineControls, String> {
    let mut pipeline = ProxyPipelineControls {
        pacer,
        ..ProxyPipelineControls::default()
    }
    .with_leases(leases)
    .with_intercept_rules(saved_host_rules(store)?)
    .with_identity_rules(vec![saved_identity(store)?]);
    if let Some(hooks) = SavedHooks::load(store, bus.clone())? {
        pipeline = pipeline.with_hooks(Arc::new(hooks));
    }
    Ok(pipeline)
}

/// Run one `on_view` over a message. The script reads `msg.side` (`request` or `response`),
/// `msg.method` and `msg.target` (a request), `msg.status` (a response), `msg.headers`,
/// `msg.body` (the bytes, their content encoding undone) and `msg.encoded`, which is true when
/// that could not be done and `msg.body` is still the coded bytes. It returns text, or nil when
/// it has nothing to show, and gets no way to send, record or change anything. Text past
/// [`MAX_LINES`] lines, [`MAX_VIEW_LINE`] characters a line or [`MAX_VIEW_BYTES`] in all is
/// cut, and says so; an error is cut the same way.
///
/// # Errors
/// The body is too large for a script, the script failed, ran over its budget or its time, or
/// it returned something that is not text.
pub fn run_view_hook(script: &str, head: &Head, body: &Plain) -> Result<Option<String>, String> {
    if body.bytes.len() > MAX_HOOK_BODY_BYTES || body.unpacked == Unpacked::First {
        return Err(format!(
            "it was not run, the body is over {MAX_HOOK_BODY_BYTES} bytes"
        ));
    }
    let message = json!({
        "side": if head.response { "response" } else { "request" },
        "method": head.method,
        "target": head.target,
        "status": head.status,
        "headers": header_pairs(&head.headers),
        "encoded": matches!(body.unpacked, Unpacked::Failed { .. }),
    });
    match run_luau_view_hook(script, &message, &body.bytes) {
        Ok(text) => Ok(text
            .filter(|t| !t.is_empty())
            .map(|t| bounded(&t, MAX_VIEW_BYTES))),
        Err(e) => Err(bounded(&e.to_string(), MAX_VIEW_LINE)),
    }
}

/// `text` within a view's lines, line width and `max` bytes, saying when it was cut.
fn bounded(text: &str, max: usize) -> String {
    let mut out = String::new();
    let mut cut = false;
    'lines: for (n, line) in text.lines().enumerate() {
        if n == MAX_LINES {
            cut = true;
            break;
        }
        if n > 0 {
            out.push('\n');
        }
        for (i, c) in line.chars().enumerate() {
            if out.len() + c.len_utf8() > max {
                cut = true;
                break 'lines;
            }
            if i == MAX_VIEW_LINE {
                out.push('…');
                cut = true;
                break;
            }
            out.push(c);
        }
    }
    if cut {
        out.push_str("\n… (cut)");
    }
    out
}

/// What one saved view hook made of a message: its text, or why it failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookView {
    pub id: String,
    pub name: String,
    pub text: Result<String, String>,
}

/// The view hooks that are on, run over one message, those with nothing to show left out. A hook
/// that came with the workspace and was not allowed here reads as off, so it never runs.
///
/// # Errors
/// The store could not be read.
pub fn view_hooks(
    store: &WorkspaceStore,
    head: &Head,
    body: &Plain,
) -> Result<Vec<HookView>, String> {
    let mut all = store.list_luau_hooks().map_err(|e| e.to_string())?;
    all.retain(|h| h.enabled && h.phase == "view");
    // Listed newest first.
    all.reverse();
    Ok(all
        .into_iter()
        .filter_map(|hook| {
            let text = run_view_hook(&hook.script, head, body).transpose()?;
            Some(HookView {
                id: hook.id,
                name: hook.name,
                text,
            })
        })
        .collect())
}

/// What a hook did to a stored exchange, as text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookTrial {
    /// The message a request or response hook was given and what it made of it.
    Rewrite { before: String, after: String },
    /// What a view hook shows for each message of the exchange; `None` when nothing.
    View {
        request: Result<Option<String>, String>,
        /// `None` also when the exchange has no response.
        response: Result<Option<String>, String>,
    },
}

/// Run `script` over a stored exchange, sending nothing.
///
/// # Errors
/// The exchange lacks the message `phase` names, its body cannot be read, or the script failed.
pub fn try_hook(
    phase: &str,
    script: &str,
    record: &TrafficRecord,
    blobs: &BlobStore,
) -> Result<HookTrial, String> {
    let read = |hash: &Option<String>| match hash {
        Some(hash) => blobs.get(hash).map_err(|e| e.to_string()),
        None => Ok(Vec::new()),
    };
    let headers = |json: &str| {
        serde_json::from_str::<HeaderList>(json).map_err(|e| format!("its headers: {e}"))
    };
    let function = hook_function(phase)?;
    if function == "on_view" {
        let view = |response: bool| {
            let (head, hash) = if response {
                if record.status_code == 0 {
                    return Ok(None);
                }
                (
                    Head {
                        response: true,
                        status: record.status_code,
                        headers: headers(&record.response_headers_json)?,
                        ..Head::default()
                    },
                    &record.response_blob_hash,
                )
            } else {
                (
                    Head {
                        method: record.method.clone(),
                        target: record.path.clone(),
                        headers: headers(&record.request_headers_json)?,
                        ..Head::default()
                    },
                    &record.request_blob_hash,
                )
            };
            let body = read(hash)?;
            run_view_hook(script, &head, &plain_body(&head.headers, &body))
        };
        return Ok(HookTrial::View {
            request: view(false),
            response: view(true),
        });
    }
    if function == "on_request" {
        let mut req = HookHttpRequest {
            method: record.method.clone(),
            scheme: record.scheme.as_http_str().unwrap_or("http").to_string(),
            host: record.host.clone(),
            path: record.path.clone(),
            headers: headers(&record.request_headers_json)?,
            body: read(&record.request_blob_hash)?,
        };
        let text = |r: &HookHttpRequest| {
            message_text(&format!("{} {}", r.method, r.path), &r.headers, &r.body)
        };
        let before = text(&req);
        run_request_hook(script, &mut req)?;
        return Ok(HookTrial::Rewrite {
            before,
            after: text(&req),
        });
    }
    if record.status_code == 0 {
        return Err("this exchange has no response".to_string());
    }
    let mut resp = HookHttpResponse {
        method: record.method.clone(),
        host: record.host.clone(),
        path: record.path.clone(),
        status_code: record.status_code,
        headers: headers(&record.response_headers_json)?,
        body: read(&record.response_blob_hash)?,
    };
    // As on the wire: a hook sees the plain body.
    unpack_body(&mut resp.headers, &mut resp.body, DEFAULT_MAX_DECODED_BYTES);
    let text = |r: &HookHttpResponse| {
        message_text(&format!("HTTP {}", r.status_code), &r.headers, &r.body)
    };
    let before = text(&resp);
    run_response_hook(script, &mut resp)?;
    Ok(HookTrial::Rewrite {
        before,
        after: text(&resp),
    })
}

fn message_text(first: &str, headers: &HeaderList, body: &[u8]) -> String {
    let mut out = first.to_string();
    for (name, value) in headers.iter() {
        out.push('\n');
        out.push_str(name);
        out.push_str(": ");
        out.push_str(value);
    }
    out.push_str("\n\n");
    out.push_str(&String::from_utf8_lossy(body));
    out
}
