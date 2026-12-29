//! The saved settings that change live traffic (Luau hooks, asset rules, the assessment
//! User-Agent, the noise pacer and host leases) as the controls the proxy and every replay
//! send through: [`saved_pipeline`].

use std::sync::Arc;

use domain::{Actor, EventBus, EventKind, HeaderList, LuauHookRecord, WorkspaceStore};
use policy::{AssessmentIdentity, AssetInterceptRule, EgressPacer, StatefulLeaseRegistry};
use proxy::{HookHttpRequest, HookHttpResponse, ProxyPipelineControls, RequestResponseHook};
use serde_json::{Value, json};
use url::Url;

use crate::luau::{run_luau_http_hook, validate_luau_http_hook};
use crate::luau_runtime::MAX_HOOK_BODY_BYTES;

/// The workspace setting that holds the [`AssessmentIdentity`].
pub const ASSESSMENT_IDENTITY_KEY: &str = "assessment_identity_json";

/// The phases a hook runs in, each with the function its script defines.
pub const HOOK_PHASES: [(&str, &str); 2] = [("request", "on_request"), ("response", "on_response")];

/// The function a `phase` hook's script has to define.
///
/// # Errors
/// `phase` is neither `request` nor `response`.
pub fn hook_function(phase: &str) -> Result<&'static str, String> {
    HOOK_PHASES
        .iter()
        .find(|(name, _)| *name == phase)
        .map(|(_, function)| *function)
        .ok_or_else(|| format!("a hook's phase is request or response, not '{phase}'"))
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
        all.retain(|h| h.enabled);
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

/// The saved asset rules.
///
/// # Errors
/// The store could not be read, or a saved rule cannot be: nothing is to be sent then.
pub fn saved_asset_rules(store: &WorkspaceStore) -> Result<Vec<AssetInterceptRule>, String> {
    store
        .list_asset_intercept_rules()
        .map_err(|e| e.to_string())?
        .into_iter()
        .filter(|r| r.enabled)
        .map(|r| {
            AssetInterceptRule::parse(&r.id, &r.name, true, &r.match_kind, &r.pattern, &r.action)
                .map_err(|e| format!("saved asset rule '{}' cannot be applied: {e}", r.name))
        })
        .collect()
}

/// The controls the saved settings ask of every send, with `pacer` and `leases` shared by all
/// of them.
///
/// # Errors
/// A saved setting cannot be read: sending without it is not the same as not having it.
pub fn saved_pipeline(
    store: &WorkspaceStore,
    bus: &EventBus,
    pacer: Arc<EgressPacer>,
    leases: Arc<StatefulLeaseRegistry>,
) -> Result<ProxyPipelineControls, String> {
    let identity = match store
        .get_kv(ASSESSMENT_IDENTITY_KEY)
        .map_err(|e| e.to_string())?
    {
        Some(raw) => serde_json::from_str::<AssessmentIdentity>(&raw)
            .map_err(|e| format!("saved Assessment User-Agent is unreadable: {e}"))?,
        None => AssessmentIdentity::default(),
    };
    let mut pipeline = ProxyPipelineControls::default()
        .with_pacer(pacer)
        .with_leases(leases)
        .with_intercept_rules(saved_asset_rules(store)?)
        .with_identity_rules(vec![identity]);
    if let Some(hooks) = SavedHooks::load(store, bus.clone())? {
        pipeline = pipeline.with_hooks(Arc::new(hooks));
    }
    Ok(pipeline)
}
