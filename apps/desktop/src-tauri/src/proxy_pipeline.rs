//! Runtime controls the browser proxy applies to every in-scope exchange, built from the
//! workspace's saved Luau hooks, Assessment User-Agent, asset interception rules and the
//! operator-saved session cookies. Saving any of them swaps the running proxy's controls in place.

use std::sync::Arc;

use penta_core::{HeaderList, LuauHookRecord, WorkspaceStore};
use penta_plugins::{run_luau_http_hook, validate_luau_http_hook};
use penta_policy::{AssessmentIdentity, AssetInterceptRule};
use penta_proxy::{
    HookChain, HookHttpRequest, HookHttpResponse, ProxyPipelineControls, RequestResponseHook,
    SessionJarStore,
};
use serde_json::{Value, json};

use crate::DesktopState;

/// Workspace KV key of the saved Assessment User-Agent.
pub(crate) const ASSESSMENT_IDENTITY_KV: &str = "assessment_identity_json";

/// Script functions a hook of `phase` must define: `on_request` for `request` hooks,
/// `on_response` for `response` hooks, both for `both`.
fn phase_functions(phase: &str) -> Option<&'static [&'static str]> {
    match phase {
        "request" => Some(&["on_request"]),
        "response" => Some(&["on_response"]),
        "both" => Some(&["on_request", "on_response"]),
        _ => None,
    }
}

/// Reject a hook the proxy could not run: an unknown phase, a script that does not compile, or
/// one missing its phase function(s).
pub(crate) fn validate_luau_hook(phase: &str, script: &str) -> Result<(), String> {
    let functions = phase_functions(phase).ok_or_else(|| {
        format!("unknown Luau hook phase '{phase}' (expected request, response or both)")
    })?;
    validate_luau_http_hook(script, functions).map_err(|e| format!("invalid Luau hook: {e}"))
}

/// One saved Luau hook running inside the proxy.
#[derive(Debug)]
struct LuauProxyHook {
    name: String,
    script: String,
    on_request: bool,
    on_response: bool,
}

impl LuauProxyHook {
    fn from_record(rec: LuauHookRecord) -> Option<Self> {
        let functions = phase_functions(&rec.phase)?;
        Some(Self {
            name: rec.name,
            script: rec.script,
            on_request: functions.contains(&"on_request"),
            on_response: functions.contains(&"on_response"),
        })
    }

    fn run(&self, fn_name: &str, payload: &Value) -> Result<Value, String> {
        run_luau_http_hook(&self.script, fn_name, payload)
            .map_err(|e| format!("Luau hook '{}' {fn_name}: {e}", self.name))
    }
}

/// Apply a script's returned headers and body; a script sees the body as text, so the exact
/// bytes are kept unless it changed that text.
fn apply_message(out: &Value, body_text: &str, headers: &mut HeaderList, body: &mut Vec<u8>) {
    if let Some(h) = out.get("headers")
        && let Ok(next) = serde_json::from_value::<HeaderList>(h.clone())
    {
        *headers = next;
    }
    if let Some(b) = out.get("body").and_then(Value::as_str)
        && b != body_text
    {
        *body = b.as_bytes().to_vec();
    }
}

impl RequestResponseHook for LuauProxyHook {
    fn on_request(&self, req: &mut HookHttpRequest) -> Result<(), String> {
        if !self.on_request {
            return Ok(());
        }
        let body_text = String::from_utf8_lossy(&req.body).into_owned();
        let out = self.run(
            "on_request",
            &json!({
                "method": req.method,
                "host": req.host,
                "path": req.path,
                "headers": req.headers,
                "body": body_text,
            }),
        )?;
        if let Some(m) = out.get("method").and_then(Value::as_str) {
            req.method = m.to_string();
        }
        if let Some(p) = out.get("path").and_then(Value::as_str) {
            req.path = p.to_string();
        }
        apply_message(&out, &body_text, &mut req.headers, &mut req.body);
        Ok(())
    }

    fn on_response(&self, resp: &mut HookHttpResponse) -> Result<(), String> {
        if !self.on_response {
            return Ok(());
        }
        let body_text = String::from_utf8_lossy(&resp.body).into_owned();
        let out = self.run(
            "on_response",
            &json!({
                "method": resp.method,
                "host": resp.host,
                "path": resp.path,
                "status_code": resp.status_code,
                "headers": resp.headers,
                "body": body_text,
            }),
        )?;
        if let Some(code) = out
            .get("status_code")
            .and_then(Value::as_u64)
            .and_then(|c| u16::try_from(c).ok())
        {
            resp.status_code = code;
        }
        apply_message(&out, &body_text, &mut resp.headers, &mut resp.body);
        Ok(())
    }

    fn handles_responses(&self) -> bool {
        self.on_response
    }
}

fn parse_asset_rule(rec: penta_core::AssetInterceptRuleRecord) -> Option<AssetInterceptRule> {
    Some(AssetInterceptRule {
        match_kind: serde_json::from_value(Value::String(rec.match_kind)).ok()?,
        action: serde_json::from_value(Value::String(rec.action)).ok()?,
        id: rec.id,
        name: rec.name,
        enabled: rec.enabled,
        pattern: rec.pattern,
    })
}

/// The saved Assessment User-Agent, or the disabled default.
pub(crate) fn load_assessment_identity(
    store: &WorkspaceStore,
) -> Result<AssessmentIdentity, String> {
    match store
        .get_kv(ASSESSMENT_IDENTITY_KV)
        .map_err(|e| e.to_string())?
    {
        Some(raw) => serde_json::from_str(&raw).map_err(|e| e.to_string()),
        None => Ok(AssessmentIdentity::default()),
    }
}

/// Proxy controls from the workspace's saved settings and the operator-saved session cookies,
/// plus the error of an unreadable saved Assessment User-Agent, which is left disabled rather
/// than stopping the proxy.
pub(crate) fn build_pipeline(
    store: &WorkspaceStore,
    jar: &SessionJarStore,
) -> Result<(ProxyPipelineControls, Option<String>), String> {
    let hooks: Vec<Arc<dyn RequestResponseHook>> = store
        .list_luau_hooks()
        .map_err(|e| e.to_string())?
        .into_iter()
        .filter(|h| h.enabled)
        .filter_map(LuauProxyHook::from_record)
        .map(|h| Arc::new(h) as Arc<dyn RequestResponseHook>)
        .collect();
    let asset_rules = store
        .list_asset_intercept_rules()
        .map_err(|e| e.to_string())?
        .into_iter()
        .filter_map(parse_asset_rule)
        .collect();
    let (identity, identity_error) = match load_assessment_identity(store) {
        Ok(identity) => (identity, None),
        Err(e) => (
            AssessmentIdentity::default(),
            Some(format!(
                "saved Assessment User-Agent is unreadable and was ignored: {e}"
            )),
        ),
    };
    // Browser traffic keeps its own session: only cookies the operator saved are injected.
    let mut pipeline = ProxyPipelineControls::default()
        .with_intercept_rules(asset_rules)
        .with_identity_rules(vec![identity])
        .with_saved_session_jar(Arc::new(jar.clone()));
    if !hooks.is_empty() {
        pipeline = pipeline.with_hooks(Arc::new(HookChain::new(hooks)));
    }
    Ok((pipeline, identity_error))
}

/// Seed a session jar with the workspace's saved cookies.
pub(crate) fn load_session_jar(store: &WorkspaceStore) -> SessionJarStore {
    SessionJarStore::with_cookies(store.list_session_cookies().unwrap_or_default())
}

/// Swap the running proxy's controls after a saved hook, cookie, User-Agent or asset rule changed.
/// The controls are read under the proxy lock, so of overlapping saves the last one wins.
pub(crate) async fn refresh_proxy_pipeline(state: &DesktopState) -> Result<(), String> {
    let guard = state.active_proxy.lock().await;
    if let Some(proxy) = guard.as_ref() {
        let (pipeline, _identity_error) = build_pipeline(&state.store, &state.session_jar)?;
        proxy.update_pipeline(pipeline);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use penta_core::{
        AssetInterceptRuleRecord, BlobStore, EventBus, LuauHookRecord, SessionCookieRecord,
        WorkspaceStore,
    };
    use penta_policy::{AssessmentIdentity, ScopePolicy};
    use penta_proxy::{ProxyConfig, ProxyStartOptions, start_proxy_with_options};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use super::{ASSESSMENT_IDENTITY_KV, build_pipeline, load_session_jar};

    /// Answers every request with its own request head as the body.
    async fn echo_upstream() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind upstream");
        let addr = listener.local_addr().expect("upstream addr");
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        match socket.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let head = String::from_utf8_lossy(&buf).into_owned();
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{head}",
                        head.len()
                    );
                    let _ = socket.write_all(reply.as_bytes()).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        addr
    }

    async fn get_through(proxy: SocketAddr, upstream: SocketAddr) -> String {
        let mut client = TcpStream::connect(proxy).await.expect("connect proxy");
        let raw = format!(
            "GET http://{upstream}/api/me HTTP/1.1\r\nHost: {upstream}\r\nUser-Agent: Browser/1.0\r\nConnection: close\r\n\r\n"
        );
        client.write_all(raw.as_bytes()).await.expect("send");
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.expect("read");
        String::from_utf8_lossy(&out).into_owned()
    }

    fn save_hook(store: &WorkspaceStore, marker: &str) {
        store
            .upsert_luau_hook(&LuauHookRecord {
                id: "hook-sign".to_string(),
                name: "Sign".to_string(),
                phase: "request".to_string(),
                enabled: true,
                version: 1,
                script: format!(
                    "function on_request(req)\n  req.headers[\"X-Penta-Hook\"] = \"{marker}\"\n  return req\nend"
                ),
                updated_at_ms: 1,
            })
            .expect("save hook");
    }

    #[tokio::test]
    async fn saved_hook_user_agent_cookie_and_asset_rule_shape_proxied_traffic_live() {
        let upstream = echo_upstream().await;
        let store = WorkspaceStore::open_in_memory().expect("store");
        save_hook(&store, "v1");
        let identity = AssessmentIdentity {
            enabled: true,
            engagement_ref: "eng-42".to_string(),
            allowed_origins: vec![format!("http://{upstream}")],
        };
        store
            .set_kv(
                ASSESSMENT_IDENTITY_KV,
                &serde_json::to_string(&identity).expect("identity json"),
                1,
            )
            .expect("save identity");
        store
            .upsert_session_cookie(&SessionCookieRecord {
                id: "127.0.0.1:/:sid".to_string(),
                domain: "127.0.0.1".to_string(),
                path: "/".to_string(),
                name: "sid".to_string(),
                value: "saved-session".to_string(),
                secure: false,
                http_only: true,
                updated_at_ms: 1,
            })
            .expect("save cookie");
        let jar = load_session_jar(&store);

        let dir = std::env::temp_dir().join(format!("penta-pipeline-{}", upstream.port()));
        let proxy = start_proxy_with_options(
            ProxyConfig {
                listen_addr: "127.0.0.1:0".to_string(),
                ..ProxyConfig::default()
            },
            ScopePolicy::new(vec![upstream.to_string()], vec![], true),
            store.clone(),
            BlobStore::open(dir.join("blobs")).expect("blobs"),
            EventBus::new(),
            "pipeline-test",
            ProxyStartOptions::default()
                .with_pipeline(build_pipeline(&store, &jar).expect("pipeline").0),
        )
        .await
        .expect("start proxy");

        let seen = get_through(proxy.addr, upstream).await.to_ascii_lowercase();
        assert!(seen.contains("x-penta-hook: v1"), "{seen}");
        assert!(
            seen.contains("user-agent: penta-assessment/1.0 (engagement=eng-42)"),
            "{seen}"
        );
        assert!(!seen.contains("browser/1.0"), "{seen}");
        assert!(seen.contains("sid=saved-session"), "{seen}");

        // Saving a new hook version takes effect without restarting the listener.
        save_hook(&store, "v2");
        proxy.update_pipeline(build_pipeline(&store, &jar).expect("pipeline").0);
        let seen = get_through(proxy.addr, upstream).await.to_ascii_lowercase();
        assert!(seen.contains("x-penta-hook: v2"), "{seen}");

        // A valid hook that fails on live traffic answers 502 naming the hook.
        store
            .upsert_luau_hook(&LuauHookRecord {
                id: "hook-sign".to_string(),
                name: "Sign".to_string(),
                phase: "request".to_string(),
                enabled: true,
                version: 3,
                script: "function on_request(req)\n  error(\"boom\")\nend".to_string(),
                updated_at_ms: 3,
            })
            .expect("save failing hook");
        proxy.update_pipeline(build_pipeline(&store, &jar).expect("pipeline").0);
        let failed = get_through(proxy.addr, upstream).await;
        assert!(failed.starts_with("HTTP/1.1 502"), "{failed}");
        assert!(failed.contains("Luau hook 'Sign'"), "{failed}");

        // A saved asset rule blocks the host for the running proxy.
        store
            .upsert_asset_intercept_rule(&AssetInterceptRuleRecord {
                id: "block-local".to_string(),
                name: "No local".to_string(),
                enabled: true,
                match_kind: "ip".to_string(),
                pattern: "127.0.0.1".to_string(),
                action: "block".to_string(),
                created_at_ms: 1,
            })
            .expect("save asset rule");
        proxy.update_pipeline(build_pipeline(&store, &jar).expect("pipeline").0);
        let blocked = get_through(proxy.addr, upstream).await;
        assert!(
            blocked.contains("blocked by asset intercept rule 'No local'"),
            "{blocked}"
        );
        assert!(
            !blocked.to_ascii_lowercase().contains("x-penta-hook"),
            "{blocked}"
        );

        proxy.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn saving_a_luau_hook_that_cannot_run_is_rejected() {
        let store = WorkspaceStore::open_in_memory().expect("store");
        let save = |phase: &str, script: &str| {
            crate::upsert_luau_hook_versioned(
                &store,
                "hook-1".to_string(),
                "Hook".to_string(),
                phase.to_string(),
                true,
                script.to_string(),
            )
        };
        let syntax = save("request", "function on_request(req) return req");
        assert!(syntax.is_err(), "{syntax:?}");
        let missing = save("request", "function on_response(resp) return resp end");
        assert!(
            missing.as_ref().is_err_and(|e| e.contains("on_request")),
            "{missing:?}"
        );
        let half = save("both", "function on_request(req) return req end");
        assert!(
            half.as_ref().is_err_and(|e| e.contains("on_response")),
            "{half:?}"
        );
        let phase = save("sideways", "function on_request(req) return req end");
        assert!(phase.is_err(), "{phase:?}");
        assert!(store.list_luau_hooks().expect("list").is_empty());

        assert!(save("response", "function on_response(resp) return resp end").is_ok());
        assert!(
            save(
                "both",
                "function on_request(r) return r end\nfunction on_response(r) return r end"
            )
            .is_ok()
        );
    }

    #[test]
    fn corrupt_saved_identity_is_reported_and_ignored_not_fatal() {
        let store = WorkspaceStore::open_in_memory().expect("store");
        store
            .set_kv(ASSESSMENT_IDENTITY_KV, "{not json", 1)
            .expect("save corrupt identity");
        let (pipeline, identity_error) =
            build_pipeline(&store, &load_session_jar(&store)).expect("pipeline still builds");
        assert!(
            identity_error
                .as_deref()
                .is_some_and(|e| e.contains("Assessment User-Agent")),
            "{identity_error:?}"
        );
        assert_eq!(pipeline.identity_rules, vec![AssessmentIdentity::default()]);
    }
}
