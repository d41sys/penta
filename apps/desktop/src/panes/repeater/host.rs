//! The Repeater's calls into the workspace, beside [`Host::replay`]: saved tabs, a send's
//! response read back from History, last-byte races, the Tier-0 probe, the session cookie jar
//! and auth macros. Each mirrors the Tauri command React calls (`repeater_cmds.rs`,
//! `lib.rs`), and each one that sends refuses first, as [`Host::replay`] does, while the
//! workspace has saved routing this app cannot apply.

use std::sync::Arc;
use std::time::Duration;

use domain::{
    Actor, AssetKind, AssetNode, AuthMacroRecord, EventKind, HeaderList, SessionCookieRecord,
    WorkspaceStore,
};
use plugins::{Tier0ProbeResult, run_tier0_http_probe};
use proxy::group_send::{GroupRequest, GroupSendMode, GroupSendOutcome, send_group};
use proxy::race::{LastByteRaceReport, run_last_byte_race};
use proxy::replay::ReplayOptions;
use proxy::{AuthMacroOutcome, ReplayRequest, decode_body_for_text, execute_auth_macro};
use serde_json::json;

use crate::host::{Host, unapplied_routing};

/// Workspace KV key of the saved Repeater tabs, shared with React (`REPEATER_TABS_KV`).
const REPEATER_TABS_KV: &str = "repeater_tabs_v2";

/// A send's response as History keeps it.
#[derive(Debug, Clone)]
pub struct StoredResponse {
    pub status: u16,
    pub headers: HeaderList,
    /// Exact body bytes as stored.
    pub body: Vec<u8>,
    /// The body decoded to text; empty when it is binary.
    pub body_text: String,
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// The refusal [`Host::replay`] gives while saved settings would change where a send goes;
/// `framed` sends also refuse while request hooks are on, as there.
fn refuse_unapplied(store: &WorkspaceStore, framed: bool) -> Result<(), String> {
    let mut unapplied = unapplied_routing(store)?;
    if framed
        && store
            .list_luau_hooks()
            .map_err(|e| e.to_string())?
            .iter()
            .any(|h| h.enabled && h.phase == "request")
    {
        unapplied.push("Luau request hooks (group/race send)");
    }
    if unapplied.is_empty() {
        return Ok(());
    }
    Err(format!(
        "this workspace has saved settings the Weft app cannot apply to a send yet ({}). \
         Send from the Penta app instead.",
        unapplied.join(", ")
    ))
}

/// The framing headers a race recomputes from the body (`strip_framing_headers`).
fn strip_framing_headers(headers: &mut HeaderList) {
    for name in [
        "content-length",
        "transfer-encoding",
        "connection",
        "proxy-connection",
    ] {
        headers.remove(name);
    }
}

/// Run `fut` as its own task, so that a panic in it comes back as an `Err` and the pane's
/// callback still runs and clears its busy state ([`crate::App::spawn`] calls back only when
/// the future completes). Dropping the returned future (a cancelled send) aborts the task.
/// Must be polled on the host's runtime.
pub(super) async fn caught<T: Send + 'static>(
    fut: impl Future<Output = Result<T, String>> + Send + 'static,
) -> Result<T, String> {
    struct AbortOnDrop(tokio::task::AbortHandle);
    impl Drop for AbortOnDrop {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let task = tokio::spawn(fut);
    let _abort = AbortOnDrop(task.abort_handle());
    task.await
        .unwrap_or_else(|e| Err(format!("Stopped by an internal error ({e}). Try again.")))
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| e.to_string())?
}

impl Host {
    /// The workspace's saved Repeater tabs (JSON), `None` before the first save.
    pub fn load_repeater_tabs(
        &self,
    ) -> impl Future<Output = Result<Option<String>, String>> + Send + 'static {
        let store = self.store.clone();
        blocking(move || store.get_kv(REPEATER_TABS_KV).map_err(|e| e.to_string()))
    }

    /// Save the tabs as save number `generation`. Writes finish in any order, so `written`
    /// keeps the newest number written: an older save that finishes later writes nothing.
    pub fn save_repeater_tabs(
        &self,
        json: String,
        generation: u64,
        written: Arc<std::sync::Mutex<u64>>,
    ) -> impl Future<Output = Result<(), String>> + Send + use<> {
        let store = self.store.clone();
        blocking(move || {
            let mut last = written
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if *last >= generation {
                return Ok(());
            }
            store
                .set_kv(REPEATER_TABS_KV, &json, now_ms())
                .map_err(|e| e.to_string())?;
            *last = generation;
            Ok(())
        })
    }

    /// The response History holds for traffic row `id`; `None` when it is gone.
    pub fn stored_response(
        &self,
        id: i64,
    ) -> impl Future<Output = Option<StoredResponse>> + Send + 'static {
        let store = self.store.clone();
        let blobs = self.blobs.clone();
        async move {
            blocking(move || {
                let Some(record) = store.get_traffic_by_id(id).map_err(|e| e.to_string())? else {
                    return Ok(None);
                };
                let headers =
                    HeaderList::from_json(&record.response_headers_json).unwrap_or_default();
                let body = record
                    .response_blob_hash
                    .as_deref()
                    .and_then(|h| blobs.get(h).ok())
                    .unwrap_or_default();
                let body_text =
                    decode_body_for_text(headers.get_joined("content-encoding").as_deref(), &body);
                Ok(Some(StoredResponse {
                    status: record.status_code,
                    headers,
                    body,
                    body_text,
                }))
            })
            .await
            .ok()
            .flatten()
        }
    }

    /// Send a tab group's requests as `mode` says, each scope-checked and recorded and
    /// following redirects as its tab says. The framing headers are recomputed from each
    /// body, as a race does.
    pub fn send_group(
        &self,
        requests: Vec<GroupRequest>,
        mode: GroupSendMode,
    ) -> impl Future<Output = Result<Vec<GroupSendOutcome>, String>> + Send + 'static {
        let store = self.store.clone();
        let blobs = self.blobs.clone();
        let bus = self.bus.clone();
        let scope = Arc::clone(&self.scope);
        let vault = self.vault.for_operator();
        crate::host::stoppable(policy::stop::WorkKind::Replay, async move {
            refuse_unapplied(&store, true)?;
            let policy = scope.lock().await.for_operator();
            let requests: Vec<GroupRequest> = requests
                .into_iter()
                .map(|mut r| {
                    strip_framing_headers(&mut r.request.headers);
                    r
                })
                .collect();
            Ok(send_group(
                &requests,
                mode,
                &policy,
                &store,
                ReplayOptions {
                    blobs: Some(&blobs),
                    bus: Some(&bus),
                    vault_broker: Some(&vault),
                    ..ReplayOptions::default()
                },
            )
            .await)
        })
    }

    /// Send `requests` (2-32) on separate HTTP/1.1 connections and release their last bytes
    /// together (`repeater_race`), under the operator policy. Each lands in History.
    pub fn race(
        &self,
        requests: Vec<ReplayRequest>,
    ) -> impl Future<Output = Result<LastByteRaceReport, String>> + Send + 'static {
        let store = self.store.clone();
        let blobs = self.blobs.clone();
        let bus = self.bus.clone();
        let scope = Arc::clone(&self.scope);
        crate::host::stoppable(policy::stop::WorkKind::Replay, async move {
            refuse_unapplied(&store, false)?;
            let policy = scope.lock().await.for_operator();
            let requests: Vec<ReplayRequest> = requests
                .into_iter()
                .map(|mut r| {
                    strip_framing_headers(&mut r.headers);
                    r
                })
                .collect();
            run_last_byte_race(
                &requests,
                &policy,
                &store,
                Some(&blobs),
                Some(&bus),
                None,
                Duration::from_millis(15_000),
            )
            .await
            .map_err(|e| e.to_string())
        })
    }

    /// Fingerprint `url` with the Tier-0 HTTP probe (`run_tier0_probe`): through the running
    /// proxy when there is one, under the workspace scope, and add the origin to the asset
    /// graph.
    pub fn probe(
        &self,
        url: String,
    ) -> impl Future<Output = Result<Tier0ProbeResult, String>> + Send + 'static {
        let store = self.store.clone();
        let bus = self.bus.clone();
        let scope = Arc::clone(&self.scope);
        let proxy = Arc::clone(&self.proxy);
        async move {
            refuse_unapplied(&store, false)?;
            let policy = scope.lock().await.clone();
            let proxy_url = proxy
                .lock()
                .await
                .as_ref()
                .map(|p| format!("http://{}", p.addr));
            let res = run_tier0_http_probe(&policy, &url, proxy_url.as_deref())
                .await
                .map_err(|e| e.to_string())?;
            let origin_id = format!("origin:{}", res.url);
            let _ = store.upsert_asset(
                &AssetNode {
                    id: origin_id.clone(),
                    kind: AssetKind::Origin,
                    label: res.url.clone(),
                    metadata: json!({
                        "status": res.status_code,
                        "title": res.title,
                        "tech": res.detected_tech,
                    }),
                },
                now_ms(),
            );
            bus.publish_with_payload(
                Actor::Operator,
                EventKind::AssetDiscovered,
                format!("Tier-0 probe {} -> HTTP {}", res.url, res.status_code),
                json!({ "asset_id": origin_id, "status": res.status_code }),
            );
            Ok(res)
        }
    }

    pub fn session_cookies(
        &self,
    ) -> impl Future<Output = Result<Vec<SessionCookieRecord>, String>> + Send + 'static {
        let store = self.store.clone();
        blocking(move || store.list_session_cookies().map_err(|e| e.to_string()))
    }

    /// Save a cookie into the session jar the proxy and replays share
    /// (`upsert_session_cookie_cmd`): path `/`, not secure, HTTP-only.
    pub fn upsert_session_cookie(
        &self,
        domain: String,
        name: String,
        value: String,
    ) -> impl Future<Output = Result<SessionCookieRecord, String>> + Send + 'static {
        let store = self.store.clone();
        let jar = self.session_jar.clone();
        blocking(move || {
            let domain = domain.to_ascii_lowercase();
            let rec = SessionCookieRecord {
                id: format!("{domain}:/:{name}"),
                domain,
                path: "/".to_string(),
                name,
                value,
                secure: false,
                http_only: true,
                updated_at_ms: now_ms(),
            };
            store
                .upsert_session_cookie(&rec)
                .map_err(|e| e.to_string())?;
            jar.upsert(rec.clone());
            Ok(rec)
        })
    }

    pub fn auth_macros(
        &self,
    ) -> impl Future<Output = Result<Vec<AuthMacroRecord>, String>> + Send + 'static {
        let store = self.store.clone();
        blocking(move || store.list_auth_macros().map_err(|e| e.to_string()))
    }

    pub fn upsert_auth_macro(
        &self,
        rec: AuthMacroRecord,
    ) -> impl Future<Output = Result<AuthMacroRecord, String>> + Send + 'static {
        let store = self.store.clone();
        blocking(move || {
            store.upsert_auth_macro(&rec).map_err(|e| e.to_string())?;
            Ok(rec)
        })
    }

    /// Run auth macro `id` (`run_auth_macro_cmd`): its login request under the workspace
    /// scope, and the header value it extracts.
    pub fn run_auth_macro(
        &self,
        id: String,
    ) -> impl Future<Output = Result<AuthMacroOutcome, String>> + Send + 'static {
        let store = self.store.clone();
        let blobs = self.blobs.clone();
        let bus = self.bus.clone();
        let scope = Arc::clone(&self.scope);
        async move {
            refuse_unapplied(&store, false)?;
            let macros = {
                let store = store.clone();
                blocking(move || store.list_auth_macros().map_err(|e| e.to_string())).await?
            };
            let m = macros
                .into_iter()
                .find(|x| x.id == id)
                .ok_or_else(|| format!("auth macro '{id}' not found"))?;
            let policy = scope.lock().await.clone();
            execute_auth_macro(&m, &policy, &store, Some(&blobs), Some(&bus)).await
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn a_task_that_panics_still_returns_so_the_pane_is_not_left_busy() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let ok = rt.block_on(caught(async { Ok::<_, String>(7) }));
        assert_eq!(ok, Ok(7));
        let failed = rt.block_on(caught(async { Err::<u8, _>("refused".to_string()) }));
        assert_eq!(failed, Err("refused".to_string()));
        // A bug in a send: an index out of bounds.
        let panicked = rt.block_on(caught(async {
            let empty: Vec<u8> = Vec::new();
            Ok::<u8, String>(empty[0])
        }));
        assert!(
            panicked
                .as_ref()
                .is_err_and(|e| e.starts_with("Stopped by an internal error")),
            "{panicked:?}"
        );
    }

    #[test]
    fn dropping_a_caught_task_aborts_it() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        rt.block_on(async {
            let run = caught(async move {
                let _tx = tx;
                tokio::time::sleep(Duration::from_secs(60)).await;
                Ok::<_, String>(())
            });
            // Cancelled as a send is: the select drops it.
            tokio::select! {
                _ = run => {}
                _ = tokio::time::sleep(Duration::from_millis(50)) => {}
            }
        });
        // The task held `tx`; aborted, it dropped it.
        let closed = rt.block_on(async { tokio::time::timeout(Duration::from_secs(2), rx).await });
        assert!(matches!(closed, Ok(Err(_))), "{closed:?}");
    }
}
