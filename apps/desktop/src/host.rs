//! Everything that touches Penta's crates, tokio or the disk. The UI never blocks on it: each
//! call returns a `'static` future that `App::spawn` runs on [`Host::runtime`].
//!
//! In-process desktop host: opens the workspace via `DesktopWorkspace::open`, loads scope via
//! `load_desktop_scope`, manages the local MITM proxy, and bridges events to the Weft UI.
//! `launch_proxy` does.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex as StdMutex};

use crate::backend::workspace_catalog::desktop_config_path;
use agent::{BreakerRegistry, CredentialVault, MentorLens};
use domain::store::{
    TrafficAnnotationPatch, TrafficPage, TrafficQueryFilter, TrafficQueryResult, TrafficSort,
};
use domain::{
    Actor, BlobStore, EventBus, EventKind, HeaderList, TrafficRecord, TrafficScheme,
    WorkspaceLayout, WorkspaceStore, init_workspace, load_manifest,
};
use lab::RunningLab;
use policy::{EgressPacer, ScopePolicy, ScopeRule};
use proxy::oast_dns::RunningDnsCatcher;
use proxy::oast_smtp::RunningSmtpCatcher;
use proxy::replay::{
    ConnectionSlot, RedirectChain, RedirectMode, ReplayInput, replay_following_redirects,
};
use proxy::{
    AttackControl, InterceptController, InterceptRule, ListenerRouting, ProxyConfig,
    ProxyPipelineControls, ProxyStartOptions, ReplayOptions, ReplayRequest, RunningOastCatcher,
    RunningProxy, RunningSocks5Proxy, SessionJarStore, WsInterceptController, WsRepeaterSession,
    decode_body_for_text, default_intercept_rules, start_proxy_with_options,
};
use pty::PtySession;
use serde::{Deserialize, Serialize};
use tokio::runtime::Runtime;
use tokio::sync::Mutex;

const DESKTOP_SCOPE_KV: &str = "desktop_scope";
const DESKTOP_CAPTURE_KV: &str = "desktop_capture";
const LISTENER_KV: &str = "proxy_listener_json";
const INTERCEPT_RULES_FILE: &str = "intercept-rules.json";
const CA_NAME: &str = "penta-desktop";
const MAX_REDIRECT_HOPS: usize = 10;

/// Summary of a role sealed inside the workspace credential vault.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VaultRoleSummary {
    pub id: String,
    pub role: String,
    pub header_name: String,
}

/// The open workspace and the services the panes share.
pub struct Host {
    pub(crate) runtime: Runtime,
    pub(crate) name: String,
    pub(crate) folder: PathBuf,
    pub(crate) workspace_dir: PathBuf,
    pub(crate) store: WorkspaceStore,
    pub(crate) blobs: BlobStore,
    pub(crate) bus: EventBus,
    pub(crate) scope: Arc<Mutex<ScopePolicy>>,
    pub(crate) pacer: Arc<Mutex<EgressPacer>>,
    pub(crate) vault: Arc<Mutex<CredentialVault>>,
    pub(crate) vault_roles: Arc<Mutex<Vec<VaultRoleSummary>>>,
    pub(crate) mentor: Arc<Mutex<MentorLens>>,
    pub(crate) llm_breakers: BreakerRegistry,
    pub(crate) proxy: Arc<Mutex<Option<RunningProxy>>>,
    pub(crate) active_lab: Arc<Mutex<Option<RunningLab>>>,
    pub(crate) active_socks5: Arc<Mutex<Option<RunningSocks5Proxy>>>,
    pub(crate) active_oast: Arc<Mutex<Option<RunningOastCatcher>>>,
    pub(crate) active_oast_dns: Arc<Mutex<Option<RunningDnsCatcher>>>,
    pub(crate) active_oast_smtp: Arc<Mutex<Option<RunningSmtpCatcher>>>,
    pub(crate) session_jar: SessionJarStore,
    pub(crate) ws_sessions: Arc<StdMutex<HashMap<i64, Arc<WsRepeaterSession>>>>,
    pub(crate) sequencer_stops: Arc<StdMutex<HashMap<u64, Arc<AtomicBool>>>>,
    pub(crate) intruder_controls: Arc<StdMutex<HashMap<u64, Arc<AttackControl>>>>,
    pub(crate) pty_sessions: Arc<Mutex<BTreeMap<String, PtySession>>>,
    pub(crate) authz_live: Arc<AtomicBool>,
    /// This workspace's scan tasks: another workspace never lists or controls them.
    pub(crate) scan_tasks: Arc<crate::panes::scans::ScanRegistry>,
}

/// One stored exchange, ready to show: the raw request and response rebuilt from the record,
/// bodies decoded to text (a binary body is replaced by a note of its size).
#[derive(Debug, Clone)]
pub struct Detail {
    pub record: TrafficRecord,
    /// `scheme://host:port/path?query`.
    pub url: String,
    pub request_headers: HeaderList,
    /// Request body bytes as stored.
    pub request_body: Vec<u8>,
    pub request_text: String,
    /// Empty when the exchange has no response.
    pub response_text: String,
    pub request_binary: bool,
    pub response_binary: bool,
}

/// The folder to open: `PENTA_WEFT_WORKSPACE` if set, else `current` of `~/.penta/desktop.json`,
/// else the home folder (whose data lives in `~/.penta/workspace`). The catalog is only read.
pub fn workspace_folder() -> PathBuf {
    if let Some(folder) = std::env::var_os("PENTA_WEFT_WORKSPACE") {
        return PathBuf::from(folder);
    }
    let catalog = desktop_config_path()
        .and_then(|path| std::fs::read(path).ok())
        .and_then(|bytes| serde_json::from_slice::<Catalog>(&bytes).ok())
        .map(|catalog| catalog.current)
        .filter(|current| current.is_absolute());
    catalog.unwrap_or_else(default_folder)
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Catalog {
    current: PathBuf,
}

fn default_folder() -> PathBuf {
    if let Some(home) = desktop_config_path()
        .as_deref()
        .and_then(Path::parent)
        .and_then(Path::parent)
    {
        return home.to_path_buf();
    }
    let fallback = std::env::temp_dir().join("penta-desktop-workspace");
    let _ = std::fs::create_dir_all(&fallback);
    fallback
}

pub(crate) fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

impl Host {
    /// Open (creating its data if needed) the workspace of `folder`, as `DesktopWorkspace::open`.
    pub fn open(folder: &Path) -> Result<Host, String> {
        let (name, data_dir) = resolve_data_dir(folder)?;
        let layout = WorkspaceLayout::from_root(&data_dir);
        let legacy_db = data_dir.join("workspace.db");
        let db_file = if legacy_db.exists() || !layout.config_file.exists() {
            legacy_db
        } else {
            layout.db_file.clone()
        };
        let store = WorkspaceStore::open(db_file)
            .map_err(|err| format!("Cannot open workspace database: {err}"))?;
        let _ = store.interrupt_pending_traffic();
        let blobs = BlobStore::open(&layout.blobs_dir)
            .map_err(|err| format!("Cannot open workspace blob store: {err}"))?;
        // Bodies deleted traffic left behind (kept while just written, or a removal the last
        // session did not finish) go now; one that fails stays for the next deletion or clean-up.
        let _ = store.finish_blob_removals(&blobs);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("penta-weft")
            .build()
            .map_err(|e| format!("Cannot start the async runtime: {e}"))?;
        let scope = load_desktop_scope(&data_dir, &store);
        let session_jar =
            SessionJarStore::with_cookies(store.list_session_cookies().unwrap_or_default());
        if let Ok(listener) = load_listener(&store) {
            proxy::set_verify_upstream_tls(listener.verify_upstream_tls);
        }
        let llm_breakers = BreakerRegistry::default();
        llm_breakers.load_from_store(&store);
        Ok(Host {
            runtime,
            name,
            folder: folder.to_path_buf(),
            workspace_dir: data_dir,
            store,
            blobs,
            bus: EventBus::new(),
            scope: Arc::new(Mutex::new(scope)),
            pacer: Arc::new(Mutex::new(EgressPacer::from_profile(
                policy::NoiseProfile::default(),
            ))),
            vault: Arc::new(Mutex::new(CredentialVault::generate_ephemeral())),
            vault_roles: Arc::new(Mutex::new(Vec::new())),
            mentor: Arc::new(Mutex::new(MentorLens::new())),
            llm_breakers,
            proxy: Arc::new(Mutex::new(None)),
            active_lab: Arc::new(Mutex::new(None)),
            active_socks5: Arc::new(Mutex::new(None)),
            active_oast: Arc::new(Mutex::new(None)),
            active_oast_dns: Arc::new(Mutex::new(None)),
            active_oast_smtp: Arc::new(Mutex::new(None)),
            session_jar,
            ws_sessions: Arc::new(StdMutex::new(HashMap::new())),
            sequencer_stops: Arc::new(StdMutex::new(HashMap::new())),
            intruder_controls: Arc::new(StdMutex::new(HashMap::new())),
            pty_sessions: Arc::new(Mutex::new(BTreeMap::new())),
            authz_live: Arc::new(AtomicBool::new(false)),
            scan_tasks: Arc::new(crate::panes::scans::ScanRegistry::new()),
        })
    }

    pub fn runtime(&self) -> &Runtime {
        &self.runtime
    }

    /// The workspace's name (its manifest's, or its folder's).
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn bus(&self) -> &EventBus {
        &self.bus
    }

    /// Start (or restart) the browser proxy on the saved listener address (default
    /// `127.0.0.1:8788`); resolves to the address it listens on.
    pub fn start_proxy(&self) -> impl Future<Output = Result<String, String>> + Send + 'static {
        let store = self.store.clone();
        let blobs = self.blobs.clone();
        let bus = self.bus.clone();
        let scope = Arc::clone(&self.scope);
        let proxy = Arc::clone(&self.proxy);
        let jar = self.session_jar.clone();
        let workspace_dir = self.workspace_dir.clone();
        async move {
            let unapplied = unapplied_settings(&store)?;
            if !unapplied.is_empty() {
                return Err(format!(
                    "this workspace has saved proxy settings the Weft app cannot apply yet ({}). \
                     Start the proxy from the Penta app instead.",
                    unapplied.join(", ")
                ));
            }
            let listen_addr = load_listener(&store)?.listen_addr()?;
            // The scope lock comes before the proxy lock, as everywhere a scope change is pushed
            // to the proxy; held to the end so a change made meanwhile is not lost.
            let scope_guard = scope.lock().await;
            let policy = proxy_scope(&store, &scope_guard);
            let store_for_scope = store.clone();
            let cfg = ProxyConfig {
                listen_addr: listen_addr.to_string(),
                ..ProxyConfig::default()
            };
            let mut guard = proxy.lock().await;
            let pipeline = ProxyPipelineControls::default().with_saved_session_jar(Arc::new(jar));
            if let Some(prev) = guard.take() {
                prev.shutdown();
            }
            let running = start_proxy_with_options(
                cfg,
                policy,
                store,
                blobs,
                bus,
                CA_NAME,
                ProxyStartOptions::default()
                    .with_ca_dir(proxy_ca_dir(&workspace_dir))
                    .with_passthrough_out_of_scope(true)
                    .with_routing(ListenerRouting::default())
                    .with_pipeline(pipeline),
            )
            .await
            .map_err(|e| e.to_string())?;
            push_scope(&running, &store_for_scope, &scope_guard);
            restore_intercept_rules(&workspace_dir, &running.intercept);
            let addr = running.addr.to_string();
            *guard = Some(running);
            Ok(addr)
        }
    }

    pub fn stop_proxy(&self) -> impl Future<Output = ()> + Send + 'static {
        let proxy = Arc::clone(&self.proxy);
        async move {
            if let Some(running) = proxy.lock().await.take() {
                running.shutdown();
            }
        }
    }

    /// The address the proxy listens on; `None` while it is stopped.
    pub fn proxy_addr(&self) -> impl Future<Output = Option<String>> + Send + 'static {
        let proxy = Arc::clone(&self.proxy);
        async move { proxy.lock().await.as_ref().map(|p| p.addr.to_string()) }
    }

    /// The running proxy's intercept controller; `None` while the proxy is stopped.
    pub fn intercept(&self) -> impl Future<Output = Option<InterceptController>> + Send + 'static {
        let proxy = Arc::clone(&self.proxy);
        async move { proxy.lock().await.as_ref().map(|p| p.intercept.clone()) }
    }

    /// The running proxy's WebSocket intercept controller; `None` while the proxy is stopped.
    pub fn ws_controller(
        &self,
    ) -> impl Future<Output = Option<WsInterceptController>> + Send + 'static {
        let proxy = Arc::clone(&self.proxy);
        async move { proxy.lock().await.as_ref().map(|p| p.ws.clone()) }
    }

    /// Filter, sort and page stored traffic; `in_scope_only` keeps exchanges whose full URL the
    /// workspace scope allows.
    pub fn query_traffic(
        &self,
        filter: TrafficQueryFilter,
        in_scope_only: bool,
        sort: TrafficSort,
        page: TrafficPage,
    ) -> impl Future<Output = Result<TrafficQueryResult, String>> + Send + 'static {
        let store = self.store.clone();
        let scope = Arc::clone(&self.scope);
        async move {
            let scope = if in_scope_only {
                Some(scope.lock().await.clone())
            } else {
                None
            };
            tokio::task::spawn_blocking(move || match &scope {
                Some(scope) => {
                    let keep = |url: &str| scope.url_in_scope(url);
                    store.query_traffic_where(&filter, sort, page, Some(&keep))
                }
                None => store.query_traffic(&filter, sort, page),
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())
        }
    }

    pub fn traffic_detail(
        &self,
        id: i64,
    ) -> impl Future<Output = Result<Detail, String>> + Send + 'static {
        let store = self.store.clone();
        let blobs = self.blobs.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                let record = store
                    .get_traffic_by_id(id)
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| format!("Exchange #{id} is not in the workspace."))?;
                Ok(detail_from(&blobs, record))
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// Set the highlight colour, note, bookmark or tags of exchanges, keeping what the patch
    /// leaves out.
    pub fn patch_annotations(
        &self,
        ids: Vec<i64>,
        patch: TrafficAnnotationPatch,
    ) -> impl Future<Output = Result<(), String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            let now = now_ms();
            tokio::task::spawn_blocking(move || store.patch_traffic_annotations(&ids, &patch, now))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())
        }
    }

    pub fn scope_snapshot(&self) -> impl Future<Output = ScopePolicy> + Send + 'static {
        let scope = Arc::clone(&self.scope);
        async move { scope.lock().await.clone() }
    }

    /// Replace the scope's host lists (keeping its passive-only lock and rules), hand it to the
    /// running proxy, save it, and tell the bus.
    pub fn update_scope(
        &self,
        allow: Vec<String>,
        deny: Vec<String>,
        allow_loopback_lab: bool,
    ) -> impl Future<Output = Result<(), String>> + Send + 'static {
        let store = self.store.clone();
        let bus = self.bus.clone();
        let scope = Arc::clone(&self.scope);
        let proxy = Arc::clone(&self.proxy);
        async move {
            {
                let mut guard = scope.lock().await;
                *guard = rebuild_scope_preserving_safety(&guard, allow, deny, allow_loopback_lab);
                if let Some(running) = proxy.lock().await.as_ref() {
                    push_scope(running, &store, &guard);
                }
                save_desktop_scope(&store, &guard)?;
            }
            bus.publish(
                Actor::Operator,
                EventKind::AssetUpdated,
                "Updated workspace scope policy",
            );
            Ok(())
        }
    }

    /// The Proxy section of Settings: the saved listener address, the shared CA (created on first
    /// use, as the Tauri host's `get_proxy_ca`) and whether out-of-scope traffic is recorded.
    pub fn proxy_settings(
        &self,
    ) -> impl Future<Output = Result<ProxySettings, String>> + Send + 'static {
        let store = self.store.clone();
        let proxy = Arc::clone(&self.proxy);
        let ca_dir = proxy_ca_dir(&self.workspace_dir);
        async move {
            let running_spki = proxy
                .lock()
                .await
                .as_ref()
                .map(|p| p.ca_spki_sha256.clone());
            tokio::task::spawn_blocking(move || {
                let listener = load_listener(&store)?;
                let ca = proxy::WorkspaceCa::load_or_generate(&ca_dir, CA_NAME)
                    .map_err(|e| e.to_string())?;
                Ok(ProxySettings {
                    bind_address: listener.bind_address,
                    port: listener.port,
                    record_out_of_scope: records_out_of_scope(&store),
                    ca_file: ca_dir.join(proxy::CA_CERT_FILE),
                    ca_dir,
                    ca_pem: ca.ca_cert_pem().to_string(),
                    ca_spki_sha256: running_spki.unwrap_or_else(|| ca.spki_sha256_base64()),
                })
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// Save the listener's bind address and port into `proxy_listener_json`, keeping every
    /// other field of the saved JSON. Only loopback addresses pass, as the Tauri host's
    /// `validate_loopback_listen_addr`. Applies on the next proxy start.
    pub fn save_listener(
        &self,
        bind_address: String,
        port: u16,
    ) -> impl Future<Output = Result<SocketAddr, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            let bind = bind_address.trim();
            let joined = if bind.contains(':') {
                format!("[{bind}]:{port}")
            } else {
                format!("{bind}:{port}")
            };
            let addr = validate_loopback_listen_addr(&joined)?;
            if addr.port() == 0 {
                return Err("proxy port must be between 1 and 65535".to_string());
            }
            tokio::task::spawn_blocking(move || {
                let mut saved = match store.get_kv(LISTENER_KV).map_err(|e| e.to_string())? {
                    Some(raw) => serde_json::from_str::<serde_json::Value>(&raw).map_err(|e| {
                        format!("saved proxy listener settings are unreadable: {e}")
                    })?,
                    None => serde_json::Value::Object(serde_json::Map::new()),
                };
                let fields = saved
                    .as_object_mut()
                    .ok_or("saved proxy listener settings are not a JSON object")?;
                fields.insert("bind_address".to_string(), addr.ip().to_string().into());
                fields.insert("port".to_string(), addr.port().into());
                let raw = serde_json::to_string(&saved).map_err(|e| e.to_string())?;
                store
                    .set_kv(LISTENER_KV, &raw, now_ms())
                    .map_err(|e| e.to_string())?;
                Ok(addr)
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// Save whether the proxy records out-of-scope traffic and apply it to the running proxy,
    /// as the Tauri host's `set_record_out_of_scope`.
    pub fn set_record_out_of_scope(
        &self,
        record: bool,
    ) -> impl Future<Output = Result<(), String>> + Send + 'static {
        let store = self.store.clone();
        let scope = Arc::clone(&self.scope);
        let proxy = Arc::clone(&self.proxy);
        async move {
            let raw = serde_json::to_string(&CapturePrefs {
                record_out_of_scope: Some(record),
            })
            .map_err(|e| e.to_string())?;
            store
                .set_kv(DESKTOP_CAPTURE_KV, &raw, now_ms())
                .map_err(|e| e.to_string())?;
            let scope = scope.lock().await;
            if let Some(running) = proxy.lock().await.as_ref() {
                push_scope(running, &store, &scope);
            }
            Ok(())
        }
    }

    /// Send a Repeater request under the operator policy, following redirects as `settings`
    /// say. With `raw`, those exact bytes go to `request.url`'s origin (HTTP/1.x); otherwise
    /// the request is framed from its body. Every hop is recorded as a traffic row.
    pub fn replay(
        &self,
        request: ReplayRequest,
        raw: Option<Vec<u8>>,
        settings: SendSettings,
    ) -> impl Future<Output = Result<RedirectChain, String>> + Send + 'static {
        let store = self.store.clone();
        let blobs = self.blobs.clone();
        let bus = self.bus.clone();
        let scope = Arc::clone(&self.scope);
        async move {
            let mut request = request;
            crate::panes::repeater::host::refuse_vault_placeholders(
                std::slice::from_ref(&request),
                raw.as_deref(),
            )?;
            let unapplied = unapplied_routing(&store)?;
            if !unapplied.is_empty() {
                return Err(format!(
                    "this workspace has saved settings the Weft app cannot apply to a send yet \
                     ({}). Send from the Penta app instead.",
                    unapplied.join(", ")
                ));
            }
            if raw.is_none() {
                let hook_store = store.clone();
                request = tokio::task::spawn_blocking(move || {
                    apply_request_luau_hooks(&hook_store, &mut request)?;
                    Ok::<_, String>(request)
                })
                .await
                .map_err(|e| e.to_string())??;
                crate::panes::repeater::host::refuse_vault_placeholders(
                    std::slice::from_ref(&request),
                    None,
                )?;
            }
            let policy = scope.lock().await.for_operator();
            replay_following_redirects(
                match &raw {
                    Some(raw) => ReplayInput::Verbatim {
                        url: &request.url,
                        raw,
                    },
                    None => ReplayInput::Framed(&request),
                },
                &policy,
                &store,
                ReplayOptions {
                    blobs: Some(&blobs),
                    bus: Some(&bus),
                    http2: settings.http2,
                    redirect_cookies: settings.redirect_cookies,
                    connection: settings.connection.as_deref(),
                    ..ReplayOptions::default()
                },
                settings.redirect,
                MAX_REDIRECT_HOPS,
            )
            .await
            .map_err(|e| e.to_string())
        }
    }
}

/// How [`Host::replay`] sends: which redirects it follows, whether cookies set on the way are
/// sent on, whether it offers HTTP/2, and the Repeater tab's connection slot when the tab
/// reuses its connection.
#[derive(Debug, Clone)]
pub struct SendSettings {
    pub redirect: RedirectMode,
    pub redirect_cookies: bool,
    pub http2: bool,
    pub connection: Option<Arc<ConnectionSlot>>,
}

impl Default for SendSettings {
    fn default() -> Self {
        SendSettings {
            redirect: RedirectMode::Never,
            redirect_cookies: true,
            http2: false,
            connection: None,
        }
    }
}

/// The workspace name and data dir for `folder`: the folder itself when it holds a `penta/v1`
/// manifest, else `<folder>/.penta/workspace` (created on first open).
fn resolve_data_dir(folder: &Path) -> Result<(String, PathBuf), String> {
    if !folder.is_absolute() {
        return Err("Enter an absolute folder path.".to_owned());
    }
    let folder = folder
        .canonicalize()
        .map_err(|err| format!("Cannot open '{}': {err}", folder.display()))?;
    if !folder.is_dir() {
        return Err(format!("'{}' is not a folder.", folder.display()));
    }
    if let Some(name) = workspace_name(&folder)? {
        return Ok((name, folder));
    }
    let data = folder.join(".penta").join("workspace");
    if let Some(name) = workspace_name(&data)? {
        return Ok((name, data));
    }
    let name = folder.file_name().map_or_else(
        || "Workspace".to_owned(),
        |n| n.to_string_lossy().into_owned(),
    );
    init_workspace(&data, &name, &[]).map_err(|err| {
        format!(
            "Cannot create workspace data in '{}': {err}",
            data.display()
        )
    })?;
    // Captured traffic holds credentials; keep it out of the folder's git history.
    let ignore = folder.join(".penta").join(".gitignore");
    if !ignore.exists() {
        std::fs::write(&ignore, "*\n").map_err(|err| err.to_string())?;
    }
    Ok((name, data))
}

/// The workspace name when `path` holds Penta data (a `penta/v1` manifest, or a legacy
/// `workspace.db` without one), `None` when it holds none.
fn workspace_name(path: &Path) -> Result<Option<String>, String> {
    match load_manifest(&WorkspaceLayout::from_root(path)) {
        Ok(manifest) if manifest.api_version == "penta/v1" => Ok(Some(manifest.name)),
        Ok(_) => Err(format!(
            "'{}' has an unsupported penta.yaml.",
            path.display()
        )),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            Ok(path.join("workspace.db").is_file().then(|| {
                path.file_name()
                    .unwrap_or(path.as_os_str())
                    .to_string_lossy()
                    .into_owned()
            }))
        }
        Err(err) => Err(format!(
            "Cannot read the workspace manifest in '{}': {err}",
            path.display()
        )),
    }
}

fn yaml_requests_passive_only_lock(raw_yaml: &str) -> bool {
    raw_yaml.lines().any(|line| {
        let no_comment = line.split('#').next().unwrap_or("");
        let Some((key, val)) = no_comment.split_once(':') else {
            return false;
        };
        key.trim() == "passive_only_lock" && val.trim().eq_ignore_ascii_case("true")
    })
}

impl Host {
    /// A loopback port of the running proxy that belongs to one job: what connects through it
    /// is logged with `job_id`. `None` while the proxy is not running. Keep the socket alive for
    /// the life of the job.
    pub(crate) async fn job_port(
        &self,
        job_id: &str,
        system_hosts: &[String],
    ) -> Option<proxy::JobSocket> {
        let guard = self.proxy.lock().await;
        let running = guard.as_ref()?;
        running
            .bind_job_port(
                policy::EgressTag {
                    job_id: job_id.to_string(),
                    tool_call_id: None,
                },
                system_hosts,
            )
            .await
            .ok()
    }

    /// The route a sandboxed tool job takes to the proxy: a socket and relay on Linux, a
    /// loopback port of its own elsewhere. `None` while the proxy is not running or the route
    /// cannot be made.
    pub(crate) async fn job_egress(
        &self,
        job_id: &str,
        system_hosts: &[String],
    ) -> Option<proxy::JobEgress> {
        let guard = self.proxy.lock().await;
        let running = guard.as_ref()?;
        let helper = std::env::current_exe().ok()?;
        running
            .confine_job(
                policy::EgressTag {
                    job_id: job_id.to_string(),
                    tool_call_id: None,
                },
                system_hosts,
                &job_socket_dir(),
                &helper,
            )
            .await
            .ok()
    }
}

/// Where per-job proxy sockets live: short, owner-only, and away from the workspace so the
/// path stays under the platform's socket path limit.
fn job_socket_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(std::env::temp_dir)
        .join(".penta")
        .join("run")
}

/// The engagement record in the workspace's `penta.yaml`, if any. Agent runs need an active one.
pub(crate) fn workspace_engagement(workspace_dir: &Path) -> Option<Arc<policy::Engagement>> {
    load_manifest(&WorkspaceLayout::from_root(workspace_dir))
        .ok()?
        .engagement
        .map(Arc::new)
}

fn load_startup_scope_policy(workspace_dir: &Path) -> ScopePolicy {
    let layout = WorkspaceLayout::from_root(workspace_dir);
    if !layout.config_file.is_file() {
        return ScopePolicy::default();
    }
    let Ok(manifest) = load_manifest(&layout) else {
        return ScopePolicy::default();
    };
    if manifest.engagement.is_some() {
        // The engagement record decides the scope.
        return manifest.scope_policy();
    }
    let passive_lock = std::fs::read_to_string(&layout.config_file)
        .map(|raw| yaml_requests_passive_only_lock(&raw))
        .unwrap_or(false);
    ScopePolicy::new(
        manifest.scope.allow,
        manifest.scope.deny,
        manifest.scope.allow_loopback_lab,
    )
    .with_passive_only_lock(passive_lock)
}

#[derive(Debug, Serialize, Deserialize)]
struct StoredScope {
    allow: Vec<String>,
    deny: Vec<String>,
    allow_loopback_lab: bool,
    #[serde(default)]
    rules: Vec<ScopeRule>,
}

/// Scope saved from Settings wins over `penta.yaml`; the yaml's passive-only lock is kept.
fn load_desktop_scope(workspace_dir: &Path, store: &WorkspaceStore) -> ScopePolicy {
    let base = load_startup_scope_policy(workspace_dir);
    match store
        .get_kv(DESKTOP_SCOPE_KV)
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str::<StoredScope>(&raw).ok())
    {
        // With an engagement record its targets are the scope; only the saved rules carry over.
        Some(saved) if workspace_engagement(workspace_dir).is_some() => {
            base.with_rules(saved.rules)
        }
        Some(saved) => rebuild_scope_preserving_safety(
            &base.with_rules(saved.rules),
            saved.allow,
            saved.deny,
            saved.allow_loopback_lab,
        ),
        None => base,
    }
}

fn save_desktop_scope(store: &WorkspaceStore, scope: &ScopePolicy) -> Result<(), String> {
    let saved = StoredScope {
        allow: scope.allow_hosts().to_vec(),
        deny: scope.deny_hosts().to_vec(),
        allow_loopback_lab: scope.allow_loopback_lab(),
        rules: scope.rules().to_vec(),
    };
    let raw = serde_json::to_string(&saved).map_err(|e| e.to_string())?;
    store
        .set_kv(DESKTOP_SCOPE_KV, &raw, now_ms())
        .map_err(|e| e.to_string())
}

/// Replace the host lists; the passive-only lock and rules of `current` are kept.
fn rebuild_scope_preserving_safety(
    current: &ScopePolicy,
    allow: Vec<String>,
    deny: Vec<String>,
    allow_loopback_lab: bool,
) -> ScopePolicy {
    let clean = |hosts: Vec<String>| -> Vec<String> {
        hosts
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    };
    let rebuilt = ScopePolicy::new(clean(allow), clean(deny), allow_loopback_lab)
        .with_passive_only_lock(current.passive_only_lock())
        .with_rules(current.rules().to_vec());
    match current.expires_at_ms() {
        Some(end) => rebuilt.with_expiry(end),
        None => rebuilt,
    }
}

#[derive(Default, Serialize, Deserialize)]
struct CapturePrefs {
    record_out_of_scope: Option<bool>,
}

/// Whether the operator chose to record out-of-scope traffic (`desktop_capture`).
fn records_out_of_scope(store: &WorkspaceStore) -> bool {
    store
        .get_kv(DESKTOP_CAPTURE_KV)
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str::<CapturePrefs>(&raw).ok())
        .and_then(|prefs| prefs.record_out_of_scope)
        == Some(true)
}

/// Scope handed to the proxy: out-of-scope traffic passes through unrecorded, unless the
/// operator chose to record it, which opens the scope (denylist and passive lock still hold).
pub(crate) fn proxy_scope(store: &WorkspaceStore, scope: &ScopePolicy) -> ScopePolicy {
    if records_out_of_scope(store) {
        let open = ScopePolicy::new(
            Vec::new(),
            scope.deny_hosts().to_vec(),
            scope.allow_loopback_lab(),
        )
        .with_passive_only_lock(scope.passive_only_lock());
        match scope.expires_at_ms() {
            Some(end) => open.with_expiry(end),
            None => open,
        }
        .for_operator()
    } else {
        scope.for_operator()
    }
}

/// Hand a changed scope to the running proxy: the operator's browsing port gets the operator
/// view of it, and every job socket gets the scope itself (fail closed, with its expiry).
pub(crate) fn push_scope(running: &RunningProxy, store: &WorkspaceStore, scope: &ScopePolicy) {
    running.update_scope(proxy_scope(store, scope));
    running.update_job_scope(scope.clone());
}

/// The listener fields of the saved `proxy_listener_json` this front end applies.
#[derive(Deserialize)]
#[serde(default)]
struct ListenerSettings {
    bind_address: String,
    port: u16,
    verify_upstream_tls: bool,
}

impl Default for ListenerSettings {
    fn default() -> Self {
        Self {
            bind_address: std::net::Ipv4Addr::LOCALHOST.to_string(),
            port: 8788,
            verify_upstream_tls: false,
        }
    }
}

impl ListenerSettings {
    fn listen_addr(&self) -> Result<SocketAddr, String> {
        let ip: std::net::IpAddr =
            self.bind_address.trim().parse().map_err(|_| {
                format!("bind address '{}' is not an IP address", self.bind_address)
            })?;
        if self.port == 0 {
            return Err("proxy port must be between 1 and 65535".to_string());
        }
        Ok(SocketAddr::new(ip, self.port))
    }
}

fn load_listener(store: &WorkspaceStore) -> Result<ListenerSettings, String> {
    match store.get_kv(LISTENER_KV).map_err(|e| e.to_string())? {
        Some(raw) => serde_json::from_str(&raw)
            .map_err(|e| format!("saved proxy listener settings are unreadable: {e}")),
        None => Ok(ListenerSettings::default()),
    }
}

/// The Proxy section's settings, read by [`Host::proxy_settings`].
#[derive(Debug, Clone)]
pub struct ProxySettings {
    pub bind_address: String,
    pub port: u16,
    pub record_out_of_scope: bool,
    /// The shared CA folder and its public certificate file in it.
    pub ca_dir: PathBuf,
    pub ca_file: PathBuf,
    pub ca_pem: String,
    /// SHA-256 of the CA's public key, base64 (Chromium's `--ignore-certificate-errors-spki-list`);
    /// the running proxy's own value while it runs.
    pub ca_spki_sha256: String,
}

/// The Tauri host's check of a proxy listen address: an `ip:port` on loopback only.
fn validate_loopback_listen_addr(listen_addr: &str) -> Result<SocketAddr, String> {
    let parsed: SocketAddr = listen_addr
        .trim()
        .parse()
        .map_err(|e| format!("invalid loopback listen address '{listen_addr}': {e}"))?;
    if !parsed.ip().is_loopback() {
        return Err(format!(
            "refused non-loopback proxy listen address '{listen_addr}': only loopback addresses are permitted"
        ));
    }
    Ok(parsed)
}

/// The CA is shared by every workspace (`~/.penta/proxy-ca`) so a trusted certificate survives
/// workspace switches. Unit tests keep theirs in the test workspace.
fn proxy_ca_dir(workspace_dir: &Path) -> PathBuf {
    if cfg!(test) {
        return workspace_dir.join("proxy-ca");
    }
    desktop_config_path().map_or_else(
        || workspace_dir.join("proxy-ca"),
        |config| config.with_file_name("proxy-ca"),
    )
}

#[derive(Deserialize)]
struct SavedInterceptSettings {
    rules: Vec<InterceptRule>,
    #[serde(default = "default_true")]
    in_scope_only: bool,
}

const fn default_true() -> bool {
    true
}

/// Load the workspace's saved intercept rules into a freshly started proxy.
fn restore_intercept_rules(workspace_dir: &Path, intercept: &InterceptController) {
    let saved = match std::fs::read(workspace_dir.join(INTERCEPT_RULES_FILE)) {
        Ok(bytes) => serde_json::from_slice::<SavedInterceptSettings>(&bytes)
            .map_err(|e| format!("{INTERCEPT_RULES_FILE} is unreadable: {e}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(SavedInterceptSettings {
            rules: default_intercept_rules(),
            in_scope_only: true,
        }),
        Err(e) => Err(e.to_string()),
    };
    let restored = saved.and_then(|saved| {
        intercept.set_in_scope_only(saved.in_scope_only);
        intercept.set_rules(saved.rules).map_err(|e| e.to_string())
    });
    if let Err(err) = restored {
        eprintln!("penta-weft: intercept rules not restored: {err}");
    }
}

/// Recorded traffic with no scheme predates scheme capture; port 443 is the best evidence.
pub fn record_url(record: &TrafficRecord) -> String {
    let scheme = match record.scheme {
        TrafficScheme::Https => "https",
        TrafficScheme::Http => "http",
        TrafficScheme::Unknown if record.host.ends_with(":443") => "https",
        TrafficScheme::Unknown => "http",
    };
    format!("{scheme}://{}{}", record.host, record.path)
}

fn detail_from(blobs: &BlobStore, record: TrafficRecord) -> Detail {
    let body = |hash: Option<&str>, headers: &HeaderList| {
        let raw = hash.and_then(|h| blobs.get(h).ok()).unwrap_or_default();
        let text = decode_body_for_text(headers.get_joined("content-encoding").as_deref(), &raw);
        let binary = text.is_empty() && !raw.is_empty();
        let shown = if binary {
            format!("[Binary body, {} bytes]", raw.len())
        } else {
            text
        };
        (raw, shown, binary)
    };
    let request_headers = HeaderList::from_json(&record.request_headers_json).unwrap_or_default();
    let response_headers = HeaderList::from_json(&record.response_headers_json).unwrap_or_default();
    let (request_body, request_shown, request_binary) =
        body(record.request_blob_hash.as_deref(), &request_headers);
    let (response_raw, response_shown, response_binary) =
        body(record.response_blob_hash.as_deref(), &response_headers);
    let version = if record.http_version.is_empty() {
        "HTTP/1.1"
    } else {
        record.http_version.as_str()
    };
    let path = if record.path.is_empty() {
        "/"
    } else {
        record.path.as_str()
    };
    let mut head = vec![format!("{} {path} {version}", record.method)];
    if !request_headers.contains("host") {
        head.push(format!("Host: {}", record.host));
    }
    let request_text = message(head, &request_headers, &request_shown);
    let has_response =
        record.status_code > 0 || !response_headers.is_empty() || !response_raw.is_empty();
    let response_text = if has_response {
        let start = format!(
            "{version} {} {}",
            record.status_code,
            reason_phrase(record.status_code)
        );
        message(
            vec![start.trim_end().to_string()],
            &response_headers,
            &response_shown,
        )
    } else {
        String::new()
    };
    Detail {
        url: record_url(&record),
        record,
        request_headers,
        request_body,
        request_text,
        response_text,
        request_binary,
        response_binary,
    }
}

fn message(mut lines: Vec<String>, headers: &HeaderList, body: &str) -> String {
    lines.extend(
        headers
            .iter()
            .map(|(name, value)| format!("{name}: {value}")),
    );
    format!("{}\n\n{body}", lines.join("\n"))
}

pub fn reason_phrase(code: u16) -> &'static str {
    match code {
        100 => "Continue",
        101 => "Switching Protocols",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        206 => "Partial Content",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "",
    }
}

fn saved_listener(store: &WorkspaceStore) -> Result<Option<serde_json::Value>, String> {
    store
        .get_kv(LISTENER_KV)
        .map_err(|e| e.to_string())?
        .map(|raw| {
            serde_json::from_str(&raw)
                .map_err(|e| format!("saved proxy listener settings are unreadable: {e}"))
        })
        .transpose()
}

/// Apply enabled workspace `"request"` Luau hooks to a framed [`ReplayRequest`].
/// Enforces origin lock (scheme/host/port cannot change), 1 MiB body cap before and after
/// every hook, control-character validation, and Penta's sandboxed Luau VM (zero OS/FS/net).
pub(crate) fn apply_request_luau_hooks(
    store: &WorkspaceStore,
    request: &mut ReplayRequest,
) -> Result<(), String> {
    let hooks = store.list_luau_hooks().map_err(|e| e.to_string())?;
    let active: Vec<_> = hooks
        .into_iter()
        .filter(|h| h.enabled && h.phase == "request")
        .collect();
    if active.is_empty() || request.body.len() > plugins::luau_runtime::MAX_HOOK_BODY_BYTES {
        return Ok(());
    }
    let orig_url =
        url::Url::parse(&request.url).map_err(|e| format!("invalid request URL: {e}"))?;
    let orig_origin = (
        orig_url.scheme().to_string(),
        orig_url.host_str().map(str::to_ascii_lowercase),
        orig_url.port_or_known_default(),
    );

    for hook in active {
        let headers_json: Vec<[String; 2]> = request
            .headers
            .iter()
            .map(|(k, v)| [k.to_string(), v.to_string()])
            .collect();
        let payload = serde_json::json!({
            "method": request.method,
            "url": request.url,
            "headers": headers_json,
            "body": String::from_utf8_lossy(&request.body),
        });
        let mutated = plugins::run_luau_http_hook(&hook.script, "on_request", &payload)
            .map_err(|e| format!("Luau request hook `{}` failed: {e}", hook.name))?;
        if let Some(m) = mutated.get("method").and_then(|v| v.as_str()) {
            if m.is_empty() || m.chars().any(|c| !c.is_ascii_alphanumeric() && c != '-') {
                return Err(format!(
                    "Luau request hook `{}` produced an invalid HTTP method",
                    hook.name
                ));
            }
            request.method = m.to_string();
        }
        if let Some(u) = mutated.get("url").and_then(|v| v.as_str()) {
            if u.chars().any(char::is_control) {
                return Err(format!(
                    "Luau request hook `{}` produced control characters in URL",
                    hook.name
                ));
            }
            let next_url = url::Url::parse(u).map_err(|e| {
                format!(
                    "Luau request hook `{}` produced an invalid URL: {e}",
                    hook.name
                )
            })?;
            let next_origin = (
                next_url.scheme().to_string(),
                next_url.host_str().map(str::to_ascii_lowercase),
                next_url.port_or_known_default(),
            );
            if next_origin != orig_origin {
                return Err(format!(
                    "Luau request hook `{}` attempted to change request origin (blocked by policy)",
                    hook.name
                ));
            }
            request.url = next_url.to_string();
        }
        if let Some(b) = mutated.get("body").and_then(|v| v.as_str()) {
            if b.len() > plugins::luau_runtime::MAX_HOOK_BODY_BYTES {
                return Err(format!(
                    "Luau request hook `{}` exceeded {} byte body limit",
                    hook.name,
                    plugins::luau_runtime::MAX_HOOK_BODY_BYTES
                ));
            }
            request.body = b.as_bytes().to_vec();
        }
        if let Some(arr) = mutated.get("headers").and_then(|v| v.as_array()) {
            let mut next = domain::HeaderList::default();
            for pair in arr {
                if let Some(items) = pair.as_array()
                    && items.len() == 2
                    && let (Some(k), Some(v)) = (items[0].as_str(), items[1].as_str())
                {
                    if k.is_empty()
                        || k.chars().any(char::is_control)
                        || v.chars().any(|c| matches!(c, '\r' | '\n' | '\0'))
                    {
                        return Err(format!(
                            "Luau request hook `{}` emitted invalid header characters",
                            hook.name
                        ));
                    }
                    next.push(k, v);
                }
            }
            request.headers = next;
        }
    }
    Ok(())
}

/// Saved upstream routing, which the Tauri host applies to the proxy and to Repeater sends and
/// this host does not. Going ahead without it would dial the target directly, so a non-empty
/// answer refuses the proxy start and the send.
pub(crate) fn unapplied_routing(store: &WorkspaceStore) -> Result<Vec<&'static str>, String> {
    let mut found = Vec::new();
    match saved_listener(store)? {
        Some(saved) => {
            let enabled =
                |v: &serde_json::Value| v.get("enabled").and_then(|e| e.as_bool()) == Some(true);
            let rules = saved.get("upstream_rules").and_then(|v| v.as_array());
            if rules.is_some_and(|rules| rules.iter().any(enabled)) {
                found.push("upstream proxy rules");
            }
        }
        // Before the first save the Tauri host routes through the legacy pool's enabled entries.
        None => {
            let pool = store.list_proxy_pool().map_err(|e| e.to_string())?;
            if pool.iter().any(|entry| entry.enabled) {
                found.push("upstream proxy pool");
            }
        }
    }
    Ok(found)
}

/// Everything saved that the Tauri host applies to the proxy and [`Host::start_proxy`] does not
/// (a passthrough host would be decrypted, a hook skipped); a non-empty answer refuses the start.
fn unapplied_settings(store: &WorkspaceStore) -> Result<Vec<&'static str>, String> {
    let mut found = unapplied_routing(store)?;
    if let Some(saved) = saved_listener(store)? {
        let passthrough = saved.get("tls_passthrough").and_then(|v| v.as_array());
        if passthrough.is_some_and(|hosts| !hosts.is_empty()) {
            found.push("TLS passthrough hosts");
        }
        if saved
            .get("invisible_tls_port")
            .is_some_and(|port| port.as_u64() != Some(443))
        {
            found.push("invisible TLS port");
        }
    }
    let hooks = store.list_luau_hooks().map_err(|e| e.to_string())?;
    if hooks.iter().any(|h| h.enabled) {
        found.push("Luau hooks");
    }
    let rules = store
        .list_asset_intercept_rules()
        .map_err(|e| e.to_string())?;
    if rules.iter().any(|r| r.enabled) {
        found.push("asset intercept rules");
    }
    if let Some(raw) = store
        .get_kv("assessment_identity_json")
        .map_err(|e| e.to_string())?
    {
        let identity: serde_json::Value = serde_json::from_str(&raw)
            .map_err(|e| format!("saved Assessment User-Agent is unreadable: {e}"))?;
        if identity.get("enabled").and_then(|e| e.as_bool()) == Some(true) {
            found.push("Assessment User-Agent");
        }
    }
    Ok(found)
}

#[cfg(test)]
mod unapplied_tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn settings_with(listener: &str) -> Vec<&'static str> {
        let store = WorkspaceStore::open_in_memory().unwrap();
        store.set_kv(LISTENER_KV, listener, 1).unwrap();
        unapplied_settings(&store).unwrap()
    }

    #[test]
    fn plain_listener_settings_start() {
        let plain = r#"{"bind_address":"127.0.0.1","port":8788,"invisible_tls_port":443}"#;
        assert!(settings_with(plain).is_empty());
        let off = r#"{"upstream_rules":[{"enabled":false,"destination":"*","kind":"socks5","proxy_host":"127.0.0.1","proxy_port":9050}],"tls_passthrough":[]}"#;
        assert!(settings_with(off).is_empty());
    }

    #[test]
    fn settings_this_host_cannot_apply_refuse_the_start() {
        let saved = r#"{"upstream_rules":[{"enabled":true,"destination":"*","kind":"socks5","proxy_host":"127.0.0.1","proxy_port":9050}],"tls_passthrough":["bank.example"],"invisible_tls_port":8443}"#;
        assert_eq!(
            settings_with(saved),
            [
                "upstream proxy rules",
                "TLS passthrough hosts",
                "invisible TLS port"
            ]
        );
    }

    #[tokio::test]
    async fn a_send_is_refused_while_upstream_rules_are_saved() {
        let dir = std::env::temp_dir().join(format!("penta-weft-upstream-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let host = tokio::task::spawn_blocking({
            let dir = dir.clone();
            move || Host::open(&dir)
        })
        .await
        .unwrap()
        .unwrap();
        let saved = r#"{"upstream_rules":[{"enabled":true,"destination":"*","kind":"socks5","proxy_host":"127.0.0.1","proxy_port":9}]}"#;
        host.store.set_kv(LISTENER_KV, saved, 1).unwrap();
        let request = ReplayRequest {
            method: "GET".to_string(),
            url: "http://127.0.0.1:9/".to_string(),
            headers: Default::default(),
            body: Vec::new(),
        };
        let refused = host
            .replay(request, None, SendSettings::default())
            .await
            .unwrap_err();
        assert!(refused.contains("upstream proxy rules"), "{refused}");
        tokio::task::spawn_blocking(move || drop(host))
            .await
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Starting the proxy and saving the scope at the same moment must not deadlock: both take
    /// the scope lock and the proxy lock, in the same order.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn starting_the_proxy_while_the_scope_is_saved_does_not_deadlock() {
        let dir = std::env::temp_dir().join(format!("penta-weft-lockorder-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let host = tokio::task::spawn_blocking({
            let dir = dir.clone();
            move || Host::open(&dir)
        })
        .await
        .unwrap()
        .unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        host.store
            .set_kv(
                LISTENER_KV,
                &format!(r#"{{"bind_address":"127.0.0.1","port":{port}}}"#),
                1,
            )
            .unwrap();
        let both = async {
            for round in 0..10 {
                let (started, saved) = tokio::join!(
                    host.start_proxy(),
                    host.update_scope(vec![format!("lab{round}.example")], vec![], false)
                );
                started.unwrap();
                saved.unwrap();
                // The next round starts a proxy on a free port again.
                host.stop_proxy().await;
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        };
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(60), both)
                .await
                .is_ok(),
            "start_proxy and update_scope deadlocked"
        );
        host.stop_proxy().await;
        tokio::task::spawn_blocking(move || drop(host))
            .await
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
