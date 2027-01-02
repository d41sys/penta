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

use crate::backend::workspace_catalog::{desktop_config_path, home_folder};
use crate::panes::authz::LiveAuthz;
use agent::{BreakerRegistry, MentorLens};
use domain::store::{
    FilterExpr, ScopeCheck, TrafficAnnotationPatch, TrafficPage, TrafficQueryFilter,
    TrafficQueryResult, TrafficSort, ValueRule,
};
use domain::{
    Actor, BlobStore, EventBus, EventKind, HeaderList, StoreError, TrafficRecord, TrafficScheme,
    WorkspaceLayout, WorkspaceStore, init_workspace, load_manifest,
};
use lab::RunningLab;
use policy::{
    EgressPacer, NoiseProfile, SAVED_SCOPE_KEY, SIGNED_SCOPE_KEY, SavedScope, ScopePolicy,
    SignedEngagementScope, StatefulLeaseRegistry, WorkspaceHold,
};
use protect::AgentVaultBroker;
use proxy::oast_dns::RunningDnsCatcher;
use proxy::oast_smtp::RunningSmtpCatcher;
use proxy::replay::{
    ConnectionSlot, RedirectChain, RedirectHop, RedirectMode, RedirectStop, ReplayError,
    ReplayInput, replay_following_redirects,
};
use proxy::{
    AttackControl, InterceptController, InterceptRule, ListenerSettings, ProxyConfig,
    ProxyStartOptions, ReplayOptions, ReplayRequest, RunningOastCatcher, RunningProxy,
    RunningSocks5Proxy, SecretChanges, SessionJarStore, WsInterceptController, WsRepeaterSession,
    decode_body_for_text, default_intercept_rules, start_proxy_with_options,
};
use proxy::{LoginUse, SessionRegistry};
use pty::PtySession;
use serde::{Deserialize, Serialize};

use crate::shell::account_browser::OpenBrowsers;
use tokio::runtime::Runtime;
use tokio::sync::Mutex;

mod callbacks;
mod enrich;
mod traffic;

pub(crate) use traffic::Traffic;

const DESKTOP_CAPTURE_KV: &str = "desktop_capture";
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
    /// Held while the app is open: one main at a time, with agents beside it.
    pub(crate) _hold: WorkspaceHold,
    pub(crate) store: WorkspaceStore,
    pub(crate) blobs: BlobStore,
    pub(crate) bus: EventBus,
    pub(crate) scope: Arc<Mutex<ScopePolicy>>,
    pub(crate) pacer: Arc<Mutex<EgressPacer>>,
    /// Which sender is changing things on a host right now.
    pub(crate) leases: Arc<StatefulLeaseRegistry>,
    pub(crate) vault: AgentVaultBroker,
    pub(crate) vault_roles: Arc<Mutex<Vec<VaultRoleSummary>>>,
    pub(crate) mentor: Arc<Mutex<MentorLens>>,
    pub(crate) llm_breakers: BreakerRegistry,
    pub(crate) proxy: Arc<Mutex<Option<RunningProxy>>>,
    /// The port the person's phone may use, while they have it open.
    pub(crate) phone: crate::shell::phone::Slot,
    /// The testing browsers of accounts that are open.
    pub(crate) account_browsers: OpenBrowsers,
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
    pub(crate) authz: Arc<LiveAuthz>,
    /// Turns this workspace's live authorization checks off, and saves that, at a stop.
    _stop: policy::stop::HookGuard,
    /// The saved switch that enriches new hosts, and its task.
    auto_enrich: enrich::AutoEnrich,
    /// Turns that switch off at a stop.
    _enrich_stop: policy::stop::HookGuard,
    /// The server outside that callbacks are fetched from, when the person set one.
    pub(crate) callback_server: proxy::oast_server::CallbackServer,
    /// Pauses that at a stop.
    _callbacks_stop: policy::stop::HookGuard,
    /// This workspace's scan tasks: another workspace never lists or controls them.
    pub(crate) scan_tasks: Arc<crate::panes::scans::ScanRegistry>,
    /// The signed-in sessions of the workspace's logins.
    pub(crate) sessions: Arc<SessionRegistry>,
    /// Old secret files that stay in the workspace folder.
    pub(crate) secrets_left: Vec<proxy::LeftBehind>,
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
    pub request_body: Arc<Vec<u8>>,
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
    if let Some(home) = home_folder() {
        return home;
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

/// The noise profile saved for the workspace; Balanced when none is.
pub(crate) fn load_noise_profile(store: &WorkspaceStore) -> NoiseProfile {
    store
        .get_kv(plugins::NOISE_PROFILE_KV)
        .ok()
        .flatten()
        .map_or(NoiseProfile::Balanced, |raw| {
            NoiseProfile::from_str_lossy(&raw)
        })
}

impl Host {
    /// Open (creating its data if needed) the workspace of `folder`, as `DesktopWorkspace::open`.
    pub fn open(folder: &Path) -> Result<Host, String> {
        let (name, data_dir) = resolve_data_dir(folder, home_folder().as_deref())?;
        let hold = policy::lock_workspace(&data_dir, "the Penta desktop app", policy::Entry::Main)
            .map_err(|e| e.to_string())?;
        let layout = WorkspaceLayout::from_root(&data_dir);
        let legacy_db = data_dir.join("workspace.db");
        let db_file = if legacy_db.exists() || !layout.config_file.exists() {
            legacy_db
        } else {
            layout.db_file.clone()
        };
        // Only alone may the app create or upgrade the database, and call every pending
        // exchange left over; agents and commands that are already there keep theirs.
        let store = if hold.is_alone() || !db_file.exists() {
            WorkspaceStore::open(&db_file)
        } else {
            WorkspaceStore::open_current(&db_file)
        }
        .map_err(|err| match err {
            StoreError::NeedsUpgrade => format!(
                "Cannot upgrade the workspace database yet. {}",
                policy::WorkspaceLockError::InUse {
                    workspace: data_dir.clone()
                }
            ),
            err => format!("Cannot open workspace database: {err}"),
        })?;
        let _ = if hold.is_alone() {
            store.interrupt_pending_traffic()
        } else {
            store.interrupt_pending_proxy_traffic()
        };
        let blobs = BlobStore::for_workspace(&layout)
            .map_err(|err| format!("Cannot open workspace blob store: {err}"))?;
        // Bodies deleted traffic left behind (kept while just written, or a removal the last
        // session did not finish) go now; one that fails stays for the next deletion or clean-up.
        let _ = store.finish_blob_removals(&blobs);
        hold.let_guests_in().map_err(|e| e.to_string())?;
        let store = store.with_body_reader(proxy::encoding::stored_body_reader(blobs.clone()));
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("penta-weft")
            .build()
            .map_err(|e| format!("Cannot start the async runtime: {e}"))?;
        let scope = load_desktop_scope(&data_dir, &store)?;
        let session_jar =
            SessionJarStore::with_cookies(store.list_session_cookies().unwrap_or_default());
        let llm_breakers = BreakerRegistry::default();
        llm_breakers.load_from_store(&store);
        // Secrets an older version left in the workspace folder, then passwords a login saved
        // before they were kept apart from its steps.
        let secrets_left = proxy::migrate_secrets(&store).unwrap_or_else(|e| {
            eprintln!("penta-weft: secrets not moved out of the workspace: {e}");
            Vec::new()
        });
        if let Err(e) = proxy::move_mcp_headers(&store) {
            eprintln!("penta-weft: MCP headers not moved out of the workspace: {e}");
        }
        if let Err(e) = proxy::seal_stored_logins(&store) {
            eprintln!("penta-weft: login passwords not sealed: {e}");
        }
        let authz = Arc::new(LiveAuthz::new(crate::panes::authz::saved_live(&store)));
        let stop = pause_live_authz_at_stop(store.clone(), Arc::clone(&authz));
        // Stand-ins of masked values read the same all session and differ between workspaces.
        let mask_key = plugins::mask_key(&data_dir);
        let bus = EventBus::new();
        let scope = Arc::new(Mutex::new(scope));
        let pacer = Arc::new(Mutex::new(plugins::workspace_pacer(&store, &data_dir)?));
        let leases = Arc::new(StatefulLeaseRegistry::shared(&data_dir));
        let proxy = Arc::new(Mutex::new(None));
        let active_socks5 = Arc::new(Mutex::new(None));
        let traffic = Traffic::new(
            store.clone(),
            bus.clone(),
            Arc::clone(&pacer),
            Arc::clone(&leases),
            session_jar.clone(),
            Arc::clone(&proxy),
            Arc::clone(&active_socks5),
        );
        let callback_server = callbacks::open(
            &store,
            &bus,
            Arc::clone(&scope),
            traffic.clone(),
            runtime.handle(),
        );
        let callbacks_stop = callback_server.pause_at_stop();
        let auto_enrich = enrich::AutoEnrich::open(
            store.clone(),
            bus.clone(),
            Arc::clone(&scope),
            traffic,
            runtime.handle(),
        );
        let enrich_stop = auto_enrich.off_at_stop();
        let host = Host {
            _stop: stop,
            auto_enrich,
            _enrich_stop: enrich_stop,
            callback_server,
            _callbacks_stop: callbacks_stop,
            runtime,
            name,
            folder: folder.to_path_buf(),
            workspace_dir: data_dir,
            _hold: hold,
            store,
            blobs,
            bus,
            scope,
            pacer,
            leases,
            vault: AgentVaultBroker::ephemeral().with_mask_key(mask_key),
            vault_roles: Arc::new(Mutex::new(Vec::new())),
            mentor: Arc::new(Mutex::new(MentorLens::new())),
            llm_breakers,
            proxy,
            phone: crate::shell::phone::Slot::default(),
            account_browsers: OpenBrowsers::default(),
            active_lab: Arc::new(Mutex::new(None)),
            active_socks5,
            active_oast: Arc::new(Mutex::new(None)),
            active_oast_dns: Arc::new(Mutex::new(None)),
            active_oast_smtp: Arc::new(Mutex::new(None)),
            session_jar,
            ws_sessions: Arc::new(StdMutex::new(HashMap::new())),
            sequencer_stops: Arc::new(StdMutex::new(HashMap::new())),
            intruder_controls: Arc::new(StdMutex::new(HashMap::new())),
            pty_sessions: Arc::new(Mutex::new(BTreeMap::new())),
            authz,
            scan_tasks: Arc::new(crate::panes::scans::ScanRegistry::new()),
            sessions: Arc::new(SessionRegistry::new()),
            secrets_left,
        };
        host.start_live_authz();
        Ok(host)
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
        let traffic = self.traffic();
        // Not the operator's copy: agents send through this proxy too, and may not spend a
        // credential by writing its handle.
        let vault = self.vault.clone();
        let workspace_dir = self.workspace_dir.clone();
        let browsers = self.account_browsers.clone();
        async move {
            let listen_addr = ListenerSettings::load(&store)?.listen_addr()?;
            let policy = proxy_scope(&store, &*scope.lock().await);
            let cfg = ProxyConfig {
                listen_addr: listen_addr.to_string(),
                ..ProxyConfig::default()
            };
            // Read under the lock: a setting saved from here on waits for this proxy.
            let mut guard = proxy.lock().await;
            let pipeline = traffic.proxy_controls().await?;
            if let Some(prev) = guard.take() {
                prev.shutdown().await;
            }
            let running = start_proxy_with_options(
                cfg,
                policy,
                store,
                blobs,
                bus,
                CA_NAME,
                ProxyStartOptions::default()
                    .with_ca_dir(proxy_ca_dir(&workspace_dir)?)
                    .with_announce_in(workspace_dir.clone())
                    .with_passthrough_out_of_scope(true)
                    .with_vault(vault)
                    .with_pipeline(pipeline),
            )
            .await
            .map_err(|e| e.to_string())?;
            restore_intercept_rules(&workspace_dir, &running.intercept);
            browsers.listen_again(&running).await;
            let addr = running.addr.to_string();
            *guard = Some(running);
            Ok(addr)
        }
    }

    pub fn stop_proxy(&self) -> impl Future<Output = ()> + Send + 'static {
        let proxy = Arc::clone(&self.proxy);
        async move {
            if let Some(running) = proxy.lock().await.take() {
                running.shutdown().await;
            }
        }
    }

    /// Clients that would not take the running proxy's certificate.
    pub fn tls_refusals(&self) -> impl Future<Output = Vec<proxy::TlsRefusal>> + Send + 'static {
        let proxy = Arc::clone(&self.proxy);
        async move {
            proxy
                .lock()
                .await
                .as_ref()
                .map_or_else(Vec::new, RunningProxy::tls_refusals)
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
    /// workspace scope allows. With `sort_by` the order is the values that rule reads.
    pub fn query_traffic(
        &self,
        filter: TrafficQueryFilter,
        in_scope_only: bool,
        sort: TrafficSort,
        page: TrafficPage,
    ) -> impl Future<Output = Result<TrafficQueryResult, String>> + Send + 'static {
        self.query_traffic_sorted(filter, in_scope_only, sort, None, page)
    }

    pub fn query_traffic_sorted(
        &self,
        filter: TrafficQueryFilter,
        in_scope_only: bool,
        sort: TrafficSort,
        sort_by: Option<ValueRule>,
        page: TrafficPage,
    ) -> impl Future<Output = Result<TrafficQueryResult, String>> + Send + 'static {
        self.with_scope(
            filter.expression.clone(),
            in_scope_only,
            move |store, scope| match &sort_by {
                Some(rule) => {
                    store.query_traffic_by_value(&filter, rule, sort.descending, page, scope)
                }
                None => store.query_traffic_where(&filter, sort, page, scope),
            },
        )
    }

    /// Runs `read` off the UI thread, with the workspace scope when the filter asks for it.
    pub fn with_scope<T, F>(
        &self,
        expression: Option<String>,
        in_scope_only: bool,
        read: F,
    ) -> impl Future<Output = Result<T, String>> + Send + 'static + use<T, F>
    where
        T: Send + 'static,
        F: FnOnce(&WorkspaceStore, Option<ScopeCheck<'_>>) -> Result<T, StoreError>
            + Send
            + 'static,
    {
        let store = self.store.clone();
        let scope = Arc::clone(&self.scope);
        let wanted = in_scope_only
            || expression
                .is_some_and(|e| FilterExpr::parse(e.trim()).is_ok_and(|e| e.uses_scope()));
        async move {
            let scope = if wanted {
                Some(scope.lock().await.clone())
            } else {
                None
            };
            tokio::task::spawn_blocking(move || {
                let contains =
                    |url: &str| scope.as_ref().is_some_and(|scope| scope.url_in_scope(url));
                let check = wanted.then_some(ScopeCheck {
                    contains: &contains,
                    only: in_scope_only,
                });
                read(&store, check)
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
        let read = self.find_traffic_detail(id);
        async move {
            read.await?
                .ok_or_else(|| format!("Exchange #{id} is not in the workspace."))
        }
    }

    /// The exchange `id` read in full; `None` when History no longer has it.
    pub fn find_traffic_detail(
        &self,
        id: i64,
    ) -> impl Future<Output = Result<Option<Detail>, String>> + Send + 'static {
        let store = self.store.clone();
        let blobs = self.blobs.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                let record = store.get_traffic_by_id(id).map_err(|e| e.to_string())?;
                Ok(record.map(|record| detail_from(&blobs, record)))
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
    /// running proxy, save it, and tell the bus. An entry not there before that names no host is
    /// refused.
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
        let socks5 = Arc::clone(&self.active_socks5);
        async move {
            {
                let mut guard = scope.lock().await;
                let new = |hosts: &[String], held: &[String]| -> Vec<String> {
                    hosts
                        .iter()
                        .filter(|h| !held.contains(h))
                        .cloned()
                        .collect()
                };
                policy::check_host_entries(
                    &new(&allow, guard.allow_hosts()),
                    &new(&deny, guard.deny_hosts()),
                )
                .map_err(|e| e.to_string())?;
                *guard = with_clean_hosts(&guard, allow, deny, allow_loopback_lab);
                if let Some(running) = proxy.lock().await.as_ref() {
                    running.update_scope(proxy_scope(&store, &guard));
                }
                if let Some(running) = socks5.lock().await.as_ref() {
                    running.update_scope(guard.for_operator());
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

    /// Change the workspace's signed scope with `change`, then hold the running app and its
    /// proxy to what is stored, also when `change` failed half way. When the stored hosts cannot
    /// be read the ones in use stay.
    fn change_signed_scope(
        &self,
        change: impl FnOnce(&WorkspaceLayout, &WorkspaceStore) -> Result<(), String> + Send + 'static,
    ) -> impl Future<Output = Result<(), String>> + Send + 'static {
        let store = self.store.clone();
        let bus = self.bus.clone();
        let scope = Arc::clone(&self.scope);
        let proxy = Arc::clone(&self.proxy);
        let socks5 = Arc::clone(&self.active_socks5);
        let workspace_dir = self.workspace_dir.clone();
        async move {
            let mut guard = scope.lock().await;
            let current = guard.clone();
            let (stored, done) = tokio::task::spawn_blocking(move || {
                let done = change(&WorkspaceLayout::from_root(&workspace_dir), &store);
                let (scope, read) = match load_desktop_scope(&workspace_dir, &store) {
                    Ok(scope) => (scope, Ok(())),
                    Err(e) => {
                        let signed = store.get_kv(SIGNED_SCOPE_KEY);
                        (current.with_signed_scope(&workspace_dir, signed), Err(e))
                    }
                };
                ((proxy_scope(&store, &scope), scope), done.and(read))
            })
            .await
            .map_err(|e| e.to_string())?;
            let (for_proxy, held) = stored;
            *guard = held;
            if let Some(running) = proxy.lock().await.as_ref() {
                running.update_scope(for_proxy);
            }
            if let Some(running) = socks5.lock().await.as_ref() {
                running.update_scope(guard.for_operator());
            }
            drop(guard);
            bus.publish(
                Actor::Operator,
                EventKind::AssetUpdated,
                "Updated workspace scope policy",
            );
            done
        }
    }

    /// What taking over `signed` keeps denied beside it.
    pub fn denied_beside(
        &self,
        signed: &SignedEngagementScope,
    ) -> impl Future<Output = Result<::host::DeniedBeside, String>> + Send + 'static {
        let store = self.store.clone();
        let layout = WorkspaceLayout::from_root(&self.workspace_dir);
        let spec = signed.spec.clone();
        async move {
            tokio::task::spawn_blocking(move || ::host::denied_beside(&layout, &store, &spec))
                .await
                .map_err(|e| e.to_string())?
        }
    }

    /// Trust the key that signed `signed` from now on and make it the workspace's scope.
    pub fn take_signed_scope(
        &self,
        signed: SignedEngagementScope,
    ) -> impl Future<Output = Result<(), String>> + Send + 'static {
        self.change_signed_scope(move |layout, store| {
            // An import that will fail on these trusts no key.
            ::host::denied_beside(layout, store, &signed.spec)?;
            policy::trust_scope_signer(&signed).map_err(|e| e.to_string())?;
            ::host::take_signed_scope(layout, store, &signed)
        })
    }

    /// Keep the hosts of the workspace's signed scope without its dates.
    pub fn drop_signed_scope(&self) -> impl Future<Output = Result<(), String>> + Send + 'static {
        self.change_signed_scope(|layout, store| {
            ::host::drop_signed_scope(layout, store).map(|_| ())
        })
    }

    /// Count the clock from now: the person says that it is right after it ran ahead.
    pub fn accept_clock(&self) -> impl Future<Output = Result<(), String>> + Send + 'static {
        self.change_signed_scope(|layout, _| {
            policy::accept_clock(&layout.root).map_err(|e| e.to_string())
        })
    }

    /// The Proxy section of Settings: the saved listener address, the shared CA (created on first
    /// use, as the Tauri host's `get_proxy_ca`) and whether out-of-scope traffic is recorded.
    pub fn proxy_settings(
        &self,
    ) -> impl Future<Output = Result<ProxySettings, String>> + Send + 'static {
        let store = self.store.clone();
        let proxy = Arc::clone(&self.proxy);
        let ca_dir = proxy_ca_dir(&self.workspace_dir);
        let bus = self.bus.clone();
        async move {
            let ca_dir = ca_dir?;
            let running_spki = proxy
                .lock()
                .await
                .as_ref()
                .map(|p| p.ca_spki_sha256.clone());
            tokio::task::spawn_blocking(move || {
                let listener = ListenerSettings::load(&store)?;
                let ca = proxy::WorkspaceCa::load_or_generate(&ca_dir, CA_NAME)
                    .map_err(|e| e.to_string())?;
                if let Some(why) = ca.recovery() {
                    bus.publish(Actor::System, EventKind::AssetUpdated, why);
                }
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

    /// Start a SOCKS5 listener on loopback `port` with the saved upstream settings, in place
    /// of the one running; resolves to the address it listens on.
    pub fn start_socks5(
        &self,
        port: u16,
    ) -> impl Future<Output = Result<String, String>> + Send + 'static {
        let store = self.store.clone();
        let scope = Arc::clone(&self.scope);
        let bus = self.bus.clone();
        let socks5 = Arc::clone(&self.active_socks5);
        async move {
            // Both are held until the listener is stored, so no change falls between.
            let scope = scope.lock().await;
            let mut guard = socks5.lock().await;
            let policy = Arc::new(scope.for_operator());
            let upstream = proxy::Upstream::load(&store)?;
            if let Some(mut prev) = guard.take() {
                prev.shutdown().await;
            }
            let running =
                proxy::start_socks5_proxy(&format!("127.0.0.1:{port}"), policy, upstream, bus)
                    .await
                    .map_err(|e| e.to_string())?;
            let addr = running.listen_addr.to_string();
            *guard = Some(running);
            Ok(addr)
        }
    }

    /// Put the saved listener settings back to the defaults, for when they cannot be read.
    pub fn reset_listener(&self) -> impl Future<Output = Result<(), String>> + Send + 'static {
        let store = self.store.clone();
        let task = self
            .runtime
            .spawn_blocking(move || ListenerSettings::reset(&store));
        async move { task.await.map_err(|e| e.to_string())? }
    }

    /// Change the saved listener settings with `edit` and hand them to the running proxy and
    /// SOCKS5 proxy at once; resolves to what is saved. A refused change saves and applies
    /// nothing. `edit` runs off the async threads, so it may read files.
    pub fn change_listener(
        &self,
        edit: impl FnOnce(&mut ListenerSettings) -> Result<SecretChanges, String> + Send + 'static,
    ) -> impl Future<Output = Result<ListenerSettings, String>> + Send + 'static {
        let store = self.store.clone();
        let proxy = Arc::clone(&self.proxy);
        let socks5 = Arc::clone(&self.active_socks5);
        async move {
            // Held across the read and the write: one change at a time, and no listener starts
            // or stops between the check and the apply.
            let proxy = proxy.lock().await;
            let socks5 = socks5.lock().await;
            let bound: Vec<SocketAddr> = proxy
                .iter()
                .map(|p| p.addr)
                .chain(socks5.iter().map(|s| s.listen_addr))
                .collect();
            let (settings, upstream) = tokio::task::spawn_blocking(move || {
                let mut settings = ListenerSettings::load(&store)?;
                let secrets = edit(&mut settings)?;
                for addr in bound {
                    settings.check_listener(addr)?;
                }
                let upstream = settings.save(&store, secrets)?;
                Ok::<_, String>((settings, upstream))
            })
            .await
            .map_err(|e| e.to_string())??;
            if let Some(running) = proxy.as_ref() {
                running
                    .update_upstream(upstream.clone())
                    .map_err(|e| e.to_string())?;
            }
            if let Some(running) = socks5.as_ref() {
                running
                    .update_upstream(upstream)
                    .map_err(|e| e.to_string())?;
            }
            Ok(settings)
        }
    }

    /// Save the listener's bind address and port. Only loopback addresses pass. Applies on the
    /// next proxy start.
    pub fn save_listener(
        &self,
        bind_address: String,
        port: u16,
    ) -> impl Future<Output = Result<SocketAddr, String>> + Send + 'static {
        let bind = bind_address.trim();
        let joined = if bind.contains(':') {
            format!("[{bind}]:{port}")
        } else {
            format!("{bind}:{port}")
        };
        let checked = validate_loopback_listen_addr(&joined).and_then(|addr| {
            if addr.port() == 0 {
                Err("proxy port must be between 1 and 65535".to_string())
            } else {
                Ok(addr)
            }
        });
        let save = checked.map(|addr| {
            let saved = self.change_listener(move |settings| {
                settings.bind_address = addr.ip().to_string();
                settings.port = addr.port();
                Ok(SecretChanges::default())
            });
            (addr, saved)
        });
        async move {
            let (addr, saved) = save?;
            saved.await?;
            Ok(addr)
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
                running.update_scope(proxy_scope(&store, &scope));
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
        let vault = self.vault.for_operator();
        let sessions = Arc::clone(&self.sessions);
        let traffic = self.traffic();
        stoppable(policy::stop::WorkKind::Replay, async move {
            let controls = traffic.controls().await?;
            let policy = scope.lock().await.for_operator();
            let sent = replay_following_redirects(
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
                    pipeline: Some(&controls),
                    http2: settings.http2,
                    redirect_cookies: settings.redirect_cookies,
                    connection: settings.connection.as_deref(),
                    // A recorded row names credentials by handle.
                    vault_broker: Some(&vault),
                    typed_target: true,
                    sessions: Some(&sessions),
                    login: LoginUse::Rules,
                    keep_typed: true,
                    ..ReplayOptions::default()
                },
                settings.redirect,
                MAX_REDIRECT_HOPS,
            )
            .await;
            match sent {
                Ok(chain) => Ok(chain),
                // The answer that failed the check is shown, with why no other could be had.
                Err(
                    ref e @ ReplayError::SignIn {
                        answer: Some(ref answer),
                        ..
                    },
                ) => Ok(RedirectChain {
                    hops: vec![RedirectHop {
                        method: request.method.clone(),
                        url: request.url.clone(),
                        response: (**answer).clone(),
                    }],
                    stop: RedirectStop::Failed,
                    error: Some(e.to_string()),
                }),
                Err(e) => Err(e.to_string()),
            }
        })
    }
}

/// What a Global Stop means for the saved live checks: off until a person turns them on.
fn pause_live_authz_at_stop(
    store: WorkspaceStore,
    authz: Arc<LiveAuthz>,
) -> policy::stop::HookGuard {
    policy::stop::on_stop(move || {
        authz.set(false);
        match store.pause_live_authz(now_ms()) {
            Ok(false) => Vec::new(),
            Ok(true) => {
                vec![policy::stop::NOTE_AUTHZ_OFF.to_string()]
            }
            Err(e) => vec![format!("{}{e}", policy::stop::NOTE_AUTHZ_UNSAVED)],
        }
    })
}

/// Run `job`, which sends or starts something, so that a Global Stop drops it. It counts as
/// running from this call.
pub(crate) fn stoppable<T>(
    kind: policy::stop::WorkKind,
    job: impl Future<Output = Result<T, String>>,
) -> impl Future<Output = Result<T, String>> {
    let job = policy::stop::run(kind, job);
    async move { job.await.map_err(|stopped| stopped.to_string())? }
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
/// manifest, else `<folder>/.penta/workspace` (created on first open). A new one is named
/// after its folder, except in `home`, whose folder is named after the person's login.
fn resolve_data_dir(folder: &Path, home: Option<&Path>) -> Result<(String, PathBuf), String> {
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
    let is_home = home
        .and_then(|home| home.canonicalize().ok())
        .is_some_and(|home| home == folder);
    let name = folder.file_name().filter(|_| !is_home).map_or_else(
        || "Workspace".to_owned(),
        |n| n.to_string_lossy().into_owned(),
    );
    let is_new = !WorkspaceLayout::from_root(&data).db_file.exists();
    let layout = init_workspace(&data, &name, &[]).map_err(|err| {
        format!(
            "Cannot create workspace data in '{}': {err}",
            data.display()
        )
    })?;
    if is_new {
        ::host::forget_deleted_workspace(&layout);
    }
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

fn load_startup_scope_policy(workspace_dir: &Path) -> Result<ScopePolicy, String> {
    let scope = match load_manifest(&WorkspaceLayout::from_root(workspace_dir)) {
        Ok(manifest) => manifest.scope,
        // A workspace of the desktop app may have no penta.yaml.
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(ScopePolicy::default()),
        Err(err) => return Err(format!("penta.yaml cannot be read: {err}")),
    };
    Ok(
        ScopePolicy::new(scope.allow, scope.deny, scope.allow_loopback_lab)
            .with_passive_only_lock(scope.passive_only_lock),
    )
}

/// Scope saved from Settings wins over `penta.yaml`; the yaml's passive-only lock is kept. The
/// workspace's signed scope, if any, holds over both.
///
/// # Errors
/// Either cannot be read. What it denies or locks is not known then, so nothing stands in for it.
fn load_desktop_scope(workspace_dir: &Path, store: &WorkspaceStore) -> Result<ScopePolicy, String> {
    let base = load_startup_scope_policy(workspace_dir)?;
    let saved = match store.get_kv(SAVED_SCOPE_KEY).map_err(|e| e.to_string())? {
        Some(raw) => serde_json::from_str::<SavedScope>(&raw)
            .map_err(|e| format!("the saved scope cannot be read: {e}"))?,
        None => SavedScope::default(),
    };
    let base = base.with_rules(saved.rules);
    Ok(match saved.hosts {
        Some(hosts) => with_clean_hosts(&base, hosts.allow, hosts.deny, hosts.allow_loopback_lab),
        None => base,
    }
    .with_signed_scope(workspace_dir, store.get_kv(SIGNED_SCOPE_KEY)))
}

pub(crate) fn save_desktop_scope(
    store: &WorkspaceStore,
    scope: &ScopePolicy,
) -> Result<(), String> {
    let raw = serde_json::to_string(&SavedScope::of(scope)).map_err(|e| e.to_string())?;
    store
        .set_kv(SAVED_SCOPE_KEY, &raw, now_ms())
        .map_err(|e| e.to_string())
}

/// [`ScopePolicy::with_hosts`] with blank entries left out.
pub(crate) fn with_clean_hosts(
    current: &ScopePolicy,
    allow: Vec<String>,
    deny: Vec<String>,
    allow_loopback_lab: bool,
) -> ScopePolicy {
    let clean = |mut hosts: Vec<String>| {
        hosts.retain(|h| !h.trim().is_empty());
        hosts
    };
    current.with_hosts(clean(allow), clean(deny), allow_loopback_lab)
}

#[derive(Default, Serialize, Deserialize)]
struct CapturePrefs {
    record_out_of_scope: Option<bool>,
}

/// Whether the operator chose to record out-of-scope traffic (`desktop_capture`).
pub(crate) fn records_out_of_scope(store: &WorkspaceStore) -> bool {
    store
        .get_kv(DESKTOP_CAPTURE_KV)
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str::<CapturePrefs>(&raw).ok())
        .and_then(|prefs| prefs.record_out_of_scope)
        == Some(true)
}

/// Scope handed to the proxy: out-of-scope traffic passes through unrecorded, unless the
/// operator chose to record it, which opens the scope (the denylist, the passive lock and a
/// signed scope's dates still hold).
pub(crate) fn proxy_scope(store: &WorkspaceStore, scope: &ScopePolicy) -> ScopePolicy {
    if records_out_of_scope(store) {
        scope.opened()
    } else {
        scope.for_operator()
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

/// [`proxy::shared_ca_dir`]; unit tests keep theirs in the test workspace.
fn proxy_ca_dir(workspace_dir: &Path) -> Result<PathBuf, String> {
    if cfg!(test) {
        return Ok(workspace_dir.join("proxy-ca"));
    }
    ca_dir_of(proxy::shared_ca_dir(), workspace_dir)
}

/// Without a home of its own the CA goes in the workspace; beside another user's it goes
/// nowhere, for the key would end up where whoever gets the workspace reads it.
fn ca_dir_of(
    shared: Result<PathBuf, proxy::NoSharedCa>,
    workspace_dir: &Path,
) -> Result<PathBuf, String> {
    match shared {
        Ok(dir) => Ok(dir),
        Err(why @ proxy::NoSharedCa::AnothersHome(_)) => Err(format!(
            "{why}. Run Penta as that user, or give PENTA_HOME a folder of your own."
        )),
        Err(proxy::NoSharedCa::NoHome | proxy::NoSharedCa::Relative(_)) => {
            Ok(workspace_dir.join("proxy-ca"))
        }
    }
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
        request_body: Arc::new(request_body),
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

#[cfg(test)]
mod writer_tests {
    #![allow(clippy::unwrap_used)]
    use domain::{TrafficRecord, TrafficScheme, TrafficState, TrafficTool};

    use super::*;

    #[test]
    fn a_workspace_another_process_writes_does_not_open() {
        let folder = tempfile::tempdir().unwrap();
        let data = folder.path().join(".penta").join("workspace");
        std::fs::create_dir_all(&data).unwrap();
        // A lock taken on its own handle is another process's lock to this one.
        let held = std::fs::File::create(data.join(".penta-writer.lock")).unwrap();
        held.lock().unwrap();
        std::fs::write(
            data.join(".penta-writer.holder"),
            "penta-cli import-har\n41\nt\n",
        )
        .unwrap();
        let refused = Host::open(folder.path()).err().unwrap_or_default();
        assert!(
            refused.contains("already open for writing by penta-cli import-har (pid 41)"),
            "{refused}"
        );
        drop(held);
        // The same app may open its own workspace again, as when switching back to it.
        let first = Host::open(folder.path()).unwrap();
        let again = Host::open(folder.path()).unwrap();
        drop((first, again));
    }

    /// A workspace with an exchange a proxy left pending and one a guest is sending.
    fn with_pending() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let folder = tempfile::tempdir().unwrap();
        drop(Host::open(folder.path()).unwrap());
        let data = folder.path().join(".penta").join("workspace");
        let db = WorkspaceLayout::from_root(&data).db_file;
        let store = WorkspaceStore::open(&db).unwrap();
        for (tool, path) in [
            (TrafficTool::Proxy, "/proxy"),
            (TrafficTool::Repeater, "/guest"),
        ] {
            store
                .record_traffic(&TrafficRecord {
                    request_body_missing: false,
                    id: 0,
                    timestamp_ms: 1,
                    method: "GET".into(),
                    host: "a.test".into(),
                    path: path.into(),
                    status_code: 0,
                    request_blob_hash: None,
                    response_blob_hash: None,
                    request_headers_json: "[]".into(),
                    response_headers_json: "[]".into(),
                    scheme: TrafficScheme::Http,
                    tool,
                    http_version: String::new(),
                    state: TrafficState::Pending,
                    state_reason: String::new(),
                })
                .unwrap();
        }
        (folder, data, db)
    }

    fn states(store: &WorkspaceStore) -> Vec<(String, TrafficState)> {
        let mut rows: Vec<_> = store
            .list_traffic(10)
            .unwrap()
            .into_iter()
            .map(|r| (r.path, r.state))
            .collect();
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        rows
    }

    #[test]
    fn with_a_guest_inside_the_app_ends_only_what_a_proxy_left_pending() {
        let (folder, data, _db) = with_pending();
        let _guest = policy::lock_workspace(&data, "a guest", policy::Entry::Guest).unwrap();
        let host = Host::open(folder.path()).unwrap();
        assert_eq!(
            states(&host.store),
            [
                ("/guest".to_string(), TrafficState::Pending),
                ("/proxy".to_string(), TrafficState::Interrupted),
            ]
        );
    }

    #[test]
    fn with_a_guest_inside_an_old_database_is_refused_and_left_as_it_is() {
        let (folder, data, db) = with_pending();
        let raw = rusqlite::Connection::open(&db).unwrap();
        raw.execute_batch(
            "DROP TABLE login_attempts;
             DROP TABLE login_state;
             DELETE FROM schema_migrations WHERE name = '0039_session_logins';",
        )
        .unwrap();
        let _guest = policy::lock_workspace(&data, "a guest", policy::Entry::Guest).unwrap();
        let refused = Host::open(folder.path()).err().unwrap_or_default();
        assert!(refused.contains("Cannot upgrade"), "{refused}");
        let count = |sql: &str| raw.query_row(sql, [], |row| row.get::<_, i64>(0)).unwrap();
        assert_eq!(
            count("SELECT count(*) FROM sqlite_master WHERE name = 'login_state'"),
            0
        );
        assert_eq!(
            count("SELECT count(*) FROM traffic_exchanges WHERE state = 'pending'"),
            2
        );
    }
}

#[cfg(test)]
mod ca_dir_tests {
    #[test]
    fn a_key_is_not_written_into_the_workspace_beside_another_users_home() {
        let workspace = std::path::Path::new("/ws");
        let refused = super::ca_dir_of(
            Err(proxy::NoSharedCa::AnothersHome("/home/a/.penta".into())),
            workspace,
        );
        assert!(
            matches!(&refused, Err(why) if why.contains("/home/a/.penta")),
            "{refused:?}"
        );
        assert_eq!(
            super::ca_dir_of(Err(proxy::NoSharedCa::NoHome), workspace),
            Ok(workspace.join("proxy-ca"))
        );
    }
}

#[cfg(test)]
mod saved_scope_tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn rules_saved_without_hosts_leave_penta_yaml_in_effect() {
        let temp = tempfile::tempdir().unwrap();
        domain::init_workspace(temp.path(), "W", &["yaml.test".to_string()]).unwrap();
        let store = WorkspaceStore::open_in_memory().unwrap();
        // What `penta-cli import-burp --apply-scope` stores when nothing was saved before.
        store
            .set_kv(
                SAVED_SCOPE_KEY,
                r#"{"rules":[{"kind":"include","host":"rule.test"}]}"#,
                1,
            )
            .unwrap();
        let scope = load_desktop_scope(temp.path(), &store).unwrap();
        assert!(scope.url_in_scope("https://yaml.test/"));
        assert!(scope.url_in_scope("https://rule.test/"));
    }

    #[test]
    fn the_lock_in_penta_yaml_holds_however_it_is_written() {
        let temp = tempfile::tempdir().unwrap();
        let layout = domain::init_workspace(temp.path(), "W", &["yaml.test".to_string()]).unwrap();
        let store = WorkspaceStore::open_in_memory().unwrap();
        let written = std::fs::read_to_string(&layout.config_file).unwrap();
        let (before, _) = written.split_once("scope:").unwrap();
        for scope in [
            "scope: {allow: [yaml.test], deny: [], passive_only_lock: true}\n",
            "scope:\n  allow: [yaml.test]\n  deny: []\n  \"passive_only_lock\": true\n",
            "scope:\n  allow: [yaml.test]\n  deny: []\n  passive_only_lock:\n    true\n",
        ] {
            std::fs::write(&layout.config_file, format!("{before}{scope}")).unwrap();
            let loaded = load_desktop_scope(temp.path(), &store).unwrap();
            assert!(loaded.passive_only_lock(), "{scope}");
        }
        // One that cannot be read is not an unlocked one.
        std::fs::write(&layout.config_file, format!("{before}scope: [\n")).unwrap();
        assert!(load_desktop_scope(temp.path(), &store).is_err());
        assert!(Host::open(temp.path()).is_err());
    }
}

#[cfg(test)]
mod upstream_tests {
    #![allow(clippy::unwrap_used)]
    use std::io::{Read as _, Write as _};
    use std::net::{TcpListener, TcpStream};
    use std::sync::Mutex as StdMutex;

    use proxy::{UpstreamKind, UpstreamRuleSetting};

    use super::*;

    /// A server that keeps each request head it reads and answers with `name`. It stands in
    /// for a target and for an HTTP upstream proxy.
    fn server(name: &'static str) -> (u16, Arc<StdMutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(StdMutex::new(Vec::new()));
        let kept = Arc::clone(&seen);
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let mut head = Vec::new();
                let mut byte = [0u8];
                while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap_or(0) == 1 {
                    head.push(byte[0]);
                }
                kept.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&head).into_owned());
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{name}",
                    name.len()
                );
            }
        });
        (port, seen)
    }

    /// The host of a new workspace whose scope is this machine, listening on a free port.
    fn lab() -> (tempfile::TempDir, Host) {
        let folder = tempfile::tempdir().unwrap();
        let host = Host::open(folder.path()).unwrap();
        let free = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        host.runtime.block_on(async {
            host.update_scope(vec!["127.0.0.1".to_string()], Vec::new(), true)
                .await
                .unwrap();
            host.save_listener("127.0.0.1".to_string(), free)
                .await
                .unwrap();
        });
        (folder, host)
    }

    /// Save a `*` rule through the HTTP proxy on `port`, signed in as `alice`.
    async fn save_rule(host: &Host, port: u16) -> Result<ListenerSettings, String> {
        host.change_listener(move |settings| {
            settings.upstream_rules = vec![UpstreamRuleSetting {
                id: "rule-1".to_string(),
                enabled: true,
                destination: "*".to_string(),
                kind: UpstreamKind::Http,
                proxy_host: "127.0.0.1".to_string(),
                proxy_port: port,
                username: "alice".to_string(),
                proxy_ca: String::new(),
            }];
            let mut secrets = SecretChanges::default();
            secrets
                .passwords
                .insert("rule-1".to_string(), "s3cret-pass".to_string());
            Ok(secrets)
        })
        .await
    }

    /// The answer to a plain request for `port` sent through the proxy at `proxy`.
    fn through(proxy: &str, port: u16) -> String {
        let mut stream = TcpStream::connect(proxy).unwrap();
        write!(
            stream,
            "GET http://127.0.0.1:{port}/x HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut answer = String::new();
        let _ = stream.read_to_string(&mut answer);
        answer
    }

    fn request(port: u16) -> ReplayRequest {
        ReplayRequest {
            method: "GET".to_string(),
            url: format!("http://127.0.0.1:{port}/r"),
            headers: Default::default(),
            body: Vec::new(),
        }
    }

    #[test]
    fn the_proxy_says_where_it_is_while_it_runs() {
        let (_folder, host) = lab();
        let addr = host.runtime.block_on(host.start_proxy()).unwrap();
        let url = format!("http://{addr}");
        assert!(proxy::is_own_listener(&host.workspace_dir, &url));
        host.runtime.block_on(host.stop_proxy());
        assert!(!proxy::is_own_listener(&host.workspace_dir, &url));
    }

    #[test]
    fn a_saved_rule_reaches_the_running_proxy_and_the_next_one() {
        let (_folder, host) = lab();
        let (origin, direct) = server("origin");
        let (upstream, proxied) = server("upstream");
        let addr = host.runtime.block_on(host.start_proxy()).unwrap();
        assert!(through(&addr, origin).ends_with("origin"));
        assert_eq!(direct.lock().unwrap().len(), 1);

        host.runtime.block_on(save_rule(&host, upstream)).unwrap();
        assert!(through(&addr, origin).ends_with("upstream"));
        assert_eq!(
            direct.lock().unwrap().len(),
            1,
            "no second direct connection"
        );
        assert!(
            proxied.lock().unwrap()[0]
                .to_ascii_lowercase()
                .contains("proxy-authorization: basic "),
            "signed in to the upstream proxy"
        );

        // A rule naming the proxy itself is refused, and nothing changes.
        let own: u16 = addr.rsplit(':').next().unwrap().parse().unwrap();
        let before = host.store.get_kv(proxy::LISTENER_SETTINGS_KEY).unwrap();
        host.runtime.block_on(save_rule(&host, own)).unwrap_err();
        assert_eq!(
            host.store.get_kv(proxy::LISTENER_SETTINGS_KEY).unwrap(),
            before
        );
        assert!(through(&addr, origin).ends_with("upstream"));
        let saved = before.unwrap();
        assert!(!saved.contains("s3cret-pass"), "{saved}");

        // A new start loads the saved rule and passthrough host.
        host.runtime.block_on(async {
            host.stop_proxy().await;
            host.change_listener(|settings| {
                settings.tls_passthrough = vec!["pinned.example".to_string()];
                settings.invisible_tls_port = 8443;
                Ok(SecretChanges::default())
            })
            .await
            .unwrap();
        });
        let addr = host.runtime.block_on(host.start_proxy()).unwrap();
        assert!(through(&addr, origin).ends_with("upstream"));
        assert_eq!(direct.lock().unwrap().len(), 1);
    }

    #[test]
    fn socks5_starts_again_on_the_port_it_runs_on() {
        let (_folder, host) = lab();
        host.runtime.block_on(async {
            let addr = host.start_socks5(0).await.unwrap();
            let port = addr.rsplit(':').next().unwrap().parse().unwrap();
            assert_eq!(host.start_socks5(port).await.unwrap(), addr);
        });
    }

    #[test]
    fn a_rule_saved_while_socks5_starts_reaches_it() {
        let (_folder, host) = lab();
        let (origin, direct) = server("origin");
        let (upstream, proxied) = server("upstream");
        let addr = host.runtime.block_on(async {
            // What `change_listener` holds while it saves.
            let held = host.active_socks5.lock().await;
            let start = tokio::spawn(host.start_socks5(0));
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            let mut settings = ListenerSettings::load(&host.store).unwrap();
            settings.upstream_rules = vec![UpstreamRuleSetting {
                id: "rule-1".to_string(),
                enabled: true,
                destination: "*".to_string(),
                kind: UpstreamKind::Http,
                proxy_host: "127.0.0.1".to_string(),
                proxy_port: upstream,
                username: String::new(),
                proxy_ca: String::new(),
            }];
            settings
                .save(&host.store, SecretChanges::default())
                .unwrap();
            drop(held);
            start.await.unwrap().unwrap()
        });
        let mut client = TcpStream::connect(addr).unwrap();
        client.write_all(&[5, 1, 0]).unwrap();
        client.read_exact(&mut [0; 2]).unwrap();
        client.write_all(&[5, 1, 0, 1, 127, 0, 0, 1]).unwrap();
        client.write_all(&origin.to_be_bytes()).unwrap();
        client.read_exact(&mut [0; 10]).unwrap();
        assert_eq!(proxied.lock().unwrap().len(), 1, "sent direct");
        assert!(direct.lock().unwrap().is_empty());
    }

    #[test]
    fn a_repeater_send_goes_through_the_saved_rule() {
        let (_folder, host) = lab();
        let (origin, direct) = server("origin");
        let (upstream, proxied) = server("upstream");
        host.runtime.block_on(async {
            save_rule(&host, upstream).await.unwrap();
            host.replay(request(origin), None, SendSettings::default())
                .await
                .unwrap();
        });
        assert_eq!(proxied.lock().unwrap().len(), 1);
        assert!(direct.lock().unwrap().is_empty());
    }

    #[test]
    fn unreadable_settings_refuse_the_start_and_the_send() {
        let (_folder, host) = lab();
        let (origin, direct) = server("origin");
        host.store
            .set_kv(proxy::LISTENER_SETTINGS_KEY, "{", 1)
            .unwrap();
        host.runtime.block_on(async {
            host.start_proxy().await.unwrap_err();
            let refused = host
                .replay(request(origin), None, SendSettings::default())
                .await
                .unwrap_err();
            assert!(refused.contains("unreadable"), "{refused}");
            assert!(direct.lock().unwrap().is_empty());
            // The way out: back to the defaults, and requests go again.
            host.reset_listener().await.unwrap();
            host.replay(request(origin), None, SendSettings::default())
                .await
                .unwrap();
        });
        assert!(!direct.lock().unwrap().is_empty());
    }
}

#[cfg(test)]
mod tests {
    use super::resolve_data_dir;

    #[test]
    fn the_home_folder_does_not_give_its_workspace_the_login_name() -> Result<(), String> {
        let temp = tempfile::tempdir().map_err(|e| e.to_string())?;
        let home = temp.path().join("jdoe");
        let client = temp.path().join("client");
        for folder in [&home, &client] {
            std::fs::create_dir(folder).map_err(|e| e.to_string())?;
        }
        assert_eq!(resolve_data_dir(&home, Some(&home))?.0, "Workspace");
        assert_eq!(resolve_data_dir(&client, Some(&home))?.0, "client");
        // One that has a name keeps it.
        assert_eq!(resolve_data_dir(&client, Some(&client))?.0, "client");
        Ok(())
    }
}
