//! The saved settings that change live traffic (Luau hooks, host rules, the assessment
//! User-Agent, the noise profile) and the host leases, as one set of controls for the proxy,
//! Repeater and the agent. A change saved here reaches the running proxy at once.

use std::future::Future;
use std::sync::Arc;

use domain::{AssetInterceptRuleRecord, LuauHookRecord, WorkspaceStore};
use policy::{EgressPacer, HostPaceStats, StatefulLeaseRegistry};
use proxy::{ProxyPipelineControls, SessionJarStore};
use tokio::sync::Mutex;

use super::{Host, RunningProxy};

/// How many exchanges a hook can be tried on.
const RECENT_EXCHANGES: usize = 20;

/// What the controls are made of. Cloning shares it all.
#[derive(Clone)]
pub(crate) struct Traffic {
    store: WorkspaceStore,
    bus: domain::EventBus,
    pacer: Arc<Mutex<EgressPacer>>,
    leases: Arc<StatefulLeaseRegistry>,
    jar: SessionJarStore,
    proxy: Arc<Mutex<Option<RunningProxy>>>,
    socks5: Arc<Mutex<Option<proxy::RunningSocks5Proxy>>>,
}

impl Traffic {
    pub(super) fn new(
        store: WorkspaceStore,
        bus: domain::EventBus,
        pacer: Arc<Mutex<EgressPacer>>,
        leases: Arc<StatefulLeaseRegistry>,
        jar: SessionJarStore,
        proxy: Arc<Mutex<Option<RunningProxy>>>,
        socks5: Arc<Mutex<Option<proxy::RunningSocks5Proxy>>>,
    ) -> Self {
        Self {
            store,
            bus,
            pacer,
            leases,
            jar,
            proxy,
            socks5,
        }
    }

    /// The controls of a send that leaves its pacing to them.
    pub(crate) async fn controls(&self) -> Result<ProxyPipelineControls, String> {
        let pacer = self.pacer.lock().await.clone();
        plugins::saved_pipeline(
            &self.store,
            &self.bus,
            Some(Arc::new(pacer)),
            Arc::clone(&self.leases),
        )
    }

    /// The controls of the recording proxy: a browser also gets the cookies the person saved.
    pub(crate) async fn proxy_controls(&self) -> Result<ProxyPipelineControls, String> {
        Ok(self
            .controls()
            .await?
            .with_saved_session_jar(Arc::new(self.jar.clone())))
    }

    /// Hand the settings as they are saved now to the proxy and the SOCKS5 proxy that run.
    pub(crate) async fn reapply(&self) -> Result<(), String> {
        self.hand_over().await.map_err(|e| {
            format!("Saved, but the running proxy keeps its earlier settings; restart it: {e}")
        })
    }

    async fn hand_over(&self) -> Result<(), String> {
        // The order `Host::change_listener` takes them in.
        let proxy = self.proxy.lock().await;
        let socks5 = self.socks5.lock().await;
        if proxy.is_none() && socks5.is_none() {
            return Ok(());
        }
        // First: a network setting that cannot be read does not hold these back.
        if let Some(running) = proxy.as_ref() {
            running.update_pipeline(self.proxy_controls().await?);
        }
        let store = self.store.clone();
        let upstream = tokio::task::spawn_blocking(move || proxy::Upstream::load(&store))
            .await
            .map_err(|e| e.to_string())??;
        if let Some(running) = socks5.as_ref() {
            running
                .update_upstream(upstream.clone())
                .map_err(|e| e.to_string())?;
        }
        if let Some(running) = proxy.as_ref() {
            running
                .update_upstream(upstream)
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    /// Reads the controls anew for a sender that takes its own room on a host.
    pub(crate) fn unpaced(&self) -> agent::ControlsSource {
        let Traffic {
            store, bus, leases, ..
        } = self.clone();
        Arc::new(move || plugins::saved_pipeline(&store, &bus, None, Arc::clone(&leases)))
    }

    /// Change what is saved, then tell the proxy.
    async fn change<T: Send + 'static>(
        self,
        save: impl FnOnce(&WorkspaceStore) -> Result<T, String> + Send + 'static,
    ) -> Result<T, String> {
        let store = self.store.clone();
        let saved = tokio::task::spawn_blocking(move || save(&store))
            .await
            .map_err(|e| e.to_string())??;
        self.reapply().await?;
        Ok(saved)
    }
}

impl Host {
    pub(crate) fn traffic(&self) -> Traffic {
        Traffic::new(
            self.store.clone(),
            self.bus.clone(),
            Arc::clone(&self.pacer),
            Arc::clone(&self.leases),
            self.session_jar.clone(),
            Arc::clone(&self.proxy),
            Arc::clone(&self.active_socks5),
        )
    }

    pub(crate) fn luau_hooks(
        &self,
    ) -> impl Future<Output = Result<Vec<LuauHookRecord>, String>> + Send + 'static {
        let store = self.store.clone();
        async move { store.list_luau_hooks().map_err(|e| e.to_string()) }
    }

    /// Check and save a hook; the proxy runs it from the next message when it is on.
    pub(crate) fn save_luau_hook(
        &self,
        hook: LuauHookRecord,
    ) -> impl Future<Output = Result<Vec<LuauHookRecord>, String>> + Send + 'static {
        self.traffic().change(move |store| {
            plugins::save_hook(store, &hook)?;
            store.list_luau_hooks().map_err(|e| e.to_string())
        })
    }

    pub(crate) fn switch_luau_hook(
        &self,
        id: String,
        on: bool,
    ) -> impl Future<Output = Result<Vec<LuauHookRecord>, String>> + Send + 'static {
        self.traffic().change(move |store| {
            plugins::switch_hook(store, &id, on)?;
            store.list_luau_hooks().map_err(|e| e.to_string())
        })
    }

    /// The newest exchanges, to try a hook on.
    pub(crate) fn recent_exchanges(
        &self,
    ) -> impl Future<Output = Result<Vec<(i64, String)>, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            Ok(store
                .list_traffic(RECENT_EXCHANGES)
                .map_err(|e| e.to_string())?
                .into_iter()
                .map(|r| {
                    let label = format!("#{} {} {}{}", r.id, r.method, r.host, r.path);
                    (r.id, label)
                })
                .collect())
        }
    }

    pub(crate) fn delete_luau_hook(
        &self,
        id: String,
    ) -> impl Future<Output = Result<Vec<LuauHookRecord>, String>> + Send + 'static {
        self.traffic().change(move |store| {
            store.delete_luau_hook(&id).map_err(|e| e.to_string())?;
            store.list_luau_hooks().map_err(|e| e.to_string())
        })
    }

    /// Run `script` over the stored exchange `id`, sending nothing.
    pub(crate) fn try_luau_hook(
        &self,
        phase: String,
        script: String,
        id: i64,
    ) -> impl Future<Output = Result<plugins::HookTrial, String>> + Send + 'static {
        let (store, blobs) = (self.store.clone(), self.blobs.clone());
        async move {
            tokio::task::spawn_blocking(move || {
                let record = store
                    .get_traffic_by_id(id)
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| format!("Exchange #{id} is not in the workspace."))?;
                plugins::try_hook(&phase, &script, &record, &blobs)
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    pub(crate) fn asset_rules(
        &self,
    ) -> impl Future<Output = Result<Vec<AssetInterceptRuleRecord>, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            store
                .list_asset_intercept_rules()
                .map_err(|e| e.to_string())
        }
    }

    /// Check and save a host rule; it holds from the next request.
    pub(crate) fn save_asset_rule(
        &self,
        rule: AssetInterceptRuleRecord,
    ) -> impl Future<Output = Result<Vec<AssetInterceptRuleRecord>, String>> + Send + 'static {
        self.traffic().change(move |store| {
            plugins::save_asset_rule(store, &rule)?;
            store
                .list_asset_intercept_rules()
                .map_err(|e| e.to_string())
        })
    }

    pub(crate) fn switch_asset_rule(
        &self,
        id: String,
        on: bool,
    ) -> impl Future<Output = Result<Vec<AssetInterceptRuleRecord>, String>> + Send + 'static {
        self.traffic().change(move |store| {
            plugins::switch_asset_rule(store, &id, on)?;
            store
                .list_asset_intercept_rules()
                .map_err(|e| e.to_string())
        })
    }

    pub(crate) fn delete_asset_rule(
        &self,
        id: String,
    ) -> impl Future<Output = Result<Vec<AssetInterceptRuleRecord>, String>> + Send + 'static {
        self.traffic().change(move |store| {
            store
                .delete_asset_intercept_rule(&id)
                .map_err(|e| e.to_string())?;
            store
                .list_asset_intercept_rules()
                .map_err(|e| e.to_string())
        })
    }

    /// What was sent to each host since the noise profile was last set.
    pub(crate) fn host_figures(&self) -> impl Future<Output = Vec<HostPaceStats>> + Send + 'static {
        let pacer = Arc::clone(&self.pacer);
        async move { pacer.lock().await.host_stats() }
    }
}
