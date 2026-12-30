//! The background enrichment of new hosts: the saved switch and the one task it runs.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use domain::{EventBus, WorkspaceStore};
use policy::ScopePolicy;
use proxy::enrich::{
    AutoEnricher, AutoEnricherConfig, MAX_AUTO_ENRICH_CACHE_ENTRIES, MAX_AUTO_ENRICH_TTL_SECS,
};
use tokio::runtime::Handle;
use tokio::task::AbortHandle;

use super::{Host, Traffic, now_ms};

/// Where the switch is kept; only `"1"` is on, so a workspace that never set it sends nothing.
const AUTO_ENRICH_KV: &str = "graph_auto_enrich";

/// The switch of one workspace. Cloning shares it all.
#[derive(Clone)]
pub(crate) struct AutoEnrich {
    /// Kept over switching off and on, so a host is not asked twice within the TTL.
    enricher: AutoEnricher,
    store: WorkspaceStore,
    scope: Arc<tokio::sync::Mutex<ScopePolicy>>,
    traffic: Traffic,
    task: Arc<Mutex<Option<AbortHandle>>>,
}

impl AutoEnrich {
    /// The switch as saved, running when it is on.
    pub(crate) fn open(
        store: WorkspaceStore,
        bus: EventBus,
        scope: Arc<tokio::sync::Mutex<ScopePolicy>>,
        traffic: Traffic,
        runtime: &Handle,
    ) -> Self {
        let config = AutoEnricherConfig {
            ttl_secs: MAX_AUTO_ENRICH_TTL_SECS,
            max_cache_entries: MAX_AUTO_ENRICH_CACHE_ENTRIES,
            ..AutoEnricherConfig::default()
        };
        let auto = Self {
            enricher: AutoEnricher::new(config, store.clone(), Some(bus)),
            store,
            scope,
            traffic,
            task: Arc::default(),
        };
        if auto
            .store
            .get_kv(AUTO_ENRICH_KV)
            .ok()
            .flatten()
            .is_some_and(|saved| saved == "1")
        {
            auto.start(&mut auto.task(), runtime);
        }
        auto
    }

    fn task(&self) -> MutexGuard<'_, Option<AbortHandle>> {
        self.task.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether new hosts are being enriched. A stop ends the task, so it reads off at once.
    pub(crate) fn is_on(&self) -> bool {
        self.task().as_ref().is_some_and(|task| !task.is_finished())
    }

    fn start(&self, task: &mut Option<AbortHandle>, runtime: &Handle) {
        let (scope, traffic) = (Arc::clone(&self.scope), self.traffic.clone());
        let watching = self
            .enricher
            .clone()
            .watch(self.store.watch_assets(), move || {
                let (scope, traffic) = (Arc::clone(&scope), traffic.clone());
                async move {
                    // Not the operator's copy: nobody asked for this send.
                    let scope = scope.lock().await.clone();
                    // Controls that cannot be read hold the send back.
                    Some((scope, traffic.controls().await.ok()?))
                }
            });
        if let Some(earlier) = task.replace(runtime.spawn(watching).abort_handle()) {
            earlier.abort();
        }
    }

    fn save(&self, on: bool) -> Result<(), String> {
        self.store
            .set_kv(AUTO_ENRICH_KV, if on { "1" } else { "0" }, now_ms())
            .map_err(|e| e.to_string())
    }

    /// Switch on or off and save it. Off drops what waits and what is under way.
    fn set(&self, on: bool, runtime: &Handle) -> Result<(), String> {
        let mut task = self.task();
        if on {
            self.save(true)?;
            self.start(&mut task, runtime);
        } else {
            // Off now, whether or not it can be saved.
            if let Some(running) = task.take() {
                running.abort();
            }
            self.save(false)?;
        }
        Ok(())
    }

    /// Turn the switch off at a stop, as long as the guard is held.
    pub(crate) fn off_at_stop(&self) -> policy::stop::HookGuard {
        let auto = self.clone();
        policy::stop::on_stop(move || {
            let mut task = auto.task();
            let Some(running) = task.take() else {
                return Vec::new();
            };
            running.abort();
            match auto.save(false) {
                Ok(()) => vec![policy::stop::NOTE_ENRICH_OFF.to_string()],
                Err(e) => vec![e],
            }
        })
    }
}

impl Host {
    /// Whether new hosts are being enriched.
    pub(crate) fn auto_enriching(&self) -> bool {
        self.auto_enrich.is_on()
    }

    /// Switch the enrichment of new hosts on or off.
    pub(crate) fn set_auto_enrich(&self, on: bool) -> Result<(), String> {
        self.auto_enrich.set(on, self.runtime.handle())
    }
}
