//! The callback server of the open workspace, and what late callbacks are made of.

use std::sync::Arc;

use domain::{EventBus, WorkspaceStore};
use policy::ScopePolicy;
use proxy::oast_server::CallbackServer;
use tokio::runtime::Handle;

use super::Host;
use super::traffic::Traffic;

pub(super) fn open(
    store: &WorkspaceStore,
    bus: &EventBus,
    scope: Arc<tokio::sync::Mutex<ScopePolicy>>,
    traffic: Traffic,
    runtime: &Handle,
) -> CallbackServer {
    let egress = move || {
        let (scope, traffic) = (Arc::clone(&scope), traffic.clone());
        Box::pin(async move {
            // Not the operator's copy: the server is asked while nobody looks.
            let scope = scope.lock().await.clone();
            Ok((scope, traffic.controls().await?))
        }) as _
    };
    CallbackServer::open(store.clone(), bus.clone(), Arc::new(egress), runtime)
}

impl Host {
    /// Make the issues of callbacks that came while no Penta saw to them, and fetch what came
    /// since: once the panes hear of it.
    pub(crate) fn listen_for_callbacks(&self) {
        let (store, bus) = (self.store.clone(), self.bus.clone());
        self.runtime
            .spawn_blocking(move || proxy::active::settle_callbacks(&store, Some(&bus)));
        self.callback_server.listen();
    }
}
