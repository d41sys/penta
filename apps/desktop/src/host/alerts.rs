//! Alerts for new findings: what Settings shows of them, and their delivery while the app runs.

use std::sync::Arc;

use domain::{AlertChannelConfig, AlertDeliveryRecord, WorkspaceStore};
use policy::ScopePolicy;
use proxy::alerts::{self, AlertRetryPolicy, NewAlertChannel};

use super::Host;

/// The deliveries Settings shows.
const DELIVERIES_SHOWN: usize = 5;

/// What Settings shows.
pub(crate) struct AlertsView {
    pub channels: Vec<AlertChannelConfig>,
    pub deliveries: Vec<AlertDeliveryRecord>,
    /// The workspace came here without the channels it had.
    pub left_behind: bool,
    /// The file with the channels does not read, so nobody is told.
    pub damaged: bool,
    /// Nothing is sent, because the workspace's data is kept local.
    pub held: bool,
    /// The passive-only lock is on, which does not hold alerts back.
    pub passive_only: bool,
}

/// A change to the channels.
pub(crate) enum AlertChange {
    Add(NewAlertChannel),
    Switch(String, bool),
    Severity(String, &'static str),
    Remove(String),
    /// Stop asking for the channels a moved workspace had.
    Forget,
    /// Put a damaged channel file aside.
    Reset,
}

/// Send new findings to their channels for as long as the workspace is open. It looks at the
/// queue and not at the bus: another process may have recorded the finding, or added the
/// channel.
pub(super) async fn watch(store: WorkspaceStore, scope: Arc<tokio::sync::Mutex<ScopePolicy>>) {
    if let Err(err) = alerts::sync_alert_channels(&store) {
        eprintln!("penta-weft: alert channels: {err}");
    }
    // Said once while it lasts.
    let mut failing = false;
    loop {
        tokio::time::sleep(alerts::ALERT_POLL).await;
        let scope = scope.lock().await.clone();
        let retry = AlertRetryPolicy::default();
        match alerts::deliver_new_findings(&store, &scope, &retry).await {
            Ok(_) => failing = false,
            Err(err) => {
                if !failing {
                    eprintln!("penta-weft: alerts for new findings: {err}");
                }
                failing = true;
            }
        }
    }
}

fn view(store: &WorkspaceStore, scope: &ScopePolicy) -> Result<AlertsView, String> {
    let read = alerts::alert_channels(store);
    let damaged = read.is_err() && alerts::alert_channels_damaged(store);
    let channels = if damaged { Vec::new() } else { read? };
    Ok(AlertsView {
        deliveries: store
            .list_alert_deliveries(DELIVERIES_SHOWN)
            .map_err(|e| e.to_string())?,
        left_behind: !damaged && alerts::alert_channels_left_behind(store, &channels),
        damaged,
        held: store.local_only().on,
        passive_only: scope.passive_only_lock(),
        channels,
    })
}

impl Host {
    pub(crate) fn alerts(
        &self,
    ) -> impl Future<Output = Result<AlertsView, String>> + Send + 'static {
        let store = self.store.clone();
        let scope = self.scope_snapshot();
        async move {
            let scope = scope.await;
            tokio::task::spawn_blocking(move || view(&store, &scope))
                .await
                .map_err(|e| e.to_string())?
        }
    }

    pub(crate) fn change_alerts(
        &self,
        change: AlertChange,
    ) -> impl Future<Output = Result<AlertsView, String>> + Send + 'static {
        let store = self.store.clone();
        let scope = self.scope_snapshot();
        async move {
            let scope = scope.await;
            tokio::task::spawn_blocking(move || {
                match change {
                    AlertChange::Add(new) => alerts::add_alert_channel(&store, &scope, new)?,
                    AlertChange::Switch(id, on) => alerts::switch_alert_channel(&store, &id, on)?,
                    AlertChange::Severity(id, severity) => {
                        alerts::set_alert_severity(&store, &id, severity)?
                    }
                    AlertChange::Remove(id) => alerts::remove_alert_channel(&store, &id)?,
                    AlertChange::Forget => {
                        store.set_alerts_on(false).map_err(|e| e.to_string())?;
                        Vec::new()
                    }
                    AlertChange::Reset => {
                        alerts::reset_alert_channels(&store)?;
                        Vec::new()
                    }
                };
                view(&store, &scope)
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// Send the channel `id` a test message. What became of it, and what Settings then shows.
    pub(crate) fn test_alert(
        &self,
        id: String,
    ) -> impl Future<Output = Result<(AlertDeliveryRecord, AlertsView), String>> + Send + 'static
    {
        let store = self.store.clone();
        let scope = self.scope_snapshot();
        async move {
            let scope = scope.await;
            let sent = alerts::send_test_alert(&store, &scope, &id).await?;
            Ok((sent, view(&store, &scope)?))
        }
    }
}
