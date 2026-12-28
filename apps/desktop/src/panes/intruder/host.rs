//! Backend calls for the Intruder pane: runs `proxy::run_intruder_attack` through the
//! workspace `ScopePolicy` (`for_operator`) and `EgressPacer`, tracks `AttackControl` in
//! `host.intruder_controls`, and streams live `IntruderRow` updates to the UI thread.

use std::sync::Arc;

use proxy::{AttackContext, AttackControl, IntruderAttack, IntruderRunResult, run_intruder_attack};
use weft::Proxy;

use crate::App;
use crate::host::Host;

impl Host {
    /// Register an attack ID in `host.intruder_controls` and run `run_intruder_attack` under
    /// `host.scope.lock().await.for_operator()` and `host.pacer`.
    pub fn run_intruder(
        &self,
        attack_id: u64,
        attack: IntruderAttack,
        control: Arc<AttackControl>,
        ui: Option<Proxy<App>>,
    ) -> impl Future<Output = IntruderRunResult> + Send + 'static {
        let scope = Arc::clone(&self.scope);
        let pacer = Arc::clone(&self.pacer);
        let store = self.store.clone();
        let blobs = self.blobs.clone();
        let bus = self.bus.clone();
        let sessions = Arc::clone(&self.sessions);
        let controls = Arc::clone(&self.intruder_controls);
        {
            let mut guard = controls
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.insert(attack_id, Arc::clone(&control));
        }
        async move {
            let policy = scope.lock().await.for_operator();
            let pacer_snapshot = pacer.lock().await.clone();
            let ctx = AttackContext {
                policy: &policy,
                pacer: &pacer_snapshot,
                store: &store,
                blobs: Some(&blobs),
                bus: Some(&bus),
                sessions: Some(&sessions),
            };
            let result = run_intruder_attack(&attack, ctx, &control, |row| {
                if let Some(proxy) = &ui {
                    let row_owned = row.clone();
                    let is_paused = control.is_paused();
                    proxy.send(move |app: &mut App, _| {
                        crate::panes::intruder::results::on_stream_row(
                            app, attack_id, row_owned, is_paused,
                        );
                    });
                }
            })
            .await;
            {
                let mut guard = controls
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.remove(&attack_id);
            }
            result
        }
    }

    /// Mirror pause/resume/cancel on the `host.intruder_controls` registry entry.
    pub fn sync_intruder_control(&self, attack_id: u64, action: ControlAction) {
        let guard = self
            .intruder_controls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = guard.get(&attack_id) {
            match action {
                ControlAction::Pause => entry.pause(),
                ControlAction::Resume => entry.resume(),
                ControlAction::Cancel => entry.stop(),
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlAction {
    Pause,
    Resume,
    Cancel,
}
