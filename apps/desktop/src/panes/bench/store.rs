//! The runs, kept per workspace: one bounded record in the workspace store, read and written
//! off the UI thread, each write numbered so a newer save is never replaced by an older one
//! that lands late (the pattern of `workflows/regression`).

use std::sync::{Arc, Mutex, PoisonError};

use domain::WorkspaceStore;
use weft::kit::Tone;
use workflow::{BenchRun, Loaded, RUNS_KV, encode, load_runs};

use crate::App;
use crate::host::now_ms;

async fn read(store: WorkspaceStore) -> Result<Option<Loaded>, String> {
    tokio::task::spawn_blocking(move || load_runs(&store))
        .await
        .map_err(|e| e.to_string())?
}

/// Writes `raw` as write number `seq`; a write older than one already stored is dropped.
async fn write(
    store: WorkspaceStore,
    raw: String,
    seq: u64,
    gate: Arc<Mutex<u64>>,
) -> Result<bool, String> {
    tokio::task::spawn_blocking(move || {
        let mut last = gate.lock().unwrap_or_else(PoisonError::into_inner);
        if *last >= seq {
            return Ok(false);
        }
        store
            .set_kv(RUNS_KV, &raw, now_ms())
            .map_err(|e| e.to_string())?;
        *last = seq;
        Ok(true)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// What the pane keeps of the saving: the number of the last write started and the newest one
/// stored.
#[derive(Default)]
pub(super) struct Saving {
    seq: u64,
    gate: Arc<Mutex<u64>>,
}

impl Saving {
    /// Books a write of `runs`, numbered after the last one started.
    pub(super) fn next_write(
        &mut self,
        store: &WorkspaceStore,
        runs: &[BenchRun],
    ) -> Result<impl Future<Output = Result<bool, String>> + Send + 'static, String> {
        let raw = encode(runs)?;
        self.seq += 1;
        Ok(write(store.clone(), raw, self.seq, Arc::clone(&self.gate)))
    }
}

/// Reads the saved runs once, when the pane opens.
pub(super) fn load(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    if app.ui.is_none() {
        return;
    }
    app.bench.loading = true;
    app.spawn(read(host.store.clone()), |app, _, result| {
        loaded(app, result)
    });
}

fn loaded(app: &mut App, result: Result<Option<Loaded>, String>) {
    app.bench.loading = false;
    let loaded = match result {
        Ok(Some(loaded)) => loaded,
        Ok(None) => return,
        Err(e) => {
            app.toast(
                Tone::Warning,
                app.format("bench.store.not_read", &[("error", &e)]),
            );
            return;
        }
    };
    let st = &mut app.bench;
    // A run finished while the record was being read stays after the saved ones.
    let fresh = std::mem::take(&mut st.runs);
    st.runs = loaded.runs;
    for mut run in fresh {
        run.id = st.runs.len() as u64 + 1;
        st.runs.push(run);
    }
    st.next_id = st.runs.len() as u64;
    if let Some(id) = st.runs.last().map(|r| r.id) {
        st.choose_run(id);
    }
    if loaded.dropped > 0 {
        app.toast(
            Tone::Warning,
            app.plural(
                "bench.store.dropped",
                loaded.dropped as f64,
                &[("count", &loaded.dropped)],
            ),
        );
    }
}

/// Writes the runs, off the UI thread, ordered with the writes before it.
pub(super) fn save(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let st = &mut app.bench;
    match st.saving.next_write(&host.store, &st.runs) {
        Ok(write) => app.spawn(write, |app, _, result| {
            if let Err(e) = result {
                app.toast(
                    Tone::Danger,
                    app.format("bench.store.not_saved", &[("error", &e)]),
                );
            }
        }),
        Err(e) => app.toast(
            Tone::Danger,
            app.format("bench.store.not_saved", &[("error", &e)]),
        ),
    }
}
