//! The runs, kept per workspace: one bounded record in the workspace store, read and written
//! off the UI thread, each write numbered so a newer save is never replaced by an older one
//! that lands late (the pattern of `workflows/regression`).

use std::sync::{Arc, Mutex, PoisonError};

use penta_core::WorkspaceStore;
use penta_workflow::BenchRun;
use weft::kit::Tone;

use crate::App;
use crate::host::now_ms;
use crate::ui;

/// The runs kept; the oldest is dropped past this.
pub(super) const MAX_RUNS: usize = 30;
/// The most the record may weigh, written or read.
const MAX_RECORD_BYTES: usize = 8 * 1024 * 1024;
/// The conversation text one run keeps, all attempts together.
const MAX_TRANSCRIPT_BUDGET: usize = 512 * 1024;
const RUNS_KV: &str = "bench.runs";

/// Keeps the transcripts of `run` within [`MAX_TRANSCRIPT_BUDGET`], earliest attempts first.
pub(super) fn fit_transcripts(run: &mut BenchRun) {
    let mut left = MAX_TRANSCRIPT_BUDGET;
    for attempt in run.cases.iter_mut().flat_map(|c| c.attempts.iter_mut()) {
        if attempt.transcript.len() <= left {
            left -= attempt.transcript.len();
        } else {
            attempt.transcript = "[not kept: this run's conversations are over 512 KiB]".into();
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Saved {
    /// Each run apart, so one that cannot be read is dropped alone.
    runs: Vec<serde_json::Value>,
}

/// The record for `runs`, dropping the oldest until it fits.
pub(super) fn encode(runs: &[BenchRun]) -> Result<String, String> {
    let mut from = runs.len().saturating_sub(MAX_RUNS);
    loop {
        let values = runs[from..]
            .iter()
            .map(serde_json::to_value)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        let raw = serde_json::to_string(&Saved { runs: values }).map_err(|e| e.to_string())?;
        if raw.len() <= MAX_RECORD_BYTES || from + 1 >= runs.len() {
            return if raw.len() <= MAX_RECORD_BYTES {
                Ok(raw)
            } else {
                Err("The newest run is too large to keep.".to_string())
            };
        }
        from += 1;
    }
}

pub(super) struct Loaded {
    /// The newest [`MAX_RUNS`], oldest first, numbered from 1.
    pub runs: Vec<BenchRun>,
    /// Records that were not taken.
    pub dropped: usize,
}

/// The runs in `raw`. The store is not trusted: an oversized record is not parsed, a run that is
/// not shaped as a run is dropped alone, and runs are numbered afresh.
pub(super) fn decode(raw: &str) -> Loaded {
    if raw.len() > MAX_RECORD_BYTES {
        return Loaded {
            runs: Vec::new(),
            dropped: 1,
        };
    }
    let Ok(saved) = serde_json::from_str::<Saved>(raw) else {
        return Loaded {
            runs: Vec::new(),
            dropped: 1,
        };
    };
    let skipped = saved.runs.len().saturating_sub(MAX_RUNS);
    let mut dropped = skipped;
    let mut runs = Vec::new();
    for value in saved.runs.into_iter().skip(skipped) {
        match serde_json::from_value::<BenchRun>(value) {
            Ok(run) if run.is_sane() => runs.push(run),
            _ => dropped += 1,
        }
    }
    for (run, id) in runs.iter_mut().zip(1_u64..) {
        run.id = id;
    }
    Loaded { runs, dropped }
}

async fn read(store: WorkspaceStore) -> Result<Option<Loaded>, String> {
    tokio::task::spawn_blocking(move || {
        let raw = store.get_kv(RUNS_KV).map_err(|e| e.to_string())?;
        Ok(raw.map(|raw| decode(&raw)))
    })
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
            app.toast(Tone::Warning, format!("Earlier bench runs not read: {e}"));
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
            format!(
                "Dropped {} that could not be read.",
                ui::count_label(loaded.dropped, "saved bench run", "saved bench runs")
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
                app.toast(Tone::Danger, format!("Bench runs not saved: {e}"));
            }
        }),
        Err(e) => app.toast(Tone::Danger, format!("Bench runs not saved: {e}")),
    }
}
