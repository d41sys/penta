//! The runs of a workspace, kept as one bounded record in the workspace store (`bench.runs`).
//! The desktop and the CLI read and write the same record.

use domain::WorkspaceStore;
use serde::{Deserialize, Serialize};

use super::BenchRun;

/// The runs kept; the oldest is dropped past this.
pub const MAX_RUNS: usize = 30;
/// The most the record may weigh, written or read.
const MAX_RECORD_BYTES: usize = 8 * 1024 * 1024;
/// The conversation text one run keeps, all attempts together.
const MAX_TRANSCRIPT_BUDGET: usize = 512 * 1024;
pub const RUNS_KV: &str = "bench.runs";

/// Keeps the transcripts of `run` within [`MAX_TRANSCRIPT_BUDGET`], earliest attempts first.
pub fn fit_transcripts(run: &mut BenchRun) {
    let mut left = MAX_TRANSCRIPT_BUDGET;
    for attempt in run.cases.iter_mut().flat_map(|c| c.attempts.iter_mut()) {
        if attempt.transcript.len() <= left {
            left -= attempt.transcript.len();
        } else {
            attempt.transcript = "[not kept: this run's conversations are over 512 KiB]".into();
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Saved {
    /// Each run apart, so one that cannot be read is dropped alone.
    runs: Vec<serde_json::Value>,
}

/// The record for `runs`, dropping the oldest until it fits.
pub fn encode(runs: &[BenchRun]) -> Result<String, String> {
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

#[derive(Debug)]
pub struct Loaded {
    /// The newest [`MAX_RUNS`], oldest first, numbered from 1.
    pub runs: Vec<BenchRun>,
    /// Records that were not taken.
    pub dropped: usize,
}

/// The runs in `raw`. The store is not trusted: an oversized record is not parsed, a run that is
/// not shaped as a run is dropped alone, and runs are numbered afresh.
pub fn decode(raw: &str) -> Loaded {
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

/// The saved runs of the workspace, or `None` when none were saved.
///
/// # Errors
/// The store could not be read.
pub fn load_runs(store: &WorkspaceStore) -> Result<Option<Loaded>, String> {
    let raw = store.get_kv(RUNS_KV).map_err(|e| e.to_string())?;
    Ok(raw.map(|raw| decode(&raw)))
}

/// Writes `runs` (the newest [`MAX_RUNS`]) at time `now_ms`.
///
/// # Errors
/// The record is too large, or the store could not be written.
pub fn save_runs(store: &WorkspaceStore, runs: &[BenchRun], now_ms: i64) -> Result<(), String> {
    let raw = encode(runs)?;
    store
        .set_kv(RUNS_KV, &raw, now_ms)
        .map_err(|e| e.to_string())
}
