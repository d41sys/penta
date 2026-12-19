//! Live performance and system monitoring: rolling 240-frame phase breakdown,
//! wake-reason accounting, process/subsystem counters, and Chrome Trace JSON recording.

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::store::WorkspaceStore;

/// Workspace KV key for persisted monitoring preferences.
pub const MONITOR_PREFS_KV: &str = "monitor_prefs_v1";
/// Number of recent frames retained in the rolling phase history.
pub const FRAME_HISTORY_CAPACITY: usize = 240;
/// Hard cap on events captured during one trace recording session.
pub const MAX_TRACE_EVENTS: usize = 50_000;
pub const SAMPLE_INTERVAL_RANGE_MS: (u16, u16) = (250, 5_000);

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum MonitorError {
    #[error("storage error: {0}")]
    Storage(String),
    #[error("serialization error: {0}")]
    Serialize(String),
}

/// Primary trigger that caused a frame to execute.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FrameWakeReason {
    Input,
    Animation,
    Tick,
    Wake,
    #[default]
    Other,
}

impl FrameWakeReason {
    pub fn label(self) -> &'static str {
        match self {
            FrameWakeReason::Input => "Input",
            FrameWakeReason::Animation => "Animation",
            FrameWakeReason::Tick => "Tick",
            FrameWakeReason::Wake => "Wake",
            FrameWakeReason::Other => "Other",
        }
    }
}

/// One rendered frame's phase timings (in milliseconds) and invalidation counts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct FramePhaseSample {
    pub frame_number: u64,
    pub timestamp_ms: i64,
    pub total_ms: f32,
    pub input_ms: f32,
    pub style_ms: f32,
    pub layout_ms: f32,
    pub paint_ms: f32,
    pub gpu_ms: f32,
    pub other_ms: f32,
    pub wake_reason: FrameWakeReason,
    pub restyled_nodes: u32,
    pub laid_out_nodes: u32,
}

/// Point-in-time process and workbench subsystem resource counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct SubsystemMetrics {
    pub rss_bytes: u64,
    pub cpu_pct: f32,
    pub dom_nodes: u32,
    pub animating_count: u32,
    pub active_ptys: u32,
    pub active_proxy_conns: u32,
    pub active_agent_runs: u32,
    pub sqlite_wal_bytes: u64,
}

/// Aggregated statistics across the rolling 240-frame window.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PerfSummary {
    pub frame_count: usize,
    pub current_fps: f32,
    pub avg_frame_ms: f32,
    pub p95_frame_ms: f32,
    pub worst_frame_ms: f32,
    pub over_budget_16ms: usize,
    pub over_budget_33ms: usize,
    pub avg_input_ms: f32,
    pub avg_style_ms: f32,
    pub avg_layout_ms: f32,
    pub avg_paint_ms: f32,
    pub avg_gpu_ms: f32,
    pub total_restyled: u64,
    pub total_laid_out: u64,
    pub wake_input: usize,
    pub wake_animation: usize,
    pub wake_tick: usize,
    pub wake_wake: usize,
    pub wake_other: usize,
}

/// Frame budget target preset for highlighting slow frames.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FrameBudgetPreset {
    Ms8,
    #[default]
    Ms16,
    Ms33,
}

impl FrameBudgetPreset {
    pub const ALL: [FrameBudgetPreset; 3] = [
        FrameBudgetPreset::Ms8,
        FrameBudgetPreset::Ms16,
        FrameBudgetPreset::Ms33,
    ];

    pub fn label(self) -> &'static str {
        match self {
            FrameBudgetPreset::Ms8 => "120 Hz (8 ms)",
            FrameBudgetPreset::Ms16 => "60 Hz (16 ms)",
            FrameBudgetPreset::Ms33 => "30 Hz (33 ms)",
        }
    }

    pub fn ms(self) -> f32 {
        match self {
            FrameBudgetPreset::Ms8 => 8.33,
            FrameBudgetPreset::Ms16 => 16.67,
            FrameBudgetPreset::Ms33 => 33.33,
        }
    }
}

/// Persisted monitoring preferences stored under [`MONITOR_PREFS_KV`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MonitorPrefs {
    pub enabled: bool,
    pub background_profiling: bool,
    pub show_hud_overlay: bool,
    pub frame_budget: FrameBudgetPreset,
    pub sample_interval_ms: u16,
}

impl Default for MonitorPrefs {
    fn default() -> MonitorPrefs {
        MonitorPrefs {
            enabled: true,
            background_profiling: false,
            show_hud_overlay: false,
            frame_budget: FrameBudgetPreset::Ms16,
            sample_interval_ms: 1_000,
        }
    }
}

impl MonitorPrefs {
    pub fn normalized(mut self) -> MonitorPrefs {
        self.sample_interval_ms = self
            .sample_interval_ms
            .clamp(SAMPLE_INTERVAL_RANGE_MS.0, SAMPLE_INTERVAL_RANGE_MS.1);
        self
    }

    pub fn load(store: &WorkspaceStore) -> Result<MonitorPrefs, MonitorError> {
        match store
            .get_kv(MONITOR_PREFS_KV)
            .map_err(|e| MonitorError::Storage(e.to_string()))?
        {
            Some(raw) => serde_json::from_str::<MonitorPrefs>(&raw)
                .map(MonitorPrefs::normalized)
                .map_err(|e| MonitorError::Storage(format!("corrupt monitor prefs: {e}"))),
            None => Ok(MonitorPrefs::default()),
        }
    }

    pub fn save(&self, store: &WorkspaceStore, now_ms: i64) -> Result<(), MonitorError> {
        let norm = self.clone().normalized();
        let raw = serde_json::to_string(&norm).map_err(|e| MonitorError::Storage(e.to_string()))?;
        store
            .set_kv(MONITOR_PREFS_KV, &raw, now_ms)
            .map_err(|e| MonitorError::Storage(e.to_string()))
    }
}

/// One event in standard Chrome Trace Event Format (`ph: "X"` complete event).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ChromeTraceEvent {
    pub name: String,
    pub cat: String,
    pub ph: &'static str,
    pub ts: u64,
    pub dur: u64,
    pub pid: u32,
    pub tid: u32,
}

/// Bounded Chrome Trace Event Format recorder.
#[derive(Clone, Debug, Default)]
pub struct TraceRecorder {
    recording: bool,
    events: Vec<ChromeTraceEvent>,
    truncated: bool,
}

impl TraceRecorder {
    pub fn start(&mut self) {
        self.events.clear();
        self.truncated = false;
        self.recording = true;
    }

    pub fn stop(&mut self) {
        self.recording = false;
    }

    pub fn is_recording(&self) -> bool {
        self.recording
    }

    pub fn event_count(&self) -> usize {
        self.events.len()
    }

    pub fn truncated(&self) -> bool {
        self.truncated
    }

    pub fn record_frame(&mut self, sample: &FramePhaseSample) {
        if !self.recording {
            return;
        }
        let base_us = (sample.timestamp_ms.max(0) as u64).saturating_mul(1_000);
        let phases = [
            ("frame.input", sample.input_ms),
            ("frame.style", sample.style_ms),
            ("frame.layout", sample.layout_ms),
            ("frame.paint", sample.paint_ms),
            ("frame.gpu", sample.gpu_ms),
            ("frame.other", sample.other_ms),
        ];
        let mut cursor = base_us;
        for (name, ms) in phases {
            if self.events.len() >= MAX_TRACE_EVENTS {
                self.truncated = true;
                return;
            }
            let dur_us = (ms.max(0.0) * 1_000.0) as u64;
            if dur_us == 0 {
                continue;
            }
            self.events.push(ChromeTraceEvent {
                name: name.to_string(),
                cat: "penta.render".to_string(),
                ph: "X",
                ts: cursor,
                dur: dur_us,
                pid: 1,
                tid: 1,
            });
            cursor = cursor.saturating_add(dur_us);
        }
    }

    /// Export recorded events as standard Chrome Trace JSON (`{"traceEvents":[...]}`).
    pub fn export_chrome_trace_json(&self) -> Result<String, MonitorError> {
        let payload = serde_json::json!({
            "displayTimeUnit": "ms",
            "truncated": self.truncated,
            "traceEvents": self.events,
        });
        serde_json::to_string_pretty(&payload).map_err(|e| MonitorError::Serialize(e.to_string()))
    }
}

/// Rolling 240-frame performance monitor + subsystem telemetry + trace recorder.
#[derive(Clone, Debug)]
pub struct PerformanceMonitor {
    frames: VecDeque<FramePhaseSample>,
    pub metrics: SubsystemMetrics,
    pub trace: TraceRecorder,
}

impl Default for PerformanceMonitor {
    fn default() -> PerformanceMonitor {
        PerformanceMonitor {
            frames: VecDeque::with_capacity(FRAME_HISTORY_CAPACITY),
            metrics: SubsystemMetrics::default(),
            trace: TraceRecorder::default(),
        }
    }
}

impl PerformanceMonitor {
    pub fn push_frame(&mut self, sample: FramePhaseSample) {
        if self.frames.len() >= FRAME_HISTORY_CAPACITY {
            let _ = self.frames.pop_front();
        }
        self.trace.record_frame(&sample);
        self.frames.push_back(sample);
    }

    pub fn clear(&mut self) {
        self.frames.clear();
    }

    pub fn frames(&self) -> &VecDeque<FramePhaseSample> {
        &self.frames
    }

    pub fn summary(&self) -> PerfSummary {
        let n = self.frames.len();
        if n == 0 {
            return PerfSummary::default();
        }
        let mut totals: Vec<f32> = Vec::with_capacity(n);
        let mut sum_total = 0.0f32;
        let mut sum_input = 0.0f32;
        let mut sum_style = 0.0f32;
        let mut sum_layout = 0.0f32;
        let mut sum_paint = 0.0f32;
        let mut sum_gpu = 0.0f32;
        let mut over_16 = 0usize;
        let mut over_33 = 0usize;
        let mut restyled = 0u64;
        let mut laid_out = 0u64;
        let mut wake = [0usize; 5];

        for f in &self.frames {
            let t = f.total_ms.max(0.0);
            totals.push(t);
            sum_total += t;
            sum_input += f.input_ms.max(0.0);
            sum_style += f.style_ms.max(0.0);
            sum_layout += f.layout_ms.max(0.0);
            sum_paint += f.paint_ms.max(0.0);
            sum_gpu += f.gpu_ms.max(0.0);
            if t > 16.67 {
                over_16 += 1;
            }
            if t > 33.33 {
                over_33 += 1;
            }
            restyled = restyled.saturating_add(u64::from(f.restyled_nodes));
            laid_out = laid_out.saturating_add(u64::from(f.laid_out_nodes));
            match f.wake_reason {
                FrameWakeReason::Input => wake[0] += 1,
                FrameWakeReason::Animation => wake[1] += 1,
                FrameWakeReason::Tick => wake[2] += 1,
                FrameWakeReason::Wake => wake[3] += 1,
                FrameWakeReason::Other => wake[4] += 1,
            }
        }
        totals.sort_by(|a, b| a.total_cmp(b));
        let avg = sum_total / n as f32;
        let p95_idx = ((n as f32 * 0.95).ceil() as usize)
            .saturating_sub(1)
            .min(n - 1);
        let worst = totals.last().copied().unwrap_or(0.0);
        let fps = if avg > 0.001 { 1000.0 / avg } else { 0.0 };

        PerfSummary {
            frame_count: n,
            current_fps: fps,
            avg_frame_ms: avg,
            p95_frame_ms: totals[p95_idx],
            worst_frame_ms: worst,
            over_budget_16ms: over_16,
            over_budget_33ms: over_33,
            avg_input_ms: sum_input / n as f32,
            avg_style_ms: sum_style / n as f32,
            avg_layout_ms: sum_layout / n as f32,
            avg_paint_ms: sum_paint / n as f32,
            avg_gpu_ms: sum_gpu / n as f32,
            total_restyled: restyled,
            total_laid_out: laid_out,
            wake_input: wake[0],
            wake_animation: wake[1],
            wake_tick: wake[2],
            wake_wake: wake[3],
            wake_other: wake[4],
        }
    }

    pub fn slowest_frames(&self, limit: usize) -> Vec<FramePhaseSample> {
        let mut copy: Vec<FramePhaseSample> = self.frames.iter().copied().collect();
        copy.sort_by(|a, b| b.total_ms.total_cmp(&a.total_ms));
        copy.truncate(limit);
        copy
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn ring_caps_at_240_frames_and_computes_summary_and_trace() {
        let mut mon = PerformanceMonitor::default();
        mon.trace.start();
        for i in 0..300u64 {
            let total = if i == 299 { 42.0 } else { 8.0 };
            mon.push_frame(FramePhaseSample {
                frame_number: i + 1,
                timestamp_ms: (i * 16) as i64,
                total_ms: total,
                input_ms: 1.0,
                style_ms: 1.5,
                layout_ms: 2.0,
                paint_ms: 2.0,
                gpu_ms: total - 6.5,
                other_ms: 0.0,
                wake_reason: if i % 2 == 0 {
                    FrameWakeReason::Input
                } else {
                    FrameWakeReason::Animation
                },
                restyled_nodes: 3,
                laid_out_nodes: 2,
            });
        }
        mon.trace.stop();

        assert_eq!(mon.frames().len(), FRAME_HISTORY_CAPACITY);
        let summary = mon.summary();
        assert_eq!(summary.frame_count, 240);
        assert_eq!(summary.over_budget_33ms, 1);
        assert!((summary.worst_frame_ms - 42.0).abs() < 0.01);
        let slowest = mon.slowest_frames(3);
        assert_eq!(slowest[0].frame_number, 300);

        let json = mon.trace.export_chrome_trace_json().unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert!(parsed["traceEvents"].as_array().unwrap().len() >= 1000);
    }
}
