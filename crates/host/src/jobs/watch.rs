//! Watches: a job submitted on a schedule whose result is compared with the last one.

use std::sync::Arc;

use domain::WatchRow;
use protocol::{BaselineWire, HostEvent, JobSpecWire, WatchSpecWire};
use serde_json::json;

use super::schedule::Schedule;
use super::{JobManager, now_ms};
use crate::runtime::WorkspaceRuntime;

const ROLLING_LABEL: &str = "rolling";

impl JobManager {
    /// Submit the job of every watch that is due. The next run is counted from `now`, so a
    /// daemon that was down for many periods runs a watch once, not once per missed period; a
    /// watch whose last run is still going skips this tick.
    pub fn scheduler_tick(self: &Arc<Self>, now: i64) {
        for rt in self.runtimes() {
            let Ok(watches) = rt.store.list_watches() else {
                continue;
            };
            for watch in watches {
                if watch.enabled && watch.next_run_ms <= now {
                    self.fire_watch(&rt, watch, now);
                }
            }
        }
    }

    fn fire_watch(self: &Arc<Self>, rt: &Arc<WorkspaceRuntime>, mut watch: WatchRow, now: i64) {
        let Ok(spec) = serde_json::from_str::<WatchSpecWire>(&watch.spec_json) else {
            return;
        };
        let Ok(schedule) = Schedule::from_wire(&spec.schedule) else {
            return;
        };
        watch.next_run_ms = schedule.next_after(now, &watch.id);
        let active = watch.active_job_id.as_deref().and_then(|id| {
            rt.store
                .get_job(id)
                .ok()
                .flatten()
                .filter(|j| !j.state.is_terminal())
        });
        if active.is_none() {
            watch.active_job_id = None;
            match self.insert_job(spec.job.clone(), Some(&watch.id)) {
                Ok((_, row)) => {
                    watch.active_job_id = Some(row.id);
                    watch.last_run_ms = Some(now);
                    self.wake.notify_one();
                }
                Err(e) => self.publish(HostEvent::Notice {
                    message: format!("watch {} could not start its job: {e}", watch.id),
                }),
            }
        }
        let _ = rt.store.upsert_watch(&watch);
    }

    /// A watch's job ended: free the watch and, when the job finished, compare what the
    /// workspace now holds with the baseline. The first run only sets the baseline.
    pub(crate) fn complete_watch_run(
        &self,
        rt: &WorkspaceRuntime,
        spec: &JobSpecWire,
        job_id: &str,
        finished: bool,
    ) {
        let Some(watch_id) = spec.watch_id.as_deref() else {
            return;
        };
        let Ok(watches) = rt.store.list_watches() else {
            return;
        };
        let Some(mut watch) = watches.into_iter().find(|w| w.id == watch_id) else {
            return;
        };
        if watch.active_job_id.as_deref() == Some(job_id) {
            watch.active_job_id = None;
            let _ = rt.store.upsert_watch(&watch);
        }
        if !finished {
            return;
        }
        let Ok(wspec) = serde_json::from_str::<WatchSpecWire>(&watch.spec_json) else {
            return;
        };
        let label = match &wspec.baseline {
            BaselineWire::Rolling => ROLLING_LABEL.to_string(),
            BaselineWire::Pinned { label } => label.clone(),
        };
        let now = now_ms();
        let Ok(current) = workflow::snapshot_from_store(
            &rt.store,
            &format!("{watch_id}@{now}"),
            u64::try_from(now).unwrap_or(0),
        ) else {
            return;
        };
        let Ok(raw) = serde_json::to_string(&current) else {
            return;
        };
        let baseline = rt
            .store
            .load_watch_baseline(watch_id, &label)
            .ok()
            .flatten()
            .and_then(|raw| serde_json::from_str::<workflow::ReconSnapshot>(&raw).ok());
        let Some(baseline) = baseline else {
            let _ = rt.store.save_watch_baseline(watch_id, &label, now, &raw);
            self.log_event(
                rt,
                job_id,
                "baseline_set",
                &json!({ "watch": watch_id, "label": label, "hosts": current.hosts.len() }),
            );
            return;
        };
        let report = workflow::compute_recon_delta(&baseline, &current, Some(&rt.bus));
        self.log_event(
            rt,
            job_id,
            "baseline_delta",
            &json!({ "watch": watch_id, "signals": report.total_signals(), "report": report }),
        );
        if report.total_signals() > 0 {
            self.publish(HostEvent::Notice {
                message: format!(
                    "watch {watch_id}: {} change(s) since the last run",
                    report.total_signals()
                ),
            });
        }
        // A pinned baseline stays; a rolling one moves on.
        if matches!(wspec.baseline, BaselineWire::Rolling) {
            let _ = rt.store.save_watch_baseline(watch_id, &label, now, &raw);
        }
    }
}
