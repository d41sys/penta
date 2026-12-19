//! The dispatcher: claims queued jobs within the concurrency caps, renews nothing itself (each
//! runner keeps its own lease) and queues the jobs of dead runners again.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use tokio::sync::watch;

use super::{APPROVAL_RETENTION, Intent, JobManager, lock, now_ms};

/// How often leases, approval expiry and schedules are looked at.
const MAINTENANCE_EVERY_MS: i64 = 5_000;
const SCHEDULER_EVERY_MS: i64 = 15_000;
/// Longest the dispatcher sleeps when nothing wakes it.
const IDLE_POLL: Duration = Duration::from_secs(1);

impl JobManager {
    /// Claim and start every queued job the caps allow. Returns how many started.
    pub async fn dispatch_once(self: &Arc<Self>, now: i64) -> usize {
        let lease_ms = i64::try_from(self.cfg.lease.as_millis()).unwrap_or(i64::MAX);
        let mut started = 0;
        loop {
            let mut progressed = false;
            for rt in self.runtimes() {
                let (total, in_workspace) = {
                    let running = lock(&self.running);
                    (
                        running.len(),
                        running.values().filter(|r| r.workspace == rt.dir).count(),
                    )
                };
                if total >= self.cfg.max_concurrent || in_workspace >= self.cfg.per_workspace {
                    continue;
                }
                match rt
                    .store
                    .claim_next_job(now, &self.cfg.owner, now.saturating_add(lease_ms))
                {
                    Ok(Some(job)) => {
                        self.start(Arc::clone(&rt), job);
                        started += 1;
                        progressed = true;
                    }
                    Ok(None) | Err(_) => {}
                }
            }
            if !progressed {
                return started;
            }
        }
    }

    /// Queue the jobs of dead runners again, expire unanswered approvals and prune old ones.
    pub fn maintain(self: &Arc<Self>, now: i64) {
        for rt in self.runtimes() {
            if let Ok(ids) = rt.store.reclaim_stale_jobs(now) {
                for id in ids {
                    self.log_event(
                        &rt,
                        &id,
                        "reclaimed",
                        &serde_json::json!({ "reason": "the runner's lease ran out" }),
                    );
                    if let Ok(Some(row)) = rt.store.get_job(&id) {
                        self.publish_job(&rt, &row);
                    }
                }
            }
            let _ = rt.inbox.sweep_expired(now);
            let _ = rt.inbox.prune(APPROVAL_RETENTION);
        }
    }

    /// Run until `shutdown` turns true: dispatch, maintain, schedule.
    pub async fn run_dispatcher(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        let mut last_maintenance = i64::MIN;
        let mut last_scheduler = i64::MIN;
        loop {
            let now = now_ms();
            if now.saturating_sub(last_maintenance) >= MAINTENANCE_EVERY_MS {
                self.maintain(now);
                last_maintenance = now;
            }
            if now.saturating_sub(last_scheduler) >= SCHEDULER_EVERY_MS {
                self.scheduler_tick(now);
                last_scheduler = now;
            }
            self.dispatch_once(now).await;
            tokio::select! {
                () = self.wake.notified() => {}
                () = tokio::time::sleep(IDLE_POLL) => {}
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        return;
                    }
                }
            }
        }
    }

    /// Stop every running job at its next safe point and queue it again, so the next daemon
    /// continues it. Waits up to `grace` for the runners to write their checkpoints.
    pub async fn shutdown(self: &Arc<Self>, grace: Duration) {
        for run in lock(&self.running).values() {
            *lock(&run.intent) = Intent::Requeue;
            run.cancel.store(true, Ordering::SeqCst);
        }
        let deadline = tokio::time::Instant::now() + grace;
        while !lock(&self.running).is_empty() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}
