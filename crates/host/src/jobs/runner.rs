//! Running one job: the autonomous loop with a shared budget, a call ledger, the approval
//! inbox and a heartbeat on the job's lease.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use agent::{
    AgentRunEvent, AutonomousConfig, AutonomousContext, AutonomousRunOptions, CredentialVault,
    JobBudget, OnLimit, StopReason, StoreLedger, SystemClock, ToolCall, decide_tool_call,
};
use domain::{JobRow, JobState};
use policy::PolicyDecision;
use protocol::{HostEvent, JobSpecWire};
use serde_json::{Value, json};

use super::approver::{JobApprover, parse_mode};
use super::swarm_job;
use super::{
    Intent, JobManager, LiveFrame, RunningJob, lock, now_ms, parse_limits, parse_spec,
    spent_to_wire,
};
use crate::runtime::{WorkspaceRuntime, scope_hash, unapplied_routing};

/// Turns a job may take when its spec does not say.
const DEFAULT_MAX_TURNS: usize = 200;
/// Share of a job's limits a worker keeps for itself; the rest is left for its parent's report.
pub(super) const WORKER_SHARE: f64 = 0.9;
/// Largest event payload kept in the log.
const MAX_EVENT_PAYLOAD_BYTES: usize = 256 * 1024;
const EVENT_PREVIEW_BYTES: usize = 8 * 1024;

struct RunGuard {
    manager: Arc<JobManager>,
    job_id: String,
    run: Arc<RunningJob>,
}

impl Drop for RunGuard {
    fn drop(&mut self) {
        // Only this run's own entry: a newer run of the same job may have taken the slot.
        let mut running = lock(&self.manager.running);
        if running
            .get(&self.job_id)
            .is_some_and(|entry| Arc::ptr_eq(entry, &self.run))
        {
            running.remove(&self.job_id);
        }
        drop(running);
        self.manager.wake.notify_one();
    }
}

fn clip_payload(payload: Value) -> Value {
    let text = payload.to_string();
    if text.len() <= MAX_EVENT_PAYLOAD_BYTES {
        return payload;
    }
    let mut end = EVENT_PREVIEW_BYTES;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    json!({ "truncated": true, "bytes": text.len(), "preview": &text[..end] })
}

fn event_kind(event: &AgentRunEvent) -> &'static str {
    match event {
        AgentRunEvent::Assistant { .. } => "assistant",
        AgentRunEvent::ToolCall { .. } => "tool_call",
        AgentRunEvent::ToolResult { .. } => "tool_result",
        AgentRunEvent::Compacted(_) => "compacted",
        AgentRunEvent::Tainted { .. } => "tainted",
        AgentRunEvent::Notice { .. } => "notice",
        AgentRunEvent::ModelRefused { .. } => "model_refused",
        AgentRunEvent::ToolDeferred { .. } => "tool_deferred",
        AgentRunEvent::ApprovalResolved { .. } => "approval_resolved",
        AgentRunEvent::WaitingApproval { .. } => "waiting_approval",
    }
}

fn stop_reason_text(reason: StopReason) -> String {
    match reason {
        StopReason::Answered => "answered".into(),
        StopReason::GoalAchieved => "goal_achieved".into(),
        StopReason::GoalImpossible => "goal_impossible".into(),
        StopReason::TurnLimit => "turn_limit".into(),
        StopReason::Cancelled => "cancelled".into(),
        StopReason::CutOff => "cut_off".into(),
        StopReason::BudgetStopped => "budget_stopped".into(),
        StopReason::VerdictSubmitted => "verdict_submitted".into(),
        StopReason::BudgetPaused(k) => format!("budget_paused:{}", k.as_str()),
        StopReason::BudgetExhausted(k) => format!("budget_exhausted:{}", k.as_str()),
    }
}

impl JobManager {
    /// Register `job` as running here and start its runner.
    pub(crate) fn start(self: &Arc<Self>, rt: Arc<WorkspaceRuntime>, job: JobRow) {
        let spec = match parse_spec(&job) {
            Ok(spec) => spec,
            Err(e) => {
                self.settle(&rt, &job.id, JobState::Failed, None, Some(&e.to_string()));
                return;
            }
        };
        let limits = parse_limits(&job);
        let spent = serde_json::from_str(&job.spent_json).unwrap_or_default();
        let parent = spec
            .parent_id
            .as_ref()
            .and_then(|p| lock(&self.running).get(p).cloned());
        let budget = match parent {
            Some(parent) => parent.budget.child(WORKER_SHARE),
            None => JobBudget::new(
                limits,
                agent::Spent {
                    active_ms: u64::try_from(job.active_ms)
                        .unwrap_or(0)
                        .max(spent_active(&job)),
                    ..spent
                },
                spec.price.map(|p| agent::Price {
                    input_per_million: p.input_per_million,
                    output_per_million: p.output_per_million,
                }),
                OnLimit::Pause,
                Arc::new(SystemClock::new()),
            ),
        };
        let run = Arc::new(RunningJob {
            workspace: rt.dir.clone(),
            cancel: Arc::new(AtomicBool::new(false)),
            lease_lost: Arc::new(AtomicBool::new(false)),
            intent: std::sync::Mutex::new(Intent::None),
            budget,
        });
        lock(&self.running).insert(job.id.clone(), Arc::clone(&run));
        let manager = Arc::clone(self);
        tokio::spawn(async move {
            let _guard = RunGuard {
                manager: Arc::clone(&manager),
                job_id: job.id.clone(),
                run: Arc::clone(&run),
            };
            manager.run_job(&rt, &job, &spec, &run).await;
        });
    }

    async fn run_job(
        self: &Arc<Self>,
        rt: &Arc<WorkspaceRuntime>,
        job: &JobRow,
        spec: &JobSpecWire,
        run: &Arc<RunningJob>,
    ) {
        let id = job.id.as_str();
        self.log_event(
            rt,
            id,
            "started",
            &json!({ "attempt": job.attempt, "owner": self.cfg.owner }),
        );
        self.publish_job(rt, job);

        if spec.swarm && spec.mode != "act" {
            self.settle(
                rt,
                id,
                JobState::Failed,
                None,
                Some("a swarm job runs in act mode"),
            );
            return;
        }
        let scope = rt.scope();
        let engagement = rt.engagement();
        if scope_hash(&scope, engagement.as_deref()) != job.scope_hash {
            self.settle(
                rt,
                id,
                JobState::Paused,
                Some("scope_changed"),
                Some("scope_changed"),
            );
            return;
        }
        if spec.mode == "act" {
            match unapplied_routing(&rt.store) {
                Ok(found) if found.is_empty() => {}
                Ok(found) => {
                    let why = format!(
                        "saved {} cannot be applied by a background job; the run would go around it",
                        found.join(" and ")
                    );
                    self.settle(rt, id, JobState::Failed, None, Some(&why));
                    return;
                }
                Err(e) => {
                    self.settle(rt, id, JobState::Failed, None, Some(&e));
                    return;
                }
            }
        }
        let backend = match self.backend_for(rt, spec) {
            Ok(b) => b,
            Err(e) => {
                self.settle(rt, id, JobState::Failed, None, Some(&e));
                return;
            }
        };
        let resume = match StoreLedger::resume_state(&rt.store, id) {
            Ok(r) => r,
            Err(e) => {
                self.settle(rt, id, JobState::Failed, None, Some(&e.to_string()));
                return;
            }
        };

        let mut config = AutonomousConfig::new(format!("job-{id}")).with_workspace_dir(&rt.dir);
        config.noise_profile = rt.noise_profile();
        config.max_turns = spec.max_turns.map_or(DEFAULT_MAX_TURNS, |t| {
            usize::try_from(t).unwrap_or(DEFAULT_MAX_TURNS)
        });
        // The budget decides when the run ends; the loop's own token limit stays out of the way.
        config.max_total_tokens = u64::MAX / 4;

        let tx = self.channel(id);
        let waiting = Arc::new(AtomicBool::new(false));
        let flip: swarm_job::WaitingFlip = {
            let manager = Arc::clone(self);
            let rt = Arc::clone(rt);
            let job_id = id.to_string();
            Arc::new(move |now_waiting: bool| {
                if now_waiting {
                    waiting.store(true, Ordering::SeqCst);
                    let _ = rt.store.set_job_state(
                        &job_id,
                        JobState::WaitingApproval,
                        None,
                        None,
                        now_ms(),
                    );
                } else if waiting.swap(false, Ordering::SeqCst) {
                    let _ =
                        rt.store
                            .set_job_state(&job_id, JobState::Running, None, None, now_ms());
                } else {
                    return;
                }
                if let Ok(Some(row)) = rt.store.get_job(&job_id) {
                    manager.publish_job(&rt, &row);
                }
            })
        };
        let log: swarm_job::AgentLog = {
            let manager = Arc::clone(self);
            let rt = Arc::clone(rt);
            let job_id = id.to_string();
            Arc::new(
                move |event: &AgentRunEvent, agent: Option<agent::AgentId>| {
                    let mut payload = serde_json::to_value(event).unwrap_or(Value::Null);
                    if let (Some(agent), Some(map)) = (agent, payload.as_object_mut()) {
                        map.insert("agent".into(), json!(agent.to_string()));
                    }
                    manager.log_event(&rt, &job_id, event_kind(event), &clip_payload(payload));
                },
            )
        };
        let on_event = {
            let (flip, log) = (Arc::clone(&flip), Arc::clone(&log));
            Arc::new(move |event: AgentRunEvent| {
                flip(matches!(event, AgentRunEvent::WaitingApproval { .. }));
                log(&event, None);
            })
        };
        // The same native engines and plugin actions a CLI agent run offers.
        let tools: Arc<dyn plugins::ToolHost> = Arc::new(
            workflow::tools::workspace_tools(&rt.dir)
                .unwrap_or_else(|_| workflow::tools::native_tools()),
        );
        let stream_tx = tx.clone();
        let rules_store = rt.store.clone();
        let options = AutonomousRunOptions {
            workspace_dir: Some(rt.dir.clone()),
            pacer: Some(Arc::clone(&rt.pacer)),
            stream_callback: Some(Arc::new(move |chunk| {
                if !chunk.delta_text.is_empty() {
                    let _ = stream_tx.send(LiveFrame::Text(chunk.delta_text));
                }
            })),
            approver: Some(
                JobApprover {
                    runtime: Arc::clone(rt),
                    job_id: id.to_string(),
                    mode: parse_mode(spec.approval_mode.as_deref()),
                    ttl: match spec.approval_ttl_secs {
                        Some(0) => None,
                        Some(secs) => Some(Duration::from_secs(secs)),
                        None => Some(agent::DEFAULT_APPROVAL_TTL),
                    },
                    engagement: engagement.clone(),
                    scope: scope.clone(),
                    tools: Some(Arc::clone(&tools)),
                }
                .into_approver(),
            ),
            tools: Some(tools),
            cancel: Some(Arc::clone(&run.cancel)),
            goal: spec.goal.clone(),
            on_event: Some(on_event),
            mode: match spec.mode.as_str() {
                "ask" => agent::RunMode::Ask,
                "plan" => agent::RunMode::Plan,
                "mentor" => agent::RunMode::Mentor,
                _ => agent::RunMode::Act,
            },
            engagement,
            approval_rule: Some(Arc::new(move |call: &ToolCall| {
                match decide_tool_call(&rules_store, &call.name, &call.arguments.to_string()) {
                    Some(PolicyDecision::Allow) => Some(policy::ApprovalRuleAction::Allow),
                    Some(PolicyDecision::Deny { .. }) => Some(policy::ApprovalRuleAction::Deny),
                    Some(PolicyDecision::RequireApproval { .. }) | None => None,
                }
            })),
            // The job's in-process requests are logged with its id and the call's, and held to
            // the DNS answers the job saw first.
            egress: Some(policy::JobEgress {
                sink: Arc::new(proxy::EgressStoreSink {
                    store: rt.store.clone(),
                    bus: rt.bus.clone(),
                }),
                pins: Arc::new(policy::JobPins::default()),
                job_id: id.to_string(),
                tool_call_id: None,
            }),
            gate: Some(Arc::clone(&run.budget) as Arc<dyn agent::CallGate>),
            ledger: Some(Arc::new(StoreLedger::new(rt.store.clone(), id).with_spend(
                {
                    let budget = Arc::clone(&run.budget);
                    Arc::new(move || budget.spent())
                },
            ))),
            resume,
            approvals: Some(rt.inbox.feed(id)),
            ..AutonomousRunOptions::default()
        };

        run.budget.start_clock();
        let heartbeat = self.spawn_heartbeat(rt, id, run);
        let vault = CredentialVault::generate_ephemeral();
        let ctx = AutonomousContext {
            policy: &scope,
            store: &rt.store,
            blobs: Some(&rt.blobs),
            bus: &rt.bus,
            vault: &vault,
            vault_broker: None,
            proxy_url: None,
        };
        let result = if spec.swarm {
            swarm_job::run(swarm_job::SwarmJob {
                manager: self,
                rt,
                job_id: id,
                spec,
                run,
                backend: Arc::clone(&backend),
                config: &config,
                options: &options,
                scope: scope.clone(),
                log,
                waiting: flip,
            })
            .await
        } else {
            agent::run_autonomous_loop_with_options(
                backend.as_ref(),
                &config,
                &spec.objective,
                &ctx,
                &options,
            )
            .await
        };
        heartbeat.abort();
        run.budget.stop_clock();
        let spent = run.budget.spent();
        let _ = rt.store.update_job_spent(
            id,
            &serde_json::to_string(&spent).unwrap_or_else(|_| "{}".into()),
            i64::try_from(spent.active_ms).unwrap_or(i64::MAX),
        );
        if run.lease_lost.load(Ordering::SeqCst) {
            // Another runner owns the job now; leave its state alone.
            return;
        }

        let intent = *lock(&run.intent);
        let finished = match &result {
            Ok(summary) => json!({
                "stop_reason": stop_reason_text(summary.stop_reason),
                "final_answer": summary.final_answer,
                "turns": summary.turns_executed,
                "tool_calls": summary.tool_calls_executed,
                "findings": summary.verified_findings.len(),
                "spent": spent_to_wire(spent),
            }),
            Err(e) => json!({ "error": e.to_string(), "spent": spent_to_wire(spent) }),
        };
        self.log_event(rt, id, "finished", &clip_payload(finished));
        let (state, pause, stop): (JobState, Option<String>, String) = match (&result, intent) {
            (_, Intent::Cancel) => (JobState::Cancelled, None, "cancelled".into()),
            (_, Intent::Requeue) => (JobState::Queued, None, "daemon_stopping".into()),
            (_, Intent::Pause) => (JobState::Paused, Some("operator".into()), "paused".into()),
            (Ok(summary), Intent::None) => match summary.stop_reason {
                StopReason::BudgetPaused(kind) => (
                    JobState::Paused,
                    Some(format!("budget:{}", kind.as_str())),
                    stop_reason_text(summary.stop_reason),
                ),
                StopReason::Cancelled => (JobState::Cancelled, None, "cancelled".into()),
                reason => (JobState::Done, None, stop_reason_text(reason)),
            },
            (Err(e), Intent::None) => (JobState::Failed, None, e.to_string()),
        };
        if state == JobState::Done {
            self.complete_watch_run(rt, spec, id, true);
        } else if state.is_terminal() {
            self.complete_watch_run(rt, spec, id, false);
        }
        self.settle(rt, id, state, pause.as_deref(), Some(&stop));
    }

    fn spawn_heartbeat(
        self: &Arc<Self>,
        rt: &Arc<WorkspaceRuntime>,
        id: &str,
        run: &Arc<RunningJob>,
    ) -> tokio::task::JoinHandle<()> {
        let manager = Arc::clone(self);
        let rt = Arc::clone(rt);
        let run = Arc::clone(run);
        let id = id.to_string();
        let lease = manager.cfg.lease;
        let owner = manager.cfg.owner.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(lease / 3);
            tick.tick().await;
            let mut last_renewed = std::time::Instant::now();
            loop {
                tick.tick().await;
                let until = now_ms().saturating_add(i64::try_from(lease.as_millis()).unwrap_or(0));
                match rt.store.extend_job_lease(&id, &owner, until) {
                    Ok(true) => last_renewed = std::time::Instant::now(),
                    // Another runner holds the job now, or the lease really ran out because the
                    // store kept failing; a single failed write is tried again.
                    Ok(false) => {
                        run.lease_lost.store(true, Ordering::SeqCst);
                        run.cancel.store(true, Ordering::SeqCst);
                        return;
                    }
                    Err(_) if last_renewed.elapsed() >= lease => {
                        run.lease_lost.store(true, Ordering::SeqCst);
                        run.cancel.store(true, Ordering::SeqCst);
                        return;
                    }
                    Err(_) => continue,
                }
                let spent = run.budget.spent();
                let _ = rt.store.update_job_spent(
                    &id,
                    &serde_json::to_string(&spent).unwrap_or_else(|_| "{}".into()),
                    i64::try_from(spent.active_ms).unwrap_or(i64::MAX),
                );
                if let Ok(Some(row)) = rt.store.get_job(&id) {
                    manager.publish(HostEvent::JobUpdated {
                        job: Box::new(manager.info(&rt, &row)),
                    });
                }
            }
        })
    }
}

fn spent_active(job: &JobRow) -> u64 {
    serde_json::from_str::<agent::Spent>(&job.spent_json)
        .map(|s| s.active_ms)
        .unwrap_or(0)
}
