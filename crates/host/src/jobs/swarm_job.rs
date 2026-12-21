//! A job that runs a coordinator and its specialists instead of one loop.
//!
//! The tree shares the job's budget (the coordinator holds the job's own view of it, every other
//! agent stops at 90%), its approval inbox (each agent parks its calls under `{job}/{agent}`)
//! and its egress log. Every agent writes its own call ledger and checkpoint, so a job that is
//! queued again after a crash or a pause continues the tree with [`SwarmRuntime::resume_root`]:
//! finished agents keep their reports and are not run again.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use agent::specialists::COORDINATOR;
use agent::{
    AgentId, AgentLoopError, AgentNode, AgentRunEvent, AgentStatus, AutonomousConfig,
    AutonomousRunOptions, AutonomousRunSummary, CallGate, CredentialVault, Delegator, JobBudget,
    LlmBackend, RootStart, SharedBudget, SwarmConfig, SwarmEnv, SwarmRuntime, TokenUsage, Verdict,
    builtin_profiles,
};
use policy::ScopePolicy;
use protocol::JobSpecWire;
use serde_json::json;

use super::approver::{JobApprover, parse_mode};
use super::runner::WORKER_SHARE;
use super::{Intent, JobManager, RunningJob, lock};
use crate::runtime::WorkspaceRuntime;

/// How often a running swarm looks at whether its job was stopped.
const STOP_POLL: Duration = Duration::from_millis(100);

/// Records an event of one agent in the job's log.
pub(super) type AgentLog = Arc<dyn Fn(&AgentRunEvent, Option<AgentId>) + Send + Sync>;
/// Moves the job in or out of `waiting_approval`.
pub(super) type WaitingFlip = Arc<dyn Fn(bool) + Send + Sync>;

/// What a swarm job runs with.
pub(super) struct SwarmJob<'a> {
    pub manager: &'a Arc<JobManager>,
    pub rt: &'a Arc<WorkspaceRuntime>,
    pub job_id: &'a str,
    pub spec: &'a JobSpecWire,
    pub run: &'a Arc<RunningJob>,
    pub backend: Arc<dyn LlmBackend>,
    pub config: &'a AutonomousConfig,
    /// The options a single-loop job would run with: the tools, engagement, rules and egress the
    /// agents share.
    pub options: &'a AutonomousRunOptions,
    pub scope: ScopePolicy,
    pub log: AgentLog,
    pub waiting: WaitingFlip,
}

/// Which agents work and which of those wait for an operator. The job's active time runs
/// while any agent works, so it stops only when every working agent is parked.
struct Workers {
    budget: Arc<JobBudget>,
    state: Mutex<(HashSet<AgentId>, HashSet<AgentId>)>,
}

impl Workers {
    fn settle(&self, state: &(HashSet<AgentId>, HashSet<AgentId>)) {
        let (live, parked) = state;
        if live.is_empty() {
            return;
        }
        if live.iter().all(|a| parked.contains(a)) {
            self.budget.stop_clock();
        } else {
            self.budget.start_clock();
        }
    }

    fn park(&self, id: AgentId, parked: bool) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if parked {
            state.1.insert(id);
        } else {
            state.1.remove(&id);
        }
        self.settle(&state);
    }

    fn status(&self, node: &AgentNode) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if node.status == AgentStatus::Running {
            state.0.insert(node.id);
        } else {
            state.0.remove(&node.id);
            state.1.remove(&node.id);
        }
        self.settle(&state);
    }
}

/// An agent's view of the job's budget; waiting for an operator is reported to [`Workers`]
/// instead of stopping the clock the other agents still run on.
struct AgentGate {
    inner: Arc<dyn CallGate>,
    id: AgentId,
    workers: Arc<Workers>,
}

impl CallGate for AgentGate {
    fn before_call(&self, est_prompt_tokens: u64) -> Verdict {
        self.inner.before_call(est_prompt_tokens)
    }

    fn after_call(&self, usage: &TokenUsage, provider: &str, model: &str) {
        self.inner.after_call(usage, provider, model);
    }

    fn set_waiting(&self, waiting: bool) {
        self.workers.park(self.id, waiting);
    }

    fn used_fraction(&self) -> Option<f64> {
        self.inner.used_fraction()
    }
}

/// Where the approvals of one agent are filed.
fn agent_key(job_id: &str, id: AgentId) -> String {
    format!("{job_id}/{id}")
}

pub(super) async fn run(job: SwarmJob<'_>) -> Result<AutonomousRunSummary, AgentLoopError> {
    let SwarmJob {
        manager,
        rt,
        job_id,
        spec,
        run,
        backend,
        config,
        options,
        scope,
        log,
        waiting,
    } = job;
    let engagement = options
        .engagement
        .clone()
        .ok_or_else(|| AgentLoopError::Store("agent runs need an engagement".to_string()))?;
    let backends: agent::BackendFactory = Arc::new(move |_profile| Ok(Arc::clone(&backend)));
    // The job's budget gates every agent; the shared one only counts.
    let mut cfg = SwarmConfig::new(job_id, engagement, Arc::new(SharedBudget::new(0)), backends);
    cfg.noise = config.noise_profile;
    cfg.workspace_dir = Some(rt.dir.clone());
    cfg.pacer.clone_from(&options.pacer);
    cfg.tools.clone_from(&options.tools);
    cfg.job_egress.clone_from(&options.job_egress);
    cfg.proxy_ca_spki.clone_from(&options.proxy_ca_spki);
    cfg.egress.clone_from(&options.egress);
    cfg.approval_rule.clone_from(&options.approval_rule);
    let workers = Arc::new(Workers {
        budget: Arc::clone(&run.budget),
        state: Mutex::default(),
    });
    cfg.gates = Some({
        let workers = Arc::clone(&workers);
        Arc::new(move |id: AgentId| {
            let inner = if id == AgentId::ROOT {
                Arc::clone(&workers.budget) as Arc<dyn CallGate>
            } else {
                workers.budget.child(WORKER_SHARE) as Arc<dyn CallGate>
            };
            Arc::new(AgentGate {
                inner,
                id,
                workers: Arc::clone(&workers),
            }) as Arc<dyn CallGate>
        })
    });
    cfg.spend = Some({
        let budget = Arc::clone(&run.budget);
        Arc::new(move || budget.spent())
    });
    cfg.approvals = Some({
        let rt = Arc::clone(rt);
        let job_id = job_id.to_string();
        Arc::new(move |id: AgentId| rt.inbox.feed(&agent_key(&job_id, id)))
    });
    cfg.approver = Some({
        let (rt, job_id) = (Arc::clone(rt), job_id.to_string());
        let (mode, tools) = (
            parse_mode(spec.approval_mode.as_deref()),
            options.tools.clone(),
        );
        let ttl = match spec.approval_ttl_secs {
            Some(0) => None,
            Some(secs) => Some(Duration::from_secs(secs)),
            None => Some(agent::DEFAULT_APPROVAL_TTL),
        };
        let (engagement, scope) = (options.engagement.clone(), scope.clone());
        Arc::new(move |id: AgentId, _specialist: &str| {
            JobApprover {
                runtime: Arc::clone(&rt),
                job_id: agent_key(&job_id, id),
                mode,
                ttl,
                engagement: engagement.clone(),
                scope: scope.clone(),
                tools: tools.clone(),
            }
            .into_approver()
        })
    });
    cfg.on_node = Some({
        let (manager, rt, job_id) = (Arc::clone(manager), Arc::clone(rt), job_id.to_string());
        let workers = Arc::clone(&workers);
        Arc::new(move |node: &agent::AgentNode| {
            workers.status(node);
            manager.log_event(
                &rt,
                &job_id,
                "agent",
                &json!({
                    "agent": node.id.to_string(),
                    "parent": node.parent.map(|p| p.to_string()),
                    "specialist": node.specialist,
                    "status": node.status.as_str(),
                    "tokens": node.tokens,
                }),
            );
        })
    });
    cfg.on_event = Some({
        // The job is waiting while any one of its agents is.
        let blocked: Arc<Mutex<HashSet<AgentId>>> = Arc::default();
        Arc::new(move |id: AgentId, event: AgentRunEvent| {
            let any = {
                let mut set = blocked.lock().unwrap_or_else(PoisonError::into_inner);
                if matches!(event, AgentRunEvent::WaitingApproval { .. }) {
                    set.insert(id);
                } else {
                    set.remove(&id);
                }
                !set.is_empty()
            };
            waiting(any);
            log(&event, Some(id));
        })
    });

    let vault = CredentialVault::generate_ephemeral();
    let env = SwarmEnv {
        policy: Arc::new(scope),
        store: Arc::new(rt.store.clone()),
        blobs: Some(Arc::new(rt.blobs.clone())),
        bus: rt.bus.clone(),
        vault: Arc::new(vault),
        vault_broker: None,
        proxy_url: None,
    };
    let runtime = SwarmRuntime::new(env, cfg, builtin_profiles());
    // A stop of the job reaches every agent: a cancel ends them for good, anything else (a
    // pause, a daemon that is going down, a lost lease) leaves them to be resumed.
    let watcher = {
        let (runtime, run) = (Arc::clone(&runtime), Arc::clone(run));
        tokio::spawn(async move {
            while !run.cancel.load(std::sync::atomic::Ordering::SeqCst) {
                tokio::time::sleep(STOP_POLL).await;
            }
            if matches!(*lock(&run.intent), Intent::Cancel) {
                Delegator::abort(runtime.as_ref(), AgentId::ROOT, true);
            } else {
                runtime.suspend();
            }
        })
    };
    let started = rt
        .store
        .list_agent_nodes(Some(job_id))
        .map_err(|e| AgentLoopError::Store(e.to_string()))?;
    let outcome = if started.is_empty() {
        runtime
            .run_root_from(COORDINATOR, &spec.objective, RootStart::default())
            .await
    } else {
        runtime.resume_root(COORDINATOR, RootStart::default()).await
    };
    watcher.abort();
    outcome
}

#[cfg(test)]
mod tests {
    use agent::{BudgetLimits, ManualClock, OnLimit, Spent, TaskSpec};

    use super::*;

    fn node(n: u32, status: AgentStatus) -> AgentNode {
        AgentNode {
            id: AgentId(n),
            parent: None,
            specialist: "web".into(),
            task: TaskSpec::default(),
            status,
            model: String::new(),
            tokens: 0,
            started_ms: 0,
        }
    }

    #[test]
    fn the_clock_stops_only_when_every_working_agent_waits_for_an_operator() {
        let clock = Arc::new(ManualClock::default());
        let budget = Arc::new(JobBudget::new(
            BudgetLimits::default(),
            Spent::default(),
            None,
            OnLimit::Pause,
            clock.clone(),
        ));
        budget.start_clock();
        let workers = Workers {
            budget: Arc::clone(&budget),
            state: Mutex::default(),
        };
        workers.status(&node(1, AgentStatus::Running));
        workers.status(&node(2, AgentStatus::Running));

        workers.park(AgentId(1), true);
        clock.advance(Duration::from_secs(10));
        assert_eq!(budget.spent().active_ms, 10_000, "one parked, one working");

        workers.park(AgentId(2), true);
        clock.advance(Duration::from_secs(100));
        assert_eq!(budget.spent().active_ms, 10_000, "all parked");

        workers.park(AgentId(1), false);
        clock.advance(Duration::from_secs(5));
        assert_eq!(budget.spent().active_ms, 15_000, "one is working again");

        // A parked agent that ends no longer holds the clock down.
        workers.park(AgentId(1), true);
        workers.status(&node(2, AgentStatus::Done));
        clock.advance(Duration::from_secs(100));
        assert_eq!(budget.spent().active_ms, 15_000);
    }
}
