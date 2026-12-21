//! `penta jobs | watch | approvals`: agent jobs that run in the daemon, and the inbox of tool
//! calls they are waiting to be allowed to make.

use std::path::PathBuf;

use clap::{Args, Subcommand};
use host::client::{DaemonClient, endpoint_from_env};
use protocol::{
    ApprovalInfo, BaselineWire, DecisionWire, HostCommand, HostEvent, JobInfo, JobSpecWire,
    LimitsWire, PriceWire, ScheduleWire, WatchSpecWire,
};

#[derive(Debug, Args)]
pub struct JobArgs {
    /// What the agent should do.
    pub objective: String,
    /// Workspace data folder the job works in.
    #[arg(long)]
    pub workspace: PathBuf,
    /// Keep working until the goal is achieved or impossible.
    #[arg(long)]
    pub goal: Option<String>,
    /// `act` (default), `ask`, `plan` or `mentor`.
    #[arg(long, default_value = "act")]
    pub mode: String,
    /// Provider saved in Settings > Agents (the default one when absent).
    #[arg(long)]
    pub provider: Option<String>,
    /// Stop (pause) at this much money.
    #[arg(long)]
    pub budget_usd: Option<f64>,
    /// Stop (pause) at this many tokens.
    #[arg(long)]
    pub max_tokens: Option<u64>,
    /// Stop (pause) after this many minutes of active work; waiting for an operator is free.
    #[arg(long)]
    pub max_minutes: Option<u64>,
    /// USD per million input tokens, replacing the built-in price (give both prices).
    #[arg(long, requires = "price_out")]
    pub price_in: Option<f64>,
    /// USD per million output tokens.
    #[arg(long, requires = "price_in")]
    pub price_out: Option<f64>,
    /// Higher runs first.
    #[arg(long, default_value_t = 0)]
    pub priority: i32,
    /// Minutes an unanswered approval request waits before it is rejected (0 = never).
    #[arg(long)]
    pub approval_ttl_minutes: Option<u64>,
    /// `ask_targets` (default), `ask_all` or `auto`.
    #[arg(long)]
    pub approval_mode: Option<String>,
    #[arg(long)]
    pub max_turns: Option<u32>,
    /// Run a coordinator with specialist agents instead of one agent (`act` mode).
    #[arg(long)]
    pub swarm: bool,
}

#[derive(Debug, Args)]
pub struct RaiseArgs {
    /// New money limit.
    #[arg(long)]
    pub budget_usd: Option<f64>,
    #[arg(long)]
    pub max_tokens: Option<u64>,
    #[arg(long)]
    pub max_minutes: Option<u64>,
}

#[derive(Debug, Subcommand)]
pub enum JobsCommands {
    /// Queue a job in the daemon. It keeps running when this terminal and the desktop are closed.
    Submit(JobArgs),
    /// List jobs.
    List {
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Only these states (repeatable): queued, running, waiting_approval, paused, done, failed, cancelled.
        #[arg(long)]
        state: Vec<String>,
    },
    /// Show one job.
    Get {
        id: String,
    },
    Cancel {
        id: String,
    },
    /// Stop a job at its next safe point and keep its place.
    Pause {
        id: String,
    },
    /// Queue a paused job again, optionally with more room.
    Resume {
        id: String,
        #[command(flatten)]
        raise: RaiseArgs,
        /// Continue although the scope or engagement changed since the job was submitted.
        #[arg(long)]
        accept_scope_change: bool,
    },
    /// Follow a job's events. Leaving (Ctrl-C) does not stop it.
    Attach {
        id: String,
        /// Replay events after this sequence number (everything when absent).
        #[arg(long)]
        since: Option<u64>,
    },
}

#[derive(Debug, Args)]
pub struct WatchCreateArgs {
    #[command(flatten)]
    job: JobArgs,
    /// Name of the watch (a new one when absent).
    #[arg(long)]
    id: Option<String>,
    /// Interval between runs: 90s, 15m, 6h or 1d.
    #[arg(long, conflicts_with = "cron")]
    every: Option<String>,
    /// Five-field cron expression in UTC.
    #[arg(long)]
    cron: Option<String>,
    /// Random delay added to each interval, in seconds.
    #[arg(long, default_value_t = 0)]
    jitter_secs: u64,
    /// Compare every run with this fixed baseline instead of the previous run.
    #[arg(long)]
    pinned: Option<String>,
}

#[derive(Debug, Subcommand)]
pub enum WatchCommands {
    /// Run a job on a schedule and report what changed since the last run.
    Create(Box<WatchCreateArgs>),
    List {
        #[arg(long)]
        workspace: Option<PathBuf>,
    },
    Delete {
        id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum ApprovalsCommands {
    /// List requests (pending ones by default).
    List {
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// pending, approved, rejected, expired or cancelled.
        #[arg(long, default_value = "pending")]
        state: String,
        #[arg(long)]
        job: Option<String>,
    },
    /// Run the call.
    Approve { id: String },
    /// Do not run the call; the job's model is told.
    Reject {
        id: String,
        #[arg(long)]
        message: Option<String>,
    },
}

async fn connect() -> Result<DaemonClient, String> {
    let dirs = os::AppDirs::from_env();
    let (addr, token) = endpoint_from_env(dirs.as_ref().map(|d| d.runtime_dir.as_path()))
        .map_err(|e| e.to_string())?;
    DaemonClient::connect(&addr, &token)
        .await
        .map_err(|e| e.to_string())
}

fn abs(path: &std::path::Path) -> Result<String, String> {
    std::fs::canonicalize(path)
        .map(|p| p.to_string_lossy().into_owned())
        .map_err(|e| format!("cannot open '{}': {e}", path.display()))
}

fn limits(
    budget_usd: Option<f64>,
    max_tokens: Option<u64>,
    max_minutes: Option<u64>,
) -> LimitsWire {
    LimitsWire {
        max_usd: budget_usd,
        max_tokens,
        max_active_secs: max_minutes.map(|m| m.saturating_mul(60)),
    }
}

fn spec(args: JobArgs) -> Result<JobSpecWire, String> {
    Ok(JobSpecWire {
        workspace_dir: abs(&args.workspace)?,
        objective: args.objective,
        goal: args.goal,
        mode: args.mode,
        provider_id: args.provider,
        limits: limits(args.budget_usd, args.max_tokens, args.max_minutes),
        price: args.price_in.zip(args.price_out).map(|(i, o)| PriceWire {
            input_per_million: i,
            output_per_million: o,
        }),
        priority: args.priority,
        approval_ttl_secs: args.approval_ttl_minutes.map(|m| m.saturating_mul(60)),
        approval_mode: args.approval_mode,
        parent_id: None,
        max_turns: args.max_turns,
        watch_id: None,
        swarm: args.swarm,
    })
}

fn parse_every(raw: &str) -> Result<u64, String> {
    let raw = raw.trim();
    let (digits, unit) = raw.split_at(raw.find(|c: char| !c.is_ascii_digit()).unwrap_or(raw.len()));
    let n: u64 = digits
        .parse()
        .map_err(|_| format!("'{raw}' is not an interval like 90s, 15m, 6h or 1d"))?;
    let factor = match unit {
        "s" | "" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => {
            return Err(format!(
                "'{raw}' is not an interval like 90s, 15m, 6h or 1d"
            ));
        }
    };
    Ok(n.saturating_mul(factor))
}

fn clip(text: &str, max: usize) -> String {
    let flat: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() <= max {
        flat
    } else {
        format!("{}...", flat.chars().take(max).collect::<String>())
    }
}

fn print_job(job: &JobInfo) {
    let reason = job
        .pause_reason
        .as_deref()
        .map(|r| format!(" ({r})"))
        .unwrap_or_default();
    let cap = job
        .limits
        .max_usd
        .map(|c| format!(" of ${c:.2}"))
        .unwrap_or_default();
    let approvals = if job.pending_approvals > 0 {
        format!("  {} awaiting approval", job.pending_approvals)
    } else {
        String::new()
    };
    println!(
        "{}  {:<17}{}  ${:.4}{}  {} tokens{}  {}",
        job.id,
        job.state,
        reason,
        job.spent.usd,
        cap,
        job.spent.tokens,
        approvals,
        clip(&job.objective, 60)
    );
}

fn print_approval(a: &ApprovalInfo) {
    let expiry = a
        .expires_ms
        .map_or_else(String::new, |ms| format!("  expires {ms}"));
    println!(
        "{}  job {}  {}  [{}]{}{}",
        a.id,
        a.job_id,
        a.state,
        a.effect,
        if a.truncated {
            "  CUT OFF: cannot be approved"
        } else {
            ""
        },
        expiry
    );
    println!("    {}: {}", a.tool, a.summary);
    println!("    why: {}", a.reason);
}

async fn expect_job(client: &DaemonClient, cmd: HostCommand) -> Result<JobInfo, String> {
    let resp = client.request(cmd).await.map_err(|e| e.to_string())?;
    match resp.event.ok_or("the daemon sent no answer")? {
        HostEvent::Job { job } => Ok(*job),
        other => Err(format!("unexpected answer: {other:?}")),
    }
}

pub async fn jobs(action: JobsCommands) -> Result<(), String> {
    let client = connect().await?;
    match action {
        JobsCommands::Submit(args) => {
            let job = expect_job(
                &client,
                HostCommand::SubmitJob {
                    spec: Box::new(spec(args)?),
                },
            )
            .await?;
            println!("{}", job.id);
            eprintln!("queued; follow it with `penta jobs attach {}`", job.id);
        }
        JobsCommands::List { workspace, state } => {
            let workspace_dir = workspace.as_deref().map(abs).transpose()?;
            let resp = client
                .request(HostCommand::ListJobs {
                    workspace_dir,
                    states: state,
                    limit: Some(200),
                })
                .await
                .map_err(|e| e.to_string())?;
            if let Some(HostEvent::Jobs { jobs }) = resp.event {
                if jobs.is_empty() {
                    println!("no jobs");
                }
                for job in &jobs {
                    print_job(job);
                }
            }
        }
        JobsCommands::Get { id } => {
            print_job(&expect_job(&client, HostCommand::GetJob { job_id: id }).await?)
        }
        JobsCommands::Cancel { id } => {
            print_job(&expect_job(&client, HostCommand::CancelJob { job_id: id }).await?);
        }
        JobsCommands::Pause { id } => {
            print_job(&expect_job(&client, HostCommand::PauseJob { job_id: id }).await?);
        }
        JobsCommands::Resume {
            id,
            raise,
            accept_scope_change,
        } => {
            let raise = (raise.budget_usd.is_some()
                || raise.max_tokens.is_some()
                || raise.max_minutes.is_some())
            .then(|| limits(raise.budget_usd, raise.max_tokens, raise.max_minutes));
            let job = expect_job(
                &client,
                HostCommand::ResumeJob {
                    job_id: id,
                    raise,
                    accept_scope_change,
                },
            )
            .await?;
            print_job(&job);
        }
        JobsCommands::Attach { id, since } => attach(&client, id, since).await?,
    }
    Ok(())
}

async fn attach(client: &DaemonClient, id: String, since: Option<u64>) -> Result<(), String> {
    let Some(mut frames) = client.take_frames() else {
        return Err("the connection has no event stream".into());
    };
    print_job(
        &expect_job(
            client,
            HostCommand::AttachJob {
                job_id: id,
                since_seq: since,
            },
        )
        .await?,
    );
    loop {
        let frame = tokio::select! {
            frame = frames.recv() => frame,
            _ = tokio::signal::ctrl_c() => {
                eprintln!("\ndetached; the job keeps running");
                return Ok(());
            }
        };
        let Some(frame) = frame else {
            return Err("the daemon closed the connection (re-attach with --since)".into());
        };
        match frame.event {
            Some(HostEvent::JobEvent {
                seq, kind, payload, ..
            }) => {
                println!("#{seq} {kind}: {}", describe(&kind, &payload));
            }
            Some(HostEvent::JobTextDelta { text, .. }) => {
                print!("{text}");
                let _ = std::io::Write::flush(&mut std::io::stdout());
            }
            Some(HostEvent::JobStreamEnded { reason, .. }) => {
                println!("-- stream ended: {reason}");
                return Ok(());
            }
            _ => {}
        }
    }
}

fn describe(kind: &str, payload: &serde_json::Value) -> String {
    let text = |v: &serde_json::Value| {
        v.as_str()
            .map(str::to_string)
            .unwrap_or_else(|| v.to_string())
    };
    match kind {
        "assistant" => clip(&text(&payload["content"]), 400),
        "tool_call" => format!(
            "{} {}",
            text(&payload["call"]["name"]),
            clip(&payload["call"]["arguments"].to_string(), 300)
        ),
        "tool_result" => clip(&text(&payload["result"]), 300),
        "tool_deferred" | "approval_resolved" => clip(&text(&payload["result"]), 300),
        "waiting_approval" => format!("{} request(s) waiting for an operator", payload["pending"]),
        "finished" => clip(&payload.to_string(), 300),
        _ => clip(&payload.to_string(), 200),
    }
}

pub async fn watch(action: WatchCommands) -> Result<(), String> {
    let client = connect().await?;
    match action {
        WatchCommands::Create(args) => {
            let WatchCreateArgs {
                job,
                id,
                every,
                cron,
                jitter_secs,
                pinned,
            } = *args;
            let schedule = match (every, cron) {
                (Some(every), None) => ScheduleWire::Interval {
                    secs: parse_every(&every)?,
                    jitter_secs,
                },
                (None, Some(expr)) => ScheduleWire::Cron { expr },
                _ => return Err("give either --every or --cron".into()),
            };
            let resp = client
                .request(HostCommand::CreateWatch {
                    id,
                    spec: Box::new(WatchSpecWire {
                        job: spec(job)?,
                        schedule,
                        baseline: pinned.map_or(BaselineWire::Rolling, |label| {
                            BaselineWire::Pinned { label }
                        }),
                    }),
                })
                .await
                .map_err(|e| e.to_string())?;
            if let Some(HostEvent::Watch { watch }) = resp.event {
                println!("{}  next run at {} ms", watch.id, watch.next_run_ms);
            }
        }
        WatchCommands::List { workspace } => {
            let workspace_dir = workspace.as_deref().map(abs).transpose()?;
            let resp = client
                .request(HostCommand::ListWatches { workspace_dir })
                .await
                .map_err(|e| e.to_string())?;
            if let Some(HostEvent::Watches { watches }) = resp.event {
                if watches.is_empty() {
                    println!("no watches");
                }
                for w in watches {
                    println!(
                        "{}  next {}  last {}  {}",
                        w.id,
                        w.next_run_ms,
                        w.last_run_ms.map_or("never".into(), |t| t.to_string()),
                        clip(&w.spec.job.objective, 60)
                    );
                }
            }
        }
        WatchCommands::Delete { id } => {
            client
                .request(HostCommand::DeleteWatch { watch_id: id })
                .await
                .map_err(|e| e.to_string())?;
            println!("deleted");
        }
    }
    Ok(())
}

pub async fn approvals(action: ApprovalsCommands) -> Result<(), String> {
    let client = connect().await?;
    match action {
        ApprovalsCommands::List {
            workspace,
            state,
            job,
        } => {
            let workspace_dir = workspace.as_deref().map(abs).transpose()?;
            let resp = client
                .request(HostCommand::ListApprovals {
                    workspace_dir,
                    state: (state != "all").then_some(state),
                    job_id: job,
                })
                .await
                .map_err(|e| e.to_string())?;
            if let Some(HostEvent::Approvals { approvals }) = resp.event {
                if approvals.is_empty() {
                    println!("nothing waiting");
                }
                for a in &approvals {
                    print_approval(a);
                }
            }
        }
        ApprovalsCommands::Approve { id } => resolve(&client, id, DecisionWire::Approve).await?,
        ApprovalsCommands::Reject { id, message } => {
            resolve(&client, id, DecisionWire::Reject { message }).await?;
        }
    }
    Ok(())
}

async fn resolve(client: &DaemonClient, id: String, decision: DecisionWire) -> Result<(), String> {
    let resp = client
        .request(HostCommand::ResolveApproval {
            approval_id: id,
            decision,
            by: Some("cli".into()),
        })
        .await
        .map_err(|e| e.to_string())?;
    if let Some(HostEvent::ApprovalResolved { approval }) = resp.event {
        println!("{}  {}", approval.id, approval.state);
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn intervals_are_read_in_s_m_h_d() {
        assert_eq!(parse_every("90s").unwrap(), 90);
        assert_eq!(parse_every("15m").unwrap(), 900);
        assert_eq!(parse_every("6h").unwrap(), 21_600);
        assert_eq!(parse_every("1d").unwrap(), 86_400);
        assert!(parse_every("soon").is_err());
        assert!(parse_every("5w").is_err());
    }
}
