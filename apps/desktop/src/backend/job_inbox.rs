//! The approval inbox of the jobs the daemon runs for this workspace.
//!
//! A background job that reaches a gated call parks it and keeps going. The daemon pushes each
//! request here; the operator answers from the agent pane (or from `penta approvals`). The link
//! is a client of the daemon: when the daemon is not running the inbox is empty, and it
//! reconnects by itself when the daemon starts.

use std::sync::Arc;
use std::time::Duration;

use host::client::{DaemonClient, endpoint_from_env};
use protocol::{
    ApprovalInfo, DecisionWire, HostCommand, HostEvent, JobInfo, JobSpecWire, LimitsWire,
};
use weft::Proxy;
use weft::kit::Tone;

use crate::App;
use crate::host::Host;

const RETRY: Duration = Duration::from_secs(5);

/// What the agent pane shows of the daemon's jobs.
#[derive(Default)]
pub struct Inbox {
    /// Requests waiting for an answer, oldest first.
    pub pending: Vec<ApprovalInfo>,
    /// The workspace's jobs in the daemon, newest first.
    pub jobs: Vec<JobInfo>,
    /// The job whose live stream is shown, and its latest lines.
    pub attached: Option<String>,
    pub log: Vec<String>,
    /// The form that submits a job, while it is open.
    pub form: Option<JobForm>,
    client: Option<Arc<DaemonClient>>,
}

/// What the operator types to start a job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobForm {
    pub objective: String,
    pub mode: String,
    pub budget_usd: String,
    pub max_minutes: String,
}

impl Default for JobForm {
    fn default() -> Self {
        Self {
            objective: String::new(),
            mode: "act".into(),
            budget_usd: "5".into(),
            max_minutes: String::new(),
        }
    }
}

/// The most live lines the pane keeps.
const MAX_LOG_LINES: usize = 200;

impl JobForm {
    /// The job this form asks for, or what is wrong with it. An empty limit is no limit.
    pub fn spec(&self, workspace_dir: &str) -> Result<JobSpecWire, String> {
        let number = |raw: &str, what: &str| -> Result<Option<f64>, String> {
            let raw = raw.trim();
            if raw.is_empty() {
                return Ok(None);
            }
            raw.parse::<f64>()
                .ok()
                .filter(|n| n.is_finite() && *n > 0.0)
                .map(Some)
                .ok_or_else(|| format!("{what} must be a positive number"))
        };
        if self.objective.trim().is_empty() {
            return Err("Say what the job should do.".into());
        }
        let max_usd = number(&self.budget_usd, "The money limit")?;
        let minutes = number(&self.max_minutes, "The time limit")?;
        Ok(JobSpecWire {
            workspace_dir: workspace_dir.to_string(),
            objective: self.objective.trim().to_string(),
            goal: None,
            mode: self.mode.trim().to_ascii_lowercase(),
            provider_id: None,
            limits: LimitsWire {
                max_usd,
                max_tokens: None,
                max_active_secs: minutes.map(|m| (m * 60.0) as u64),
            },
            price: None,
            priority: 0,
            approval_ttl_secs: None,
            approval_mode: None,
            parent_id: None,
            max_turns: None,
            watch_id: None,
            swarm: false,
        })
    }
}

impl Inbox {
    fn upsert(&mut self, approval: ApprovalInfo) {
        self.pending.retain(|a| a.id != approval.id);
        if approval.state == "pending" {
            self.pending.push(approval);
            self.pending.sort_by_key(|a| a.created_ms);
        }
    }

    fn update_job(&mut self, job: JobInfo) {
        match self.jobs.iter_mut().find(|j| j.id == job.id) {
            Some(slot) => *slot = job,
            None => self.jobs.insert(0, job),
        }
    }

    fn push_line(&mut self, line: String) {
        self.log.push(line);
        if self.log.len() > MAX_LOG_LINES {
            self.log.remove(0);
        }
    }

    /// The daemon is reachable.
    pub fn connected(&self) -> bool {
        self.client.is_some()
    }

    /// How many requests are waiting.
    pub fn waiting(&self) -> usize {
        self.pending.len()
    }
}

/// Follows the daemon's approval requests for `host`'s workspace until the host's runtime ends.
/// What arrives for a workspace that is no longer the open one (`epoch`) is dropped.
pub fn watch(host: &Host, ui: &Proxy<App>, epoch: u64) {
    let dir = std::fs::canonicalize(&host.workspace_dir)
        .unwrap_or_else(|_| host.workspace_dir.clone())
        .to_string_lossy()
        .into_owned();
    let ui = ui.clone();
    host.runtime().spawn(async move {
        loop {
            follow(&dir, &ui, epoch).await;
            ui.send(move |app: &mut App, act| {
                if app.workspace_epoch == epoch && app.agent.inbox.client.take().is_some() {
                    app.agent.inbox.pending.clear();
                    app.agent.inbox.jobs.clear();
                    app.agent.inbox.attached = None;
                } else {
                    act.view_unchanged();
                }
            });
            tokio::time::sleep(RETRY).await;
        }
    });
}

/// One connection to the daemon: lists what is waiting, then relays pushes until it closes.
async fn follow(dir: &str, ui: &Proxy<App>, epoch: u64) {
    let dirs = os::AppDirs::from_env();
    let Ok((addr, token)) = endpoint_from_env(dirs.as_ref().map(|d| d.runtime_dir.as_path()))
    else {
        return;
    };
    let Ok(client) = DaemonClient::connect(&addr, &token).await else {
        return;
    };
    let client = Arc::new(client);
    let Some(mut frames) = client.take_frames() else {
        return;
    };
    if client.request(HostCommand::SubscribeEvents).await.is_err() {
        return;
    }
    let Ok(listed) = client
        .request(HostCommand::ListApprovals {
            workspace_dir: Some(dir.to_string()),
            state: Some("pending".into()),
            job_id: None,
        })
        .await
    else {
        return;
    };
    if let Ok(jobs) = client
        .request(HostCommand::ListJobs {
            workspace_dir: Some(dir.to_string()),
            states: Vec::new(),
            limit: Some(50),
        })
        .await
        && let Some(HostEvent::Jobs { jobs }) = jobs.event
    {
        ui.send(move |app: &mut App, _| {
            if app.workspace_epoch == epoch {
                app.agent.inbox.jobs = jobs;
            }
        });
    }
    let waiting = match listed.event {
        Some(HostEvent::Approvals { approvals }) => approvals,
        _ => Vec::new(),
    };
    // Requests that came in while no desktop was connected have not been announced yet.
    let unannounced: Vec<(String, String)> = waiting
        .iter()
        .filter(|a| a.notified_ms.is_none())
        .map(|a| (a.id.clone(), format!("{}: {}", a.tool, a.summary)))
        .collect();
    let unannounced_ids = unannounced.clone();
    let link = Arc::clone(&client);
    ui.send(move |app: &mut App, act| {
        if app.workspace_epoch != epoch {
            act.view_unchanged();
            return;
        }
        app.agent.inbox.client = Some(link);
        app.agent.inbox.pending.clear();
        for approval in waiting {
            app.agent.inbox.upsert(approval);
        }
        if let Some(first) = notice(&unannounced) {
            app.notify_agent(act, "A background job needs approval", &first, true);
        }
    });
    for (id, _) in &unannounced_ids {
        let _ = client
            .request(HostCommand::AckApprovalNotified {
                approval_id: id.clone(),
            })
            .await;
    }
    while let Some(frame) = frames.recv().await {
        match frame.event {
            Some(HostEvent::ApprovalRequested { approval }) if approval.workspace_dir == dir => {
                let id = approval.id.clone();
                let first_time = approval.notified_ms.is_none();
                let body = format!("{}: {}", approval.tool, approval.summary);
                ui.send(move |app: &mut App, act| {
                    if app.workspace_epoch != epoch {
                        act.view_unchanged();
                        return;
                    }
                    app.agent.inbox.upsert(*approval);
                    if first_time {
                        app.notify_agent(act, "A background job needs approval", &body, true);
                    }
                });
                if first_time {
                    let _ = client
                        .request(HostCommand::AckApprovalNotified { approval_id: id })
                        .await;
                }
            }
            Some(HostEvent::ApprovalResolved { approval }) if approval.workspace_dir == dir => {
                ui.send(move |app: &mut App, act| {
                    if app.workspace_epoch == epoch {
                        app.agent.inbox.upsert(*approval);
                    } else {
                        act.view_unchanged();
                    }
                });
            }
            Some(HostEvent::JobUpdated { job }) if job.workspace_dir == dir => {
                ui.send(move |app: &mut App, act| {
                    if app.workspace_epoch == epoch {
                        app.agent.inbox.update_job(*job);
                    } else {
                        act.view_unchanged();
                    }
                });
            }
            Some(HostEvent::JobEvent {
                job_id,
                seq,
                kind,
                payload,
                ..
            }) => {
                let line = format!("#{seq} {kind}: {}", describe(&payload));
                ui.send(move |app: &mut App, _| {
                    if app.workspace_epoch == epoch
                        && app.agent.inbox.attached.as_deref() == Some(&job_id)
                    {
                        app.agent.inbox.push_line(line);
                    }
                });
            }
            Some(HostEvent::JobStreamEnded { job_id, reason }) => {
                ui.send(move |app: &mut App, _| {
                    if app.workspace_epoch == epoch
                        && app.agent.inbox.attached.as_deref() == Some(&job_id)
                    {
                        app.agent
                            .inbox
                            .push_line(format!("-- stream ended: {reason}"));
                        app.agent.inbox.attached = None;
                    }
                });
            }
            _ => {}
        }
    }
}

fn describe(payload: &serde_json::Value) -> String {
    let text = payload
        .get("content")
        .and_then(serde_json::Value::as_str)
        .map_or_else(|| payload.to_string(), str::to_string);
    let flat: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    flat.chars().take(160).collect()
}

/// The one notification for requests found on connecting: the first one's words, and how many
/// more there are.
fn notice(unannounced: &[(String, String)]) -> Option<String> {
    let (_, first) = unannounced.first()?;
    Some(match unannounced.len() {
        1 => first.clone(),
        n => format!("{first} (and {} more)", n - 1),
    })
}

/// Sends `command` for the job list's sake: what comes back replaces the job it names.
pub fn job_command(app: &mut App, command: HostCommand) {
    let (Some(host), Some(ui), Some(client)) = (
        app.host.clone(),
        app.ui.clone(),
        app.agent.inbox.client.clone(),
    ) else {
        app.toast(Tone::Warning, "The daemon is not reachable.");
        return;
    };
    host.runtime().spawn(async move {
        let answer = client.request(command).await;
        ui.send(move |app: &mut App, act| match answer {
            Ok(resp) => match resp.event {
                Some(HostEvent::Job { job }) => app.agent.inbox.update_job(*job),
                _ => act.view_unchanged(),
            },
            Err(err) => app.toast(Tone::Danger, err.to_string()),
        });
    });
}

/// Starts following job `id`: its logged events replay, then live text arrives.
pub fn attach(app: &mut App, id: String) {
    app.agent.inbox.attached = Some(id.clone());
    app.agent.inbox.log.clear();
    job_command(
        app,
        HostCommand::AttachJob {
            job_id: id,
            since_seq: None,
        },
    );
}

/// Stops following the attached job; the job keeps running.
pub fn detach(app: &mut App) {
    if let Some(id) = app.agent.inbox.attached.take() {
        job_command(app, HostCommand::DetachJob { job_id: id });
    }
}

/// Submits the open form.
pub fn submit(app: &mut App) {
    let Some(form) = app.agent.inbox.form.clone() else {
        return;
    };
    let Some(dir) = app.host.as_ref().map(|h| {
        std::fs::canonicalize(&h.workspace_dir)
            .unwrap_or_else(|_| h.workspace_dir.clone())
            .to_string_lossy()
            .into_owned()
    }) else {
        return;
    };
    match form.spec(&dir) {
        Ok(spec) => {
            app.agent.inbox.form = None;
            job_command(
                app,
                HostCommand::SubmitJob {
                    spec: Box::new(spec),
                },
            );
        }
        Err(why) => app.toast(Tone::Warning, why),
    }
}

/// Answers request `id`: runs the call when `approve`, otherwise tells the job's model no.
pub fn resolve(app: &mut App, id: String, approve: bool) {
    let (Some(host), Some(ui), Some(client)) = (
        app.host.clone(),
        app.ui.clone(),
        app.agent.inbox.client.clone(),
    ) else {
        app.toast(
            Tone::Warning,
            "The daemon is not reachable, so the request cannot be answered.",
        );
        return;
    };
    let decision = if approve {
        DecisionWire::Approve
    } else {
        DecisionWire::Reject { message: None }
    };
    host.runtime().spawn(async move {
        let answer = client
            .request(HostCommand::ResolveApproval {
                approval_id: id,
                decision,
                by: Some("desktop".into()),
            })
            .await;
        ui.send(move |app: &mut App, act| match answer {
            Ok(resp) => match resp.event {
                Some(HostEvent::ApprovalResolved { approval }) => {
                    app.agent.inbox.upsert(*approval);
                }
                _ => act.view_unchanged(),
            },
            Err(err) => app.toast(Tone::Danger, err.to_string()),
        });
    });
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn request(id: &str, state: &str, created_ms: i64) -> ApprovalInfo {
        ApprovalInfo {
            id: id.into(),
            workspace_dir: "/w".into(),
            job_id: "j".into(),
            call_id: "c".into(),
            tool: "http_request".into(),
            summary: "POST /order".into(),
            reason: "changes the target".into(),
            effect: "mutating".into(),
            truncated: false,
            state: state.into(),
            created_ms,
            expires_ms: None,
            decided_ms: None,
            decided_by: None,
            message: None,
            notified_ms: None,
        }
    }

    #[test]
    fn requests_found_on_connecting_are_announced_once_together() {
        assert_eq!(notice(&[]), None);
        let one = [("a".to_string(), "POST /order".to_string())];
        assert_eq!(notice(&one).as_deref(), Some("POST /order"));
        let two = [one[0].clone(), ("b".to_string(), "POST /cart".to_string())];
        assert_eq!(notice(&two).as_deref(), Some("POST /order (and 1 more)"));
    }

    #[test]
    fn a_form_becomes_a_job_with_its_limits_or_says_what_is_wrong() {
        let mut form = JobForm::default();
        assert!(form.spec("/w").is_err(), "an objective is required");
        form.objective = " look around ".into();
        form.max_minutes = "30".into();
        let spec = form.spec("/w").unwrap();
        assert_eq!(spec.objective, "look around");
        assert_eq!(spec.limits.max_usd, Some(5.0));
        assert_eq!(spec.limits.max_active_secs, Some(1800));
        form.budget_usd = "-1".into();
        assert!(form.spec("/w").is_err());
        form.budget_usd = String::new();
        assert_eq!(form.spec("/w").unwrap().limits.max_usd, None);
    }

    #[test]
    fn only_pending_requests_stay_in_the_inbox_oldest_first() {
        let mut inbox = Inbox::default();
        inbox.upsert(request("b", "pending", 20));
        inbox.upsert(request("a", "pending", 10));
        assert_eq!(
            inbox
                .pending
                .iter()
                .map(|a| a.id.as_str())
                .collect::<Vec<_>>(),
            ["a", "b"]
        );
        inbox.upsert(request("a", "approved", 10));
        assert_eq!(inbox.waiting(), 1);
    }
}
