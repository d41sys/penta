//! The approval inbox of the jobs the daemon runs for this workspace.
//!
//! A background job that reaches a gated call parks it and keeps going. The daemon pushes each
//! request here; the operator answers from the agent pane (or from `penta approvals`). The link
//! is a client of the daemon: when the daemon is not running the inbox is empty, and it
//! reconnects by itself when the daemon starts.

use std::sync::Arc;
use std::time::Duration;

use host::client::{DaemonClient, endpoint_from_env};
use protocol::{ApprovalInfo, DecisionWire, HostCommand, HostEvent};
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
    client: Option<Arc<DaemonClient>>,
}

impl Inbox {
    fn upsert(&mut self, approval: ApprovalInfo) {
        self.pending.retain(|a| a.id != approval.id);
        if approval.state == "pending" {
            self.pending.push(approval);
            self.pending.sort_by_key(|a| a.created_ms);
        }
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
    let waiting = match listed.event {
        Some(HostEvent::Approvals { approvals }) => approvals,
        _ => Vec::new(),
    };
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
    });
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
            _ => {}
        }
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
