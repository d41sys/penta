//! Maps the job and approval commands of the wire protocol onto a [`JobManager`].

use std::sync::Arc;

use protocol::{HostCommand, HostEvent};

use super::{JobError, JobManager};
use crate::DaemonResponse;

/// What the connection should do with a command.
#[derive(Debug)]
pub enum Routed {
    /// Answer with this and carry on.
    Reply(DaemonResponse),
    /// Answer, then stream the job's events on this connection.
    Attach {
        job_id: String,
        since_seq: Option<u64>,
    },
    Detach {
        job_id: String,
    },
    /// Send the pushes (`approval_requested`, `job_updated`, ...) to this connection.
    Subscribe,
    /// Not a job command.
    Other(HostCommand),
}

fn reply(id: u64, result: Result<HostEvent, JobError>) -> Routed {
    Routed::Reply(match result {
        Ok(event) => DaemonResponse::ok(id, event),
        Err(e) => DaemonResponse::err(id, e.to_string()),
    })
}

/// Route one command. Quick: it reads or writes the workspace database and starts nothing that
/// waits.
#[must_use]
pub fn route(manager: &Arc<JobManager>, id: u64, command: HostCommand) -> Routed {
    match command {
        HostCommand::SubmitJob { spec } => reply(
            id,
            manager
                .submit(*spec)
                .map(|job| HostEvent::Job { job: Box::new(job) }),
        ),
        HostCommand::ListJobs {
            workspace_dir,
            states,
            limit,
        } => reply(
            id,
            manager
                .list_jobs(
                    workspace_dir.as_deref(),
                    &states,
                    limit.unwrap_or(100).min(1_000),
                )
                .map(|jobs| HostEvent::Jobs { jobs }),
        ),
        HostCommand::GetJob { job_id } => reply(
            id,
            manager
                .get_job(&job_id)
                .map(|job| HostEvent::Job { job: Box::new(job) }),
        ),
        HostCommand::CancelJob { job_id } => reply(
            id,
            manager
                .cancel(&job_id)
                .map(|job| HostEvent::Job { job: Box::new(job) }),
        ),
        HostCommand::PauseJob { job_id } => reply(
            id,
            manager
                .pause(&job_id)
                .map(|job| HostEvent::Job { job: Box::new(job) }),
        ),
        HostCommand::ResumeJob {
            job_id,
            raise,
            accept_scope_change,
        } => reply(
            id,
            manager
                .resume(&job_id, raise, accept_scope_change)
                .map(|job| HostEvent::Job { job: Box::new(job) }),
        ),
        HostCommand::AttachJob { job_id, since_seq } => match manager.get_job(&job_id) {
            Ok(job) => Routed::Attach {
                job_id: job.id,
                since_seq,
            },
            Err(e) => Routed::Reply(DaemonResponse::err(id, e.to_string())),
        },
        HostCommand::DetachJob { job_id } => Routed::Detach { job_id },
        HostCommand::CreateWatch { id: watch_id, spec } => reply(
            id,
            manager
                .create_watch(watch_id, *spec)
                .map(|watch| HostEvent::Watch {
                    watch: Box::new(watch),
                }),
        ),
        HostCommand::ListWatches { workspace_dir } => reply(
            id,
            manager
                .list_watches(workspace_dir.as_deref())
                .map(|watches| HostEvent::Watches { watches }),
        ),
        HostCommand::DeleteWatch { watch_id } => reply(
            id,
            manager.delete_watch(&watch_id).map(|()| HostEvent::Notice {
                message: format!("deleted watch {watch_id}"),
            }),
        ),
        HostCommand::SubscribeEvents => Routed::Subscribe,
        HostCommand::ListApprovals {
            workspace_dir,
            state,
            job_id,
        } => reply(
            id,
            manager
                .list_approvals(
                    workspace_dir.as_deref(),
                    state.as_deref(),
                    job_id.as_deref(),
                )
                .map(|approvals| HostEvent::Approvals { approvals }),
        ),
        HostCommand::ResolveApproval {
            approval_id,
            decision,
            by,
        } => reply(
            id,
            manager
                .resolve_approval(&approval_id, &decision, &claimed_by(by.as_deref()))
                .map(|approval| HostEvent::ApprovalResolved {
                    approval: Box::new(approval),
                }),
        ),
        HostCommand::AckApprovalNotified { approval_id } => reply(
            id,
            manager
                .ack_notified(&approval_id)
                .map(|()| HostEvent::Notice {
                    message: "noted".into(),
                }),
        ),
        other => Routed::Other(other),
    }
}

/// The frames of an attachment: its `JobEvent`s and `JobTextDelta`s as response frames.
#[must_use]
pub fn stream_item_frame(id: u64, job_id: &str, item: super::StreamItem) -> DaemonResponse {
    match item {
        super::StreamItem::Event(row) => {
            let payload =
                serde_json::from_str(&row.payload_json).unwrap_or(serde_json::Value::Null);
            let seq = u64::try_from(row.seq).unwrap_or(0);
            DaemonResponse::stream_frame(
                id,
                HostEvent::JobEvent {
                    job_id: row.job_id,
                    seq,
                    ts_ms: row.ts_ms,
                    kind: row.kind,
                    payload,
                },
                job_id.to_string(),
                seq,
            )
        }
        super::StreamItem::Text(text) => DaemonResponse::stream_frame(
            id,
            HostEvent::JobTextDelta {
                job_id: job_id.to_string(),
                text,
            },
            job_id.to_string(),
            0,
        ),
        super::StreamItem::Ended(reason) => DaemonResponse::stream_frame(
            id,
            HostEvent::JobStreamEnded {
                job_id: job_id.to_string(),
                reason: reason.to_string(),
            },
            job_id.to_string(),
            0,
        ),
    }
}

/// Who answered, as recorded with the decision. The daemon authenticates a connection with its
/// token, not a person, so the name a client gives is only what it claims.
fn claimed_by(by: Option<&str>) -> String {
    let name: String = by
        .unwrap_or("unnamed")
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect();
    format!("client-claimed:{name}")
}

#[cfg(test)]
mod claimed_tests {
    use super::claimed_by;

    #[test]
    fn a_name_from_the_wire_is_labelled_as_a_claim() {
        assert_eq!(claimed_by(Some("cli")), "client-claimed:cli");
        assert_eq!(claimed_by(None), "client-claimed:unnamed");
        assert_eq!(claimed_by(Some("a\nb")), "client-claimed:ab");
    }
}
