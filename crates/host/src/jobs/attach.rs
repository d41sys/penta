//! Following a job: replay what it logged, then what it logs next.

use std::collections::VecDeque;

use domain::{JobEventRow, WorkspaceStore};
use tokio::sync::broadcast;

/// Frames a running job sends to whoever is attached. Logged events carry their sequence
/// number; streamed text does not and is not logged.
#[derive(Debug, Clone)]
pub enum LiveFrame {
    Event(JobEventRow),
    Text(String),
    /// The job will log nothing more for now: `finished` or `paused`.
    End(&'static str),
}

/// What an attachment yields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamItem {
    Event(JobEventRow),
    Text(String),
    /// The stream is over: `finished`, `paused` or `lagged`.
    Ended(&'static str),
}

const BACKLOG_PAGE: usize = 500;

/// One attachment: the events after a sequence number, then the live ones, with none missing
/// and none twice.
#[derive(Debug)]
pub struct JobStream {
    job_id: String,
    store: WorkspaceStore,
    backlog: VecDeque<JobEventRow>,
    last_seq: i64,
    rx: broadcast::Receiver<LiveFrame>,
    /// The job is not running and will log nothing more: end once the backlog is read.
    end_after_backlog: Option<&'static str>,
}

impl JobStream {
    /// `rx` must have been subscribed before the backlog is read. `end_after_backlog` is the
    /// end reason when the job is already over (or paused).
    pub(crate) fn new(
        job_id: String,
        store: WorkspaceStore,
        since_seq: i64,
        rx: broadcast::Receiver<LiveFrame>,
        end_after_backlog: Option<&'static str>,
    ) -> Self {
        Self {
            job_id,
            store,
            backlog: VecDeque::new(),
            last_seq: since_seq,
            rx,
            end_after_backlog,
        }
    }

    fn refill(&mut self) {
        if let Ok(rows) = self
            .store
            .job_events_since(&self.job_id, self.last_seq, BACKLOG_PAGE)
        {
            self.backlog.extend(rows);
        }
    }

    /// The next item. Waits for a live frame once the backlog is read.
    pub async fn next(&mut self) -> StreamItem {
        loop {
            if self.backlog.is_empty() {
                self.refill();
            }
            if let Some(row) = self.backlog.pop_front() {
                self.last_seq = row.seq;
                return StreamItem::Event(row);
            }
            if let Some(reason) = self.end_after_backlog {
                return StreamItem::Ended(reason);
            }
            match self.rx.recv().await {
                // Logged before the backlog was read, or while it was: already delivered.
                Ok(LiveFrame::Event(row)) if row.seq <= self.last_seq => {}
                Ok(LiveFrame::Event(row)) => {
                    if row.seq == self.last_seq + 1 {
                        self.last_seq = row.seq;
                        return StreamItem::Event(row);
                    }
                    // A gap: read the missing rows from the log instead.
                    self.refill();
                }
                Ok(LiveFrame::Text(text)) => return StreamItem::Text(text),
                Ok(LiveFrame::End(reason)) => {
                    // Deliver whatever was logged before the end first.
                    self.end_after_backlog = Some(reason);
                }
                Err(broadcast::error::RecvError::Lagged(_)) => return StreamItem::Ended("lagged"),
                Err(broadcast::error::RecvError::Closed) => {
                    self.end_after_backlog = Some("finished");
                }
            }
        }
    }

    /// The highest sequence number delivered.
    #[must_use]
    pub fn last_seq(&self) -> i64 {
        self.last_seq
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn row(seq: i64) -> JobEventRow {
        JobEventRow {
            job_id: "j".into(),
            seq,
            ts_ms: seq,
            kind: "e".into(),
            payload_json: "{}".into(),
        }
    }

    fn logged(store: &WorkspaceStore, tx: &broadcast::Sender<LiveFrame>) -> i64 {
        let seq = store.append_job_event("j", 1, "e", "{}").unwrap();
        let _ = tx.send(LiveFrame::Event(row(seq)));
        seq
    }

    async fn seqs(stream: &mut JobStream, n: usize) -> Vec<i64> {
        let mut out = Vec::new();
        while out.len() < n {
            match stream.next().await {
                StreamItem::Event(r) => out.push(r.seq),
                other => panic!("unexpected {other:?}"),
            }
        }
        out
    }

    #[tokio::test]
    async fn the_backlog_then_the_live_events_arrive_once_each_in_order() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        let (tx, _) = broadcast::channel(16);
        for _ in 0..3 {
            logged(&store, &tx);
        }
        // Subscribed before reading, so events 4 and 5 are both in the log and in the channel.
        let rx = tx.subscribe();
        logged(&store, &tx);
        logged(&store, &tx);
        let mut stream = JobStream::new("j".into(), store.clone(), 1, rx, None);
        assert_eq!(seqs(&mut stream, 4).await, vec![2, 3, 4, 5]);
        logged(&store, &tx);
        assert_eq!(seqs(&mut stream, 1).await, vec![6]);
        assert_eq!(stream.last_seq(), 6);
    }

    #[tokio::test]
    async fn a_missed_live_frame_is_filled_from_the_log() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        let (tx, _) = broadcast::channel(16);
        let rx = tx.subscribe();
        let mut stream = JobStream::new("j".into(), store.clone(), 0, rx, None);
        logged(&store, &tx);
        // Event 2 is logged but its frame never reaches the stream.
        store.append_job_event("j", 1, "e", "{}").unwrap();
        logged(&store, &tx);
        assert_eq!(seqs(&mut stream, 3).await, vec![1, 2, 3]);
    }

    #[tokio::test]
    async fn a_reader_that_falls_behind_is_told_it_lagged() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        let (tx, _) = broadcast::channel(4);
        let rx = tx.subscribe();
        let mut stream = JobStream::new("j".into(), store.clone(), 0, rx, None);
        for _ in 0..20 {
            let _ = tx.send(LiveFrame::Text("x".into()));
        }
        assert_eq!(stream.next().await, StreamItem::Ended("lagged"));
    }

    #[tokio::test]
    async fn a_finished_job_ends_after_its_backlog() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        let (tx, _) = broadcast::channel(4);
        logged(&store, &tx);
        let mut stream = JobStream::new("j".into(), store, 0, tx.subscribe(), Some("finished"));
        assert!(matches!(stream.next().await, StreamItem::Event(_)));
        assert_eq!(stream.next().await, StreamItem::Ended("finished"));
    }
}
