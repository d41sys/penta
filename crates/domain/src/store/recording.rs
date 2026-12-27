//! Whether traffic is being written down: a full or failing disk must be told, not swallowed.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use super::WorkspaceStore;
use crate::blobs::BlobError;

/// Free space under which the person is warned, before writing starts to fail.
pub const LOW_DISK_BYTES: u64 = 1024 * 1024 * 1024;

/// What recording has lost since the workspace was opened.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecordingStatus {
    /// Why writing fails now; `None` once it works again.
    pub fault: Option<String>,
    /// Exchanges and WebSocket messages that happened and could not be written.
    pub lost: u64,
    /// Bodies that could not be written; their exchanges are in History without them.
    pub lost_bodies: u64,
    /// Requests the proxy did not forward because it could not have recorded them.
    pub refused: u64,
}

impl RecordingStatus {
    /// What went unrecorded, in one line for a person.
    #[must_use]
    pub fn losses(&self) -> String {
        format!(
            "{} exchange(s) and {} body(ies) not recorded, {} request(s) refused",
            self.lost, self.lost_bodies, self.refused
        )
    }
}

#[derive(Debug, Default)]
pub(super) struct Health {
    /// The workspace folder, for its disk's free space; `None` in memory.
    dir: Option<PathBuf>,
    counts: Mutex<Counts>,
}

#[derive(Debug, Default)]
struct Counts {
    /// Kept apart, so that rows which still fit do not call a failing body store healthy.
    rows: Option<String>,
    bodies: Option<String>,
    lost: u64,
    lost_bodies: u64,
    refused: u64,
}

impl Health {
    pub(super) fn in_dir(dir: Option<&Path>) -> Self {
        Self {
            dir: dir.map(Path::to_path_buf),
            counts: Mutex::default(),
        }
    }

    fn counts(&self) -> std::sync::MutexGuard<'_, Counts> {
        self.counts.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// How a row write that failed is counted.
#[derive(Clone, Copy)]
pub(super) enum Unwritten {
    /// The exchange happened.
    Lost,
    /// Nothing was sent yet, and the sender will not send.
    Refused,
}

impl WorkspaceStore {
    /// Note how a write of a traffic row or frame ended, and pass it on.
    pub(super) fn noted<T, E: std::fmt::Display>(
        &self,
        written: Result<T, E>,
        unwritten: Unwritten,
    ) -> Result<T, E> {
        let mut counts = self.health.counts();
        match &written {
            Ok(_) => counts.rows = None,
            Err(err) => {
                counts.rows = Some(err.to_string());
                match unwritten {
                    Unwritten::Lost => counts.lost += 1,
                    Unwritten::Refused => counts.refused += 1,
                }
            }
        }
        written
    }

    /// Note how writing a body to the blob store ended. Only the disk failing counts: a body
    /// over a configured limit is said on its own exchange.
    pub fn note_body_write(&self, failed: Option<&BlobError>) {
        let mut counts = self.health.counts();
        match failed {
            None => counts.bodies = None,
            Some(BlobError::Io(err)) => {
                counts.bodies = Some(err.to_string());
                counts.lost_bodies += 1;
            }
            Some(_) => {}
        }
    }

    /// A request was not sent because its body could not be written: a refusal, not a body
    /// missing from History.
    pub fn refused_for_body(&self) {
        let mut counts = self.health.counts();
        counts.lost_bodies = counts.lost_bodies.saturating_sub(1);
        counts.refused += 1;
    }

    #[must_use]
    pub fn recording_status(&self) -> RecordingStatus {
        let counts = self.health.counts();
        RecordingStatus {
            fault: counts.rows.clone().or_else(|| counts.bodies.clone()),
            lost: counts.lost,
            lost_bodies: counts.lost_bodies,
            refused: counts.refused,
        }
    }

    /// The free bytes of the workspace's disk, when they are fewer than [`LOW_DISK_BYTES`].
    #[must_use]
    pub fn low_disk_space(&self) -> Option<u64> {
        let free = crate::disk::free_bytes(self.health.dir.as_deref()?)?;
        (free < LOW_DISK_BYTES).then_some(free)
    }
}

/// Turns successive readings into the few things worth telling a person: each once, when it
/// starts.
#[derive(Debug, Default)]
pub struct RecordingWatch {
    failing: bool,
    low: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordingNotice {
    /// Writing started to fail, and why.
    Failing(String),
    /// Writing works again.
    Resumed,
    /// The disk is nearly full: this many bytes are left.
    LowSpace(u64),
}

impl RecordingWatch {
    pub fn observe(&mut self, status: &RecordingStatus, low: Option<u64>) -> Vec<RecordingNotice> {
        let mut notices = Vec::new();
        match &status.fault {
            Some(why) if !self.failing => notices.push(RecordingNotice::Failing(why.clone())),
            None if self.failing => notices.push(RecordingNotice::Resumed),
            _ => {}
        }
        if let Some(free) = low.filter(|_| !self.low && status.fault.is_none()) {
            notices.push(RecordingNotice::LowSpace(free));
        }
        self.failing = status.fault.is_some();
        self.low = low.is_some();
        notices
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{TrafficRecord, WebSocketFrameRecord};

    #[test]
    fn a_full_disk_is_counted_told_once_and_over_when_writing_works_again()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let db = dir.path().join("workspace.sqlite");
        let store = WorkspaceStore::open(&db)?;
        let record = TrafficRecord {
            method: "GET".to_string(),
            host: "a.test".to_string(),
            path: "/".to_string(),
            request_headers_json: "[]".to_string(),
            response_headers_json: "[]".to_string(),
            ..TrafficRecord::default()
        };
        let exchange = store.record_traffic(&record)?;
        let other = rusqlite::Connection::open(&db)?;
        other.execute_batch(
            "CREATE TRIGGER t BEFORE INSERT ON traffic_exchanges
             BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END;
             CREATE TRIGGER f BEFORE INSERT ON websocket_frames
             BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END;",
        )?;
        let mut watch = RecordingWatch::default();
        let mut told = Vec::new();
        let frame = WebSocketFrameRecord {
            traffic_id: Some(exchange),
            direction: "client_to_server".to_string(),
            opcode: "text".to_string(),
            id: 0,
            timestamp_ms: 1,
            payload_preview: String::new(),
            payload_blob_hash: None,
            connection_id: None,
            payload_len: None,
            compressed_len: None,
            edited: false,
        };
        for _ in 0..3 {
            assert!(store.clone().record_traffic(&record).is_err());
            assert!(store.record_ws_frame(&frame).is_err());
            told.extend(watch.observe(&store.recording_status(), None));
        }
        assert_eq!(store.recording_status().lost, 6);
        assert!(
            matches!(told.as_slice(), [RecordingNotice::Failing(why)] if why.contains("full")),
            "{told:?}"
        );

        other.execute_batch("DROP TRIGGER t; DROP TRIGGER f;")?;
        store.record_traffic(&record)?;
        assert_eq!(
            watch.observe(&store.recording_status(), None),
            [RecordingNotice::Resumed]
        );
        assert_eq!(store.recording_status().lost, 6);
        Ok(())
    }
}
