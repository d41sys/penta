//! History rows for live proxy exchanges while they are in flight.
//!
//! A row is written `Pending` when the request goes upstream (or is held at Intercept) and is
//! finished exactly once: completed with the response, dropped at Intercept, or failed. A row
//! whose exchange is abandoned (proxy error response, client gone, task cancelled) fails when
//! its [`InFlight`] is dropped, so no row stays pending while the process runs.

use std::borrow::Cow;
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use domain::{
    Actor, EventKind, HeaderList, TrafficRecord, TrafficScheme, TrafficState, TrafficTool,
};
use http_body_util::{BodyExt, Either};
use hyper::Response;
use serde_json::json;

use crate::relay::ProxyBody;
use crate::{ProxyState, encoding, maybe_store_blob, now_ms};

/// Longest proxy error text kept as a failure reason.
const MAX_REASON_CHARS: usize = 512;
/// Dropped mid-exchange: the client left, or Penta quit and took the task with it.
const CLIENT_GONE_REASON: &str =
    "the client disconnected or Penta stopped before the response ended";

/// History label for a hyper protocol version: "HTTP/1.0" | "HTTP/1.1" | "HTTP/2" | ...
#[must_use]
pub(crate) fn version_label(version: hyper::Version) -> &'static str {
    match version {
        hyper::Version::HTTP_09 => "HTTP/0.9",
        hyper::Version::HTTP_10 => "HTTP/1.0",
        hyper::Version::HTTP_2 => "HTTP/2",
        hyper::Version::HTTP_3 => "HTTP/3",
        _ => "HTTP/1.1",
    }
}

/// The request as it stands when the exchange starts.
pub(crate) struct ExchangeStart<'a> {
    pub scheme: &'a str,
    pub host_port: &'a str,
    pub method: &'a str,
    pub path_and_query: &'a str,
    pub headers: &'a HeaderList,
    pub body: &'a [u8],
    /// Why the request has a body that `body` does not hold.
    pub body_omitted: Option<&'a str>,
    pub tool: TrafficTool,
    pub http_version: &'static str,
}

/// Holds the pending row of the exchange being forwarded, if it is recorded.
#[derive(Default)]
pub(crate) struct InFlightSlot(Option<InFlight>);

impl InFlightSlot {
    /// Write the pending row and announce it.
    ///
    /// # Errors
    /// Why the exchange cannot be recorded; the caller refuses the request, so that nothing
    /// reaches a target without a record of it.
    pub(crate) fn begin(
        &mut self,
        state: &Arc<ProxyState>,
        start: &ExchangeStart<'_>,
    ) -> Result<(), String> {
        let cannot_record = |why: &dyn std::fmt::Display| {
            format!(
                "Penta did not send this request: it cannot record it ({why}). Free disk \
                 space or make the workspace writable; sending resumes by itself."
            )
        };
        let body = Bytes::copy_from_slice(start.body);
        // Pinned from writing the body until the pending row names it.
        let blob_pin = domain::blobs::pin();
        let (request_blob_hash, unstored) = match maybe_store_blob(state, &body, &blob_pin) {
            Ok(hash) => (hash, start.body_omitted.unwrap_or_default().to_string()),
            // The disk failed: a request whose body cannot be kept is not sent.
            Err(err @ domain::BlobError::Io(_)) => {
                state.store.refused_for_body();
                return Err(cannot_record(&err));
            }
            Err(err) => (None, format!("request body not stored: {err}")),
        };
        let record = TrafficRecord {
            id: 0,
            timestamp_ms: now_ms(),
            method: start.method.to_string(),
            host: start.host_port.to_string(),
            path: start.path_and_query.to_string(),
            status_code: 0,
            request_blob_hash,
            response_blob_hash: None,
            request_headers_json: start.headers.to_json(),
            response_headers_json: HeaderList::new().to_json(),
            scheme: TrafficScheme::from_scheme(start.scheme),
            tool: start.tool,
            http_version: start.http_version.to_string(),
            state: TrafficState::Pending,
            state_reason: unstored.clone(),
            request_body_missing: !unstored.is_empty(),
        };
        let req_text = encoding::decode_body_for_text(
            start.headers.get_joined("content-encoding").as_deref(),
            &body,
        );
        let recorded = state.store.begin_traffic(&record, &req_text);
        drop(blob_pin);
        let traffic_id = recorded.map_err(|err| {
            if err.is_busy() {
                format!(
                    "Penta did not send this request: another process holds the workspace \
                     database, so it cannot be recorded ({err}). Send it again."
                )
            } else {
                cannot_record(&err)
            }
        })?;
        state.bus.publish_with_payload(
            Actor::System,
            EventKind::TrafficExchangeStarted,
            format!(
                "{} {}{} -> pending",
                record.method, record.host, record.path
            ),
            json!({
                "traffic_id": traffic_id,
                "timestamp_ms": record.timestamp_ms,
                "method": record.method,
                "host": record.host,
                "path": record.path,
                "scheme": start.scheme,
                "tool": record.tool,
                "http_version": record.http_version,
                "state": TrafficState::Pending,
            }),
        );
        self.0 = Some(InFlight {
            state: Arc::clone(state),
            traffic_id,
            started: Instant::now(),
            finished: false,
            unstored,
            note: None,
        });
        Ok(())
    }

    /// Write the request as Intercept changed it on its row, before it is sent.
    ///
    /// # Errors
    /// Why it cannot be recorded; the caller refuses the request.
    pub(crate) fn edited_request(
        &mut self,
        method: &str,
        path_and_query: &str,
        headers: &HeaderList,
        body: &[u8],
    ) -> Result<(), String> {
        let Some(row) = &mut self.0 else {
            return Ok(());
        };
        let cannot = |why: &dyn std::fmt::Display| {
            format!(
                "Penta did not send this request: it cannot record the edited request ({why}). \
                 Free disk space or make the workspace writable."
            )
        };
        let store = &row.state.store;
        // Gone when History was cleared meanwhile.
        let Some(mut record) = store
            .get_traffic_by_id(row.traffic_id)
            .map_err(|err| cannot(&err))?
        else {
            return Ok(());
        };
        let body = Bytes::copy_from_slice(body);
        // Pinned until the row names it.
        let pin = domain::blobs::pin();
        let (hash, unstored) = match maybe_store_blob(&row.state, &body, &pin) {
            Ok(hash) => (hash, String::new()),
            Err(err @ domain::BlobError::Io(_)) => {
                store.refused_for_body();
                return Err(cannot(&err));
            }
            // Over a configured limit: sent, and the row says so.
            Err(err) => (None, format!("request body not stored: {err}")),
        };
        record.method = method.to_string();
        record.path = path_and_query.to_string();
        record.request_headers_json = headers.to_json();
        record.request_blob_hash = hash;
        record.request_body_missing = !unstored.is_empty();
        record.state_reason.clone_from(&unstored);
        let req_text = encoding::decode_body_for_text(
            headers.get_joined("content-encoding").as_deref(),
            &body,
        );
        let written = store.edit_pending_request(row.traffic_id, &record, &req_text);
        drop(pin);
        if !matches!(written, Ok(true)) {
            // Nothing names the body just written.
            if let Some(hash) = record.request_blob_hash {
                let _ = store.discard_blobs(&[hash], &row.state.blobs);
            }
            return written.map(drop).map_err(|err| cannot(&err));
        }
        row.unstored = unstored;
        // The same exchange again, so that whoever shows the row reads it once more.
        row.state.bus.publish_with_payload(
            Actor::System,
            EventKind::TrafficExchangeStarted,
            format!(
                "{method} {}{path_and_query} -> pending, edited",
                record.host
            ),
            json!({ "traffic_id": row.traffic_id, "arriving": true }),
        );
        Ok(())
    }

    /// Say `note` on the row, after what it says already, however it ends.
    pub(crate) fn note(&mut self, note: String) {
        if let Some(pending) = &mut self.0 {
            match &mut pending.note {
                Some(said) => {
                    said.push_str("; ");
                    said.push_str(&note);
                }
                none => *none = Some(note),
            }
        }
    }

    /// The pending row, for the code path that finishes it.
    pub(crate) fn take(&mut self) -> Option<InFlight> {
        self.0.take()
    }

    /// The exchange ended with `resp` while its row was still pending: the proxy answered on
    /// its own (policy, upstream or hook error), so the row fails with that answer as reason.
    pub(crate) async fn fail_with_response(
        &mut self,
        resp: Response<ProxyBody>,
    ) -> Response<ProxyBody> {
        let Some(pending) = self.0.take() else {
            return resp;
        };
        // An event stream takes its row with it, so only a whole answer can be left here.
        let (parts, body) = resp.into_parts();
        let body = match body {
            Either::Left(body) => match body.collect().await {
                Ok(collected) => collected.to_bytes(),
                Err(never) => match never {},
            },
            Either::Right(stream) => {
                self.0 = Some(pending);
                return Response::from_parts(parts, Either::Right(stream));
            }
        };
        let text = String::from_utf8_lossy(&body);
        let reason: String = format!("{}: {}", parts.status, text.trim())
            .chars()
            .take(MAX_REASON_CHARS)
            .collect();
        pending.fail(&reason);
        Response::from_parts(parts, crate::relay::full(body))
    }
}

/// A pending History row; finish it with one of the consuming methods.
pub(crate) struct InFlight {
    state: Arc<ProxyState>,
    traffic_id: i64,
    started: Instant,
    finished: bool,
    /// Why the request body is missing from the pending row; empty when it is there.
    unstored: String,
    /// Something the row says whatever becomes of the exchange.
    note: Option<String>,
}

/// What became of a pending row the finished exchange was written to.
pub(crate) enum Completion {
    /// The row now holds the exchange.
    Recorded(i64),
    /// The row was gone (History cleared) or already finished elsewhere.
    Gone,
    /// Writing failed; the row failed without a response.
    Failed,
}

impl InFlight {
    fn elapsed_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// `record` with what the row is to say whatever becomes of the exchange.
    fn noted<'a>(&self, record: &'a TrafficRecord) -> Cow<'a, TrafficRecord> {
        let Some(note) = &self.note else {
            return Cow::Borrowed(record);
        };
        let mut record = record.clone();
        if !record.state_reason.is_empty() {
            record.state_reason.push_str("; ");
        }
        record.state_reason.push_str(note);
        Cow::Owned(record)
    }

    /// Show on the still pending row what has come of a response that has not ended; `record`
    /// is `Pending`. [`InFlight::complete`] replaces it. `false` when the row was not written,
    /// which leaves the bodies `record` names to the caller.
    pub(crate) fn show_arriving(
        &mut self,
        record: &TrafficRecord,
        req_text: &str,
        resp_text: &str,
    ) -> bool {
        let record = self.noted(record);
        let duration = Some(self.elapsed_ms());
        let store = &self.state.store;
        if !matches!(
            store.show_arriving_traffic(self.traffic_id, &record, req_text, resp_text, duration),
            Ok(true)
        ) {
            return false;
        }
        // The same exchange again, so that whoever shows the row reads it once more.
        self.state.bus.publish_with_payload(
            Actor::System,
            EventKind::TrafficExchangeStarted,
            format!(
                "{} {}{} -> {}, still arriving",
                record.method, record.host, record.path, record.status_code
            ),
            json!({ "traffic_id": self.traffic_id, "arriving": true }),
        );
        true
    }

    /// Replace the pending row with the finished exchange (`record.state` is `Complete`, or
    /// `Dropped` when the response was dropped at Intercept). On [`Completion::Recorded`] the
    /// caller runs passive checks and publishes the capture.
    pub(crate) fn complete(
        mut self,
        record: &TrafficRecord,
        req_text: &str,
        resp_text: &str,
        duration_ms: u64,
    ) -> Completion {
        self.finished = true;
        let record = self.noted(record);
        match self.state.store.complete_traffic(
            self.traffic_id,
            &record,
            req_text,
            resp_text,
            Some(duration_ms),
        ) {
            Ok(true) => Completion::Recorded(self.traffic_id),
            Ok(false) => Completion::Gone,
            // Never leave the row pending: it fails, with why, as a row without a response.
            Err(err) => {
                self.fail_row(&format!("recording the response failed: {err}"));
                Completion::Failed
            }
        }
    }

    /// The operator dropped the request at Intercept: the row keeps the request, no response.
    pub(crate) fn drop_request(mut self, reason: &str) {
        self.finished = true;
        let reason = if reason.trim().is_empty() {
            "request dropped at Intercept".to_string()
        } else {
            format!("request dropped at Intercept: {}", reason.trim())
        };
        let Ok(Some(row)) =
            self.finish_row(TrafficState::Dropped, &self.reason_with_unstored(&reason))
        else {
            return;
        };
        self.state.bus.publish_with_payload(
            Actor::System,
            EventKind::TrafficExchangeCaptured,
            format!(
                "{} {}{} -> dropped at Intercept",
                row.method, row.host, row.path
            ),
            json!({
                "traffic_id": self.traffic_id,
                "method": row.method,
                "host": row.host,
                "path": row.path,
                "status": 0,
                "dropped": true,
                "state": TrafficState::Dropped,
            }),
        );
    }

    /// The exchange ended without a response.
    pub(crate) fn fail(mut self, reason: &str) {
        self.finished = true;
        self.fail_row(reason);
    }

    /// `reason`, and that the row has no request body when it could not be stored.
    fn reason_with_unstored(&self, reason: &str) -> String {
        [
            Some(reason),
            Some(self.unstored.as_str()),
            self.note.as_deref(),
        ]
        .into_iter()
        .flatten()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("; ")
    }

    /// Fail the row. One that already shows part of a response keeps what it says about it: that
    /// text is what marks the part as cut. Showing the part replaced why the request body is
    /// missing, so that is said again.
    fn fail_row(&self, reason: &str) {
        let reason = match self.state.store.get_traffic_by_id(self.traffic_id) {
            Ok(Some(row)) if row.status_code != 0 => {
                let said = if row.request_body_missing && !row.state_reason.contains(&self.unstored)
                {
                    format!("{}; {}", row.state_reason, self.unstored)
                } else {
                    row.state_reason
                };
                format!("{said}; {reason}")
            }
            _ => self.reason_with_unstored(reason),
        };
        let Ok(Some(row)) = self.finish_row(TrafficState::Failed, &reason) else {
            return;
        };
        self.state.bus.publish_with_payload(
            Actor::System,
            EventKind::TrafficExchangeFailed,
            format!(
                "{} {}{} -> failed: {reason}",
                row.method, row.host, row.path
            ),
            json!({
                "traffic_id": self.traffic_id,
                "method": row.method,
                "host": row.host,
                "path": row.path,
                "state": TrafficState::Failed,
                "reason": reason,
            }),
        );
    }

    /// Finish the pending row in `state`; `Ok(Some(row))` when this call finished it.
    fn finish_row(
        &self,
        state: TrafficState,
        reason: &str,
    ) -> Result<Option<TrafficRecord>, domain::StoreError> {
        let store = &self.state.store;
        if !store.finish_pending_traffic(self.traffic_id, state, reason, Some(self.elapsed_ms()))? {
            return Ok(None);
        }
        store.get_traffic_by_id(self.traffic_id)
    }
}

impl Drop for InFlight {
    /// Unfinished when dropped: the client went away (or the task was cancelled) mid-exchange.
    fn drop(&mut self) {
        if !self.finished {
            self.fail_row(CLIENT_GONE_REASON);
        }
    }
}
