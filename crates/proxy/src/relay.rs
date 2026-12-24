//! What the client is answered with, and the History row that says so. A response is normally
//! read whole; a `text/event-stream` never ends, so it is passed on as it arrives: not held at
//! Intercept, not given to body rules, recorded up to the capture limits and ended by Stop all.

use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use domain::store::TrafficProvenance;
use domain::{
    Actor, CUT_BODY_REASON, EventKind, HeaderList, TrafficRecord, TrafficScheme, TrafficState,
    TrafficTool,
};
use http_body_util::{BodyExt, Either, Full};
use hyper::body::{Body, Frame, Incoming};
use hyper::{Response, StatusCode};
use policy::ScopePolicy;
use policy::stop::{self, WorkKind};
use serde_json::json;
use tokio::sync::mpsc;

use crate::in_flight::{self, InFlight};
use crate::{
    HttpExchange, ProxyPipelineControls, ProxyState, ToolSource, encoding, maybe_store_blob,
    note_unverified_tls, passive, replay,
};

/// The longest line of an event stream held back to be searched for injected secrets.
const MAX_HELD_LINE: usize = 1024 * 1024;

const NOT_RECORDED: &str = "event stream: what arrived later is not recorded";

pub(crate) type ProxyBody = Either<Full<Bytes>, Streamed>;

pub(crate) fn full(bytes: impl Into<Bytes>) -> ProxyBody {
    Either::Left(Full::new(bytes.into()))
}

/// The client's side of a relayed stream. An error ends the connection without the final
/// chunk, so the client knows the response was cut.
pub(crate) struct Streamed(mpsc::Receiver<std::io::Result<Bytes>>);

impl Body for Streamed {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<Frame<Bytes>, std::io::Error>>> {
        self.0
            .poll_recv(cx)
            .map(|next| next.map(|chunk| chunk.map(Frame::data)))
    }
}

/// An exchange the upstream has answered, ready to be recorded once its body is known.
pub(crate) struct Exchange {
    pub state: Arc<ProxyState>,
    pub pipeline: Arc<ProxyPipelineControls>,
    pub policy: Arc<ScopePolicy>,
    /// The row written when the request went upstream; `None` when History does not record it.
    pub pending: Option<InFlight>,
    pub record_this: bool,
    pub started: Instant,
    pub ts_ms: i64,
    pub scheme: &'static str,
    pub upstream_tls: bool,
    pub host: String,
    pub host_port: String,
    pub port: u16,
    pub method: String,
    pub path_and_query: String,
    pub status_code: u16,
    pub request_headers: HeaderList,
    pub request_body: Bytes,
    pub response_headers: HeaderList,
    pub tool: TrafficTool,
    pub http_version: &'static str,
    pub edited: bool,
    pub remote_ip: String,
    pub upstream_cert_error: Option<String>,
    /// Why the row does not have everything, one reason each.
    pub notes: Vec<String>,
}

impl Exchange {
    /// Finish the History row with `response_body` and feed the passive checks, the Logger and
    /// the site map. Gives back the method and response headers for the answer to the client.
    pub(crate) fn record(
        self,
        response_body: &Bytes,
        dropped: Option<String>,
        failed: bool,
        duration_ms: u64,
    ) -> (String, HeaderList) {
        let Self {
            state,
            pipeline,
            policy,
            pending,
            record_this,
            started: _,
            ts_ms,
            scheme,
            upstream_tls,
            host,
            host_port,
            port,
            method,
            path_and_query,
            status_code,
            request_headers,
            request_body,
            response_headers,
            tool,
            http_version,
            edited,
            remote_ip,
            upstream_cert_error,
            notes,
        } = self;
        // Bodies are written only for an exchange History records (one with a pending row);
        // pass-through traffic leaves none on disk. Pinned from writing them until the row
        // names them: a History delete running meanwhile cannot remove a body it found
        // unreferenced a moment before.
        let blob_pin = domain::blobs::pin();
        let mut unstored = replay::Unstored::default();
        let mut store_body = |which: &str, body: &Bytes| {
            maybe_store_blob(&state, body, &blob_pin).unwrap_or_else(|err| {
                unstored.add(which, &err);
                None
            })
        };
        let (req_hash, resp_hash) = if pending.is_some() {
            (
                store_body("request", &request_body),
                store_body("response", response_body),
            )
        } else {
            (None, None)
        };
        let req_hash_missing = req_hash.is_none();
        // A row missing a body says why. It fails when the store could not take it, and stays
        // complete when the body is over a size limit.
        let exchange_state = if dropped.is_some() {
            TrafficState::Dropped
        } else if failed || !unstored.failed.is_empty() {
            TrafficState::Failed
        } else {
            TrafficState::Complete
        };
        let state_reason = dropped
            .into_iter()
            .chain(notes)
            .chain(unstored.notes.iter().cloned())
            .collect::<Vec<_>>()
            .join("; ");
        let record = TrafficRecord {
            id: 0,
            timestamp_ms: ts_ms,
            method: method.clone(),
            host: host_port.clone(),
            path: path_and_query.clone(),
            status_code,
            request_blob_hash: req_hash,
            response_blob_hash: resp_hash,
            request_headers_json: request_headers.to_json(),
            response_headers_json: response_headers.to_json(),
            scheme: TrafficScheme::from_scheme(scheme),
            tool,
            http_version: http_version.to_string(),
            state: exchange_state,
            state_reason,
            request_body_missing: pending.is_some() && req_hash_missing && !request_body.is_empty(),
        };
        let req_text = encoding::decode_body_for_text(
            request_headers.get_joined("content-encoding").as_deref(),
            &request_body,
        );
        let resp_text = encoding::decode_body_for_text(
            response_headers.get_joined("content-encoding").as_deref(),
            response_body,
        );
        let req_origin = request_headers.get("origin");
        let passive_ctx = passive::PassiveScanContext {
            status_code: Some(status_code),
            request_origin: req_origin,
            is_https: upstream_tls,
            set_cookie_headers: &[],
            timestamp_ms: ts_ms,
        };
        let completion = pending.map(|p| p.complete(&record, &req_text, &resp_text, duration_ms));
        drop(blob_pin);
        let completed = match completion {
            Some(in_flight::Completion::Recorded(id)) => Some(id),
            Some(in_flight::Completion::Gone) => {
                // The pending row was deleted meanwhile: nothing names the bodies just written.
                let written: Vec<String> = record
                    .request_blob_hash
                    .iter()
                    .chain(&record.response_blob_hash)
                    .cloned()
                    .collect();
                if !written.is_empty() {
                    let _ = state.store.discard_blobs(&written, &state.blobs);
                }
                None
            }
            Some(in_flight::Completion::Failed) | None => None,
        };
        let recorded_traffic_id = if let Some(traffic_id) = completed {
            let _ = state.store.set_traffic_provenance(
                traffic_id,
                &TrafficProvenance {
                    edited,
                    remote_ip,
                    listener_port: Some(state.listen_port),
                },
            );
            let _ = passive::scan_and_persist_passive_alerts_with_context(
                &state.store,
                traffic_id,
                &host_port,
                &path_and_query,
                &response_headers,
                &resp_text,
                &passive_ctx,
            );
            let _ = passive::extract_and_persist_sse_events(
                &state.store,
                traffic_id,
                &response_headers,
                &resp_text,
                ts_ms,
            );
            state.bus.publish_with_payload(
                Actor::System,
                EventKind::TrafficExchangeCaptured,
                format!("{method} {host_port}{path_and_query} -> {status_code}"),
                json!({
                    "traffic_id": traffic_id,
                    "method": method,
                    "host": host_port,
                    "path": path_and_query,
                    "status": status_code,
                    "state": record.state,
                }),
            );
            if !unstored.notes.is_empty() {
                state.bus.publish(
                    Actor::System,
                    EventKind::AssetUpdated,
                    format!(
                        "{method} {host_port}{path_and_query}: {}",
                        record.state_reason
                    ),
                );
            }
            Some(traffic_id)
        } else {
            None
        };
        if let (Some(id), Some(err)) = (recorded_traffic_id, upstream_cert_error.as_deref()) {
            note_unverified_tls(&state.store, id, err);
        }

        // 6. Record live exchange into attached SuiteLogger (Proxy) and SiteMapTree
        if record_this && (pipeline.suite_logger.is_some() || pipeline.site_map.is_some()) {
            let exchange = HttpExchange {
                id: recorded_traffic_id.map(|id| id.to_string()),
                timestamp_ms: ts_ms,
                scheme: scheme.to_string(),
                host,
                port,
                method: method.to_ascii_uppercase(),
                path: path_and_query,
                request_headers,
                request_body: request_body.to_vec(),
                status_code: Some(status_code),
                response_headers: response_headers.clone(),
                response_body: response_body.to_vec(),
                duration_ms,
            };
            pipeline.record_suite_exchange(ToolSource::Proxy, &exchange, &policy, None);
        }

        (method, response_headers)
    }
}

/// Answer with the event stream `upstream` as it arrives.
pub(crate) fn stream(
    exchange: Exchange,
    upstream: Incoming,
    redactor: Option<protect::ResponseRedactor>,
    status: StatusCode,
    client_headers: &HeaderList,
) -> Response<ProxyBody> {
    let mut answer = Response::builder().status(status);
    for (name, value) in client_headers.iter() {
        answer = answer.header(name, value);
    }
    let (tx, rx) = mpsc::channel(16);
    tokio::spawn(relay(exchange, upstream, redactor, tx));
    answer
        .body(Either::Right(Streamed(rx)))
        .unwrap_or_else(|_| {
            let mut failed = Response::new(full("response build failed"));
            *failed.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
            failed
        })
}

/// Turns the upstream's chunks into what may be shown: with injected secrets, whole lines only,
/// so that an echo split over two chunks is still found.
struct Scrub {
    redactor: Option<protect::ResponseRedactor>,
    held: Vec<u8>,
}

impl Scrub {
    fn push(&mut self, chunk: Bytes) -> Result<Bytes, String> {
        let Some(redactor) = &self.redactor else {
            return Ok(chunk);
        };
        self.held.extend_from_slice(&chunk);
        let end = self
            .held
            .iter()
            .rposition(|b| matches!(b, b'\n' | b'\r'))
            .map_or(0, |at| at + 1);
        if self.held.len() - end > MAX_HELD_LINE {
            return Err(format!(
                "a line of the event stream passed {MAX_HELD_LINE} bytes, too long to search for injected secrets"
            ));
        }
        let lines: Vec<u8> = self.held.drain(..end).collect();
        Ok(redactor.redact_bytes(&lines).0.into())
    }

    fn rest(&mut self) -> Bytes {
        let Some(redactor) = &self.redactor else {
            return Bytes::new();
        };
        redactor
            .redact_bytes(&std::mem::take(&mut self.held))
            .0
            .into()
    }
}

/// The row of a stream still being captured.
struct Capture {
    exchange: Exchange,
    bytes: Vec<u8>,
}

impl Capture {
    /// Record what was captured, with what `ended` it when that was not the server.
    fn finish(mut self, ended: Option<String>, failed: bool) {
        self.exchange.notes.extend(ended);
        let duration_ms = u64::try_from(self.exchange.started.elapsed().as_millis()).unwrap_or(0);
        self.exchange
            .record(&Bytes::from(self.bytes), None, failed, duration_ms);
    }
}

async fn relay(
    exchange: Exchange,
    mut upstream: Incoming,
    redactor: Option<protect::ResponseRedactor>,
    client: mpsc::Sender<std::io::Result<Bytes>>,
) {
    let work = stop::begin(WorkKind::Request);
    let max_bytes = exchange.pipeline.sse_capture_max_bytes;
    let until = tokio::time::sleep(exchange.pipeline.sse_capture_duration);
    tokio::pin!(until);
    let mut scrub = Scrub {
        redactor,
        held: Vec::new(),
    };
    let mut capture = Some(Capture {
        exchange,
        bytes: Vec::new(),
    });
    // What cut the stream short, and whether that is a failure of the exchange.
    let mut cut = None;
    let mut ended = false;
    'relay: while !ended {
        let next = tokio::select! {
            biased;
            () = work.stopped() => {
                cut = Some(("the event stream was stopped by Stop all".to_string(), false));
                break;
            }
            () = client.closed() => break,
            () = &mut until, if capture.is_some() => {
                if let Some(capture) = capture.take() {
                    capture.finish(Some(NOT_RECORDED.to_string()), false);
                }
                continue;
            }
            next = upstream.frame() => next,
        };
        let chunk = match next {
            Some(Ok(frame)) => match frame.into_data() {
                Ok(data) => scrub.push(data),
                Err(_) => continue,
            },
            Some(Err(err)) => Err(format!("{CUT_BODY_REASON}: {err}")),
            None => {
                ended = true;
                Ok(scrub.rest())
            }
        };
        let chunk = match chunk {
            Ok(chunk) => chunk,
            Err(reason) => {
                cut = Some((reason, true));
                break;
            }
        };
        if chunk.is_empty() {
            continue;
        }
        if let Some(row) = &mut capture {
            let room = max_bytes.saturating_sub(row.bytes.len());
            row.bytes.extend_from_slice(&chunk[..chunk.len().min(room)]);
            if chunk.len() > room
                && let Some(row) = capture.take()
            {
                row.finish(
                    Some(format!(
                        "event stream: recorded the first {max_bytes} bytes"
                    )),
                    false,
                );
            }
        }
        // A client that stops reading must not keep the row open past the capture time.
        let send = client.send(Ok(chunk));
        tokio::pin!(send);
        loop {
            tokio::select! {
                biased;
                () = work.stopped() => {
                    cut = Some(("the event stream was stopped by Stop all".to_string(), false));
                    break 'relay;
                }
                sent = &mut send => match sent {
                    Ok(()) => break,
                    Err(_) => break 'relay,
                },
                () = &mut until, if capture.is_some() => {
                    if let Some(capture) = capture.take() {
                        capture.finish(Some(NOT_RECORDED.to_string()), false);
                    }
                }
            }
        }
    }
    let (reason, failed) = match cut {
        Some((reason, failed)) => {
            // A full channel must not keep the task: the client reads the error or the end.
            let _ = client.try_send(Err(std::io::Error::other(reason.clone())));
            (Some(reason), failed)
        }
        None => (None, false),
    };
    if let Some(capture) = capture {
        capture.finish(reason, failed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_split_over_two_chunks_of_a_stream_is_still_masked() {
        let mut scrub = Scrub {
            redactor: Some(protect::ResponseRedactor::from_secrets(vec![
                zeroize::Zeroizing::new("s3cretvalue".to_string()),
            ])),
            held: Vec::new(),
        };
        let mut shown = Vec::new();
        for chunk in ["data: a\ndata: s3cr", "etvalue\n\n", "data: s3cretvalue"] {
            shown.extend_from_slice(&scrub.push(Bytes::from(chunk)).unwrap_or_default());
        }
        shown.extend_from_slice(&scrub.rest());
        let shown = String::from_utf8_lossy(&shown);
        assert!(!shown.contains("s3cr"), "{shown}");
        assert!(shown.starts_with("data: a\ndata: "), "{shown}");
    }
}
