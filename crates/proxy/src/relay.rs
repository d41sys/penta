//! What the client is answered with, and the History row that says so. A response is passed on
//! as it arrives and History keeps its start, up to the capture limit; it is read whole first
//! only when something has to read it (Intercept, a body rule, a hook, an injected secret).
//! A `text/event-stream` never ends, so it is never read whole, its row is finished at the
//! capture limits, and Stop all ends it. So does the end of the lease of a secret it was asked
//! for with.

use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use bytes::Bytes;
use domain::store::TrafficProvenance;
use domain::{
    Actor, CAPTURE_CUT_REASON, CUT_BODY_REASON, EventKind, HeaderList, TrafficRecord,
    TrafficScheme, TrafficState, TrafficTool,
};
use http_body_util::{BodyExt, Either, Full};
use hyper::body::{Body, Frame, Incoming};
use hyper::{Response, StatusCode, Version};
use policy::ScopePolicy;
use policy::stop::Work;
use serde_json::json;
use tokio::sync::{mpsc, oneshot};

use crate::in_flight::{self, InFlight};
use crate::pool::Checkin;
use crate::reach::TimedBody;
use crate::{
    HttpExchange, ProxyPipelineControls, ProxyState, ToolSource, encoding, frame_response,
    maybe_store_blob, note_unverified_tls, passive, put_body, replay,
};

/// The longest line of an event stream held back to be searched for injected secrets.
const MAX_HELD_LINE: usize = 1024 * 1024;

/// How often the lease behind an open event stream is looked at.
const LEASE_CHECK: Duration = Duration::from_secs(5);

const NOT_RECORDED: &str = "event stream: what arrived later is not recorded";
/// How long the end of a body may take to follow the last byte its length promised.
const END_WAIT: Duration = Duration::from_millis(500);

pub(crate) type ProxyBody = Either<Full<Bytes>, Streamed>;

pub(crate) fn full(bytes: impl Into<Bytes>) -> ProxyBody {
    Either::Left(Full::new(bytes.into()))
}

/// A response body that is not in memory as a whole.
pub(crate) enum Streamed {
    /// Read by a task that records it. An error ends the connection without the final chunk, so
    /// the client knows the response was cut.
    Relayed {
        frames: mpsc::Receiver<Frame<Bytes>>,
        end: Option<oneshot::Receiver<Option<std::io::Error>>>,
    },
    /// The upstream's own body, for traffic that is not recorded.
    Direct(TimedBody<Incoming>),
}

impl Body for Streamed {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<Frame<Bytes>, std::io::Error>>> {
        use std::task::Poll;
        match &mut *self {
            Self::Direct(body) => std::pin::Pin::new(body).poll_frame(cx),
            Self::Relayed { frames, end } => match frames.poll_recv(cx) {
                Poll::Ready(Some(frame)) => Poll::Ready(Some(Ok(frame))),
                Poll::Pending => Poll::Pending,
                // All frames are out; how the body ended decides what the client is told.
                Poll::Ready(None) => {
                    let Some(ending) = end else {
                        return Poll::Ready(None);
                    };
                    let ended = std::task::ready!(std::future::Future::poll(
                        std::pin::Pin::new(ending),
                        cx
                    ));
                    *end = None;
                    Poll::Ready(match ended {
                        Ok(None) => None,
                        Ok(Some(err)) => Some(Err(err)),
                        Err(_) => Some(Err(std::io::Error::other("the response relay stopped"))),
                    })
                }
            },
        }
    }
}

/// The two ends of a relayed body: what the task writes to, and what the client reads.
struct Outlet {
    frames: mpsc::Sender<Frame<Bytes>>,
    end: oneshot::Sender<Option<std::io::Error>>,
}

fn outlet() -> (Outlet, Streamed) {
    let (frames, received) = mpsc::channel(16);
    let (end, ended) = oneshot::channel();
    let body = Streamed::Relayed {
        frames: received,
        end: Some(ended),
    };
    (Outlet { frames, end }, body)
}

fn answer(status: StatusCode, headers: &HeaderList, body: ProxyBody) -> Response<ProxyBody> {
    let mut answer = Response::builder().status(status);
    for (name, value) in headers.iter() {
        // As bytes: of text, `http` takes ASCII only.
        answer = answer.header(name, value.as_bytes());
    }
    answer.body(body).unwrap_or_else(|_| {
        let mut failed = Response::new(full("response build failed"));
        *failed.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
        failed
    })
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
    /// Penta made the response: it says nothing about the site, so nothing is looked for in it.
    pub answered_here: bool,
    pub remote_ip: String,
    pub upstream_cert_error: Option<String>,
    /// Why the row does not have everything, one reason each.
    pub notes: Vec<String>,
    /// Only the start of the response body is given to [`Exchange::record`].
    pub response_cut: bool,
}

impl Exchange {
    /// Show on the pending row what has come of a body that is still arriving. Passive checks
    /// wait for the whole of it: what is not there yet is not missing.
    fn show_so_far(&mut self, start: &[u8]) {
        let Some(pending) = &mut self.pending else {
            return;
        };
        let blob_pin = domain::blobs::pin();
        // Not noted as lost: the bodies are written again when the response has ended.
        let store = |body: &[u8]| {
            put_body(&self.state, &Bytes::copy_from_slice(body), &blob_pin)
                .ok()
                .flatten()
        };
        let request_blob_hash = store(&self.request_body);
        let state_reason = self
            .notes
            .iter()
            .cloned()
            .chain([format!(
                "{CAPTURE_CUT_REASON}: still arriving; the first {} bytes so far",
                start.len()
            )])
            .collect::<Vec<_>>()
            .join("; ");
        let record = TrafficRecord {
            id: 0,
            timestamp_ms: self.ts_ms,
            method: self.method.clone(),
            host: self.host_port.clone(),
            path: self.path_and_query.clone(),
            status_code: self.status_code,
            request_body_missing: request_blob_hash.is_none() && !self.request_body.is_empty(),
            request_blob_hash,
            response_blob_hash: store(start),
            request_headers_json: self.request_headers.to_json(),
            response_headers_json: self.response_headers.to_json(),
            scheme: TrafficScheme::from_scheme(self.scheme),
            tool: self.tool,
            http_version: self.http_version.to_string(),
            state: TrafficState::Pending,
            state_reason,
        };
        let req_text = encoding::decode_body_for_text(
            self.request_headers
                .get_joined("content-encoding")
                .as_deref(),
            &self.request_body,
        );
        let resp_text = encoding::decode_cut_body_for_text(
            self.response_headers
                .get_joined("content-encoding")
                .as_deref(),
            start,
        );
        if !pending.show_arriving(&record, &req_text, &resp_text)
            && let Some(hash) = record.response_blob_hash
        {
            // Removal waits for the pin.
            drop(blob_pin);
            let _ = self.state.store.discard_blobs(&[hash], &self.state.blobs);
        }
    }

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
            answered_here,
            remote_ip,
            upstream_cert_error,
            notes,
            response_cut,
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
        let coding = response_headers.get_joined("content-encoding");
        let resp_text = if response_cut {
            encoding::decode_cut_body_for_text(coding.as_deref(), response_body)
        } else {
            encoding::decode_body_for_text(coding.as_deref(), response_body)
        };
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
            if !answered_here {
                let _ = passive::scan_and_persist_passive_alerts_with_context(
                    &state.store,
                    traffic_id,
                    &host_port,
                    &path_and_query,
                    &response_headers,
                    &resp_text,
                    &passive_ctx,
                );
            }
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

/// The secrets filled into the request of an event stream.
pub(crate) struct Filled {
    pub redactor: protect::ResponseRedactor,
    /// The vault of the program they are lent to, and their handles.
    pub lent: Option<(Arc<protect::AgentVaultBroker>, Vec<String>)>,
}

/// Answer with the event stream `upstream` as it arrives; `work` is the request's.
pub(crate) fn stream(
    exchange: Exchange,
    work: Work,
    upstream: TimedBody<Incoming>,
    checkin: Checkin,
    filled: Option<Filled>,
    status: StatusCode,
    client_headers: &HeaderList,
) -> Response<ProxyBody> {
    let (client, body) = outlet();
    tokio::spawn(async move {
        // Held while the stream is open: it counts against its connection's window.
        let _checkin = checkin;
        relay(exchange, work, upstream, filled, client).await;
    });
    answer(status, client_headers, Either::Right(body))
}

/// A response on its way to the client as it arrives.
pub(crate) struct Download {
    /// What was read while the response still had to be held whole.
    pub prefix: Vec<u8>,
    pub upstream: TimedBody<Incoming>,
    pub upstream_version: Version,
    /// How much of the body History keeps.
    pub capture_limit: usize,
    pub checkin: Checkin,
}

/// Answer with `download` as it arrives and record its start; `work` is the request's.
pub(crate) fn pass_on(
    exchange: Exchange,
    work: Work,
    download: Download,
    status: StatusCode,
    client_headers: &HeaderList,
) -> Response<ProxyBody> {
    // No body to wait for (HEAD, 204, 304, a length of nothing): the row is written now,
    // because the client has the whole answer once it has the headers.
    if download.prefix.is_empty() && download.upstream.is_end_stream() {
        download.checkin.done();
        let duration_ms = u64::try_from(exchange.started.elapsed().as_millis()).unwrap_or(0);
        exchange.record(&Bytes::new(), None, false, duration_ms);
        return answer(status, client_headers, full(Bytes::new()));
    }
    let (client, body) = outlet();
    tokio::spawn(copy(exchange, work, download, client));
    answer(status, client_headers, Either::Right(body))
}

/// The start of a body, and how long the whole of it was.
struct Start {
    bytes: Vec<u8>,
    limit: usize,
    total: u64,
}

impl Start {
    fn add(&mut self, data: &[u8]) {
        self.total += data.len() as u64;
        let room = self.limit.saturating_sub(self.bytes.len());
        self.bytes.extend_from_slice(&data[..data.len().min(room)]);
    }
}

/// How a download ended.
enum Ending {
    /// The upstream sent all of it; these frames are still to be passed on.
    Complete(Vec<Frame<Bytes>>),
    /// The upstream broke off.
    Broken(String),
    ClientGone,
    Stopped,
}

async fn copy(mut exchange: Exchange, work: Work, download: Download, client: Outlet) {
    let Download {
        prefix,
        mut upstream,
        upstream_version,
        capture_limit,
        checkin,
    } = download;
    let expected = exchange
        .response_headers
        .get("content-length")
        .and_then(|v| v.trim().parse::<u64>().ok());
    let mut start = Start {
        bytes: Vec::new(),
        // Nothing is kept of an exchange History does not record.
        limit: if exchange.record_this {
            capture_limit
        } else {
            0
        },
        total: 0,
    };
    let mut first = (!prefix.is_empty()).then(|| Frame::data(Bytes::from(prefix)));
    // A body may take long or never end: its row shows what has come after the time an event
    // stream is given.
    let until = tokio::time::sleep(exchange.pipeline.sse_capture_duration);
    tokio::pin!(until);
    let mut waiting = true;
    let ending = 'copy: loop {
        let next = match first.take() {
            Some(frame) => Some(Ok(frame)),
            None => tokio::select! {
                biased;
                () = work.stopped() => break Ending::Stopped,
                () = client.frames.closed() => break Ending::ClientGone,
                () = &mut until, if waiting => {
                    waiting = false;
                    exchange.show_so_far(&start.bytes);
                    continue;
                }
                next = upstream.frame() => next,
            },
        };
        let frame = match next {
            Some(Ok(frame)) => frame,
            Some(Err(err)) => break Ending::Broken(err.to_string()),
            None => break Ending::Complete(Vec::new()),
        };
        let data = match frame.into_data() {
            Ok(data) => data,
            // Trailers close a body.
            Err(trailers) => break Ending::Complete(vec![trailers]),
        };
        start.add(&data);
        // The last data is held back until the row is written, so that whoever has the whole
        // response also finds it in History.
        if upstream.is_end_stream() || expected == Some(start.total) {
            // HTTP/2 may never say the stream has ended after the last byte it promised.
            let more = tokio::select! {
                biased;
                () = work.stopped() => break Ending::Stopped,
                () = client.frames.closed() => break Ending::ClientGone,
                more = tokio::time::timeout(END_WAIT, upstream.frame()) => more,
            };
            let mut last = vec![Frame::data(data)];
            match more {
                Ok(Some(Ok(frame))) => last.push(frame),
                Ok(Some(Err(err))) => break Ending::Broken(err.to_string()),
                Ok(None) | Err(_) => {}
            }
            break Ending::Complete(last);
        }
        let send = client.frames.send(Frame::data(data));
        tokio::pin!(send);
        loop {
            tokio::select! {
                biased;
                () = work.stopped() => break 'copy Ending::Stopped,
                sent = &mut send => match sent {
                    Ok(()) => break,
                    Err(_) => break 'copy Ending::ClientGone,
                },
                () = &mut until, if waiting => {
                    waiting = false;
                    exchange.show_so_far(&start.bytes);
                }
            }
        }
    };
    // A client that has every byte it was promised has not gone early.
    let ending = match ending {
        Ending::ClientGone if expected == Some(start.total) => Ending::Complete(Vec::new()),
        other => other,
    };

    let (failure, last) = match ending {
        Ending::Complete(last) => {
            checkin.done();
            (None, last)
        }
        Ending::Broken(err) => (
            Some(format!(
                "{CUT_BODY_REASON} after {} bytes: {err}",
                start.total
            )),
            Vec::new(),
        ),
        Ending::ClientGone => (
            Some(format!(
                "{CAPTURE_CUT_REASON}: the client went away after {} bytes",
                start.total
            )),
            Vec::new(),
        ),
        Ending::Stopped => (
            Some(format!(
                "{CAPTURE_CUT_REASON}: stopped by Stop all after {} bytes",
                start.total
            )),
            Vec::new(),
        ),
    };
    if failure.is_none() {
        frame_response(
            &mut exchange.response_headers,
            exchange.status_code,
            &exchange.method,
            usize::try_from(start.total).unwrap_or(usize::MAX),
            upstream_version,
        );
    }
    let kept = start.bytes.len() as u64;
    let whole = failure.as_ref().map_or(Some(start.total), |_| expected);
    let over = (kept < start.total).then(|| {
        let of = whole.map_or_else(String::new, |n| format!(" of {n}"));
        format!("{CAPTURE_CUT_REASON}: the first {kept}{of} bytes are kept")
    });
    exchange.response_cut = over.is_some() || failure.is_some();
    exchange.notes.extend(failure.clone());
    exchange.notes.extend(over);
    let duration_ms = u64::try_from(exchange.started.elapsed().as_millis()).unwrap_or(0);
    // Only a body the whole of which arrived, or was kept up to the limit, is complete.
    exchange.record(
        &Bytes::from(start.bytes),
        None,
        failure.is_some(),
        duration_ms,
    );

    // The target is done with it: how soon the client reads the rest is nothing to stop.
    drop(work);
    for frame in last {
        if client.frames.send(frame).await.is_err() {
            return;
        }
    }
    // Sent beside the frames: a client too slow to take them still learns the body was cut.
    let _ = client.end.send(failure.map(std::io::Error::other));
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

fn stopped_stream() -> String {
    format!("{CAPTURE_CUT_REASON}: the event stream was stopped by Stop all")
}

fn left_stream() -> String {
    format!("{CAPTURE_CUT_REASON}: the client left the event stream")
}

/// Ends, with why, once one of the secrets `lent` for a request may no longer be used.
async fn lease_end(
    lent: Option<(Arc<protect::AgentVaultBroker>, Vec<String>)>,
    (method, host_port, path): (String, String, String),
) -> String {
    let Some((vault, handles)) = lent else {
        return std::future::pending().await;
    };
    let asked = Arc::new((handles, method, host_port, path));
    loop {
        tokio::time::sleep(LEASE_CHECK).await;
        let (vault, asked) = (Arc::clone(&vault), Arc::clone(&asked));
        // Reads the workspace.
        let lasts = tokio::task::spawn_blocking(move || {
            let (handles, method, host_port, path) = &*asked;
            vault.still_lent(handles, method, host_port, path)
        });
        let why = match lasts.await {
            Ok(Ok(())) => continue,
            Ok(Err(why)) => why.to_string(),
            Err(_) => "its lease could not be checked".to_string(),
        };
        return format!("{CAPTURE_CUT_REASON}: the event stream was ended: {why}");
    }
}

async fn relay(
    exchange: Exchange,
    work: Work,
    mut upstream: TimedBody<Incoming>,
    filled: Option<Filled>,
    client: Outlet,
) {
    let (redactor, lent) = filled.map_or((None, None), |f| (Some(f.redactor), f.lent));
    let over = lease_end(
        lent,
        (
            exchange.method.clone(),
            exchange.host_port.clone(),
            // Without the query, as where the secret was filled in.
            exchange
                .path_and_query
                .split('?')
                .next()
                .unwrap_or_default()
                .to_string(),
        ),
    );
    tokio::pin!(over);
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
                cut = Some((stopped_stream(), true));
                break;
            }
            why = &mut over => {
                cut = Some((why, true));
                break;
            }
            () = client.frames.closed() => {
                cut = Some((left_stream(), true));
                break;
            }
            () = &mut until, if capture.is_some() => {
                if let Some(capture) = capture.take() {
                    capture.finish(Some(format!("{CAPTURE_CUT_REASON}: {NOT_RECORDED}")), false);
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
                        "{CAPTURE_CUT_REASON}: event stream: recorded the first {max_bytes} bytes"
                    )),
                    false,
                );
            }
        }
        // A client that stops reading must not keep the row open past the capture time.
        let send = client.frames.send(Frame::data(chunk));
        tokio::pin!(send);
        loop {
            tokio::select! {
                biased;
                () = work.stopped() => {
                    cut = Some((stopped_stream(), true));
                    break 'relay;
                }
                why = &mut over => {
                    cut = Some((why, true));
                    break 'relay;
                }
                sent = &mut send => match sent {
                    Ok(()) => break,
                    Err(_) => {
                        cut = Some((left_stream(), true));
                        break 'relay;
                    }
                },
                () = &mut until, if capture.is_some() => {
                    if let Some(capture) = capture.take() {
                        capture.finish(Some(format!("{CAPTURE_CUT_REASON}: {NOT_RECORDED}")), false);
                    }
                }
            }
        }
    }
    let (reason, failed) = match cut {
        Some((reason, failed)) => (Some(reason), failed),
        None => (None, false),
    };
    let _ = client.end.send(reason.clone().map(std::io::Error::other));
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
