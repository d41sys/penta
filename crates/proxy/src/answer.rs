//! An answer Penta gives by itself: a rule with [`crate::RewriteAction::AnswerWith`] matched, so the
//! server is not asked and no connection is made.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use base64::Engine as _;
use bytes::Bytes;
use domain::blobs::MAX_BODY_BYTES;
use domain::{ANSWERED_REASON, HeaderList};
use hyper::body::Incoming;
use hyper::header::{HeaderName, HeaderValue};
use hyper::{Request, Response, StatusCode};
use policy::{PickedFileError, ScopePolicy, read_picked_file};
use serde::{Deserialize, Serialize};

use crate::in_flight::{ExchangeStart, InFlightSlot, version_label};
use crate::relay::{self, ProxyBody, full};
use crate::{
    BoundedBodyError, ProxyPipelineControls, ProxyState, discard_upload, error_response,
    frame_response, now_ms, read_incoming_body_bounded, traffic_tool,
};

/// The longest body a rule keeps in itself. A longer one is read from a file.
pub const MAX_RULE_BODY_BYTES: usize = 1024 * 1024;

/// Where the body of an answer comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "from", rename_all = "snake_case")]
pub enum AnswerBody {
    /// `{{name}}` variables are filled in.
    Text { text: String },
    /// Bytes that are not text, such as those of a recorded picture.
    Bytes { base64: String },
    /// Read each time the rule answers.
    File { path: PathBuf },
}

impl AnswerBody {
    /// Why it cannot be used, if it cannot.
    pub(crate) fn fault(&self) -> Option<String> {
        let over = |len: usize| {
            (len > MAX_RULE_BODY_BYTES).then(|| {
                format!("the body is over {MAX_RULE_BODY_BYTES} bytes: answer with a file instead")
            })
        };
        match self {
            Self::Text { text } => over(text.len()),
            Self::Bytes { base64 } => match decode(base64) {
                Ok(bytes) => over(bytes.len()),
                Err(err) => Some(format!("the body is not Base64: {err}")),
            },
            Self::File { path } => {
                (!path.is_absolute()).then(|| "choose the file to answer with".to_string())
            }
        }
    }
}

fn decode(base64: &str) -> Result<Vec<u8>, base64::DecodeError> {
    base64::engine::general_purpose::STANDARD.decode(base64)
}

/// What a matching rule answers, its variables filled in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Answer {
    pub rule: String,
    pub code: u16,
    pub headers: HeaderList,
    pub body: AnswerBody,
}

/// The request a rule answers, as the client made it.
pub(crate) struct Asked {
    pub scheme: &'static str,
    pub host: String,
    pub port: u16,
    pub host_port: String,
    pub method: String,
    pub path_and_query: String,
    pub headers: HeaderList,
    /// History records it.
    pub record: bool,
}

/// Answers `req` with `answer`. Other rules, hooks, the session's cookies and Intercept have no
/// part in it: nothing is sent, and the client gets just what the rule says.
pub(crate) async fn give(
    req: Request<Incoming>,
    state: Arc<ProxyState>,
    (pipeline, policy): (Arc<ProxyPipelineControls>, Arc<ScopePolicy>),
    answer: Answer,
    asked: Asked,
    in_flight: &mut InFlightSlot,
) -> Response<ProxyBody> {
    let started = Instant::now();
    let (parts, mut body) = req.into_parts();
    let (request_body, omitted) =
        match read_incoming_body_bounded(&parts.headers, &mut body, MAX_BODY_BYTES).await {
            Ok(bytes) => (Bytes::from(bytes), None),
            Err(BoundedBodyError::TooLarge { .. }) => {
                discard_upload(&parts.headers, body).await;
                let why = "request body not stored: over the size limit";
                (Bytes::new(), Some(why))
            }
            Err(BoundedBodyError::ReadFailed(err)) => {
                let why = format!("failed to read request body: {err}");
                return error_response(StatusCode::BAD_REQUEST, &why);
            }
        };
    let http_version = version_label(parts.version);
    if asked.record
        && let Err(why) = in_flight.begin(
            &state,
            &ExchangeStart {
                scheme: asked.scheme,
                host_port: &asked.host_port,
                method: &asked.method,
                path_and_query: &asked.path_and_query,
                headers: &asked.headers,
                body: &request_body,
                body_omitted: omitted,
                tool: traffic_tool(state.from_crawler),
                http_version,
            },
        )
    {
        return error_response(StatusCode::SERVICE_UNAVAILABLE, &why);
    }
    let bytes = match answer.body {
        AnswerBody::Text { text } => Ok(text.into_bytes()),
        AnswerBody::Bytes { base64 } => decode(&base64).map_err(|err| err.to_string()),
        AnswerBody::File { path } => tokio::task::spawn_blocking(move || read_file(&path))
            .await
            .unwrap_or_else(|err| Err(err.to_string())),
    };
    // The client is a page of the site: it is not told where the file is.
    let unable = |why: String| {
        error_response(
            StatusCode::BAD_GATEWAY,
            &format!(
                "nothing was sent: the match and replace rule '{}' could not answer: {why}",
                answer.rule
            ),
        )
    };
    let mut bytes = match bytes {
        Ok(bytes) => bytes,
        Err(why) => return unable(why),
    };
    let mut headers = answer.headers;
    let length = bytes.len();
    let head = asked.method.eq_ignore_ascii_case("HEAD");
    if head || matches!(answer.code, 204 | 205 | 304) {
        bytes.clear();
    }
    headers.remove("content-length");
    if head {
        headers.set("Content-Length", length.to_string());
    }
    frame_response(
        &mut headers,
        answer.code,
        &asked.method,
        bytes.len(),
        parts.version,
    );
    let head = match head_of(answer.code, &headers) {
        Ok(head) => head,
        Err(why) => return unable(why),
    };
    let bytes = Bytes::from(bytes);
    let exchange = relay::Exchange {
        state: Arc::clone(&state),
        pipeline,
        policy,
        pending: in_flight.take(),
        record_this: asked.record,
        started,
        ts_ms: now_ms(),
        scheme: asked.scheme,
        upstream_tls: asked.scheme == "https",
        host: asked.host,
        host_port: asked.host_port,
        port: asked.port,
        method: asked.method,
        path_and_query: asked.path_and_query,
        status_code: answer.code,
        request_headers: asked.headers,
        request_body,
        response_headers: headers,
        tool: traffic_tool(state.from_crawler),
        http_version,
        edited: true,
        answered_here: true,
        remote_ip: String::new(),
        upstream_cert_error: None,
        notes: std::iter::once(format!("{ANSWERED_REASON}: rule '{}'", answer.rule))
            .chain(omitted.map(str::to_string))
            .collect(),
        response_cut: false,
    };
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(0);
    exchange.record(&bytes, None, false, duration_ms);
    head.map(|()| full(bytes))
}

/// `name` and `value` as HTTP carries them, or why it cannot.
fn header(name: &str, value: &str) -> Result<(HeaderName, HeaderValue), String> {
    let sent = HeaderName::from_bytes(name.as_bytes())
        .map_err(|_| format!("'{name}' cannot be the name of a header"))?;
    let value = HeaderValue::from_bytes(value.as_bytes()).map_err(|_| {
        format!("the value of the header '{name}' has a line break or a control character")
    })?;
    Ok((sent, value))
}

pub(crate) fn header_fault(name: &str, value: &str) -> Option<String> {
    header(name, value).err()
}

/// The head of an answer. Made before History is told of it: what it records is what is given.
fn head_of(code: u16, headers: &HeaderList) -> Result<Response<()>, String> {
    let mut head = Response::new(());
    *head.status_mut() = StatusCode::from_u16(code).map_err(|err| err.to_string())?;
    for (name, value) in headers.iter() {
        let (name, value) = header(name, value)?;
        head.headers_mut().append(name, value);
    }
    Ok(head)
}

/// The bytes of the file at `path`, or why not, without the path.
fn read_file(path: &Path) -> Result<Vec<u8>, String> {
    read_picked_file(path, MAX_BODY_BYTES as u64).map_err(|err| match err {
        PickedFileError::Io { source, .. } if source.kind() == std::io::ErrorKind::NotFound => {
            "its file is not there any more".to_string()
        }
        PickedFileError::Io { source, .. } => {
            format!("its file could not be read: {}", source.kind())
        }
        PickedFileError::TooLarge { limit, .. } => format!("its file is over {limit} bytes"),
        PickedFileError::Symlink(_) => {
            "it names a symbolic link: choose the file itself".to_string()
        }
        PickedFileError::NotAbsolute(_)
        | PickedFileError::Directory(_)
        | PickedFileError::NotRegular(_) => "it names something that is not a file".to_string(),
    })
}
