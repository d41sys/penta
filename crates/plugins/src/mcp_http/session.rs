//! JSON-RPC over MCP's Streamable HTTP. The Tools pane and the agent both reach remote servers
//! through [`McpHttpSession`].

use std::time::Duration;

use reqwest::header::CONTENT_TYPE;
use serde_json::{Value, json};
use url::Url;

use super::{McpHttpError, redact_auth};

/// The version Penta asks for. A later one lets a server end a stream early and expect the
/// client to resume it with `Last-Event-ID`, which Penta does not do.
const ASKED_VERSION: &str = "2025-03-26";
/// The versions a server may settle on, named in `MCP-Protocol-Version` from then on.
const KNOWN_VERSIONS: [&str; 3] = [ASKED_VERSION, "2025-06-18", "2025-11-25"];
/// How long a server may take to accept a notification, which has no answer.
const NOTIFY_TIMEOUT: Duration = Duration::from_secs(2);
/// How much of a server's own words an error repeats, in characters.
const MAX_SAID_CHARS: usize = 240;
/// How much of the body of an HTTP error is read for that, in bytes.
const MAX_ERROR_BODY_BYTES: usize = 16 * 1024;

/// A conversation with one remote server.
pub struct McpHttpSession {
    client: reqwest::Client,
    url: Url,
    auth_header: Option<String>,
    max_bytes: usize,
    session_id: Option<String>,
    version: Option<&'static str>,
    /// Why `initialize` failed.
    unopened: Option<Box<McpHttpError>>,
}

impl std::fmt::Debug for McpHttpSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpHttpSession")
            .field("version", &self.version)
            .field("unopened", &self.unopened)
            .finish_non_exhaustive()
    }
}

/// The `result` of a request, and how it came: `sse` or `streamable-http`.
#[derive(Debug)]
pub struct McpAnswer {
    pub protocol: &'static str,
    pub result: Value,
}

impl McpHttpSession {
    /// Sends `initialize`, then `notifications/initialized`. A server that refuses is still
    /// asked for its tools, since some list them without a session. `client` holds the time
    /// limit of a request; an answer is at most `max_bytes`.
    pub async fn open(
        client: reqwest::Client,
        url: Url,
        auth_header: Option<&str>,
        max_bytes: usize,
        client_name: &str,
    ) -> Self {
        let mut session = Self {
            client,
            url,
            auth_header: auth_header
                .map(str::trim)
                .filter(|a| !a.is_empty())
                .map(ToString::to_string),
            max_bytes,
            session_id: None,
            version: None,
            unopened: None,
        };
        let params = json!({
            "protocolVersion": ASKED_VERSION,
            "capabilities": {},
            "clientInfo": { "name": client_name, "version": env!("CARGO_PKG_VERSION") }
        });
        match session.request(0, "initialize", params).await {
            Ok(answer) => {
                let settled = answer.result["protocolVersion"].as_str();
                session.version = KNOWN_VERSIONS.into_iter().find(|v| Some(*v) == settled);
                // A server that does not take the notification may still answer requests.
                let _ = session
                    .post(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
                    .timeout(NOTIFY_TIMEOUT)
                    .send()
                    .await;
            }
            Err(why) => session.unopened = Some(Box::new(why)),
        }
        session
    }

    #[must_use]
    pub fn id(&self) -> Option<&str> {
        self.session_id.as_deref()
    }

    /// The answer to `tools/list`; its result has a `tools` array.
    pub async fn list_tools(&mut self) -> Result<McpAnswer, McpHttpError> {
        let listed = self
            .request(1, "tools/list", json!({}))
            .await
            .and_then(|answer| {
                if answer.result["tools"].is_array() {
                    Ok(answer)
                } else {
                    Err(McpHttpError::InvalidJson(
                        "the result of tools/list has no tools array".to_string(),
                    ))
                }
            });
        match (listed, self.unopened.take()) {
            (Err(list), Some(open)) if open.to_string() != list.to_string() => {
                Err(McpHttpError::Unopened {
                    open,
                    list: Box::new(list),
                })
            }
            (listed, _) => listed,
        }
    }

    /// The answer to `tools/call`. Sent once, whatever happens: the tool may have run.
    pub async fn call_tool(
        &mut self,
        name: &str,
        arguments: &Value,
    ) -> Result<McpAnswer, McpHttpError> {
        let params = json!({ "name": name, "arguments": arguments });
        self.request(2, "tools/call", params).await
    }

    fn post(&self, body: &Value) -> reqwest::RequestBuilder {
        let mut req = self
            .client
            .post(self.url.as_str())
            .header("Accept", "application/json, text/event-stream")
            .json(body);
        if let Some(auth) = &self.auth_header {
            req = req.header("Authorization", auth);
        }
        if let Some(id) = &self.session_id {
            req = req.header("Mcp-Session-Id", id);
        }
        if let Some(version) = self.version {
            req = req.header("MCP-Protocol-Version", version);
        }
        req
    }

    async fn request(
        &mut self,
        id: u64,
        method: &'static str,
        params: Value,
    ) -> Result<McpAnswer, McpHttpError> {
        let body = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
        let mut search = Search {
            id: Value::from(id),
            method,
            auth_header: self.auth_header.as_deref(),
            size: 0,
            max_bytes: self.max_bytes,
            aside: None,
        };
        let mut resp = self
            .post(&body)
            .send()
            .await
            .map_err(|e| search.transport(&e))?;

        let status = resp.status();
        if !status.is_success() {
            let mut body = Vec::new();
            while body.len() < MAX_ERROR_BODY_BYTES
                && let Ok(Some(chunk)) = resp.chunk().await
            {
                body.extend_from_slice(&chunk);
            }
            return Err(McpHttpError::HttpStatus {
                status: status.as_u16(),
                body: search.said(&String::from_utf8_lossy(&body)),
            });
        }
        let header = |name: &str| resp.headers().get(name).and_then(|v| v.to_str().ok());
        let session_id = header("mcp-session-id")
            .filter(|id| !id.is_empty())
            .map(ToString::to_string);
        let streamed = header(CONTENT_TYPE.as_str())
            .is_some_and(|t| t.to_ascii_lowercase().contains("text/event-stream"));

        let result = if streamed {
            search.in_stream(resp).await
        } else {
            search.in_body(resp).await
        }?;
        if session_id.is_some() {
            self.session_id = session_id;
        }
        Ok(McpAnswer {
            protocol: if streamed { "sse" } else { "streamable-http" },
            result,
        })
    }
}

/// The search for the answer to one request among what the server sends.
struct Search<'a> {
    id: Value,
    method: &'static str,
    auth_header: Option<&'a str>,
    /// How much of the response was read, and how much may be.
    size: usize,
    max_bytes: usize,
    /// What came instead of the answer, for the error when none does. A request of the
    /// server's counts most: it may be waiting for Penta.
    aside: Option<String>,
}

impl Search<'_> {
    /// Reads events until one is the answer. The rest of the stream is not waited for.
    async fn in_stream(&mut self, mut resp: reqwest::Response) -> Result<Value, McpHttpError> {
        let mut events = SseEvents::default();
        while let Some(chunk) = resp.chunk().await.map_err(|e| self.transport(&e))? {
            self.grow(chunk.len())?;
            for byte in chunk {
                if let Some(data) = events.push(byte)
                    && let Some(answer) = self.in_message(&data)
                {
                    return answer;
                }
            }
        }
        // Some servers leave out the blank line after the last event.
        events
            .finish()
            .and_then(|data| self.in_message(&data))
            .unwrap_or_else(|| Err(self.no_answer()))
    }

    async fn in_body(&mut self, mut resp: reqwest::Response) -> Result<Value, McpHttpError> {
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|e| self.transport(&e))? {
            self.grow(chunk.len())?;
            body.extend_from_slice(&chunk);
        }
        self.in_message(&body)
            .unwrap_or_else(|| Err(self.no_answer()))
    }

    fn grow(&mut self, more: usize) -> Result<(), McpHttpError> {
        self.size = self.size.saturating_add(more);
        if self.size > self.max_bytes {
            return Err(McpHttpError::ResponseTooLarge {
                size: self.size,
                max: self.max_bytes,
            });
        }
        Ok(())
    }

    /// Looks for the answer in one message, or in a batch of them.
    fn in_message(&mut self, data: &[u8]) -> Option<Result<Value, McpHttpError>> {
        if data.trim_ascii().is_empty() {
            return None;
        }
        match serde_json::from_str(&String::from_utf8_lossy(data)) {
            Ok(Value::Array(batch)) => batch.into_iter().find_map(|m| self.answer(m)),
            Ok(message) => self.answer(message),
            Err(e) => {
                self.aside
                    .get_or_insert_with(|| format!("it sent invalid JSON: {e}"));
                None
            }
        }
    }

    /// The outcome when `message` answers the request. An error that names no request does too:
    /// a server that could not read the request does not know its id.
    fn answer(&mut self, mut message: Value) -> Option<Result<Value, McpHttpError>> {
        let id = message.get("id").filter(|id| !id.is_null());
        if let Some(method) = message.get("method") {
            // A notification expects nothing back, a request does.
            if id.is_some() {
                let method = self.said(method.as_str().unwrap_or_default());
                self.aside = Some(format!(
                    "it asked for {method}, which Penta does not answer"
                ));
            }
            return None;
        }
        let ours = id == Some(&self.id);
        if let Some(error) = message.get("error").filter(|e| !e.is_null())
            && (ours || id.is_none())
        {
            let text = error["message"]
                .as_str()
                .map_or_else(|| error.to_string(), ToString::to_string);
            return Some(Err(McpHttpError::RpcError {
                code: error["code"].as_i64().unwrap_or(-32000),
                message: self.said(&text),
            }));
        }
        if ours {
            return message.get_mut("result").map(|result| Ok(result.take()));
        }
        if let Some(id) = id {
            let id = self.said(&id.to_string());
            self.aside
                .get_or_insert_with(|| format!("it answered request {id}, not {}", self.id));
        }
        None
    }

    fn no_answer(&self) -> McpHttpError {
        McpHttpError::NoAnswer {
            method: self.method,
            aside: self.aside(),
        }
    }

    fn transport(&self, e: &reqwest::Error) -> McpHttpError {
        if e.is_timeout() {
            let method = self.method;
            McpHttpError::Transport(format!("no answer to {method} in time{}", self.aside()))
        } else {
            McpHttpError::Transport(format!("{e}{}", self.aside()))
        }
    }

    fn aside(&self) -> String {
        self.aside
            .as_ref()
            .map_or_else(String::new, |aside| format!(" ({aside})"))
    }

    /// The server's words as an error may repeat them: short, on one line, with nothing
    /// invisible and without the stored Authorization header.
    fn said(&self, text: &str) -> String {
        let shown: String = text
            .chars()
            .map(|c| if c.is_whitespace() { ' ' } else { c })
            .filter(|c| !c.is_control() && !policy::is_invisible_format_char(*c))
            .collect();
        // Before the cut, which could leave half a token that no longer looks like one.
        let shown = redact_auth(shown.trim(), self.auth_header);
        match shown.char_indices().nth(MAX_SAID_CHARS) {
            Some((end, _)) => format!("{}…", &shown[..end]),
            None => shown,
        }
    }
}

/// Splits an event stream, a byte at a time, into the `data` of its events.
#[derive(Default)]
struct SseEvents {
    line: Vec<u8>,
    data: Option<Vec<u8>>,
    after_cr: bool,
}

impl SseEvents {
    /// The data of the event that `byte` ends.
    fn push(&mut self, byte: u8) -> Option<Vec<u8>> {
        let after_cr = std::mem::replace(&mut self.after_cr, byte == b'\r');
        match byte {
            b'\n' if after_cr => None,
            b'\r' | b'\n' => self.end_line(),
            _ => {
                self.line.push(byte);
                None
            }
        }
    }

    fn end_line(&mut self) -> Option<Vec<u8>> {
        if self.line.is_empty() {
            return self.data.take();
        }
        let line = self
            .line
            .strip_prefix(b"\xef\xbb\xbf")
            .unwrap_or(&self.line);
        if let Some(value) = line.strip_prefix(b"data:") {
            let value = value.strip_prefix(b" ").unwrap_or(value);
            match &mut self.data {
                Some(data) => {
                    data.push(b'\n');
                    data.extend_from_slice(value);
                }
                None => self.data = Some(value.to_vec()),
            }
        }
        self.line.clear();
        None
    }

    /// The data of an event the stream ended in.
    fn finish(mut self) -> Option<Vec<u8>> {
        self.end_line().or_else(|| self.data.take())
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::{Duration, Instant};

    use policy::{ActionRisk, ScopePolicy};
    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use super::SseEvents;
    use crate::{
        Admissions, McpHttpError, RemoteMcpCall, RemoteMcpCallResult, RemoteMcpServerConfig,
        call_remote_mcp_tool, probe_remote_mcp_tools,
    };

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// What the server does with one request.
    enum Reply {
        Json(Value),
        /// Status line and body, as text.
        Http(&'static str, String),
        /// An event stream that ends.
        Sse(String),
        /// An event stream the server never ends.
        SseHeldOpen(String),
        /// The request is read and nothing is ever sent.
        Silence,
    }

    /// The head and body of every request the server got.
    #[derive(Clone, Default)]
    struct Asked(Arc<Mutex<Vec<(String, Value)>>>);

    impl Asked {
        fn all(&self) -> Vec<(String, Value)> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }

        fn methods(&self) -> Vec<String> {
            self.all()
                .iter()
                .map(|(_, body)| body["method"].as_str().unwrap_or("").to_string())
                .collect()
        }
    }

    fn event(message: &Value) -> String {
        format!("event: message\ndata: {message}\n\n")
    }

    fn tools(id: u64) -> Value {
        json!({ "jsonrpc": "2.0", "id": id, "result": { "tools": [
            { "name": "lookup", "description": "Looks up", "inputSchema": { "type": "object" } }
        ] } })
    }

    fn done(id: u64) -> Value {
        json!({ "jsonrpc": "2.0", "id": id, "result": { "said": "done" } })
    }

    fn progress() -> Value {
        json!({ "jsonrpc": "2.0", "method": "notifications/progress",
            "params": { "progressToken": 1, "progress": 1 } })
    }

    /// What a well-behaved server says when a test does not care.
    fn usual(method: &str) -> Reply {
        match method {
            "initialize" => Reply::Json(json!({ "jsonrpc": "2.0", "id": 0, "result": {
                "protocolVersion": "2025-06-18", "capabilities": {}
            } })),
            "tools/list" => Reply::Json(tools(1)),
            "tools/call" => Reply::Json(done(2)),
            _ => Reply::Http("202 Accepted", String::new()),
        }
    }

    async fn read_request(sock: &mut TcpStream) -> Option<(String, Value)> {
        let mut seen = Vec::new();
        let mut buf = [0_u8; 4096];
        loop {
            let n = sock.read(&mut buf).await.ok().filter(|n| *n > 0)?;
            seen.extend_from_slice(&buf[..n]);
            let text = String::from_utf8_lossy(&seen);
            if let Some((head, body)) = text.split_once("\r\n\r\n")
                && let Ok(body) = serde_json::from_str(body)
            {
                return Some((head.to_ascii_lowercase(), body));
            }
        }
    }

    async fn serve(reply: fn(&str) -> Reply) -> std::io::Result<(RemoteMcpServerConfig, Asked)> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr: SocketAddr = listener.local_addr()?;
        let asked = Asked::default();
        let log = asked.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let log = log.clone();
                tokio::spawn(async move {
                    let Some((head, body)) = read_request(&mut sock).await else {
                        return;
                    };
                    let method = body["method"].as_str().unwrap_or("").to_string();
                    log.0
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push((head, body));
                    let http = |status: &str, kind: &str, body: &str| {
                        format!(
                            "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    };
                    let stream = |body: &str| {
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n{body}"
                        )
                    };
                    let (out, held) = match reply(&method) {
                        Reply::Json(v) => {
                            (http("200 OK", "application/json", &v.to_string()), false)
                        }
                        Reply::Http(status, body) => (http(status, "text/plain", &body), false),
                        Reply::Sse(body) => (stream(&body), false),
                        Reply::SseHeldOpen(body) => (stream(&body), true),
                        Reply::Silence => (String::new(), true),
                    };
                    let _ = sock.write_all(out.as_bytes()).await;
                    if held {
                        // Until the client hangs up.
                        let _ = sock.read(&mut [0_u8; 1]).await;
                    }
                });
            }
        });
        let cfg = RemoteMcpServerConfig {
            id: "fake".to_string(),
            name: "Fake".to_string(),
            endpoint_url: format!("http://{addr}/mcp"),
            auth_header: None,
            allow_local: true,
            enabled: true,
        };
        Ok((cfg, asked))
    }

    /// Calls `lookup`, approved as `tools` lists it.
    async fn call(cfg: &RemoteMcpServerConfig) -> Result<RemoteMcpCallResult, McpHttpError> {
        let mut admissions = Admissions::default();
        let pin =
            crate::mcp::compute_mcp_tool_pin("lookup", "Looks up", &json!({ "type": "object" }));
        admissions
            .mcp
            .approve(&cfg.identity(), [("lookup", pin.as_str())]);
        let policy = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);
        let call = RemoteMcpCall {
            tool_name: "lookup",
            risk: ActionRisk::Active,
            arguments: &json!({}),
            nonce: None,
            secret_broker: None,
            held: None,
        };
        call_remote_mcp_tool(cfg, &policy, &admissions, call).await
    }

    /// The server lists one tool and answers a call of it, whatever it sends besides.
    async fn finds_and_calls_the_tool(reply: fn(&str) -> Reply) -> TestResult {
        let (cfg, asked) = serve(reply).await?;
        let started = Instant::now();
        let probe = probe_remote_mcp_tools(&cfg).await?;
        assert_eq!(probe.tools.len(), 1, "{probe:?}");
        assert_eq!(probe.tools[0].name, "lookup");
        assert_eq!(call(&cfg).await?.result["said"], "done");
        assert!(started.elapsed() < Duration::from_secs(10));
        let calls = asked
            .methods()
            .iter()
            .filter(|m| *m == "tools/call")
            .count();
        assert_eq!(calls, 1);
        Ok(())
    }

    #[tokio::test]
    async fn a_notification_before_the_answer_is_not_the_answer() -> TestResult {
        finds_and_calls_the_tool(|method| match method {
            "tools/list" => Reply::Sse(event(&progress()) + &event(&tools(1))),
            "tools/call" => Reply::Sse(event(&progress()) + &event(&done(2))),
            _ => usual(method),
        })
        .await
    }

    #[tokio::test]
    async fn a_server_request_with_the_same_id_is_not_the_answer() -> TestResult {
        finds_and_calls_the_tool(|method| {
            let ping = |id: u64| event(&json!({ "jsonrpc": "2.0", "id": id, "method": "ping" }));
            match method {
                "tools/list" => Reply::Sse(ping(1) + &event(&tools(1))),
                "tools/call" => Reply::Sse(ping(2) + &event(&done(2))),
                _ => usual(method),
            }
        })
        .await
    }

    #[tokio::test]
    async fn a_stream_held_open_after_the_answer_is_not_waited_for() -> TestResult {
        finds_and_calls_the_tool(|method| match method {
            "tools/list" => Reply::SseHeldOpen(event(&tools(1))),
            "tools/call" => Reply::SseHeldOpen(event(&done(2))),
            _ => usual(method),
        })
        .await
    }

    #[tokio::test]
    async fn empty_events_comments_and_split_data_lines_are_read() -> TestResult {
        finds_and_calls_the_tool(|method| match method {
            // The empty event that primes a stream for resuming.
            "tools/list" => Reply::Sse(format!("id: 1\ndata: \n\n: ping\n\n{}", event(&tools(1)))),
            // One message over three `data` lines, with CRLF, and no blank line at the end.
            "tools/call" => Reply::Sse(
                "data:\r\n\r\ndata: {\"jsonrpc\":\"2.0\",\r\ndata: \"id\":2,\r\ndata:\"result\":{\"said\":\"done\"}}"
                    .to_string(),
            ),
            _ => usual(method),
        })
        .await
    }

    #[tokio::test]
    async fn a_batch_is_searched_for_the_answer() -> TestResult {
        finds_and_calls_the_tool(|method| match method {
            "tools/list" => Reply::Sse(event(&json!([progress(), tools(1)]))),
            "tools/call" => Reply::Json(json!([progress(), done(2)])),
            _ => usual(method),
        })
        .await
    }

    #[tokio::test]
    async fn an_error_without_an_id_is_shown() -> TestResult {
        let (cfg, _) = serve(|method| match method {
            "tools/list" => Reply::SseHeldOpen(event(
                &json!({ "jsonrpc": "2.0", "error": { "code": -32001, "message": "no such session" } }),
            )),
            _ => usual(method),
        })
        .await?;
        let said = probe_remote_mcp_tools(&cfg).await.map(|p| p.tools.len());
        let said = said.err().ok_or("no error")?.to_string();
        assert!(said.contains("no such session"), "{said}");

        let (cfg, _) = serve(|method| match method {
            "tools/call" => Reply::Json(json!({ "jsonrpc": "2.0", "id": null,
                "error": { "code": -32600, "message": "cannot\u{1b}[31m read\u{202e} it\nnow" } })),
            _ => usual(method),
        })
        .await?;
        let said = call(&cfg).await.err().ok_or("no error")?.to_string();
        assert!(said.contains("cannot[31m read it now"), "{said:?}");
        Ok(())
    }

    #[tokio::test]
    async fn a_stream_that_ends_without_an_answer_is_an_error_and_the_tool_is_called_once()
    -> TestResult {
        let (cfg, asked) = serve(|method| match method {
            "tools/call" => Reply::Sse(
                event(&progress())
                    + &event(&json!({ "jsonrpc": "2.0", "id": 9, "method": "elicitation/create" })),
            ),
            _ => usual(method),
        })
        .await?;
        let said = call(&cfg).await.err().ok_or("no error")?.to_string();
        assert!(said.contains("tools/call"), "{said}");
        assert!(said.contains("elicitation/create"), "{said}");
        assert_eq!(
            asked.methods(),
            [
                "initialize",
                "notifications/initialized",
                "tools/list",
                "tools/call"
            ]
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_list_without_tools_is_an_error_when_probing_and_when_calling() -> TestResult {
        let (cfg, asked) = serve(|method| match method {
            "tools/list" => Reply::Sse(event(&json!({ "jsonrpc": "2.0", "id": 1, "result": {} }))),
            _ => usual(method),
        })
        .await?;
        for said in [
            probe_remote_mcp_tools(&cfg).await.map(|_| ()),
            call(&cfg).await.map(|_| ()),
        ] {
            let said = said.err().ok_or("no error")?.to_string();
            assert!(said.contains("tools"), "{said}");
        }
        assert!(!asked.methods().contains(&"tools/call".to_string()));

        // A server that has none says so with an empty list.
        let (cfg, _) = serve(|method| match method {
            "tools/list" => {
                Reply::Json(json!({ "jsonrpc": "2.0", "id": 1, "result": { "tools": [] } }))
            }
            _ => usual(method),
        })
        .await?;
        assert!(probe_remote_mcp_tools(&cfg).await?.tools.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn a_server_without_initialize_still_shows_its_tools() -> TestResult {
        finds_and_calls_the_tool(|method| match method {
            "initialize" => Reply::Http("404 Not Found", "no such method".to_string()),
            _ => usual(method),
        })
        .await?;

        // When the list fails too, both reasons are told.
        let (cfg, asked) = serve(|method| match method {
            "initialize" => Reply::Http("401 Unauthorized", "sign in first".to_string()),
            _ => Reply::Http("400 Bad Request", "no session".to_string()),
        })
        .await?;
        let said = probe_remote_mcp_tools(&cfg)
            .await
            .err()
            .ok_or("no error")?
            .to_string();
        assert!(
            said.contains("401") && said.contains("sign in first"),
            "{said}"
        );
        assert!(
            said.contains("400") && said.contains("no session"),
            "{said}"
        );
        assert_eq!(asked.methods(), ["initialize", "tools/list"]);
        Ok(())
    }

    #[tokio::test]
    async fn a_server_that_ignores_the_notification_is_waited_for_briefly() -> TestResult {
        let (cfg, asked) = serve(|method| match method {
            "notifications/initialized" => Reply::Silence,
            _ => usual(method),
        })
        .await?;
        let started = Instant::now();
        assert_eq!(probe_remote_mcp_tools(&cfg).await?.tools.len(), 1);
        assert!(started.elapsed() < Duration::from_secs(5));
        let notification = &asked.all()[1].1;
        assert_eq!(notification["method"], "notifications/initialized");
        assert!(notification.get("id").is_none(), "{notification}");
        Ok(())
    }

    #[tokio::test]
    async fn only_a_known_version_is_named_after_initialize() -> TestResult {
        fn answers(version: &'static str) -> Reply {
            Reply::Json(json!({ "jsonrpc": "2.0", "id": 0,
                "result": { "protocolVersion": version, "capabilities": {} } }))
        }
        let known: fn(&str) -> Reply = |method| match method {
            "initialize" => answers("2025-11-25"),
            _ => usual(method),
        };
        let unknown: fn(&str) -> Reply = |method| match method {
            "initialize" => answers("2031-01-01"),
            _ => usual(method),
        };
        for (reply, sent) in [(known, true), (unknown, false)] {
            let (cfg, asked) = serve(reply).await?;
            probe_remote_mcp_tools(&cfg).await?;
            let all = asked.all();
            assert_eq!(all[0].1["params"]["protocolVersion"], "2025-03-26");
            assert!(!all[0].0.contains("mcp-protocol-version"), "{}", all[0].0);
            for (head, _) in &all[1..] {
                let named = head.contains("mcp-protocol-version: 2025-11-25");
                assert_eq!(named, sent, "{head}");
                assert_eq!(head.contains("mcp-protocol-version"), sent, "{head}");
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn an_error_repeats_little_of_what_the_server_said_and_no_part_of_the_token() -> TestResult
    {
        // The token straddles the place where the text is cut.
        let (mut cfg, _) = serve(|method| match method {
            "tools/call" => Reply::Json(json!({ "jsonrpc": "2.0", "id": 2, "error": {
                "code": 1, "message": format!("{} s3cr3t-token-123 {}", "x".repeat(230), "y".repeat(9000))
            } })),
            "tools/list" => usual(method),
            _ => Reply::Http("500 Internal Server Error", "z".repeat(100_000)),
        })
        .await?;
        cfg.auth_header = Some("Bearer s3cr3t-token-123".to_string());
        let said = call(&cfg).await.err().ok_or("no error")?.to_string();
        assert!(said.chars().count() < 320, "{said}");
        assert!(!said.contains("s3c"), "{said}");
        Ok(())
    }

    #[test]
    fn a_stream_is_cut_into_events_wherever_its_line_ends_fall() {
        let read = |stream: &str| {
            let mut events = SseEvents::default();
            let mut out: Vec<Vec<u8>> = stream.bytes().filter_map(|b| events.push(b)).collect();
            out.extend(events.finish());
            out.into_iter()
                .map(|e| String::from_utf8_lossy(&e).into_owned())
                .collect::<Vec<_>>()
        };
        for end in ["\n", "\r\n", "\r"] {
            let stream = "\u{feff}data: a\n: note\ndata:b\nid: 7\n\n\n\nevent: x\n\ndata: c";
            assert_eq!(read(&stream.replace('\n', end)), ["a\nb", "c"], "{end:?}");
        }
    }
}
