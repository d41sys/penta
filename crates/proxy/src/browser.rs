//! Headless Chromium driven over the DevTools protocol: a crawler that runs each page's
//! JavaScript, captures the XHR/fetch calls it makes, and hooks DOM sinks to report when a
//! value planted in a page source (query, fragment, `window.name`, `postMessage`) reaches one.
//!
//! The CDP connection is a plain WebSocket on loopback, framed with [`crate::websocket`].

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use policy::{ActionRisk, PolicyDecision, ScopePolicy};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use url::Url;

use crate::api_audit::ApiAuditSeverity;
use crate::api_scan::{EndpointFinding, persist_endpoint_finding};
use crate::intruder::{AttackContext, AttackControl};
use crate::websocket::{WsFrameDecoder, encode_ws_frame};

const CDP_CALL_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CDP_MESSAGE_BYTES: usize = 32 * 1024 * 1024;
/// Quiet period after which a page counts as settled.
const NETWORK_IDLE: Duration = Duration::from_millis(500);
const MAX_SETTLE: Duration = Duration::from_secs(4);
const MAX_CLICKS_PER_PAGE: usize = 15;
const SINK_BINDING: &str = "__pentaSink";
const CANARY_PARAM: &str = "penta_canary";

#[derive(Debug, Error)]
pub enum BrowserError {
    #[error("browser launch failed: {0}")]
    Launch(String),
    #[error("DevTools protocol error: {0}")]
    Protocol(String),
}

/// Chromium-family browsers, most common first; the first one installed.
#[must_use]
pub fn find_chromium() -> Option<PathBuf> {
    chromium_candidates().into_iter().find(|p| p.is_file())
}

fn chromium_candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if cfg!(target_os = "macos") {
        let apps = [
            "Google Chrome.app/Contents/MacOS/Google Chrome",
            "Chromium.app/Contents/MacOS/Chromium",
            "Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            "Brave Browser.app/Contents/MacOS/Brave Browser",
        ];
        let mut roots = vec![PathBuf::from("/Applications")];
        if let Some(home) = std::env::var_os("HOME") {
            roots.push(PathBuf::from(home).join("Applications"));
        }
        for root in &roots {
            out.extend(apps.iter().map(|app| root.join(app)));
        }
    } else if cfg!(windows) {
        let rel = [
            r"Google\Chrome\Application\chrome.exe",
            r"Microsoft\Edge\Application\msedge.exe",
            r"BraveSoftware\Brave-Browser\Application\brave.exe",
            r"Chromium\Application\chrome.exe",
        ];
        for var in ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"] {
            if let Some(root) = std::env::var_os(var) {
                out.extend(rel.iter().map(|r| PathBuf::from(&root).join(r)));
            }
        }
    } else {
        let names = [
            "google-chrome",
            "google-chrome-stable",
            "chromium",
            "chromium-browser",
            "microsoft-edge",
            "brave-browser",
        ];
        if let Some(path) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path) {
                out.extend(names.iter().map(|n| dir.join(n)));
            }
        }
    }
    out
}

#[derive(Debug, Clone)]
struct CdpEvent {
    method: String,
    params: Value,
    session_id: Option<String>,
}

type Pending = Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Value, String>>>>>;

/// A DevTools protocol connection.
struct Cdp {
    out: mpsc::UnboundedSender<Vec<u8>>,
    pending: Pending,
    next_id: AtomicU64,
    events: tokio::sync::Mutex<mpsc::UnboundedReceiver<CdpEvent>>,
}

impl Cdp {
    async fn connect(port: u16, path: &str) -> Result<Self, BrowserError> {
        let mut tcp = TcpStream::connect(("127.0.0.1", port))
            .await
            .map_err(|e| BrowserError::Protocol(format!("connect: {e}")))?;
        let key = base64::engine::general_purpose::STANDARD.encode(nonce().to_be_bytes());
        tcp.write_all(
            format!(
                "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\n\
                 Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .map_err(|e| BrowserError::Protocol(e.to_string()))?;
        let mut buf = Vec::new();
        let mut chunk = [0_u8; 4096];
        let head_end = loop {
            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
            let n = tokio::time::timeout(CDP_CALL_TIMEOUT, tcp.read(&mut chunk))
                .await
                .map_err(|_| BrowserError::Protocol("handshake timed out".into()))?
                .map_err(|e| BrowserError::Protocol(e.to_string()))?;
            if n == 0 || buf.len() > 16 * 1024 {
                return Err(BrowserError::Protocol("handshake failed".into()));
            }
            buf.extend_from_slice(&chunk[..n]);
        };
        if !buf.starts_with(b"HTTP/1.1 101") {
            return Err(BrowserError::Protocol(format!(
                "handshake refused: {}",
                String::from_utf8_lossy(&buf[..head_end.min(80)])
            )));
        }
        let leftover = buf.split_off(head_end);
        let (mut reader, mut writer) = tcp.into_split();
        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let pending: Pending = Arc::default();
        tokio::spawn(async move {
            while let Some(frame) = out_rx.recv().await {
                if writer.write_all(&frame).await.is_err() {
                    break;
                }
            }
        });
        let reader_pending = Arc::clone(&pending);
        tokio::spawn(async move {
            let mut decoder =
                WsFrameDecoder::with_limits(MAX_CDP_MESSAGE_BYTES, MAX_CDP_MESSAGE_BYTES);
            let mut bytes = leftover;
            let mut chunk = vec![0_u8; 64 * 1024];
            'read: while let Ok(frames) = decoder.push_and_drain(&bytes) {
                for frame in frames {
                    match frame.opcode {
                        0x1 => dispatch(&frame.payload, &reader_pending, &event_tx),
                        0x8 => break 'read,
                        _ => {}
                    }
                }
                match reader.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => bytes = chunk[..n].to_vec(),
                }
            }
            if let Ok(mut map) = reader_pending.lock() {
                map.clear();
            }
        });
        Ok(Self {
            out: out_tx,
            pending,
            next_id: AtomicU64::new(1),
            events: tokio::sync::Mutex::new(event_rx),
        })
    }

    async fn call(
        &self,
        session: Option<&str>,
        method: &str,
        params: Value,
    ) -> Result<Value, BrowserError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut msg = json!({ "id": id, "method": method, "params": params });
        if let Some(s) = session {
            msg["sessionId"] = json!(s);
        }
        let (tx, rx) = oneshot::channel();
        self.pending
            .lock()
            .map_err(|_| BrowserError::Protocol("state poisoned".into()))?
            .insert(id, tx);
        let payload = msg.to_string();
        let frame = encode_ws_frame(
            true,
            0,
            0x1,
            Some(nonce().to_be_bytes()[..4].try_into().unwrap_or([7; 4])),
            payload.as_bytes(),
        );
        self.out
            .send(frame)
            .map_err(|_| BrowserError::Protocol("browser connection closed".into()))?;
        match tokio::time::timeout(CDP_CALL_TIMEOUT, rx).await {
            Ok(Ok(Ok(v))) => Ok(v),
            Ok(Ok(Err(e))) => Err(BrowserError::Protocol(format!("{method}: {e}"))),
            Ok(Err(_)) => Err(BrowserError::Protocol("browser connection closed".into())),
            Err(_) => Err(BrowserError::Protocol(format!("{method} timed out"))),
        }
    }

    /// Next event before `deadline`; `None` on timeout or a closed connection.
    async fn next_event(&self, deadline: Instant) -> Option<CdpEvent> {
        let mut rx = self.events.lock().await;
        tokio::time::timeout(
            deadline.saturating_duration_since(Instant::now()),
            rx.recv(),
        )
        .await
        .ok()
        .flatten()
    }
}

fn dispatch(payload: &[u8], pending: &Pending, events: &mpsc::UnboundedSender<CdpEvent>) {
    let Ok(msg) = serde_json::from_slice::<Value>(payload) else {
        return;
    };
    if let Some(id) = msg.get("id").and_then(Value::as_u64) {
        let tx = pending.lock().ok().and_then(|mut m| m.remove(&id));
        if let Some(tx) = tx {
            let result = msg.get("error").map_or_else(
                || Ok(msg.get("result").cloned().unwrap_or(Value::Null)),
                |e| Err(e["message"].as_str().unwrap_or("error").to_string()),
            );
            let _ = tx.send(result);
        }
    } else if let Some(method) = msg.get("method").and_then(Value::as_str) {
        let _ = events.send(CdpEvent {
            method: method.to_string(),
            params: msg.get("params").cloned().unwrap_or(Value::Null),
            session_id: msg
                .get("sessionId")
                .and_then(Value::as_str)
                .map(str::to_string),
        });
    }
}

fn nonce() -> u128 {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    nanos
        ^ (u128::from(COUNTER.fetch_add(1, Ordering::Relaxed)) << 64)
        ^ u128::from(std::process::id())
}

/// A running headless browser; killed when dropped.
pub struct Browser {
    _child: tokio::process::Child,
    cdp: Cdp,
    via_penta_proxy: bool,
}

impl std::fmt::Debug for Browser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Browser").finish_non_exhaustive()
    }
}

impl Browser {
    /// Start `executable` headless with a fresh profile in `profile_dir` (which must be empty or
    /// absent) plus `extra_args` (e.g. proxy flags).
    pub async fn launch(
        executable: &Path,
        profile_dir: &Path,
        extra_args: &[String],
    ) -> Result<Self, BrowserError> {
        std::fs::create_dir_all(profile_dir).map_err(|e| BrowserError::Launch(e.to_string()))?;
        let port_file = profile_dir.join("DevToolsActivePort");
        let _ = std::fs::remove_file(&port_file);
        let child = tokio::process::Command::new(executable)
            .arg("--headless=new")
            .arg("--remote-debugging-port=0")
            .arg(format!("--user-data-dir={}", profile_dir.display()))
            .args([
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-background-networking",
                "--disable-component-update",
                "--disable-sync",
                "--disable-gpu",
                "--mute-audio",
            ])
            .args(extra_args)
            .arg("about:blank")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| BrowserError::Launch(format!("{}: {e}", executable.display())))?;
        let deadline = Instant::now() + Duration::from_secs(20);
        let (port, path) = loop {
            if let Ok(text) = std::fs::read_to_string(&port_file) {
                let mut lines = text.lines();
                if let (Some(port), Some(path)) = (
                    lines.next().and_then(|p| p.trim().parse::<u16>().ok()),
                    lines.next(),
                ) {
                    break (port, path.trim().to_string());
                }
            }
            if Instant::now() > deadline {
                return Err(BrowserError::Launch(
                    "the browser did not open its DevTools port".into(),
                ));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        let cdp = Cdp::connect(port, &path).await?;
        Ok(Self {
            _child: child,
            cdp,
            via_penta_proxy: false,
        })
    }

    /// The browser sends through Penta's proxy: tag requests so the proxy records them as
    /// crawler traffic and never holds them for interception.
    #[must_use]
    pub const fn via_penta_proxy(mut self) -> Self {
        self.via_penta_proxy = true;
        self
    }
}

/// Stops the page's own dialogs from holding a call: `alert` returns at once, `confirm` agrees,
/// `prompt` answers with nothing.
const NO_DIALOGS_JS: &str =
    "window.alert = () => {}; window.confirm = () => true; window.prompt = () => '';";

/// One browser tab driven a step at a time: navigate, click, fill a field, run a script, read
/// the page text, take a screenshot. It owns the [`Browser`], so the browser closes with it.
/// Scope is the caller's to check (before a navigation, and against [`BrowserPage::url`] after
/// any step that can move the page); the traffic goes through whatever proxy the browser was
/// launched with.
pub struct BrowserPage {
    browser: Browser,
    target_id: String,
    session: String,
    loaded: bool,
    last_network: Instant,
}

impl std::fmt::Debug for BrowserPage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrowserPage").finish_non_exhaustive()
    }
}

impl BrowserPage {
    /// Open a blank tab in `browser`.
    pub async fn open(browser: Browser) -> Result<Self, BrowserError> {
        let cdp = &browser.cdp;
        let target = cdp
            .call(None, "Target.createTarget", json!({ "url": "about:blank" }))
            .await?;
        let target_id = target["targetId"].as_str().unwrap_or_default().to_string();
        let attached = cdp
            .call(
                None,
                "Target.attachToTarget",
                json!({ "targetId": target_id, "flatten": true }),
            )
            .await?;
        let session = attached["sessionId"]
            .as_str()
            .ok_or_else(|| BrowserError::Protocol("no session id".into()))?
            .to_string();
        for method in ["Page.enable", "Network.enable", "Runtime.enable"] {
            cdp.call(Some(&session), method, json!({})).await?;
        }
        if browser.via_penta_proxy {
            cdp.call(
                Some(&session),
                "Network.setExtraHTTPHeaders",
                json!({ "headers": { crate::CRAWLER_TOOL_HEADER: crate::CRAWLER_TOKEN.as_str() } }),
            )
            .await?;
        }
        cdp.call(
            Some(&session),
            "Page.addScriptToEvaluateOnNewDocument",
            json!({ "source": NO_DIALOGS_JS }),
        )
        .await?;
        Ok(Self {
            browser,
            target_id,
            session,
            loaded: false,
            last_network: Instant::now(),
        })
    }

    async fn call(&self, method: &str, params: Value) -> Result<Value, BrowserError> {
        self.browser
            .cdp
            .call(Some(&self.session), method, params)
            .await
    }

    /// Handle one event of this tab; `false` when none arrived before `until`.
    async fn pump_one(&mut self, until: Instant) -> bool {
        let Some(event) = self.browser.cdp.next_event(until).await else {
            return false;
        };
        if event.session_id.as_deref() != Some(self.session.as_str()) {
            return true;
        }
        match event.method.as_str() {
            "Page.loadEventFired" | "Page.navigatedWithinDocument" => self.loaded = true,
            "Network.requestWillBeSent" | "Network.loadingFinished" | "Network.loadingFailed" => {
                self.last_network = Instant::now();
            }
            _ => {}
        }
        true
    }

    /// Drop the events that arrived since the last step.
    async fn drain(&mut self) {
        while self.pump_one(Instant::now()).await {}
    }

    /// Wait until the network has been quiet for a moment (at most a few seconds).
    async fn settle(&mut self) {
        let hard_stop = Instant::now() + MAX_SETTLE;
        self.last_network = Instant::now();
        loop {
            let quiet_at = self.last_network + NETWORK_IDLE;
            let now = Instant::now();
            if now >= quiet_at || now >= hard_stop {
                break;
            }
            let until = quiet_at.min(hard_stop);
            while Instant::now() < until && self.pump_one(until).await {}
        }
    }

    /// Load `url` and wait for the page to finish loading and the network to go quiet.
    pub async fn navigate(&mut self, url: &str, timeout: Duration) -> Result<(), BrowserError> {
        self.drain().await;
        self.loaded = false;
        let nav = self.call("Page.navigate", json!({ "url": url })).await?;
        if let Some(err) = nav["errorText"].as_str().filter(|e| !e.is_empty()) {
            return Err(BrowserError::Protocol(format!("navigation failed: {err}")));
        }
        let deadline = Instant::now() + timeout;
        while !self.loaded {
            if Instant::now() >= deadline {
                return Err(BrowserError::Protocol("page load timed out".into()));
            }
            self.pump_one(deadline).await;
        }
        self.settle().await;
        Ok(())
    }

    /// Run `expression` in the page and return its value (a promise is awaited), then wait for
    /// the network the script started to go quiet. A script that throws is an error carrying
    /// the page's message.
    pub async fn eval(&mut self, expression: &str) -> Result<Value, BrowserError> {
        let value = self.peek(expression).await?;
        self.settle().await;
        Ok(value)
    }

    /// [`Self::eval`] without the wait, for reads that start nothing.
    async fn peek(&mut self, expression: &str) -> Result<Value, BrowserError> {
        self.drain().await;
        let out = self
            .call(
                "Runtime.evaluate",
                json!({ "expression": expression, "returnByValue": true, "awaitPromise": true }),
            )
            .await?;
        if let Some(details) = out.get("exceptionDetails") {
            let message = details["exception"]["description"]
                .as_str()
                .or_else(|| details["text"].as_str())
                .unwrap_or("the script threw");
            return Err(BrowserError::Protocol(format!("script error: {message}")));
        }
        Ok(out["result"]["value"].clone())
    }

    /// The address the page is at now.
    pub async fn url(&mut self) -> Result<String, BrowserError> {
        let value = self.peek("location.href").await?;
        Ok(value.as_str().unwrap_or("about:blank").to_string())
    }

    /// The visible text of the page.
    pub async fn text(&mut self) -> Result<String, BrowserError> {
        let value = self
            .peek("document.body ? document.body.innerText : ''")
            .await?;
        Ok(value.as_str().unwrap_or_default().to_string())
    }

    /// Click the first element `selector` matches; `false` when none matches.
    pub async fn click(&mut self, selector: &str) -> Result<bool, BrowserError> {
        let selector = Value::String(selector.to_string());
        let found = self
            .eval(&format!(
                "(() => {{ const el = document.querySelector({selector}); if (!el) return false; \
                 el.scrollIntoView({{ block: 'center' }}); el.click(); return true; }})()"
            ))
            .await?;
        Ok(found.as_bool().unwrap_or(false))
    }

    /// Set the value of the first field `selector` matches, as typing would (the page's
    /// `input` and `change` handlers run); `false` when none matches.
    pub async fn fill(&mut self, selector: &str, value: &str) -> Result<bool, BrowserError> {
        let selector = Value::String(selector.to_string());
        let value = Value::String(value.to_string());
        let found = self
            .eval(&format!(
                "(() => {{ const el = document.querySelector({selector}); if (!el) return false; \
                 el.focus(); \
                 const proto = el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype \
                   : el instanceof HTMLSelectElement ? HTMLSelectElement.prototype \
                   : HTMLInputElement.prototype; \
                 const d = Object.getOwnPropertyDescriptor(proto, 'value'); \
                 if (d && d.set) d.set.call(el, {value}); else el.value = {value}; \
                 el.dispatchEvent(new Event('input', {{ bubbles: true }})); \
                 el.dispatchEvent(new Event('change', {{ bubbles: true }})); return true; }})()"
            ))
            .await?;
        Ok(found.as_bool().unwrap_or(false))
    }

    /// A PNG of the visible page.
    pub async fn screenshot(&mut self) -> Result<Vec<u8>, BrowserError> {
        self.drain().await;
        let out = self
            .call("Page.captureScreenshot", json!({ "format": "png" }))
            .await?;
        let data = out["data"]
            .as_str()
            .ok_or_else(|| BrowserError::Protocol("no screenshot data".into()))?;
        base64::engine::general_purpose::STANDARD
            .decode(data)
            .map_err(|e| BrowserError::Protocol(format!("screenshot data: {e}")))
    }

    /// Leave the current page for a blank one (after it went somewhere the caller refuses).
    pub async fn blank(&mut self) {
        self.loaded = false;
        let _ = self
            .call("Page.navigate", json!({ "url": "about:blank" }))
            .await;
    }

    /// Close every other tab of the browser (a popup or a `target=_blank` link opens one);
    /// returns how many it closed.
    pub async fn close_other_tabs(&self) -> Result<usize, BrowserError> {
        let targets = self
            .browser
            .cdp
            .call(None, "Target.getTargets", json!({}))
            .await?;
        let mut closed = 0;
        for info in targets["targetInfos"].as_array().into_iter().flatten() {
            let id = info["targetId"].as_str().unwrap_or_default();
            if info["type"] == "page" && !id.is_empty() && id != self.target_id {
                self.browser
                    .cdp
                    .call(None, "Target.closeTarget", json!({ "targetId": id }))
                    .await?;
                closed += 1;
            }
        }
        Ok(closed)
    }

    /// Close the tab; dropping the page closes the browser.
    pub async fn close(self) {
        let _ = self
            .browser
            .cdp
            .call(
                None,
                "Target.closeTarget",
                json!({ "targetId": self.target_id }),
            )
            .await;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct BrowserCrawlConfig {
    pub max_pages: usize,
    pub max_depth: usize,
    pub page_timeout_ms: u64,
    /// Click buttons and other script-driven elements on each page (skipping ones labelled as
    /// destructive, like delete or log out) to reach calls made only on interaction.
    pub click_elements: bool,
    /// Plant canaries in page sources and report the DOM sinks they reach.
    pub dom_hooks: bool,
}

impl Default for BrowserCrawlConfig {
    fn default() -> Self {
        Self {
            max_pages: 50,
            max_depth: 3,
            page_timeout_ms: 15_000,
            click_elements: false,
            dom_hooks: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CrawledPage {
    pub url: String,
    pub title: String,
    pub depth: usize,
    pub links: usize,
}

/// A request a page made from script (XHR or fetch).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScriptRequest {
    pub method: String,
    pub url: String,
    pub headers: BTreeMap<String, String>,
    pub body: String,
    /// `XHR` or `Fetch`.
    pub kind: String,
    /// Page that made the call.
    pub page_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PageForm {
    pub action: String,
    pub method: String,
    pub fields: Vec<String>,
}

/// A planted canary that reached a DOM sink.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DomSinkHit {
    pub sink: String,
    /// `URL query`, `URL fragment`, `window.name` or `postMessage`.
    pub source: String,
    pub page_url: String,
    /// Text around the canary as the sink received it.
    pub value: String,
    /// Which of `<>"'` reached the sink unencoded right after the canary.
    pub unencoded: String,
    pub stack: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserCrawlReport {
    pub pages: Vec<CrawledPage>,
    pub script_requests: Vec<ScriptRequest>,
    pub forms: Vec<PageForm>,
    pub dom_hits: Vec<DomSinkHit>,
    pub skipped_out_of_scope: usize,
    /// The page limit stopped the crawl.
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BrowserCrawlEvent {
    Page { page: CrawledPage },
    ScriptRequest { request: ScriptRequest },
    DomHit { finding: Box<EndpointFinding> },
    Error { url: String, message: String },
}

/// Crawl from `seeds` in a fresh browser tab, visiting in-scope pages breadth first.
pub async fn browser_crawl(
    browser: &Browser,
    seeds: &[String],
    config: &BrowserCrawlConfig,
    ctx: AttackContext<'_>,
    control: &AttackControl,
    mut on_event: impl FnMut(BrowserCrawlEvent),
) -> Result<BrowserCrawlReport, BrowserError> {
    let cdp = &browser.cdp;
    let target = cdp
        .call(None, "Target.createTarget", json!({ "url": "about:blank" }))
        .await?;
    let target_id = target["targetId"].as_str().unwrap_or_default().to_string();
    let attached = cdp
        .call(
            None,
            "Target.attachToTarget",
            json!({ "targetId": target_id, "flatten": true }),
        )
        .await?;
    let session = attached["sessionId"]
        .as_str()
        .ok_or_else(|| BrowserError::Protocol("no session id".into()))?
        .to_string();
    let canary = format!("pnt{:08x}", nonce() as u32);
    let mut crawl = Crawl {
        cdp,
        session: &session,
        canary: canary.clone(),
        report: BrowserCrawlReport::default(),
        seen_requests: BTreeSet::new(),
        seen_hits: BTreeSet::new(),
        current_page: String::new(),
        loaded: false,
        last_network: Instant::now(),
    };
    for method in ["Page.enable", "Network.enable", "Runtime.enable"] {
        cdp.call(Some(&session), method, json!({})).await?;
    }
    if browser.via_penta_proxy {
        cdp.call(
            Some(&session),
            "Network.setExtraHTTPHeaders",
            json!({ "headers": { crate::CRAWLER_TOOL_HEADER: crate::CRAWLER_TOKEN.as_str() } }),
        )
        .await?;
    }
    if config.dom_hooks {
        cdp.call(
            Some(&session),
            "Runtime.addBinding",
            json!({ "name": SINK_BINDING }),
        )
        .await?;
        cdp.call(
            Some(&session),
            "Page.addScriptToEvaluateOnNewDocument",
            json!({ "source": DOM_HOOKS_JS.replace("__CANARY__", &canary) }),
        )
        .await?;
    }

    let page_timeout = Duration::from_millis(config.page_timeout_ms.max(1_000));
    let mut queue: VecDeque<(String, usize)> = seeds
        .iter()
        .filter_map(|s| normalize(s, &canary))
        .map(|s| (s, 0))
        .collect();
    let mut visited = BTreeSet::new();
    while let Some((url, depth)) = queue.pop_front() {
        if !control.proceed().await {
            break;
        }
        if !visited.insert(url.clone()) {
            continue;
        }
        if crawl.report.pages.len() >= config.max_pages {
            crawl.report.truncated = true;
            break;
        }
        let Some(host) = in_scope_host(&url, ctx.policy) else {
            crawl.report.skipped_out_of_scope += 1;
            continue;
        };
        ctx.pacer.acquire(&host).await;
        let target_url = if config.dom_hooks {
            with_canary(&url, &canary)
        } else {
            url.clone()
        };
        if let Err(message) = crawl
            .navigate(&target_url, page_timeout, &mut on_event)
            .await
        {
            on_event(BrowserCrawlEvent::Error {
                url: url.clone(),
                message,
            });
            continue;
        }
        let extracted = crawl.evaluate(EXTRACT_JS).await.unwrap_or(Value::Null);
        let mut links: Vec<String> = extracted["links"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter_map(|l| normalize(l, &canary))
            .collect();
        for form in extracted["forms"].as_array().into_iter().flatten() {
            let form = PageForm {
                action: normalize(form["action"].as_str().unwrap_or(&url), &canary)
                    .unwrap_or_else(|| url.clone()),
                method: form["method"]
                    .as_str()
                    .unwrap_or("get")
                    .to_ascii_uppercase(),
                fields: form["fields"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect(),
            };
            if !crawl.report.forms.contains(&form) {
                crawl.report.forms.push(form);
            }
        }
        if config.click_elements {
            links.extend(
                crawl
                    .click_through(&target_url, page_timeout, &mut on_event)
                    .await,
            );
        }
        let page = CrawledPage {
            url: url.clone(),
            title: extracted["title"].as_str().unwrap_or_default().to_string(),
            depth,
            links: links.len(),
        };
        crawl.report.pages.push(page.clone());
        on_event(BrowserCrawlEvent::Page { page });
        if depth < config.max_depth {
            for link in links {
                if !visited.contains(&link) {
                    queue.push_back((link, depth + 1));
                }
            }
        }
    }
    // Late events (calls fired just before leaving the last page).
    crawl
        .pump(Instant::now() + Duration::from_millis(200), &mut on_event)
        .await;
    let _ = cdp
        .call(None, "Target.closeTarget", json!({ "targetId": target_id }))
        .await;

    let findings: Vec<EndpointFinding> = crawl
        .report
        .dom_hits
        .iter()
        .map(|hit| {
            let mut finding = dom_finding(hit);
            finding.finding_id = persist_endpoint_finding(ctx, &finding, "dom");
            finding
        })
        .collect();
    for finding in findings {
        on_event(BrowserCrawlEvent::DomHit {
            finding: Box::new(finding),
        });
    }
    Ok(crawl.report)
}

struct Crawl<'a> {
    cdp: &'a Cdp,
    session: &'a str,
    canary: String,
    report: BrowserCrawlReport,
    seen_requests: BTreeSet<(String, String, String)>,
    seen_hits: BTreeSet<(String, String, String)>,
    current_page: String,
    loaded: bool,
    last_network: Instant,
}

impl Crawl<'_> {
    async fn call(&self, method: &str, params: Value) -> Result<Value, BrowserError> {
        self.cdp.call(Some(self.session), method, params).await
    }

    async fn evaluate(&self, expression: &str) -> Result<Value, BrowserError> {
        let out = self
            .call(
                "Runtime.evaluate",
                json!({ "expression": expression, "returnByValue": true, "awaitPromise": true }),
            )
            .await?;
        Ok(out["result"]["value"].clone())
    }

    /// Navigate and wait for the load event, then for the network to go quiet.
    async fn navigate(
        &mut self,
        url: &str,
        timeout: Duration,
        on_event: &mut impl FnMut(BrowserCrawlEvent),
    ) -> Result<(), String> {
        self.loaded = false;
        self.current_page = strip_canary(url, &self.canary);
        let nav = self
            .call("Page.navigate", json!({ "url": url }))
            .await
            .map_err(|e| e.to_string())?;
        if let Some(err) = nav["errorText"].as_str().filter(|e| !e.is_empty()) {
            return Err(err.to_string());
        }
        let deadline = Instant::now() + timeout;
        while !self.loaded {
            if Instant::now() >= deadline {
                return Err("page load timed out".into());
            }
            self.pump_one(deadline, on_event).await;
        }
        self.settle(on_event).await;
        Ok(())
    }

    async fn settle(&mut self, on_event: &mut impl FnMut(BrowserCrawlEvent)) {
        let hard_stop = Instant::now() + MAX_SETTLE;
        self.last_network = Instant::now();
        loop {
            let quiet_at = self.last_network + NETWORK_IDLE;
            let now = Instant::now();
            if now >= quiet_at || now >= hard_stop {
                break;
            }
            self.pump(quiet_at.min(hard_stop), on_event).await;
        }
    }

    async fn pump(&mut self, until: Instant, on_event: &mut impl FnMut(BrowserCrawlEvent)) {
        while Instant::now() < until {
            if !self.pump_one(until, on_event).await {
                break;
            }
        }
    }

    /// Handle one event; `false` when none arrived before `until`.
    async fn pump_one(
        &mut self,
        until: Instant,
        on_event: &mut impl FnMut(BrowserCrawlEvent),
    ) -> bool {
        let Some(event) = self.cdp.next_event(until).await else {
            return false;
        };
        if event.session_id.as_deref() != Some(self.session) {
            return true;
        }
        let p = &event.params;
        match event.method.as_str() {
            "Page.loadEventFired" => self.loaded = true,
            "Page.javascriptDialogOpening" => {
                let _ = self
                    .call("Page.handleJavaScriptDialog", json!({ "accept": true }))
                    .await;
            }
            "Network.requestWillBeSent" => {
                self.last_network = Instant::now();
                let kind = p["type"].as_str().unwrap_or_default();
                if matches!(kind, "XHR" | "Fetch") {
                    let req = &p["request"];
                    let request = ScriptRequest {
                        method: req["method"].as_str().unwrap_or("GET").to_string(),
                        url: strip_canary(req["url"].as_str().unwrap_or_default(), &self.canary),
                        headers: req["headers"]
                            .as_object()
                            .into_iter()
                            .flatten()
                            .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_string())))
                            .collect(),
                        body: req["postData"].as_str().unwrap_or_default().to_string(),
                        kind: kind.to_string(),
                        page_url: self.current_page.clone(),
                    };
                    let key = (
                        request.method.clone(),
                        request.url.clone(),
                        request.body.clone(),
                    );
                    if self.seen_requests.insert(key) {
                        self.report.script_requests.push(request.clone());
                        on_event(BrowserCrawlEvent::ScriptRequest { request });
                    }
                }
            }
            "Network.loadingFinished" | "Network.loadingFailed" => {
                self.last_network = Instant::now();
            }
            "Runtime.bindingCalled" if p["name"] == SINK_BINDING => {
                if let Some(hit) = p["payload"]
                    .as_str()
                    .and_then(|s| serde_json::from_str::<Value>(s).ok())
                {
                    self.record_hit(&hit);
                }
            }
            _ => {}
        }
        true
    }

    fn record_hit(&mut self, hit: &Value) {
        let source = match hit["source"].as_str().unwrap_or_default() {
            "q" => "URL query",
            "h" => "URL fragment",
            "n" => "window.name",
            "m" => "postMessage",
            _ => return,
        };
        let page_url = strip_canary(hit["url"].as_str().unwrap_or_default(), &self.canary);
        let sink = hit["sink"].as_str().unwrap_or_default().to_string();
        let path =
            Url::parse(&page_url).map_or_else(|_| page_url.clone(), |u| u.path().to_string());
        if !self
            .seen_hits
            .insert((sink.clone(), source.to_string(), path))
        {
            return;
        }
        self.report.dom_hits.push(DomSinkHit {
            sink,
            source: source.into(),
            page_url,
            value: hit["value"].as_str().unwrap_or_default().to_string(),
            unencoded: hit["unencoded"].as_str().unwrap_or_default().to_string(),
            stack: hit["stack"].as_str().unwrap_or_default().to_string(),
        });
    }

    /// Click each interactive element once; returns pages that clicks navigated to.
    async fn click_through(
        &mut self,
        page_url: &str,
        timeout: Duration,
        on_event: &mut impl FnMut(BrowserCrawlEvent),
    ) -> Vec<String> {
        let mut found = Vec::new();
        let count = self
            .evaluate(&format!("({CLICKABLES_JS})().length"))
            .await
            .ok()
            .and_then(|v| v.as_u64())
            .map_or(0, |n| usize::try_from(n).unwrap_or(0))
            .min(MAX_CLICKS_PER_PAGE);
        for i in 0..count {
            let before = self.evaluate("location.href").await.unwrap_or(Value::Null);
            let _ = self
                .evaluate(&format!(
                    "(() => {{ const el = ({CLICKABLES_JS})()[{i}]; if (el) el.click(); }})()"
                ))
                .await;
            self.settle(on_event).await;
            let after = self.evaluate("location.href").await.unwrap_or(Value::Null);
            if after != before {
                if let Some(url) = after.as_str().and_then(|u| normalize(u, &self.canary)) {
                    found.push(url);
                }
                if self.navigate(page_url, timeout, on_event).await.is_err() {
                    break;
                }
            }
        }
        found
    }
}

/// `host` of an in-scope http(s) URL (a page visit is a passive action).
fn in_scope_host(url: &str, policy: &ScopePolicy) -> Option<String> {
    let parsed = Url::parse(url).ok()?;
    let host = parsed.host_str()?.to_string();
    let host_port = format!("{host}:{}", parsed.port_or_known_default()?);
    matches!(
        policy.evaluate_host(&host_port, ActionRisk::Passive),
        PolicyDecision::Allow
    )
    .then_some(host)
}

/// http(s) URL without fragment or planted canaries; `None` for other schemes.
fn normalize(url: &str, canary: &str) -> Option<String> {
    let clean = strip_canary(url, canary);
    let mut parsed = Url::parse(&clean).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    parsed.set_fragment(None);
    Some(parsed.to_string())
}

/// Plant the canary in every query value (or a dedicated parameter) and in an empty fragment.
fn with_canary(url: &str, canary: &str) -> String {
    let Ok(mut parsed) = Url::parse(url) else {
        return url.to_string();
    };
    let planted = format!("{canary}q<>\"'");
    let pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), format!("{v}{planted}")))
        .collect();
    {
        let mut query = parsed.query_pairs_mut();
        query.clear();
        if pairs.is_empty() {
            query.append_pair(CANARY_PARAM, &planted);
        } else {
            for (k, v) in &pairs {
                query.append_pair(k, v);
            }
        }
    }
    if parsed.fragment().is_none_or(str::is_empty) {
        parsed.set_fragment(Some(&format!("{canary}h<>\"'")));
    }
    parsed.to_string()
}

/// Remove planted canaries (and the dedicated parameter) from a URL.
fn strip_canary(url: &str, canary: &str) -> String {
    let Ok(mut parsed) = Url::parse(url) else {
        return url.to_string();
    };
    // The canary, its source tag, and the probe characters after it (raw or percent-encoded).
    let clean = |v: &str| {
        const TAIL: [&str; 8] = ["<", ">", "\"", "'", "%3C", "%3E", "%22", "%27"];
        let mut out = v.to_string();
        while let Some(i) = out.find(canary) {
            let mut end = (i + canary.len() + 1).min(out.len());
            while let Some(t) = TAIL
                .iter()
                .find(|t| out[end..].to_ascii_uppercase().starts_with(*t))
            {
                end += t.len();
            }
            out.replace_range(i..end, "");
        }
        out
    };
    let pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .filter(|(k, _)| k != CANARY_PARAM)
        .map(|(k, v)| (k.into_owned(), clean(&v)))
        .collect();
    if pairs.is_empty() {
        parsed.set_query(None);
    } else {
        parsed.query_pairs_mut().clear().extend_pairs(&pairs);
    }
    if let Some(fragment) = parsed.fragment().map(clean) {
        parsed.set_fragment((!fragment.is_empty()).then_some(fragment.as_str()));
    }
    parsed.to_string()
}

const EXEC_SINKS: &[&str] = &[
    "eval",
    "Function",
    "setTimeout",
    "setInterval",
    "script.text",
    "script.src",
];

fn dom_finding(hit: &DomSinkHit) -> EndpointFinding {
    let url_sink = matches!(
        hit.sink.as_str(),
        "a.href" | "iframe.src" | "form.action" | "window.open" | "location"
    ) || hit.sink.starts_with("setAttribute(href")
        || hit.sink.starts_with("setAttribute(src")
        || hit.sink.starts_with("setAttribute(action");
    let exec = EXEC_SINKS.contains(&hit.sink.as_str());
    let (title, cwe, severity) = if url_sink {
        (
            format!(
                "DOM URL injection candidate: {} reaches {}",
                hit.source, hit.sink
            ),
            "CWE-601",
            ApiAuditSeverity::Medium,
        )
    } else if exec || hit.unencoded.contains('<') {
        (
            format!("DOM XSS: {} reaches {}", hit.source, hit.sink),
            "CWE-79",
            ApiAuditSeverity::High,
        )
    } else {
        (
            format!("DOM XSS candidate: {} reaches {}", hit.source, hit.sink),
            "CWE-79",
            ApiAuditSeverity::Medium,
        )
    };
    let encoded_note = if hit.unencoded.is_empty() {
        "the characters <>\"' arrived encoded or stripped".to_string()
    } else {
        format!("unencoded characters after the canary: {}", hit.unencoded)
    };
    EndpointFinding {
        rule_id: format!(
            "dom-{}-{}",
            hit.sink
                .to_ascii_lowercase()
                .replace(|c: char| !c.is_ascii_alphanumeric(), "-"),
            hit.source
                .to_ascii_lowercase()
                .replace(|c: char| !c.is_ascii_alphanumeric(), "-")
        ),
        category: "DOM-based vulnerability".into(),
        cwe: cwe.into(),
        severity,
        title,
        evidence: format!(
            "{} value: {}\n{encoded_note}\nStack:\n{}",
            hit.sink, hit.value, hit.stack
        ),
        remediation: "Do not pass attacker-controllable page sources to HTML, script or URL \
            sinks. Use textContent or safe DOM APIs, validate URLs against an allowlist of \
            schemes and origins, and check event.origin in message handlers."
            .into(),
        method: "GET".into(),
        url: hit.page_url.clone(),
        traffic_id: None,
        finding_id: None,
    }
}

/// Links, forms and title of the current page.
const EXTRACT_JS: &str = r#"(() => {
  const abs = (u) => { try { return new URL(u, location.href).href; } catch (_) { return null; } };
  const links = new Set();
  for (const el of document.querySelectorAll("a[href], area[href], iframe[src], frame[src]")) {
    const u = abs(el.getAttribute("href") || el.getAttribute("src"));
    if (u) links.add(u);
  }
  const forms = [...document.forms].map((f) => ({
    action: abs(f.getAttribute("action") || location.href),
    method: (f.getAttribute("method") || "get").toLowerCase(),
    fields: [...f.elements].map((e) => e.name).filter(Boolean),
  }));
  return { title: document.title, links: [...links], forms };
})()"#;

/// Elements worth clicking, minus ones that look destructive.
const CLICKABLES_JS: &str = r##"() => [...document.querySelectorAll(
  'button, [role="button"], [onclick], a[href^="javascript:"], a[href="#"], input[type="button"]'
)].filter((el) => {
  const text = (el.innerText || el.value || el.getAttribute("aria-label") || "").toLowerCase();
  return el.offsetParent !== null && !el.closest("form") &&
    !/(delete|remove|log ?out|sign ?out|destroy|drop|revoke|deactivate|unsubscribe|cancel account)/.test(text);
})"##;

/// Wraps DOM sinks; a value holding the canary followed by a source tag is reported through the
/// `__pentaSink` binding. Also plants the canary in `window.name` and sends it by `postMessage`.
const DOM_HOOKS_JS: &str = r#"(() => {
  if (window.__pentaHooked) return;
  Object.defineProperty(window, "__pentaHooked", { value: true });
  const C = "__CANARY__";
  const report = (sink, value) => {
    try {
      if (value === undefined || value === null) return;
      const s = String(value);
      const i = s.indexOf(C);
      if (i < 0) return;
      const binding = window.__pentaSink;
      if (typeof binding !== "function") return;
      const after = s.slice(i + C.length + 1, i + C.length + 5);
      const unencoded = [..."<>\"'"].filter((c) => after.includes(c)).join("");
      binding(JSON.stringify({
        sink, source: s.charAt(i + C.length), unencoded,
        value: s.slice(Math.max(0, i - 120), i + 160), url: location.href,
        stack: (new Error().stack || "").split("\n").slice(2, 8).join("\n"),
      }));
    } catch (_) {}
  };
  const setter = (proto, prop, sink) => {
    const d = proto && Object.getOwnPropertyDescriptor(proto, prop);
    if (!d || !d.set) return;
    Object.defineProperty(proto, prop, { ...d, set(v) { report(sink, v); return d.set.call(this, v); } });
  };
  setter(Element.prototype, "innerHTML", "innerHTML");
  setter(Element.prototype, "outerHTML", "outerHTML");
  setter(HTMLIFrameElement.prototype, "srcdoc", "iframe.srcdoc");
  setter(HTMLIFrameElement.prototype, "src", "iframe.src");
  setter(HTMLScriptElement.prototype, "src", "script.src");
  setter(HTMLScriptElement.prototype, "text", "script.text");
  setter(HTMLAnchorElement.prototype, "href", "a.href");
  setter(HTMLFormElement.prototype, "action", "form.action");
  const wrap = (obj, name, sink, pick) => {
    const orig = obj && obj[name];
    if (typeof orig !== "function") return;
    obj[name] = function (...args) { report(typeof sink === "function" ? sink(args) : sink, pick(args)); return orig.apply(this, args); };
  };
  wrap(Element.prototype, "insertAdjacentHTML", "insertAdjacentHTML", (a) => a[1]);
  wrap(Element.prototype, "setAttribute", (a) => `setAttribute(${String(a[0]).toLowerCase()})`,
    (a) => /^(on|href$|src$|action$|formaction$|srcdoc$)/i.test(String(a[0])) ? a[1] : "");
  wrap(Document.prototype, "write", "document.write", (a) => a.join(""));
  wrap(Document.prototype, "writeln", "document.writeln", (a) => a.join(""));
  wrap(Range.prototype, "createContextualFragment", "createContextualFragment", (a) => a[0]);
  wrap(window, "eval", "eval", (a) => a[0]);
  wrap(window, "setTimeout", "setTimeout", (a) => typeof a[0] === "string" ? a[0] : "");
  wrap(window, "setInterval", "setInterval", (a) => typeof a[0] === "string" ? a[0] : "");
  wrap(window, "open", "window.open", (a) => a[0]);
  const NativeFunction = window.Function;
  window.Function = new Proxy(NativeFunction, {
    apply(t, self, args) { report("Function", args.join(",")); return Reflect.apply(t, self, args); },
    construct(t, args) { report("Function", args.join(",")); return Reflect.construct(t, args); },
  });
  if (window === window.top) {
    try { if (!window.name) window.name = C + "n<>\"'"; } catch (_) {}
    addEventListener("load", () => setTimeout(() => {
      try {
        postMessage(C + "m<>\"'", "*");
        postMessage({ data: C + "m<>\"'", message: C + "m<>\"'", url: C + "m<>\"'" }, "*");
      } catch (_) {}
    }, 50));
  }
})();"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canaries_are_planted_and_stripped() {
        let canary = "pnt0000abcd";
        let planted = with_canary("https://a.test/p?x=1&y=two", canary);
        assert!(planted.contains("x=1pnt0000abcdq"), "{planted}");
        assert!(planted.contains("#pnt0000abcdh"), "{planted}");
        assert_eq!(strip_canary(&planted, canary), "https://a.test/p?x=1&y=two");
        let bare = with_canary("https://a.test/", canary);
        assert!(bare.contains("penta_canary="), "{bare}");
        assert_eq!(strip_canary(&bare, canary), "https://a.test/");
        assert_eq!(
            normalize("https://a.test/p?x=1pnt0000abcdq%3C%3E%22%27#frag", canary).as_deref(),
            Some("https://a.test/p?x=1")
        );
        assert_eq!(normalize("javascript:alert(1)", canary), None);
    }

    #[test]
    fn hits_are_classified_by_sink_and_encoding() {
        let hit = |sink: &str, unencoded: &str| DomSinkHit {
            sink: sink.into(),
            source: "URL fragment".into(),
            page_url: "https://a.test/".into(),
            value: String::new(),
            unencoded: unencoded.into(),
            stack: String::new(),
        };
        assert_eq!(
            dom_finding(&hit("innerHTML", "<>")).severity,
            ApiAuditSeverity::High
        );
        assert_eq!(
            dom_finding(&hit("innerHTML", "")).severity,
            ApiAuditSeverity::Medium
        );
        assert_eq!(
            dom_finding(&hit("eval", "")).severity,
            ApiAuditSeverity::High
        );
        let redirect = dom_finding(&hit("a.href", "<"));
        assert_eq!(
            (redirect.cwe.as_str(), redirect.severity),
            ("CWE-601", ApiAuditSeverity::Medium)
        );
    }
}
