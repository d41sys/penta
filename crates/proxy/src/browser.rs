//! Headless Chromium driven over the DevTools protocol: a crawler that runs each page's
//! JavaScript, captures the XHR/fetch calls it makes, and hooks DOM sinks to report when a
//! value planted in a page source (query, fragment, `window.name`, `postMessage`) reaches one.
//!
//! The CDP connection is a plain WebSocket on loopback, framed with [`crate::websocket`].

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, Hasher, RandomState};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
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
use crate::api_import::shown_url;
use crate::api_scan::{EndpointFinding, persist_endpoint_finding};
use crate::crawler::{LeftOut, LeftOutWhy, MAX_LISTED_ADDRESSES};
use crate::intruder::{AttackContext, AttackControl};
use crate::login::{
    DESTRUCTIVE_WORDS, form_signs_out_or_destroys, found_address_unsafe, unsafe_to_follow,
};
use crate::recorded::RecordedPart;
use crate::websocket::{WsFrameDecoder, encode_ws_frame};

mod picture;
pub use picture::{PagePicture, PartSource, PictureView, page_picture};

const CDP_CALL_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CDP_MESSAGE_BYTES: usize = 32 * 1024 * 1024;
/// The DevTools events the crawler and the renderer act on; the others, like console messages,
/// are not kept.
const FOLLOWED_EVENTS: [&str; 10] = [
    "Fetch.requestPaused",
    "Network.loadingFailed",
    "Network.loadingFinished",
    "Network.requestWillBeSent",
    "Page.frameNavigated",
    "Page.frameScheduledNavigation",
    "Page.javascriptDialogOpening",
    "Page.loadEventFired",
    "Runtime.bindingCalled",
    "Runtime.executionContextCreated",
];
/// Whether a page's load hangs on the event, which is then kept whatever the queue holds. None
/// can flood: a tab shows one dialog at a time and loads one page at a time. A page may open
/// frames without end, so only the main frame's navigation, which has no parent, counts.
fn never_dropped(method: &str, params: &Value) -> bool {
    match method {
        "Page.javascriptDialogOpening" | "Page.loadEventFired" => true,
        "Page.frameNavigated" => params["frame"]["parentId"].is_null(),
        _ => false,
    }
}
/// How many events, and how many bytes of them, wait to be handled; past either, events are
/// dropped and counted, so a page cannot grow the queue without bound.
const MAX_QUEUED_EVENTS: usize = 8192;
const MAX_QUEUED_EVENT_BYTES: usize = 2 * MAX_CDP_MESSAGE_BYTES;
/// Quiet period after which a page counts as settled.
const NETWORK_IDLE: Duration = Duration::from_millis(500);
const MAX_SETTLE: Duration = Duration::from_secs(4);
/// The same for a page that seems to be starting over, whose loads are still being counted: on
/// a busy machine each one takes long.
const MAX_COUNTED_SETTLE: Duration = Duration::from_secs(12);
/// A page that asked for no other page for this long has stayed: it is not starting over.
const STAYED: Duration = Duration::from_secs(3);
/// Quiet period after which a page that was left sends nothing more.
const LEFT_PAGE_IDLE: Duration = Duration::from_millis(100);
/// Pages a second visit may go through, server redirects included.
const MAX_TAINTED_LOADS: usize = 10;
/// Of those, how many a page still loading at the end of a second visit has gone through when it
/// is starting over too slowly to reach [`MAX_TAINTED_LOADS`].
const MAX_SLOW_TAINTED_LOADS: usize = 3;
/// What every request of a second visit waits, so that a page which goes round in a circle does
/// so slowly even when the crawl is late to stop it.
const TAINTED_LATENCY: Duration = Duration::from_millis(100);
const MAX_CLICKS_PER_PAGE: usize = 15;
/// How many of the requests that carried a marker on second visits a report names.
const MAX_MARKED_REQUESTS: usize = 50;
/// How much of such a request's address and of its method is kept, in characters.
const MAX_MARKED_URL: usize = 500;
const MAX_MARKED_METHOD: usize = 32;
/// How many parameters of such an address are named, and how long a name may be, in characters.
const MAX_MARKED_PARAMS: usize = 20;
const MAX_MARKED_PARAM_NAME: usize = 40;
/// How much longer a page is waited for while the browser has yet to hand over a request's body.
const BODY_TIMEOUT: Duration = Duration::from_secs(1);
/// Written before the canary in a value that is a bare origin, so that the host stays valid.
const BARE_ORIGIN_LEAD: &str = "/;";

/// Every page source a canary is planted in: the tag written after the canary, and the name a
/// hit is reported with. [`DOM_HOOKS_JS`] plants under the same tags.
const SOURCES: [(char, &str); 8] = [
    ('q', "URL query"),
    ('h', "URL fragment"),
    ('n', "window.name"),
    ('m', "postMessage"),
    ('r', "referrer"),
    ('l', "localStorage"),
    ('s', "sessionStorage"),
    ('c', "cookie"),
];
/// The sources planted on a second visit only.
const SECOND_VISIT_TAGS: [char; 3] = ['l', 's', 'c'];
/// The sink of a script that sends the page to a `javascript:` address.
const SCRIPT_ADDRESS_SINK: &str = "javascript: URL";

#[derive(Debug, Error)]
pub enum BrowserError {
    #[error("browser launch failed: {0}")]
    Launch(String),
    #[error("DevTools protocol error: {0}")]
    Protocol(String),
    #[error("the page did not finish loading in {0}s")]
    TooSlow(u64),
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
    /// Size of the message it came in.
    bytes: usize,
    /// When it arrived.
    at: Instant,
}

/// How full the event queue is, and how much it could not hold.
#[derive(Debug, Default)]
struct Backlog {
    events: AtomicUsize,
    bytes: AtomicUsize,
    dropped: AtomicUsize,
}

impl Backlog {
    /// `event` left the queue.
    fn taken(&self, event: &CdpEvent) {
        self.events.fetch_sub(1, Ordering::Relaxed);
        self.bytes.fetch_sub(event.bytes, Ordering::Relaxed);
    }
}

type Pending = Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Value, String>>>>>;
/// The answer to a DevTools call; it closes without one when the connection does.
type Answer = oneshot::Receiver<Result<Value, String>>;

/// A DevTools protocol connection.
struct Cdp {
    out: mpsc::UnboundedSender<Vec<u8>>,
    pending: Pending,
    next_id: AtomicU64,
    events: tokio::sync::Mutex<mpsc::UnboundedReceiver<CdpEvent>>,
    backlog: Arc<Backlog>,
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
        let backlog = Arc::<Backlog>::default();
        let reader_backlog = Arc::clone(&backlog);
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
                WsFrameDecoder::with_limits(MAX_CDP_MESSAGE_BYTES, MAX_CDP_MESSAGE_BYTES)
                    .skipping_oversized();
            let mut bytes = leftover;
            let mut chunk = vec![0_u8; 64 * 1024];
            'read: while let Ok(frames) = decoder.push_and_drain(&bytes) {
                for frame in frames {
                    match frame.opcode {
                        0x1 => {
                            dispatch(&frame.payload, &reader_pending, &event_tx, &reader_backlog);
                        }
                        0x8 => break 'read,
                        _ => {}
                    }
                }
                for head in decoder.take_skipped() {
                    skipped(&head, &reader_pending, &reader_backlog);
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
            backlog,
        })
    }

    async fn call(
        &self,
        session: Option<&str>,
        method: &str,
        params: Value,
    ) -> Result<Value, BrowserError> {
        let answer = self.start(session, method, params)?;
        match tokio::time::timeout(CDP_CALL_TIMEOUT, answer).await {
            Ok(Ok(Ok(v))) => Ok(v),
            Ok(Ok(Err(e))) => Err(BrowserError::Protocol(format!("{method}: {e}"))),
            Ok(Err(_)) => Err(BrowserError::Protocol("browser connection closed".into())),
            Err(_) => Err(BrowserError::Protocol(format!("{method} timed out"))),
        }
    }

    /// Send a call; its answer arrives on the channel.
    fn start(
        &self,
        session: Option<&str>,
        method: &str,
        params: Value,
    ) -> Result<Answer, BrowserError> {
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
        Ok(rx)
    }

    /// Answer a request the browser holds (`Fetch.requestPaused`) with a body not compressed.
    async fn fulfil(
        &self,
        session: &str,
        request: &str,
        status: u16,
        headers: &[Value],
        body: &[u8],
    ) -> Result<(), BrowserError> {
        let answer = json!({
            "requestId": request,
            "responseCode": status,
            "responseHeaders": headers,
            "body": base64::engine::general_purpose::STANDARD.encode(body),
        });
        self.call(Some(session), "Fetch.fulfillRequest", answer)
            .await
            .map(drop)
    }

    /// Fail a request the browser holds.
    async fn refuse(&self, session: &str, request: &str, reason: &str) -> Result<(), BrowserError> {
        let why = json!({ "requestId": request, "errorReason": reason });
        self.call(Some(session), "Fetch.failRequest", why)
            .await
            .map(drop)
    }

    /// Next event, waiting until `deadline` for one; one already queued is returned even after
    /// it. `None` on timeout or a closed connection.
    async fn next_event(&self, deadline: Instant) -> Option<CdpEvent> {
        let mut rx = self.events.lock().await;
        let event = match rx.try_recv() {
            Ok(event) => event,
            Err(_) => tokio::time::timeout(
                deadline.saturating_duration_since(Instant::now()),
                rx.recv(),
            )
            .await
            .ok()
            .flatten()?,
        };
        self.backlog.taken(&event);
        Some(event)
    }

    /// Discard the events still waiting.
    async fn discard_events(&self) {
        let mut rx = self.events.lock().await;
        while let Ok(event) = rx.try_recv() {
            self.backlog.taken(&event);
        }
    }

    /// How many followed events have been dropped for want of room.
    fn dropped_events(&self) -> usize {
        self.backlog.dropped.load(Ordering::Relaxed)
    }
}

/// A message over [`MAX_CDP_MESSAGE_BYTES`] was passed over: the call it answers fails, and an
/// event counts as dropped. `head` is its start, where the browser writes the call's number.
fn skipped(head: &[u8], pending: &Pending, backlog: &Backlog) {
    let id = std::str::from_utf8(head.split(|b| *b == b',').next().unwrap_or_default())
        .ok()
        .and_then(|first| first.strip_prefix("{\"id\":")?.parse::<u64>().ok());
    let Some(id) = id else {
        backlog.dropped.fetch_add(1, Ordering::Relaxed);
        return;
    };
    if let Some(tx) = pending.lock().ok().and_then(|mut m| m.remove(&id)) {
        let _ = tx.send(Err("the answer is too large".into()));
    }
}

fn dispatch(
    payload: &[u8],
    pending: &Pending,
    events: &mpsc::UnboundedSender<CdpEvent>,
    backlog: &Backlog,
) {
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
    } else if let Some(method) = msg.get("method").and_then(Value::as_str)
        && FOLLOWED_EVENTS.contains(&method)
    {
        let bytes = payload.len();
        // Only this task adds to the queue, so what is read here can only have shrunk since.
        let full = backlog.events.load(Ordering::Relaxed) >= MAX_QUEUED_EVENTS
            || backlog.bytes.load(Ordering::Relaxed) + bytes > MAX_QUEUED_EVENT_BYTES;
        if full && !never_dropped(method, &msg["params"]) {
            backlog.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        backlog.events.fetch_add(1, Ordering::Relaxed);
        backlog.bytes.fetch_add(bytes, Ordering::Relaxed);
        // Fails only once the connection's owner is gone, and nothing reads the counts then.
        let _ = events.send(CdpEvent {
            method: method.to_string(),
            params: msg.get("params").cloned().unwrap_or(Value::Null),
            session_id: msg
                .get("sessionId")
                .and_then(Value::as_str)
                .map(str::to_string),
            bytes,
            at: Instant::now(),
        });
    }
}

/// A value a page cannot guess.
fn secret() -> String {
    let random = || RandomState::new().build_hasher().finish();
    format!("{:016x}{:016x}", random(), random())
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

/// The processes of a browser and the profile folder they write to, which end together.
struct Running {
    watch: policy::stop::GroupWatch,
    child: tokio::process::Child,
    /// Empty once its removal has begun.
    profile: PathBuf,
}

impl Running {
    /// Kill what is left of the browser, and return what removes its profile; that blocks.
    fn end(&mut self) -> impl FnOnce() + Send + use<> {
        // Kept until the profile is gone, in case this process ends before that.
        let guard = self.watch.take_guard();
        self.watch.end();
        let profile = std::mem::take(&mut self.profile);
        move || {
            if !profile.as_os_str().is_empty() {
                remove_profile(&profile);
            }
            drop(guard);
        }
    }

    /// Kill what is left of the browser, and wait for it to exit and its profile to be removed.
    async fn kill(&mut self) {
        let removed = tokio::task::spawn_blocking(self.end());
        let _ = self.child.kill().await;
        let _ = removed.await;
    }
}

impl Drop for Running {
    /// The fallback when [`Browser::close`] was not awaited: nothing here waits.
    fn drop(&mut self) {
        if !self.profile.as_os_str().is_empty() {
            std::thread::spawn(self.end());
        }
    }
}

/// Remove a profile directory a browser used, retrying while its helper processes, which outlive
/// the main one briefly, may still write into it.
fn remove_profile(profile: &Path) {
    for _ in 0..10 {
        match std::fs::remove_dir_all(profile) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            _ => std::thread::sleep(Duration::from_millis(200)),
        }
    }
}

/// A running headless browser; killed when dropped.
pub struct Browser {
    running: Running,
    cdp: Cdp,
}

impl std::fmt::Debug for Browser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Browser").finish_non_exhaustive()
    }
}

impl Browser {
    /// Start `executable` headless with a fresh profile in `profile_dir` plus `extra_args` (e.g.
    /// proxy flags). `profile_dir` must be empty or absent, and is removed when the browser ends,
    /// also when this process is killed. Downloads are denied before any page loads.
    pub async fn launch(
        executable: &Path,
        profile_dir: &Path,
        extra_args: &[String],
    ) -> Result<Self, BrowserError> {
        let launch_error = |e: std::io::Error| BrowserError::Launch(e.to_string());
        std::fs::create_dir_all(profile_dir).map_err(launch_error)?;
        // It is removed later, so it must hold nothing of anybody else's.
        if std::fs::read_dir(profile_dir)
            .map_err(launch_error)?
            .next()
            .is_some()
        {
            return Err(BrowserError::Launch(format!(
                "the profile folder {} is not empty",
                profile_dir.display()
            )));
        }
        let port_file = profile_dir.join("DevToolsActivePort");
        let mut command = tokio::process::Command::new(executable);
        command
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
                // A response that sets cookies must not reach the operator's login keychain.
                "--use-mock-keychain",
                "--password-store=basic",
                // Chrome on macOS copies its app bundle at each start and leaves the copy behind
                // when killed. Only the last `--disable-features` counts: `extra_args` with one
                // must name this too.
                "--disable-features=MacAppCodeSignClone",
            ])
            .args(extra_args)
            .arg("about:blank")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        policy::stop::own_group(&mut command);
        let child = command.spawn().map_err(|e| {
            let _ = std::fs::remove_dir(profile_dir);
            BrowserError::Launch(format!("{}: {e}", executable.display()))
        })?;
        let running = Running {
            watch: policy::stop::watch_group_and_folder(
                child.id(),
                policy::stop::WorkKind::Browser,
                Some(profile_dir),
            ),
            child,
            profile: profile_dir.to_path_buf(),
        };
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
            if running.watch.is_stopped() {
                return Err(BrowserError::Launch(policy::stop::Stopped.to_string()));
            }
            if Instant::now() > deadline {
                return Err(BrowserError::Launch(
                    "the browser did not open its DevTools port".into(),
                ));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        let cdp = Cdp::connect(port, &path).await?;
        // For every tab and window of the browser: a page chooses a download's name and content.
        cdp.call(
            None,
            "Browser.setDownloadBehavior",
            json!({ "behavior": "deny" }),
        )
        .await?;
        Ok(Self { running, cdp })
    }

    /// Close the browser, wait for it to exit and remove its profile.
    pub async fn close(mut self) {
        let exited = async {
            tokio::select! {
                _ = self.cdp.call(None, "Browser.close", json!({})) => {}
                _ = self.running.child.wait() => {}
            }
            self.running.child.wait().await
        };
        let _ = tokio::time::timeout(Duration::from_secs(5), exited).await;
        self.running.kill().await;
    }
}

/// A response already received, to load as a page.
#[derive(Debug, Clone, Copy)]
pub struct RecordedPage<'a> {
    /// The address the page is shown at; it decides the page's origin.
    pub url: &'a str,
    pub status: u16,
    pub headers: &'a [(String, String)],
    /// The body as received, not compressed.
    pub body: &'a [u8],
}

/// Where [`OfflineRenderer`] gets the scripts a page loads. It is asked for the exact address,
/// for a GET of a script only; `None` refuses the request, and an error ends the load.
pub trait ScriptSource: Sync {
    fn script(&self, url: &str) -> Result<Option<RecordedPart>, String>;
}

/// How long a loaded page may keep running scripts after its load event.
const OFFLINE_SETTLE: Duration = Duration::from_secs(1);

/// A headless browser that reaches no network: it loads a [`RecordedPage`] from memory and says
/// whether the page's scripts called a function the caller named.
///
/// Every request the page makes is refused at the DevTools layer, except a script its
/// [`ScriptSource`] has, which is answered from there. Under it the browser has a dead proxy, no
/// DNS and no UDP outside a proxy, so a WebSocket or WebRTC peer reaches nothing either.
pub struct OfflineRenderer {
    browser: Browser,
    /// The browser was killed for running past a deadline.
    stopped: bool,
}

impl std::fmt::Debug for OfflineRenderer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OfflineRenderer").finish_non_exhaustive()
    }
}

/// Whether a browser shown `page` might run its HTML. Only answers known to run nothing are
/// skipped: a redirect, an empty answer, a download, and a few inert types. Anything unsure is
/// loaded, so a skip can never hide script that runs.
fn may_run_script(page: &RecordedPage<'_>) -> bool {
    // The last of repeated headers is the one a browser keeps.
    let header = |name: &str| {
        page.headers
            .iter()
            .rfind(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim().to_ascii_lowercase())
    };
    let redirects = (300..=399).contains(&page.status) && header("location").is_some();
    if redirects || matches!(page.status, 100..=199 | 204 | 205 | 304) {
        return false;
    }
    if header("content-disposition").is_some_and(|v| v.starts_with("attachment")) {
        return false;
    }
    let Some(kind) = header("content-type") else {
        return true;
    };
    if kind.contains(',') {
        return true;
    }
    let essence = kind.split(';').next().unwrap_or_default().trim();
    let inert = matches!(
        essence,
        "application/json"
            | "text/json"
            | "text/plain"
            | "text/css"
            | "text/javascript"
            | "application/javascript"
            | "application/octet-stream"
            | "image/png"
            | "image/jpeg"
            | "image/gif"
            | "image/webp"
            | "image/avif"
    ) || essence.ends_with("+json")
        || ["audio/", "video/", "font/"]
            .iter()
            .any(|p| essence.starts_with(p));
    !inert
}

/// `headers` for a body handed over whole and not compressed.
fn fulfilled_headers(headers: &[(String, String)]) -> Vec<Value> {
    headers
        .iter()
        .filter(|(name, _)| {
            !matches!(
                name.to_ascii_lowercase().as_str(),
                "content-length" | "content-encoding" | "transfer-encoding" | "connection"
            )
        })
        .map(|(name, value)| json!({ "name": name, "value": value }))
        .collect()
}

/// What `scripts` has for the request a `Fetch.requestPaused` event tells of, if that is a GET
/// of a script.
fn recorded_script(
    paused: &Value,
    scripts: Option<&dyn ScriptSource>,
) -> Result<Option<RecordedPart>, BrowserError> {
    let request = &paused["request"];
    let (Some(scripts), Some(url)) = (scripts, request["url"].as_str()) else {
        return Ok(None);
    };
    if paused["resourceType"] != "Script" || request["method"] != "GET" {
        return Ok(None);
    }
    scripts.script(url).map_err(BrowserError::Protocol)
}

impl OfflineRenderer {
    /// Start `executable` headless with a fresh profile and no network.
    pub async fn launch(executable: &Path) -> Result<Self, BrowserError> {
        Self::launch_without(executable, "").await
    }

    /// [`Self::launch`] with more browser features turned off: their names, each after a comma.
    async fn launch_without(executable: &Path, features: &str) -> Result<Self, BrowserError> {
        let profile = std::env::temp_dir().join(format!("penta-render-{:032x}", nonce()));
        let args = [
            "--proxy-server=http://127.0.0.1:9".to_string(),
            "--proxy-bypass-list=<-loopback>".to_string(),
            "--host-resolver-rules=MAP * ~NOTFOUND".to_string(),
            "--webrtc-ip-handling-policy=disable_non_proxied_udp".to_string(),
            // No DNS over HTTPS; and no upgrade of an `http` address, which would take the
            // page out of the origin the attack was sent to.
            format!(
                "--disable-features=DnsOverHttps,HttpsUpgrades,HttpsFirstBalancedModeAutoEnable,MacAppCodeSignClone{features}"
            ),
        ];
        Ok(Self {
            browser: Browser::launch(executable, &profile, &args).await?,
            stopped: false,
        })
    }

    /// Whether the browser was killed for running past a deadline; it loads nothing more.
    #[must_use]
    pub const fn stopped(&self) -> bool {
        self.stopped
    }

    /// Kill the browser and wait for it to exit.
    async fn stop(&mut self) {
        self.stopped = true;
        self.browser.running.kill().await;
    }

    /// Close the browser, wait for it to exit and remove its profile.
    pub async fn close(self) {
        self.browser.close().await;
    }

    /// Load `page` in a new tab and report whether script running in the page's own origin
    /// called the global function `function` (a JavaScript identifier) with no arguments. A
    /// call with arguments is how a page hands data to a callback it was told the name of, not
    /// injected script. `false` needs the page to have loaded and run for a second after; a page
    /// that has not before `timeout` is an error, not a `false`. A response known to run nothing
    /// (a redirect, 204, download or inert type) is `false` without loading. Dialogs are
    /// accepted so they do not hold the page. A browser still busy at `timeout` is killed.
    /// Scripts the page loads come from `scripts`; without it none does.
    pub async fn page_calls(
        &mut self,
        page: RecordedPage<'_>,
        scripts: Option<&dyn ScriptSource>,
        function: &str,
        timeout: Duration,
    ) -> Result<bool, BrowserError> {
        let identifier = function
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && function
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !identifier {
            return Err(BrowserError::Protocol(format!(
                "'{function}' is not a function name"
            )));
        }
        if !may_run_script(&page) {
            return Ok(false);
        }
        if self.stopped {
            return Err(BrowserError::Protocol("the browser was stopped".into()));
        }
        let deadline = tokio::time::Instant::now() + timeout;
        let run = async {
            let target = self
                .browser
                .cdp
                .call(None, "Target.createTarget", json!({ "url": "about:blank" }))
                .await?;
            let target_id = target["targetId"].as_str().unwrap_or_default().to_string();
            let answer = self.load(&target_id, page, scripts, function).await;
            Ok::<_, BrowserError>((target_id, answer))
        };
        // One clock over everything the page can slow down, however many events it sends.
        let Ok(run) = tokio::time::timeout_at(deadline, run).await else {
            self.stop().await;
            return Err(BrowserError::Protocol(format!(
                "the page did not finish loading and running in {}s",
                timeout.as_secs()
            )));
        };
        let (target_id, answer) = run?;
        let close =
            self.browser
                .cdp
                .call(None, "Target.closeTarget", json!({ "targetId": target_id }));
        if tokio::time::timeout_at(deadline, close).await.is_err() {
            self.stop().await;
        }
        answer
    }

    async fn load(
        &self,
        target_id: &str,
        page: RecordedPage<'_>,
        scripts: Option<&dyn ScriptSource>,
        function: &str,
    ) -> Result<bool, BrowserError> {
        let cdp = &self.browser.cdp;
        cdp.discard_events().await;
        let dropped = cdp.dropped_events();
        let attached = cdp
            .call(
                None,
                "Target.attachToTarget",
                json!({ "targetId": target_id, "flatten": true }),
            )
            .await?;
        let session = attached["sessionId"]
            .as_str()
            .ok_or_else(|| BrowserError::Protocol("no session id".into()))?;
        let origin = Url::parse(page.url)
            .map_err(|e| BrowserError::Protocol(format!("bad page address: {e}")))?
            .origin()
            .ascii_serialization();
        // Script in an opaque origin (a data: frame, a sandboxed response) is not script in the
        // site. Which origin called is asked of the browser, per script context: anything the
        // page passes to the binding is only its own word.
        let mut own_contexts = HashSet::new();
        // A DevTools binding throws unless called with exactly one string, so the page gets
        // `function` as a wrapper around it. The binding is captured before any page script
        // runs, so the page cannot change it.
        let binding = format!("{function}_seen");
        let wrapper = format!(
            "(() => {{ const seen = window.{binding}; \
             window.{function} = function () {{ if (arguments.length === 0) seen(''); }}; }})();"
        );
        for (method, params) in [
            ("Page.enable", json!({})),
            ("Runtime.enable", json!({})),
            ("Runtime.addBinding", json!({ "name": binding })),
            (
                "Page.addScriptToEvaluateOnNewDocument",
                json!({ "source": wrapper }),
            ),
            (
                "Fetch.enable",
                json!({ "patterns": [{ "urlPattern": "*" }] }),
            ),
        ] {
            cdp.call(Some(session), method, params).await?;
        }
        let headers = fulfilled_headers(page.headers);
        // The navigation's answer and the page's events are awaited together: the browser
        // pauses the document request until it is fulfilled below.
        let navigate = cdp.call(Some(session), "Page.navigate", json!({ "url": page.url }));
        tokio::pin!(navigate);
        let mut navigated = false;
        let mut served = false;
        let mut loaded_at: Option<Instant> = None;
        loop {
            // Before the load event only the caller's deadline ends the wait.
            let until =
                loaded_at.map_or_else(|| Instant::now() + CDP_CALL_TIMEOUT, |t| t + OFFLINE_SETTLE);
            let event = tokio::select! {
                answer = &mut navigate, if !navigated => {
                    navigated = true;
                    if let Some(err) = answer?["errorText"].as_str().filter(|e| !e.is_empty()) {
                        return Err(BrowserError::Protocol(format!("the page did not load: {err}")));
                    }
                    continue;
                }
                event = cdp.next_event(until) => event,
            };
            let Some(event) = event else {
                if Instant::now() < until {
                    return Err(BrowserError::Protocol("the browser went away".into()));
                }
                if loaded_at.is_some() {
                    break;
                }
                continue;
            };
            // What arrived within the settling time is still handled after it; what arrived
            // later ends the wait, so events that keep coming cannot put it off.
            if loaded_at.is_some_and(|t| event.at > t + OFFLINE_SETTLE) {
                break;
            }
            if event.session_id.as_deref() != Some(session) {
                continue;
            }
            let p = &event.params;
            match event.method.as_str() {
                "Fetch.requestPaused" => {
                    let id = p["requestId"].as_str().unwrap_or_default();
                    if !served && p["resourceType"] == "Document" {
                        served = true;
                        cdp.fulfil(session, id, page.status, &headers, page.body)
                            .await?;
                    } else if let Some(script) = recorded_script(p, scripts)? {
                        let mut headers = fulfilled_headers(&script.headers);
                        // Kept out of the browser's cache, so that every page asks for it and
                        // every run says what it was given.
                        headers.push(json!({ "name": "cache-control", "value": "no-store" }));
                        cdp.fulfil(session, id, 200, &headers, &script.body).await?;
                    } else {
                        cdp.refuse(session, id, "BlockedByClient").await?;
                    }
                }
                "Runtime.executionContextCreated" => {
                    let context = &p["context"];
                    let id = context["id"].as_i64();
                    if context["origin"] == origin.as_str() {
                        own_contexts.insert(id);
                    } else {
                        own_contexts.remove(&id);
                    }
                }
                "Runtime.bindingCalled"
                    if p["name"] == binding.as_str()
                        && own_contexts.contains(&p["executionContextId"].as_i64()) =>
                {
                    return Ok(true);
                }
                "Page.javascriptDialogOpening" => {
                    cdp.call(
                        Some(session),
                        "Page.handleJavaScriptDialog",
                        json!({ "accept": true }),
                    )
                    .await?;
                }
                "Page.loadEventFired" => {
                    loaded_at.get_or_insert_with(Instant::now);
                }
                _ => {}
            }
        }
        if cdp.dropped_events() != dropped {
            return Err(BrowserError::Protocol(
                "the page sent more events than can be followed".into(),
            ));
        }
        Ok(false)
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
    /// The fields that came with a value, hidden ones and anti-CSRF tokens among them.
    #[serde(default)]
    pub values: Vec<(String, String)>,
    /// The form says it signs out or deletes: no scan submits it.
    #[serde(default)]
    pub destroys: bool,
}

/// A planted canary that reached a DOM sink.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DomSinkHit {
    pub sink: String,
    /// One of the names in [`SOURCES`].
    pub source: String,
    pub page_url: String,
    /// Text around the canary as the sink received it.
    pub value: String,
    /// Which of `<>"'` reached the sink unencoded right after the canary.
    pub unencoded: String,
    pub stack: String,
}

/// A request of a second visit that carried a marker, which the server may have saved. The
/// marker stands behind the value the page really had stored, which may be a secret: the address
/// is without login and fragment, and the value of each parameter and a part that held the marker
/// are a `…`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MarkedRequest {
    pub method: String,
    pub url: String,
    /// The browser did not hand over the body, so it may hold a marker and may not.
    pub body_unread: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserCrawlReport {
    pub pages: Vec<CrawledPage>,
    pub script_requests: Vec<ScriptRequest>,
    pub forms: Vec<PageForm>,
    pub dom_hits: Vec<DomSinkHit>,
    /// Requests of any kind that second visits sent with a marker in the address, a header or the
    /// body, each once, [`MAX_MARKED_REQUESTS`] at most. URL encoding and JSON escaping leave the
    /// marker's letters and digits as they are, so both count.
    ///
    /// Not seen: WebSocket frames, a marker the page encoded otherwise (Base64, compression) or
    /// streamed, one in a cookie the server set itself, and what DevTools does not tell of this
    /// tab: requests of workers, other windows and frames of other sites, and those a page sends
    /// while it is left, such as a beacon on `pagehide`. The address the crawl itself opened, what
    /// the server redirects it to and the `Referer` that repeats it count only with a marker from
    /// storage or a cookie: a first visit sends the others too.
    #[serde(default)]
    pub marked_requests: Vec<MarkedRequest>,
    /// How many more there were.
    #[serde(default)]
    pub marked_requests_unlisted: usize,
    /// How many pages were opened a second time, with a marker in the storage and cookies they
    /// read.
    #[serde(default)]
    pub second_visits: usize,
    pub skipped_out_of_scope: usize,
    /// Links that may sign out or delete and so were not followed, [`MAX_LISTED_ADDRESSES`] at
    /// most.
    #[serde(default)]
    pub left_out: Vec<LeftOut>,
    #[serde(default)]
    pub left_out_count: usize,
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
    let _work = policy::stop::begin(policy::stop::WorkKind::Crawl);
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
    let canary = new_canary();
    let mut crawl = Crawl {
        cdp,
        session: &session,
        policy: ctx.policy,
        canary: canary.clone(),
        binding: format!("b{}", secret()),
        key: secret(),
        hooks: None,
        main_frame: target_id.clone(),
        origins: BTreeMap::new(),
        frames: BTreeMap::new(),
        page_origin: None,
        reads: BTreeSet::new(),
        tainted: false,
        tainted_loads: 0,
        second_visit: None,
        body_reads: VecDeque::new(),
        body_answer: None,
        last_page_request: Instant::now(),
        destinations: Vec::new(),
        report: BrowserCrawlReport::default(),
        seen_requests: BTreeSet::new(),
        seen_hits: BTreeSet::new(),
        seen_marked: BTreeMap::new(),
        current_page: String::new(),
        load: PageLoad::default(),
        last_network: Instant::now(),
        dropped: cdp.dropped_events(),
    };
    for method in ["Page.enable", "Network.enable", "Runtime.enable"] {
        cdp.call(Some(&session), method, json!({})).await?;
    }
    if config.dom_hooks {
        cdp.call(
            Some(&session),
            "Runtime.addBinding",
            json!({ "name": crawl.binding }),
        )
        .await?;
        crawl.install_hooks(&Value::Null).await?;
    }

    let page_timeout = Duration::from_millis(config.page_timeout_ms.max(1_000));
    let mut queue: VecDeque<(String, usize)> = seeds
        .iter()
        .filter_map(|s| normalize(s, &canary))
        .map(|s| (s, 0))
        .collect();
    let mut visited = BTreeSet::new();
    let mut left_out = BTreeSet::new();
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
        // Only the rate: the page's requests take their own room in flight at the proxy.
        if control.paced(ctx.pacer, &host).await.is_none() {
            break;
        }
        let target_url = if config.dom_hooks {
            with_canary(&url, &canary)
        } else {
            url.clone()
        };
        crawl.reads.clear();
        crawl.destinations.clear();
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
        // A redirect may have led out of the scope: such a page is neither read nor clicked.
        if crawl.left_the_scope(&mut on_event).await {
            crawl.report.skipped_out_of_scope += 1;
            continue;
        }
        let extracted = crawl
            .evaluate(EXTRACT_JS, &mut on_event)
            .await
            .unwrap_or(Value::Null);
        let mut links: Vec<String> = extracted["links"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter_map(|l| normalize(l, &canary))
            .collect();
        for raw in extracted["forms"].as_array().into_iter().flatten() {
            let mut form = PageForm {
                action: normalize(raw["action"].as_str().unwrap_or(&url), &canary)
                    .unwrap_or_else(|| url.clone()),
                method: raw["method"].as_str().unwrap_or("get").to_ascii_uppercase(),
                fields: raw["fields"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect(),
                values: serde_json::from_value(raw["values"].clone()).unwrap_or_default(),
                destroys: false,
            };
            let words = |key: &str| {
                raw[key]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect::<Vec<_>>()
            };
            let method = form.method.as_str();
            form.destroys = words("formactions")
                .iter()
                .filter_map(|to| Url::parse(to).ok())
                .any(|to| unsafe_to_follow(method, &to))
                || Url::parse(&form.action).is_ok_and(|action| {
                    form_signs_out_or_destroys(
                        method,
                        &action,
                        &form.fields,
                        &form.values,
                        &words("buttons"),
                    )
                });
            // The same form on another page differs only in its token: one is enough.
            if !crawl.report.forms.iter().any(|held| {
                held.action == form.action
                    && held.method == form.method
                    && held.fields == form.fields
                    && held.destroys == form.destroys
            }) {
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
        links.append(&mut crawl.destinations);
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
                if visited.contains(&link) {
                    continue;
                }
                // Only what a person typed is opened whatever its name.
                if Url::parse(&link).is_ok_and(|url| found_address_unsafe(&url)) {
                    if left_out.insert(link.clone()) {
                        crawl.report.left_out_count += 1;
                        if crawl.report.left_out.len() < MAX_LISTED_ADDRESSES {
                            crawl.report.left_out.push(LeftOut {
                                url: link,
                                why: LeftOutWhy::MaySignOutOrDelete,
                            });
                        }
                    }
                    continue;
                }
                queue.push_back((link, depth + 1));
            }
        }
        if let Some(taint) = crawl.taint() {
            if !control.proceed().await || control.paced(ctx.pacer, &host).await.is_none() {
                break;
            }
            if let Err(message) = crawl
                .visit_tainted(&target_url, &taint, page_timeout, &mut on_event)
                .await
            {
                on_event(BrowserCrawlEvent::Error {
                    url,
                    message: format!(
                        "the crawl ended here: the browser could not be reset after a second \
                         visit: {message}"
                    ),
                });
                // The page may still be open and tainted: what it sends is not the crawl's.
                crawl.tainted = true;
                break;
            }
        }
    }
    // Late events (calls fired just before leaving the last page).
    crawl
        .pump(Instant::now() + Duration::from_millis(200), &mut on_event)
        .await;
    crawl.end_body_reads();
    crawl.report_dropped(&mut on_event);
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

/// The load of the page a navigation asked for. A load event does not say which page it is of,
/// and one of the page before may still be queued when the navigation returns; but once the main
/// frame has shown the page that was asked for, the one before loads no more.
#[derive(Debug, Default)]
struct PageLoad {
    /// The document the navigation asked for.
    loader: Option<String>,
    shown: bool,
    done: bool,
}

impl PageLoad {
    /// What to wait for after `Page.navigate` answered `navigated`. Without a loader the address
    /// is another place in the same document, and nothing loads.
    fn of(navigated: &Value) -> Self {
        let loader = navigated["loaderId"].as_str().map(str::to_string);
        Self {
            done: loader.is_none(),
            loader,
            shown: false,
        }
    }

    fn see(&mut self, method: &str, params: &Value) {
        let frame = &params["frame"];
        match method {
            "Page.frameNavigated" if frame["parentId"].is_null() => {
                self.shown |=
                    self.loader.is_some() && frame["loaderId"].as_str() == self.loader.as_deref();
            }
            // Also of a page the one asked for went on to before it had loaded.
            "Page.loadEventFired" => self.done |= self.shown,
            _ => {}
        }
    }
}

#[derive(Debug)]
struct FrameDocument {
    origin: String,
    /// Without its fragment.
    url: String,
}

/// A request whose body was not told with it, such as a Blob or a form with a file.
#[derive(Debug)]
struct BodyRead {
    request_id: String,
    method: String,
    address: MarkedAddress,
}

/// The address of a request that carried a marker, as [`MarkedRequest`] shows it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct MarkedAddress {
    shown: String,
    /// Of the address before it was cut, which tells apart two that look the same.
    hash: [u8; 32],
}

impl MarkedAddress {
    fn new(url: &str, canary: &str) -> Self {
        let whole = marked_address(url, canary);
        Self {
            hash: blake3::hash(whole.as_bytes()).into(),
            shown: cut_to(&whole, MAX_MARKED_URL),
        }
    }
}

/// The body in the answer to `Network.getRequestPostData`; `None` when the browser no longer has
/// it. Waits for ever when nothing was asked.
async fn body_of(answer: &mut Option<Answer>) -> Option<String> {
    let Some(answer) = answer else {
        return std::future::pending().await;
    };
    let answer = answer.await.ok()?.ok()?;
    let body = answer["postData"].as_str()?;
    if answer["base64Encoded"] != true {
        return Some(body.to_string());
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(body)
        .ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

struct Crawl<'a> {
    cdp: &'a Cdp,
    session: &'a str,
    policy: &'a ScopePolicy,
    canary: String,
    /// The name the hooks report through, new for every crawl. They take it off the window
    /// before the page's own script runs.
    binding: String,
    /// Sent with every report. A frame that may not run script has the name on its window but
    /// not the hooks, so the name alone proves nothing.
    key: String,
    /// The hooks script now installed.
    hooks: Option<String>,
    main_frame: String,
    /// The origin of each script context.
    origins: BTreeMap<i64, String>,
    /// The document in each frame.
    frames: BTreeMap<String, FrameDocument>,
    /// The origin of the page now open; `None` when it is out of scope.
    page_origin: Option<String>,
    /// Storage keys and cookies the page read, each with the tag of its source.
    reads: BTreeSet<(String, String)>,
    /// The page is being visited with those reads tainted.
    tainted: bool,
    /// Requests for a page in the main frame during that visit.
    tainted_loads: usize,
    /// The request that visit asked for its page with, once sent: those before it are of the page
    /// before.
    second_visit: Option<String>,
    /// Requests of that visit whose bodies the browser has yet to hand over. One is asked for at
    /// a time, as each may be large.
    body_reads: VecDeque<BodyRead>,
    /// The answer for the first of them.
    body_answer: Option<Answer>,
    /// When the main frame last asked for a page.
    last_page_request: Instant,
    /// Where cancelled navigations were going.
    destinations: Vec<String>,
    report: BrowserCrawlReport,
    seen_requests: BTreeSet<(String, String, String)>,
    seen_hits: BTreeSet<(String, String, String)>,
    /// Method and address, and the place in the report of those it names.
    seen_marked: BTreeMap<(String, MarkedAddress), Option<usize>>,
    current_page: String,
    load: PageLoad,
    last_network: Instant,
    /// The connection's dropped events already reported.
    dropped: usize,
}

impl Crawl<'_> {
    async fn call(&self, method: &str, params: Value) -> Result<Value, BrowserError> {
        self.cdp.call(Some(self.session), method, params).await
    }

    /// Run `expression` in the page. A dialog holds the answer back until it is closed, so events
    /// are handled while it is awaited.
    async fn evaluate(
        &mut self,
        expression: &str,
        on_event: &mut impl FnMut(BrowserCrawlEvent),
    ) -> Result<Value, BrowserError> {
        let method = "Runtime.evaluate";
        let params =
            json!({ "expression": expression, "returnByValue": true, "awaitPromise": true });
        let mut answer = self.cdp.start(Some(self.session), method, params)?;
        let deadline = Instant::now() + CDP_CALL_TIMEOUT;
        while Instant::now() < deadline {
            tokio::select! {
                biased;
                out = &mut answer => return match out {
                    Ok(Ok(out)) => Ok(out["result"]["value"].clone()),
                    Ok(Err(e)) => Err(BrowserError::Protocol(format!("{method}: {e}"))),
                    Err(_) => Err(BrowserError::Protocol("browser connection closed".into())),
                },
                handled = self.pump_one(deadline, on_event) => if !handled { break },
            }
        }
        Err(BrowserError::Protocol(format!("{method} timed out")))
    }

    /// Whether the page now open is a web page outside the scope.
    async fn left_the_scope(&mut self, on_event: &mut impl FnMut(BrowserCrawlEvent)) -> bool {
        let at = self.evaluate("location.href", on_event).await;
        at.ok()
            .as_ref()
            .and_then(Value::as_str)
            .is_some_and(|at| at.starts_with("http") && in_scope_host(at, self.policy).is_none())
    }

    /// Run the hooks in every new document. `taint` names the reads that return a canary.
    async fn install_hooks(&mut self, taint: &Value) -> Result<(), BrowserError> {
        if let Some(id) = &self.hooks {
            self.call(
                "Page.removeScriptToEvaluateOnNewDocument",
                json!({ "identifier": id }),
            )
            .await?;
            self.hooks = None;
        }
        let source = DOM_HOOKS_JS
            .replace("__BINDING__", &self.binding)
            .replace("__KEY__", &self.key)
            .replace("__CANARY__", &self.canary)
            .replace("__TAINT__", &taint.to_string());
        let added = self
            .call(
                "Page.addScriptToEvaluateOnNewDocument",
                json!({ "source": source }),
            )
            .await?;
        self.hooks = added["identifier"].as_str().map(str::to_string);
        Ok(())
    }

    /// What a second visit taints: the storage keys and cookies the page read, in its own
    /// origin. `None` when it read none.
    fn taint(&self) -> Option<Value> {
        let origin = self.page_origin.as_ref()?;
        if self.reads.is_empty() {
            return None;
        }
        let mut taint = json!({ "origin": origin, "l": [], "s": [], "c": [] });
        for (tag, name) in &self.reads {
            if let Some(names) = taint[tag.as_str()].as_array_mut() {
                names.push(json!(name));
            }
        }
        Some(taint)
    }

    /// Visit the page again with its storage and cookie reads tainted, then leave it and put back
    /// the hooks and the speed of an ordinary visit. An error means that could not be done: a later
    /// page would be tainted too, or what this one still sends taken for a later page's.
    async fn visit_tainted(
        &mut self,
        url: &str,
        taint: &Value,
        timeout: Duration,
        on_event: &mut impl FnMut(BrowserCrawlEvent),
    ) -> Result<(), String> {
        // One that timed out may still arrive, and be in every later page.
        self.install_hooks(taint).await.map_err(|e| e.to_string())?;
        if let Err(message) = self.load_tainted(url, timeout, on_event).await {
            on_event(BrowserCrawlEvent::Error {
                url: self.current_page.clone(),
                message,
            });
        }
        let left = self.leave_tainted(on_event).await;
        self.end_body_reads();
        left?;
        self.tainted = false;
        let paced = self.set_latency(Duration::ZERO).await;
        let hooked = self
            .install_hooks(&Value::Null)
            .await
            .map_err(|e| e.to_string());
        paced.and(hooked)
    }

    async fn load_tainted(
        &mut self,
        url: &str,
        timeout: Duration,
        on_event: &mut impl FnMut(BrowserCrawlEvent),
    ) -> Result<(), String> {
        self.set_latency(TAINTED_LATENCY).await?;
        // With the planted fragment again the browser would only scroll, not load the page.
        let url = url.split('#').next().unwrap_or(url);
        self.tainted = true;
        self.report.second_visits += 1;
        self.tainted_loads = 0;
        self.second_visit = None;
        self.navigate(url, timeout, on_event).await
    }

    /// Stop the page of a second visit and open a blank one. An error means the tab may still
    /// show the page.
    async fn leave_tainted(
        &mut self,
        on_event: &mut impl FnMut(BrowserCrawlEvent),
    ) -> Result<(), String> {
        // A page can loop for ever on a value it does not know. Stop it, or no later page of its
        // site loads; and leave it, or it goes on sending the canary.
        if let Ok(mut stopped) =
            self.cdp
                .start(Some(self.session), "Runtime.terminateExecution", json!({}))
        {
            // An open dialog holds the answer back, so events are still handled. Giving up on one
            // halfway loses nothing: what closes a dialog has been sent by then.
            let deadline = Instant::now() + CDP_CALL_TIMEOUT;
            while Instant::now() < deadline {
                tokio::select! {
                    biased;
                    _ = &mut stopped => break,
                    handled = self.pump_one(deadline, on_event) => if !handled { break },
                }
            }
        }
        self.open(json!({ "url": "about:blank" })).await?;
        let deadline = Instant::now() + CDP_CALL_TIMEOUT;
        while !self.load.done {
            if Instant::now() >= deadline || !self.pump_one(deadline, on_event).await {
                return Err("the blank page did not load".into());
            }
        }
        // What the page sent until then is part of its visit.
        let end = Instant::now() + MAX_SETTLE;
        while Instant::now() < end
            && self
                .pump_one((Instant::now() + LEFT_PAGE_IDLE).min(end), on_event)
                .await
        {}
        Ok(())
    }

    /// Make every request of the page wait `latency` first.
    async fn set_latency(&self, latency: Duration) -> Result<(), String> {
        let conditions = json!({
            "offline": false,
            "latency": u64::try_from(latency.as_millis()).unwrap_or(u64::MAX),
            "downloadThroughput": -1,
            "uploadThroughput": -1,
        });
        self.call("Network.emulateNetworkConditions", conditions)
            .await
            .map(drop)
            .map_err(|e| e.to_string())
    }

    /// Say so when events of the current page were lost, so missing calls are not silent.
    fn report_dropped(&mut self, on_event: &mut impl FnMut(BrowserCrawlEvent)) {
        let dropped = self.cdp.dropped_events();
        if dropped > self.dropped {
            self.dropped = dropped;
            on_event(BrowserCrawlEvent::Error {
                url: self.current_page.clone(),
                message: "the page sent more events than can be followed; some of its calls \
                          may be missing"
                    .into(),
            });
        }
    }

    /// Ask for a page; its load is then [`Self::load`].
    async fn open(&mut self, params: Value) -> Result<(), String> {
        let navigated = self
            .call("Page.navigate", params)
            .await
            .map_err(|e| e.to_string())?;
        if let Some(err) = navigated["errorText"].as_str().filter(|e| !e.is_empty()) {
            return Err(err.to_string());
        }
        self.load = PageLoad::of(&navigated);
        Ok(())
    }

    /// Navigate and wait for the load event, then for the network to go quiet.
    async fn navigate(
        &mut self,
        url: &str,
        timeout: Duration,
        on_event: &mut impl FnMut(BrowserCrawlEvent),
    ) -> Result<(), String> {
        self.report_dropped(on_event);
        self.current_page = strip_canary(url, &self.canary);
        let mut params = json!({ "url": url });
        if let Some(referrer) = self
            .hooks
            .as_ref()
            .and_then(|_| tainted_referrer(url, &self.canary))
        {
            params["referrer"] = json!(referrer);
        }
        self.open(params).await?;
        let deadline = Instant::now() + timeout;
        while !self.load.done {
            if Instant::now() >= deadline {
                return Err("page load timed out".into());
            }
            if self.loads_without_end() {
                break;
            }
            self.pump_one(deadline, on_event).await;
        }
        let busy = self.settle(on_event).await;
        if (busy && self.starts_over()) || self.loads_without_end() {
            return Err(
                "the page kept loading pages when its storage or cookies held a value it \
                        does not know; that visit was ended"
                    .into(),
            );
        }
        Ok(())
    }

    /// Wait for the network to go quiet; `true` when it was still busy at the hard stop.
    async fn settle(&mut self, on_event: &mut impl FnMut(BrowserCrawlEvent)) -> bool {
        let start = Instant::now();
        self.last_network = start;
        loop {
            let hard_stop = start
                + if self.may_start_over() {
                    MAX_COUNTED_SETTLE
                } else {
                    MAX_SETTLE
                };
            let owed = if self.body_reads.is_empty() {
                Duration::ZERO
            } else {
                BODY_TIMEOUT
            };
            let quiet_at = self.last_network + NETWORK_IDLE + owed;
            let now = Instant::now();
            if now >= quiet_at || now >= hard_stop || self.loads_without_end() {
                return now < quiet_at;
            }
            self.pump_one(quiet_at.min(hard_stop), on_event).await;
        }
    }

    /// Whether a tainted visit has just gone on to another page once more than an app does. A
    /// page that only polls asks for no new page; one that starts over just has.
    fn starts_over(&self) -> bool {
        self.tainted
            && self.tainted_loads > MAX_SLOW_TAINTED_LOADS
            && self.last_page_request.elapsed() < 2 * NETWORK_IDLE
    }

    /// Whether the next page a tainted visit asks for, or that it asks for none, has still to
    /// tell a page that starts over from one that forwards a few times.
    fn may_start_over(&self) -> bool {
        self.tainted
            && self.tainted_loads > 1
            && self.last_page_request.elapsed() < STAYED
            && !self.starts_over()
    }

    /// Whether a tainted visit went from page to page more often than an app does to open one.
    fn loads_without_end(&self) -> bool {
        self.tainted && self.tainted_loads > MAX_TAINTED_LOADS
    }

    async fn pump(&mut self, until: Instant, on_event: &mut impl FnMut(BrowserCrawlEvent)) {
        while Instant::now() < until && !self.loads_without_end() {
            if !self.pump_one(until, on_event).await {
                break;
            }
        }
    }

    /// Handle one event or one body that was asked for; `false` when none arrived before `until`.
    async fn pump_one(
        &mut self,
        until: Instant,
        on_event: &mut impl FnMut(BrowserCrawlEvent),
    ) -> bool {
        let event = tokio::select! {
            event = self.cdp.next_event(until) => event,
            body = body_of(&mut self.body_answer) => {
                self.body_read(body.as_deref());
                return true;
            }
        };
        let Some(event) = event else {
            return false;
        };
        if event.session_id.as_deref() != Some(self.session) {
            return true;
        }
        let p = &event.params;
        self.load.see(&event.method, p);
        match event.method.as_str() {
            "Page.frameNavigated" => {
                let frame = &p["frame"];
                if frame["parentId"].is_null() {
                    self.frames.clear();
                }
                if let (Some(id), Some(origin)) =
                    (frame["id"].as_str(), frame["securityOrigin"].as_str())
                {
                    let document = FrameDocument {
                        origin: origin.to_string(),
                        url: frame["url"].as_str().unwrap_or_default().to_string(),
                    };
                    self.frames.insert(id.to_string(), document);
                }
            }
            // The hooks cannot see a script send the page to a `javascript:` address, and the page
            // can neither make this event up nor hold it back. As with the hooks, a frame of
            // another site is not heard. It comes before the page's policy has its say, so a hit
            // may be one that Content-Security-Policy or Trusted Types then stopped.
            "Page.frameScheduledNavigation" if p["reason"] == "scriptInitiated" => {
                let address = p["url"].as_str().unwrap_or_default();
                if let Some(page) = self.heard_frame(p["frameId"].as_str().unwrap_or_default()) {
                    for mut hit in script_address_hits(address, &self.canary) {
                        hit["url"] = json!(page);
                        self.record_hit(&hit);
                    }
                }
            }
            "Page.javascriptDialogOpening" => {
                // A question gets "no": "yes" to "Delete all?" would delete.
                let accept = matches!(p["type"].as_str(), Some("alert" | "beforeunload"));
                let _ = self
                    .call("Page.handleJavaScriptDialog", json!({ "accept": accept }))
                    .await;
            }
            "Network.requestWillBeSent" => {
                self.last_network = Instant::now();
                let kind = p["type"].as_str().unwrap_or_default();
                if kind == "Document" && p["frameId"].as_str() == Some(&self.main_frame) {
                    self.tainted_loads += usize::from(self.tainted);
                    self.last_page_request = Instant::now();
                }
                if self.tainted {
                    self.record_marked(p);
                }
                // A tainted visit only repeats the page's calls, with canaries in them.
                if matches!(kind, "XHR" | "Fetch") && !self.tainted {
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
            "Runtime.executionContextCreated" => {
                let context = &p["context"];
                let origin = context["origin"].as_str().unwrap_or_default().to_string();
                let aux = &context["auxData"];
                if aux["isDefault"] == true && aux["frameId"] == self.main_frame.as_str() {
                    self.origins.clear();
                    self.page_origin = in_scope_host(&origin, self.policy).map(|_| origin.clone());
                }
                if let Some(id) = context["id"].as_i64() {
                    self.origins.insert(id, origin);
                }
            }
            // Only script in the page's own origin is heard, not a frame of another site.
            "Runtime.bindingCalled"
                if p["name"] == self.binding.as_str()
                    && self.page_origin.is_some()
                    && p["executionContextId"]
                        .as_i64()
                        .and_then(|id| self.origins.get(&id))
                        == self.page_origin.as_ref() =>
            {
                if let Some(said) = p["payload"]
                    .as_str()
                    .and_then(|s| serde_json::from_str::<Value>(s).ok())
                    .filter(|said| said["key"] == self.key.as_str())
                {
                    if let (Some(tag), Some(name)) = (said["read"].as_str(), said["name"].as_str())
                    {
                        self.reads.insert((tag.to_string(), name.to_string()));
                    } else {
                        self.record_hit(&said);
                    }
                }
            }
            _ => {}
        }
        true
    }

    /// The address of the document in a frame of the page's own origin; `None` for another frame.
    /// One the page wrote itself (`about:blank`, `srcdoc`) has none, and is known by the page's.
    fn heard_frame(&self, id: &str) -> Option<String> {
        let document = self.frames.get(id)?;
        if Some(&document.origin) != self.page_origin.as_ref() {
            return None;
        }
        let document = if is_web_address(&document.url) {
            document
        } else {
            self.frames.get(&self.main_frame)?
        };
        Some(document.url.clone())
    }

    /// Keep a request of a second visit, as `Network.requestWillBeSent` tells of it, when it
    /// carries a marker. One whose body was not told waits for it.
    fn record_marked(&mut self, sent: &Value) {
        let request = &sent["request"];
        let id = sent["requestId"].as_str().unwrap_or_default();
        let Some(visit) = &self.second_visit else {
            if self.load.loader.as_deref() == Some(id) {
                self.second_visit = Some(id.to_string());
            }
            return;
        };
        // The server sent the crawl's own request on, with what a first visit carries too.
        let redirected = visit == id;
        let url = request["url"].as_str().unwrap_or_default();
        if !is_web_address(url) {
            return;
        }
        let canary = self.canary.as_str();
        let holds = |text: &str, second_visit_only: bool| {
            text.match_indices(canary).any(|(at, _)| {
                !second_visit_only || text[at + canary.len()..].starts_with(SECOND_VISIT_TAGS)
            })
        };
        let method = request["method"].as_str().unwrap_or("GET");
        let in_head = holds(url, redirected)
            || holds(method, redirected)
            || request["headers"]
                .as_object()
                .into_iter()
                .flatten()
                .any(|(name, value)| {
                    let repeats = redirected || name.eq_ignore_ascii_case("referer");
                    holds(name, redirected) || holds(value.as_str().unwrap_or_default(), repeats)
                });
        // A page may make a method up, out of what it read too.
        let method = if method.contains(canary) {
            "…".to_string()
        } else {
            cut_to(method, MAX_MARKED_METHOD)
        };
        let address = MarkedAddress::new(url, canary);
        if in_head {
            self.add_marked(method, address, false);
        } else if let Some(body) = request["postData"].as_str() {
            if holds(body, false) {
                self.add_marked(method, address, false);
            }
        } else if request["hasPostData"] == true {
            self.body_reads.push_back(BodyRead {
                request_id: id.to_string(),
                method,
                address,
            });
            self.ask_for_body();
        }
    }

    /// Ask for the next body, unless one is being waited for.
    fn ask_for_body(&mut self) {
        if self.body_answer.is_none()
            && let Some(read) = self.body_reads.front()
        {
            let params = json!({ "requestId": read.request_id });
            // It fails only with the connection, and every read then ends unread.
            self.body_answer = self
                .cdp
                .start(Some(self.session), "Network.getRequestPostData", params)
                .ok();
        }
    }

    /// The body asked for arrived, or `None` when the browser could not give it.
    fn body_read(&mut self, body: Option<&str>) {
        self.body_answer = None;
        if let Some(read) = self.body_reads.pop_front()
            && body.is_none_or(|body| body.contains(&self.canary))
        {
            self.add_marked(read.method, read.address, body.is_none());
        }
        self.ask_for_body();
    }

    /// The page is gone: bodies not handed over by now never are.
    fn end_body_reads(&mut self) {
        self.body_answer = None;
        for read in std::mem::take(&mut self.body_reads) {
            self.add_marked(read.method, read.address, true);
        }
    }

    fn add_marked(&mut self, method: String, address: MarkedAddress, body_unread: bool) {
        let report = &mut self.report;
        match self.seen_marked.entry((method, address)) {
            Entry::Occupied(seen) => {
                if let Some(held) = seen.get().and_then(|at| report.marked_requests.get_mut(at)) {
                    held.body_unread &= body_unread;
                }
            }
            Entry::Vacant(new) => {
                let at = report.marked_requests.len();
                if at < MAX_MARKED_REQUESTS {
                    let (method, address) = new.key();
                    report.marked_requests.push(MarkedRequest {
                        method: method.clone(),
                        url: address.shown.clone(),
                        body_unread,
                    });
                    new.insert(Some(at));
                } else {
                    report.marked_requests_unlisted += 1;
                    new.insert(None);
                }
            }
        }
    }

    fn record_hit(&mut self, hit: &Value) {
        let tag = hit["source"].as_str().unwrap_or_default();
        let Some((_, source)) = SOURCES.iter().find(|(t, _)| tag.chars().eq([*t])) else {
            return;
        };
        // Storage and cookies are tainted on a second visit only: on a first one the page made
        // the tag up, and which source the value came from cannot be told.
        if !self.tainted && tag.contains(SECOND_VISIT_TAGS) {
            return;
        }
        let stack = hit["stack"].as_str().unwrap_or_default();
        // The message line and the hooks' own two frames come first.
        let frames: Vec<&str> = stack.lines().skip(3).take(6).collect();
        if let Some(to) = hit["to"]
            .as_str()
            .and_then(|to| normalize(to, &self.canary))
        {
            self.destinations.push(to);
        }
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
            source: (*source).into(),
            page_url,
            value: hit["value"].as_str().unwrap_or_default().to_string(),
            unencoded: hit["unencoded"].as_str().unwrap_or_default().to_string(),
            stack: frames.join("\n"),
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
        // Words the page is not to be clicked on, as a JavaScript list.
        let words = serde_json::Value::from(DESTRUCTIVE_WORDS);
        let clickables = CLICKABLES_JS.replace("__WORDS__", &words.to_string());
        // Where each element leads, for those that are links to somewhere.
        let targets = format!("({clickables})().map({LINK_TARGET_JS})");
        let targets = match self.evaluate(&targets, on_event).await {
            Ok(Value::Array(targets)) => targets,
            _ => Vec::new(),
        };
        for (i, target) in targets.iter().take(MAX_CLICKS_PER_PAGE).enumerate() {
            let unsafe_link = target
                .as_str()
                .and_then(|to| Url::parse(to).ok())
                .is_some_and(|to| found_address_unsafe(&to));
            if unsafe_link {
                continue;
            }
            if self.left_the_scope(on_event).await {
                break;
            }
            let before = self
                .evaluate("location.href", on_event)
                .await
                .unwrap_or(Value::Null);
            // A click before this one may have moved the elements: this one is pressed only while
            // it leads where what was judged led, and that is said in the same script.
            let click = format!(
                "(() => {{ const el = ({clickables})()[{i}]; \
                 if (el && ({LINK_TARGET_JS})(el) === {target}) el.click(); }})()"
            );
            let _ = self.evaluate(&click, on_event).await;
            self.settle(on_event).await;
            let after = self
                .evaluate("location.href", on_event)
                .await
                .unwrap_or(Value::Null);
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

/// A marker of its own for each crawl, so that nothing in it names Penta to the servers it reaches.
fn new_canary() -> String {
    format!("x{}", &secret()[..15])
}

/// The query parameter that carries `canary` on a page without one: its first half, as random as
/// the rest, and not a marker itself.
fn canary_param(canary: &str) -> &str {
    &canary[..canary.len() / 2]
}

/// The canary, the tag of the source it is planted in, and the characters a sink may encode.
fn planted(canary: &str, tag: char) -> String {
    format!("{canary}{tag}<>\"'")
}

/// An address in the page's own origin that holds the canary, sent as the page's referrer.
fn tainted_referrer(url: &str, canary: &str) -> Option<String> {
    let mut referrer = Url::parse(url).ok()?.join("/").ok()?;
    referrer
        .query_pairs_mut()
        .append_pair(canary_param(canary), &planted(canary, 'r'));
    Some(referrer.to_string())
}

/// Plant the canary in every query value (or a dedicated parameter) and in an empty fragment.
fn with_canary(url: &str, canary: &str) -> String {
    let Ok(mut parsed) = Url::parse(url) else {
        return url.to_string();
    };
    let value = planted(canary, 'q');
    let pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| {
            let lead = if is_bare_origin(&v) {
                BARE_ORIGIN_LEAD
            } else {
                ""
            };
            (k.into_owned(), format!("{v}{lead}{value}"))
        })
        .collect();
    {
        let mut query = parsed.query_pairs_mut();
        query.clear();
        if pairs.is_empty() {
            query.append_pair(canary_param(canary), &value);
        } else {
            for (k, v) in &pairs {
                query.append_pair(k, v);
            }
        }
    }
    if parsed.fragment().is_none_or(str::is_empty) {
        parsed.set_fragment(Some(&planted(canary, 'h')));
    }
    parsed.to_string()
}

/// An http(s) or `//` address with nothing after its host and port.
fn is_bare_origin(value: &str) -> bool {
    ["https://", "http://", "//"]
        .iter()
        .find_map(|scheme| {
            let head = value.get(..scheme.len())?;
            head.eq_ignore_ascii_case(scheme)
                .then(|| &value[scheme.len()..])
        })
        .is_some_and(|host| !host.is_empty() && !host.contains(['/', '\\', '?', '#']))
}

/// What a script that sends the page to `address` runs, when that is a `javascript:` address: one
/// hit for each source whose canary is in it.
fn script_address_hits(address: &str, canary: &str) -> Vec<Value> {
    const SCHEME: &str = "javascript:";
    if !address
        .get(..SCHEME.len())
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case(SCHEME))
    {
        return Vec::new();
    }
    // The browser runs the address decoded.
    let script = percent_encoding::percent_decode_str(address).decode_utf8_lossy();
    let mut seen = BTreeSet::new();
    script
        .match_indices(canary)
        .filter_map(|(at, _)| {
            let after = &script[at + canary.len()..];
            let source = after.chars().next().filter(|tag| seen.insert(*tag))?;
            let probes: String = after.chars().skip(1).take(4).collect();
            let from = script.floor_char_boundary(at.saturating_sub(120));
            let to = script.floor_char_boundary(at + 160);
            Some(json!({
                "sink": SCRIPT_ADDRESS_SINK,
                "source": source.to_string(),
                "value": script[from..to],
                "unencoded": "<>\"'".chars().filter(|c| probes.contains(*c)).collect::<String>(),
            }))
        })
        .collect()
}

fn is_web_address(url: &str) -> bool {
    matches!(url.split(':').next(), Some("http" | "https"))
}

/// The http(s) address of a request that carried the canary, without what may be a stored value.
fn marked_address(url: &str, canary: &str) -> String {
    let shown = shown_url(url);
    let (scheme, rest) = shown.split_once("://").unwrap_or(("http", &shown));
    let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    // The labels before the canary may be of the same value.
    let host = match host.rfind(canary) {
        Some(at) => {
            let end = host[at..].find(['.', ':']).map_or(host.len(), |n| at + n);
            format!("…{}", &host[end..])
        }
        None => host.to_string(),
    };
    let path: Vec<&str> = path
        .split('/')
        .map(|part| if part.contains(canary) { "…" } else { part })
        .collect();
    let mut out = format!("{scheme}://{host}{}", path.join("/"));
    let query = url.split('#').next().and_then(|url| url.split_once('?'));
    let mut params = query
        .into_iter()
        .flat_map(|(_, query)| query.split('&'))
        .filter(|param| !param.is_empty());
    let mut before = '?';
    for param in params.by_ref().take(MAX_MARKED_PARAMS) {
        out.push(before);
        before = '&';
        // One without a `=` is a value, and so is one with its Base64 padding before the canary.
        // A single `=` there may as well follow a name.
        if let Some((name, value)) = param.split_once('=') {
            let padding =
                value.starts_with('=') && value.trim_start_matches('=').starts_with(canary);
            let hidden =
                padding || name.contains(canary) || name.chars().count() > MAX_MARKED_PARAM_NAME;
            out.push_str(if hidden { "…" } else { name });
            out.push('=');
        }
        out.push('…');
    }
    if params.next().is_some() {
        out.push_str("&…");
    }
    out
}

/// The first `max` characters of `text`, and a `…` when there are more.
fn cut_to(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text.to_string(),
    }
}

/// How many bytes `probe` takes at the start of `text`: as it is, or percent-encoded any number
/// of times over. `hex` is its code.
fn probe_len(text: &str, probe: char, hex: &str) -> Option<usize> {
    if text.starts_with(probe) {
        return Some(probe.len_utf8());
    }
    let mut code = text.strip_prefix('%')?;
    while let Some(rest) = code.strip_prefix("25") {
        code = rest;
    }
    code.get(..2)?
        .eq_ignore_ascii_case(hex)
        .then(|| text.len() - code.len() + 2)
}

/// `text` without the canary, its source tag, and the probe characters after it (raw, escaped or
/// percent-encoded): each once, in order, as a quote after them is the page's own.
fn without_canary(text: &str, canary: &str) -> String {
    let mut out = text.to_string();
    while let Some(i) = out.find(canary) {
        let mut end = i + canary.len();
        if out[end..].starts_with(|c| SOURCES.iter().any(|(tag, _)| *tag == c)) {
            end += 1;
        }
        for (probe, hex) in [('<', "3C"), ('>', "3E"), ('"', "22"), ('\'', "27")] {
            let rest = &out[end..];
            let escape = if probe == '"' {
                probe_len(rest, '\\', "5C").unwrap_or(0)
            } else {
                0
            };
            if let Some(len) = probe_len(&rest[escape..], probe, hex) {
                end += escape + len;
            }
        }
        let mut start = i;
        if let Some(before) = out[..i].strip_suffix(BARE_ORIGIN_LEAD) {
            if is_bare_origin(before) {
                start = before.len();
            } else if before.is_empty() {
                // A path alone: it keeps its slash, unless the page added one after.
                start = usize::from(!out[end..].starts_with('/'));
            }
        }
        out.replace_range(start..end, "");
    }
    out
}

/// Remove planted canaries (and the dedicated parameter) from a URL.
fn strip_canary(url: &str, canary: &str) -> String {
    let Ok(mut parsed) = Url::parse(url) else {
        return url.to_string();
    };
    let clean = |v: &str| without_canary(v, canary);
    let pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .filter(|(k, _)| k != canary_param(canary))
        .map(|(k, v)| (k.into_owned(), clean(&v)))
        .collect();
    if pairs.is_empty() {
        parsed.set_query(None);
    } else {
        parsed.query_pairs_mut().clear().extend_pairs(&pairs);
    }
    if parsed.path().contains(canary) {
        let path = clean(parsed.path());
        parsed.set_path(&path);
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
    SCRIPT_ADDRESS_SINK,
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
    // DevTools tells of a script that set the address, not of which one.
    let stack = if hit.stack.is_empty() {
        String::new()
    } else {
        format!("\nStack:\n{}", hit.stack)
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
        confidence: None,
        title,
        evidence: format!("{} value: {}\n{encoded_note}{stack}", hit.sink, hit.value),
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
  const abs = (u) => { try { return new URL(u, document.baseURI).href; } catch (_) { return null; } };
  const links = new Set();
  for (const el of document.querySelectorAll("a[href], area[href], iframe[src], frame[src]")) {
    const u = abs(el.getAttribute("href") || el.getAttribute("src"));
    if (u) links.add(u);
  }
  const forms = [...document.forms].map((f) => ({
    action: abs(f.getAttribute("action") || location.href),
    method: (f.getAttribute("method") || "get").toLowerCase(),
    fields: [...f.elements].map((e) => e.name).filter(Boolean),
    values: [...f.elements]
      .filter((e) => e.name && (e.type === "hidden" || e.value))
      .filter((e) => (e.type !== "radio" && e.type !== "checkbox") || e.checked)
      .map((e) => [e.name, String(e.value)]),
    // `elements` leaves image inputs out.
    buttons: [...f.elements, ...document.querySelectorAll('input[type="image" i]')]
      .filter((e) => e.form === f && (e.type === "submit" || e.type === "image"))
      .flatMap((e) => [e, ...e.querySelectorAll("img, [aria-label], [title]")])
      .flatMap((e) => ["name", "value", "alt", "title", "aria-label"]
        .map((key) => e.getAttribute(key)).concat(e.innerText))
      .filter(Boolean),
    formactions: [...f.elements, ...document.querySelectorAll('input[type="image" i]')]
      .filter((e) => e.form === f)
      .filter((e) => e.getAttribute("formaction"))
      .map((e) => abs(e.getAttribute("formaction")))
      .filter(Boolean),
  }));
  return { title: document.title, links: [...links], forms };
})()"#;

/// Elements worth clicking, minus ones that look destructive.
const CLICKABLES_JS: &str = r##"() => [...document.querySelectorAll(
  'button, [role="button"], [onclick], a[href^="javascript:"], a[href="#"], input[type="button"]'
)].filter((el) => {
  // Every word it says, those of an icon inside it too.
  const text = [el, ...el.querySelectorAll("img, [aria-label], [title]")]
    .flatMap((e) => ["value", "alt", "title", "aria-label"]
      .map((key) => e.getAttribute(key)).concat(e.innerText))
    .concat(el.value).filter(Boolean).join(" ").toLowerCase();
  return el.offsetParent !== null && !el.closest("form") && !el.form &&
    !__WORDS__.some((word) => text.normalize("NFC").includes(word));
})"##;

/// Where an element of [`CLICKABLES_JS`] leads: its address for a link to somewhere, else `null`.
const LINK_TARGET_JS: &str = r##"(el) => { const h = el.getAttribute("href");
  return h && !h.startsWith("#") && !/^\s*javascript:/i.test(h) ? el.href : null }"##;

/// Wraps DOM sinks; a value holding the canary followed by a source tag is reported. A script
/// navigation to an address the canary's source decides is reported too, and cancelled; one to a
/// `javascript:` address sends no `navigate` event, so [`Crawl::pump_one`] sees to it. Also
/// plants the canary in `window.name` and sends it by `postMessage`.
///
/// Storage keys and cookies the page reads are reported as well. On a tainted visit those reads
/// return a canary, and what the page writes stays in the page. On any visit a canary is taken
/// out of what the page stores, so the browser's storage and cookies never hold one.
///
/// The page shares this script's globals and may replace them, so what a report passes through
/// is taken before the page runs, and strict mode keeps these functions out of its reach.
const DOM_HOOKS_JS: &str = r#"(() => {
  "use strict";
  const binding = window["__BINDING__"];
  delete window["__BINDING__"];
  const hooked = "__BINDING__h";
  if (typeof binding !== "function" || window[hooked]) return;
  Object.defineProperty(window, hooked, { value: true });
  const C = "__CANARY__";
  const TAINT = __TAINT__;
  const KEY = "__KEY__";
  const { String, Error, URL, URLSearchParams } = window;
  const tainting = TAINT !== null && TAINT.origin === self.origin;
  const uncurry = (f) => Function.prototype.call.bind(f);
  const indexOf = uncurry(String.prototype.indexOf);
  const slice = uncurry(String.prototype.slice);
  const charAt = uncurry(String.prototype.charAt);
  const { stringify } = JSON;
  const planted = (tag) => C + tag + "<>\"'";
  const send = (o) => binding(stringify({ __proto__: null, key: KEY, ...o }));
  // The page may shorten or rewrite stack traces; not this one.
  const swap = (name, value) => {
    const had = Object.getOwnPropertyDescriptor(Error, name);
    try { Error[name] = value; } catch (_) {}
    return () => {
      try {
        if (had) Object.defineProperty(Error, name, had); else delete Error[name];
      } catch (_) {}
    };
  };
  const trace = () => {
    const undo = [swap("stackTraceLimit", 12), swap("prepareStackTrace", undefined)];
    const { stack } = new Error();
    for (const f of undo) f();
    return slice(String(stack || ""), 0, 4000);
  };
  const holds = (v) => indexOf(String(v), C) >= 0;
  // Each planted character once, in order: a quote after them is the page's own.
  // With the lead of a bare origin, as `BARE_ORIGIN_LEAD` has it.
  const lead = `(?:(?:/|%2F)(?:;|%3B))?`;
  const mark = new RegExp(lead + C + `[a-z]?(?:<|%3C)?(?:>|%3E)?(?:\\\\?"|%22)?(?:'|%27)?`, "gi");
  // A path that is only the lead and the marker was the root.
  const strip = (v) =>
    v.replace(mark, (found, at) => (at === 0 && found[0] === "/" && v[found.length] !== "/" ? "/" : ""));
  const report = (sink, value, to) => {
    try {
      if (value === undefined || value === null) return;
      const s = String(value);
      let seen = "";
      for (let i = indexOf(s, C); i >= 0; i = indexOf(s, C, i + C.length)) {
        const source = charAt(s, i + C.length);
        if (indexOf(seen, source) >= 0) continue;
        seen += source;
        const after = slice(s, i + C.length + 1, i + C.length + 5);
        let unencoded = "";
        for (let k = 0; k < 4; k++) {
          const c = charAt("<>\"'", k);
          if (indexOf(after, c) >= 0) unencoded += c;
        }
        send({
          sink, source, unencoded, to, stack: trace(),
          value: slice(s, i > 120 ? i - 120 : 0, i + 160), url: location.href,
        });
      }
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
  // Tainted values the page was given on this visit.
  const given = new Set();
  const getter = (type, name) =>
    uncurry(Object.getOwnPropertyDescriptor(window[type].prototype, name).get);
  if (window.navigation) {
    const destination = getter("NavigateEvent", "destination");
    const address = getter("NavigationDestination", "url");
    const sameDocument = getter("NavigationDestination", "sameDocument");
    const bare = (u) => { const { origin, pathname, search } = new URL(u); return origin + pathname + search; };
    const place = (u) => { const { origin, pathname } = new URL(u); return origin + pathname; };
    // The source decides where the page goes: it is in the host or path, or is the whole
    // address. A query that only carries it along, as a login redirect does, is no redirect.
    const decides = (to) => holds(place(to)) ||
      [...new URLSearchParams(location.search).values(), document.referrer, ...given].some((v) => {
        try { return holds(v) && new URL(v, document.baseURI).href === to; } catch (_) { return false; }
      });
    navigation.addEventListener("navigate", (e) => {
      try {
        // A link or form has an element, and its address was set through a hooked property.
        if (!e.isTrusted || !e.cancelable || e.sourceElement) return;
        const to = address(destination(e));
        // A page may start over on a value it does not know, and would get the same one again.
        if (tainting && !sameDocument(destination(e)) && bare(to) === bare(location.href)) {
          e.preventDefault();
          return;
        }
        if (sameDocument(destination(e)) || !holds(to) || place(to) === place(location.href)) return;
        // Below this listener is the script that asked; a refresh the server sent has none.
        const script = trace().split("\n").length > 3;
        if (!script || !decides(to)) return;
        report("location", to, to);
        e.preventDefault();
      } catch (_) {}
    });
  }
  const reads = new Set();
  const read = (tag, name, value) => {
    if (tainting) {
      if (!TAINT[tag].includes(name)) return value;
      const v = (value ?? "") + planted(tag);
      given.add(tag === "c" ? v.slice(v.indexOf("=") + 1) : v);
      return v;
    }
    const id = tag + name;
    if (TAINT === null && reads.size < 64 && !reads.has(id)) {
      reads.add(id);
      try { send({ read: tag, name }); } catch (_) {}
    }
    return value;
  };
  const jar = Object.getOwnPropertyDescriptor(Document.prototype, "cookie");
  // Cookies as the page wrote them, where the browser holds something else; null is removed.
  const cookies = new Map();
  const nameOf = (c) => c.split("=")[0].trim();
  const getCookie = uncurry(jar.get), setCookie = uncurry(jar.set);
  Object.defineProperty(Document.prototype, "cookie", {
    ...jar,
    get() {
      const all = getCookie(this);
      const kept = (all ? all.split("; ") : []).filter((c) => !cookies.has(nameOf(c)));
      return [...kept.map((c) => read("c", nameOf(c), c)), ...cookies.values()]
        .filter((c) => c !== null).join("; ");
    },
    set(v) {
      v = `${v}`;
      const [pair, ...rest] = v.split(";");
      cookies.delete(nameOf(pair));
      if (tainting || holds(v)) {
        const gone = rest.map((a) => a.trim().split("=")).some(([k, at]) =>
          /^max-age$/i.test(k) ? Number(at) <= 0 : /^expires$/i.test(k) && Date.parse(at) < Date.now());
        cookies.set(nameOf(pair), gone ? null : pair.trim());
      }
      if (!tainting) setCookie(this, strip(v));
    },
  });
  for (const name of ["set", "delete"]) {
    const orig = window.CookieStore?.prototype[name];
    if (orig) CookieStore.prototype[name] = function (...args) {
      const kept = !tainting && !args.some((a) => holds(a?.value ?? a));
      return kept ? Reflect.apply(orig, this, args) : Promise.resolve();
    };
  }
  // The page gets a view of each storage area, so that `localStorage.key` is seen as well as
  // `localStorage.getItem("key")`. From the first write the browser is not to hold as it is,
  // the view shows a copy. `wrote` is what the page put or removed itself.
  const areas = [];
  const seenAs = (area) => areas.find((a) => a.area === area)?.view ?? area;
  const methods = Storage.prototype;
  const native = { ...Object.getOwnPropertyDescriptors(methods) };
  const call = (name, area, ...args) => Reflect.apply(native[name].value, area, args);
  const copy = (a) => {
    a.copy ??= new Map(Object.keys(a.area).map((k) => [k, call("getItem", a.area, k)]));
  };
  const act = {
    getItem(a, k) {
      const v = a.copy ? a.copy.get(k) ?? null : call("getItem", a.area, k);
      return tainting && (a.cleared || a.wrote.has(k)) ? v : read(a.tag, k, v);
    },
    setItem(a, k, v) {
      if (!tainting) call("setItem", a.area, k, strip(v));
      if (tainting || holds(v)) copy(a);
      a.copy?.set(k, v);
      a.wrote.add(k);
    },
    removeItem(a, k) {
      if (tainting) copy(a); else call("removeItem", a.area, k);
      a.copy?.delete(k);
      a.wrote.add(k);
    },
    clear(a) {
      if (tainting) copy(a); else call("clear", a.area);
      a.copy?.clear();
      a.cleared = true;
    },
    key: (a, i) => a.copy ? [...a.copy.keys()][i >>> 0] ?? null : call("key", a.area, i),
  };
  const arity = { getItem: 1, setItem: 2, removeItem: 1, clear: 0, key: 1 };
  for (const name of Object.keys(arity)) {
    methods[name] = function (...args) {
      const a = areas.find((a) => a.view === this || a.area === this);
      // The browser's own method says what is wrong with a call it would refuse.
      if (!a || args.length < arity[name]) return call(name, a?.area ?? this, ...args);
      return act[name](a, ...args.slice(0, arity[name]).map((v) => `${v}`));
    };
  }
  for (const [tag, name] of [["l", "localStorage"], ["s", "sessionStorage"]]) {
    try {
      const a = { tag, area: window[name], copy: null, wrote: new Set(), cleared: false };
      const own = (k) => typeof k === "string" && !(k in methods);
      a.view = new Proxy(a.area, {
        get(t, k) {
          if (own(k)) return act.getItem(a, k) ?? undefined;
          return k === "length" && a.copy ? a.copy.size : Reflect.get(t, k, t);
        },
        set(t, k, v) {
          if (own(k)) act.setItem(a, k, `${v}`); else t[k] = v;
          return true;
        },
        defineProperty(t, k, d) {
          if (!own(k)) return Reflect.defineProperty(t, k, d);
          act.setItem(a, k, `${d.value}`);
          return true;
        },
        deleteProperty(t, k) {
          if (!own(k)) return Reflect.deleteProperty(t, k);
          act.removeItem(a, k);
          return true;
        },
        has: (t, k) => own(k) && a.copy ? a.copy.has(k) : Reflect.has(t, k),
        ownKeys: (t) => a.copy ? [...a.copy.keys()] : Reflect.ownKeys(t),
        getOwnPropertyDescriptor(t, k) {
          if (!own(k) || !a.copy) return Reflect.getOwnPropertyDescriptor(t, k);
          return a.copy.has(k)
            ? { value: a.copy.get(k), writable: true, enumerable: true, configurable: true }
            : undefined;
        },
      });
      areas.push(a);
      Object.defineProperty(window, name, { get: () => a.view, enumerable: true, configurable: true });
    } catch (_) {}
  }
  const area = Object.getOwnPropertyDescriptor(StorageEvent.prototype, "storageArea");
  const getArea = uncurry(area.get);
  Object.defineProperty(StorageEvent.prototype, "storageArea", {
    ...area, get() { return seenAs(getArea(this)); },
  });
  window.StorageEvent = new Proxy(StorageEvent, {
    construct(t, [type, init, ...rest], self) {
      const viewed = areas.find((a) => a.view === init?.storageArea);
      return Reflect.construct(t, [type, viewed ? { ...init, storageArea: viewed.area } : init, ...rest], self);
    },
  });
  if (window === window.top) {
    try { if (!window.name) window.name = planted("n"); } catch (_) {}
    addEventListener("load", () => setTimeout(() => {
      try {
        const m = planted("m");
        postMessage(m, "*");
        postMessage({ data: m, message: m, url: m }, "*");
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
        assert!(bare.contains("?pnt00=pnt0000abcdq"), "{bare}");
        assert_eq!(strip_canary(&bare, canary), "https://a.test/");
        assert_eq!(
            normalize("https://a.test/p?x=1pnt0000abcdq%3C%3E%22%27#frag", canary).as_deref(),
            Some("https://a.test/p?x=1")
        );
        assert_eq!(
            normalize("https://a.test/t/acmepnt0000abcdq%3C%3E%22'/home", canary).as_deref(),
            Some("https://a.test/t/acme/home")
        );
        assert_eq!(normalize("javascript:alert(1)", canary), None);
    }

    #[test]
    fn a_canary_is_stripped_however_often_it_was_encoded() {
        let canary = "pnt0000abcd";
        let mut value = planted(canary, 'q');
        for _ in 0..4 {
            let mut url = String::from("https://a.test/p?back=");
            url.extend(url::form_urlencoded::byte_serialize(value.as_bytes()));
            assert_eq!(
                strip_canary(&url, canary),
                "https://a.test/p?back=",
                "{url}"
            );
            value = url::form_urlencoded::byte_serialize(value.as_bytes()).collect();
        }
    }

    #[test]
    fn the_address_of_a_marked_request_shows_nothing_of_the_stored_value() {
        let canary = "pnt0000abcd";
        for (url, shown) in [
            (
                "https://u:p@a.test/p?token=s3cretpnt0000abcdl#s3cret",
                "https://a.test/p?token=…",
            ),
            (
                "https://a.test/p?action=save&&s3cretpnt0000abcdl=1&v=s3cret=x&s3cret",
                "https://a.test/p?action=…&…=…&v=…&…",
            ),
            ("https://a.test?s3cretpnt0000abcdl", "https://a.test?…"),
            (
                "https://a.test/t?czNjcmV0MQ==pnt0000abcdl&id==1",
                "https://a.test/t?…=…&id=…",
            ),
            (
                "https://a.test/t/s3cretpnt0000abcdl%3C%3E/end",
                "https://a.test/t/…/end",
            ),
            (
                "https://s3.cretpnt0000abcdl.b.test:8443/p",
                "https://….b.test:8443/p",
            ),
        ] {
            assert_eq!(marked_address(url, canary), shown);
        }
        let long = format!(
            "https://a.test/p?{}=1&{}",
            "n".repeat(41),
            "a=1&".repeat(30)
        );
        let shown = format!("https://a.test/p?…=…{}&…", "&a=…".repeat(19));
        assert_eq!(marked_address(&long, canary), shown);
    }

    /// A browser's side of the connection: one answer over the limit, then one to the next call.
    #[tokio::test]
    async fn an_answer_over_the_limit_fails_only_its_own_call()
    -> Result<(), Box<dyn std::error::Error>> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await?;
            let mut head = [0_u8; 1024];
            let _ = stream.read(&mut head).await?;
            stream
                .write_all(b"HTTP/1.1 101 Switching Protocols\r\n\r\n")
                .await?;
            let mut big = br#"{"id":1,"result":{"postData":""#.to_vec();
            big.resize(MAX_CDP_MESSAGE_BYTES + 1, b'a');
            for answer in [big, br#"{"id":2,"result":{"ok":true}}"#.to_vec()] {
                let _ = stream.read(&mut head).await?;
                let frame = encode_ws_frame(true, 0, 0x1, None, &answer);
                stream.write_all(&frame).await?;
            }
            let _ = stream.read(&mut head).await?;
            Ok::<_, std::io::Error>(())
        });
        let cdp = Cdp::connect(port, "/").await?;
        let first = cdp
            .call(None, "Network.getRequestPostData", json!({}))
            .await;
        let message = first.err().ok_or("the large answer was taken")?.to_string();
        assert!(message.contains("too large"), "{message}");
        let second = cdp.call(None, "Page.enable", json!({})).await?;
        assert_eq!(second, json!({ "ok": true }));
        Ok(())
    }

    #[test]
    fn a_redirect_to_a_bare_origin_stays_an_address_with_the_canary_in_it()
    -> Result<(), Box<dyn std::error::Error>> {
        let canary = "pnt0000abcd";
        let page = Url::parse("https://a.test/go")?;
        for next in [
            "https://partner.example",
            "https://partner.example:8443",
            "//partner.example",
            "https://partner.example/",
        ] {
            let mut real = page.clone();
            real.query_pairs_mut().append_pair("next", next);
            let planted = with_canary(real.as_str(), canary);
            assert_eq!(strip_canary(&planted, canary), real.as_str());
            let sent = Url::parse(&planted)?;
            let (_, value) = sent.query_pairs().next().ok_or("no parameter")?;
            assert!(value.contains(canary), "{value}");
            // As a script that follows the parameter reads it.
            let target = page.join(&value)?;
            assert_eq!(target.host_str(), Some("partner.example"), "{value}");
            assert_eq!(
                normalize(target.as_str(), canary),
                page.join(next).ok().map(String::from),
                "{value}"
            );
        }
        let longer = page.join("https://partner.example/;pnt0000abcdq<>\"'/cb")?;
        assert_eq!(
            normalize(longer.as_str(), canary).as_deref(),
            Some("https://partner.example/cb")
        );
        Ok(())
    }

    #[test]
    fn only_the_load_of_the_page_asked_for_ends_the_wait() {
        let shown = |loader: &str| {
            let frame = json!({ "frame": { "id": "main", "loaderId": loader } });
            ("Page.frameNavigated", frame)
        };
        let loaded = || ("Page.loadEventFired", json!({ "timestamp": 1 }));
        let in_a_frame = (
            "Page.frameNavigated",
            json!({ "frame": { "id": "child", "parentId": "main", "loaderId": "blank" } }),
        );
        let done = |events: &[(&str, Value)]| {
            let mut load = PageLoad::of(&json!({ "frameId": "main", "loaderId": "blank" }));
            for (method, params) in events {
                load.see(method, params);
            }
            load.done
        };
        // The page before loads late, and may have gone on to another first.
        assert!(!done(&[loaded()]));
        assert!(!done(&[shown("before"), loaded()]));
        assert!(!done(&[in_a_frame, loaded()]));
        assert!(!done(&[loaded(), shown("blank")]));
        assert!(done(&[loaded(), shown("blank"), loaded()]));
        // The page asked for sends the visitor on before it has loaded.
        assert!(done(&[shown("blank"), shown("after"), loaded()]));
        // Only the fragment changed: no page loads.
        assert!(PageLoad::of(&json!({ "frameId": "main" })).done);
    }
}
