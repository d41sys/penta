//! CSRF & Clickjacking PoC pane: generate cross-site request forgery (HTML Form, Fetch, XHR)
//! and clickjacking proof-of-concept pages from recorded traffic or custom requests, edit the
//! generated HTML live, and serve it from a separate loopback origin (`penta-poc.localhost`) in
//! the testing browser.
//!
//! Generates isolated CSRF & clickjacking PoCs served on `penta-poc.localhost`.

use std::collections::BTreeMap;
use std::future::Future;
use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::sync::{Arc, LazyLock, Mutex as StdMutex};

use domain::HeaderList;
use domain::store::{TrafficPage, TrafficQueryFilter, TrafficSort};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use weft::kit::{Banner, CodeEditor, Slider, SliderModel, Tone};
use weft::{Act, Align, Builtin, Cx, El, col, el, row};

use crate::App;
use crate::host::{Detail, Host};
use crate::http_text::{parse_request, parse_response};
use crate::panes::Pane;
use crate::panes::message::Message;
use ui::{self, FadeScroll, Kind, Size, Tokens, space, text as role};

/// PoC pages are served under this hostname, never `127.0.0.1`: browsers ignore ports when
/// deciding same-site, so `127.0.0.1` would count as same-site with loopback targets.
pub const POC_HOST: &str = "penta-poc.localhost";

const MAX_PAGES: usize = 32;
const MAX_PAGE_BYTES: usize = 1024 * 1024;
const MAX_RECENT_TRAFFIC: usize = 40;

const METHODS: [&str; 6] = ["POST", "GET", "PUT", "PATCH", "DELETE", "OPTIONS"];

const TECHNIQUE_LABELS: [&str; 6] = [
    "Auto (detect)",
    "Form (urlencoded)",
    "Form (text/plain)",
    "Form (multipart)",
    "Fetch (include)",
    "XHR (credentials)",
];

const DEFAULT_RAW_REQUEST: &str = "POST /account/email HTTP/1.1\n\
Host: app.example.test\n\
Content-Type: application/x-www-form-urlencoded\n\n\
email=attacker@example.test";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PocTab {
    Csrf,
    Clickjack,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CsrfInputMode {
    Raw,
    Structured,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CsrfTechnique {
    Auto,
    FormUrlencoded,
    FormTextPlain,
    FormMultipart,
    Fetch,
    Xhr,
}

impl CsrfTechnique {
    fn index(self) -> usize {
        match self {
            Self::Auto => 0,
            Self::FormUrlencoded => 1,
            Self::FormTextPlain => 2,
            Self::FormMultipart => 3,
            Self::Fetch => 4,
            Self::Xhr => 5,
        }
    }

    fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::FormUrlencoded,
            2 => Self::FormTextPlain,
            3 => Self::FormMultipart,
            4 => Self::Fetch,
            5 => Self::Xhr,
            _ => Self::Auto,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Open {
    Technique,
    Method,
    LoadTraffic,
}

#[derive(Debug, Clone)]
pub struct RecentTraffic {
    pub id: i64,
    pub label: String,
}

/// Parsed HTTP request ready for CSRF PoC generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsrfRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsrfOptions {
    pub technique: CsrfTechnique,
    pub auto_submit: bool,
    pub include_submit_button: bool,
    pub page_title: String,
}

impl Default for CsrfOptions {
    fn default() -> Self {
        Self {
            technique: CsrfTechnique::Auto,
            auto_submit: false,
            include_submit_button: true,
            page_title: "CSRF PoC".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsrfPoc {
    pub html: String,
    pub technique: CsrfTechnique,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ClickjackOptions {
    pub target_url: String,
    pub width: u32,
    pub height: u32,
    pub opacity: f64,
    pub decoy_x: u32,
    pub decoy_y: u32,
    pub decoy_text: String,
    pub page_title: String,
}

impl Default for ClickjackOptions {
    fn default() -> Self {
        Self {
            target_url: String::new(),
            width: 1000,
            height: 700,
            opacity: 0.30,
            decoy_x: 200,
            decoy_y: 200,
            decoy_text: "Click here".to_string(),
            page_title: "Clickjacking PoC".to_string(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FramingKind {
    Blocked,
    Partial,
    Unprotected,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FramingVerdict {
    pub kind: FramingKind,
    pub reason: String,
}

pub struct State {
    tab: PocTab,
    input_mode: CsrfInputMode,
    open: Option<Open>,
    // Recent traffic quick-loader
    recent: Vec<RecentTraffic>,
    recent_loaded: bool,
    loading_traffic: bool,
    // CSRF inputs
    raw_text: String,
    target_url: String,
    method_idx: usize,
    headers_text: String,
    body_text: String,
    csrf_opts: CsrfOptions,
    // Clickjacking inputs
    clickjack: ClickjackOptions,
    width_text: String,
    height_text: String,
    opacity_slider: SliderModel,
    opacity_text: String,
    decoy_x_text: String,
    decoy_y_text: String,
    verdict: Option<FramingVerdict>,
    // Hand edits of each tab's generated HTML (CSRF, Clickjacking) survive a tab switch, until
    // that tab's inputs change or Regenerate is pressed.
    edited_html: [Option<String>; 2],
    launching: bool,
    /// Save is writing the page into the workspace.
    saving: bool,
    /// The options' share beside the page, and the code's over its preview.
    split_main: ui::SplitState,
    split_output: ui::SplitState,
}

impl Default for State {
    fn default() -> Self {
        let cj = ClickjackOptions::default();
        let raw_text = DEFAULT_RAW_REQUEST.to_string();
        let (target_url, method_idx, headers_text, body_text) = match request_from_raw(&raw_text) {
            Ok(req) => (
                req.url,
                method_index(&req.method),
                format_headers(&req.headers),
                req.body,
            ),
            Err(_) => (
                "http://app.example.test/account/email".to_string(),
                0,
                "Content-Type: application/x-www-form-urlencoded".to_string(),
                "email=attacker@example.test".to_string(),
            ),
        };
        Self {
            tab: PocTab::Csrf,
            input_mode: CsrfInputMode::Raw,
            open: None,
            recent: Vec::new(),
            recent_loaded: false,
            loading_traffic: false,
            raw_text,
            target_url,
            method_idx,
            headers_text,
            body_text,
            csrf_opts: CsrfOptions::default(),
            width_text: cj.width.to_string(),
            height_text: cj.height.to_string(),
            opacity_slider: SliderModel::new(cj.opacity),
            opacity_text: format!("{:.2}", cj.opacity),
            decoy_x_text: cj.decoy_x.to_string(),
            decoy_y_text: cj.decoy_y.to_string(),
            clickjack: cj,
            verdict: None,
            edited_html: [None, None],
            launching: false,
            saving: false,
            split_main: ui::SplitState::default(),
            split_output: ui::SplitState::default(),
        }
    }
}

impl State {
    /// The request and the page the CSRF inputs make, or why they make none; `None` while
    /// there is nothing to build from.
    fn csrf_parts(&self) -> Option<Result<(CsrfRequest, CsrfPoc), String>> {
        let req_res = match self.input_mode {
            CsrfInputMode::Raw => {
                if self.raw_text.trim().is_empty() {
                    return None;
                }
                request_from_raw(&self.raw_text)
            }
            CsrfInputMode::Structured => {
                if self.target_url.trim().is_empty() {
                    return None;
                }
                request_from_structured(
                    METHODS.get(self.method_idx).copied().unwrap_or("POST"),
                    &self.target_url,
                    &self.headers_text,
                    &self.body_text,
                )
            }
        };
        Some(req_res.and_then(|req| {
            let poc = build_csrf_poc(&req, &self.csrf_opts)?;
            Ok((req, poc))
        }))
    }

    fn current_csrf(&self) -> Option<Result<CsrfPoc, String>> {
        self.csrf_parts().map(|parts| parts.map(|(_, poc)| poc))
    }

    fn generated_html(&self) -> String {
        match self.tab {
            PocTab::Csrf => match self.current_csrf() {
                Some(Ok(poc)) => poc.html,
                _ => String::new(),
            },
            PocTab::Clickjack => {
                if self.clickjack.target_url.trim().is_empty() {
                    String::new()
                } else {
                    build_clickjack_poc(&self.clickjack)
                }
            }
        }
    }

    fn tab_slot(&self) -> usize {
        usize::from(self.tab == PocTab::Clickjack)
    }

    /// The current tab's hand edit, if any.
    fn edit(&self) -> Option<&String> {
        self.edited_html[self.tab_slot()].as_ref()
    }

    fn set_edit(&mut self, html: Option<String>) {
        let slot = self.tab_slot();
        self.edited_html[slot] = html;
    }

    fn effective_html(&self) -> String {
        self.edit()
            .cloned()
            .unwrap_or_else(|| self.generated_html())
    }

    /// Fill both tabs from `msg`'s request, and judge framing from its response's headers.
    fn take_message(&mut self, msg: &Message) {
        // The message feeds both tabs: neither keeps a hand edit of the old request.
        self.edited_html = [None, None];
        let parsed = parse_request(&msg.request).ok();
        self.raw_text = msg.request.clone();
        self.target_url = msg.url.clone();
        self.method_idx = method_index(&msg.method);
        self.headers_text = parsed.as_ref().map_or_else(String::new, |r| {
            let pairs: Vec<(String, String)> = r
                .headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            format_headers(&pairs)
        });
        self.body_text = match &msg.request_body {
            Some(bytes) => String::from_utf8_lossy(bytes).into_owned(),
            None => parsed.map(|r| r.body).unwrap_or_default(),
        };
        self.clickjack.target_url = msg.url.clone();
        self.verdict = msg
            .response
            .as_deref()
            .and_then(|text| parse_response(text).ok())
            .filter(|r| !r.headers.is_empty())
            .map(|r| framing_verdict(&r.headers));
    }

    fn sync_structured_from_raw(&mut self) {
        if let Ok(req) = request_from_raw(&self.raw_text) {
            self.target_url = req.url;
            self.method_idx = method_index(&req.method);
            self.headers_text = format_headers(&req.headers);
            self.body_text = req.body;
        }
    }

    fn sync_raw_from_structured(&mut self) {
        let method = METHODS.get(self.method_idx).copied().unwrap_or("POST");
        if let Ok(req) = request_from_structured(
            method,
            &self.target_url,
            &self.headers_text,
            &self.body_text,
        ) {
            self.raw_text = raw_from_request(&req);
        }
    }
}

// ---- Loopback cross-origin PoC server & Host wiring ----------------------------------------

#[derive(Default)]
struct PocServerState {
    addr: Option<SocketAddr>,
    pages: Arc<StdMutex<BTreeMap<u64, String>>>,
    next_id: u64,
}

/// Reusable loopback HTTP/1.1 server that hosts generated PoC HTML under `/poc/<id>.html`.
pub struct PocServer {
    inner: StdMutex<PocServerState>,
}

impl Default for PocServer {
    fn default() -> Self {
        Self::new()
    }
}

impl PocServer {
    pub fn new() -> Self {
        Self {
            inner: StdMutex::new(PocServerState::default()),
        }
    }

    /// Ensure the loopback listener is running on `handle`, store `html`, and return
    /// `(socket_addr, "http://penta-poc.localhost:<port>/poc/<id>.html")`.
    pub fn host_page(
        &self,
        handle: &tokio::runtime::Handle,
        html: String,
    ) -> Result<(SocketAddr, String), String> {
        if html.trim().is_empty() {
            return Err("Generate or enter PoC HTML before opening in the testing browser.".into());
        }
        if html.len() > MAX_PAGE_BYTES {
            return Err("PoC page is larger than 1 MiB".into());
        }
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let addr = match guard.addr {
            Some(addr) => addr,
            None => {
                let std_listener =
                    StdTcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
                std_listener
                    .set_nonblocking(true)
                    .map_err(|e| e.to_string())?;
                let addr = std_listener.local_addr().map_err(|e| e.to_string())?;
                let pages = Arc::clone(&guard.pages);
                let _enter = handle.enter();
                let listener = TcpListener::from_std(std_listener).map_err(|e| e.to_string())?;
                drop(_enter);
                handle.spawn(async move {
                    while let Ok((mut stream, _)) = listener.accept().await {
                        let pages = Arc::clone(&pages);
                        tokio::spawn(async move {
                            let mut buf = vec![0u8; 8192];
                            let Ok(n) = stream.read(&mut buf).await else {
                                return;
                            };
                            let head = String::from_utf8_lossy(&buf[..n]);
                            let line = head.lines().next().unwrap_or_default().to_string();
                            let reply = {
                                let map = pages
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                page_response(&map, &line)
                            };
                            let _ = stream.write_all(reply.as_bytes()).await;
                            let _ = stream.shutdown().await;
                        });
                    }
                });
                guard.addr = Some(addr);
                addr
            }
        };
        guard.next_id += 1;
        let id = guard.next_id;
        {
            let mut pages = guard
                .pages
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while pages.len() >= MAX_PAGES {
                let Some(&oldest) = pages.keys().next() else {
                    break;
                };
                pages.remove(&oldest);
            }
            pages.insert(id, html);
        }
        let url = format!("http://{POC_HOST}:{}/poc/{id}.html", addr.port());
        Ok((addr, url))
    }
}

static POC_SERVER: LazyLock<PocServer> = LazyLock::new(PocServer::new);

fn page_response(pages: &BTreeMap<u64, String>, request_line: &str) -> String {
    let raw_path = request_line.split_whitespace().nth(1).unwrap_or("/");
    let path = raw_path.split('?').next().unwrap_or(raw_path);
    let found = path
        .strip_prefix("/poc/")
        .and_then(|rest| rest.strip_suffix(".html"))
        .and_then(|digits| digits.parse::<u64>().ok())
        .and_then(|id| pages.get(&id));
    let (status, body) = match found {
        Some(html) => ("200 OK", html.as_str()),
        None => ("404 Not Found", "Not found"),
    };
    format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\r\n\
         {body}",
        body.len()
    )
}

impl Host {
    /// Serve `html` from the cross-origin loopback PoC server and open it in the testing browser.
    pub fn open_poc_in_testing_browser(
        &self,
        html: String,
    ) -> impl Future<Output = Result<String, String>> + Send + 'static {
        let hosted = POC_SERVER.host_page(self.runtime().handle(), html);
        let launch = hosted
            .as_ref()
            .ok()
            .map(|(_, url)| self.open_testing_browser_url(url.clone()));
        async move {
            let (_, url) = hosted?;
            if let Some(launch) = launch {
                launch.await?;
            }
            Ok(url)
        }
    }
}

// ---- Pure HTTP, CSRF & Clickjacking generators ---------------------------------------------

pub fn escape_html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

/// JSON-serialize `value` safely for embedding inside an HTML `<script>` element (`<` escaped so
/// `</script>` can never break out of the script tag).
fn json_for_script<T: serde::Serialize + ?Sized>(value: &T) -> String {
    serde_json::to_string(value)
        .unwrap_or_else(|_| "\"\"".to_string())
        .replace('<', "\\u003c")
}

fn page_shell(title: &str, body: &str) -> String {
    let title = if title.trim().is_empty() {
        "PoC"
    } else {
        title
    };
    format!(
        "<!DOCTYPE html>\n\
         <html>\n\
           <head>\n\
             <meta charset=\"utf-8\" />\n\
             <title>{}</title>\n\
           </head>\n\
           <body>\n\
         {}\n\
           </body>\n\
         </html>\n",
        escape_html(title),
        body
    )
}

fn hidden_input(name: &str, value: &str) -> String {
    format!(
        "      <input type=\"hidden\" name=\"{}\" value=\"{}\" />",
        escape_html(name),
        escape_html(value)
    )
}

fn header_ci<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn guess_scheme(host: &str) -> &'static str {
    let host = host.trim();
    if host.ends_with(":443") {
        return "https";
    }
    // An IPv6 literal keeps its colons inside the brackets: "[::1]:3000" is host "[::1]".
    let host_no_port = match host.strip_prefix('[') {
        Some(rest) => rest
            .split_once(']')
            .map_or(host, |(inner, _)| &host[..inner.len() + 2]),
        None => host.split(':').next().unwrap_or(host),
    };
    if host.ends_with(":80")
        || host_no_port.eq_ignore_ascii_case("localhost")
        || host_no_port == "127.0.0.1"
        || host_no_port == "[::1]"
    {
        "http"
    } else {
        "https"
    }
}

fn method_index(method: &str) -> usize {
    METHODS
        .iter()
        .position(|m| m.eq_ignore_ascii_case(method))
        .unwrap_or(0)
}

fn format_headers(headers: &[(String, String)]) -> String {
    headers
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn parse_header_lines(text: &str) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((name, value)) = trimmed.split_once(':') else {
            return Err(format!(
                "Header line {}: use 'Name: value' format.",
                idx + 1
            ));
        };
        let name = name.trim();
        if name.is_empty() || name.contains(char::is_whitespace) {
            return Err(format!(
                "Header line {}: '{name}' is not a valid header name.",
                idx + 1
            ));
        }
        out.push((name.to_string(), value.trim().to_string()));
    }
    Ok(out)
}

/// Split an absolute `http://` or `https://` URL into `(origin_and_path_without_query, host_port, path_and_query, query)`.
fn split_absolute_url(url: &str) -> Result<(String, String, String, Option<String>), String> {
    let url = url.trim();
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| "URL must start with http:// or https://.".to_string())?;
    if !matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https") {
        return Err("URL must use http:// or https://.".to_string());
    }
    let no_frag = rest.split('#').next().unwrap_or(rest);
    let (host, path_and_query) = match no_frag.find(['/', '?']) {
        Some(at) => {
            let h = &no_frag[..at];
            let tail = &no_frag[at..];
            let pq = if tail.starts_with('/') {
                tail.to_string()
            } else {
                format!("/{tail}")
            };
            (h, pq)
        }
        None => (no_frag, "/".to_string()),
    };
    if host.is_empty() || host.contains(char::is_whitespace) {
        return Err("URL is missing a valid host.".to_string());
    }
    let (path_only, query) = match path_and_query.split_once('?') {
        Some((p, q)) => (p, Some(q.to_string())),
        None => (path_and_query.as_str(), None),
    };
    let base_without_query = format!("{}://{host}{path_only}", scheme.to_ascii_lowercase());
    Ok((base_without_query, host.to_string(), path_and_query, query))
}

/// Parse raw HTTP text into a [`CsrfRequest`] with an absolute URL.
pub fn request_from_raw(text: &str) -> Result<CsrfRequest, String> {
    let parsed = parse_request(text)?;
    let headers: Vec<(String, String)> = parsed
        .headers
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let url = if parsed.target.starts_with("http://") || parsed.target.starts_with("https://") {
        parsed.target.clone()
    } else {
        let host = header_ci(&headers, "host").ok_or_else(|| {
            "Add a Host header or an absolute URL in the request line.".to_string()
        })?;
        let path = if parsed.target.starts_with('/') {
            parsed.target.clone()
        } else {
            format!("/{}", parsed.target)
        };
        format!("{}://{host}{path}", guess_scheme(host))
    };
    let _ = split_absolute_url(&url)?;
    Ok(CsrfRequest {
        method: parsed.method.to_ascii_uppercase(),
        url,
        headers,
        body: parsed.body,
    })
}

/// Build a [`CsrfRequest`] from structured UI fields.
pub fn request_from_structured(
    method: &str,
    url: &str,
    headers_text: &str,
    body: &str,
) -> Result<CsrfRequest, String> {
    let method = method.trim().to_ascii_uppercase();
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err("Enter a valid HTTP method (e.g. POST, GET).".to_string());
    }
    let url = url.trim().to_string();
    let _ = split_absolute_url(&url)?;
    let headers = parse_header_lines(headers_text)?;
    Ok(CsrfRequest {
        method,
        url,
        headers,
        body: body.to_string(),
    })
}

/// Format a [`CsrfRequest`] back into raw HTTP/1.1 editor text.
pub fn raw_from_request(req: &CsrfRequest) -> String {
    let (host, path_and_query) = match split_absolute_url(&req.url) {
        Ok((_, host, pq, _)) => (Some(host), pq),
        Err(_) => (None, req.url.clone()),
    };
    let mut lines = vec![format!("{} {path_and_query} HTTP/1.1", req.method)];
    if let Some(host) = host
        && header_ci(&req.headers, "host").is_none()
    {
        lines.push(format!("Host: {host}"));
    }
    for (k, v) in &req.headers {
        lines.push(format!("{k}: {v}"));
    }
    format!("{}\n\n{}", lines.join("\n"), req.body)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_form(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_urlencoded_pairs(input: &str) -> Vec<(String, String)> {
    if input.is_empty() {
        return Vec::new();
    }
    input
        .split('&')
        .filter(|part| !part.is_empty())
        .map(|part| match part.split_once('=') {
            Some((k, v)) => (percent_decode_form(k), percent_decode_form(v)),
            None => (percent_decode_form(part), String::new()),
        })
        .collect()
}

fn extract_boundary(content_type: &str) -> Option<String> {
    for param in content_type.split(';').skip(1) {
        let trimmed = param.trim();
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim().eq_ignore_ascii_case("boundary")
        {
            let boundary = v.trim().trim_matches('"');
            if !boundary.is_empty() {
                return Some(boundary.to_string());
            }
        }
    }
    None
}

fn parse_multipart_fields(body: &str, content_type: &str) -> Vec<(String, String)> {
    let Some(boundary) = extract_boundary(content_type) else {
        return Vec::new();
    };
    let delim = format!("--{boundary}");
    let mut fields = Vec::new();
    for part in body.split(&delim) {
        let (sep_pos, sep_len) = if let Some(p) = part.find("\r\n\r\n") {
            (p, 4)
        } else if let Some(p) = part.find("\n\n") {
            (p, 2)
        } else {
            continue;
        };
        let head = &part[..sep_pos];
        let lower = head.to_ascii_lowercase();
        // `name="` as its own parameter, not the tail of `filename="`.
        let Some(name_start) = lower.match_indices("name=\"").map(|(i, _)| i).find(|&i| {
            lower[..i]
                .chars()
                .next_back()
                .is_none_or(|c| c == ';' || c.is_ascii_whitespace())
        }) else {
            continue;
        };
        let after = &head[name_start + 6..];
        let Some(name_end) = after.find('"') else {
            continue;
        };
        let name = after[..name_end].to_string();
        let raw_val = &part[sep_pos + sep_len..];
        let val = raw_val
            .strip_suffix("\r\n")
            .or_else(|| raw_val.strip_suffix('\n'))
            .unwrap_or(raw_val)
            .to_string();
        fields.push((name, val));
    }
    fields
}

fn filter_script_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    headers
        .iter()
        .filter(|(k, _)| {
            ![
                "cookie",
                "host",
                "content-length",
                "origin",
                "referer",
                "connection",
                "accept-encoding",
            ]
            .iter()
            .any(|skip| k.eq_ignore_ascii_case(skip))
        })
        .cloned()
        .collect()
}

/// Generate a CSRF PoC HTML page for `request` under `options`.
pub fn build_csrf_poc(request: &CsrfRequest, options: &CsrfOptions) -> Result<CsrfPoc, String> {
    let (base_without_query, _, _, query) = split_absolute_url(&request.url)?;
    let method = request.method.trim().to_ascii_uppercase();
    let content_type_raw = header_ci(&request.headers, "content-type").unwrap_or("");
    let content_type = content_type_raw.to_ascii_lowercase();
    let formable = matches!(method.as_str(), "GET" | "POST");
    let is_multipart = content_type.starts_with("multipart/form-data");
    let is_text_plain = content_type.starts_with("text/plain");
    let is_urlencoded =
        content_type.is_empty() || content_type.starts_with("application/x-www-form-urlencoded");
    let simple_type = is_urlencoded || is_multipart || is_text_plain;

    let mut notes = Vec::new();
    let mut technique = match options.technique {
        CsrfTechnique::Auto => {
            if !formable {
                CsrfTechnique::Fetch
            } else if method == "GET" {
                CsrfTechnique::FormUrlencoded
            } else if is_multipart {
                CsrfTechnique::FormMultipart
            } else if is_text_plain {
                CsrfTechnique::FormTextPlain
            } else if is_urlencoded {
                CsrfTechnique::FormUrlencoded
            } else {
                CsrfTechnique::FormTextPlain
            }
        }
        explicit => explicit,
    };

    if !formable
        && matches!(
            technique,
            CsrfTechnique::FormUrlencoded
                | CsrfTechnique::FormTextPlain
                | CsrfTechnique::FormMultipart
        )
    {
        notes.push(format!(
            "HTML forms can't send {method}; using fetch instead."
        ));
        technique = CsrfTechnique::Fetch;
    }

    // A GET form drops the action's query and ignores enctype: only URL-encoded fields carry
    // the query parameters across.
    if method == "GET"
        && matches!(
            technique,
            CsrfTechnique::FormTextPlain | CsrfTechnique::FormMultipart
        )
    {
        notes.push(
            "A GET form sends its fields as the query string and ignores the encoding; using a URL-encoded form instead.".to_string(),
        );
        technique = CsrfTechnique::FormUrlencoded;
    }

    if !options.auto_submit && !options.include_submit_button {
        notes.push(
            "Neither auto-submit nor a submit button is on, so the page has nothing that sends the request.".to_string(),
        );
    }

    if header_ci(&request.headers, "authorization").is_some() {
        notes.push(
            "The request carries an Authorization header. Browsers don't add it automatically, so a cross-site request will be missing it.".to_string(),
        );
    }

    match technique {
        CsrfTechnique::Fetch => {
            let headers = filter_script_headers(&request.headers);
            if !simple_type || !formable {
                notes.push(
                    "This request needs a CORS preflight; it only succeeds if the target allows your origin with credentials.".to_string(),
                );
            }
            let mut call_lines = vec![
                format!("fetch({}, {{", json_for_script(&request.url)),
                format!("        method: {},", json_for_script(&method)),
                "        credentials: \"include\",".to_string(),
                format!("        headers: {},", json_for_script(&headers)),
            ];
            if !matches!(method.as_str(), "GET" | "HEAD") {
                call_lines.push(format!("        body: {},", json_for_script(&request.body)));
            }
            call_lines.push("      });".to_string());
            let call = call_lines.join("\n");

            let mut body_lines = Vec::new();
            if options.include_submit_button {
                body_lines.push(
                    "    <button type=\"button\" onclick=\"send()\">Send request</button>"
                        .to_string(),
                );
            }
            body_lines.push("    <script>".to_string());
            body_lines.push("      function send() {".to_string());
            body_lines.push(format!("        {call}"));
            body_lines.push("      }".to_string());
            if options.auto_submit {
                body_lines.push("      send();".to_string());
            }
            body_lines.push("    </script>".to_string());

            Ok(CsrfPoc {
                html: page_shell(&options.page_title, &body_lines.join("\n")),
                technique,
                notes,
            })
        }
        CsrfTechnique::Xhr => {
            let headers = filter_script_headers(&request.headers);
            if !simple_type || !formable {
                notes.push(
                    "This XHR request needs a CORS preflight; it only succeeds if the target allows your origin with credentials.".to_string(),
                );
            }
            let mut lines = vec![
                "        var xhr = new XMLHttpRequest();".to_string(),
                format!(
                    "        xhr.open({}, {}, true);",
                    json_for_script(&method),
                    json_for_script(&request.url)
                ),
                "        xhr.withCredentials = true;".to_string(),
            ];
            for (k, v) in &headers {
                lines.push(format!(
                    "        xhr.setRequestHeader({}, {});",
                    json_for_script(k),
                    json_for_script(v)
                ));
            }
            if matches!(method.as_str(), "GET" | "HEAD") {
                lines.push("        xhr.send();".to_string());
            } else {
                lines.push(format!(
                    "        xhr.send({});",
                    json_for_script(&request.body)
                ));
            }

            let mut body_lines = Vec::new();
            if options.include_submit_button {
                body_lines.push(
                    "    <button type=\"button\" onclick=\"send()\">Send request</button>"
                        .to_string(),
                );
            }
            body_lines.push("    <script>".to_string());
            body_lines.push("      function send() {".to_string());
            body_lines.extend(lines);
            body_lines.push("      }".to_string());
            if options.auto_submit {
                body_lines.push("      send();".to_string());
            }
            body_lines.push("    </script>".to_string());

            Ok(CsrfPoc {
                html: page_shell(&options.page_title, &body_lines.join("\n")),
                technique,
                notes,
            })
        }
        CsrfTechnique::FormTextPlain => {
            let enctype = " enctype=\"text/plain\"";
            let (name, value) = match request.body.split_once('=') {
                Some((n, v)) => (n, v),
                None => {
                    notes.push(
                        "The body is sent with a trailing \"=\" (text/plain form encoding)."
                            .to_string(),
                    );
                    (request.body.as_str(), "")
                }
            };
            if !content_type.is_empty() && !is_text_plain {
                notes.push(format!(
                    "The server receives Content-Type text/plain instead of {content_type}; this only works if it doesn't check the type."
                ));
            }
            let inputs = vec![hidden_input(name, value)];
            let form = build_form_html(
                &request.url,
                &method,
                enctype,
                &inputs,
                options.include_submit_button,
                options.auto_submit,
            );
            Ok(CsrfPoc {
                html: page_shell(&options.page_title, &form),
                technique,
                notes,
            })
        }
        CsrfTechnique::FormMultipart => {
            let enctype = " enctype=\"multipart/form-data\"";
            let pairs = if is_multipart {
                parse_multipart_fields(&request.body, content_type_raw)
            } else {
                parse_urlencoded_pairs(&request.body)
            };
            let inputs: Vec<String> = pairs.iter().map(|(k, v)| hidden_input(k, v)).collect();
            let form = build_form_html(
                &request.url,
                &method,
                enctype,
                &inputs,
                options.include_submit_button,
                options.auto_submit,
            );
            Ok(CsrfPoc {
                html: page_shell(&options.page_title, &form),
                technique,
                notes,
            })
        }
        CsrfTechnique::FormUrlencoded | CsrfTechnique::Auto => {
            let (action, pairs) = if method == "GET" {
                let q_pairs = query
                    .as_deref()
                    .map(parse_urlencoded_pairs)
                    .unwrap_or_default();
                (base_without_query, q_pairs)
            } else {
                (request.url.clone(), parse_urlencoded_pairs(&request.body))
            };
            let inputs: Vec<String> = pairs.iter().map(|(k, v)| hidden_input(k, v)).collect();
            let form = build_form_html(
                &action,
                &method,
                "",
                &inputs,
                options.include_submit_button,
                options.auto_submit,
            );
            Ok(CsrfPoc {
                html: page_shell(&options.page_title, &form),
                technique: CsrfTechnique::FormUrlencoded,
                notes,
            })
        }
    }
}

fn build_form_html(
    action: &str,
    method: &str,
    enctype: &str,
    inputs: &[String],
    include_submit_button: bool,
    auto_submit: bool,
) -> String {
    let mut lines = vec![format!(
        "    <form action=\"{}\" method=\"{method}\"{enctype}>",
        escape_html(action)
    )];
    lines.extend(inputs.iter().cloned());
    if include_submit_button {
        lines.push("      <input type=\"submit\" value=\"Submit request\" />".to_string());
    }
    lines.push("    </form>".to_string());
    if auto_submit {
        lines.push("    <script>".to_string());
        // The prototype's submit: a field named "submit" shadows `form.submit`.
        lines.push("      HTMLFormElement.prototype.submit.call(document.forms[0]);".to_string());
        lines.push("    </script>".to_string());
    }
    lines.join("\n")
}

/// Generate a clickjacking PoC HTML page overlaying an iframe above a decoy button.
pub fn build_clickjack_poc(options: &ClickjackOptions) -> String {
    let opacity = options.opacity.clamp(0.0, 1.0);
    let body = format!(
        "    <style>\n\
           body {{ margin: 0; font-family: sans-serif; }}\n\
           #target {{ position: absolute; top: 0; left: 0; width: {}px; height: {}px; opacity: {:.2}; z-index: 2; border: 0; }}\n\
           #decoy {{ position: absolute; top: {}px; left: {}px; z-index: 1; padding: 12px 20px; }}\n\
         </style>\n\
         <button id=\"decoy\">{}</button>\n\
         <iframe id=\"target\" src=\"{}\"></iframe>",
        options.width,
        options.height,
        opacity,
        options.decoy_y,
        options.decoy_x,
        escape_html(&options.decoy_text),
        escape_html(&options.target_url),
    );
    page_shell(&options.page_title, &body)
}

/// Evaluate `Content-Security-Policy` `frame-ancestors` and `X-Frame-Options` response headers.
pub fn framing_verdict(headers: &HeaderList) -> FramingVerdict {
    let joined = |name: &str| {
        headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim())
            .filter(|v| !v.is_empty())
            .collect::<Vec<_>>()
            .join("; ")
    };

    let csp = joined("content-security-policy");
    if let Some(ancestors) = extract_frame_ancestors(&csp) {
        let trimmed = ancestors.trim();
        if trimmed.eq_ignore_ascii_case("'none'") || trimmed.eq_ignore_ascii_case("'self'") {
            return FramingVerdict {
                kind: FramingKind::Blocked,
                reason: format!("CSP frame-ancestors {trimmed}"),
            };
        }
        if trimmed.contains('*') {
            return FramingVerdict {
                kind: FramingKind::Unprotected,
                reason: format!("CSP frame-ancestors allows {trimmed}"),
            };
        }
        return FramingVerdict {
            kind: FramingKind::Partial,
            reason: format!("CSP frame-ancestors limits framing to {trimmed}"),
        };
    }

    let xfo = joined("x-frame-options").to_ascii_uppercase();
    if xfo == "DENY" || xfo == "SAMEORIGIN" {
        return FramingVerdict {
            kind: FramingKind::Blocked,
            reason: format!("X-Frame-Options {xfo}"),
        };
    }
    if !xfo.is_empty() {
        return FramingVerdict {
            kind: FramingKind::Partial,
            reason: format!("X-Frame-Options {xfo} is not a value browsers enforce"),
        };
    }
    FramingVerdict {
        kind: FramingKind::Unprotected,
        reason: "No X-Frame-Options or CSP frame-ancestors header".to_string(),
    }
}

fn extract_frame_ancestors(csp: &str) -> Option<&str> {
    const PREFIX: &str = "frame-ancestors";
    for directive in csp.split(';') {
        let trimmed = directive.trim();
        if trimmed
            .get(..PREFIX.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(PREFIX))
            && let Some(rest) = trimmed.get(PREFIX.len()..)
            && (rest.is_empty() || rest.starts_with(char::is_whitespace))
        {
            return Some(rest.trim());
        }
    }
    None
}

// ---- Lifecycle & host actions --------------------------------------------------------------

pub fn opened(app: &mut App, _act: &mut Act) {
    refresh_recent_traffic(app);
}

fn refresh_recent_traffic(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    app.spawn(
        host.query_traffic(
            TrafficQueryFilter::default(),
            false,
            TrafficSort::default(),
            TrafficPage {
                offset: 0,
                limit: MAX_RECENT_TRAFFIC,
            },
        ),
        |app, _, result| {
            app.poc.recent_loaded = true;
            if let Ok(page) = result {
                app.poc.recent = page
                    .rows
                    .into_iter()
                    .map(|row| {
                        let item = row.record;
                        let status = if item.status_code > 0 {
                            format!(" {}", item.status_code)
                        } else {
                            String::new()
                        };
                        let label = format!(
                            "#{} {} {}{}{status}",
                            item.id, item.method, item.host, item.path
                        );
                        RecentTraffic { id: item.id, label }
                    })
                    .collect();
            }
        },
    );
}

fn load_traffic_into_poc(app: &mut App, index: usize) {
    let Some(entry) = app.poc.recent.get(index) else {
        return;
    };
    let id = entry.id;
    let Some(host) = app.host.clone() else {
        return;
    };
    app.poc.open = None;
    app.poc.loading_traffic = true;
    app.spawn(host.traffic_detail(id), move |app, act, result| {
        app.poc.loading_traffic = false;
        match result {
            Ok(detail) => apply_traffic_detail(app, act, detail),
            Err(err) => app.toast(
                Tone::Danger,
                format!("Could not load exchange #{id}: {err}"),
            ),
        }
    });
}

fn apply_traffic_detail(app: &mut App, act: &mut Act, detail: Detail) {
    receive(app, act, &Message::from_detail(&detail, "Proxy"));
}

fn open_in_testing_browser(app: &mut App) {
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, "No workspace open.");
        return;
    };
    let html = app.poc.effective_html();
    if html.trim().is_empty() {
        app.toast(Tone::Warning, "Nothing to open yet.");
        return;
    }
    if app.poc.launching {
        return;
    }
    app.poc.launching = true;
    app.spawn(host.open_poc_in_testing_browser(html), |app, _, result| {
        app.poc.launching = false;
        match result {
            Ok(url) => app.toast(Tone::Success, format!("Opened {url} in testing browser.")),
            Err(err) => app.toast(Tone::Danger, err),
        }
    });
}

/// A message another tool sent here (`message::send`, and Load from History): its request
/// fills both tabs, and its response's framing headers give the clickjacking verdict.
pub fn receive(app: &mut App, act: &mut Act, msg: &Message) {
    app.poc.take_message(msg);
    app.open_pane(act, Pane::Poc);
    let from = match msg.record {
        Some(id) => format!("exchange #{id}"),
        None => format!("the {} request", msg.source),
    };
    app.toast(
        Tone::Neutral,
        format!("Loaded {from} into the PoC generator."),
    );
}

/// [`receive`], then show `tab` (the message menu's Generate CSRF PoC and Generate
/// clickjacking PoC).
pub fn receive_on(app: &mut App, act: &mut Act, msg: &Message, tab: PocTab) {
    receive(app, act, msg);
    app.poc.tab = tab;
}

/// Where Save writes the current tab's page, inside the workspace folder.
fn save_path(tab: PocTab, ms: i64) -> String {
    let which = match tab {
        PocTab::Csrf => "csrf",
        PocTab::Clickjack => "clickjacking",
    };
    format!("pocs/{which}-{ms}.html")
}

fn save_html(app: &mut App) {
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, "No workspace open.");
        return;
    };
    let html = app.poc.effective_html();
    if html.trim().is_empty() || app.poc.saving {
        return;
    }
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
    let rel = save_path(app.poc.tab, ms);
    let ws = host.workspace_dir.clone();
    let write_rel = rel.clone();
    app.poc.saving = true;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                super::notes::write_confined_workspace_file(&ws, &write_rel, &html)
            })
            .await
            .map_err(|e| e.to_string())?
        },
        move |app, _, res| {
            app.poc.saving = false;
            match res {
                Ok(()) => app.toast(Tone::Success, format!("Saved {rel} in the workspace.")),
                Err(err) => app.toast(Tone::Danger, format!("Could not save {rel}: {err}")),
            }
        },
    );
}

fn opener(which: Open) -> impl Fn(&mut App, bool) + 'static {
    move |s: &mut App, open: bool| s.poc.open = open.then_some(which)
}

// ---- View ----------------------------------------------------------------------------------

/// The island header's actions: none; the page's actions sit in its own parts.
pub fn header_actions(_app: &App, _cx: &Cx) -> Vec<El<App>> {
    Vec::new()
}

/// The options part's share of the pane until the divider is moved, and the least it keeps
/// beside the page (a label, a select and the form's insets); a narrower pane stacks them.
const CONFIG_W: f32 = 560.0;
const CONFIG_MIN_W: f32 = 480.0;

/// The width of a field beside its label, and of the control that stands for one.
const FIELD_W: f32 = 264.0;

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let p = &app.poc;
    let (width, height) = crate::shell::pane_body_size(app, cx, Pane::Poc).unwrap_or((0.0, 0.0));
    let compact = Size::of(width) == Size::Compact;
    let main = ui::split(
        "poc-split",
        "Resize the options and the page",
        &p.split_main,
        (width, height),
    )
    .min(CONFIG_MIN_W, 340.0)
    .initial_px(CONFIG_W)
    .stack(compact);
    let main = if main.layout().stacked {
        main.initial(0.5)
    } else {
        main
    };
    let layout = main.layout();
    let output = ui::split(
        "poc-output-split",
        "Resize the code and its preview",
        &p.split_output,
        layout.second,
    )
    .over(0.6);
    let page = output.build(cx, code_part(app, cx), preview_part(app, cx), |app| {
        &mut app.poc.split_output
    });
    let body = main.build(
        cx,
        config_part(app, cx, layout.first.0, layout.stacked),
        page,
        |app| &mut app.poc.split_main,
    );
    col().key("poc-pane").w_full().h_full().child(body)
}

/// The header's sub-tabs (`panes::subtabs`).
pub fn subtabs(app: &App) -> Vec<ui::SubTab> {
    super::sections(
        "poc-tab",
        ["CSRF", "Clickjacking"],
        usize::from(app.poc.tab == PocTab::Clickjack),
    )
}

/// The header's sub-tab at `index` was chosen.
pub fn select_section(app: &mut App, index: usize) {
    app.poc.tab = if index == 1 {
        PocTab::Clickjack
    } else {
        PocTab::Csrf
    };
    app.poc.open = None;
}

/// The "From History" picker: the newest recorded exchanges, read when one is chosen.
fn history_select(app: &App, cx: &Cx) -> El<App> {
    let p = &app.poc;
    let labels: Vec<String> = if !p.recent_loaded {
        vec!["Loading…".to_string()]
    } else if p.recent.is_empty() {
        vec!["Nothing recorded yet".to_string()]
    } else {
        p.recent.iter().map(|r| r.label.clone()).collect()
    };
    ui::select(
        "poc-load-traffic",
        if p.loading_traffic {
            "Loading…"
        } else {
            "Pick an exchange"
        },
    )
    .options(labels)
    .open(p.open == Some(Open::LoadTraffic))
    .on_open(opener(Open::LoadTraffic))
    .on_choose(|app: &mut App, idx| {
        if !app.poc.recent.is_empty() {
            load_traffic_into_poc(app, idx);
        }
    })
    .build(cx)
}

/// A control that stands for a field: the whole row under its words in a narrow part, a fixed
/// width beside them otherwise.
fn sized(size: Size, control: El<App>) -> El<App> {
    if size == Size::Compact {
        control.w_full()
    } else {
        control.w(FIELD_W)
    }
}

/// The options: the groups of the chosen tab, scrolling, under the part's strip.
fn config_part(app: &App, cx: &Cx, width: f32, stacked: bool) -> El<App> {
    let tk = Tokens::of(cx.theme());
    // A row keeps its words beside its control from the width a label and a field share.
    let size = if width >= CONFIG_W - 40.0 {
        Size::Regular
    } else {
        Size::Compact
    };
    let (title, key, groups) = match app.poc.tab {
        PocTab::Csrf => (
            "CSRF request",
            "poc-csrf-scroll",
            csrf_groups(app, cx, size),
        ),
        PocTab::Clickjack => (
            "Clickjacking page",
            "poc-cj-scroll",
            clickjack_groups(app, cx, size),
        ),
    };
    let scroll = col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, key, ui::Surface::Island)
        .pad_xy(tk.inset, space::LG)
        .child(ui::form::sections(&format!("{key}-sections"), groups));
    // Over the code, a row's rule at the foot of the scroll would sit against the divider.
    let foot = stacked.then(|| el().w_full().h(space::XL).shrink(0.0));
    ui::part("poc-config")
        .title(title)
        .body(std::iter::once(scroll).chain(foot))
        .build(cx.theme())
}

/// The Output group: what to do with the page once it is generated.
fn output_group(app: &App, cx: &Cx, key: &str, size: Size) -> El<App> {
    let p = &app.poc;
    let has_html = !p.effective_html().trim().is_empty();
    ui::form::section(
        cx,
        key,
        "Output",
        None,
        [
            ui::form::inline(
                cx,
                &format!("{key}-open-row"),
                "Open in the testing browser",
                "Serves the page on its own loopback origin, so the browser treats it as another site.",
                ui::button(cx, "poc-open-browser", "Open in browser", Kind::Quiet)
                    .icon(Builtin::ExternalLink)
                    .disabled(!has_html)
                    .loading(p.launching)
                    .on_press(|app: &mut App, _| open_in_testing_browser(app))
                    .build(cx),
            ),
            ui::form::row(
                cx,
                &format!("{key}-regenerate-row"),
                size,
                "Hand edits",
                if p.edit().is_some() {
                    "The code was edited by hand. Regenerate drops the edits and rebuilds it from the options."
                } else {
                    "The code follows the options. Edit it and it stops following them."
                },
                ui::button(cx, "poc-regenerate", "Regenerate", Kind::Ghost)
                    .icon(Builtin::Refresh)
                    .disabled(p.edit().is_none())
                    .on_press(|app: &mut App, _| app.poc.set_edit(None))
                    .build(cx),
            ),
        ],
    )
}

fn csrf_groups(app: &App, cx: &Cx, size: Size) -> Vec<El<App>> {
    let p = &app.poc;

    const INPUT_MODES: [&str; 2] = ["Raw", "Fields"];
    let input_idx = usize::from(p.input_mode == CsrfInputMode::Structured);
    let input_seg = ui::segmented("poc-csrf-input-mode", "Enter the request as", INPUT_MODES)
        .selected(Some(input_idx))
        .on_select(|app: &mut App, _, idx| {
            let next = if idx == 1 {
                CsrfInputMode::Structured
            } else {
                CsrfInputMode::Raw
            };
            if next != app.poc.input_mode {
                match next {
                    CsrfInputMode::Structured => app.poc.sync_structured_from_raw(),
                    CsrfInputMode::Raw => app.poc.sync_raw_from_structured(),
                }
                app.poc.input_mode = next;
                app.poc.set_edit(None);
            }
            app.poc.open = None;
        })
        .build(cx);

    let mut source = vec![
        ui::form::row(
            cx,
            "poc-csrf-from-history",
            size,
            "From History",
            "Or send a request here from any tool's message menu.",
            history_select(app, cx),
        ),
        ui::form::inline(
            cx,
            "poc-csrf-input-row",
            "Enter as",
            "The request as raw text, or as its parts.",
            input_seg,
        ),
    ];
    match p.input_mode {
        CsrfInputMode::Raw => source.push(ui::form::stacked(
            cx,
            "poc-csrf-raw-field",
            "Request",
            "",
            ui::text_area("poc-csrf-raw", "Raw HTTP request", &p.raw_text)
                .placeholder(DEFAULT_RAW_REQUEST)
                .mono()
                .min_height(160.0)
                .on_change(|app: &mut App, _, val| {
                    app.poc.raw_text = val;
                    app.poc.set_edit(None);
                })
                .build(cx),
        )),
        CsrfInputMode::Structured => source.extend([
            ui::form::inline(
                cx,
                "poc-csrf-method-field",
                "Method",
                "",
                ui::select("poc-csrf-method", "HTTP method")
                    .options(METHODS)
                    .selected(Some(p.method_idx))
                    .open(p.open == Some(Open::Method))
                    .on_open(opener(Open::Method))
                    .on_choose(|app: &mut App, idx| {
                        app.poc.method_idx = idx;
                        app.poc.set_edit(None);
                        app.poc.open = None;
                    })
                    .build(cx),
            ),
            ui::form::row(
                cx,
                "poc-csrf-url-field",
                size,
                "URL",
                "",
                sized(
                    size,
                    ui::field(cx, "poc-csrf-url", "Target URL", &p.target_url)
                        .placeholder("https://app.example.test/account/email")
                        .on_change(|app: &mut App, _, val| {
                            app.poc.target_url = val;
                            app.poc.set_edit(None);
                        })
                        .build(cx),
                ),
            ),
            ui::form::stacked(
                cx,
                "poc-csrf-headers-field",
                "Headers",
                "One Name: value per line.",
                ui::text_area("poc-csrf-headers", "Request headers", &p.headers_text)
                    .placeholder("Content-Type: application/x-www-form-urlencoded")
                    .mono()
                    .min_height(84.0)
                    .on_change(|app: &mut App, _, val| {
                        app.poc.headers_text = val;
                        app.poc.set_edit(None);
                    })
                    .build(cx),
            ),
            ui::form::stacked(
                cx,
                "poc-csrf-body-field",
                "Body",
                "",
                ui::text_area("poc-csrf-body", "Request body", &p.body_text)
                    .placeholder("email=attacker@example.test")
                    .mono()
                    .min_height(84.0)
                    .on_change(|app: &mut App, _, val| {
                        app.poc.body_text = val;
                        app.poc.set_edit(None);
                    })
                    .build(cx),
            ),
        ]),
    }

    let switch = |key: &str, label: &str, on: bool, set: fn(&mut CsrfOptions, bool)| {
        ui::switch(key, label)
            .on(on)
            .hide_label()
            .on_change(move |app: &mut App, _, v| {
                set(&mut app.poc.csrf_opts, v);
                app.poc.set_edit(None);
            })
            .build(cx)
    };
    let options = vec![
        ui::form::inline(
            cx,
            "poc-csrf-technique-field",
            "Technique",
            "Auto picks the form or script the request's content type needs.",
            ui::select("poc-csrf-technique", "CSRF technique")
                .options(TECHNIQUE_LABELS)
                .selected(Some(p.csrf_opts.technique.index()))
                .open(p.open == Some(Open::Technique))
                .on_open(opener(Open::Technique))
                .on_choose(|app: &mut App, idx| {
                    app.poc.csrf_opts.technique = CsrfTechnique::from_index(idx);
                    app.poc.set_edit(None);
                    app.poc.open = None;
                })
                .build(cx),
        ),
        ui::form::row(
            cx,
            "poc-csrf-title-field",
            size,
            "Page title",
            "",
            sized(
                size,
                ui::field(cx, "poc-csrf-title", "Page title", &p.csrf_opts.page_title)
                    .placeholder("CSRF PoC")
                    .on_change(|app: &mut App, _, val| {
                        app.poc.csrf_opts.page_title = val;
                        app.poc.set_edit(None);
                    })
                    .build(cx),
            ),
        ),
        ui::form::inline(
            cx,
            "poc-csrf-autosubmit-row",
            "Submit on load",
            "The page sends the request as soon as it opens.",
            switch(
                "poc-csrf-autosubmit",
                "Submit on load",
                p.csrf_opts.auto_submit,
                |o, v| o.auto_submit = v,
            ),
        ),
        ui::form::inline(
            cx,
            "poc-csrf-submit-btn-row",
            "Submit button",
            "Show a button that sends it by hand.",
            switch(
                "poc-csrf-submit-btn",
                "Submit button",
                p.csrf_opts.include_submit_button,
                |o, v| o.include_submit_button = v,
            ),
        ),
    ];

    vec![
        ui::form::section(cx, "poc-csrf-source", "Source request", None, source),
        ui::form::section(cx, "poc-csrf-options", "Options", None, options),
        output_group(app, cx, "poc-csrf-output", size),
    ]
}

/// A whole-pixel field of the clickjacking form, capped at 4000.
fn px_row(
    cx: &Cx,
    key: &'static str,
    label: &'static str,
    help: &'static str,
    value: &str,
    set: fn(&mut State, String, Option<u32>),
) -> El<App> {
    ui::form::inline(
        cx,
        &format!("{key}-field"),
        label,
        help,
        ui::field(cx, key, label, value)
            .on_change(move |app: &mut App, _, val: String| {
                let n = val.trim().parse::<u32>().ok().map(|n| n.min(4000));
                set(&mut app.poc, val, n);
                if n.is_some() {
                    app.poc.set_edit(None);
                }
            })
            .build(cx)
            .w(PX_W),
    )
}

/// The width of a pixel field.
const PX_W: f32 = 96.0;

fn clickjack_groups(app: &App, cx: &Cx, size: Size) -> Vec<El<App>> {
    let p = &app.poc;
    let cj = &p.clickjack;

    let source = vec![
        ui::form::row(
            cx,
            "poc-cj-from-history",
            size,
            "From History",
            "Its response's framing headers are checked too.",
            history_select(app, cx),
        ),
        ui::form::row(
            cx,
            "poc-cj-url-field",
            size,
            "Target URL",
            "The page framed under the decoy.",
            sized(
                size,
                ui::field(cx, "poc-cj-url", "Target URL", &cj.target_url)
                    .placeholder("https://app.example.test/settings")
                    .on_change(|app: &mut App, _, val| {
                        app.poc.clickjack.target_url = val;
                        app.poc.set_edit(None);
                    })
                    .build(cx),
            ),
        ),
    ];

    let opacity = row()
        .gap(space::SM)
        .align(Align::Center)
        .child(
            Slider::new("poc-cj-opacity-slider", "Overlay opacity")
                .range(0.0, 1.0)
                .step(0.05)
                .value(p.opacity_slider.value())
                .dragging(p.opacity_slider.is_dragging())
                .value_text(format!("{:.0}%", cj.opacity * 100.0))
                .on_event(|app: &mut App, _, ev| {
                    app.poc.opacity_slider.apply(ev);
                    let clamped = app.poc.opacity_slider.value().clamp(0.0, 1.0);
                    app.poc.clickjack.opacity = clamped;
                    app.poc.opacity_text = format!("{clamped:.2}");
                    app.poc.set_edit(None);
                })
                .build(cx)
                .w(0.0)
                .grow(1.0),
        )
        .child(
            ui::field(cx, "poc-cj-opacity-input", "Opacity", &p.opacity_text)
                .on_change(|app: &mut App, _, val: String| {
                    if let Ok(parsed) = val.trim().parse::<f64>()
                        && parsed.is_finite()
                    {
                        let clamped = parsed.clamp(0.0, 1.0);
                        app.poc.clickjack.opacity = clamped;
                        app.poc.opacity_slider.set(clamped);
                        app.poc.set_edit(None);
                    }
                    app.poc.opacity_text = val;
                })
                .build(cx)
                .w(PX_W)
                .shrink(0.0),
        );

    let options = vec![
        ui::form::row(
            cx,
            "poc-cj-opacity-row",
            size,
            "Overlay opacity",
            "0 hides the framed page; 1 shows it fully.",
            sized(size, opacity),
        ),
        px_row(
            cx,
            "poc-cj-width",
            "Frame width",
            "Pixels, up to 4000.",
            &p.width_text,
            |s, v, n| {
                s.width_text = v;
                if let Some(n) = n {
                    s.clickjack.width = n;
                }
            },
        ),
        px_row(
            cx,
            "poc-cj-height",
            "Frame height",
            "Pixels, up to 4000.",
            &p.height_text,
            |s, v, n| {
                s.height_text = v;
                if let Some(n) = n {
                    s.clickjack.height = n;
                }
            },
        ),
        px_row(
            cx,
            "poc-cj-x",
            "Decoy left",
            "Distance from the page's left edge.",
            &p.decoy_x_text,
            |s, v, n| {
                s.decoy_x_text = v;
                if let Some(n) = n {
                    s.clickjack.decoy_x = n;
                }
            },
        ),
        px_row(
            cx,
            "poc-cj-y",
            "Decoy top",
            "Distance from the page's top edge.",
            &p.decoy_y_text,
            |s, v, n| {
                s.decoy_y_text = v;
                if let Some(n) = n {
                    s.clickjack.decoy_y = n;
                }
            },
        ),
        ui::form::row(
            cx,
            "poc-cj-decoy-field",
            size,
            "Decoy label",
            "The words on the button the victim thinks they press.",
            sized(
                size,
                ui::field(cx, "poc-cj-decoy", "Decoy button label", &cj.decoy_text)
                    .placeholder("Click here")
                    .on_change(|app: &mut App, _, val| {
                        app.poc.clickjack.decoy_text = val;
                        app.poc.set_edit(None);
                    })
                    .build(cx),
            ),
        ),
        ui::form::row(
            cx,
            "poc-cj-title-field",
            size,
            "Page title",
            "",
            sized(
                size,
                ui::field(cx, "poc-cj-title", "Page title", &cj.page_title)
                    .placeholder("Clickjacking PoC")
                    .on_change(|app: &mut App, _, val| {
                        app.poc.clickjack.page_title = val;
                        app.poc.set_edit(None);
                    })
                    .build(cx),
            ),
        ),
    ];

    vec![
        ui::form::section(cx, "poc-cj-source", "Target", None, source),
        ui::form::section(cx, "poc-cj-options", "Options", None, options),
        output_group(app, cx, "poc-cj-output", size),
    ]
}

/// The generated page as code: editable, with Copy and Save in the strip.
fn code_part(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let p = &app.poc;
    let html = p.effective_html();
    let has_html = !html.trim().is_empty();

    let mut actions = Vec::new();
    if p.edit().is_some() {
        actions.push(role::label(t, "Edited by hand").color(t.colors.text_muted));
    } else if has_html {
        actions.push(role::data(t, format_size(html.len())).color(t.colors.text_muted));
    }
    let copied = html.clone();
    actions.push(
        ui::icon_button(cx, "poc-copy", "Copy HTML", Builtin::Copy)
            .disabled(!has_html)
            .on_press(move |app: &mut App, act| {
                act.copy(copied.clone());
                app.toast(Tone::Success, "Copied the PoC HTML.");
            })
            .build(cx),
    );
    actions.push(
        ui::icon_button(
            cx,
            "poc-save",
            "Save HTML to the workspace's pocs folder",
            Builtin::Save,
        )
        .disabled(!has_html || p.saving)
        .on_press(|app: &mut App, _| save_html(app))
        .build(cx),
    );
    let part = ui::part("poc-code").title("Generated PoC").actions(actions);
    if !has_html && p.edit().is_none() {
        let msg = match p.tab {
            PocTab::Csrf => {
                "Paste a request, fill in the fields, or pick one from History. The page appears here."
            }
            PocTab::Clickjack => {
                "Enter a target URL or pick an exchange from History. The page appears here."
            }
        };
        return part
            .body([ui::empty_state(
                cx,
                "poc-code-empty",
                "No page yet",
                Some(msg),
                None,
            )])
            .build(t);
    }
    let editor = CodeEditor::new("poc-html-editor", "Generated PoC HTML", html)
        .language("html")
        .on_change(|app: &mut App, _, next| {
            app.poc.set_edit(Some(next));
        });
    part.well(ui::code_editor(cx, "poc-html-editor", editor))
        .build(t)
}

/// What the page does, in words and figures read from the options, and what is wrong with them.
fn preview_part(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let p = &app.poc;
    let part = ui::part("poc-preview").title("Preview");

    let fact = |key: &str, name: &str, value: String| {
        row()
            .key(key)
            .w_full()
            .h(tk.row_h)
            .gap(tk.gap)
            .align(Align::Center)
            .child(
                role::label(t, name)
                    .color(t.colors.text_muted)
                    .w(FACT_W)
                    .shrink(0.0),
            )
            .child(
                role::data(t, value.clone())
                    .w(0.0)
                    .grow(1.0)
                    .min_w(0.0)
                    .tooltip(value),
            )
    };
    let notice = |banner: Banner<App>| col().w_full().pad_xy(0.0, tk.block).child(banner.build(cx));
    let mut rows: Vec<El<App>> = Vec::new();
    match p.tab {
        PocTab::Csrf => match p.csrf_parts() {
            None => {}
            Some(Err(err)) => {
                rows.push(notice(Banner::new("poc-csrf-error", Tone::Danger, err)));
            }
            Some(Ok((req, poc))) => {
                rows.push(fact("poc-preview-method", "Method", req.method.clone()));
                rows.push(fact("poc-preview-target", "Sent to", req.url.clone()));
                rows.push(fact(
                    "poc-preview-technique",
                    "Technique",
                    TECHNIQUE_LABELS[poc.technique.index()].to_string(),
                ));
                let sends = match (p.csrf_opts.auto_submit, p.csrf_opts.include_submit_button) {
                    (true, true) => "When it opens, or by its button",
                    (true, false) => "When it opens",
                    (false, true) => "By its button",
                    (false, false) => "Never: turn on a submit button or Submit on load",
                };
                rows.push(fact(
                    "poc-preview-sends",
                    "Sends the request",
                    sends.to_string(),
                ));
                rows.push(fact(
                    "poc-preview-size",
                    "Page size",
                    format_size(p.effective_html().len()),
                ));
                for (idx, note) in poc.notes.iter().enumerate() {
                    rows.push(notice(Banner::new(
                        format!("poc-csrf-note-{idx}"),
                        Tone::Warning,
                        note.as_str(),
                    )));
                }
            }
        },
        PocTab::Clickjack => {
            let cj = &p.clickjack;
            if !cj.target_url.trim().is_empty() {
                rows.push(fact(
                    "poc-preview-framed",
                    "Framed page",
                    cj.target_url.clone(),
                ));
                rows.push(fact(
                    "poc-preview-frame",
                    "Frame",
                    format!("{} by {} px", cj.width, cj.height),
                ));
                rows.push(fact(
                    "poc-preview-decoy",
                    "Decoy button",
                    format!("\"{}\" at {}, {} px", cj.decoy_text, cj.decoy_x, cj.decoy_y),
                ));
                rows.push(fact(
                    "poc-preview-opacity",
                    "Framed page shows at",
                    format!("{:.0}%", cj.opacity * 100.0),
                ));
            }
            if let Some(verdict) = &p.verdict {
                let (label, color) = match verdict.kind {
                    FramingKind::Blocked => ("Framing blocked", t.colors.success),
                    FramingKind::Partial => ("Framing partly blocked", t.colors.warning),
                    FramingKind::Unprotected => ("Framing allowed", t.colors.danger),
                };
                rows.insert(
                    0,
                    col()
                        .key("poc-cj-verdict")
                        .w_full()
                        .pad_xy(0.0, tk.block)
                        .gap(space::XXS)
                        .child(role::body_strong(t, label).color(color))
                        .child(
                            role::body(
                                t,
                                format!(
                                    "{}. Open the PoC to see what the browser does.",
                                    verdict.reason
                                ),
                            )
                            .color(t.colors.text_muted),
                        ),
                );
            }
        }
    }
    if rows.is_empty() {
        let msg = match p.tab {
            PocTab::Csrf => "Enter a request. What the page does is described here.",
            PocTab::Clickjack => "Enter a target URL. What the page frames is described here.",
        };
        return part
            .body([ui::empty_state(
                cx,
                "poc-preview-empty",
                "Nothing to preview",
                Some(msg),
                None,
            )])
            .build(t);
    }
    part.body([col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "poc-preview-scroll", ui::Surface::Island)
        .pad_xy(tk.inset, tk.block)
        .child(ui::form::rows(cx, "poc-preview-rows", rows))])
        .build(t)
}

/// The width of a fact's name in the preview.
const FACT_W: f32 = 168.0;

/// A byte count as the preview's header says it.
fn format_size(bytes: usize) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    #[test]
    fn csrf_form_urlencoded_and_html_escaping() {
        let req = request_from_raw(
            "POST /account/email HTTP/1.1\n\
             Host: app.example.test\n\
             Content-Type: application/x-www-form-urlencoded\n\n\
             email=a%40b.test&note=%3Cscript%3Ealert(%22x%22)%3C%2Fscript%3E",
        )
        .unwrap();
        let opts = CsrfOptions {
            technique: CsrfTechnique::Auto,
            auto_submit: true,
            include_submit_button: true,
            page_title: "Test <\"PoC\"> & '1'".to_string(),
        };
        let poc = build_csrf_poc(&req, &opts).unwrap();
        assert_eq!(poc.technique, CsrfTechnique::FormUrlencoded);
        assert!(
            poc.html
                .contains("<title>Test &lt;&quot;PoC&quot;&gt; &amp; &#39;1&#39;</title>")
        );
        assert!(
            poc.html
                .contains("action=\"https://app.example.test/account/email\"")
        );
        assert!(poc.html.contains("name=\"email\" value=\"a@b.test\""));
        assert!(
            poc.html
                .contains("value=\"&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;\"")
        );
        assert!(
            poc.html
                .contains("HTMLFormElement.prototype.submit.call(document.forms[0]);")
        );
        assert!(poc.html.contains("type=\"submit\""));
    }

    #[test]
    fn auto_submit_survives_a_field_named_submit() {
        let req = request_from_raw(
            "POST /x HTTP/1.1\nHost: a.example\n\
             Content-Type: application/x-www-form-urlencoded\n\nsubmit=1&email=x",
        )
        .unwrap();
        let opts = CsrfOptions {
            technique: CsrfTechnique::Auto,
            auto_submit: true,
            include_submit_button: false,
            page_title: "PoC".to_string(),
        };
        let html = build_csrf_poc(&req, &opts).unwrap().html;
        assert!(html.contains("name=\"submit\" value=\"1\""));
        // `document.forms[0].submit` is that input here, not the form's method.
        assert!(!html.contains("document.forms[0].submit()"));
        assert!(html.contains("HTMLFormElement.prototype.submit.call(document.forms[0]);"));
    }

    #[test]
    fn a_get_form_keeps_its_query_whatever_encoding_was_chosen() {
        let req = CsrfRequest {
            method: "GET".to_string(),
            url: "https://a.example/delete?id=7&confirm=yes".to_string(),
            headers: Vec::new(),
            body: String::new(),
        };
        for technique in [CsrfTechnique::FormTextPlain, CsrfTechnique::FormMultipart] {
            let opts = CsrfOptions {
                technique,
                auto_submit: true,
                include_submit_button: false,
                page_title: "PoC".to_string(),
            };
            let poc = build_csrf_poc(&req, &opts).unwrap();
            assert_eq!(poc.technique, CsrfTechnique::FormUrlencoded);
            assert!(poc.html.contains("action=\"https://a.example/delete\""));
            assert!(poc.html.contains("name=\"id\" value=\"7\""));
            assert!(poc.html.contains("name=\"confirm\" value=\"yes\""));
            assert!(!poc.html.contains("enctype"));
            assert!(poc.notes.iter().any(|n| n.contains("GET form")));
        }
    }

    #[test]
    fn a_page_with_no_trigger_says_so() {
        let req = request_from_raw("POST /x HTTP/1.1\nHost: a.example\n\na=1").unwrap();
        let mut opts = CsrfOptions {
            technique: CsrfTechnique::Auto,
            auto_submit: false,
            include_submit_button: false,
            page_title: "PoC".to_string(),
        };
        let silent = |o: &CsrfOptions| {
            build_csrf_poc(&req, o)
                .unwrap()
                .notes
                .iter()
                .any(|n| n.contains("nothing that sends"))
        };
        assert!(silent(&opts));
        opts.include_submit_button = true;
        assert!(!silent(&opts));
    }

    #[test]
    fn bracketed_ipv6_loopback_is_plain_http() {
        assert_eq!(guess_scheme("[::1]:3000"), "http");
        assert_eq!(guess_scheme("[::1]"), "http");
        assert_eq!(guess_scheme("[2001:db8::1]:8443"), "https");
        assert_eq!(guess_scheme("127.0.0.1:8080"), "http");
        assert_eq!(guess_scheme("app.example.test"), "https");
    }

    #[test]
    fn multipart_name_is_not_read_from_filename() {
        let body = "--B\r\n\
                    Content-Disposition: form-data; filename=\"a.txt\"; name=\"upload\"\r\n\r\n\
                    hello\r\n\
                    --B--\r\n";
        let fields = parse_multipart_fields(body, "multipart/form-data; boundary=B");
        assert_eq!(fields, vec![("upload".to_string(), "hello".to_string())]);
    }

    #[test]
    fn hand_edits_stay_with_their_tab() {
        let mut state = State::default();
        state.set_edit(Some("<p>csrf edit</p>".to_string()));
        state.tab = PocTab::Clickjack;
        assert_eq!(state.edit(), None);
        state.tab = PocTab::Csrf;
        assert_eq!(state.effective_html(), "<p>csrf edit</p>");
    }

    #[test]
    fn csrf_text_plain_and_multipart_forms() {
        let json_req = CsrfRequest {
            method: "POST".to_string(),
            url: "https://api.example.test/transfer".to_string(),
            headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            body: r#"{"to":"mallory","amount":100}"#.to_string(),
        };
        let opts = CsrfOptions {
            technique: CsrfTechnique::Auto,
            auto_submit: false,
            include_submit_button: false,
            page_title: "JSON CSRF".to_string(),
        };
        let poc = build_csrf_poc(&json_req, &opts).unwrap();
        assert_eq!(poc.technique, CsrfTechnique::FormTextPlain);
        assert!(poc.html.contains("enctype=\"text/plain\""));
        assert!(!poc.html.contains("type=\"submit\""));
        assert!(poc.notes.iter().any(|n| n.contains("trailing \"=\"")));
        assert!(poc.notes.iter().any(|n| n.contains("application/json")));

        let mp_req = CsrfRequest {
            method: "POST".to_string(),
            url: "https://app.example.test/upload".to_string(),
            headers: vec![(
                "Content-Type".to_string(),
                "multipart/form-data; boundary=----B1".to_string(),
            )],
            body: "------B1\r\nContent-Disposition: form-data; name=\"role\"\r\n\r\nadmin\r\n------B1--\r\n".to_string(),
        };
        let mp_poc = build_csrf_poc(&mp_req, &CsrfOptions::default()).unwrap();
        assert_eq!(mp_poc.technique, CsrfTechnique::FormMultipart);
        assert!(mp_poc.html.contains("enctype=\"multipart/form-data\""));
        assert!(mp_poc.html.contains("name=\"role\" value=\"admin\""));
    }

    #[test]
    fn csrf_fetch_and_xhr_strip_forbidden_headers_and_escape_script_close() {
        let req = CsrfRequest {
            method: "PUT".to_string(),
            url: "https://api.example.test/profile".to_string(),
            headers: vec![
                ("Host".to_string(), "api.example.test".to_string()),
                ("Cookie".to_string(), "sid=secret".to_string()),
                ("Authorization".to_string(), "Bearer tok".to_string()),
                ("Content-Type".to_string(), "application/json".to_string()),
            ],
            body: r#"{"bio":"</script><img src=x>"}"#.to_string(),
        };

        // PUT with Form technique falls back to Fetch
        let fetch_poc = build_csrf_poc(
            &req,
            &CsrfOptions {
                technique: CsrfTechnique::FormUrlencoded,
                auto_submit: true,
                include_submit_button: true,
                page_title: "Fetch PoC".to_string(),
            },
        )
        .unwrap();
        assert_eq!(fetch_poc.technique, CsrfTechnique::Fetch);
        assert!(fetch_poc.html.contains("credentials: \"include\""));
        assert!(!fetch_poc.html.contains("sid=secret"));
        assert!(!fetch_poc.html.contains("</script><img"));
        assert!(fetch_poc.html.contains("\\u003c/script>"));
        assert!(fetch_poc.html.contains("send();"));
        assert!(fetch_poc.notes.iter().any(|n| n.contains("Authorization")));
        assert!(fetch_poc.notes.iter().any(|n| n.contains("CORS preflight")));

        let xhr_poc = build_csrf_poc(
            &req,
            &CsrfOptions {
                technique: CsrfTechnique::Xhr,
                auto_submit: false,
                include_submit_button: true,
                page_title: "XHR PoC".to_string(),
            },
        )
        .unwrap();
        assert_eq!(xhr_poc.technique, CsrfTechnique::Xhr);
        assert!(xhr_poc.html.contains("new XMLHttpRequest()"));
        assert!(xhr_poc.html.contains("xhr.withCredentials = true;"));
        assert!(
            xhr_poc
                .html
                .contains("xhr.setRequestHeader(\"Content-Type\", \"application/json\");")
        );
        assert!(!xhr_poc.html.contains("sid=secret"));
        assert!(!xhr_poc.html.contains("</script><img"));
    }

    #[test]
    fn clickjacking_html_generation_and_framing_verdicts() {
        let html = build_clickjack_poc(&ClickjackOptions {
            target_url: "https://bank.example/transfer?a=1&b=\"2\"".to_string(),
            width: 800,
            height: 600,
            opacity: 1.5, // clamped to 1.00
            decoy_x: 120,
            decoy_y: 240,
            decoy_text: "Win <Prize>!".to_string(),
            page_title: "Click & Win".to_string(),
        });
        assert!(html.contains("<title>Click &amp; Win</title>"));
        assert!(html.contains("width: 800px; height: 600px; opacity: 1.00;"));
        assert!(html.contains("top: 240px; left: 120px;"));
        assert!(html.contains("<button id=\"decoy\">Win &lt;Prize&gt;!</button>"));
        assert!(html.contains("src=\"https://bank.example/transfer?a=1&amp;b=&quot;2&quot;\""));

        let mut h_blocked = HeaderList::new();
        h_blocked.push("X-Frame-Options", "DENY");
        assert_eq!(framing_verdict(&h_blocked).kind, FramingKind::Blocked);

        let mut h_csp = HeaderList::new();
        h_csp.push(
            "Content-Security-Policy",
            "default-src 'self'; frame-ancestors https://trusted.example",
        );
        assert_eq!(framing_verdict(&h_csp).kind, FramingKind::Partial);

        let h_none = HeaderList::new();
        assert_eq!(framing_verdict(&h_none).kind, FramingKind::Unprotected);
    }

    #[tokio::test]
    async fn loopback_poc_server_serves_pages_enforces_limits_and_returns_404() {
        let server = PocServer::new();
        let handle = tokio::runtime::Handle::current();

        // Rejects oversized (> 1 MiB) pages.
        let huge = "a".repeat(MAX_PAGE_BYTES + 1);
        assert!(server.host_page(&handle, huge).is_err());

        let (addr, url) = server
            .host_page(&handle, "<h1>Hello PoC</h1>".to_string())
            .unwrap();
        assert_eq!(url, format!("http://{POC_HOST}:{}/poc/1.html", addr.port()));

        async fn fetch(addr: SocketAddr, path: &str) -> String {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            let req = format!(
                "GET {path} HTTP/1.1\r\nHost: {POC_HOST}:{}\r\nConnection: close\r\n\r\n",
                addr.port()
            );
            stream.write_all(req.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            stream.read_to_end(&mut resp).await.unwrap();
            String::from_utf8(resp).unwrap()
        }

        let ok = fetch(addr, "/poc/1.html").await;
        assert!(ok.starts_with("HTTP/1.1 200 OK\r\n"), "{ok}");
        assert!(ok.contains("Content-Type: text/html; charset=utf-8\r\n"));
        assert!(ok.contains("Cache-Control: no-store\r\n"));
        assert!(ok.ends_with("\r\n\r\n<h1>Hello PoC</h1>"));

        let missing = fetch(addr, "/poc/999.html").await;
        assert!(
            missing.starts_with("HTTP/1.1 404 Not Found\r\n"),
            "{missing}"
        );

        let traversal = fetch(addr, "/etc/passwd").await;
        assert!(
            traversal.starts_with("HTTP/1.1 404 Not Found\r\n"),
            "{traversal}"
        );

        // Register 32 more pages so page #1 is evicted by MAX_PAGES=32 bound.
        for i in 0..MAX_PAGES {
            server
                .host_page(&handle, format!("<p>page {i}</p>"))
                .unwrap();
        }
        let evicted = fetch(addr, "/poc/1.html").await;
        assert!(
            evicted.starts_with("HTTP/1.1 404 Not Found\r\n"),
            "{evicted}"
        );
        let latest = fetch(addr, "/poc/33.html").await;
        assert!(latest.starts_with("HTTP/1.1 200 OK\r\n"), "{latest}");
    }

    #[test]
    fn a_received_message_fills_both_tabs_and_judges_framing() {
        let mut s = State {
            edited_html: [Some("old".into()), Some("old".into())],
            ..State::default()
        };
        let msg = Message {
            method: "PUT".into(),
            url: "https://shop.test/profile".into(),
            host: "shop.test".into(),
            request: "PUT /profile HTTP/1.1\nHost: shop.test\nContent-Type: application/x-www-form-urlencoded\n\nname=x".into(),
            request_body: None,
            response: Some("HTTP/1.1 200 OK\nX-Frame-Options: DENY\n\nok".into()),
            record: None,
            source: "Repeater".into(),
        };
        s.take_message(&msg);
        assert_eq!(s.edited_html, [None, None]);
        assert_eq!(s.target_url, "https://shop.test/profile");
        assert_eq!(METHODS[s.method_idx], "PUT");
        assert!(
            s.headers_text
                .contains("Content-Type: application/x-www-form-urlencoded")
        );
        assert_eq!(s.body_text, "name=x");
        assert_eq!(s.clickjack.target_url, "https://shop.test/profile");
        assert_eq!(
            s.verdict.as_ref().map(|v| v.kind),
            Some(FramingKind::Blocked)
        );

        s.take_message(&Message {
            response: None,
            ..msg
        });
        assert!(s.verdict.is_none(), "no response, no verdict");
    }

    #[test]
    fn save_writes_each_tab_under_pocs() {
        assert_eq!(save_path(PocTab::Csrf, 7), "pocs/csrf-7.html");
        assert_eq!(save_path(PocTab::Clickjack, 7), "pocs/clickjacking-7.html");
    }
}
