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
use weft::kit::{CodeEditor, Slider, SliderModel, Tone};
use weft::{Act, Align, Builtin, Cx, El, col, row};

use crate::App;
use crate::host::{Detail, Host};
use crate::http_text::{parse_request, parse_response};
use crate::panes::Pane;
use crate::panes::message::Message;
use ui::form::Width;
use ui::{self, FadeScroll, Size, Tokens, space, text as role};

/// PoC pages are served under this hostname, never `127.0.0.1`: browsers ignore ports when
/// deciding same-site, so `127.0.0.1` would count as same-site with loopback targets.
pub const POC_HOST: &str = "penta-poc.localhost";

const MAX_PAGES: usize = 32;
const MAX_PAGE_BYTES: usize = 1024 * 1024;
const MAX_RECENT_TRAFFIC: usize = 40;

const METHODS: [&str; 6] = ["POST", "GET", "PUT", "PATCH", "DELETE", "OPTIONS"];

/// The techniques as the window names them, in [`CsrfTechnique::index`] order.
fn technique_labels<'c>(cx: &'c Cx) -> [&'c str; 6] {
    [
        cx.text("poc.technique.auto"),
        "Form (urlencoded)",
        "Form (text/plain)",
        "Form (multipart)",
        "Fetch (include)",
        "XHR (credentials)",
    ]
}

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
            opacity_text: percent(cj.opacity),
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
        // A compressed body is no text: the request shows it unpacked.
        self.body_text = match msg.request_body.as_deref().map(std::str::from_utf8) {
            Some(Ok(text)) => text.to_string(),
            _ => parsed.map(|r| r.body).unwrap_or_default(),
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
            return Err(crate::i18n::text("poc.error.empty_page"));
        }
        if html.len() > MAX_PAGE_BYTES {
            return Err(crate::i18n::text("poc.error.too_large"));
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
            return Err(crate::i18n::format(
                "poc.error.header_line",
                &[("line", &(idx + 1))],
            ));
        };
        let name = name.trim();
        if name.is_empty() || name.contains(char::is_whitespace) {
            return Err(crate::i18n::format(
                "poc.error.header_name",
                &[("line", &(idx + 1)), ("name", &name)],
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
        .ok_or_else(|| crate::i18n::text("poc.error.url_start"))?;
    if !matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https") {
        return Err(crate::i18n::text("poc.error.url_scheme"));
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
        return Err(crate::i18n::text("poc.error.url_host"));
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
        let host =
            header_ci(&headers, "host").ok_or_else(|| crate::i18n::text("poc.error.no_host"))?;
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
        return Err(crate::i18n::text("poc.error.method"));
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
        notes.push(crate::i18n::format(
            "poc.note.no_form_method",
            &[("method", &method)],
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
        notes.push(crate::i18n::text("poc.note.get_form"));
        technique = CsrfTechnique::FormUrlencoded;
    }

    if !options.auto_submit && !options.include_submit_button {
        notes.push(crate::i18n::text("poc.note.nothing_sends"));
    }

    if header_ci(&request.headers, "authorization").is_some() {
        notes.push(crate::i18n::text("poc.note.authorization"));
    }

    match technique {
        CsrfTechnique::Fetch => {
            let headers = filter_script_headers(&request.headers);
            if !simple_type || !formable {
                notes.push(crate::i18n::text("poc.note.preflight"));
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
                notes.push(crate::i18n::text("poc.note.xhr_preflight"));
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
                    notes.push(crate::i18n::text("poc.note.trailing"));
                    (request.body.as_str(), "")
                }
            };
            if !content_type.is_empty() && !is_text_plain {
                notes.push(crate::i18n::format(
                    "poc.note.text_plain",
                    &[("type", &content_type)],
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
        concat!(
            "    <style>\n",
            "      body {{ margin: 0; font-family: sans-serif; }}\n",
            "      #target {{ position: absolute; top: 0; left: 0; width: {}px; height: {}px; ",
            "opacity: {:.2}; z-index: 2; border: 0; }}\n",
            "      #decoy {{ position: absolute; top: {}px; left: {}px; z-index: 1; ",
            "padding: 12px 20px; }}\n",
            "    </style>\n",
            "    <button id=\"decoy\">{}</button>\n",
            "    <iframe id=\"target\" src=\"{}\"></iframe>",
        ),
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
                reason: crate::i18n::format("poc.verdict.allows", &[("value", &trimmed)]),
            };
        }
        return FramingVerdict {
            kind: FramingKind::Partial,
            reason: crate::i18n::format("poc.verdict.limits", &[("value", &trimmed)]),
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
            reason: crate::i18n::format("poc.verdict.xfo_unknown", &[("value", &xfo)]),
        };
    }
    FramingVerdict {
        kind: FramingKind::Unprotected,
        reason: crate::i18n::text("poc.verdict.none"),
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
                app.format("poc.load_failed", &[("id", &id), ("error", &err)]),
            ),
        }
    });
}

fn apply_traffic_detail(app: &mut App, act: &mut Act, detail: Detail) {
    receive(app, act, &Message::from_detail(&detail, "Proxy"));
}

fn open_in_testing_browser(app: &mut App) {
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, app.text("poc.no_workspace"));
        return;
    };
    let html = app.poc.effective_html();
    if html.trim().is_empty() {
        app.toast(Tone::Warning, app.text("poc.nothing_to_open"));
        return;
    }
    if app.poc.launching {
        return;
    }
    app.poc.launching = true;
    app.launch_browser(host.open_poc_in_testing_browser(html), |app, result| {
        app.poc.launching = false;
        match result {
            Ok(url) => app.toast(Tone::Success, app.format("poc.opened", &[("url", &url)])),
            Err(err) => app.toast(Tone::Danger, err),
        }
    });
}

/// A message another tool sent here (`message::send`, and Load from History): its request
/// fills both tabs, and its response's framing headers give the clickjacking verdict.
pub fn receive(app: &mut App, act: &mut Act, msg: &Message) {
    app.poc.take_message(msg);
    app.open_pane(act, Pane::Poc);
    let words = match msg.record {
        Some(id) => app.format("poc.loaded_exchange", &[("id", &id)]),
        None => app.format("poc.loaded_request", &[("source", &msg.source)]),
    };
    app.toast(Tone::Neutral, words);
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
        app.toast(Tone::Danger, app.text("poc.no_workspace"));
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
                Ok(()) => app.toast(Tone::Success, app.format("poc.saved", &[("path", &rel)])),
                Err(err) => app.toast(
                    Tone::Danger,
                    app.format("poc.save_failed", &[("path", &rel), ("error", &err)]),
                ),
            }
        },
    );
}

fn opener(which: Open) -> impl Fn(&mut App, bool) + 'static {
    move |s: &mut App, open: bool| s.poc.open = open.then_some(which)
}

// ---- View ----------------------------------------------------------------------------------

/// The island header's tools: what to do with the generated page.
pub fn header_tools(app: &App, cx: &Cx) -> ui::HeaderTools<App> {
    let p = &app.poc;
    let html = p.effective_html();
    let has_html = !html.trim().is_empty();
    let tools = ui::header_tools("poc-toolbar");
    if !has_html && p.edit().is_none() {
        return tools;
    }
    tools
        .tool(
            "poc-regenerate",
            cx.text("poc.regenerate"),
            Builtin::Refresh,
            p.edit().is_none(),
            |app: &mut App, _| app.poc.set_edit(None),
        )
        .tool(
            "poc-copy",
            cx.text("poc.copy_html"),
            Builtin::Copy,
            !has_html,
            |app: &mut App, act| {
                act.copy(app.poc.effective_html());
                app.toast(Tone::Success, app.text("poc.copied"));
            },
        )
        .tool(
            "poc-save",
            cx.text("poc.save_html"),
            Builtin::Save,
            !has_html || p.saving,
            |app: &mut App, _| save_html(app),
        )
        .primary(
            "poc-open-browser",
            if p.launching {
                cx.text("poc.opening")
            } else {
                cx.text("poc.open_browser")
            },
            Some(Builtin::ExternalLink),
            !has_html || p.launching,
            |app: &mut App, _| open_in_testing_browser(app),
        )
}

/// The options part's share of the pane until the divider is moved, and the least it keeps
/// beside the page; a narrower pane scrolls everything in one column.
const CONFIG_W: f32 = 520.0;
const CONFIG_MIN_W: f32 = 420.0;

/// The height of the code and of the preview where the pane scrolls as one column.
const STACKED_CODE_H: f32 = 360.0;
const STACKED_PREVIEW_H: f32 = 320.0;

/// What the request reads as: the request and its page, why it cannot be read, or nothing yet.
type Parts = Option<Result<(CsrfRequest, CsrfPoc), String>>;

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let p = &app.poc;
    let tk = Tokens::of(cx.theme());
    let (width, height) = app.body_box(cx, Pane::Poc);
    let parts: Parts = match p.tab {
        PocTab::Csrf => p.csrf_parts(),
        PocTab::Clickjack => None,
    };
    let error = match &parts {
        Some(Err(e)) => Some(e.as_str()),
        _ => None,
    };
    if Size::of(width) == Size::Compact {
        let body = col()
            .w_full()
            .h_full()
            .fade_scroll_y(cx, "poc-page-scroll", ui::Surface::Island)
            .child(config(app, cx, width, error))
            .child(
                col()
                    .w_full()
                    .h(STACKED_CODE_H)
                    .shrink(0.0)
                    .child(code_part(app, cx).w_full().grow(1.0).h(0.0)),
            )
            .child(
                col()
                    .w_full()
                    .h(STACKED_PREVIEW_H)
                    .shrink(0.0)
                    .child(preview_part(app, cx, &parts).w_full().grow(1.0).h(0.0)),
            );
        return col().key("poc-pane").w_full().h_full().child(body);
    }
    let main = ui::split(
        "poc-split",
        cx.text("poc.resize_options"),
        &p.split_main,
        (width, height),
    )
    .min(CONFIG_MIN_W, 340.0)
    .initial_px(CONFIG_W.min(width * 0.5));
    let layout = main.layout();
    let output = ui::split(
        "poc-output-split",
        cx.text("poc.resize_preview"),
        &p.split_output,
        layout.second,
    )
    .over(0.6);
    let page = output.build(
        cx,
        code_part(app, cx),
        preview_part(app, cx, &parts),
        |app| &mut app.poc.split_output,
    );
    let options = col()
        .w_full()
        .h_full()
        .fade_scroll_y(
            cx,
            match p.tab {
                PocTab::Csrf => "poc-csrf-scroll",
                PocTab::Clickjack => "poc-cj-scroll",
            },
            ui::Surface::Island,
        )
        .pad_edges(weft::Edges {
            bottom: tk.inset,
            ..weft::Edges::default()
        })
        .child(config(app, cx, layout.first.0, error));
    let options = ui::part("poc-options").body([options]).build(cx.theme());
    let body = main.build(cx, options, page, |app| &mut app.poc.split_main);
    col().key("poc-pane").w_full().h_full().child(body)
}

/// The groups of the chosen tab, laid out for a column `width` wide.
fn config(app: &App, cx: &Cx, width: f32, error: Option<&str>) -> El<App> {
    let tk = Tokens::of(cx.theme());
    let inner = (width - 2.0 * tk.inset - 2.0 * space::LG).max(0.0);
    let groups = match app.poc.tab {
        PocTab::Csrf => csrf_groups(app, cx, inner, error),
        PocTab::Clickjack => clickjack_groups(app, cx, inner),
    };
    col()
        .key("poc-config")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, space::LG)
        .child(ui::form::sections("poc-config-sections", groups))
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
        vec![cx.text("poc.loading").to_string()]
    } else if p.recent.is_empty() {
        vec![cx.text("poc.nothing_recorded").to_string()]
    } else {
        p.recent.iter().map(|r| r.label.clone()).collect()
    };
    ui::select(
        "poc-load-traffic",
        if p.loading_traffic {
            cx.text("poc.loading")
        } else {
            cx.text("poc.pick_exchange")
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
    .w_full()
    .min_w(0.0)
}

fn csrf_groups(app: &App, cx: &Cx, width: f32, error: Option<&str>) -> Vec<El<App>> {
    let p = &app.poc;
    let t = cx.theme();
    let field = |key: &str, label: &str, control: El<App>| ui::form::field(cx, key, label, control);

    let input_modes = ["Raw", cx.text("poc.input.fields")];
    let input_idx = usize::from(p.input_mode == CsrfInputMode::Structured);
    let input_seg = ui::segmented(
        "poc-csrf-input-mode",
        cx.text("poc.input.enter_as_long"),
        input_modes,
    )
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
    let at_field = |control: El<App>| {
        col()
            .w_full()
            .gap(space::XS)
            .child(control)
            .children(error.map(|e| ui::form::error(t, "poc-csrf-error", e)))
    };

    let mut source = vec![
        (
            Width::Medium,
            field(
                "poc-csrf-from-history",
                cx.text("poc.from_history"),
                history_select(app, cx),
            ),
        ),
        (
            Width::Medium,
            field(
                "poc-csrf-input-row",
                cx.text("poc.input.enter_as"),
                input_seg,
            ),
        ),
    ];
    match p.input_mode {
        CsrfInputMode::Raw => {
            let raw = ui::text_area("poc-csrf-raw", cx.text("poc.raw_request"), &p.raw_text)
                .placeholder(DEFAULT_RAW_REQUEST)
                .mono()
                .min_height(200.0)
                .on_change(|app: &mut App, _, val| {
                    app.poc.raw_text = val;
                    app.poc.set_edit(None);
                })
                .build(cx);
            source.push((
                Width::Full,
                field("poc-csrf-raw-field", "Request", at_field(raw)),
            ));
        }
        CsrfInputMode::Structured => {
            let method = ui::select("poc-csrf-method", "HTTP method")
                .options(METHODS)
                .selected(Some(p.method_idx))
                .open(p.open == Some(Open::Method))
                .on_open(opener(Open::Method))
                .on_choose(|app: &mut App, idx| {
                    app.poc.method_idx = idx;
                    app.poc.set_edit(None);
                    app.poc.open = None;
                })
                .build(cx);
            let url = ui::field(cx, "poc-csrf-url", cx.text("poc.target_url"), &p.target_url)
                .placeholder("https://app.example.test/account/email")
                .on_change(|app: &mut App, _, val| {
                    app.poc.target_url = val;
                    app.poc.set_edit(None);
                })
                .build(cx)
                .w_full();
            let headers = ui::text_area(
                "poc-csrf-headers",
                cx.text("poc.request_headers"),
                &p.headers_text,
            )
            .placeholder("Content-Type: application/x-www-form-urlencoded")
            .mono()
            .min_height(84.0)
            .on_change(|app: &mut App, _, val| {
                app.poc.headers_text = val;
                app.poc.set_edit(None);
            })
            .build(cx);
            let body = ui::text_area("poc-csrf-body", cx.text("poc.request_body"), &p.body_text)
                .placeholder("email=attacker@example.test")
                .mono()
                .min_height(84.0)
                .on_change(|app: &mut App, _, val| {
                    app.poc.body_text = val;
                    app.poc.set_edit(None);
                })
                .build(cx);
            source.extend([
                (
                    Width::Short,
                    field("poc-csrf-method-field", "Method", method),
                ),
                (
                    Width::Full,
                    field("poc-csrf-url-field", "URL", at_field(url)),
                ),
                (
                    Width::Full,
                    field(
                        "poc-csrf-headers-field",
                        cx.text("poc.headers_help"),
                        headers,
                    ),
                ),
                (Width::Full, field("poc-csrf-body-field", "Body", body)),
            ]);
        }
    }

    let switch = |key: &str, label: &str, on: bool, set: fn(&mut CsrfOptions, bool)| {
        ui::switch(key, label)
            .on(on)
            .on_change(move |app: &mut App, _, v| {
                set(&mut app.poc.csrf_opts, v);
                app.poc.set_edit(None);
            })
            .build(cx)
    };
    let technique = ui::select("poc-csrf-technique", cx.text("poc.csrf_technique"))
        .options(technique_labels(cx))
        .selected(Some(p.csrf_opts.technique.index()))
        .open(p.open == Some(Open::Technique))
        .on_open(opener(Open::Technique))
        .on_choose(|app: &mut App, idx| {
            app.poc.csrf_opts.technique = CsrfTechnique::from_index(idx);
            app.poc.set_edit(None);
            app.poc.open = None;
        })
        .build(cx);
    let title = ui::field(
        cx,
        "poc-csrf-title",
        cx.text("poc.page_title"),
        &p.csrf_opts.page_title,
    )
    .placeholder("CSRF PoC")
    .on_change(|app: &mut App, _, val| {
        app.poc.csrf_opts.page_title = val;
        app.poc.set_edit(None);
    })
    .build(cx)
    .w_full();
    let options = vec![
        (
            Width::Medium,
            field(
                "poc-csrf-technique-field",
                cx.text("poc.technique_label"),
                technique,
            ),
        ),
        (
            Width::Medium,
            field("poc-csrf-title-field", cx.text("poc.page_title"), title),
        ),
        (
            Width::Medium,
            switch(
                "poc-csrf-autosubmit",
                cx.text("poc.submit_on_load"),
                p.csrf_opts.auto_submit,
                |o, v| o.auto_submit = v,
            ),
        ),
        (
            Width::Medium,
            switch(
                "poc-csrf-submit-btn",
                cx.text("poc.submit_button"),
                p.csrf_opts.include_submit_button,
                |o, v| o.include_submit_button = v,
            ),
        ),
    ];

    vec![
        ui::form::group(
            cx,
            "poc-csrf-source",
            cx.text("poc.source_request"),
            Some(ui::info(
                cx,
                "poc-csrf-source-help",
                cx.text("poc.source_help"),
            )),
            [ui::form::grid(cx, width, source)],
        ),
        ui::form::group(
            cx,
            "poc-csrf-options",
            cx.text("poc.options"),
            Some(ui::info(
                cx,
                "poc-csrf-options-help",
                cx.text("poc.options_help"),
            )),
            [ui::form::grid(cx, width, options)],
        ),
    ]
}

/// A whole-pixel field of the clickjacking form, capped at 4000.
fn px_cell(
    cx: &Cx,
    key: &'static str,
    label: &str,
    value: &str,
    set: fn(&mut State, String, Option<u32>),
) -> (Width, El<App>) {
    let input = ui::field(cx, key, label, value)
        .on_change(move |app: &mut App, _, val: String| {
            let n = val.trim().parse::<u32>().ok().map(|n| n.min(4000));
            set(&mut app.poc, val, n);
            if n.is_some() {
                app.poc.set_edit(None);
            }
        })
        .build(cx)
        .w_full();
    (
        Width::Short,
        ui::form::field(cx, &format!("{key}-field"), label, input),
    )
}

/// The width of the opacity's figure field.
const PCT_W: f32 = 72.0;

fn clickjack_groups(app: &App, cx: &Cx, width: f32) -> Vec<El<App>> {
    let p = &app.poc;
    let cj = &p.clickjack;
    let field = |key: &str, label: &str, control: El<App>| ui::form::field(cx, key, label, control);
    let text = |key: &str,
                label: &str,
                value: &str,
                placeholder: &str,
                set: fn(&mut ClickjackOptions, String)| {
        ui::field(cx, key, label, value)
            .placeholder(placeholder)
            .on_change(move |app: &mut App, _, val| {
                set(&mut app.poc.clickjack, val);
                app.poc.set_edit(None);
            })
            .build(cx)
            .w_full()
    };

    let source = vec![
        (
            Width::Medium,
            field(
                "poc-cj-from-history",
                cx.text("poc.from_history"),
                history_select(app, cx),
            ),
        ),
        (
            Width::Full,
            field(
                "poc-cj-url-field",
                cx.text("poc.target_url"),
                text(
                    "poc-cj-url",
                    cx.text("poc.target_url"),
                    &cj.target_url,
                    "https://app.example.test/settings",
                    |o, v| o.target_url = v,
                ),
            ),
        ),
    ];

    let opacity = row()
        .w_full()
        .gap(space::SM)
        .align(Align::Center)
        .child(
            Slider::new("poc-cj-opacity-slider", cx.text("poc.overlay_opacity"))
                .range(0.0, 1.0)
                .step(0.05)
                .value(p.opacity_slider.value())
                .dragging(p.opacity_slider.is_dragging())
                .value_text(format!("{:.0}%", cj.opacity * 100.0))
                .on_event(|app: &mut App, _, ev| {
                    app.poc.opacity_slider.apply(ev);
                    let clamped = app.poc.opacity_slider.value().clamp(0.0, 1.0);
                    app.poc.clickjack.opacity = clamped;
                    app.poc.opacity_text = percent(clamped);
                    app.poc.set_edit(None);
                })
                .build(cx)
                .w(0.0)
                .grow(1.0),
        )
        .child(
            ui::field(
                cx,
                "poc-cj-opacity-input",
                cx.text("poc.opacity_percent"),
                &p.opacity_text,
            )
            .on_change(|app: &mut App, _, val: String| {
                if let Ok(parsed) = val.trim().trim_end_matches('%').parse::<f64>()
                    && parsed.is_finite()
                {
                    let clamped = (parsed / 100.0).clamp(0.0, 1.0);
                    app.poc.clickjack.opacity = clamped;
                    app.poc.opacity_slider.set(clamped);
                    app.poc.set_edit(None);
                }
                app.poc.opacity_text = val;
            })
            .build(cx)
            .w(PCT_W)
            .shrink(0.0),
        )
        .child(role::label(cx.theme(), "%"));

    let decoy = text(
        "poc-cj-decoy",
        cx.text("poc.decoy_button_label"),
        &cj.decoy_text,
        "Click here",
        |o, v| o.decoy_text = v,
    );
    let title = text(
        "poc-cj-title",
        cx.text("poc.page_title"),
        &cj.page_title,
        "Clickjacking PoC",
        |o, v| o.page_title = v,
    );
    let options = vec![
        (
            Width::Full,
            field(
                "poc-cj-opacity-row",
                cx.text("poc.overlay_opacity"),
                opacity,
            ),
        ),
        px_cell(
            cx,
            "poc-cj-width",
            cx.text("poc.frame_width"),
            &p.width_text,
            |s, v, n| {
                s.width_text = v;
                if let Some(n) = n {
                    s.clickjack.width = n;
                }
            },
        ),
        px_cell(
            cx,
            "poc-cj-height",
            cx.text("poc.frame_height"),
            &p.height_text,
            |s, v, n| {
                s.height_text = v;
                if let Some(n) = n {
                    s.clickjack.height = n;
                }
            },
        ),
        px_cell(
            cx,
            "poc-cj-x",
            cx.text("poc.decoy_left"),
            &p.decoy_x_text,
            |s, v, n| {
                s.decoy_x_text = v;
                if let Some(n) = n {
                    s.clickjack.decoy_x = n;
                }
            },
        ),
        px_cell(
            cx,
            "poc-cj-y",
            cx.text("poc.decoy_top"),
            &p.decoy_y_text,
            |s, v, n| {
                s.decoy_y_text = v;
                if let Some(n) = n {
                    s.clickjack.decoy_y = n;
                }
            },
        ),
        (
            Width::Medium,
            field("poc-cj-decoy-field", cx.text("poc.decoy_label"), decoy),
        ),
        (
            Width::Medium,
            field("poc-cj-title-field", cx.text("poc.page_title"), title),
        ),
    ];

    vec![
        ui::form::group(
            cx,
            "poc-cj-source",
            cx.text("poc.target"),
            Some(ui::info(
                cx,
                "poc-cj-source-help",
                cx.text("poc.target_help"),
            )),
            [ui::form::grid(cx, width, source)],
        ),
        ui::form::group(
            cx,
            "poc-cj-options",
            cx.text("poc.options"),
            Some(ui::info(cx, "poc-cj-options-help", cx.text("poc.cj_help"))),
            [ui::form::grid(cx, width, options)],
        ),
    ]
}

/// An opacity from 0 to 1 as whole percent.
fn percent(opacity: f64) -> String {
    format!("{:.0}", opacity * 100.0)
}

/// The generated page as code, editable.
fn code_part(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let p = &app.poc;
    let html = p.effective_html();
    let has_html = !html.trim().is_empty();

    let actions = p
        .edit()
        .is_some()
        .then(|| role::label(t, cx.text("poc.edited")).color(t.colors.text_muted));
    let part = ui::part("poc-code")
        .title(cx.text("poc.generated"))
        .actions(actions);
    if !has_html && p.edit().is_none() {
        let msg = match p.tab {
            PocTab::Csrf => cx.text("poc.empty_csrf"),
            PocTab::Clickjack => cx.text("poc.empty_cj"),
        };
        return part
            .body([ui::empty_state(
                cx,
                "poc-code-empty",
                cx.text("poc.no_page"),
                Some(msg),
                None,
            )])
            .build(t);
    }
    let editor = CodeEditor::new("poc-html-editor", cx.text("poc.generated_html"), html)
        .language("html")
        .on_change(|app: &mut App, _, next| {
            app.poc.set_edit(Some(next));
        });
    part.well(ui::code_editor(cx, "poc-html-editor", editor))
        .build(t)
}

/// What the page does, in words and figures read from the options, and what is wrong with them.
fn preview_part(app: &App, cx: &Cx, parts: &Parts) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let p = &app.poc;
    let part = ui::part("poc-preview").title(cx.text("poc.preview"));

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
    let mut rows: Vec<El<App>> = Vec::new();
    match p.tab {
        PocTab::Csrf => {
            if let Some(Ok((req, poc))) = parts {
                // What may stop the page working comes before what it does.
                for (idx, note) in poc.notes.iter().enumerate() {
                    rows.push(
                        col()
                            .key(format!("poc-csrf-note-{idx}"))
                            .w_full()
                            .pad_xy(0.0, space::XS)
                            .child(role::body(t, note.as_str()).color(t.colors.warning)),
                    );
                }
                rows.push(fact("poc-preview-method", "Method", req.method.clone()));
                rows.push(fact(
                    "poc-preview-target",
                    cx.text("poc.sent_to"),
                    req.url.clone(),
                ));
                rows.push(fact(
                    "poc-preview-technique",
                    cx.text("poc.technique_label"),
                    technique_labels(cx)[poc.technique.index()].to_string(),
                ));
                let sends = match (p.csrf_opts.auto_submit, p.csrf_opts.include_submit_button) {
                    (true, true) => cx.text("poc.sends.both"),
                    (true, false) => cx.text("poc.sends.open"),
                    (false, true) => cx.text("poc.sends.button"),
                    (false, false) => cx.text("poc.sends.never"),
                };
                rows.push(fact(
                    "poc-preview-sends",
                    cx.text("poc.sends_label"),
                    sends.to_string(),
                ));
                rows.push(fact(
                    "poc-preview-size",
                    cx.text("poc.page_size"),
                    format_size(p.effective_html().len()),
                ));
            }
        }
        PocTab::Clickjack => {
            let cj = &p.clickjack;
            if !cj.target_url.trim().is_empty() {
                rows.push(fact(
                    "poc-preview-framed",
                    cx.text("poc.framed"),
                    cj.target_url.clone(),
                ));
                rows.push(fact(
                    "poc-preview-frame",
                    cx.text("poc.frame"),
                    cx.format(
                        "poc.frame_size",
                        &[("width", &cj.width), ("height", &cj.height)],
                    ),
                ));
                rows.push(fact(
                    "poc-preview-decoy",
                    cx.text("poc.decoy_button"),
                    cx.format(
                        "poc.decoy_at",
                        &[
                            ("text", &cj.decoy_text),
                            ("x", &cj.decoy_x),
                            ("y", &cj.decoy_y),
                        ],
                    ),
                ));
                rows.push(fact(
                    "poc-preview-opacity",
                    cx.text("poc.framed_opacity"),
                    format!("{:.0}%", cj.opacity * 100.0),
                ));
            }
            if let Some(verdict) = &p.verdict {
                let (label, color) = match verdict.kind {
                    FramingKind::Blocked => (cx.text("poc.framing.blocked"), t.colors.success),
                    FramingKind::Partial => (cx.text("poc.framing.partial"), t.colors.warning),
                    FramingKind::Unprotected => (cx.text("poc.framing.allowed"), t.colors.danger),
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
                                cx.format("poc.verdict.open", &[("reason", &verdict.reason)]),
                            )
                            .color(t.colors.text_muted),
                        ),
                );
            }
        }
    }
    if rows.is_empty() {
        let msg = match p.tab {
            PocTab::Csrf if parts.is_some() => cx.text("poc.preview.fix"),
            PocTab::Csrf => cx.text("poc.preview.enter_request"),
            PocTab::Clickjack => cx.text("poc.preview.enter_url"),
        };
        return part
            .body([ui::empty_state(
                cx,
                "poc-preview-empty",
                cx.text("poc.preview.none"),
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
const FACT_W: f32 = 144.0;

/// A byte count as the preview says it.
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
    fn a_compressed_body_is_taken_as_the_text_it_shows() {
        let mut state = State::default();
        state.take_message(&Message {
            request: "POST /a HTTP/1.1\nHost: a.test\nContent-Encoding: gzip\n\nq=1".into(),
            request_body: Some(vec![0x1f, 0x8b, 0x08, 0x00]),
            ..Message::default()
        });
        assert_eq!(state.body_text, "q=1");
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
            again: None,
            remade: false,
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
