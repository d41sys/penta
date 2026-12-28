//! Open response in browser: a captured response is staged behind a one-time URL that the
//! proxy answers itself (`http://penta-show/<token>`), so a browser proxied through Penta shows
//! exactly what was recorded without the response ever being written to a `file://` page.
//!
//! A response body is attacker-controlled HTML, so the page is kept away from anything worth
//! having:
//! - the token is 256 random bits and works once, for [`TTL`]; the board holds [`MAX_STAGED`];
//! - the page is served on its own origin (`penta-show`), never the app's or the target's, and
//!   with `Content-Security-Policy: sandbox` (an opaque origin: no cookies, no storage, no
//!   access to other pages of the host); it cannot reach the desktop app at all;
//! - `Referrer-Policy: no-referrer` keeps the token out of requests the page makes, `nosniff`
//!   keeps the recorded content type, `no-store` keeps it out of the cache;
//! - an HTML page gets a `<base>` naming the recorded URL so its relative links, styles and
//!   pictures load from the real site through the proxy (and its scope), as they did when it
//!   was recorded.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::Full;
use hyper::{Response, StatusCode};
use ring::rand::{SecureRandom, SystemRandom};

/// The host the proxy answers staged responses on (plain HTTP, absolute-form requests).
pub const SHOW_HOST: &str = "penta-show";
/// How long a staged response waits for its one visit.
pub const TTL: Duration = Duration::from_secs(300);
/// Responses staged at once; staging another drops the oldest.
pub const MAX_STAGED: usize = 16;
/// The largest body that can be staged.
pub const MAX_BYTES: usize = 16 * 1024 * 1024;
const TOKEN_BYTES: usize = 32;
const SANDBOX: &str = "sandbox allow-scripts allow-forms allow-popups allow-modals";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ShowError {
    #[error("the response is larger than 16 MiB")]
    TooLarge,
    #[error("the system random source failed")]
    Random,
}

struct Staged {
    content_type: String,
    body: Vec<u8>,
    at: Instant,
}

static BOARD: LazyLock<Mutex<HashMap<String, Staged>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn board() -> std::sync::MutexGuard<'static, HashMap<String, Staged>> {
    BOARD
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A recorded response as the browser gets it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shown {
    pub content_type: String,
    pub body: Vec<u8>,
}

fn escape_attr(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// The head (status line and header lines) and the body of the raw response text `raw`
/// (CRLF or LF), split at the blank line.
#[must_use]
pub fn split(raw: &str) -> (&str, &[u8]) {
    let (head, body) = raw
        .split_once("\r\n\r\n")
        .or_else(|| raw.split_once("\n\n"))
        .unwrap_or((raw, ""));
    (head, body.as_bytes())
}

/// How far into a page [`base_at`] looks for its doctype and `<head>`.
const BASE_SCAN_BYTES: usize = 64 * 1024;

/// Where a `<base>` goes in the HTML `body` without changing how the page parses: right after
/// its `<head>` tag, else after its doctype (a `<base>` before the doctype would put the page
/// in quirks mode), else at the start.
fn base_at(body: &[u8]) -> usize {
    let scan = &body[..body.len().min(BASE_SCAN_BYTES)];
    let lower = scan.to_ascii_lowercase();
    let after_tag = |from: usize| {
        lower[from..]
            .iter()
            .position(|&b| b == b'>')
            .map(|at| from + at + 1)
    };
    let head = lower.windows(5).enumerate().find_map(|(i, w)| {
        let next = lower.get(i + 5).copied();
        (w == b"<head" && matches!(next, Some(b'>' | b' ' | b'\t' | b'\r' | b'\n' | b'/')))
            .then_some(i)
    });
    if let Some(at) = head.and_then(after_tag) {
        return at;
    }
    let lead = lower
        .iter()
        .position(|&b| !b.is_ascii_whitespace())
        .unwrap_or(lower.len());
    let lead = if lower[lead..].starts_with(b"\xef\xbb\xbf") {
        lead + 3
    } else {
        lead
    };
    if lower[lead..].starts_with(b"<!doctype") {
        return after_tag(lead).unwrap_or(0);
    }
    0
}

/// The body and content type of a response (`head`: its status line and header lines; `body`:
/// its bytes, decoded of any content encoding), as it is served: the content type cleaned of
/// control characters (`text/plain` when there is none), and an HTML body given a `<base>`
/// naming `url` when there is one ([`base_at`] says where).
#[must_use]
pub fn shown(head: &str, body: &[u8], url: Option<&str>) -> Shown {
    let content_type = head
        .lines()
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| {
            v.trim()
                .chars()
                .filter(|c| !c.is_control())
                .collect::<String>()
        })
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "text/plain; charset=utf-8".to_string());
    let html = content_type.to_ascii_lowercase().starts_with("text/html");
    let base = url.filter(|u| {
        let lower = u.to_ascii_lowercase();
        html && (lower.starts_with("http://") || lower.starts_with("https://"))
    });
    let mut out = Vec::with_capacity(body.len() + 64);
    match base {
        Some(url) => {
            let at = base_at(body);
            out.extend_from_slice(&body[..at]);
            out.extend_from_slice(format!("<base href=\"{}\">", escape_attr(url)).as_bytes());
            out.extend_from_slice(&body[at..]);
        }
        None => out.extend_from_slice(body),
    }
    Shown {
        content_type,
        body: out,
    }
}

fn token(rng: &SystemRandom) -> Result<String, ShowError> {
    let mut bytes = [0_u8; TOKEN_BYTES];
    rng.fill(&mut bytes).map_err(|_| ShowError::Random)?;
    Ok(hex::encode(bytes))
}

/// Stage a response (`head`, `body`: as [`shown`] takes them), recorded for `url`, and return
/// the one-time URL that shows it through the proxy.
pub fn stage(head: &str, body: &[u8], url: Option<&str>) -> Result<String, ShowError> {
    if body.len() > MAX_BYTES {
        return Err(ShowError::TooLarge);
    }
    let page = shown(head, body, url);
    let token = token(&SystemRandom::new())?;
    let mut board = board();
    board.retain(|_, s| s.at.elapsed() < TTL);
    while board.len() >= MAX_STAGED {
        let Some(oldest) = board
            .iter()
            .min_by_key(|(_, s)| s.at)
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        board.remove(&oldest);
    }
    board.insert(
        token.clone(),
        Staged {
            content_type: page.content_type,
            body: page.body,
            at: Instant::now(),
        },
    );
    Ok(format!("http://{SHOW_HOST}/{token}"))
}

/// The staged response `path_and_query` (`/<token>`, a query ignored) names, taken off the
/// board: a second visit, an expired token or any other path finds nothing.
#[must_use]
pub fn take(path_and_query: &str) -> Option<Shown> {
    let path = path_and_query
        .split_once('?')
        .map_or(path_and_query, |(p, _)| p);
    let token = path.strip_prefix('/')?;
    if token.len() != TOKEN_BYTES * 2 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let staged = board().remove(token)?;
    (staged.at.elapsed() < TTL).then_some(Shown {
        content_type: staged.content_type,
        body: staged.body,
    })
}

/// The proxy's answer to a request for [`SHOW_HOST`].
pub(crate) fn response(path_and_query: &str) -> Response<Full<Bytes>> {
    let (status, content_type, body) = match take(path_and_query) {
        Some(page) => (StatusCode::OK, page.content_type, page.body),
        None => (
            StatusCode::NOT_FOUND,
            "text/plain; charset=utf-8".to_string(),
            b"This link has been used or has expired. Open the response in the browser again from Penta.".to_vec(),
        ),
    };
    let built = Response::builder()
        .status(status)
        .header(hyper::header::CONTENT_TYPE, content_type)
        .header(hyper::header::CONTENT_LENGTH, body.len())
        .header(hyper::header::CACHE_CONTROL, "no-store")
        .header(hyper::header::CONTENT_SECURITY_POLICY, SANDBOX)
        .header(hyper::header::REFERRER_POLICY, "no-referrer")
        .header(hyper::header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(Full::new(Bytes::from(body)));
    built.unwrap_or_else(|_| {
        let mut r = Response::new(Full::new(Bytes::from_static(b"Not found")));
        *r.status_mut() = StatusCode::NOT_FOUND;
        r
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn path_of(url: &str) -> &str {
        url.strip_prefix("http://penta-show").unwrap_or(url)
    }

    fn raw_shown(raw: &str, url: Option<&str>) -> Shown {
        let (head, body) = split(raw);
        shown(head, body, url)
    }

    fn raw_stage(raw: &str) -> Result<String, ShowError> {
        let (head, body) = split(raw);
        stage(head, body, None)
    }

    #[test]
    fn a_staged_response_is_served_once() {
        let url = raw_stage("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhello").unwrap();
        let path = path_of(&url);
        assert_eq!(path.len(), 1 + TOKEN_BYTES * 2);
        let page = take(path).unwrap();
        assert_eq!(page.content_type, "text/plain");
        assert_eq!(page.body, b"hello");
        assert_eq!(take(path), None);
    }

    #[test]
    fn tokens_are_unique_and_unguessable_paths_find_nothing() {
        let a = raw_stage("HTTP/1.1 200 OK\n\na").unwrap();
        let b = raw_stage("HTTP/1.1 200 OK\n\nb").unwrap();
        assert_ne!(a, b);
        for hostile in [
            "/",
            "",
            "/../etc/passwd",
            "/%2e%2e/",
            "/0000",
            "/\u{0}",
            &format!("/{}", "g".repeat(TOKEN_BYTES * 2)),
            &format!("{}/x", path_of(&a)),
        ] {
            assert_eq!(take(hostile), None, "{hostile:?}");
        }
        // The hostile visits did not use the real tokens up.
        assert!(take(path_of(&a)).is_some());
        assert!(take(&format!("{}?q=1", path_of(&b))).is_some());
    }

    #[test]
    fn an_html_page_gets_an_escaped_base_and_a_clean_content_type() {
        let page = raw_shown(
            "HTTP/1.1 200 OK\nContent-Type: text/html;\u{7} charset=utf-8\n\n<p>x</p>",
            Some("https://shop.test/a\"><script>alert(1)</script>"),
        );
        assert_eq!(page.content_type, "text/html; charset=utf-8");
        let body = String::from_utf8(page.body).unwrap();
        assert!(
            body.starts_with("<base href=\"https://shop.test/a&quot;&gt;&lt;script&gt;"),
            "{body}"
        );
        assert!(body.ends_with("<p>x</p>"));
    }

    #[test]
    fn the_base_goes_inside_head_or_after_the_doctype_so_the_page_keeps_its_mode() {
        let base = "<base href=\"https://shop.test/\">";
        let at = |page: &str| {
            let raw = format!("HTTP/1.1 200 OK\nContent-Type: text/html\n\n{page}");
            String::from_utf8(raw_shown(&raw, Some("https://shop.test/")).body).unwrap()
        };
        assert_eq!(
            at("<!DOCTYPE html><html><HEAD lang=x><title>t</title></head><header>h</header>"),
            format!(
                "<!DOCTYPE html><html><HEAD lang=x>{base}<title>t</title></head><header>h</header>"
            )
        );
        assert_eq!(
            at("\u{feff}<!doctype html>\n<header>no head</header>"),
            format!("\u{feff}<!doctype html>{base}\n<header>no head</header>")
        );
        assert_eq!(at("<p>x</p>"), format!("{base}<p>x</p>"));
    }

    #[test]
    fn a_binary_body_is_served_byte_for_byte() {
        let png = [
            0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0xff, 0x00, 0xfe,
        ];
        let url = stage(
            "HTTP/1.1 200 OK\r\nContent-Type: image/png",
            &png,
            Some("https://shop.test/a.png"),
        )
        .unwrap();
        let page = take(path_of(&url)).unwrap();
        assert_eq!(page.content_type, "image/png");
        assert_eq!(page.body, png);
    }

    #[test]
    fn a_non_web_url_or_a_non_html_body_gets_no_base() {
        let html = "HTTP/1.1 200 OK\nContent-Type: text/html\n\n<p>x</p>";
        assert_eq!(
            raw_shown(html, Some("javascript:alert(1)")).body,
            b"<p>x</p>"
        );
        let json = "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{}";
        assert_eq!(raw_shown(json, Some("https://shop.test/")).body, b"{}");
        assert_eq!(
            raw_shown("HTTP/1.1 204 No Content", None).content_type,
            "text/plain; charset=utf-8"
        );
    }

    #[test]
    fn the_served_page_is_sandboxed_and_not_cached() {
        let url = raw_stage("HTTP/1.1 200 OK\nContent-Type: text/html\n\n<p>x</p>").unwrap();
        let r = response(path_of(&url));
        assert_eq!(r.status(), StatusCode::OK);
        let h = r.headers();
        assert_eq!(
            h.get(hyper::header::CONTENT_SECURITY_POLICY).unwrap(),
            SANDBOX
        );
        assert_eq!(
            h.get(hyper::header::REFERRER_POLICY).unwrap(),
            "no-referrer"
        );
        assert_eq!(h.get(hyper::header::CACHE_CONTROL).unwrap(), "no-store");
        assert_eq!(response(path_of(&url)).status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn a_body_over_the_limit_is_refused() {
        let big = vec![b'x'; MAX_BYTES + 1];
        assert_eq!(
            stage("HTTP/1.1 200 OK", &big, None),
            Err(ShowError::TooLarge)
        );
    }
}
