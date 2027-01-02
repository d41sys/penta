//! What History holds for an address a recorded page asks for. Nothing is sent.

use std::collections::HashSet;

use domain::store::SessionFit;
use domain::{BlobStore, HeaderList, TrafficState, WorkspaceStore};

/// A part of a page, such as a script or a style sheet, as the target sent it before.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedPart {
    pub headers: Vec<(String, String)>,
    /// The body, not compressed.
    pub body: Vec<u8>,
}

/// A [`RecordedPart`] and the exchange it is from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundPart {
    pub traffic_id: i64,
    pub part: RecordedPart,
    /// It was sent to the session asked for, or shows nothing of another one.
    pub same_session: bool,
}

/// Who a page was sent to: what it takes to tell whether a part was sent to the same session.
#[derive(Debug, Clone, Default)]
pub struct PageSession {
    account: String,
    /// The `Authorization` and each cookie the page was asked for with or that came with it: the
    /// name and the value.
    held: HashSet<(String, String)>,
}

impl PageSession {
    /// The session of a page that was recorded as `account` ("" when not known).
    #[must_use]
    pub fn new(account: String, request: &HeaderList, response: &HeaderList) -> Self {
        // A first visit gets its session with the page, and asks for the parts with it.
        let given = response
            .get_all("set-cookie")
            .filter_map(|cookie| cookie.split(';').next())
            .map(cookie);
        Self {
            account,
            held: credentials(request).chain(given).collect(),
        }
    }

    /// How well a request recorded as `account` goes with this session.
    fn fit(&self, account: &str, request: &HeaderList) -> SessionFit {
        let sent: HashSet<_> = credentials(request).collect();
        let named = !account.is_empty() && !self.account.is_empty();
        let known = sent
            .iter()
            .all(|held| self.held.contains(held) && !held.1.contains(protect::REDACTED_MARKER));
        let ours = if named && !sent.is_empty() {
            account == self.account
        } else {
            known
        };
        // A session's own request has all its cookies; one without may come from before the
        // sign-in or after the sign-out.
        let whole = self
            .held
            .iter()
            .all(|(name, _)| sent.iter().any(|(sent, _)| sent == name));
        // Nothing it says goes against the session: what is not the same is not known.
        let agrees = !named
            && sent.iter().all(|held| {
                self.held.contains(held) || !self.held.iter().any(|(name, _)| *name == held.0)
            })
            && !sent
                .iter()
                .any(|held| held.1.contains(protect::REDACTED_MARKER));
        match (ours, whole) {
            (false, true) if agrees && !self.held.is_empty() => SessionFit::More,
            (false, _) => SessionFit::Other,
            (true, false) => SessionFit::Less,
            (true, true) => SessionFit::Same,
        }
    }
}

/// What a browser's request says of who sends it: each cookie, and the `Authorization`.
fn credentials(request: &HeaderList) -> impl Iterator<Item = (String, String)> + '_ {
    request
        .get_all("cookie")
        .flat_map(|cookies| cookies.split(';'))
        .filter(|pair| !pair.trim().is_empty())
        .map(cookie)
        .chain(
            request
                .get_all("authorization")
                .map(|value| ("Authorization:".to_string(), value.trim().to_string())),
        )
}

/// The name and the value of a cookie.
fn cookie(pair: &str) -> (String, String) {
    let (name, value) = pair.split_once('=').unwrap_or(("", pair));
    (name.trim().to_string(), value.trim().to_string())
}

/// The newest answer the target gave to a browser's GET of `url`, when its body is whole. With a
/// `session`, one that goes better with it comes before newer ones. Text that Penta redacted on the
/// way in is still in it as the redaction's mark.
pub fn newest_part(
    store: &WorkspaceStore,
    blobs: &BlobStore,
    url: &str,
    session: Option<&PageSession>,
) -> Result<Option<FoundPart>, String> {
    let Ok(url) = url::Url::parse(url) else {
        return Ok(None);
    };
    let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default()) else {
        return Ok(None);
    };
    let path = &url[url::Position::BeforePath..url::Position::AfterQuery];
    let unreadable = |e: &dyn std::fmt::Display| format!("History could not be read: {e}");
    let asked = |headers: &HeaderList| {
        crate::asks_for_host(headers, host, port) && asks_as_a_browser(headers)
    };
    let fit = |account: &str, headers: &HeaderList| {
        session.map_or(SessionFit::Same, |session| session.fit(account, headers))
    };
    let Some((row, fit)) = store
        .newest_page_as_sent(url.scheme(), host, port, path, asked, fit)
        .map_err(|e| unreadable(&e))?
    else {
        return Ok(None);
    };
    // Part of a file is not the file; what else a row says does not matter.
    if row.state != TrafficState::Complete || row.response_body_cut() {
        return Ok(None);
    }
    let Some(hash) = &row.response_blob_hash else {
        return Ok(None);
    };
    let body = blobs.get(hash).map_err(|e| unreadable(&e))?;
    if crate::is_withheld_body(&body) {
        return Ok(None);
    }
    let headers = HeaderList::from_json(&row.response_headers_json).map_err(|e| unreadable(&e))?;
    let codings = headers.get_joined("content-encoding").unwrap_or_default();
    let Some(body) = crate::encoding::unpack_for_export(&codings, &body) else {
        return Ok(None);
    };
    let headers = headers
        .iter()
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect();
    Ok(Some(FoundPart {
        traffic_id: row.id,
        part: RecordedPart { headers, body },
        same_session: matches!(fit, SessionFit::Less | SessionFit::Same),
    }))
}

/// Whether a request holds only headers a browser sends for a part of a page. Any other may
/// be a probe's, such as `X-Forwarded-Host`, and a site may write its value into the answer.
fn asks_as_a_browser(headers: &HeaderList) -> bool {
    const SENT: &[&str] = &[
        "accept",
        "accept-encoding",
        "accept-language",
        "authorization",
        "cache-control",
        "connection",
        "cookie",
        "device-memory",
        "dnt",
        "downlink",
        "dpr",
        "ect",
        "host",
        "if-modified-since",
        "if-none-match",
        "origin",
        "pragma",
        "priority",
        "proxy-connection",
        "purpose",
        "referer",
        "rtt",
        "save-data",
        "service-worker",
        "te",
        "upgrade-insecure-requests",
        "user-agent",
        "viewport-width",
        "width",
        "x-requested-with",
    ];
    headers.iter().all(|(name, _)| {
        let name = name.to_ascii_lowercase();
        name.starts_with("sec-") || SENT.contains(&name.as_str())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_part_of_the_pages_own_session_comes_before_a_newer_one_of_another()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let blobs = BlobStore::open(dir.path())?;
        let store = WorkspaceStore::open_in_memory()?;
        let headers = |lines: &[(&str, &str)]| {
            let mut list = HeaderList::new();
            for (name, value) in lines {
                list.push(*name, *value);
            }
            list
        };
        let record = |account: &str, path: &str, cookie: &str| {
            let mut asked = headers(&[("host", "shop.test")]);
            if !cookie.is_empty() {
                asked.push("cookie", cookie);
            }
            store
                .recording_as(account)
                .record_traffic(&domain::TrafficRecord {
                    method: "GET".into(),
                    host: "shop.test".into(),
                    path: path.into(),
                    status_code: 200,
                    request_headers_json: serde_json::to_string(&asked)?,
                    response_headers_json: "[]".into(),
                    response_blob_hash: Some(blobs.put(b"x", &domain::blobs::pin())?),
                    scheme: domain::TrafficScheme::Https,
                    tool: domain::TrafficTool::Proxy,
                    ..domain::TrafficRecord::default()
                })
                .map_err(Box::<dyn std::error::Error>::from)
        };
        let alice = record("", "/me.png", "theme=dark; sid=alice")?;
        record("", "/me.png", "")?;
        record("", "/me.png", "theme=dark")?;
        let bob = record("", "/me.png", "theme=dark; sid=bob")?;
        record("", "/only-bob", "sid=bob")?;
        record("", "/style.css", "")?;
        record("", "/hidden", &format!("sid={}", protect::REDACTED_MARKER))?;
        let counted = record("", "/counted", "sid=alice; theme=dark; _ga=1")?;
        record("", "/counted", "")?;
        record("", "/counted", "sid=bob; theme=dark; _ga=2")?;
        let named = record("Alice", "/named", "theme=dark; lang=en; sid=renewed")?;
        record("Alice", "/named", "theme=dark")?;
        record("Bob", "/named", "sid=bob")?;
        record("Bob", "/shared", "theme=dark")?;

        let none = HeaderList::new();
        let asked = headers(&[("cookie", "sid=alice; theme=dark")]);
        let by_cookie = PageSession::new(String::new(), &asked, &none);
        // The page itself set the cookies its parts were asked for with.
        let given = headers(&[
            ("set-cookie", "sid=alice; Path=/; HttpOnly"),
            ("set-cookie", "theme=dark"),
        ]);
        let first_visit = PageSession::new(String::new(), &none, &given);
        let by_name = PageSession::new("Alice".into(), &asked, &none);
        let hidden = headers(&[("cookie", &format!("sid={}", protect::REDACTED_MARKER))]);
        let hidden = PageSession::new(String::new(), &hidden, &none);
        let find = |path: &str, session: Option<&PageSession>| {
            newest_part(&store, &blobs, &format!("https://shop.test{path}"), session)
                .map(|found| found.map(|found| (found.traffic_id, found.same_session)))
        };
        assert_eq!(find("/me.png", Some(&by_cookie))?, Some((alice, true)));
        assert_eq!(find("/me.png", Some(&first_visit))?, Some((alice, true)));
        // All of the page's cookies and one it does not know: hers before the others, but noted.
        assert_eq!(find("/counted", Some(&by_cookie))?, Some((counted, false)));
        assert_eq!(find("/me.png", None)?, Some((bob, true)));
        assert_eq!(find("/named", Some(&by_name))?, Some((named, true)));
        let same = |path: &str, session| Ok::<_, String>(find(path, Some(session))?.map(|f| f.1));
        assert_eq!(same("/only-bob", &by_cookie)?, Some(false));
        assert_eq!(same("/shared", &by_name)?, Some(false));
        assert_eq!(same("/style.css", &by_cookie)?, Some(true));
        assert_eq!(same("/hidden", &hidden)?, Some(false));
        Ok(())
    }
}
