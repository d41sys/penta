//! What History holds for an address a recorded page asks for. Nothing is sent.

use domain::{BlobStore, HeaderList, TrafficState, WorkspaceStore};

/// A part of a page, such as a script or a style sheet, as the target sent it before.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedPart {
    pub headers: Vec<(String, String)>,
    /// The body, not compressed.
    pub body: Vec<u8>,
}

/// The newest answer the target gave to a browser's GET of `url`, and its History id, when its
/// body is whole. Text that Penta redacted on the way in is still in it as the redaction's mark.
pub fn newest_part(
    store: &WorkspaceStore,
    blobs: &BlobStore,
    url: &str,
) -> Result<Option<(i64, RecordedPart)>, String> {
    let Ok(url) = url::Url::parse(url) else {
        return Ok(None);
    };
    let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default()) else {
        return Ok(None);
    };
    let path = &url[url::Position::BeforePath..url::Position::AfterQuery];
    let unreadable = |e: &dyn std::fmt::Display| format!("History could not be read: {e}");
    let Some(row) = store
        .newest_page_as_sent(url.scheme(), host, port, path, |headers| {
            crate::asks_for_host(headers, host, port) && asks_as_a_browser(headers)
        })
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
    Ok(Some((row.id, RecordedPart { headers, body })))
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
