//! What can be attached to a chat besides a playbook: files of the workspace, requests from
//! History and findings. Each is read once, when it is attached, into a document the model
//! gets with every message until the chip is removed. A request leaves its credentials out.

use std::sync::Arc;

use domain::{
    BlobStore, FindingRecord, HeaderList, TrafficRecord, WorkspaceStore, is_credential_header,
};
use protect::ModelVisibleScrubber;
use proxy::credential_names::is_credential_name;
use weft::kit::Tone;
use weft::{Act, Strings};

use super::autonomous::update_setup;
use super::model::{Doc, DocKind, ago};
use crate::App;
use crate::panes::notes::{list_confined_workspace_files, read_confined_workspace_file};

/// The most of a file, a body or a script a document keeps.
const MAX_DOC_BYTES: usize = 32 * 1024;
/// The most rows a picker lists.
const MAX_ROWS: usize = 200;

/// What a picker lists: loading, the rows, or why there are none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Load<T> {
    #[default]
    Idle,
    Loading,
    Ready(Vec<T>),
    Failed(String),
}

/// A row of a picker: what it is attached as, and the words it shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub source: String,
    pub title: String,
    pub detail: Detail,
}

/// The second line of a picker row, kept as data so it follows the window's language.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Detail {
    /// Words that are not Penta's to translate: a file size, a playbook's summary.
    Text(String),
    /// A request in History; `status` is 0 when no response was recorded.
    Request {
        host: String,
        status: u16,
        at_ms: i64,
    },
    Finding {
        severity: String,
        status: String,
    },
}

impl Detail {
    pub fn words(&self, words: &Strings, now: i64) -> String {
        match self {
            Self::Text(text) => text.clone(),
            Self::Request {
                host,
                status,
                at_ms,
            } => {
                let ago = ago(words, *at_ms, now);
                if *status > 0 {
                    words.format(
                        "agent.attach.request",
                        &[("host", host), ("status", status), ("ago", &ago)],
                    )
                } else {
                    words.format(
                        "agent.attach.request_unanswered",
                        &[("host", host), ("ago", &ago)],
                    )
                }
            }
            Self::Finding { severity, status } => {
                format!("{}, {}", stored(words, severity), stored(words, status))
            }
        }
    }
}

/// A finding's stored severity or state, which this row shows as it is saved.
fn stored<'a>(words: &'a Strings, value: &'a str) -> &'a str {
    let key = match value {
        "critical" => "agent.finding.critical",
        "high" => "agent.finding.high",
        "medium" => "agent.finding.medium",
        "low" => "agent.finding.low",
        "info" => "agent.finding.info",
        "new" => "agent.finding.new",
        "triaged" => "agent.finding.triaged",
        "verified" => "agent.finding.verified",
        "fixed" => "agent.finding.fixed",
        "rejected" => "agent.finding.rejected",
        _ => return value,
    };
    words.get(key)
}

/// `text` with its secrets masked, then cut to fit: the other order can leave half a secret.
fn cut(text: &str, scrubber: &ModelVisibleScrubber<'_>) -> String {
    let text = scrubber.scrub(text);
    if text.len() <= MAX_DOC_BYTES {
        return text.to_string();
    }
    let mut end = MAX_DOC_BYTES;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!(
        "{}\n[… {} more bytes left out]",
        &text[..end],
        text.len() - end
    )
}

fn kib(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    }
}

// ---- Lists --------------------------------------------------------------------------------

pub fn list_files(dir: &std::path::Path) -> Result<Vec<Item>, String> {
    Ok(list_confined_workspace_files(dir)?
        .into_iter()
        .take(MAX_ROWS)
        .map(|f| Item {
            detail: Detail::Text(kib(f.bytes)),
            title: f.path.clone(),
            source: f.path,
        })
        .collect())
}

pub fn list_requests(store: &WorkspaceStore) -> Result<Vec<Item>, String> {
    Ok(store
        .list_traffic(MAX_ROWS)
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|r| Item {
            title: format!("{} {}", r.method, r.path),
            detail: Detail::Request {
                host: r.host,
                status: r.status_code,
                at_ms: r.timestamp_ms,
            },
            source: format!("request:{}", r.id),
        })
        .collect())
}

pub fn list_findings(store: &WorkspaceStore) -> Result<Vec<Item>, String> {
    Ok(store
        .list_findings()
        .map_err(|e| e.to_string())?
        .into_iter()
        .take(MAX_ROWS)
        .map(|f| Item {
            title: f.title,
            detail: Detail::Finding {
                severity: f.severity,
                status: f.status,
            },
            source: format!("finding:{}", f.id),
        })
        .collect())
}

/// Starts reading the list of `kind` for its picker, unless it has been read.
pub fn load(app: &mut App, kind: DocKind) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let c = &mut app.agent.autonomous.composer;
    let slot = match kind {
        DocKind::File => &mut c.files,
        DocKind::Request => &mut c.requests,
        DocKind::Finding => &mut c.findings,
    };
    if matches!(slot, Load::Loading | Load::Ready(_)) {
        return;
    }
    *slot = Load::Loading;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || match kind {
                DocKind::File => list_files(&host.workspace_dir),
                DocKind::Request => list_requests(&host.store),
                DocKind::Finding => list_findings(&host.store),
            })
            .await
            .map_err(|e| e.to_string())?
        },
        move |app, _, result| {
            let c = &mut app.agent.autonomous.composer;
            let slot = match kind {
                DocKind::File => &mut c.files,
                DocKind::Request => &mut c.requests,
                DocKind::Finding => &mut c.findings,
            };
            *slot = match result {
                Ok(items) => Load::Ready(items),
                Err(err) => Load::Failed(err),
            };
        },
    );
}

/// Reads the list of `kind` again.
pub fn reload(app: &mut App, kind: DocKind) {
    let c = &mut app.agent.autonomous.composer;
    match kind {
        DocKind::File => c.files = Load::Idle,
        DocKind::Request => c.requests = Load::Idle,
        DocKind::Finding => c.findings = Load::Idle,
    }
    load(app, kind);
}

// ---- Documents ----------------------------------------------------------------------------

fn header_lines(json: &str) -> String {
    let Ok(list) = HeaderList::from_json(json) else {
        return String::new();
    };
    list.iter()
        .map(|(name, value)| {
            if is_credential_header(name) {
                format!("{name}: [left out]")
            } else {
                format!("{name}: {value}")
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn body_text(blobs: &BlobStore, hash: Option<&str>, scrubber: &ModelVisibleScrubber<'_>) -> String {
    let Some(hash) = hash else {
        return String::new();
    };
    match blobs.get(hash) {
        Ok(bytes) => cut(&String::from_utf8_lossy(&bytes), scrubber),
        Err(_) => "[body could not be read]".to_string(),
    }
}

/// `path` with the value of each query parameter whose name says credential left out.
fn without_credentials(path: &str) -> String {
    let Some((path, query)) = path.split_once('?') else {
        return path.to_string();
    };
    let query = query
        .split('&')
        .map(|pair| match pair.split_once('=') {
            Some((name, _)) if is_credential_name(name) => format!("{name}=[REDACTED]"),
            _ => pair.to_string(),
        })
        .collect::<Vec<_>>()
        .join("&");
    format!("{path}?{query}")
}

/// A recorded exchange as a document: its request and response, credentials left out.
pub fn request_document(
    r: &TrafficRecord,
    blobs: &BlobStore,
    scrubber: &mut ModelVisibleScrubber<'_>,
) -> Doc {
    // The bodies may echo what the headers that are left out carried.
    for json in [&r.request_headers_json, &r.response_headers_json] {
        if let Ok(headers) = HeaderList::from_json(json) {
            scrubber.learn_headers(&headers);
        }
    }
    let path = without_credentials(&r.path);
    let label = format!("{} {}{path}", r.method, r.host);
    let text = format!(
        "{} {} (status {})\n\nRequest headers:\n{}\n\nRequest body:\n{}\n\nResponse headers:\n{}\n\nResponse body{}:\n{}",
        r.method,
        format_args!("{}{path}", r.host),
        r.status_code,
        header_lines(&r.request_headers_json),
        body_text(blobs, r.request_blob_hash.as_deref(), scrubber),
        header_lines(&r.response_headers_json),
        if r.response_body_cut() {
            " (only part of it was recorded)"
        } else {
            ""
        },
        body_text(blobs, r.response_blob_hash.as_deref(), scrubber),
    );
    Doc {
        kind: DocKind::Request,
        label,
        source: format!("request:{}", r.id),
        text,
    }
}

pub fn finding_document(f: &FindingRecord, scrubber: &ModelVisibleScrubber<'_>) -> Doc {
    let mut text = format!(
        "{}\nSeverity: {}\nClass: {}\nStatus: {}\n\n{}",
        f.title, f.severity, f.vuln_class, f.status, f.summary
    );
    if let Some(id) = f.traffic_id {
        text.push_str(&format!("\n\nFound in request #{id}."));
    }
    if let Some(poc) = &f.poc_script {
        text.push_str(&format!("\n\nProof of concept:\n{}", cut(poc, scrubber)));
    }
    Doc {
        kind: DocKind::Finding,
        label: f.title.clone(),
        source: format!("finding:{}", f.id),
        text,
    }
}

fn read_document(host: &crate::host::Host, kind: DocKind, source: &str) -> Result<Doc, String> {
    let mut scrubber = ModelVisibleScrubber::new(Some(&host.vault));
    match kind {
        DocKind::File => {
            let text = read_confined_workspace_file(&host.workspace_dir, source)?
                .ok_or_else(|| format!("{source} is gone."))?;
            Ok(Doc {
                kind,
                label: source.to_string(),
                source: source.to_string(),
                text: cut(&text, &scrubber),
            })
        }
        DocKind::Request => {
            let id: i64 = source
                .strip_prefix("request:")
                .and_then(|n| n.parse().ok())
                .ok_or("That request is not known.")?;
            let record = host
                .store
                .get_traffic_by_id(id)
                .map_err(|e| e.to_string())?
                .ok_or("That request is no longer in History.")?;
            Ok(request_document(&record, &host.blobs, &mut scrubber))
        }
        DocKind::Finding => {
            let id = source.strip_prefix("finding:").unwrap_or(source);
            let finding = host
                .store
                .list_findings()
                .map_err(|e| e.to_string())?
                .into_iter()
                .find(|f| f.id == id)
                .ok_or("That finding no longer exists.")?;
            Ok(finding_document(&finding, &scrubber))
        }
    }
}

/// Attaches the document `source` of `kind` to the chat (reading it first), or takes it off.
pub fn set_attached(app: &mut App, kind: DocKind, source: String, on: bool) {
    if !on {
        update_setup(app, |s| s.docs.retain(|d| d.source != source));
        return;
    }
    if app
        .agent
        .autonomous
        .setup()
        .docs
        .iter()
        .any(|d| d.source == source)
    {
        return;
    }
    attach_then(app, kind, source, |_, _, _| {});
}

/// Reads the document `source` of `kind`, attaches it to the chat, and only then runs `then`
/// with it: what follows never goes out ahead of what it is about. A failed read attaches and
/// runs nothing.
pub fn attach_then(
    app: &mut App,
    kind: DocKind,
    source: String,
    then: impl FnOnce(&mut App, &mut Act, &Doc) + Send + 'static,
) {
    read_then(app, kind, source, move |app, act, doc| {
        update_setup(app, |s| {
            if !s.docs.iter().any(|d| d.source == doc.source) {
                s.docs.push(doc.clone());
            }
        });
        then(app, act, &doc);
    });
}

/// Reads the document `source` of `kind` and runs `then` with it, attaching it to nothing.
pub fn read_then(
    app: &mut App,
    kind: DocKind,
    source: String,
    then: impl FnOnce(&mut App, &mut Act, Doc) + Send + 'static,
) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let host: Arc<crate::host::Host> = host;
    let name = source.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || read_document(&host, kind, &source))
                .await
                .map_err(|e| e.to_string())?
        },
        move |app, act, result| match result {
            Ok(doc) => then(app, act, doc),
            Err(err) => {
                let err = app.format("agent.attach.failed", &[("name", &name), ("error", &err)]);
                app.toast(Tone::Danger, err);
            }
        },
    );
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use domain::{TrafficScheme, TrafficState, TrafficTool};

    use super::*;

    #[test]
    fn a_request_document_leaves_credentials_out_and_keeps_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let blobs = BlobStore::open(dir.path().join("blobs")).unwrap();
        let pin = domain::blobs::pin();
        let body = blobs.put(b"{\"id\":101}", &pin).unwrap();
        let mut request_headers = HeaderList::new();
        request_headers.push("Host", "shop.example");
        request_headers.push("Authorization", "Bearer sk-secret-token");
        request_headers.push("Cookie", "session=bob");
        let record = TrafficRecord {
            request_body_missing: false,
            id: 7,
            timestamp_ms: 1,
            method: "GET".into(),
            host: "shop.example".into(),
            path: "/api/invoices/101".into(),
            status_code: 200,
            request_blob_hash: None,
            response_blob_hash: Some(body),
            request_headers_json: request_headers.to_json(),
            response_headers_json: HeaderList::new().to_json(),
            scheme: TrafficScheme::Https,
            tool: TrafficTool::Proxy,
            http_version: String::new(),
            state: TrafficState::Complete,
            state_reason: String::new(),
        };
        let doc = request_document(&record, &blobs, &mut ModelVisibleScrubber::new(None));
        assert!(doc.text.contains("Host: shop.example"));
        assert!(doc.text.contains("Authorization: [left out]"));
        assert!(doc.text.contains("Cookie: [left out]"));
        assert!(!doc.text.contains("sk-secret-token") && !doc.text.contains("session=bob"));
        assert!(doc.text.contains("{\"id\":101}"));
        assert_eq!(doc.source, "request:7");
    }

    #[test]
    fn a_long_file_is_cut_with_a_note_of_how_much() {
        let long = "x".repeat(MAX_DOC_BYTES + 10);
        let scrubber = ModelVisibleScrubber::new(None);
        let cut = cut(&long, &scrubber);
        assert!(cut.ends_with("[… 10 more bytes left out]"));
        assert_eq!(super::cut("short", &scrubber), "short");
    }
}
