//! The scripts a `script_executed` oracle may run: those the target sent before, read from the
//! workspace's History. Nothing is sent for them.

use std::sync::{Mutex, PoisonError};

use domain::{BlobStore, HeaderList, TrafficState, WorkspaceStore};
use policy::{ActionRisk, PolicyDecision, ScopePolicy};
use proxy::browser::{RecordedScript, ScriptSource};
use serde::{Deserialize, Serialize};

/// The most addresses kept of each kind: a page can make up as many as it likes.
const MAX_LISTED: usize = 256;

/// The History whose scripts a rendered page may run.
#[derive(Debug, Clone, Copy)]
pub struct ScriptHistory<'a> {
    pub store: &'a WorkspaceStore,
    pub blobs: &'a BlobStore,
}

/// A script a page was given, and the History exchange it came from. The page's own policy may
/// still have kept it from running.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServedScript {
    pub url: String,
    pub traffic_id: i64,
}

/// The scripts a page asked for when it was loaded.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageScripts {
    pub served: Vec<ServedScript>,
    /// Addresses that were refused: out of scope, or not in History as a script that can run.
    pub refused: Vec<String>,
}

impl PageScripts {
    /// Whether a script here is the very exchange `then` had, so it does not show what the site
    /// sends now.
    pub(super) fn reuses(&self, then: &Self) -> bool {
        self.served
            .iter()
            .any(|script| then.served.contains(script))
    }

    /// Whether a script was refused here that `then` was not refused, or was given. Addresses
    /// are compared without the query, which often changes on every load.
    pub(super) fn lacks_more_than(&self, then: &Self) -> bool {
        fn place(url: &str) -> &str {
            url.split('?').next().unwrap_or_default()
        }
        // Past the limit not every address is known.
        self.refused.len() == MAX_LISTED
            || self.refused.iter().map(|url| place(url)).any(|url| {
                then.served.iter().any(|script| place(&script.url) == url)
                    || !then.refused.iter().any(|known| place(known) == url)
            })
    }
}

/// [`ScriptHistory`] for one page, keeping what it was asked for.
pub(super) struct PageScriptSource<'a> {
    history: ScriptHistory<'a>,
    policy: &'a ScopePolicy,
    asked: Mutex<PageScripts>,
}

impl<'a> PageScriptSource<'a> {
    pub(super) fn new(history: ScriptHistory<'a>, policy: &'a ScopePolicy) -> Self {
        Self {
            history,
            policy,
            asked: Mutex::default(),
        }
    }

    pub(super) fn into_asked(self) -> PageScripts {
        self.asked
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The newest answer to `url` and its History id, when it is in scope and whole.
    fn find(&self, url: &str) -> Result<Option<(i64, RecordedScript)>, String> {
        if self.policy.evaluate_url(url, ActionRisk::Passive) != PolicyDecision::Allow {
            return Ok(None);
        }
        let Ok(url) = url::Url::parse(url) else {
            return Ok(None);
        };
        let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default()) else {
            return Ok(None);
        };
        let path = &url[url::Position::BeforePath..url::Position::AfterQuery];
        let unreadable = |e: &dyn std::fmt::Display| format!("History could not be read: {e}");
        let Some(row) = self
            .history
            .store
            .newest_page_as_sent(url.scheme(), host, port, path, |headers| {
                proxy::asks_for_host(headers, host, port) && asks_as_a_browser(headers)
            })
            .map_err(|e| unreadable(&e))?
        else {
            return Ok(None);
        };
        // Part of a script is not the script; what else a row says does not matter.
        if row.state != TrafficState::Complete || row.response_body_cut() {
            return Ok(None);
        }
        let Some(hash) = &row.response_blob_hash else {
            return Ok(None);
        };
        let body = self.history.blobs.get(hash).map_err(|e| unreadable(&e))?;
        if proxy::is_withheld_body(&body) {
            return Ok(None);
        }
        let headers =
            HeaderList::from_json(&row.response_headers_json).map_err(|e| unreadable(&e))?;
        let codings = headers.get_joined("content-encoding").unwrap_or_default();
        let Some(body) = proxy::encoding::unpack_for_export(&codings, &body) else {
            return Ok(None);
        };
        // Redaction changed this one, so it is not what the target sent.
        if String::from_utf8_lossy(&body).contains(protect::REDACTED_MARKER) {
            return Ok(None);
        }
        if is_not_script(headers.get("content-type").unwrap_or_default(), &body) {
            return Ok(None);
        }
        let headers = headers
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect();
        Ok(Some((row.id, RecordedScript { headers, body })))
    }
}

/// Whether a request holds only headers a browser sends with a script's address. Any other may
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

/// Whether an answer at a script's address is a page or data: a sign-in page or an error sent
/// with status 200. Some servers call their scripts HTML, so the type alone does not tell; a
/// script may open with `<!--`, but with no other `<`.
fn is_not_script(content_type: &str, body: &[u8]) -> bool {
    let kind = content_type.split(';').next().unwrap_or_default().trim();
    let is = |name: &str| kind.eq_ignore_ascii_case(name);
    let body = body.strip_prefix(b"\xef\xbb\xbf").unwrap_or(body);
    let body = body.trim_ascii_start();
    // Data alone does nothing as a script.
    serde_json::from_slice::<serde::de::IgnoredAny>(body).is_ok()
        || (body.starts_with(b"<")
            && (!body.starts_with(b"<!--") || is("text/html") || is("application/xhtml+xml")))
}

impl ScriptSource for PageScriptSource<'_> {
    fn script(&self, url: &str) -> Result<Option<RecordedScript>, String> {
        let found = self.find(url)?;
        let mut asked = self.asked.lock().unwrap_or_else(PoisonError::into_inner);
        let Some((traffic_id, script)) = found else {
            if asked.refused.len() < MAX_LISTED && !asked.refused.iter().any(|seen| seen == url) {
                asked.refused.push(url.to_string());
            }
            return Ok(None);
        };
        let served = ServedScript {
            url: url.to_string(),
            traffic_id,
        };
        if !asked.served.contains(&served) {
            // Every script that runs is listed, so one past the limit does not run.
            if asked.served.len() == MAX_LISTED {
                return Err(format!("the page loads more than {MAX_LISTED} scripts"));
            }
            asked.served.push(served);
        }
        Ok(Some(script))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asked(served: &[&str], refused: &[&str]) -> PageScripts {
        PageScripts {
            served: served
                .iter()
                .map(|url| ServedScript {
                    url: (*url).to_string(),
                    traffic_id: 1,
                })
                .collect(),
            refused: refused.iter().map(|url| (*url).to_string()).collect(),
        }
    }

    #[test]
    fn a_script_whose_row_has_a_note_runs_and_part_of_one_does_not()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!("penta-script-note-{}", std::process::id()));
        let blobs = BlobStore::open(&dir)?;
        let store = WorkspaceStore::open_in_memory()?;
        let policy = ScopePolicy::new(vec!["a.test".to_string()], vec![], true);
        for (path, reason, runs) in [
            (
                "/twice.js",
                "sent twice: the first attempt failed: gone",
                true,
            ),
            ("/cut.js", domain::CAPTURE_CUT_REASON, false),
        ] {
            store.record_traffic(&domain::TrafficRecord {
                method: "GET".to_string(),
                host: "a.test".to_string(),
                path: path.to_string(),
                scheme: domain::store::TrafficScheme::Https,
                tool: domain::TrafficTool::Proxy,
                status_code: 200,
                request_headers_json: "[]".to_string(),
                response_headers_json: r#"[["content-type","text/javascript"]]"#.to_string(),
                response_blob_hash: Some(blobs.put(b"run()", &domain::blobs::pin())?),
                state_reason: reason.to_string(),
                ..domain::TrafficRecord::default()
            })?;
            let history = ScriptHistory {
                store: &store,
                blobs: &blobs,
            };
            let source = PageScriptSource::new(history, &policy);
            let script = source.script(&format!("https://a.test{path}"))?;
            assert_eq!(script.is_some(), runs, "{path}");
        }
        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }

    /// A site may write what a probe asked with into the script it answers with.
    #[test]
    fn the_answer_to_a_probe_is_passed_over_for_what_a_visitor_got()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!("penta-script-probe-{}", std::process::id()));
        let blobs = BlobStore::open(&dir)?;
        let store = WorkspaceStore::open_in_memory()?;
        let policy = ScopePolicy::new(vec!["a.test".to_string()], vec![], true);
        let record = |path: &str, asked: &str| {
            store.record_traffic(&domain::TrafficRecord {
                method: "GET".to_string(),
                host: "a.test".to_string(),
                path: path.to_string(),
                scheme: domain::store::TrafficScheme::Https,
                tool: domain::TrafficTool::Repeater,
                status_code: 200,
                request_headers_json: asked.to_string(),
                response_headers_json: r#"[["content-type","text/javascript"]]"#.to_string(),
                response_blob_hash: Some(blobs.put(b"run()", &domain::blobs::pin())?),
                ..domain::TrafficRecord::default()
            })?;
            Ok::<_, Box<dyn std::error::Error>>(())
        };
        let visitor = r#"[["Host","a.test"],["User-Agent","Mozilla/5.0"],["Accept","*/*"],
            ["sec-ch-ua-platform","\"macOS\""],["Sec-Fetch-Dest","script"],["Cookie","s=1"],
            ["Referer","https://a.test/"],["If-None-Match","\"1\""],
            ["X-Requested-With","XMLHttpRequest"],["DPR","2"]]"#;
        let probe = r#"[["Host","a.test"],["X-Forwarded-Host","evil.example"]]"#;
        record("/app.js", visitor)?;
        record("/app.js", probe)?;
        record("/only-probed.js", probe)?;

        let history = ScriptHistory {
            store: &store,
            blobs: &blobs,
        };
        let source = PageScriptSource::new(history, &policy);
        assert!(source.script("https://a.test/app.js")?.is_some());
        assert!(source.script("https://a.test/only-probed.js")?.is_none());
        let asked = source.into_asked();
        assert_eq!(asked.served.len(), 1);
        assert_eq!(
            asked.served[0].traffic_id, 1,
            "the visitor's, not the newest"
        );
        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }

    #[test]
    fn a_new_query_is_the_same_refused_script_unless_the_proof_was_given_it() {
        let tag = asked(&[], &["http://a/t.js?_=1"]);
        assert!(!asked(&[], &["http://a/t.js?_=2"]).lacks_more_than(&tag));
        assert!(asked(&[], &["http://a/app.js"]).lacks_more_than(&tag));
        let bundle = asked(
            &["http://a/load.js?m=main&v=1"],
            &["http://a/load.js?m=ads"],
        );
        assert!(asked(&[], &["http://a/load.js?m=main&v=2"]).lacks_more_than(&bundle));
    }
}
