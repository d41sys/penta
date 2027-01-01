//! Content discovery: guesses unlinked files and directories under a base URL.
//!
//! Each directory is fingerprinted first with two random names, so servers that answer every
//! path with the same "not found" page (soft 404s) don't flood the results. Found directories
//! are searched again up to `max_depth`. Every request goes through the scope-gated replay path
//! and is recorded as Discovery traffic.

use std::collections::{BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};

use futures_util::StreamExt as _;
use policy::{ActionRisk, PolicyDecision};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::active::{AuditRequest, canary};
use crate::intruder::{AttackContext, AttackControl};
use crate::replay::{
    ForeignHost, Refusals, ReplayError, ReplayOptions, ReplayRequest, replay_with_options,
};
use crate::scan_report::{Untested, UntestedReason};
use crate::suite::ToolSource;

pub const MAX_DISCOVERY_REQUESTS: usize = 100_000;
const MAX_DISCOVERY_CONCURRENCY: usize = 32;

/// Penta's built-in starter list: common application, admin, backup and metadata names.
pub const BUILTIN_WORDLIST: &[&str] = &[
    ".env",
    ".git/HEAD",
    ".git/config",
    ".svn/entries",
    ".hg/store",
    ".DS_Store",
    ".htaccess",
    ".htpasswd",
    ".well-known/security.txt",
    ".well-known/openid-configuration",
    "admin",
    "administrator",
    "admin.php",
    "adminer.php",
    "api",
    "api/v1",
    "api/v2",
    "api-docs",
    "app",
    "assets",
    "auth",
    "backup",
    "backups",
    "backup.zip",
    "backup.tar.gz",
    "bin",
    "cgi-bin",
    "config",
    "config.json",
    "config.php",
    "config.yml",
    "console",
    "dashboard",
    "data",
    "db",
    "debug",
    "default",
    "dev",
    "docs",
    "download",
    "downloads",
    "dump.sql",
    "env",
    "error_log",
    "export",
    "files",
    "graphql",
    "graphiql",
    "health",
    "healthz",
    "home",
    "images",
    "img",
    "include",
    "includes",
    "index.php",
    "info.php",
    "install",
    "internal",
    "js",
    "lib",
    "log",
    "logs",
    "login",
    "logout",
    "manage",
    "management",
    "metrics",
    "monitor",
    "old",
    "panel",
    "phpinfo.php",
    "phpmyadmin",
    "portal",
    "private",
    "register",
    "reset",
    "robots.txt",
    "server-status",
    "server-info",
    "service",
    "services",
    "settings",
    "setup",
    "signin",
    "signup",
    "sitemap.xml",
    "source",
    "sql",
    "staging",
    "stats",
    "status",
    "storage",
    "swagger",
    "swagger.json",
    "swagger-ui",
    "openapi.json",
    "system",
    "temp",
    "test",
    "tests",
    "tmp",
    "upload",
    "uploads",
    "user",
    "users",
    "v1",
    "v2",
    "vendor",
    "web.config",
    "wp-admin",
    "wp-login.php",
    "wp-content",
    "www",
    "xmlrpc.php",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryConfig {
    /// Directory to start in, e.g. `https://app.test/` or `https://app.test/static/`.
    pub base_url: String,
    /// Names to try; empty uses [`BUILTIN_WORDLIST`].
    #[serde(default)]
    pub wordlist: Vec<String>,
    /// Extensions appended to names without one (e.g. `php`, `bak`); the bare name is always tried.
    #[serde(default)]
    pub extensions: Vec<String>,
    /// How many levels below the base directory to search found directories.
    #[serde(default = "default_depth")]
    pub max_depth: usize,
    #[serde(default = "default_max_requests")]
    pub max_requests: usize,
    #[serde(default = "default_concurrency")]
    pub concurrency: usize,
}

const fn default_depth() -> usize {
    1
}
const fn default_max_requests() -> usize {
    5_000
}
const fn default_concurrency() -> usize {
    8
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredPath {
    pub url: String,
    pub status: u16,
    pub length: usize,
    pub is_directory: bool,
    pub location: Option<String>,
    pub traffic_id: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DiscoveryEvent {
    Directory { url: String, candidates: usize },
    Found { item: DiscoveredPath },
    Progress { requests_sent: usize },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryReport {
    pub found: Vec<DiscoveredPath>,
    pub directories_scanned: usize,
    pub requests_sent: usize,
    pub stopped: bool,
    pub error: Option<String>,
    /// `error` says History could not record a request that was sent: nothing more is to be
    /// sent.
    pub history_failed: bool,
    /// How many requests scope or a `Host` rule refused, and why the first one was.
    pub warning: Option<String>,
    /// Paths that got no answer or were not sent, and directories nothing can be said of.
    #[serde(default)]
    pub untested: Untested,
}

struct Reply {
    status: u16,
    body: String,
    location: Option<String>,
    traffic_id: i64,
}

/// What "not found" looks like in one directory.
struct NotFound {
    status: u16,
    length: usize,
}

impl NotFound {
    fn matches(&self, reply: &Reply, name: &str) -> bool {
        if reply.status == 404 {
            return true;
        }
        let length = reply.body.len() - reply.body.matches(name).count() * name.len();
        reply.status == self.status && length.abs_diff(self.length) <= 32.max(self.length / 20)
    }
}

fn candidate_names(cfg: &DiscoveryConfig) -> Vec<String> {
    let words: Vec<String> = if cfg.wordlist.is_empty() {
        BUILTIN_WORDLIST.iter().map(|w| (*w).to_string()).collect()
    } else {
        cfg.wordlist.clone()
    };
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for word in words {
        let word = word.trim().trim_start_matches('/').to_string();
        if word.is_empty() || word.starts_with('#') {
            continue;
        }
        let has_ext = word
            .rsplit('/')
            .next()
            .is_some_and(|last| last.contains('.'));
        let mut variants = vec![word.clone()];
        if !has_ext {
            for ext in &cfg.extensions {
                let ext = ext.trim().trim_start_matches('.');
                if !ext.is_empty() {
                    variants.push(format!("{word}.{ext}"));
                }
            }
        }
        for v in variants {
            if seen.insert(v.clone()) {
                out.push(v);
            }
        }
    }
    out
}

/// A name no real application uses; unique per call.
fn random_name() -> String {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    canary(&format!("missing{n}"))
}

/// What a GET came to.
enum Fetched {
    Reply(Reply),
    /// It was sent, and nothing came back.
    NoAnswer,
    /// Scope or a `Host` rule refused it, or the run was stopped.
    NotSent,
}

fn get_of(url: &Url) -> AuditRequest {
    AuditRequest {
        method: "GET".into(),
        url: url.to_string(),
        headers: Default::default(),
        body: Vec::new(),
    }
}

/// A GET of `url`; the error says why a request that was sent is missing from History.
async fn fetch(
    ctx: AttackContext<'_>,
    control: &AttackControl,
    url: &str,
    refused: &Refusals,
) -> Result<Fetched, String> {
    if let PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } =
        ctx.policy.evaluate_url(url, ActionRisk::Active)
    {
        refused.note(reason);
        return Ok(Fetched::NotSent);
    }
    let Some(host) = Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
    else {
        return Ok(Fetched::NotSent);
    };
    let Some(_slot) = control.paced(ctx.pacer, &host).await else {
        return Ok(Fetched::NotSent);
    };
    let req = ReplayRequest {
        method: "GET".into(),
        url: url.to_string(),
        headers: Default::default(),
        body: Vec::new(),
    };
    let options = ReplayOptions {
        blobs: ctx.blobs,
        bus: ctx.bus,
        tool_source: ToolSource::Discovery,
        foreign_host: ForeignHost::IfInScope,
        ..ReplayOptions::default()
    };
    let resp = match control
        .in_flight(replay_with_options(&req, ctx.policy, ctx.store, options))
        .await
    {
        Ok(resp) => resp,
        Err(err @ (ReplayError::Unrecorded { .. } | ReplayError::Vault(_))) => {
            return Err(err.to_string());
        }
        Err(err) => {
            if let ReplayError::PolicyDenied(reason) = err {
                refused.note(reason);
                return Ok(Fetched::NotSent);
            }
            return Ok(Fetched::NoAnswer);
        }
    };
    ctx.pacer
        .record_status(&host, resp.status_code, resp.headers.get("retry-after"));
    let location = resp.headers.get("location").map(str::to_string);
    Ok(Fetched::Reply(Reply {
        status: resp.status_code,
        body: resp.body_utf8,
        location,
        traffic_id: resp.traffic_id,
    }))
}

fn directory_of(base: &str) -> Option<Url> {
    let mut url = Url::parse(base).ok()?;
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    url.set_query(None);
    url.set_fragment(None);
    if !url.path().ends_with('/') {
        let path = format!("{}/", url.path());
        url.set_path(&path);
    }
    Some(url)
}

/// A hit that names a directory: a redirect to the same path with a trailing slash, or a
/// forbidden/listing response for an extensionless name.
fn looks_like_directory(name: &str, reply: &Reply) -> bool {
    if name
        .rsplit('/')
        .next()
        .is_some_and(|last| last.contains('.'))
    {
        return false;
    }
    match reply.status {
        301 | 302 | 307 | 308 => reply
            .location
            .as_deref()
            .is_some_and(|loc| loc.trim_end().ends_with(&format!("{name}/"))),
        401 | 403 => true,
        _ => false,
    }
}

pub async fn run_content_discovery<F>(
    cfg: &DiscoveryConfig,
    ctx: AttackContext<'_>,
    control: &AttackControl,
    mut on_event: F,
) -> DiscoveryReport
where
    F: FnMut(DiscoveryEvent),
{
    let _work = policy::stop::begin(policy::stop::WorkKind::Crawl);
    let mut report = DiscoveryReport::default();
    let Some(root) = directory_of(&cfg.base_url) else {
        report.error = Some(format!("not an http(s) URL: {}", cfg.base_url));
        return report;
    };
    if let PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } = ctx
        .policy
        .evaluate_action_risk(ActionRisk::Active, "content_discovery")
    {
        report.error = Some(reason);
        return report;
    }
    if !matches!(
        ctx.policy.evaluate_url(root.as_str(), ActionRisk::Active),
        PolicyDecision::Allow
    ) {
        report.error = Some(format!("{root} is out of scope"));
        return report;
    }
    let names = candidate_names(cfg);
    let budget = cfg.max_requests.clamp(1, MAX_DISCOVERY_REQUESTS);
    let concurrency = cfg.concurrency.clamp(1, MAX_DISCOVERY_CONCURRENCY);
    let mut queue = VecDeque::from([(root, 0usize)]);
    let mut visited = BTreeSet::new();
    let refused = Refusals::default();
    let refused = &refused;

    while let Some((dir, depth)) = queue.pop_front() {
        if control.is_stopped() || report.history_failed || report.requests_sent >= budget {
            break;
        }
        if !visited.insert(dir.to_string()) {
            continue;
        }
        report.directories_scanned += 1;
        on_event(DiscoveryEvent::Directory {
            url: dir.to_string(),
            candidates: names.len(),
        });
        // Fingerprint "not found" for bare names and for names with an extension.
        let mut not_found = Vec::new();
        let mut unknown = None;
        for probe in [random_name(), format!("{}.html", random_name())] {
            let Ok(url) = dir.join(&probe) else { continue };
            report.requests_sent += 1;
            let mut fetched = fetch(ctx, control, url.as_str(), refused).await;
            // The whole directory rests on this answer: one lost connection is not enough.
            if matches!(fetched, Ok(Fetched::NoAnswer)) && !control.is_stopped() {
                report.requests_sent += 1;
                fetched = fetch(ctx, control, url.as_str(), refused).await;
            }
            match fetched {
                Ok(Fetched::Reply(reply)) => {
                    let length =
                        reply.body.len() - reply.body.matches(&probe).count() * probe.len();
                    not_found.push(NotFound {
                        status: reply.status,
                        length,
                    });
                }
                Ok(Fetched::NoAnswer) => unknown = Some(UntestedReason::NoAnswer),
                Ok(Fetched::NotSent) => unknown = Some(UntestedReason::NotSent),
                Err(err) => {
                    report.error = Some(err);
                    report.history_failed = true;
                    break;
                }
            }
        }
        if report.history_failed {
            break;
        }
        // Without both answers a reply cannot be told from "not found": claim none.
        if let Some(reason) = unknown {
            if !control.is_stopped() {
                report.untested.add_request(&get_of(&dir), reason);
            }
            continue;
        }
        let remaining = budget.saturating_sub(report.requests_sent);
        // Owned items: a closure over `&String` makes the future non-`Send` for spawners.
        let batch: Vec<(String, Url)> = names
            .iter()
            .take(remaining)
            .filter_map(|name| Some((name.clone(), dir.join(name).ok()?)))
            .collect();
        let not_found = &not_found;
        // Set on the first unrecorded send: the requests not yet started stay unsent.
        let halted = AtomicBool::new(false);
        let halted = &halted;
        let mut in_flight = futures_util::stream::iter(batch.into_iter().map(
            |(name, url): (String, Url)| async move {
                if !control.proceed().await || halted.load(Ordering::Relaxed) {
                    return None;
                }
                let reply = fetch(ctx, control, url.as_str(), refused).await;
                if reply.is_err() {
                    halted.store(true, Ordering::Relaxed);
                }
                Some((name, url, reply))
            },
        ))
        .buffer_unordered(concurrency);
        while let Some(result) = in_flight.next().await {
            let Some((name, url, reply)) = result else {
                continue;
            };
            report.requests_sent += 1;
            let missed = match &reply {
                Ok(Fetched::NoAnswer) => Some(UntestedReason::NoAnswer),
                Ok(Fetched::NotSent) => Some(UntestedReason::NotSent),
                _ => None,
            };
            if let Some(reason) = missed.filter(|_| !control.is_stopped()) {
                report.untested.add_request(&get_of(&url), reason);
            }
            let reply = match reply {
                Ok(Fetched::Reply(reply)) => reply,
                Ok(Fetched::NoAnswer | Fetched::NotSent) => continue,
                Err(err) => {
                    report.error.get_or_insert(err);
                    report.history_failed = true;
                    continue;
                }
            };
            if not_found.iter().any(|nf| nf.matches(&reply, &name)) {
                continue;
            }
            let is_directory = looks_like_directory(&name, &reply);
            if is_directory
                && depth < cfg.max_depth
                && let Ok(sub) = dir.join(&format!("{name}/"))
            {
                queue.push_back((sub, depth + 1));
            }
            let item = DiscoveredPath {
                url: url.to_string(),
                status: reply.status,
                length: reply.body.len(),
                is_directory,
                location: reply.location,
                traffic_id: reply.traffic_id,
            };
            on_event(DiscoveryEvent::Found { item: item.clone() });
            report.found.push(item);
            if report.requests_sent % 25 == 0 {
                on_event(DiscoveryEvent::Progress {
                    requests_sent: report.requests_sent,
                });
            }
        }
    }
    report.stopped = control.is_stopped();
    on_event(DiscoveryEvent::Progress {
        requests_sent: report.requests_sent,
    });
    report.warning = refused.warning();
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidates_add_extensions_only_to_bare_names_and_dedupe() {
        let cfg = DiscoveryConfig {
            base_url: "http://t/".into(),
            wordlist: vec![
                "admin".into(),
                "/admin".into(),
                "a.txt".into(),
                "# note".into(),
                "dir/x".into(),
            ],
            extensions: vec![".bak".into(), "php".into()],
            max_depth: 1,
            max_requests: 10,
            concurrency: 1,
        };
        assert_eq!(
            candidate_names(&cfg),
            [
                "admin",
                "admin.bak",
                "admin.php",
                "a.txt",
                "dir/x",
                "dir/x.bak",
                "dir/x.php"
            ]
        );
    }

    #[test]
    fn soft_not_found_ignores_reflected_name() {
        let nf = NotFound {
            status: 200,
            length: 100,
        };
        let reply = |status, body: &str| Reply {
            status,
            body: body.into(),
            location: None,
            traffic_id: 1,
        };
        let page = "x".repeat(100);
        assert!(nf.matches(&reply(200, &format!("{page}secretname")), "secretname"));
        assert!(!nf.matches(&reply(200, &"y".repeat(400)), "secretname"));
        assert!(!nf.matches(&reply(403, &page), "secretname"));
        assert!(nf.matches(&reply(404, "anything"), "x"));
    }
}
