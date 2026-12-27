//! Scope-gated non-AI asset auto-enrichment (DNS resolution + passive HTTP fingerprinting)
//! inspired by ARTEX (`enrich/enrich.go`). Writes discovered IPs, origins, and security header
//! posture directly back into the `penta-core` Asset Graph.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use domain::{Actor, AssetKind, AssetNode, EventBus, EventKind, HeaderList, WorkspaceStore};
use policy::{ActionRisk, PinnedResolver, PolicyDecision, ScopePolicy};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::Semaphore;
use url::Url;

use crate::dial;
use crate::replay::{ReplayError, ReplayRequest, replay_request};
use crate::upstream::Upstream;

/// Default TTL (seconds) before a previously enriched host is eligible for re-enrichment.
pub const DEFAULT_AUTO_ENRICH_TTL_SECS: u64 = 300;
/// Upper bound on `AutoEnricherConfig::ttl_secs` (24 hours).
pub const MAX_AUTO_ENRICH_TTL_SECS: u64 = 86_400;
/// Default maximum number of cached host timestamps held by `AutoEnricher`.
pub const DEFAULT_AUTO_ENRICH_MAX_CACHE_ENTRIES: usize = 1024;
/// Hard upper bound on `AutoEnricherConfig::max_cache_entries`.
pub const MAX_AUTO_ENRICH_CACHE_ENTRIES: usize = 16_384;
/// Default maximum concurrent enrichments permitted by `AutoEnricher`.
pub const DEFAULT_AUTO_ENRICH_MAX_CONCURRENCY: usize = 4;
/// Hard upper bound on `AutoEnricherConfig::max_concurrency`.
pub const MAX_AUTO_ENRICH_CONCURRENCY: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetEnrichmentResult {
    pub target_url: String,
    pub host: String,
    pub resolved_ips: Vec<String>,
    pub status_code: Option<u16>,
    pub title: Option<String>,
    pub server_header: Option<String>,
    pub missing_security_headers: Vec<String>,
    pub nodes_added: usize,
    pub edges_added: usize,
}

/// Alias for `AssetEnrichmentResult`.
pub type EnrichmentResult = AssetEnrichmentResult;

/// Bounded configuration for scope-gated background `AutoEnricher`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoEnricherConfig {
    pub ttl_secs: u64,
    pub max_cache_entries: usize,
    pub max_concurrency: usize,
}

impl Default for AutoEnricherConfig {
    fn default() -> Self {
        Self {
            ttl_secs: DEFAULT_AUTO_ENRICH_TTL_SECS,
            max_cache_entries: DEFAULT_AUTO_ENRICH_MAX_CACHE_ENTRIES,
            max_concurrency: DEFAULT_AUTO_ENRICH_MAX_CONCURRENCY,
        }
    }
}

impl AutoEnricherConfig {
    /// Clamp TTL, cache size, and concurrency strictly within safe operational bounds.
    #[must_use]
    pub fn clamped(self) -> Self {
        Self {
            ttl_secs: self.ttl_secs.min(MAX_AUTO_ENRICH_TTL_SECS),
            max_cache_entries: self
                .max_cache_entries
                .clamp(1, MAX_AUTO_ENRICH_CACHE_ENTRIES),
            max_concurrency: self.max_concurrency.clamp(1, MAX_AUTO_ENRICH_CONCURRENCY),
        }
    }
}

#[derive(Debug, Default)]
struct AutoEnricherCache {
    last_enriched: HashMap<String, Instant>,
    in_flight: HashSet<String>,
}

struct InFlightGuard {
    cache: Arc<Mutex<AutoEnricherCache>>,
    host_key: Option<String>,
}

impl InFlightGuard {
    fn disarm(&mut self) {
        self.host_key = None;
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if let Some(key) = self.host_key.take() {
            let mut guard = self
                .cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.in_flight.remove(&key);
        }
    }
}

/// Thread-safe, scope-gated, TTL-cached, and concurrency-bounded background asset enricher.
#[derive(Debug, Clone)]
pub struct AutoEnricher {
    config: AutoEnricherConfig,
    store: WorkspaceStore,
    bus: Option<EventBus>,
    cache: Arc<Mutex<AutoEnricherCache>>,
    semaphore: Arc<Semaphore>,
}

impl AutoEnricher {
    /// Construct a new bounded `AutoEnricher` backed by `store` and an optional `EventBus`.
    #[must_use]
    pub fn new(config: AutoEnricherConfig, store: WorkspaceStore, bus: Option<EventBus>) -> Self {
        let clamped = config.clamped();
        Self {
            config: clamped,
            store,
            bus,
            cache: Arc::new(Mutex::new(AutoEnricherCache::default())),
            semaphore: Arc::new(Semaphore::new(clamped.max_concurrency)),
        }
    }

    /// Return the clamped effective configuration.
    #[must_use]
    pub const fn config(&self) -> AutoEnricherConfig {
        self.config
    }

    /// Return the current number of cached host entries.
    #[must_use]
    pub fn cached_host_count(&self) -> usize {
        self.lock_cache().last_enriched.len()
    }

    /// Verify that `host` is allowed by `scope` (and not denied or blocked by SSRF IP rules)
    /// and is either unseen or past `ttl_secs` and not currently being enriched.
    #[must_use]
    pub fn should_enrich(&self, host: &str, scope: &ScopePolicy) -> bool {
        let key = normalize_host_key(host);
        if key.is_empty() || !is_host_allowed_for_enrichment(&key, scope) {
            return false;
        }
        let guard = self.lock_cache();
        if guard.in_flight.contains(&key) {
            return false;
        }
        let ttl = Duration::from_secs(self.config.ttl_secs);
        match guard.last_enriched.get(&key) {
            Some(ts) => ts.elapsed() >= ttl,
            None => true,
        }
    }

    /// Deduplicate concurrent/recent enrichments for the host in `url` and, when allowed by
    /// `scope` and due past TTL, execute `enrich_asset_target` under the concurrency semaphore.
    ///
    /// Returns `None` if the target is invalid, out-of-scope/denied, recently enriched within
    /// `ttl_secs`, or already being enriched concurrently.
    pub async fn enrich_if_needed(
        &self,
        url: &str,
        scope: &ScopePolicy,
    ) -> Option<Result<AssetEnrichmentResult, String>> {
        let (normalized, parsed) = normalize_target_url(url).ok()?;
        let host_key = host_key_from_url(&parsed)?;
        if !is_host_allowed_for_enrichment(&host_key, scope) {
            return None;
        }

        let ttl = Duration::from_secs(self.config.ttl_secs);
        {
            let mut guard = self.lock_cache();
            if guard.in_flight.contains(&host_key) {
                return None;
            }
            if let Some(ts) = guard.last_enriched.get(&host_key)
                && ts.elapsed() < ttl
            {
                return None;
            }
            guard.in_flight.insert(host_key.clone());
        }

        let mut in_flight_guard = InFlightGuard {
            cache: Arc::clone(&self.cache),
            host_key: Some(host_key.clone()),
        };

        let Ok(_permit) = self.semaphore.acquire().await else {
            return None;
        };

        let result = enrich_asset_target(&normalized, scope, &self.store, self.bus.as_ref()).await;

        {
            let mut guard = self.lock_cache();
            guard.in_flight.remove(&host_key);
            in_flight_guard.disarm();
            if result.is_ok() {
                record_enriched_host(
                    &mut guard,
                    host_key,
                    Instant::now(),
                    ttl,
                    self.config.max_cache_entries,
                );
            }
        }

        Some(result)
    }

    fn lock_cache(&self) -> MutexGuard<'_, AutoEnricherCache> {
        self.cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

fn normalize_host_key(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn host_key_from_url(parsed: &Url) -> Option<String> {
    let host = parsed.host_str()?;
    let normalized = normalize_host_key(host);
    if normalized.is_empty() {
        return None;
    }
    Some(match parsed.port() {
        Some(port) => format!("{normalized}:{port}"),
        None => normalized,
    })
}

fn extract_bare_ip(host_key: &str) -> Option<IpAddr> {
    if let Some(bracketed) = host_key.strip_prefix('[') {
        let inner = bracketed.split(']').next()?;
        return inner.parse::<IpAddr>().ok();
    }
    if let Ok(ip) = host_key.parse::<IpAddr>() {
        return Some(ip);
    }
    let (host_part, _port) = host_key.rsplit_once(':')?;
    host_part.parse::<IpAddr>().ok()
}

fn is_host_allowed_for_enrichment(host_key: &str, scope: &ScopePolicy) -> bool {
    if scope.evaluate_host(host_key, ActionRisk::Passive) != PolicyDecision::Allow {
        return false;
    }
    if let Some(ip) = extract_bare_ip(host_key)
        && !scope.is_dial_ip_allowed(ip)
    {
        return false;
    }
    true
}

fn record_enriched_host(
    cache: &mut AutoEnricherCache,
    host_key: String,
    now: Instant,
    ttl: Duration,
    max_entries: usize,
) {
    if !cache.last_enriched.contains_key(&host_key) && cache.last_enriched.len() >= max_entries {
        cache
            .last_enriched
            .retain(|_, ts| now.saturating_duration_since(*ts) < ttl);
        while cache.last_enriched.len() >= max_entries {
            let oldest_key = cache
                .last_enriched
                .iter()
                .min_by_key(|(_, ts)| *ts)
                .map(|(k, _)| k.clone());
            match oldest_key {
                Some(k) => {
                    cache.last_enriched.remove(&k);
                }
                None => break,
            }
        }
    }
    cache.last_enriched.insert(host_key, now);
}

const RECOMMENDED_SECURITY_HEADERS: &[&str] = &[
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
];

/// Normalize and validate an enrichment target, rejecting non-HTTP(S) schemes cleanly.
fn normalize_target_url(raw_target: &str) -> Result<(String, Url), String> {
    let trimmed = raw_target.trim();
    if trimmed.is_empty() {
        return Err("target URL is empty".to_string());
    }

    let normalized = if let Some((scheme, _)) = trimmed.split_once("://") {
        if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
            return Err(format!(
                "disallowed URL scheme '{scheme}'; only http/https are supported"
            ));
        }
        trimmed.to_string()
    } else if !trimmed.starts_with('[')
        && let Some((prefix, rest)) = trimmed.split_once(':')
        && !prefix.is_empty()
        && prefix.chars().all(|c| c.is_ascii_alphabetic())
        && !rest.chars().next().is_some_and(|c| c.is_ascii_digit())
    {
        return Err(format!(
            "disallowed URL scheme '{prefix}'; only http/https are supported"
        ));
    } else {
        format!("http://{trimmed}")
    };

    let parsed = Url::parse(&normalized).map_err(|e| format!("invalid target URL: {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!(
            "disallowed URL scheme '{}'; only http/https are supported",
            parsed.scheme()
        ));
    }
    Ok((parsed.as_str().to_string(), parsed))
}

/// Resolve an authorized host via `PinnedResolver`, probe it passively via `replay_request`,
/// and persist discovered origin, IP, and security-header metadata into the Asset Graph.
pub async fn enrich_asset_target(
    raw_target: &str,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    bus: Option<&EventBus>,
) -> Result<AssetEnrichmentResult, String> {
    let (normalized, parsed) = normalize_target_url(raw_target)?;
    let host = parsed
        .host_str()
        .ok_or_else(|| "target URL missing host".to_string())?
        .to_string();
    let port = parsed.port_or_known_default().unwrap_or(80);

    let resolver = PinnedResolver::from_system().map_err(|e| e.to_string())?;
    let upstream = Upstream::load(store)?;
    let route = dial::route(
        policy,
        &resolver,
        None,
        &upstream,
        &host,
        port,
        ActionRisk::Passive,
    )
    .await
    .map_err(|e| format!("scope/DNS check blocked enrichment: {e}"))?;
    // Empty when only an upstream proxy resolves the name.
    let resolved_ips: Vec<String> = route.addrs().iter().map(|a| a.ip().to_string()).collect();

    let req = ReplayRequest {
        method: "GET".to_string(),
        url: normalized.clone(),
        headers: HeaderList::new(),
        body: Vec::new(),
    };

    let (status_code, title, server_header, missing_security_headers) =
        match replay_request(&req, policy, store, None, bus).await {
            Ok(resp) => {
                let server = resp
                    .headers
                    .get("server")
                    .or_else(|| resp.headers.get("x-powered-by"))
                    .map(str::to_string);
                let missing: Vec<String> = RECOMMENDED_SECURITY_HEADERS
                    .iter()
                    .filter(|h| !resp.headers.contains(h))
                    .map(|h| (*h).to_string())
                    .collect();
                let page_title = extract_html_title(&resp.body_utf8);
                (Some(resp.status_code), page_title, server, missing)
            }
            Err(ReplayError::PolicyDenied(reason)) => {
                return Err(format!("policy denied enrichment probe: {reason}"));
            }
            Err(err @ (ReplayError::Unrecorded { .. } | ReplayError::Vault(_))) => {
                return Err(err.to_string());
            }
            Err(_) => (None, None, None, Vec::new()),
        };

    let now = now_ms();
    let origin_id = format!("origin:{host}:{port}");
    let mut nodes_added = 0;
    let mut edges_added = 0;

    store
        .upsert_asset(
            &AssetNode {
                id: origin_id.clone(),
                kind: AssetKind::Origin,
                label: format!("{}://{host}:{port}", parsed.scheme()),
                metadata: json!({
                    "host": host,
                    "port": port,
                    "resolved_ips": resolved_ips,
                    "status_code": status_code,
                    "title": title,
                    "server": server_header,
                    "missing_security_headers": missing_security_headers,
                    "enriched_at_ms": now,
                }),
            },
            now,
        )
        .map_err(|e| e.to_string())?;
    nodes_added += 1;

    for ip in &resolved_ips {
        let ip_id = format!("ip:{ip}");
        store
            .upsert_asset(
                &AssetNode {
                    id: ip_id.clone(),
                    kind: AssetKind::Host,
                    label: ip.clone(),
                    metadata: json!({ "source": "dns_enrichment", "host": host }),
                },
                now,
            )
            .map_err(|e| e.to_string())?;
        nodes_added += 1;

        store
            .add_asset_edge(&origin_id, &ip_id, "resolves_to")
            .map_err(|e| e.to_string())?;
        edges_added += 1;
    }

    if let Some(ev_bus) = bus {
        ev_bus.publish(
            Actor::System,
            EventKind::AssetDiscovered,
            format!(
                "Enriched {host}:{port} ({} IP(s), HTTP {})",
                resolved_ips.len(),
                status_code.map_or_else(|| "n/a".to_string(), |s| s.to_string())
            ),
        );
    }

    Ok(AssetEnrichmentResult {
        target_url: normalized,
        host,
        resolved_ips,
        status_code,
        title,
        server_header,
        missing_security_headers,
        nodes_added,
        edges_added,
    })
}

fn extract_html_title(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let mut search_from = 0;
    while let Some(rel) = lower[search_from..].find("<title") {
        let tag_start = search_from + rel;
        let after_name = tag_start + "<title".len();
        let next_byte = lower.as_bytes().get(after_name).copied();
        if !matches!(next_byte, Some(b'>' | b' ' | b'\t' | b'\r' | b'\n' | b'/')) {
            search_from = after_name;
            continue;
        }
        let open_end_rel = lower[after_name..].find('>')?;
        let content_start = after_name + open_end_rel + 1;
        let close_rel = lower[content_start..].find("</title")?;
        let title = html.get(content_start..content_start + close_rel)?.trim();
        return if title.is_empty() {
            None
        } else {
            Some(title.chars().take(120).collect())
        };
    }
    None
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(0))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn enriches_scoped_origin_and_writes_nodes_and_edges_to_graph()
    -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = vec![0_u8; 4096];
                let _ = sock.read(&mut buf).await;
                let body = "<html><head><title lang=\"en\" data-rh=\"true\">Penta Target</title></head><body>ok</body></html>";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nServer: nginx/1.27\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let store = WorkspaceStore::open_in_memory()?;
        let bus = EventBus::new();

        let res = enrich_asset_target(&format!("  HTTP://{addr}/  "), &policy, &store, Some(&bus))
            .await
            .map_err(std::io::Error::other)?;
        assert_eq!(res.status_code, Some(200));
        assert_eq!(res.title.as_deref(), Some("Penta Target"));
        assert_eq!(res.server_header.as_deref(), Some("nginx/1.27"));
        assert_eq!(res.resolved_ips, vec!["127.0.0.1".to_string()]);
        assert!(res.nodes_added >= 2);
        assert!(res.edges_added >= 1);

        let graph = store.load_asset_graph()?.export_snapshot();
        assert!(graph.nodes.len() >= 2);
        assert!(graph.edges.iter().any(|e| e.relation == "resolves_to"));
        let origin = graph
            .nodes
            .iter()
            .find(|n| n.kind == AssetKind::Origin)
            .ok_or("missing origin node")?;
        assert_eq!(origin.metadata["host"], "127.0.0.1");
        assert_eq!(origin.metadata["port"], addr.port());
        assert_eq!(origin.metadata["resolved_ips"], json!(["127.0.0.1"]));
        Ok(())
    }

    #[test]
    fn normalizes_schemes_rejects_non_http_and_extracts_attributed_titles() -> Result<(), String> {
        assert!(normalize_target_url("file:///etc/passwd").is_err());
        assert!(normalize_target_url("ftp://example.com").is_err());
        assert!(normalize_target_url("javascript:alert(1)").is_err());
        assert!(normalize_target_url("   ").is_err());

        let (norm, parsed) = normalize_target_url("  HTTPS://Example.COM/path  ")?;
        assert_eq!(parsed.scheme(), "https");
        assert!(norm.starts_with("https://example.com/path"));

        let (bare, bare_url) = normalize_target_url("example.com:8080/health")?;
        assert_eq!(bare_url.scheme(), "http");
        assert_eq!(bare, "http://example.com:8080/health");

        assert_eq!(
            extract_html_title("<titlebar>skip</titlebar><TITLE id=\"t1\">Real Title</TITLE>"),
            Some("Real Title".to_string())
        );
        Ok(())
    }
}
