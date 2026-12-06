//! Scope-gated non-AI asset auto-enrichment (DNS resolution + passive HTTP fingerprinting)
//! inspired by ARTEX (`enrich/enrich.go`). Writes discovered IPs, origins, and security header
//! posture directly back into the `penta-core` Asset Graph.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use penta_core::{Actor, AssetKind, AssetNode, EventBus, EventKind, WorkspaceStore};
use penta_policy::{ActionRisk, PinnedResolver, ScopePolicy};
use serde::{Deserialize, Serialize};
use serde_json::json;
use url::Url;

use crate::replay::{ReplayError, ReplayRequest, replay_request};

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
    let addrs = resolver
        .resolve_and_pin(policy, &host, port, ActionRisk::Passive)
        .await
        .map_err(|e| format!("scope/DNS check blocked enrichment: {e}"))?;
    let resolved_ips: Vec<String> = addrs.iter().map(|a| a.ip().to_string()).collect();

    let req = ReplayRequest {
        method: "GET".to_string(),
        url: normalized.clone(),
        headers: BTreeMap::new(),
        body: Vec::new(),
    };

    let (status_code, title, server_header, missing_security_headers) =
        match replay_request(&req, policy, store, None, bus).await {
            Ok(resp) => {
                let lower_headers: BTreeMap<String, String> = resp
                    .headers
                    .iter()
                    .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
                    .collect();
                let server = lower_headers
                    .get("server")
                    .or_else(|| lower_headers.get("x-powered-by"))
                    .cloned();
                let missing: Vec<String> = RECOMMENDED_SECURITY_HEADERS
                    .iter()
                    .filter(|h| !lower_headers.contains_key(**h))
                    .map(|h| (*h).to_string())
                    .collect();
                let page_title = extract_html_title(&resp.body_utf8);
                (Some(resp.status_code), page_title, server, missing)
            }
            Err(ReplayError::PolicyDenied(reason)) => {
                return Err(format!("policy denied enrichment probe: {reason}"));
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
