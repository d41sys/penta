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

use crate::replay::{ReplayRequest, replay_request};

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

/// Resolve an authorized host via `PinnedResolver`, probe it passively via `replay_request`,
/// and persist discovered origin, IP, and security-header metadata into the Asset Graph.
pub async fn enrich_asset_target(
    raw_target: &str,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    bus: Option<&EventBus>,
) -> Result<AssetEnrichmentResult, String> {
    let normalized = if raw_target.starts_with("http://") || raw_target.starts_with("https://") {
        raw_target.trim().to_string()
    } else {
        format!("http://{}", raw_target.trim())
    };
    let parsed = Url::parse(&normalized).map_err(|e| format!("invalid target URL: {e}"))?;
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
    let start = lower.find("<title>")? + 7;
    let end = lower[start..].find("</title>")?;
    let title = html.get(start..start + end)?.trim();
    if title.is_empty() {
        None
    } else {
        Some(title.chars().take(120).collect())
    }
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
                let body = "<html><head><title>Penta Target</title></head><body>ok</body></html>";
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

        let res = enrich_asset_target(&format!("http://{addr}/"), &policy, &store, Some(&bus))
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
        Ok(())
    }
}
