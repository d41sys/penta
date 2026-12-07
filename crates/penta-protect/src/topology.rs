//! Secret Blast-Radius Topology Mapper (TruffleHog 2026 Topology pattern) and Optional
//! Infisical Sync Adapter (`Infisical/infisical` Universal Auth interop).

use std::collections::BTreeSet;
use std::net::IpAddr;

use penta_core::{AssetGraph, AssetKind, AssetNode};
use penta_policy::{ActionRisk, PinnedResolver, PolicyDecision, ScopePolicy};
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;
use url::Url;
use zeroize::Zeroizing;

use crate::scanner::{FindingCategory, SecretScanHit};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlastRadiusNode {
    pub secret_asset_id: String,
    pub detector_id: String,
    pub severity: String,
    pub inferred_targets: Vec<String>,
    pub rotation_priority: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretTopologyReport {
    pub total_secrets: usize,
    pub total_reachable_targets: usize,
    pub mappings: Vec<BlastRadiusNode>,
}

/// Map discovered `SecretScanHit`s into cross-plane `AssetGraph` blast-radius edges so operators
/// immediately see which cloud accounts, VCS repos, payment APIs, or databases a leaked secret unlocks.
pub fn map_secret_blast_radius(
    hits: &[SecretScanHit],
    graph: &mut AssetGraph,
) -> SecretTopologyReport {
    let mut mappings = Vec::new();
    let mut unique_targets = BTreeSet::new();

    for hit in hits {
        let short_fp = &hit.fingerprint_blake3[..12.min(hit.fingerprint_blake3.len())];
        let secret_id = format!("secret:{}:{short_fp}", hit.detector_id);
        graph.upsert_node(AssetNode {
            id: secret_id.clone(),
            kind: AssetKind::ExposedSecret,
            label: format!("{} ({})", hit.title, hit.masked_preview),
            metadata: json!({
                "detector_id": hit.detector_id,
                "severity": hit.severity,
                "location": hit.location,
                "line": hit.line,
            }),
        });

        let (targets, target_kind, priority) = infer_blast_radius_targets(hit);
        for target_label in &targets {
            let target_id = format!(
                "target:{}",
                target_label.to_ascii_lowercase().replace(' ', "_")
            );
            graph.upsert_node(AssetNode {
                id: target_id.clone(),
                kind: target_kind,
                label: target_label.clone(),
                metadata: json!({ "inferred_from": hit.detector_id }),
            });
            graph.connect(&secret_id, &target_id, "unlocks_service");
            unique_targets.insert(target_id);
        }

        mappings.push(BlastRadiusNode {
            secret_asset_id: secret_id,
            detector_id: hit.detector_id.clone(),
            severity: hit.severity.clone(),
            inferred_targets: targets,
            rotation_priority: priority.to_string(),
        });
    }

    SecretTopologyReport {
        total_secrets: mappings.len(),
        total_reachable_targets: unique_targets.len(),
        mappings,
    }
}

fn infer_blast_radius_targets(hit: &SecretScanHit) -> (Vec<String>, AssetKind, &'static str) {
    match hit.detector_id.as_str() {
        "SEC-AWS-ACCESS-KEY" => (
            vec![
                "AWS IAM / STS".to_string(),
                "AWS S3 Buckets".to_string(),
                "AWS Secrets Manager".to_string(),
            ],
            AssetKind::CloudResource,
            "P0-IMMEDIATE",
        ),
        "SEC-GITHUB-PAT" | "SEC-GITLAB-PAT" => (
            vec![
                "Source Repositories".to_string(),
                "CI/CD Actions & Packages".to_string(),
            ],
            AssetKind::Repository,
            "P0-IMMEDIATE",
        ),
        "SEC-STRIPE-LIVE" => (
            vec!["Stripe Live Billing API".to_string()],
            AssetKind::Origin,
            "P0-IMMEDIATE",
        ),
        "SEC-DATABASE-URI" => (
            vec!["Primary Database Instance".to_string()],
            AssetKind::DatabaseInstance,
            "P0-IMMEDIATE",
        ),
        "SEC-OPENAI-KEY" | "SEC-ANTHROPIC-KEY" | "SEC-HF-TOKEN" => (
            vec!["AI Model Provider API".to_string()],
            AssetKind::AiEndpoint,
            "P1-URGENT",
        ),
        "SEC-NPM-TOKEN" | "SEC-PYPI-TOKEN" => (
            vec!["Package Registry Publish Access".to_string()],
            AssetKind::PackageDependency,
            "P0-IMMEDIATE",
        ),
        _ => match hit.category {
            FindingCategory::PiiLeak => (
                vec!["Customer PII Data Store".to_string()],
                AssetKind::DatabaseInstance,
                "P1-URGENT",
            ),
            _ => (
                vec!["Authenticated Service Endpoint".to_string()],
                AssetKind::Origin,
                "P2-HIGH",
            ),
        },
    }
}

#[derive(Debug, Error)]
pub enum InfisicalSyncError {
    #[error("Infisical endpoint denied by ScopePolicy: {0}")]
    ScopeDenied(String),
    #[error("invalid Infisical configuration: {0}")]
    InvalidConfig(String),
    #[error("Infisical HTTP transport error: {0}")]
    Http(String),
    #[error("Infisical Vault storage error: {0}")]
    Vault(String),
}

/// Configuration for optional interop with an existing self-hosted or cloud `Infisical/infisical` instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InfisicalSyncConfig {
    pub base_url: String,
    pub project_id: String,
    pub environment: String,
    pub secret_path: String,
}

/// Validated, scope-checked request plan for Infisical Universal Auth + secret sync.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InfisicalSyncPlan {
    pub auth_endpoint: String,
    pub secrets_endpoint: String,
    pub project_id: String,
    pub environment: String,
    pub secret_path: String,
}

/// Validate and build an Infisical Universal Auth sync plan strictly gated by `ScopePolicy`
/// and SSRF IP checks, with strict RFC 3986 query percent-encoding.
pub fn build_infisical_sync_plan(
    cfg: &InfisicalSyncConfig,
    policy: &ScopePolicy,
) -> Result<InfisicalSyncPlan, InfisicalSyncError> {
    let raw_base = cfg.base_url.trim();
    let project_id = cfg.project_id.trim();
    let environment = cfg.environment.trim();
    if raw_base.is_empty() || project_id.is_empty() || environment.is_empty() {
        return Err(InfisicalSyncError::InvalidConfig(
            "base_url, project_id, and environment are required".to_string(),
        ));
    }

    let parsed_base = Url::parse(raw_base)
        .map_err(|e| InfisicalSyncError::InvalidConfig(format!("invalid base_url: {e}")))?;
    if !matches!(parsed_base.scheme(), "http" | "https") {
        return Err(InfisicalSyncError::InvalidConfig(format!(
            "unsupported base_url scheme '{}'",
            parsed_base.scheme()
        )));
    }
    if !parsed_base.username().is_empty()
        || parsed_base.password().is_some()
        || parsed_base.query().is_some()
        || parsed_base.fragment().is_some()
    {
        return Err(InfisicalSyncError::InvalidConfig(
            "base_url must not contain embedded credentials, query parameters, or fragments"
                .to_string(),
        ));
    }
    let host = parsed_base
        .host_str()
        .ok_or_else(|| InfisicalSyncError::InvalidConfig("base_url missing host".to_string()))?;

    // Reject literal SSRF/private/metadata IP targets immediately before any transport step.
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>()
        && !policy.is_dial_ip_allowed(ip)
    {
        return Err(InfisicalSyncError::ScopeDenied(format!(
            "Infisical target IP {ip} is forbidden by SSRF/egress policy"
        )));
    }

    let base_path = parsed_base.path().trim_end_matches('/').to_string();
    let mut auth_url = parsed_base.clone();
    auth_url.set_path(&format!("{base_path}/api/v1/auth/universal-auth/login"));

    let path = if cfg.secret_path.trim().is_empty() {
        "/"
    } else {
        cfg.secret_path.trim()
    };
    let mut secrets_url = parsed_base;
    secrets_url.set_path(&format!("{base_path}/api/v3/secrets/raw"));
    secrets_url
        .query_pairs_mut()
        .append_pair("workspaceId", project_id)
        .append_pair("environment", environment)
        .append_pair("secretPath", path);

    for endpoint in [auth_url.as_str(), secrets_url.as_str()] {
        match policy.evaluate_url(endpoint, ActionRisk::Passive) {
            PolicyDecision::Allow => {}
            PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } => {
                return Err(InfisicalSyncError::ScopeDenied(reason));
            }
        }
    }

    Ok(InfisicalSyncPlan {
        auth_endpoint: auth_url.to_string(),
        secrets_endpoint: secrets_url.to_string(),
        project_id: project_id.to_string(),
        environment: environment.to_string(),
        secret_path: path.to_string(),
    })
}

const MAX_INFISICAL_JSON_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

async fn read_bounded_infisical_json(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<serde_json::Value, InfisicalSyncError> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(InfisicalSyncError::Http(format!(
            "Infisical JSON response Content-Length ({len} bytes) exceeded maximum limit of {max_bytes} bytes"
        )));
    }
    let mut raw = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| InfisicalSyncError::Http(e.to_string()))?
    {
        if raw.len().saturating_add(chunk.len()) > max_bytes {
            return Err(InfisicalSyncError::Http(format!(
                "Infisical JSON response exceeded maximum limit of {max_bytes} bytes"
            )));
        }
        raw.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&raw).map_err(|e| InfisicalSyncError::Http(e.to_string()))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InfisicalSyncOutcome {
    pub synced_count: usize,
    pub synced_keys: Vec<String>,
}

/// Live Universal Auth HTTP sync from a self-hosted or cloud `Infisical/infisical` server into
/// Penta's encrypted `SecretVault`, strictly gated by `ScopePolicy`, dial-time DNS pinning,
/// zero-redirect transport, and sealed under `default_bundle`.
pub async fn sync_from_infisical(
    cfg: &InfisicalSyncConfig,
    client_id: &str,
    client_secret: &str,
    policy: &ScopePolicy,
    vault: &mut crate::vault::SecretVault,
    default_bundle: &crate::vault::AccessBundle,
) -> Result<InfisicalSyncOutcome, InfisicalSyncError> {
    let plan = build_infisical_sync_plan(cfg, policy)?;
    let parsed_auth = Url::parse(&plan.auth_endpoint)
        .map_err(|e| InfisicalSyncError::InvalidConfig(e.to_string()))?;
    let host = parsed_auth.host_str().ok_or_else(|| {
        InfisicalSyncError::InvalidConfig("auth endpoint missing host".to_string())
    })?;
    let port = parsed_auth.port_or_known_default().ok_or_else(|| {
        InfisicalSyncError::InvalidConfig("auth endpoint missing known port".to_string())
    })?;

    // Resolve and validate all target IPs against ScopePolicy SSRF rules before sending credentials.
    let resolver = PinnedResolver::from_system()
        .map_err(|e| InfisicalSyncError::ScopeDenied(e.to_string()))?;
    let pinned_addrs = resolver
        .resolve_and_pin(policy, host, port, ActionRisk::Passive)
        .await
        .map_err(|e| InfisicalSyncError::ScopeDenied(e.to_string()))?;

    let mut client_builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(20));
    if host.trim_matches(['[', ']']).parse::<IpAddr>().is_err() {
        client_builder = client_builder.resolve_to_addrs(host, &pinned_addrs);
    }
    let client = client_builder
        .build()
        .map_err(|e| InfisicalSyncError::Http(e.to_string()))?;

    let login_resp = client
        .post(&plan.auth_endpoint)
        .json(&json!({
            "clientId": client_id,
            "clientSecret": client_secret,
        }))
        .send()
        .await
        .map_err(|e| InfisicalSyncError::Http(e.to_string()))?;
    if login_resp.status().is_redirection() {
        return Err(InfisicalSyncError::Http(format!(
            "Universal Auth login redirect refused (HTTP {})",
            login_resp.status()
        )));
    }
    if !login_resp.status().is_success() {
        return Err(InfisicalSyncError::Http(format!(
            "Universal Auth login failed with HTTP {}",
            login_resp.status()
        )));
    }
    let login_json =
        read_bounded_infisical_json(login_resp, MAX_INFISICAL_JSON_RESPONSE_BYTES).await?;
    let access_token = Zeroizing::new(
        login_json
            .get("accessToken")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                InfisicalSyncError::Http("missing accessToken in login response".to_string())
            })?
            .to_string(),
    );

    let sec_resp = client
        .get(&plan.secrets_endpoint)
        .bearer_auth(access_token.as_str())
        .send()
        .await
        .map_err(|e| InfisicalSyncError::Http(e.to_string()))?;
    if sec_resp.status().is_redirection() {
        return Err(InfisicalSyncError::Http(format!(
            "secret fetch redirect refused (HTTP {})",
            sec_resp.status()
        )));
    }
    if !sec_resp.status().is_success() {
        return Err(InfisicalSyncError::Http(format!(
            "secret fetch failed with HTTP {}",
            sec_resp.status()
        )));
    }
    let sec_json = read_bounded_infisical_json(sec_resp, MAX_INFISICAL_JSON_RESPONSE_BYTES).await?;
    let secrets = sec_json
        .get("secrets")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| InfisicalSyncError::Http("missing secrets array in response".to_string()))?;

    let mut synced_keys = Vec::new();
    for item in secrets {
        let Some(key_name) = item.get("secretKey").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let Some(val) = item.get("secretValue").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let folder = plan.secret_path.trim_matches('/');
        let meta = vault
            .put_secret(
                &plan.environment,
                folder,
                key_name,
                val,
                default_bundle.clone(),
            )
            .map_err(|e| InfisicalSyncError::Vault(e.to_string()))?;
        synced_keys.push(meta.canonical_key);
    }

    Ok(InfisicalSyncOutcome {
        synced_count: synced_keys.len(),
        synced_keys,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::{ScanSurface, SecretScanner};
    use crate::vault::{AccessBundle, SecretVault};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn maps_leaked_secrets_into_blast_radius_graph_and_builds_infisical_plan()
    -> Result<(), Box<dyn std::error::Error>> {
        let aws_key = format!("AKIA{}", "Z9Q2M8K7P4W1X6R3");
        let hits = SecretScanner::new().scan_text(
            &format!("AWS_ACCESS_KEY_ID={aws_key}"),
            ScanSurface::RepositoryFile,
            ".env",
            None,
            None,
        );
        let mut graph = AssetGraph::new();
        let report = map_secret_blast_radius(&hits, &mut graph);
        assert_eq!(report.total_secrets, 1);
        assert_eq!(report.total_reachable_targets, 3);
        assert!(graph.export_snapshot().edges.len() >= 3);

        let cfg = InfisicalSyncConfig {
            base_url: "https://vault.internal.local".to_string(),
            project_id: "proj-123".to_string(),
            environment: "staging".to_string(),
            secret_path: "/api".to_string(),
        };
        let deny_policy = ScopePolicy::default();
        assert!(build_infisical_sync_plan(&cfg, &deny_policy).is_err());

        let allow_policy =
            ScopePolicy::new(vec!["vault.internal.local".to_string()], vec![], false);
        let plan = build_infisical_sync_plan(&cfg, &allow_policy)?;
        assert!(
            plan.auth_endpoint
                .ends_with("/api/v1/auth/universal-auth/login")
        );
        assert!(plan.secrets_endpoint.contains("workspaceId=proj-123"));
        Ok(())
    }

    #[test]
    fn blast_radius_deduplicates_overlapping_targets_and_plan_encodes_query_and_blocks_ssrf()
    -> Result<(), Box<dyn std::error::Error>> {
        // Two distinct AWS keys unlock the same 3 AWS targets -> total_reachable_targets must be 3, not 6
        let k1 = format!("AKIA{}", "Z9Q2M8K7P4W1X6R3");
        let k2 = format!("AKIA{}", "B7N4V2C8M1L5K9J6");
        let hits = SecretScanner::new().scan_text(
            &format!("KEY1={k1}\nKEY2={k2}"),
            ScanSurface::RepositoryFile,
            ".env",
            None,
            None,
        );
        assert_eq!(hits.len(), 2);
        let mut graph = AssetGraph::new();
        let report = map_secret_blast_radius(&hits, &mut graph);
        assert_eq!(report.total_secrets, 2);
        assert_eq!(report.total_reachable_targets, 3);

        // Query injection characters in project_id, environment, and secret_path must be percent-encoded
        let policy = ScopePolicy::new(vec!["vault.internal.local".to_string()], vec![], false);
        let injected_cfg = InfisicalSyncConfig {
            base_url: "https://vault.internal.local".to_string(),
            project_id: "proj&environment=prod".to_string(),
            environment: "dev#frag".to_string(),
            secret_path: "/app?includeImports=true&x=1".to_string(),
        };
        let plan = build_infisical_sync_plan(&injected_cfg, &policy)?;
        let parsed = Url::parse(&plan.secrets_endpoint)?;
        let pairs: Vec<(String, String)> = parsed
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        assert_eq!(
            pairs,
            vec![
                (
                    "workspaceId".to_string(),
                    "proj&environment=prod".to_string()
                ),
                ("environment".to_string(), "dev#frag".to_string()),
                (
                    "secretPath".to_string(),
                    "/app?includeImports=true&x=1".to_string()
                ),
            ]
        );
        assert!(parsed.fragment().is_none());

        // SSRF metadata IP must be denied even if placed in allowlist
        let ssrf_policy = ScopePolicy::new(vec!["169.254.169.254".to_string()], vec![], false);
        let ssrf_cfg = InfisicalSyncConfig {
            base_url: "http://169.254.169.254".to_string(),
            project_id: "p".to_string(),
            environment: "prod".to_string(),
            secret_path: "/".to_string(),
        };
        assert!(matches!(
            build_infisical_sync_plan(&ssrf_cfg, &ssrf_policy),
            Err(InfisicalSyncError::ScopeDenied(_))
        ));

        // Loopback denied when allow_loopback_lab is false
        let no_lab = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], false);
        let loop_cfg = InfisicalSyncConfig {
            base_url: "http://127.0.0.1:8080".to_string(),
            project_id: "p".to_string(),
            environment: "dev".to_string(),
            secret_path: "/".to_string(),
        };
        assert!(matches!(
            build_infisical_sync_plan(&loop_cfg, &no_lab),
            Err(InfisicalSyncError::ScopeDenied(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn sync_from_infisical_refuses_http_redirects_to_prevent_credential_leakage()
    -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let srv = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = vec![0_u8; 4096];
                let _ = stream.read(&mut buf).await;
                let resp = "HTTP/1.1 302 Found\r\nLocation: http://attacker.invalid/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let policy = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);
        let cfg = InfisicalSyncConfig {
            base_url: format!("http://{addr}"),
            project_id: "proj-1".to_string(),
            environment: "staging".to_string(),
            secret_path: "/".to_string(),
        };
        let mut vault = SecretVault::generate_ephemeral();
        let bundle = AccessBundle::for_http(
            vec!["127.0.0.1".to_string()],
            vec!["GET".to_string()],
            vec!["/".to_string()],
        );
        let err = sync_from_infisical(&cfg, "cid", "csec", &policy, &mut vault, &bundle).await;
        srv.await?;
        assert!(matches!(err, Err(InfisicalSyncError::Http(msg)) if msg.contains("redirect")));
        Ok(())
    }

    #[tokio::test]
    async fn sync_from_infisical_rejects_oversized_json_responses()
    -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let srv = tokio::spawn(async move {
            // 1: oversized login JSON, 2: valid login + oversized secrets JSON
            for step in 0..3 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0_u8; 4096];
                let _ = stream.read(&mut buf).await;
                if step == 1 {
                    let body = r#"{"accessToken":"tok-valid"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                } else {
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    let chunk = vec![b'X'; 64 * 1024];
                    let hdr = format!("{:x}\r\n", chunk.len());
                    let count = (MAX_INFISICAL_JSON_RESPONSE_BYTES / chunk.len()) + 2;
                    for _ in 0..count {
                        if stream.write_all(hdr.as_bytes()).await.is_err()
                            || stream.write_all(&chunk).await.is_err()
                            || stream.write_all(b"\r\n").await.is_err()
                        {
                            break;
                        }
                    }
                    let _ = stream.write_all(b"0\r\n\r\n").await;
                }
            }
        });

        let policy = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);
        let cfg = InfisicalSyncConfig {
            base_url: format!("http://{addr}"),
            project_id: "proj-1".to_string(),
            environment: "staging".to_string(),
            secret_path: "/".to_string(),
        };
        let mut vault = SecretVault::generate_ephemeral();
        let bundle = AccessBundle::for_http(
            vec!["127.0.0.1".to_string()],
            vec!["GET".to_string()],
            vec!["/".to_string()],
        );

        let login_err =
            sync_from_infisical(&cfg, "cid", "csec", &policy, &mut vault, &bundle).await;
        assert!(
            matches!(login_err, Err(InfisicalSyncError::Http(ref msg)) if msg.contains("maximum limit")),
            "expected oversized login JSON rejection, got {login_err:?}"
        );

        let sec_err = sync_from_infisical(&cfg, "cid", "csec", &policy, &mut vault, &bundle).await;
        assert!(
            matches!(sec_err, Err(InfisicalSyncError::Http(ref msg)) if msg.contains("maximum limit")),
            "expected oversized secrets JSON rejection, got {sec_err:?}"
        );

        let _ = srv.await;
        Ok(())
    }
}
