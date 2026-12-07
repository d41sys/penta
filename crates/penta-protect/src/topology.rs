//! Secret Blast-Radius Topology Mapper (TruffleHog 2026 Topology pattern) and Optional
//! Infisical Sync Adapter (`Infisical/infisical` Universal Auth interop).

use penta_core::{AssetGraph, AssetKind, AssetNode};
use penta_policy::{ActionRisk, PolicyDecision, ScopePolicy};
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;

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
    let mut total_reachable = 0usize;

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
            total_reachable += 1;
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
        total_reachable_targets: total_reachable,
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

/// Validate and build an Infisical Universal Auth sync plan strictly gated by `ScopePolicy`.
pub fn build_infisical_sync_plan(
    cfg: &InfisicalSyncConfig,
    policy: &ScopePolicy,
) -> Result<InfisicalSyncPlan, InfisicalSyncError> {
    let base = cfg.base_url.trim().trim_end_matches('/');
    if base.is_empty() || cfg.project_id.trim().is_empty() || cfg.environment.trim().is_empty() {
        return Err(InfisicalSyncError::InvalidConfig(
            "base_url, project_id, and environment are required".to_string(),
        ));
    }
    let auth_endpoint = format!("{base}/api/v1/auth/universal-auth/login");
    if let PolicyDecision::Deny { reason } =
        policy.evaluate_url(&auth_endpoint, ActionRisk::Passive)
    {
        return Err(InfisicalSyncError::ScopeDenied(reason));
    }
    let path = if cfg.secret_path.trim().is_empty() {
        "/"
    } else {
        cfg.secret_path.trim()
    };
    let secrets_endpoint = format!(
        "{base}/api/v3/secrets/raw?workspaceId={}&environment={}&secretPath={path}",
        cfg.project_id.trim(),
        cfg.environment.trim()
    );
    Ok(InfisicalSyncPlan {
        auth_endpoint,
        secrets_endpoint,
        project_id: cfg.project_id.trim().to_string(),
        environment: cfg.environment.trim().to_string(),
        secret_path: path.to_string(),
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InfisicalSyncOutcome {
    pub synced_count: usize,
    pub synced_keys: Vec<String>,
}

/// Live Universal Auth HTTP sync from a self-hosted or cloud `Infisical/infisical` server into
/// Penta's encrypted `SecretVault`, strictly gated by `ScopePolicy` and sealed under `default_bundle`.
pub async fn sync_from_infisical(
    cfg: &InfisicalSyncConfig,
    client_id: &str,
    client_secret: &str,
    policy: &ScopePolicy,
    vault: &mut crate::vault::SecretVault,
    default_bundle: &crate::vault::AccessBundle,
) -> Result<InfisicalSyncOutcome, InfisicalSyncError> {
    let plan = build_infisical_sync_plan(cfg, policy)?;
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(20))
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
    if !login_resp.status().is_success() {
        return Err(InfisicalSyncError::Http(format!(
            "Universal Auth login failed with HTTP {}",
            login_resp.status()
        )));
    }
    let login_json: serde_json::Value = login_resp
        .json()
        .await
        .map_err(|e| InfisicalSyncError::Http(e.to_string()))?;
    let access_token = login_json
        .get("accessToken")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            InfisicalSyncError::Http("missing accessToken in login response".to_string())
        })?;

    let sec_resp = client
        .get(&plan.secrets_endpoint)
        .bearer_auth(access_token)
        .send()
        .await
        .map_err(|e| InfisicalSyncError::Http(e.to_string()))?;
    if !sec_resp.status().is_success() {
        return Err(InfisicalSyncError::Http(format!(
            "secret fetch failed with HTTP {}",
            sec_resp.status()
        )));
    }
    let sec_json: serde_json::Value = sec_resp
        .json()
        .await
        .map_err(|e| InfisicalSyncError::Http(e.to_string()))?;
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
}
