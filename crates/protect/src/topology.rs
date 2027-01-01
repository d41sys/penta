//! Secret Blast-Radius Topology Mapper (TruffleHog 2026 Topology pattern).

use std::collections::BTreeSet;

use domain::{AssetGraph, AssetKind, AssetNode};
use serde::{Deserialize, Serialize};
use serde_json::json;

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::{ScanSurface, SecretScanner};

    #[test]
    fn maps_leaked_secrets_into_blast_radius_graph() {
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
    }

    #[test]
    fn blast_radius_deduplicates_overlapping_targets() {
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
    }
}
