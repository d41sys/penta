//! Secret Blast-Radius Topology Mapper (TruffleHog 2026 Topology pattern) and the import of
//! secrets from an Infisical server into the vault.

use std::collections::BTreeSet;
use std::net::IpAddr;

use domain::{AssetGraph, AssetKind, AssetNode};
use policy::{ActionRisk, PinnedResolver, PolicyDecision, ScopePolicy};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;
use url::Url;
use zeroize::Zeroizing;

use crate::scanner::{FindingCategory, SecretScanHit};
use crate::vault::{AccessBundle, ProtectVaultError, SecretVault, normalize_secret_key};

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
    #[error("the Infisical server may not be connected to: {0}")]
    ScopeDenied(String),
    #[error(
        "this workspace's data stays local, so only an Infisical server on this computer can be used"
    )]
    LocalOnly,
    #[error("{0}")]
    InvalidConfig(String),
    #[error("Infisical: {0}")]
    Http(String),
    #[error("the import was stopped")]
    Stopped,
    #[error(transparent)]
    Vault(#[from] ProtectVaultError),
}

/// The policy an import connects under: the server the person typed and nothing else, so that it
/// need not be made a target of the workspace. What the workspace denies stays denied, and only
/// an address typed as this computer's reaches this computer. With `local_only` no other does.
///
/// # Errors
/// `base_url` is no address, or not on this computer though it has to be, or the signed scope of
/// the workspace lets nothing be sent now.
pub fn infisical_policy(
    base_url: &str,
    workspace: &ScopePolicy,
    local_only: bool,
) -> Result<ScopePolicy, InfisicalSyncError> {
    let url = parse_server(base_url)?;
    let host = url.host_str().unwrap_or_default();
    if local_only && !is_loopback(host) {
        return Err(InfisicalSyncError::LocalOnly);
    }
    if let Some(why) = workspace.signed_refusal() {
        return Err(InfisicalSyncError::ScopeDenied(why));
    }
    let port = url.port_or_known_default().unwrap_or(443);
    Ok(ScopePolicy::new(
        vec![format!("{host}:{port}")],
        workspace.deny_hosts().to_vec(),
        is_loopback(host),
    ))
}

fn parse_server(base_url: &str) -> Result<Url, InfisicalSyncError> {
    let url = Url::parse(base_url.trim()).map_err(|e| {
        InfisicalSyncError::InvalidConfig(format!("the server is not a web address: {e}"))
    })?;
    if url.host_str().is_none_or(str::is_empty) {
        return Err(InfisicalSyncError::InvalidConfig(
            "the server address has no host".to_string(),
        ));
    }
    Ok(url)
}

fn is_loopback(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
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
struct InfisicalSyncPlan {
    auth_endpoint: String,
    secrets_endpoint: String,
    environment: String,
    secret_path: String,
}

/// Validate and build an Infisical Universal Auth sync plan strictly gated by `ScopePolicy`
/// and SSRF IP checks, with strict RFC 3986 query percent-encoding.
fn build_infisical_sync_plan(
    cfg: &InfisicalSyncConfig,
    policy: &ScopePolicy,
) -> Result<InfisicalSyncPlan, InfisicalSyncError> {
    let raw_base = cfg.base_url.trim();
    let project_id = cfg.project_id.trim();
    let environment = cfg.environment.trim();
    if project_id.is_empty() || environment.is_empty() {
        return Err(InfisicalSyncError::InvalidConfig(
            "the project and the environment are required".to_string(),
        ));
    }

    let parsed_base = parse_server(raw_base)?;
    if !parsed_base.username().is_empty()
        || parsed_base.password().is_some()
        || parsed_base.query().is_some()
        || parsed_base.fragment().is_some()
    {
        return Err(InfisicalSyncError::InvalidConfig(
            "the server address must not hold a password, a query or a fragment".to_string(),
        ));
    }
    let host = parsed_base.host_str().unwrap_or_default();

    // Reject literal SSRF/private/metadata IP targets immediately before any transport step.
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>()
        && !policy.is_dial_ip_allowed(ip)
    {
        return Err(InfisicalSyncError::ScopeDenied(format!(
            "{ip} is a private or reserved address"
        )));
    }
    if parsed_base.scheme() != "https" && !(parsed_base.scheme() == "http" && is_loopback(host)) {
        return Err(InfisicalSyncError::InvalidConfig(
            "the server address must be https: the credentials and secrets would be readable on \
             the way"
                .to_string(),
        ));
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
        environment: environment.to_string(),
        secret_path: path.to_string(),
    })
}

const MAX_INFISICAL_JSON_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LoginAnswer {
    access_token: String,
}

#[derive(Deserialize)]
struct SecretsAnswer {
    secrets: Vec<SentSecret>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SentSecret {
    secret_key: String,
    #[serde(default)]
    secret_value: String,
    /// The signed-in identity may see the name only.
    #[serde(default)]
    secret_value_hidden: bool,
}

/// The body of a successful answer; what it says when it is another one is not told, for it may
/// repeat what was sent.
async fn read_bounded_infisical_json<T: DeserializeOwned>(
    mut resp: reqwest::Response,
    what: &str,
    max_bytes: usize,
) -> Result<T, InfisicalSyncError> {
    let status = resp.status();
    if status.is_redirection() {
        return Err(InfisicalSyncError::Http(format!(
            "the {what} was answered with a redirect ({status}), which is not followed"
        )));
    }
    if !status.is_success() {
        return Err(InfisicalSyncError::Http(format!(
            "the {what} was refused ({status})"
        )));
    }
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(InfisicalSyncError::Http(format!(
            "the answer to the {what} is {len} bytes, over the maximum limit of {max_bytes}"
        )));
    }
    let mut raw = Zeroizing::new(Vec::new());
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| InfisicalSyncError::Http(e.to_string()))?
    {
        if raw.len().saturating_add(chunk.len()) > max_bytes {
            return Err(InfisicalSyncError::Http(format!(
                "the answer to the {what} is over the maximum limit of {max_bytes} bytes"
            )));
        }
        raw.extend_from_slice(&chunk);
    }
    // The error of a JSON parser can quote what it read.
    serde_json::from_slice(&raw).map_err(|_| {
        InfisicalSyncError::Http(format!("the answer to the {what} is not what was expected"))
    })
}

/// What an import would do with one secret of the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportChange {
    New,
    /// The vault holds another value: a new version.
    Changed,
    Unchanged,
    /// Why it cannot be stored.
    Skipped(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportItem {
    /// The name on the server.
    pub name: String,
    /// The vault key it goes to; empty when it has none.
    pub vault_key: String,
    pub change: ImportChange,
}

/// The secrets read from a server, held in memory until the person says to store them.
pub struct InfisicalSecrets {
    environment: String,
    folder: String,
    /// Name, and the value unless the server keeps it back.
    secrets: Vec<(String, Option<Zeroizing<String>>)>,
}

impl std::fmt::Debug for InfisicalSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InfisicalSecrets")
            .field("count", &self.secrets.len())
            .finish_non_exhaustive()
    }
}

impl InfisicalSecrets {
    /// What [`Self::store`] would do to `vault`: names only.
    #[must_use]
    pub fn plan(&self, vault: &SecretVault) -> Vec<ImportItem> {
        let mut taken = BTreeSet::new();
        self.secrets
            .iter()
            .map(|(name, value)| {
                let skipped = |vault_key: String, why: &str| ImportItem {
                    name: name.clone(),
                    vault_key,
                    change: ImportChange::Skipped(why.to_string()),
                };
                let key = match normalize_secret_key(&self.environment, &self.folder, name) {
                    Ok((.., key)) => key,
                    Err(err) => return skipped(String::new(), &err.to_string()),
                };
                let Some(value) = value.as_ref().filter(|value| !value.is_empty()) else {
                    return skipped(key, "the server gave no value for it");
                };
                if !taken.insert(key.clone()) {
                    return skipped(key, "another secret has this name in lower case");
                }
                let change = match vault.get_record(&key) {
                    None => ImportChange::New,
                    Some(held) if held.revoked => {
                        return skipped(key, "it was revoked in this vault");
                    }
                    Some(_) => match vault.unseal_active(&key) {
                        Ok(held) if *held == **value => ImportChange::Unchanged,
                        _ => ImportChange::Changed,
                    },
                };
                ImportItem {
                    name: name.clone(),
                    vault_key: key,
                    change,
                }
            })
            .collect()
    }

    /// Store what is new or changed. A secret the vault holds keeps where it may be sent; a new
    /// one gets `new_bundle`. Returns the vault keys written.
    ///
    /// # Errors
    /// A value could not be sealed.
    pub fn store(
        &self,
        vault: &mut SecretVault,
        new_bundle: &AccessBundle,
    ) -> Result<Vec<String>, InfisicalSyncError> {
        let mut stored = Vec::new();
        for (item, (name, value)) in self.plan(vault).into_iter().zip(&self.secrets) {
            let (ImportChange::New | ImportChange::Changed, Some(value)) = (&item.change, value)
            else {
                continue;
            };
            let bundle = vault
                .get_record(&item.vault_key)
                .map_or_else(|| new_bundle.clone(), |held| held.bundle.clone());
            vault.put_secret(&self.environment, &self.folder, name, value, bundle)?;
            stored.push(item.vault_key);
        }
        Ok(stored)
    }
}

/// Sign in to an Infisical server as a machine identity of it (Universal Auth) and read the
/// secrets of one folder. Nothing is stored. The connection goes only where `policy` allows, to
/// an address checked and pinned first, and follows no redirect.
///
/// # Errors
/// The server may not be reached, refused, or answered something else.
pub async fn fetch_from_infisical(
    cfg: &InfisicalSyncConfig,
    client_id: &str,
    client_secret: &str,
    policy: &ScopePolicy,
) -> Result<InfisicalSecrets, InfisicalSyncError> {
    let work = policy::stop::begin(policy::stop::WorkKind::Request);
    work.unless_stopped(fetch(cfg, client_id, client_secret, policy))
        .await
        .unwrap_or(Err(InfisicalSyncError::Stopped))
}

async fn fetch(
    cfg: &InfisicalSyncConfig,
    client_id: &str,
    client_secret: &str,
    policy: &ScopePolicy,
) -> Result<InfisicalSecrets, InfisicalSyncError> {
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
        // A proxy from the environment would resolve the host itself, past the check above.
        .no_proxy()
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
    let login: LoginAnswer =
        read_bounded_infisical_json(login_resp, "sign-in", MAX_INFISICAL_JSON_RESPONSE_BYTES)
            .await?;
    let access_token = Zeroizing::new(login.access_token);

    let secrets_resp = client
        .get(&plan.secrets_endpoint)
        .bearer_auth(access_token.as_str())
        .send()
        .await
        .map_err(|e| InfisicalSyncError::Http(e.to_string()))?;
    let answer: SecretsAnswer = read_bounded_infisical_json(
        secrets_resp,
        "request for the secrets",
        MAX_INFISICAL_JSON_RESPONSE_BYTES,
    )
    .await?;
    Ok(InfisicalSecrets {
        environment: plan.environment,
        folder: plan.secret_path.trim_matches('/').to_string(),
        secrets: answer
            .secrets
            .into_iter()
            .map(|secret| {
                let value = Zeroizing::new(secret.secret_value);
                (
                    secret.secret_key,
                    (!secret.secret_value_hidden).then_some(value),
                )
            })
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::{ScanSurface, SecretScanner};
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

    #[test]
    fn an_import_leaves_out_what_it_cannot_store_and_keeps_what_a_secret_allows()
    -> Result<(), Box<dyn std::error::Error>> {
        let value = |v: &str| Some(Zeroizing::new(v.to_string()));
        let fetched = InfisicalSecrets {
            environment: "prod".to_string(),
            folder: "api".to_string(),
            secrets: vec![
                ("NEW_KEY".to_string(), value("n")),
                ("new_key".to_string(), value("other")),
                ("held".to_string(), value("second")),
                ("same".to_string(), value("same")),
                ("bad name".to_string(), value("b")),
                ("hidden".to_string(), None),
            ],
        };
        let mut vault = SecretVault::from_master_key([1_u8; 32]);
        let own = AccessBundle::for_http(vec!["a.example".to_string()], vec![], vec![]);
        vault.put_secret("prod", "api", "held", "first", own.clone())?;
        vault.put_secret("prod", "api", "same", "same", own.clone())?;

        let stored = fetched.store(&mut vault, &AccessBundle::deny_all())?;
        assert_eq!(stored, ["prod/api/new_key", "prod/api/held"]);
        assert_eq!(vault.unseal_active("prod/api/new_key")?.as_str(), "n");
        assert_eq!(vault.unseal_active("prod/api/held")?.as_str(), "second");
        let bundle = |key: &str| vault.get_record(key).map(|held| held.bundle.clone());
        assert_eq!(bundle("prod/api/held"), Some(own));
        assert_eq!(bundle("prod/api/new_key"), Some(AccessBundle::deny_all()));
        Ok(())
    }

    #[test]
    fn a_server_is_reached_only_over_https_or_on_this_computer() {
        let workspace = ScopePolicy::new(vec![], vec!["denied.example".to_string()], true);
        let reached = |base_url: &str, local_only: bool| {
            let cfg = InfisicalSyncConfig {
                base_url: base_url.to_string(),
                project_id: "p".to_string(),
                environment: "dev".to_string(),
                secret_path: "/".to_string(),
            };
            infisical_policy(base_url, &workspace, local_only)
                .and_then(|policy| build_infisical_sync_plan(&cfg, &policy))
                .is_ok()
        };
        let allowed = |base_url: &str| reached(base_url, false);
        assert!(allowed("https://infisical.example"));
        assert!(allowed("http://127.0.0.1:8080"));
        assert!(!allowed("http://infisical.example"));
        assert!(!allowed("https://denied.example"));
        assert!(!allowed("https://10.0.0.4"));
        assert!(!allowed("https://169.254.169.254"));
        assert!(!reached("https://infisical.example", true));
        assert!(reached("http://127.0.0.1:8080", true));
        let held = workspace.clone().with_signed_scope(
            &std::env::temp_dir(),
            Err::<Option<String>, _>("unreadable"),
        );
        assert!(infisical_policy("https://infisical.example", &held, false).is_err());
    }

    #[tokio::test]
    async fn a_fetch_refuses_http_redirects_to_prevent_credential_leakage()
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
        let err = fetch_from_infisical(&cfg, "cid", "csec", &policy).await;
        srv.await?;
        assert!(matches!(err, Err(InfisicalSyncError::Http(msg)) if msg.contains("redirect")));
        Ok(())
    }

    #[tokio::test]
    async fn a_fetch_rejects_oversized_json_responses() -> Result<(), Box<dyn std::error::Error>> {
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
        let login_err = fetch_from_infisical(&cfg, "cid", "csec", &policy).await;
        assert!(
            matches!(login_err, Err(InfisicalSyncError::Http(ref msg)) if msg.contains("maximum limit")),
            "expected oversized login JSON rejection, got {login_err:?}"
        );

        let sec_err = fetch_from_infisical(&cfg, "cid", "csec", &policy).await;
        assert!(
            matches!(sec_err, Err(InfisicalSyncError::Http(ref msg)) if msg.contains("maximum limit")),
            "expected oversized secrets JSON rejection, got {sec_err:?}"
        );

        let _ = srv.await;
        Ok(())
    }
}
