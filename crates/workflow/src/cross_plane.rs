//! Cross-Plane Assume-Breach Graph Engine (K8s RBAC -> Cloud IAM -> AD/ADCS),
//! Purple Team MITRE ATT&CK <-> D3FEND Detection Coverage Matrix, and
//! Post-Quantum Cryptography (NIST FIPS 203/204/205) CycloneDX 1.6 CBOM Readiness Analyzer.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use domain::{AssetGraph, AssetKind, AssetNode};
use policy::{ActionRisk, PinnedResolver, ScopePolicy};
use proxy::Upstream;
use regex::Regex;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use tokio_rustls::TlsConnector;
use x509_parser::pem::parse_x509_pem;
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};
use x509_parser::public_key::PublicKey;
use x509_parser::time::ASN1Time;

/// Default maximum directory traversal depth for recursive CBOM scans.
pub const DEFAULT_CBOM_MAX_DEPTH: usize = 32;
/// Default maximum number of files scanned per recursive CBOM invocation.
pub const DEFAULT_CBOM_MAX_FILES: usize = 5_000;

/// One directed privilege-escalation or trust edge across K8s, Cloud IAM, Secrets, or AD.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityAttackEdge {
    pub source_id: String,
    pub source_kind: AssetKind,
    pub source_label: String,
    pub target_id: String,
    pub target_kind: AssetKind,
    pub target_label: String,
    /// e.g., `k8s_rbac_impersonate`, `irsa_assume_role`, `iam_pass_role`, `adcs_esc1`, `unlocks_secret`
    pub relation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossPlanePathReport {
    pub foothold_id: String,
    pub crown_jewel_id: String,
    pub path_found: bool,
    pub hops: Vec<String>,
    pub total_edges_ingested: usize,
}

/// Parse Kubernetes RBAC (`ClusterRoleBinding`, `RoleBinding`, `Role`, `ClusterRole`) and
/// `ServiceAccount` IRSA / Workload-Identity manifests (single or multi-document YAML) into
/// `IdentityAttackEdge`s for Assume-Breach KubeHound-style path analysis.
#[must_use]
pub fn parse_k8s_rbac_yaml(yaml_text: &str) -> Vec<IdentityAttackEdge> {
    let mut edges = Vec::new();
    let mut seen = BTreeSet::new();

    for document in serde_yaml_ng::Deserializer::from_str(yaml_text) {
        let Ok(val) = Value::deserialize(document) else {
            continue;
        };
        if val.is_null() {
            continue;
        }
        let kind = val.get("kind").and_then(Value::as_str).unwrap_or("");
        match kind {
            "ClusterRoleBinding" | "RoleBinding" => {
                parse_k8s_binding_doc(&val, kind, &mut edges, &mut seen);
            }
            "Role" | "ClusterRole" => {
                parse_k8s_role_rules_doc(&val, kind, &mut edges, &mut seen);
            }
            "ServiceAccount" => {
                parse_k8s_service_account_doc(&val, &mut edges, &mut seen);
            }
            _ => {}
        }
    }
    edges
}

fn push_unique_edge(
    edges: &mut Vec<IdentityAttackEdge>,
    seen: &mut BTreeSet<(String, String, String)>,
    edge: IdentityAttackEdge,
) {
    let key = (
        edge.source_id.clone(),
        edge.target_id.clone(),
        edge.relation.clone(),
    );
    if seen.insert(key) {
        edges.push(edge);
    }
}

fn parse_k8s_binding_doc(
    val: &Value,
    kind: &str,
    edges: &mut Vec<IdentityAttackEdge>,
    seen: &mut BTreeSet<(String, String, String)>,
) {
    let binding_ns = val
        .pointer("/metadata/namespace")
        .and_then(Value::as_str)
        .unwrap_or("default");
    let role_name = val
        .pointer("/roleRef/name")
        .and_then(Value::as_str)
        .unwrap_or("unknown-role");
    let role_kind = val
        .pointer("/roleRef/kind")
        .and_then(Value::as_str)
        .unwrap_or(if kind == "ClusterRoleBinding" {
            "ClusterRole"
        } else {
            "Role"
        });
    let role_id = if role_kind.eq_ignore_ascii_case("ClusterRole") {
        format!("k8s:clusterrole:{role_name}")
    } else {
        format!("k8s:role:{binding_ns}/{role_name}")
    };

    let Some(subjects) = val.get("subjects").and_then(Value::as_array) else {
        return;
    };
    for subj in subjects {
        let subj_kind = subj
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("ServiceAccount");
        let subj_name = subj
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("default");
        let ns =
            subj.get("namespace")
                .and_then(Value::as_str)
                .unwrap_or(if kind == "RoleBinding" {
                    binding_ns
                } else {
                    "default"
                });
        let src_id = format!("k8s:{}:{ns}/{subj_name}", subj_kind.to_ascii_lowercase());
        let relation =
            if role_name == "cluster-admin" && role_kind.eq_ignore_ascii_case("ClusterRole") {
                "k8s_cluster_admin_binding"
            } else {
                "k8s_rbac_binding"
            };
        push_unique_edge(
            edges,
            seen,
            IdentityAttackEdge {
                source_id: src_id,
                source_kind: AssetKind::ClusterWorkload,
                source_label: format!("{subj_kind} {ns}/{subj_name}"),
                target_id: role_id.clone(),
                target_kind: AssetKind::IdentityPrincipal,
                target_label: format!("{kind} -> {role_kind} {role_name}"),
                relation: relation.to_string(),
            },
        );
    }
}

fn parse_k8s_role_rules_doc(
    val: &Value,
    kind: &str,
    edges: &mut Vec<IdentityAttackEdge>,
    seen: &mut BTreeSet<(String, String, String)>,
) {
    let Some(name) = val.pointer("/metadata/name").and_then(Value::as_str) else {
        return;
    };
    let ns = val
        .pointer("/metadata/namespace")
        .and_then(Value::as_str)
        .unwrap_or("default");
    let is_cluster = kind == "ClusterRole";
    let (role_id, scope) = if is_cluster {
        (format!("k8s:clusterrole:{name}"), "cluster")
    } else {
        (format!("k8s:role:{ns}/{name}"), ns)
    };
    let role_label = if is_cluster {
        format!("ClusterRole {name}")
    } else {
        format!("Role {ns}/{name}")
    };

    let Some(rules) = val.get("rules").and_then(Value::as_array) else {
        return;
    };
    for rule in rules {
        let verbs: Vec<String> = rule
            .get("verbs")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(str::to_ascii_lowercase))
                    .collect()
            })
            .unwrap_or_default();
        let resources: Vec<String> = rule
            .get("resources")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(str::to_ascii_lowercase))
                    .collect()
            })
            .unwrap_or_default();

        let has_verb = |needle: &str| verbs.iter().any(|v| v == "*" || v == needle);
        let has_res = |needle: &str| resources.iter().any(|r| r == "*" || r == needle);

        if resources.iter().any(|r| r == "*") && verbs.iter().any(|v| v == "*") {
            push_unique_edge(
                edges,
                seen,
                IdentityAttackEdge {
                    source_id: role_id.clone(),
                    source_kind: AssetKind::IdentityPrincipal,
                    source_label: role_label.clone(),
                    target_id: format!("k8s:privilege:{scope}/wildcard-admin"),
                    target_kind: AssetKind::ClusterWorkload,
                    target_label: format!("K8s Wildcard Admin ({scope})"),
                    relation: "k8s_rbac_wildcard_admin".to_string(),
                },
            );
        }

        if has_res("secrets") && (has_verb("get") || has_verb("list") || has_verb("watch")) {
            push_unique_edge(
                edges,
                seen,
                IdentityAttackEdge {
                    source_id: role_id.clone(),
                    source_kind: AssetKind::IdentityPrincipal,
                    source_label: role_label.clone(),
                    target_id: format!("k8s:secrets:{scope}"),
                    target_kind: AssetKind::ExposedSecret,
                    target_label: format!("K8s Secrets ({scope})"),
                    relation: "k8s_rbac_read_secrets".to_string(),
                },
            );
        }

        if has_verb("impersonate")
            && (has_res("users") || has_res("groups") || has_res("serviceaccounts"))
        {
            push_unique_edge(
                edges,
                seen,
                IdentityAttackEdge {
                    source_id: role_id.clone(),
                    source_kind: AssetKind::IdentityPrincipal,
                    source_label: role_label.clone(),
                    target_id: format!("k8s:impersonate:{scope}"),
                    target_kind: AssetKind::IdentityPrincipal,
                    target_label: format!("K8s Identity Impersonation ({scope})"),
                    relation: "k8s_rbac_impersonate".to_string(),
                },
            );
        }

        if (has_res("pods/exec") || has_res("pods/attach"))
            && (has_verb("create") || has_verb("get"))
        {
            push_unique_edge(
                edges,
                seen,
                IdentityAttackEdge {
                    source_id: role_id.clone(),
                    source_kind: AssetKind::IdentityPrincipal,
                    source_label: role_label.clone(),
                    target_id: format!("k8s:pods-exec:{scope}"),
                    target_kind: AssetKind::ClusterWorkload,
                    target_label: format!("K8s Pod Exec ({scope})"),
                    relation: "k8s_rbac_pods_exec".to_string(),
                },
            );
        }

        if ((has_verb("escalate") || has_verb("bind"))
            && (has_res("roles") || has_res("clusterroles")))
            || ((has_verb("create") || has_verb("patch") || has_verb("update"))
                && (has_res("rolebindings") || has_res("clusterrolebindings")))
        {
            push_unique_edge(
                edges,
                seen,
                IdentityAttackEdge {
                    source_id: role_id.clone(),
                    source_kind: AssetKind::IdentityPrincipal,
                    source_label: role_label.clone(),
                    target_id: format!("k8s:rbac-escalate:{scope}"),
                    target_kind: AssetKind::IdentityPrincipal,
                    target_label: format!("K8s RBAC Escalation ({scope})"),
                    relation: "k8s_rbac_escalate".to_string(),
                },
            );
        }
    }
}

fn parse_k8s_service_account_doc(
    val: &Value,
    edges: &mut Vec<IdentityAttackEdge>,
    seen: &mut BTreeSet<(String, String, String)>,
) {
    let Some(name) = val.pointer("/metadata/name").and_then(Value::as_str) else {
        return;
    };
    let ns = val
        .pointer("/metadata/namespace")
        .and_then(Value::as_str)
        .unwrap_or("default");
    let Some(annotations) = val
        .pointer("/metadata/annotations")
        .and_then(Value::as_object)
    else {
        return;
    };
    let src_id = format!("k8s:serviceaccount:{ns}/{name}");
    let src_label = format!("ServiceAccount {ns}/{name}");

    if let Some(role_arn) = annotations
        .get("eks.amazonaws.com/role-arn")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        push_unique_edge(
            edges,
            seen,
            IdentityAttackEdge {
                source_id: src_id.clone(),
                source_kind: AssetKind::ClusterWorkload,
                source_label: src_label.clone(),
                target_id: format!("aws:iam:{role_arn}"),
                target_kind: AssetKind::IdentityPrincipal,
                target_label: role_arn.to_string(),
                relation: "k8s_irsa_assume_role".to_string(),
            },
        );
    }

    if let Some(gsa) = annotations
        .get("iam.gke.io/gcp-service-account")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        push_unique_edge(
            edges,
            seen,
            IdentityAttackEdge {
                source_id: src_id.clone(),
                source_kind: AssetKind::ClusterWorkload,
                source_label: src_label.clone(),
                target_id: format!("gcp:iam:{gsa}"),
                target_kind: AssetKind::IdentityPrincipal,
                target_label: gsa.to_string(),
                relation: "k8s_gke_workload_identity".to_string(),
            },
        );
    }

    if let Some(client_id) = annotations
        .get("azure.workload.identity/client-id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        push_unique_edge(
            edges,
            seen,
            IdentityAttackEdge {
                source_id: src_id,
                source_kind: AssetKind::ClusterWorkload,
                source_label: src_label,
                target_id: format!("azure:iam:{client_id}"),
                target_kind: AssetKind::IdentityPrincipal,
                target_label: client_id.to_string(),
                relation: "k8s_azure_workload_identity".to_string(),
            },
        );
    }
}

const AWS_HIGH_RISK_ESCALATION_ACTIONS: &[&str] = &[
    "iam:passrole",
    "iam:createpolicyversion",
    "iam:setdefaultpolicyversion",
    "iam:attachrolepolicy",
    "iam:attachuserpolicy",
    "iam:attachgrouppolicy",
    "iam:putrolepolicy",
    "iam:putuserpolicy",
    "iam:putgrouppolicy",
    "iam:updateassumerolepolicy",
    "iam:createaccesskey",
    "iam:createloginprofile",
    "iam:updateloginprofile",
    "iam:addusertogroup",
    "sts:assumerole",
    "sts:assumerolewithwebidentity",
    "sts:assumerolewithsaml",
    "sts:getfederationtoken",
    "secretsmanager:getsecretvalue",
    "kms:decrypt",
];

struct AwsDenyClause {
    actions: Vec<String>,
    not_actions: Vec<String>,
    resources: Vec<String>,
    not_resources: Vec<String>,
}

impl AwsDenyClause {
    fn matches(&self, action: &str, resource: &str) -> bool {
        let action_matched = if !self.actions.is_empty() {
            self.actions.iter().any(|p| wildcard_match_ci(p, action))
        } else if !self.not_actions.is_empty() {
            !self
                .not_actions
                .iter()
                .any(|p| wildcard_match_ci(p, action))
        } else {
            false
        };
        if !action_matched {
            return false;
        }
        if !self.resources.is_empty() {
            self.resources
                .iter()
                .any(|p| wildcard_match_ci(p, resource))
        } else if !self.not_resources.is_empty() {
            !self
                .not_resources
                .iter()
                .any(|p| wildcard_match_ci(p, resource))
        } else {
            true
        }
    }
}

fn json_str_or_array(val: Option<&Value>) -> Vec<String> {
    match val {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str().map(ToString::to_string))
            .collect(),
        _ => Vec::new(),
    }
}

fn wildcard_match_ci(pattern: &str, text: &str) -> bool {
    let p: Vec<u8> = pattern.bytes().map(|b| b.to_ascii_lowercase()).collect();
    let t: Vec<u8> = text.bytes().map(|b| b.to_ascii_lowercase()).collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_idx, mut match_idx) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn is_high_risk_aws_action(action: &str) -> bool {
    let low = action.to_ascii_lowercase();
    if low == "*" || low == "*:*" {
        return true;
    }
    AWS_HIGH_RISK_ESCALATION_ACTIONS
        .iter()
        .any(|canonical| wildcard_match_ci(&low, canonical))
}

/// Parse an AWS IAM Policy JSON document (`Statement` array or single object) into
/// privilege-escalation `IdentityAttackEdge`s while enforcing explicit `Deny`, `NotAction`,
/// and wildcard escalation patterns.
#[must_use]
pub fn parse_aws_iam_policy_json(principal_id: &str, policy_json: &str) -> Vec<IdentityAttackEdge> {
    let mut edges = Vec::new();
    let mut seen = BTreeSet::new();
    let Ok(val) = serde_json::from_str::<Value>(policy_json) else {
        return edges;
    };
    let stmts: Vec<&Value> = match val.get("Statement") {
        Some(Value::Array(arr)) => arr.iter().collect(),
        Some(obj @ Value::Object(_)) => vec![obj],
        _ => return edges,
    };

    // Pass 1: Collect explicit Deny statements (explicit Deny always overrides Allow in AWS IAM)
    let mut deny_clauses = Vec::new();
    for stmt in &stmts {
        if stmt
            .get("Effect")
            .and_then(Value::as_str)
            .is_some_and(|e| e.eq_ignore_ascii_case("Deny"))
        {
            let resources = json_str_or_array(stmt.get("Resource"));
            let not_resources = json_str_or_array(stmt.get("NotResource"));
            deny_clauses.push(AwsDenyClause {
                actions: json_str_or_array(stmt.get("Action")),
                not_actions: json_str_or_array(stmt.get("NotAction")),
                resources: if resources.is_empty() && not_resources.is_empty() {
                    vec!["*".to_string()]
                } else {
                    resources
                },
                not_resources,
            });
        }
    }

    // Pass 2: Evaluate Allow statements against high-risk actions and explicit Denies
    for stmt in &stmts {
        if !stmt
            .get("Effect")
            .and_then(Value::as_str)
            .is_some_and(|e| e.eq_ignore_ascii_case("Allow"))
        {
            continue;
        }
        let mut resources = json_str_or_array(stmt.get("Resource"));
        if resources.is_empty() {
            resources.push("*".to_string());
        }

        let actions = json_str_or_array(stmt.get("Action"));
        let not_actions = json_str_or_array(stmt.get("NotAction"));

        let mut candidate_actions: Vec<String> = actions
            .into_iter()
            .filter(|a| is_high_risk_aws_action(a))
            .collect();

        if !not_actions.is_empty() {
            for &canonical in AWS_HIGH_RISK_ESCALATION_ACTIONS {
                let excluded = not_actions
                    .iter()
                    .any(|na| wildcard_match_ci(na, canonical));
                if !excluded {
                    candidate_actions.push(canonical.to_string());
                }
            }
        }

        for act in &candidate_actions {
            let low = act.to_ascii_lowercase();
            for res in &resources {
                if deny_clauses.iter().any(|deny| deny.matches(act, res)) {
                    continue;
                }
                push_unique_edge(
                    &mut edges,
                    &mut seen,
                    IdentityAttackEdge {
                        source_id: principal_id.to_string(),
                        source_kind: AssetKind::IdentityPrincipal,
                        source_label: principal_id.to_string(),
                        target_id: format!("aws:resource:{res}"),
                        target_kind: if low.contains("secret") {
                            AssetKind::ExposedSecret
                        } else {
                            AssetKind::CloudResource
                        },
                        target_label: res.clone(),
                        relation: format!("aws_{}", low.replace(':', "_")),
                    },
                );
            }
        }
    }
    edges
}

fn is_exploitable_ad_right(right: &str) -> bool {
    matches!(
        right.to_ascii_lowercase().as_str(),
        "genericall"
            | "writedacl"
            | "writeowner"
            | "genericwrite"
            | "addmember"
            | "addself"
            | "allextendedrights"
            | "forcechangepassword"
            | "dcsync"
            | "getchanges"
            | "getchangesall"
            | "owns"
            | "writeaccountrestrictions"
            | "writespn"
            | "addkeycredentiallink"
            | "readlapspassword"
            | "readgmsapassword"
            | "enroll"
            | "manageca"
            | "managecertificates"
            | "writepkienrollmentflag"
            | "writepkinameflag"
            | "enrollonbehalfof"
    )
}

fn normalize_prop_key(key: &str) -> String {
    key.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn lookup_prop<'a>(
    props: &'a serde_json::Map<String, Value>,
    candidates: &[&str],
) -> Option<&'a Value> {
    for (k, v) in props {
        let norm = normalize_prop_key(k);
        if candidates.iter().any(|c| norm == *c) {
            return Some(v);
        }
    }
    None
}

fn prop_bool(props: &serde_json::Map<String, Value>, candidates: &[&str]) -> bool {
    lookup_prop(props, candidates)
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

fn prop_u64(props: &serde_json::Map<String, Value>, candidates: &[&str]) -> Option<u64> {
    lookup_prop(props, candidates).and_then(Value::as_u64)
}

fn prop_str_list(
    props: &serde_json::Map<String, Value>,
    candidates: &[&str],
) -> Option<Vec<String>> {
    lookup_prop(props, candidates)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(ToString::to_string))
                .collect()
        })
}

/// Parse BloodHound / SharpHound JSON (both legacy `{ "edges": [...] }` arrays and real
/// SharpHound v5/v6 `{ "data": [{ "ObjectIdentifier", "Properties", "Aces" }] }` exports
/// including ADCS ESC1–ESC8 template/CA exposure paths) into `IdentityAttackEdge`s.
#[must_use]
pub fn parse_bloodhound_edges_json(json_str: &str) -> Vec<IdentityAttackEdge> {
    let mut edges = Vec::new();
    let mut seen = BTreeSet::new();
    let Ok(val) = serde_json::from_str::<Value>(json_str) else {
        return edges;
    };

    // 1. Legacy simplified format: { "edges": [...] } or top-level [...]
    if let Some(items) = val
        .get("edges")
        .and_then(Value::as_array)
        .or_else(|| val.as_array())
    {
        for item in items {
            let Some(src) = item.get("source").and_then(Value::as_str) else {
                continue;
            };
            let Some(dst) = item.get("target").and_then(Value::as_str) else {
                continue;
            };
            let rel = item
                .get("edge")
                .or_else(|| item.get("relation"))
                .and_then(Value::as_str)
                .unwrap_or("GenericAll");
            push_unique_edge(
                &mut edges,
                &mut seen,
                IdentityAttackEdge {
                    source_id: format!("ad:{src}"),
                    source_kind: AssetKind::IdentityPrincipal,
                    source_label: src.to_string(),
                    target_id: format!("ad:{dst}"),
                    target_kind: AssetKind::IdentityPrincipal,
                    target_label: dst.to_string(),
                    relation: rel.to_string(),
                },
            );
        }
    }

    // 2. SharpHound v5/v6 format: { "meta": { "type": ... }, "data": [...] }
    let Some(data) = val.get("data").and_then(Value::as_array) else {
        return edges;
    };
    let meta_type = val
        .pointer("/meta/type")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();

    let mut labels_by_id: BTreeMap<String, String> = BTreeMap::new();
    for item in data {
        if let Some(oid) = item.get("ObjectIdentifier").and_then(Value::as_str) {
            let label = item
                .pointer("/Properties/name")
                .and_then(Value::as_str)
                .unwrap_or(oid)
                .to_string();
            labels_by_id.insert(oid.to_string(), label);
        }
    }

    for item in data {
        if item
            .get("IsDeleted")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            continue;
        }
        let Some(obj_id) = item.get("ObjectIdentifier").and_then(Value::as_str) else {
            continue;
        };
        let props = item.get("Properties").and_then(Value::as_object);
        let obj_label = props
            .and_then(|p| p.get("name"))
            .and_then(Value::as_str)
            .unwrap_or(obj_id);

        let is_cert_template = meta_type == "certtemplates"
            || props.is_some_and(|p| {
                lookup_prop(
                    p,
                    &[
                        "enrolleesuppliessubject",
                        "authenticationenabled",
                        "requiresmanagerapproval",
                        "authorizedsignatures",
                        "certificatenameflag",
                        "enrollmentflag",
                        "ekus",
                    ],
                )
                .is_some()
            });
        let aces = item.get("Aces").and_then(Value::as_array);
        let is_ca_object = meta_type == "enterprisecas"
            || meta_type == "rootcas"
            || meta_type == "ntauthstores"
            || props.is_some_and(|p| {
                lookup_prop(
                    p,
                    &[
                        "editfattributesubjectaltname2",
                        "isuserspecifiessanenabled",
                        "iswebenrollmentenabled",
                        "haswebenrollment",
                        "httpwebenrollment",
                    ],
                )
                .is_some()
            })
            || aces.is_some_and(|list| {
                list.iter().any(|a| {
                    a.get("RightName").and_then(Value::as_str).is_some_and(|r| {
                        r.eq_ignore_ascii_case("ManageCa")
                            || r.eq_ignore_ascii_case("ManageCertificates")
                    })
                })
            });

        let target_kind = if is_cert_template || is_ca_object {
            AssetKind::Certificate
        } else {
            AssetKind::IdentityPrincipal
        };

        // Parse SharpHound ACEs
        if let Some(ace_list) = aces {
            for ace in ace_list {
                let Some(principal_sid) = ace.get("PrincipalSID").and_then(Value::as_str) else {
                    continue;
                };
                let Some(right_name) = ace.get("RightName").and_then(Value::as_str) else {
                    continue;
                };
                if !is_exploitable_ad_right(right_name) {
                    continue;
                }
                let src_label = labels_by_id
                    .get(principal_sid)
                    .cloned()
                    .unwrap_or_else(|| principal_sid.to_string());
                push_unique_edge(
                    &mut edges,
                    &mut seen,
                    IdentityAttackEdge {
                        source_id: format!("ad:{principal_sid}"),
                        source_kind: AssetKind::IdentityPrincipal,
                        source_label: src_label.clone(),
                        target_id: format!("ad:{obj_id}"),
                        target_kind,
                        target_label: obj_label.to_string(),
                        relation: right_name.to_string(),
                    },
                );

                let right_low = right_name.to_ascii_lowercase();
                // ADCS ESC4: writable certificate template ACL
                if is_cert_template
                    && matches!(
                        right_low.as_str(),
                        "genericall"
                            | "writedacl"
                            | "writeowner"
                            | "genericwrite"
                            | "writepkienrollmentflag"
                            | "writepkinameflag"
                    )
                {
                    push_unique_edge(
                        &mut edges,
                        &mut seen,
                        IdentityAttackEdge {
                            source_id: format!("ad:{obj_id}"),
                            source_kind: AssetKind::Certificate,
                            source_label: obj_label.to_string(),
                            target_id: "ad:adcs:esc4:template-acl-escalation".to_string(),
                            target_kind: AssetKind::IdentityPrincipal,
                            target_label: "ADCS Domain Escalation (ESC4 Template ACL)".to_string(),
                            relation: "adcs_esc4".to_string(),
                        },
                    );
                }

                // ADCS ESC5: vulnerable PKI/CA object ACL
                if is_ca_object
                    && matches!(
                        right_low.as_str(),
                        "genericall" | "writedacl" | "writeowner"
                    )
                {
                    push_unique_edge(
                        &mut edges,
                        &mut seen,
                        IdentityAttackEdge {
                            source_id: format!("ad:{obj_id}"),
                            source_kind: AssetKind::Certificate,
                            source_label: obj_label.to_string(),
                            target_id: "ad:adcs:esc5:pki-object-escalation".to_string(),
                            target_kind: AssetKind::IdentityPrincipal,
                            target_label: "ADCS Domain Escalation (ESC5 PKI ACL)".to_string(),
                            relation: "adcs_esc5".to_string(),
                        },
                    );
                }

                // ADCS ESC7: ManageCA / ManageCertificates on Enterprise CA
                if is_ca_object && matches!(right_low.as_str(), "manageca" | "managecertificates") {
                    push_unique_edge(
                        &mut edges,
                        &mut seen,
                        IdentityAttackEdge {
                            source_id: format!("ad:{obj_id}"),
                            source_kind: AssetKind::Certificate,
                            source_label: obj_label.to_string(),
                            target_id: "ad:adcs:esc7:ca-permission-escalation".to_string(),
                            target_kind: AssetKind::IdentityPrincipal,
                            target_label: "ADCS Domain Escalation (ESC7 CA Permissions)"
                                .to_string(),
                            relation: "adcs_esc7".to_string(),
                        },
                    );
                }
            }
        }

        // Parse ADCS template & CA property-based exposures (ESC1, ESC2, ESC3, ESC6, ESC8)
        if let Some(p) = props {
            let requires_approval = prop_bool(p, &["requiresmanagerapproval", "managerapproval"]);
            let auth_sigs = prop_u64(p, &["authorizedsignatures"]).unwrap_or(0);

            if is_cert_template && !requires_approval && auth_sigs == 0 {
                let supplies_san = prop_bool(
                    p,
                    &[
                        "enrolleesuppliessubject",
                        "userspecifiedsan",
                        "enrolleesuppliessubjectaltname",
                    ],
                );
                let auth_enabled = prop_bool(p, &["authenticationenabled", "clientauthentication"]);
                if supplies_san && auth_enabled {
                    push_unique_edge(
                        &mut edges,
                        &mut seen,
                        IdentityAttackEdge {
                            source_id: format!("ad:{obj_id}"),
                            source_kind: AssetKind::Certificate,
                            source_label: obj_label.to_string(),
                            target_id: "ad:adcs:esc1:domain-escalation".to_string(),
                            target_kind: AssetKind::IdentityPrincipal,
                            target_label: "ADCS Domain Escalation (ESC1 Enrollee SAN)".to_string(),
                            relation: "adcs_esc1".to_string(),
                        },
                    );
                }

                if let Some(ekus) = prop_str_list(p, &["ekus", "extendedkeyusages"]) {
                    let any_purpose = ekus.is_empty() || ekus.iter().any(|e| e == "2.5.29.37.0");
                    if any_purpose {
                        push_unique_edge(
                            &mut edges,
                            &mut seen,
                            IdentityAttackEdge {
                                source_id: format!("ad:{obj_id}"),
                                source_kind: AssetKind::Certificate,
                                source_label: obj_label.to_string(),
                                target_id: "ad:adcs:esc2:any-purpose-escalation".to_string(),
                                target_kind: AssetKind::IdentityPrincipal,
                                target_label: "ADCS Domain Escalation (ESC2 Any Purpose EKU)"
                                    .to_string(),
                                relation: "adcs_esc2".to_string(),
                            },
                        );
                    }
                    if ekus.iter().any(|e| e == "1.3.6.1.4.1.311.20.2.1") {
                        push_unique_edge(
                            &mut edges,
                            &mut seen,
                            IdentityAttackEdge {
                                source_id: format!("ad:{obj_id}"),
                                source_kind: AssetKind::Certificate,
                                source_label: obj_label.to_string(),
                                target_id: "ad:adcs:esc3:enrollment-agent-escalation".to_string(),
                                target_kind: AssetKind::IdentityPrincipal,
                                target_label: "ADCS Domain Escalation (ESC3 Enrollment Agent)"
                                    .to_string(),
                                relation: "adcs_esc3".to_string(),
                            },
                        );
                    }
                }
            }

            if is_ca_object {
                if prop_bool(
                    p,
                    &["editfattributesubjectaltname2", "isuserspecifiessanenabled"],
                ) {
                    push_unique_edge(
                        &mut edges,
                        &mut seen,
                        IdentityAttackEdge {
                            source_id: format!("ad:{obj_id}"),
                            source_kind: AssetKind::Certificate,
                            source_label: obj_label.to_string(),
                            target_id: "ad:adcs:esc6:san-impersonation".to_string(),
                            target_kind: AssetKind::IdentityPrincipal,
                            target_label:
                                "ADCS Domain Escalation (ESC6 EDITF_ATTRIBUTESUBJECTALTNAME2)"
                                    .to_string(),
                            relation: "adcs_esc6".to_string(),
                        },
                    );
                }

                if prop_bool(
                    p,
                    &[
                        "iswebenrollmentenabled",
                        "haswebenrollment",
                        "httpwebenrollment",
                    ],
                ) {
                    push_unique_edge(
                        &mut edges,
                        &mut seen,
                        IdentityAttackEdge {
                            source_id: format!("ad:{obj_id}"),
                            source_kind: AssetKind::Certificate,
                            source_label: obj_label.to_string(),
                            target_id: "ad:adcs:esc8:http-ntlm-relay".to_string(),
                            target_kind: AssetKind::IdentityPrincipal,
                            target_label: "ADCS Domain Escalation (ESC8 HTTP Web Enrollment Relay)"
                                .to_string(),
                            relation: "adcs_esc8".to_string(),
                        },
                    );
                }
            }
        }
    }

    edges
}

/// Ingest cross-plane KubeHound / CloudFox / BloodHound identity edges into `AssetGraph`
/// and compute the shortest directed Assume-Breach privilege-escalation path (`astar`).
pub fn analyze_assume_breach_path(
    graph: &mut AssetGraph,
    edges: &[IdentityAttackEdge],
    foothold_id: &str,
    crown_jewel_id: &str,
) -> CrossPlanePathReport {
    for edge in edges {
        graph.upsert_node(AssetNode {
            id: edge.source_id.clone(),
            kind: edge.source_kind,
            label: edge.source_label.clone(),
            metadata: json!({ "plane": "cross_plane_identity" }),
        });
        graph.upsert_node(AssetNode {
            id: edge.target_id.clone(),
            kind: edge.target_kind,
            label: edge.target_label.clone(),
            metadata: json!({ "plane": "cross_plane_identity" }),
        });
        graph.connect(&edge.source_id, &edge.target_id, &edge.relation);
    }

    let hops = graph
        .shortest_path(foothold_id, crown_jewel_id)
        .unwrap_or_default();
    CrossPlanePathReport {
        foothold_id: foothold_id.to_string(),
        crown_jewel_id: crown_jewel_id.to_string(),
        path_found: !hops.is_empty(),
        hops,
        total_edges_ingested: edges.len(),
    }
}

/// SIEM/EDR detection status for Purple Team validation (Atomic Red Team / Caldera parity).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectionOutcome {
    Detected,
    Logged,
    BlindSpot,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurpleTechniqueEntry {
    pub attack_id: String,
    pub technique_name: String,
    pub d3fend_countermeasure: String,
    pub outcome: DetectionOutcome,
    pub sigma_rule_stub: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PurpleCoverageReport {
    pub total_tested: usize,
    pub detected: usize,
    pub logged_only: usize,
    pub blind_spots: usize,
    pub detection_rate_pct: f64,
    pub entries: Vec<PurpleTechniqueEntry>,
}

/// Build an ATT&CK <-> D3FEND Purple Team coverage matrix and auto-generate YAML-safe Sigma
/// detection stubs for every `BlindSpot` so defenders can close telemetry gaps immediately.
#[must_use]
pub fn evaluate_purple_coverage(
    observations: &[(&str, &str, DetectionOutcome)],
) -> PurpleCoverageReport {
    let mut entries = Vec::with_capacity(observations.len());
    let mut detected = 0usize;
    let mut logged_only = 0usize;
    let mut blind_spots = 0usize;

    for &(attack_id, name, outcome) in observations {
        match outcome {
            DetectionOutcome::Detected => detected += 1,
            DetectionOutcome::Logged => logged_only += 1,
            DetectionOutcome::BlindSpot => blind_spots += 1,
        }
        let d3fend = map_attack_to_d3fend(attack_id);
        let sigma_rule_stub = if outcome == DetectionOutcome::BlindSpot {
            Some(render_safe_sigma_stub(attack_id, name, d3fend))
        } else {
            None
        };
        entries.push(PurpleTechniqueEntry {
            attack_id: attack_id.to_string(),
            technique_name: name.to_string(),
            d3fend_countermeasure: d3fend.to_string(),
            outcome,
            sigma_rule_stub,
        });
    }

    let total_tested = entries.len();
    let detection_rate_pct = if total_tested == 0 {
        0.0
    } else {
        (detected as f64 / total_tested as f64) * 100.0
    };

    PurpleCoverageReport {
        total_tested,
        detected,
        logged_only,
        blind_spots,
        detection_rate_pct,
        entries,
    }
}

fn normalize_attack_id(attack_id: &str) -> String {
    attack_id.trim().to_ascii_uppercase()
}

fn parent_technique_id(norm_id: &str) -> Option<&str> {
    if let Some(rest) = norm_id.strip_prefix("AML.") {
        rest.split_once('.')
            .map(|(parent, _)| &norm_id[..4 + parent.len()])
    } else {
        norm_id.split_once('.').map(|(parent, _)| parent)
    }
}

fn lookup_d3fend_exact(norm_id: &str) -> Option<&'static str> {
    match norm_id {
        // Web & API
        "T1190" => Some("D3-EAL (Executable Allowlisting) / D3-NTF (Network Traffic Filtering)"),
        "T1059" => Some("D3-PSA (Process Spawn Analysis) / D3-EAL (Execution Isolation)"),
        "T1189" => Some("D3-DNSAL (DNS Allowlisting) / D3-BDI (Browser Isolation)"),
        "T1505" | "T1505.003" => {
            Some("D3-FIM (File Integrity Monitoring) / D3-WAF (Web Application Filtering)")
        }
        "T1110" => Some("D3-AL (Account Locking) / D3-MFA (Multi-Factor Authentication)"),
        // Credential Access
        "T1003" => {
            Some("D3-CH (Credential Hardening) / D3-PSEP (Process Segment Execution Prevention)")
        }
        "T1003.001" => {
            Some("D3-LSA (LSA Protection / Credential Guard) / D3-PSA (LSASS Access Telemetry)")
        }
        "T1003.006" => Some("D3-IAM (Replication ACL Hardening) / D3-NTF (DCSync RPC Inspection)"),
        "T1552" => Some("D3-CS (Credential Scrubbing) / D3-CH (Credential Hardening)"),
        "T1552.001" => Some("D3-CS (Repository Secret Scanning & Vault Broker)"),
        "T1552.005" => Some("D3-IMDS (Enforce IMDSv2 Hop Limit=1 & Egress Filtering)"),
        "T1555" => Some("D3-CH (Hardware-Backed Keychain & Secret Vault Isolation)"),
        "T1558" => Some("D3-KDC (Kerberos Armoring / FAST & AES-Only Encryption)"),
        "T1558.003" => Some("D3-CH (gMSA / High-Entropy SPN Secrets & RC4 Deprecation)"),
        "T1558.004" => Some("D3-UAB (Require Kerberos Pre-Authentication on All Accounts)"),
        "T1528" | "T1539" => {
            Some("D3-STV (Short-Lived Bound Tokens / Token Binding & Session Revocation)")
        }
        "T1649" => {
            Some("D3-PKI (ADCS Template Hardening / Disable Enrollee SAN & HTTP Enrollment)")
        }
        // Privilege Escalation
        "T1068" => Some("D3-PATCH (Kernel/Service Patching) / D3-SYSCALL (Seccomp Isolation)"),
        "T1078" => Some("D3-MFA (Multi-Factor Authentication) / D3-UAB (User Account Monitoring)"),
        "T1078.004" => {
            Some("D3-IAM (Cloud Federation MFA, Short-Lived STS & CloudTrail Anomaly Detection)")
        }
        "T1098" => Some("D3-IAM (Identity & Access Governance / Privileged Change Alerts)"),
        "T1098.001" => Some("D3-IAM (Cloud Credential Creation Guardrails & SCP Restrictions)"),
        "T1134" => Some("D3-UAB (Token Privilege Auditing & Least-Privilege Service Accounts)"),
        "T1484" => Some("D3-IAM (Tier-0 GPO/Federation Trust Integrity Monitoring)"),
        "T1548" => Some("D3-EAL (Least-Privilege Sudo/UAC Policy & Elevation Telemetry)"),
        // Container Escape & Kubernetes
        "T1609" => Some("D3-IAM (Restrict K8s pods/exec RBAC & Audit API Server Exec Events)"),
        "T1610" => {
            Some("D3-SIG (Signed Image Admission Control / Kyverno & Pod Security Standards)")
        }
        "T1611" => Some("D3-SYSCALL (System Call Filtering / eBPF Tetragon & Non-Privileged Pods)"),
        "T1613" => Some("D3-IAM (Disable Automount SA Token & Enforce RBAC Least Privilege)"),
        // Lateral Movement
        "T1021" => Some("D3-NI (Network Micro-Segmentation) / D3-MFA (Jump-Host JIT Access)"),
        "T1550" | "T1550.002" | "T1550.003" => {
            Some("D3-CH (Protected Users Group, Credential Guard & Kerberos AES Enforcement)")
        }
        "T1570" => Some("D3-NTF (East-West SMB/Admin Share Filtering & EDR File Telemetry)"),
        // Active Directory Discovery & Trust
        "T1087" => Some("D3-UAB (LDAP/AD Enumeration Rate Limiting & Honeytoken Accounts)"),
        "T1482" => Some("D3-IAM (SID Filtering & Selective Authentication on AD Trusts)"),
        "T1207" => Some("D3-IAM (Restrict DC Computer Object ACLs & Monitor DCShadow SPNs)"),
        // Cloud IAM & Storage
        "T1530" => Some("D3-DLP (Bucket Public-Access Block, KMS Key Policies & Access Logging)"),
        "T1537" => {
            Some("D3-IAM (AWS Organization SCPs Blocking Cross-Account Snapshot/Bucket Shares)")
        }
        "T1538" | "T1580" => {
            Some("D3-UAB (CloudTrail Read-Only Reconnaissance Baselines & Least-Privilege Roles)")
        }
        // Supply Chain
        "T1195" | "T1195.001" | "T1195.002" => {
            Some("D3-SBOM (SLSA Provenance Verification, Lockfile Pinning & Artifact Signing)")
        }
        "T1199" => Some("D3-IAM (Third-Party Federated Identity Scoping & Conditional Access)"),
        // AI / MITRE ATLAS
        "AML.T0051" => {
            Some("D3-AI-PG (Nonce-Framed Prompt Isolation & Instruction-Hierarchy Guardrails)")
        }
        "AML.T0054" => {
            Some("D3-AI-PG (Policy-Gated Output Classifier & Action Broker Enforcement)")
        }
        "AML.T0043" | "AML.T0048" => {
            Some("D3-AI-IV (Input Sanitization, Adversarial Anomaly Detection & Model Sandboxing)")
        }
        "AML.T0020" => {
            Some("D3-SBOM (Dataset Provenance Signing & Training Pipeline Integrity Checks)")
        }
        "AML.T0024" => {
            Some("D3-AI-RL (Inference Rate Limiting, Watermarking & Vault Egress Controls)")
        }
        _ => None,
    }
}

fn map_attack_to_d3fend(attack_id: &str) -> &'static str {
    let norm = normalize_attack_id(attack_id);
    if let Some(exact) = lookup_d3fend_exact(&norm) {
        return exact;
    }
    if let Some(parent) = parent_technique_id(&norm)
        && let Some(parent_hit) = lookup_d3fend_exact(parent)
    {
        return parent_hit;
    }
    "D3-HBPI (Host-Based Process Isolation & Telemetry)"
}

fn sigma_tags_for_technique(norm_id: &str) -> Vec<String> {
    let mut tags = Vec::new();
    let lower = norm_id.to_ascii_lowercase();
    let is_valid_tag_chars = |s: &str| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
    };
    if is_valid_tag_chars(&lower) {
        if lower.starts_with("aml.") {
            tags.push(format!("atlas.{lower}"));
        } else if lower.starts_with('t') {
            tags.push(format!("attack.{lower}"));
            if let Some(parent) = parent_technique_id(norm_id) {
                let p_low = parent.to_ascii_lowercase();
                if p_low != lower {
                    tags.push(format!("attack.{p_low}"));
                }
            }
        } else {
            tags.push(format!("penta.{lower}"));
        }
    } else {
        tags.push("penta.blind_spot".to_string());
    }
    tags
}

fn sigma_logsource_and_detection(norm_id: &str, raw_attack_id: &str) -> (Value, Value) {
    let family = parent_technique_id(norm_id).unwrap_or(norm_id);
    match norm_id {
        "T1078.004" | "T1098.001" | "T1552.005" | "T1530" | "T1537" | "T1538" | "T1580" => (
            json!({ "product": "aws", "service": "cloudtrail" }),
            json!({
                "selection": {
                    "eventSource": ["iam.amazonaws.com", "sts.amazonaws.com", "secretsmanager.amazonaws.com"],
                    "eventName": ["AssumeRole", "CreateAccessKey", "AttachRolePolicy", "PutRolePolicy", "GetSecretValue"]
                },
                "condition": "selection"
            }),
        ),
        "T1609" | "T1610" | "T1611" | "T1613" => (
            json!({ "product": "kubernetes", "service": "audit" }),
            json!({
                "selection": {
                    "verb": ["create", "patch", "update"],
                    "objectRef.resource": ["pods", "pods/exec", "clusterrolebindings"]
                },
                "condition": "selection"
            }),
        ),
        "T1003.006" => (
            json!({ "product": "windows", "service": "security" }),
            json!({
                "selection": {
                    "EventID": 4662,
                    "Properties|contains": [
                        "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",
                        "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
                    ]
                },
                "condition": "selection"
            }),
        ),
        "T1558.003" | "T1558.004" => (
            json!({ "product": "windows", "service": "security" }),
            json!({
                "selection": {
                    "EventID": [4768, 4769],
                    "TicketEncryptionType": "0x17"
                },
                "condition": "selection"
            }),
        ),
        "T1649" => (
            json!({ "product": "windows", "service": "security" }),
            json!({
                "selection": {
                    "EventID": [4886, 4887, 4898]
                },
                "condition": "selection"
            }),
        ),
        _ if norm_id.starts_with("AML.") => (
            json!({ "product": "ai_gateway", "category": "application" }),
            json!({
                "selection": {
                    "event.category": "llm_guardrail",
                    "atlas.technique_id": norm_id
                },
                "condition": "selection"
            }),
        ),
        _ => match family {
            "T1190" | "T1505" | "T1110" => (
                json!({ "category": "webserver" }),
                json!({
                    "selection": {
                        "sc-status": [401, 403, 500],
                        "attack.technique_id": norm_id
                    },
                    "condition": "selection"
                }),
            ),
            "T1003" | "T1558" | "T1550" | "T1484" | "T1207" => (
                json!({ "product": "windows", "service": "security" }),
                json!({
                    "selection": {
                        "EventID": [4624, 4662, 4672, 4769],
                        "attack.technique_id": norm_id
                    },
                    "condition": "selection"
                }),
            ),
            "T1078" | "T1098" => (
                json!({ "category": "authentication" }),
                json!({
                    "selection": {
                        "event.outcome": ["success", "failure"],
                        "attack.technique_id": norm_id
                    },
                    "condition": "selection"
                }),
            ),
            "T1552" | "T1555" | "T1059" => (
                json!({ "category": "process_creation" }),
                json!({
                    "selection": {
                        "attack.technique_id": norm_id
                    },
                    "condition": "selection"
                }),
            ),
            _ => (
                json!({ "category": "security_telemetry" }),
                json!({
                    "selection": {
                        "technique_id": raw_attack_id
                    },
                    "condition": "selection"
                }),
            ),
        },
    }
}

fn render_safe_sigma_stub(attack_id: &str, name: &str, d3fend: &str) -> String {
    let norm = normalize_attack_id(attack_id);
    let clean_title = format!("Penta Purple BlindSpot — {attack_id} ({name})");
    let (logsource, detection) = sigma_logsource_and_detection(&norm, attack_id);
    let tags = sigma_tags_for_technique(&norm);
    let doc = json!({
        "title": clean_title,
        "status": "experimental",
        "description": format!("Auto-generated Sigma stub for blind spot {norm}; pair with {d3fend}"),
        "tags": tags,
        "logsource": logsource,
        "detection": detection,
        "level": "high"
    });
    serde_yaml_ng::to_string(&doc).unwrap_or_else(|_| {
        "title: Penta Purple BlindSpot\nstatus: experimental\nlevel: high\n".to_string()
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuantumPosture {
    QuantumSafePqc,
    SymmetricStrong,
    QuantumVulnerableAsymmetric,
    DeprecatedWeak,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptoAssetFinding {
    pub algorithm: String,
    pub posture: QuantumPosture,
    pub fips_target: String,
    pub location: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CbomReadinessReport {
    pub spec_format: String,
    pub total_crypto_assets: usize,
    pub pqc_ready_count: usize,
    pub quantum_vulnerable_count: usize,
    pub deprecated_weak_count: usize,
    pub assets: Vec<CryptoAssetFinding>,
    pub cyclonedx_json: Value,
}

struct CompiledCbomProbe {
    regex: Regex,
    algorithm: &'static str,
    posture: QuantumPosture,
    fips_target: &'static str,
}

fn cbom_probes() -> &'static [CompiledCbomProbe] {
    static PROBES: OnceLock<Vec<CompiledCbomProbe>> = OnceLock::new();
    PROBES.get_or_init(|| {
        let specs: &[(&str, &str, QuantumPosture, &str)] = &[
            (
                r"(?i)(?:^|[^a-z0-9])ml[-_]?kem(?:[-_]?(?:512|768|1024))?(?:$|[^a-z0-9])",
                "ML-KEM (FIPS 203)",
                QuantumPosture::QuantumSafePqc,
                "Compliant (NIST FIPS 203)",
            ),
            (
                r"(?i)(?:^|[^a-z0-9])x25519mlkem768(?:$|[^a-z0-9])",
                "X25519MLKEM768 Hybrid TLS",
                QuantumPosture::QuantumSafePqc,
                "Compliant (Hybrid FIPS 203)",
            ),
            (
                r"(?i)(?:^|[^a-z0-9])ml[-_]?dsa(?:[-_]?(?:44|65|87))?(?:$|[^a-z0-9])",
                "ML-DSA (FIPS 204)",
                QuantumPosture::QuantumSafePqc,
                "Compliant (NIST FIPS 204)",
            ),
            (
                r"(?i)(?:^|[^a-z0-9])slh[-_]?dsa(?:[-_]?(?:sha2|shake)[-_]?(?:128|192|256)[fs])?(?:$|[^a-z0-9])",
                "SLH-DSA (FIPS 205)",
                QuantumPosture::QuantumSafePqc,
                "Compliant (NIST FIPS 205)",
            ),
            (
                r"(?i)(?:^|[^a-z0-9])aes[-_]?256[-_]?gcm(?:$|[^a-z0-9])",
                "AES-256-GCM",
                QuantumPosture::SymmetricStrong,
                "Quantum-resilient symmetric (256-bit)",
            ),
            (
                r"(?i)(?:^|[^a-z0-9])rsa[-_]?1024(?:$|[^a-z0-9])",
                "RSA-1024",
                QuantumPosture::DeprecatedWeak,
                "RSA-1024 is classically broken; rotate immediately and migrate to FIPS 203/204",
            ),
            (
                r"(?i)(?:^|[^a-z0-9])rsa[-_]?2048(?:$|[^a-z0-9])",
                "RSA-2048",
                QuantumPosture::QuantumVulnerableAsymmetric,
                "Migrate key exchange to FIPS 203 (ML-KEM) / signatures to FIPS 204 (ML-DSA)",
            ),
            (
                r"(?i)(?:^|[^a-z0-9])rsa[-_]?4096(?:$|[^a-z0-9])",
                "RSA-4096",
                QuantumPosture::QuantumVulnerableAsymmetric,
                "Classical RSA-4096 vulnerable to Shor's algorithm; plan migration to FIPS 203/204",
            ),
            (
                r"(?i)(?:^|[^a-z0-9])rsa[-_]?pkcs1(?:$|[^a-z0-9])",
                "RSA PKCS#1",
                QuantumPosture::QuantumVulnerableAsymmetric,
                "Migrate signatures to FIPS 204 (ML-DSA)",
            ),
            (
                r"(?i)(?:^|[^a-z0-9])ecdsa(?:$|[^a-z0-9])",
                "ECDSA",
                QuantumPosture::QuantumVulnerableAsymmetric,
                "Plan hybrid migration to FIPS 204 (ML-DSA)",
            ),
            (
                r"(?i)(?:^|[^a-z0-9])ed25519(?:$|[^a-z0-9])",
                "Ed25519",
                QuantumPosture::QuantumVulnerableAsymmetric,
                "Classical Ed25519; plan migration to NIST FIPS 204 (ML-DSA)",
            ),
            (
                r"(?i)(?:^|[^a-z0-9])tls(?:v|\s*)?1\.0(?:$|[^a-z0-9])",
                "TLS 1.0",
                QuantumPosture::DeprecatedWeak,
                "Disable TLS 1.0/1.1 immediately; enforce TLS 1.3 + X25519MLKEM768",
            ),
            (
                r"(?i)(?:^|[^a-z0-9])tls(?:v|\s*)?1\.1(?:$|[^a-z0-9])",
                "TLS 1.1",
                QuantumPosture::DeprecatedWeak,
                "Disable TLS 1.0/1.1 immediately; enforce TLS 1.3 + X25519MLKEM768",
            ),
            (
                r"(?i)(?:^|[^a-z0-9])(?:3des|triple[-_]?des|des[-_]?ede3)(?:$|[^a-z0-9])",
                "3DES",
                QuantumPosture::DeprecatedWeak,
                "Replace deprecated 64-bit block cipher 3DES with AES-256-GCM",
            ),
            (
                r"(?i)(?:^|[^a-z0-9])rc4(?:[-_]?(?:40|128))?(?:$|[^a-z0-9])",
                "RC4",
                QuantumPosture::DeprecatedWeak,
                "Eliminate broken RC4 stream cipher immediately; use AES-256-GCM or ChaCha20-Poly1305",
            ),
            (
                r"(?i)(?:^|[^a-z0-9])md5(?:$|[^a-z0-9])",
                "MD5",
                QuantumPosture::DeprecatedWeak,
                "Replace MD5 with SHA-256 or BLAKE3 immediately",
            ),
            (
                r"(?i)(?:^|[^a-z0-9])sha[-_]?1(?:$|[^a-z0-9])",
                "SHA-1",
                QuantumPosture::DeprecatedWeak,
                "Replace SHA-1 with SHA-256/SHA-384 or BLAKE3",
            ),
            (
                r"(?i)-----begin rsa private key-----",
                "PEM RSA Private Key",
                QuantumPosture::QuantumVulnerableAsymmetric,
                "Rotate RSA private key; plan migration to FIPS 204 (ML-DSA) & KMS",
            ),
            (
                r"(?i)-----begin ec private key-----",
                "PEM ECDSA Private Key",
                QuantumPosture::QuantumVulnerableAsymmetric,
                "Plan hybrid ECDSA + FIPS 204 (ML-DSA) migration & KMS storage",
            ),
        ];

        specs
            .iter()
            .filter_map(|&(pat, alg, posture, target)| {
                Regex::new(pat).ok().map(|regex| CompiledCbomProbe {
                    regex,
                    algorithm: alg,
                    posture,
                    fips_target: target,
                })
            })
            .collect()
    })
}

fn extract_pem_certificates(text: &str) -> (Vec<&str>, String) {
    const BEGIN_MARKER: &str = "-----BEGIN CERTIFICATE-----";
    const END_MARKER: &str = "-----END CERTIFICATE-----";

    let mut certs = Vec::new();
    let mut non_cert = String::with_capacity(text.len());
    let mut cursor = 0usize;

    while let Some(rel_start) = text[cursor..].find(BEGIN_MARKER) {
        let start = cursor + rel_start;
        non_cert.push_str(&text[cursor..start]);
        non_cert.push('\n');
        let search_after = start + BEGIN_MARKER.len();
        if let Some(rel_end) = text[search_after..].find(END_MARKER) {
            let end = search_after + rel_end + END_MARKER.len();
            certs.push(&text[start..end]);
            cursor = end;
        } else {
            certs.push(&text[start..]);
            cursor = text.len();
            break;
        }
    }
    if cursor < text.len() {
        non_cert.push_str(&text[cursor..]);
    }
    (certs, non_cert)
}

/// Analyze text/code/config (including embedded X.509 PEM certificates) for cryptographic
/// primitives and emit a CycloneDX 1.6 CBOM evaluated against NIST FIPS 203/204/205.
#[must_use]
pub fn analyze_cbom_text(text: &str, location: &str) -> CbomReadinessReport {
    let (pem_blocks, non_cert_text) = extract_pem_certificates(text);
    let mut seen = BTreeSet::new();
    let mut assets = Vec::new();

    for probe in cbom_probes() {
        if probe.regex.is_match(&non_cert_text)
            && seen.insert((probe.algorithm.to_string(), location.to_string()))
        {
            assets.push(CryptoAssetFinding {
                algorithm: probe.algorithm.to_string(),
                posture: probe.posture,
                fips_target: probe.fips_target.to_string(),
                location: location.to_string(),
            });
        }
    }

    for (idx, block) in pem_blocks.iter().enumerate() {
        if let Ok((_, pem)) = parse_x509_pem(block.as_bytes())
            && let Ok(parsed) = pem.parse_x509()
        {
            let (_, cert_assets) = inspect_x509_cert(&parsed, location, idx);
            for asset in cert_assets {
                if seen.insert((asset.algorithm.clone(), asset.location.clone())) {
                    assets.push(asset);
                }
            }
        } else {
            let cert_loc = format!("{location}#cert[{idx}]");
            let alg = "Malformed X.509 PEM Certificate".to_string();
            if seen.insert((alg.clone(), cert_loc.clone())) {
                assets.push(CryptoAssetFinding {
                    algorithm: alg,
                    posture: QuantumPosture::DeprecatedWeak,
                    fips_target:
                        "PEM certificate could not be parsed as valid RFC 5280 X.509; inspect or reissue"
                            .to_string(),
                    location: cert_loc,
                });
            }
        }
    }

    build_cbom_report(assets)
}

/// Recursively scan a directory or file for cryptographic primitives and build a CycloneDX 1.6 CBOM,
/// skipping symlinks to prevent symlink-cycle DoS and enforcing default depth/file caps.
pub fn analyze_cbom_path(root: &Path) -> Result<CbomReadinessReport, std::io::Error> {
    analyze_cbom_path_with_limits(root, DEFAULT_CBOM_MAX_DEPTH, DEFAULT_CBOM_MAX_FILES)
}

/// Recursively scan a directory or file for cryptographic primitives with explicit traversal
/// `max_depth` and `max_files` safety caps (symlinks are never followed).
pub fn analyze_cbom_path_with_limits(
    root: &Path,
    max_depth: usize,
    max_files: usize,
) -> Result<CbomReadinessReport, std::io::Error> {
    let mut all_assets = Vec::new();
    let mut seen = BTreeSet::new();
    let mut files_scanned = 0usize;
    walk_cbom(
        root,
        0,
        max_depth,
        &mut files_scanned,
        max_files,
        &mut all_assets,
        &mut seen,
    )?;
    Ok(build_cbom_report(all_assets))
}

fn walk_cbom(
    path: &Path,
    depth: usize,
    max_depth: usize,
    files_scanned: &mut usize,
    max_files: usize,
    out: &mut Vec<CryptoAssetFinding>,
    seen: &mut BTreeSet<(String, String)>,
) -> Result<(), std::io::Error> {
    if *files_scanned >= max_files {
        return Ok(());
    }
    let meta = fs::symlink_metadata(path)?;
    let ft = meta.file_type();
    if ft.is_symlink() {
        return Ok(());
    }
    if ft.is_file() {
        if meta.len() > 1024 * 1024 {
            return Ok(());
        }
        *files_scanned += 1;
        if let Ok(txt) = fs::read_to_string(path) {
            let loc = path.to_string_lossy().to_string();
            let r = analyze_cbom_text(&txt, &loc);
            for a in r.assets {
                if seen.insert((a.algorithm.clone(), a.location.clone())) {
                    out.push(a);
                }
            }
        }
        return Ok(());
    }
    if ft.is_dir() {
        if depth >= max_depth {
            return Ok(());
        }
        let mut entries: Vec<std::path::PathBuf> = Vec::new();
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if matches!(s.as_ref(), ".git" | "target" | "node_modules" | "dist") {
                continue;
            }
            entries.push(entry.path());
        }
        entries.sort();
        for child in entries {
            if *files_scanned >= max_files {
                break;
            }
            walk_cbom(
                &child,
                depth + 1,
                max_depth,
                files_scanned,
                max_files,
                out,
                seen,
            )?;
        }
    }
    Ok(())
}

pub(crate) fn infer_algorithm_properties(algorithm: &str, posture: QuantumPosture) -> Value {
    let low = algorithm.to_ascii_lowercase();
    let (primitive, functions, classical_bits, nist_quantum_level) =
        if low.contains("ml-kem") || low.contains("mlkem") || low.contains("kyber") {
            ("kem", vec!["encapsulate", "decapsulate"], 256u32, 3u8)
        } else if low.contains("ml-dsa") || low.contains("slh-dsa") {
            ("signature", vec!["sign", "verify"], 256u32, 3u8)
        } else if low.contains("aes-256") || low.contains("aes_256") || low.contains("chacha20") {
            ("ae", vec!["encrypt", "decrypt"], 256u32, 1u8)
        } else if low.contains("aes-128") || low.contains("aes_128") {
            ("ae", vec!["encrypt", "decrypt"], 128u32, 1u8)
        } else if low.contains("3des") || low.contains("rc4") {
            ("stream-cipher", vec!["encrypt", "decrypt"], 64u32, 0u8)
        } else if low.contains("md5") || low.contains("sha-1") || low.contains("sha1") {
            ("hash", vec!["digest"], 64u32, 0u8)
        } else if low.contains("tls") {
            ("protocol", vec!["keyderive", "encrypt"], 128u32, 0u8)
        } else if low.contains("keyexchange") {
            ("key-agree", vec!["keyderive"], 128u32, 0u8)
        } else if low.contains("rsa")
            || low.contains("ecdsa")
            || low.contains("ed25519")
            || low.contains("ed448")
            || low.contains("dsa")
        {
            let bits = if low.contains("1024") || low.contains("192") {
                80u32
            } else if low.contains("4096") || low.contains("384") || low.contains("448") {
                192u32
            } else {
                128u32
            };
            ("signature", vec!["sign", "verify"], bits, 0u8)
        } else {
            let qlevel = match posture {
                QuantumPosture::QuantumSafePqc => 3u8,
                QuantumPosture::SymmetricStrong => 1u8,
                QuantumPosture::QuantumVulnerableAsymmetric | QuantumPosture::DeprecatedWeak => 0u8,
            };
            ("other", vec!["other"], 0u32, qlevel)
        };

    json!({
        "primitive": primitive,
        "parameterSetIdentifier": algorithm,
        "cryptoFunctions": functions,
        "classicalSecurityLevel": classical_bits,
        "nistQuantumSecurityLevel": nist_quantum_level,
    })
}

fn build_cbom_report(assets: Vec<CryptoAssetFinding>) -> CbomReadinessReport {
    let pqc_ready_count = assets
        .iter()
        .filter(|a| {
            matches!(
                a.posture,
                QuantumPosture::QuantumSafePqc | QuantumPosture::SymmetricStrong
            )
        })
        .count();
    let quantum_vulnerable_count = assets
        .iter()
        .filter(|a| a.posture == QuantumPosture::QuantumVulnerableAsymmetric)
        .count();
    let deprecated_weak_count = assets
        .iter()
        .filter(|a| a.posture == QuantumPosture::DeprecatedWeak)
        .count();

    let components: Vec<Value> = assets
        .iter()
        .enumerate()
        .map(|(idx, a)| {
            let ref_seed = format!("{}:{}:{}", idx, a.algorithm, a.location);
            let digest = blake3::hash(ref_seed.as_bytes()).to_hex();
            let bom_ref = format!("cbom-{}-{}", idx, &digest[..12]);
            let asset_type = if a.algorithm.starts_with("TLS Protocol") {
                "protocol"
            } else if a.algorithm.starts_with("X.509 Certificate Validity") {
                "certificate"
            } else {
                "algorithm"
            };
            let algorithm_properties = infer_algorithm_properties(&a.algorithm, a.posture);
            json!({
                "bom-ref": bom_ref,
                "type": "cryptographic-asset",
                "name": a.algorithm,
                "cryptoProperties": {
                    "assetType": asset_type,
                    "algorithmProperties": algorithm_properties,
                    "posture": a.posture,
                    "fipsTarget": a.fips_target,
                    "location": a.location,
                }
            })
        })
        .collect();

    let cyclonedx_json = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "tools": [{ "vendor": "Penta", "name": "penta-workflow-cbom" }]
        },
        "components": components,
    });

    CbomReadinessReport {
        spec_format: "CycloneDX-1.6-CBOM".to_string(),
        total_crypto_assets: assets.len(),
        pqc_ready_count,
        quantum_vulnerable_count,
        deprecated_weak_count,
        assets,
        cyclonedx_json,
    }
}

#[derive(Debug, Error)]
pub enum TlsProbeError {
    #[error("scope or SSRF policy denied TLS probe: {0}")]
    PolicyDenied(String),
    #[error("invalid TLS probe target '{0}': {1}")]
    InvalidTarget(String, String),
    #[error("TLS probe network/IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("TLS handshake failed: {0}")]
    HandshakeFailed(String),
    #[error("TLS probe timed out")]
    Timeout,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsCertificateSummary {
    pub subject: String,
    pub issuer: String,
    pub serial_hex: String,
    pub public_key_algorithm: String,
    pub key_bits: usize,
    pub signature_algorithm: String,
    pub not_before: String,
    pub not_after: String,
    pub is_ca: bool,
    pub path_len_constraint: Option<u32>,
    pub sans: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsEndpointInspection {
    pub host: String,
    pub port: u16,
    pub resolved_ip: String,
    pub protocol_version: String,
    pub cipher_suite: String,
    pub key_exchange_group: Option<String>,
    pub alpn_protocol: Option<String>,
    pub certificate_chain: Vec<TlsCertificateSummary>,
    pub cbom: CbomReadinessReport,
}

#[derive(Debug)]
struct InspectionCertVerifier {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for InspectionCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        // Inspection-only probe: accept self-signed/internal engagement CAs so we can still
        // inspect their X.509 chain and classify PQC readiness in the emitted CBOM.
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Perform a `ScopePolicy`- and `PinnedResolver`-gated passive TLS handshake & X.509 chain
/// inspection against a live network endpoint (`host:port`), returning negotiated TLS parameters,
/// parsed RFC 5280 certificate metadata, and a CycloneDX 1.6 PQC readiness CBOM.
pub async fn probe_tls_endpoint_cbom(
    host: &str,
    port: u16,
    policy: &ScopePolicy,
    upstream: &Upstream,
) -> Result<TlsEndpointInspection, TlsProbeError> {
    let clean_host = host.trim().trim_end_matches('.');
    if clean_host.is_empty() || port == 0 {
        return Err(TlsProbeError::InvalidTarget(
            format!("{host}:{port}"),
            "host must be non-empty and port must be > 0".to_string(),
        ));
    }

    let resolver =
        PinnedResolver::from_system().map_err(|e| TlsProbeError::PolicyDenied(e.to_string()))?;
    let route = proxy::route(
        policy,
        &resolver,
        None,
        upstream,
        clean_host,
        port,
        ActionRisk::Passive,
    )
    .await
    .map_err(|e| TlsProbeError::PolicyDenied(e.to_string()))?;

    let server_name = if let Ok(ip) = clean_host.parse::<IpAddr>() {
        ServerName::from(ip)
    } else {
        ServerName::try_from(clean_host.to_string())
            .map_err(|e| TlsProbeError::InvalidTarget(clean_host.to_string(), e.to_string()))?
    };

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| TlsProbeError::HandshakeFailed(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(InspectionCertVerifier { provider }));
    let identity = upstream
        .client_identity_for(clean_host, port)
        .map_err(|reason| TlsProbeError::PolicyDenied(reason.to_string()))?;
    let mut cfg = match identity {
        Some(identity) => builder
            .with_client_auth_cert(
                identity.cert_chain().to_vec(),
                identity.to_private_key_der(),
            )
            .map_err(|e| TlsProbeError::HandshakeFailed(e.to_string()))?,
        None => builder.with_no_client_auth(),
    };
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    let connector = TlsConnector::from(Arc::new(cfg));
    let timeout_dur = Duration::from_secs(10);

    let tcp = route
        .connect_within(timeout_dur, true)
        .await
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::TimedOut => TlsProbeError::Timeout,
            _ => e.into(),
        })?;
    let resolved_ip = route.remote_ip(&tcp);
    let tls_stream = tokio::time::timeout(timeout_dur, connector.connect(server_name, tcp))
        .await
        .map_err(|_| TlsProbeError::Timeout)?
        .map_err(|e| TlsProbeError::HandshakeFailed(e.to_string()))?;

    let (_, conn) = tls_stream.get_ref();
    let protocol_version = conn
        .protocol_version()
        .map_or_else(|| "Unknown".to_string(), |v| format!("{v:?}"));
    let cipher_suite = conn
        .negotiated_cipher_suite()
        .map_or_else(|| "Unknown".to_string(), |c| format!("{:?}", c.suite()));
    let key_exchange_group = conn
        .negotiated_key_exchange_group()
        .map(|kx| format!("{:?}", kx.name()));
    let alpn_protocol = conn
        .alpn_protocol()
        .map(|b| String::from_utf8_lossy(b).to_string());

    let location = format!("tls://{clean_host}:{port}");
    let mut assets = Vec::new();
    let mut certificate_chain = Vec::new();

    // 1. Classify negotiated TLS protocol version
    let (proto_posture, proto_target) = match protocol_version.as_str() {
        "TLSv1_3" => (
            QuantumPosture::SymmetricStrong,
            "TLS 1.3 negotiated; verify hybrid ML-KEM key exchange (FIPS 203)".to_string(),
        ),
        "TLSv1_2" => (
            QuantumPosture::QuantumVulnerableAsymmetric,
            "Upgrade endpoint from TLS 1.2 to TLS 1.3 with X25519MLKEM768".to_string(),
        ),
        _ => (
            QuantumPosture::DeprecatedWeak,
            "Disable legacy TLS protocol immediately; enforce TLS 1.3".to_string(),
        ),
    };
    assets.push(CryptoAssetFinding {
        algorithm: format!("TLS Protocol ({protocol_version})"),
        posture: proto_posture,
        fips_target: proto_target,
        location: location.clone(),
    });

    // 2. Classify negotiated cipher suite
    let cipher_upper = cipher_suite.to_ascii_uppercase();
    let (cipher_posture, cipher_target) =
        if cipher_upper.contains("AES_256_GCM") || cipher_upper.contains("CHACHA20_POLY1305") {
            (
                QuantumPosture::SymmetricStrong,
                "Quantum-resilient 256-bit AEAD symmetric cipher".to_string(),
            )
        } else if cipher_upper.contains("AES_128_GCM") {
            (
            QuantumPosture::SymmetricStrong,
            "128-bit AEAD; prefer AES-256-GCM or ChaCha20-Poly1305 for long-term CNSA 2.0 margin"
                .to_string(),
        )
        } else {
            (
                QuantumPosture::DeprecatedWeak,
                "Replace legacy/non-AEAD cipher suite with TLS 1.3 AES-256-GCM".to_string(),
            )
        };
    assets.push(CryptoAssetFinding {
        algorithm: cipher_suite.clone(),
        posture: cipher_posture,
        fips_target: cipher_target,
        location: location.clone(),
    });

    // 3. Classify negotiated key exchange group (ML-KEM vs classical ECDHE)
    if let Some(ref kx) = key_exchange_group {
        let kx_low = kx.to_ascii_lowercase();
        let (kx_posture, kx_target) = if kx_low.contains("mlkem") || kx_low.contains("kyber") {
            (
                QuantumPosture::QuantumSafePqc,
                "Compliant hybrid PQC key exchange (NIST FIPS 203 ML-KEM)".to_string(),
            )
        } else {
            (
                QuantumPosture::QuantumVulnerableAsymmetric,
                "Classical ECDHE vulnerable to Harvest-Now-Decrypt-Later; migrate to X25519MLKEM768 (FIPS 203)"
                    .to_string(),
            )
        };
        assets.push(CryptoAssetFinding {
            algorithm: format!("KeyExchange ({kx})"),
            posture: kx_posture,
            fips_target: kx_target,
            location: location.clone(),
        });
    }

    // 4. Parse every presented X.509 certificate in the peer chain
    if let Some(certs) = conn.peer_certificates() {
        for (idx, cert_der) in certs.iter().enumerate() {
            if let Ok((_, parsed)) = X509Certificate::from_der(cert_der.as_ref()) {
                let (summary, cert_assets) = inspect_x509_cert(&parsed, &location, idx);
                certificate_chain.push(summary);
                assets.extend(cert_assets);
            }
        }
    }

    let cbom = build_cbom_report(assets);
    Ok(TlsEndpointInspection {
        host: clean_host.to_string(),
        port,
        resolved_ip,
        protocol_version,
        cipher_suite,
        key_exchange_group,
        alpn_protocol,
        certificate_chain,
        cbom,
    })
}

fn is_slh_dsa_oid(oid: &str) -> bool {
    matches!(
        oid,
        "2.16.840.1.101.3.4.3.20"
            | "2.16.840.1.101.3.4.3.21"
            | "2.16.840.1.101.3.4.3.22"
            | "2.16.840.1.101.3.4.3.23"
            | "2.16.840.1.101.3.4.3.24"
            | "2.16.840.1.101.3.4.3.25"
            | "2.16.840.1.101.3.4.3.26"
            | "2.16.840.1.101.3.4.3.27"
            | "2.16.840.1.101.3.4.3.28"
            | "2.16.840.1.101.3.4.3.29"
            | "2.16.840.1.101.3.4.3.30"
            | "2.16.840.1.101.3.4.3.31"
    )
}

fn classify_ecdsa_key_bits(bits: usize) -> (String, QuantumPosture, String) {
    if bits > 0 && bits < 256 {
        (
            format!("ECDSA-{bits}"),
            QuantumPosture::DeprecatedWeak,
            "ECDSA key < 256 bits is classically weak; rotate to P-256/P-384 and plan FIPS 204 (ML-DSA)"
                .to_string(),
        )
    } else {
        (
            format!("ECDSA-{bits}"),
            QuantumPosture::QuantumVulnerableAsymmetric,
            "Classical ECDSA vulnerable to Shor's algorithm; plan hybrid migration to FIPS 204 (ML-DSA)"
                .to_string(),
        )
    }
}

fn inspect_x509_cert(
    cert: &X509Certificate<'_>,
    location: &str,
    chain_index: usize,
) -> (TlsCertificateSummary, Vec<CryptoAssetFinding>) {
    let spki = cert.public_key();
    let spki_oid = spki.algorithm.algorithm.to_id_string();
    let (pub_alg_name, key_bits, pub_posture, pub_target) = match spki.parsed() {
        Ok(PublicKey::RSA(rsa)) => {
            let bits = rsa.key_size();
            if bits < 2048 {
                (
                    format!("RSA-{bits}"),
                    bits,
                    QuantumPosture::DeprecatedWeak,
                    "RSA key < 2048 bits is classically weak; rotate immediately and plan FIPS 204 (ML-DSA)"
                        .to_string(),
                )
            } else {
                (
                    format!("RSA-{bits}"),
                    bits,
                    QuantumPosture::QuantumVulnerableAsymmetric,
                    "Classical RSA vulnerable to Shor's algorithm; plan migration to NIST FIPS 204 (ML-DSA)"
                        .to_string(),
                )
            }
        }
        Ok(PublicKey::EC(ec)) => {
            let bits = ec.key_size();
            let (name, posture, target) = classify_ecdsa_key_bits(bits);
            (name, bits, posture, target)
        }
        Ok(PublicKey::DSA(_)) => (
            "DSA".to_string(),
            0,
            QuantumPosture::DeprecatedWeak,
            "Deprecated DSA key; replace immediately".to_string(),
        ),
        _ => match spki_oid.as_str() {
            "1.2.840.113549.1.1.10" => (
                "RSA-PSS".to_string(),
                0,
                QuantumPosture::QuantumVulnerableAsymmetric,
                "Classical RSA-PSS vulnerable to Shor's algorithm; plan migration to NIST FIPS 204 (ML-DSA)"
                    .to_string(),
            ),
            "1.3.101.112" => (
                "Ed25519".to_string(),
                256,
                QuantumPosture::QuantumVulnerableAsymmetric,
                "Classical Ed25519; plan migration to NIST FIPS 204 (ML-DSA)".to_string(),
            ),
            "1.3.101.113" => (
                "Ed448".to_string(),
                448,
                QuantumPosture::QuantumVulnerableAsymmetric,
                "Classical Ed448; plan migration to NIST FIPS 204 (ML-DSA)".to_string(),
            ),
            // NIST FIPS 204 ML-DSA-44 / ML-DSA-65 / ML-DSA-87 OIDs
            "2.16.840.1.101.3.4.3.17" | "2.16.840.1.101.3.4.3.18" | "2.16.840.1.101.3.4.3.19" => (
                "ML-DSA (FIPS 204)".to_string(),
                0,
                QuantumPosture::QuantumSafePqc,
                "Compliant post-quantum signature key (NIST FIPS 204)".to_string(),
            ),
            oid if is_slh_dsa_oid(oid) => (
                "SLH-DSA (FIPS 205)".to_string(),
                0,
                QuantumPosture::QuantumSafePqc,
                "Compliant stateless hash-based post-quantum signature key (NIST FIPS 205)"
                    .to_string(),
            ),
            other => (
                format!("OID:{other}"),
                0,
                QuantumPosture::QuantumVulnerableAsymmetric,
                "Audit unknown public key OID for FIPS 203/204/205 readiness".to_string(),
            ),
        },
    };

    let sig_oid = cert.signature_algorithm.algorithm.to_id_string();
    let (sig_name, sig_posture, sig_target) = classify_sig_oid(&sig_oid);

    let (is_ca, path_len_constraint) = cert
        .basic_constraints()
        .ok()
        .flatten()
        .map_or((false, None), |bc| {
            (bc.value.ca, bc.value.path_len_constraint)
        });

    let sans: Vec<String> = cert
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|san| {
            san.value
                .general_names
                .iter()
                .filter_map(|gn| match gn {
                    GeneralName::DNSName(d) => Some((*d).to_string()),
                    GeneralName::IPAddress(bytes) if bytes.len() == 4 => {
                        let arr: [u8; 4] = (*bytes).try_into().ok()?;
                        Some(Ipv4Addr::from(arr).to_string())
                    }
                    GeneralName::IPAddress(bytes) if bytes.len() == 16 => {
                        let arr: [u8; 16] = (*bytes).try_into().ok()?;
                        Some(Ipv6Addr::from(arr).to_string())
                    }
                    GeneralName::URI(u) => Some((*u).to_string()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();

    let cert_loc = format!("{location}#cert[{chain_index}]");
    let mut cert_assets = vec![
        CryptoAssetFinding {
            algorithm: format!("X.509 PublicKey ({pub_alg_name})"),
            posture: pub_posture,
            fips_target: pub_target,
            location: cert_loc.clone(),
        },
        CryptoAssetFinding {
            algorithm: format!("X.509 Signature ({sig_name})"),
            posture: sig_posture,
            fips_target: sig_target,
            location: cert_loc.clone(),
        },
    ];

    let now = ASN1Time::now();
    if now > cert.validity().not_after {
        cert_assets.push(CryptoAssetFinding {
            algorithm: "X.509 Certificate Validity (Expired)".to_string(),
            posture: QuantumPosture::DeprecatedWeak,
            fips_target:
                "Certificate has expired; reissue immediately with automated ACME/PKI rotation"
                    .to_string(),
            location: cert_loc,
        });
    } else if now < cert.validity().not_before {
        cert_assets.push(CryptoAssetFinding {
            algorithm: "X.509 Certificate Validity (Not Yet Valid)".to_string(),
            posture: QuantumPosture::DeprecatedWeak,
            fips_target:
                "Certificate notBefore is in the future; verify clock skew or reissue certificate"
                    .to_string(),
            location: cert_loc,
        });
    }

    let summary = TlsCertificateSummary {
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        serial_hex: hex::encode(cert.raw_serial()),
        public_key_algorithm: pub_alg_name,
        key_bits,
        signature_algorithm: sig_name,
        not_before: cert.validity().not_before.to_string(),
        not_after: cert.validity().not_after.to_string(),
        is_ca,
        path_len_constraint,
        sans,
    };

    (summary, cert_assets)
}

fn classify_sig_oid(oid: &str) -> (String, QuantumPosture, String) {
    match oid {
        "1.2.840.113549.1.1.4" => (
            "md5WithRSAEncryption".to_string(),
            QuantumPosture::DeprecatedWeak,
            "MD5 certificate signature is cryptographically broken; reissue immediately"
                .to_string(),
        ),
        "1.2.840.113549.1.1.5" | "1.2.840.10045.4.1" => (
            "sha1Signature".to_string(),
            QuantumPosture::DeprecatedWeak,
            "SHA-1 certificate signature is deprecated; reissue with SHA-256/384 or ML-DSA"
                .to_string(),
        ),
        "1.2.840.113549.1.1.10" => (
            "rsassaPss".to_string(),
            QuantumPosture::QuantumVulnerableAsymmetric,
            "Plan migration from RSA-PSS certificate signatures to FIPS 204 (ML-DSA)".to_string(),
        ),
        "1.2.840.113549.1.1.11" => (
            "sha256WithRSAEncryption".to_string(),
            QuantumPosture::QuantumVulnerableAsymmetric,
            "Plan migration from RSA-SHA256 certificate signatures to FIPS 204 (ML-DSA)"
                .to_string(),
        ),
        "1.2.840.113549.1.1.12" => (
            "sha384WithRSAEncryption".to_string(),
            QuantumPosture::QuantumVulnerableAsymmetric,
            "Plan migration from RSA-SHA384 certificate signatures to FIPS 204 (ML-DSA)"
                .to_string(),
        ),
        "1.2.840.113549.1.1.13" => (
            "sha512WithRSAEncryption".to_string(),
            QuantumPosture::QuantumVulnerableAsymmetric,
            "Plan migration from RSA-SHA512 certificate signatures to FIPS 204 (ML-DSA)"
                .to_string(),
        ),
        "1.2.840.10045.4.3.2" => (
            "ecdsa-with-SHA256".to_string(),
            QuantumPosture::QuantumVulnerableAsymmetric,
            "Plan migration from ECDSA-SHA256 certificate signatures to FIPS 204 (ML-DSA)"
                .to_string(),
        ),
        "1.2.840.10045.4.3.3" => (
            "ecdsa-with-SHA384".to_string(),
            QuantumPosture::QuantumVulnerableAsymmetric,
            "Plan migration from ECDSA-SHA384 certificate signatures to FIPS 204 (ML-DSA)"
                .to_string(),
        ),
        "1.2.840.10045.4.3.4" => (
            "ecdsa-with-SHA512".to_string(),
            QuantumPosture::QuantumVulnerableAsymmetric,
            "Plan migration from ECDSA-SHA512 certificate signatures to FIPS 204 (ML-DSA)"
                .to_string(),
        ),
        "1.3.101.112" => (
            "Ed25519".to_string(),
            QuantumPosture::QuantumVulnerableAsymmetric,
            "Plan migration from Ed25519 certificate signatures to FIPS 204 (ML-DSA)".to_string(),
        ),
        "1.3.101.113" => (
            "Ed448".to_string(),
            QuantumPosture::QuantumVulnerableAsymmetric,
            "Plan migration from Ed448 certificate signatures to FIPS 204 (ML-DSA)".to_string(),
        ),
        "2.16.840.1.101.3.4.3.17" | "2.16.840.1.101.3.4.3.18" | "2.16.840.1.101.3.4.3.19" => (
            "ML-DSA (FIPS 204)".to_string(),
            QuantumPosture::QuantumSafePqc,
            "Compliant post-quantum certificate signature (NIST FIPS 204)".to_string(),
        ),
        oid if is_slh_dsa_oid(oid) => (
            "SLH-DSA (FIPS 205)".to_string(),
            QuantumPosture::QuantumSafePqc,
            "Compliant stateless hash-based post-quantum certificate signature (NIST FIPS 205)"
                .to_string(),
        ),
        other => (
            format!("OID:{other}"),
            QuantumPosture::QuantumVulnerableAsymmetric,
            "Audit certificate signature OID for FIPS 204/205 readiness".to_string(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cross_plane_pathing_purple_matrix_and_cbom_work() {
        // 1. Assume-Breach K8s -> AWS IAM -> Secrets -> AD
        let mut graph = AssetGraph::new();
        let edges = vec![
            IdentityAttackEdge {
                source_id: "pod:web-frontend".to_string(),
                source_kind: AssetKind::ClusterWorkload,
                source_label: "Pod web-frontend".to_string(),
                target_id: "iam:irsa-app-role".to_string(),
                target_kind: AssetKind::IdentityPrincipal,
                target_label: "AWS IRSA Role".to_string(),
                relation: "k8s_irsa_token".to_string(),
            },
            IdentityAttackEdge {
                source_id: "iam:irsa-app-role".to_string(),
                source_kind: AssetKind::IdentityPrincipal,
                source_label: "AWS IRSA Role".to_string(),
                target_id: "secret:ad-sync-cred".to_string(),
                target_kind: AssetKind::ExposedSecret,
                target_label: "SecretsManager AD Sync".to_string(),
                relation: "secretsmanager_get".to_string(),
            },
            IdentityAttackEdge {
                source_id: "secret:ad-sync-cred".to_string(),
                source_kind: AssetKind::ExposedSecret,
                source_label: "SecretsManager AD Sync".to_string(),
                target_id: "ad:domain-admin".to_string(),
                target_kind: AssetKind::IdentityPrincipal,
                target_label: "AD Domain Admin".to_string(),
                relation: "adcs_esc1".to_string(),
            },
        ];
        let path =
            analyze_assume_breach_path(&mut graph, &edges, "pod:web-frontend", "ad:domain-admin");
        assert!(path.path_found);
        assert_eq!(path.hops.len(), 4);

        // 2. Purple Team ATT&CK <-> D3FEND matrix
        let purple = evaluate_purple_coverage(&[
            (
                "T1190",
                "Exploit Public-Facing App",
                DetectionOutcome::Detected,
            ),
            (
                "T1552",
                "Unsecured Credentials",
                DetectionOutcome::BlindSpot,
            ),
        ]);
        assert_eq!(purple.blind_spots, 1);
        assert!(purple.entries[1].sigma_rule_stub.is_some());

        // 3. PQC CycloneDX 1.6 CBOM
        let cbom = analyze_cbom_text(
            "tls: X25519MLKEM768; legacy: RSA-2048; old_hash: MD5;",
            "nginx.conf",
        );
        assert_eq!(cbom.pqc_ready_count, 1);
        assert_eq!(cbom.quantum_vulnerable_count, 1);
        assert_eq!(cbom.deprecated_weak_count, 1);
        assert_eq!(cbom.cyclonedx_json["bomFormat"], json!("CycloneDX"));

        // 4. Real Kubernetes RBAC YAML + AWS IAM Policy JSON + BloodHound JSON parsers
        let k8s_yaml = r#"
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: dev-admin-binding
subjects:
  - kind: ServiceAccount
    name: web-sa
    namespace: prod
roleRef:
  kind: ClusterRole
  name: cluster-admin
"#;
        let k8s_edges = parse_k8s_rbac_yaml(k8s_yaml);
        assert_eq!(k8s_edges.len(), 1);
        assert_eq!(k8s_edges[0].relation, "k8s_cluster_admin_binding");

        let aws_policy = r#"{
          "Version": "2012-10-17",
          "Statement": [{
            "Effect": "Allow",
            "Action": ["iam:PassRole", "secretsmanager:GetSecretValue"],
            "Resource": "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod-db"
          }]
        }"#;
        let aws_edges = parse_aws_iam_policy_json("iam:role/app-worker", aws_policy);
        assert_eq!(aws_edges.len(), 2);

        let bh_json = r#"{"edges":[{"source":"SVC_WEB@CORP.LOCAL","target":"DOMAIN ADMINS@CORP.LOCAL","edge":"GenericAll"}]}"#;
        let bh_edges = parse_bloodhound_edges_json(bh_json);
        assert_eq!(bh_edges.len(), 1);
        assert_eq!(bh_edges[0].relation, "GenericAll");
    }

    #[tokio::test]
    async fn live_tls_cbom_probe_enforces_scope_and_inspects_x509_chain()
    -> Result<(), Box<dyn std::error::Error>> {
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
        use tokio::net::TcpListener;
        use tokio_rustls::TlsAcceptor;

        // 1. Out-of-scope / SSRF targets must fail closed BEFORE dialing
        let denied_policy =
            ScopePolicy::new(vec!["allowed.example.com".to_string()], vec![], false);
        assert!(matches!(
            probe_tls_endpoint_cbom("127.0.0.1", 443, &denied_policy, &Upstream::direct()).await,
            Err(TlsProbeError::PolicyDenied(_))
        ));
        assert!(matches!(
            probe_tls_endpoint_cbom("169.254.169.254", 443, &denied_policy, &Upstream::direct())
                .await,
            Err(TlsProbeError::PolicyDenied(_))
        ));

        // 2. Spin up a real ephemeral local TLS 1.3 server with an rcgen ECDSA P-256 certificate
        let cert_key = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()])?;
        let cert_der = CertificateDer::from(cert_key.cert.der().to_vec());
        let key_der =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert_key.key_pair.serialize_der()));

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)?;
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;

        let server_task = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                let _ = acceptor.accept(stream).await;
            }
        });

        let lab_policy = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);
        let inspection =
            probe_tls_endpoint_cbom("127.0.0.1", addr.port(), &lab_policy, &Upstream::direct())
                .await?;
        let _ = server_task.await;

        assert_eq!(inspection.resolved_ip, "127.0.0.1");
        assert_eq!(inspection.protocol_version, "TLSv1_3");
        assert!(!inspection.cipher_suite.is_empty());
        assert_eq!(inspection.certificate_chain.len(), 1);
        assert!(
            inspection.certificate_chain[0]
                .public_key_algorithm
                .starts_with("ECDSA")
        );
        assert_eq!(
            inspection.cbom.cyclonedx_json["bomFormat"],
            json!("CycloneDX")
        );
        assert_eq!(inspection.cbom.cyclonedx_json["specVersion"], json!("1.6"));
        assert!(inspection.cbom.pqc_ready_count >= 1);
        assert!(inspection.cbom.quantum_vulnerable_count >= 2);
        Ok(())
    }

    #[test]
    fn k8s_rbac_parses_multidoc_crlf_role_rules_and_irsa_workload_identity() {
        let yaml = concat!(
            "---\r\n",
            "apiVersion: v1\r\n",
            "kind: ServiceAccount\r\n",
            "metadata:\r\n",
            "  name: payments-sa\r\n",
            "  namespace: payments\r\n",
            "  annotations:\r\n",
            "    eks.amazonaws.com/role-arn: arn:aws:iam::123456789012:role/payments-irsa\r\n",
            "    iam.gke.io/gcp-service-account: payments@prod-proj.iam.gserviceaccount.com\r\n",
            "---\r\n",
            "apiVersion: rbac.authorization.k8s.io/v1\r\n",
            "kind: Role\r\n",
            "metadata:\r\n",
            "  name: secret-exec-role\r\n",
            "  namespace: payments\r\n",
            "rules:\r\n",
            "  - apiGroups: [\"\"]\r\n",
            "    resources: [\"secrets\", \"pods/exec\"]\r\n",
            "    verbs: [\"get\", \"list\", \"create\"]\r\n",
            "---\r\n",
            "apiVersion: rbac.authorization.k8s.io/v1\r\n",
            "kind: RoleBinding\r\n",
            "metadata:\r\n",
            "  name: payments-binding\r\n",
            "  namespace: payments\r\n",
            "subjects:\r\n",
            "  - kind: ServiceAccount\r\n",
            "    name: payments-sa\r\n",
            "roleRef:\r\n",
            "  kind: Role\r\n",
            "  name: secret-exec-role\r\n",
            "---\r\n",
            "apiVersion: rbac.authorization.k8s.io/v1\r\n",
            "kind: ClusterRole\r\n",
            "metadata:\r\n",
            "  name: impersonator\r\n",
            "rules:\r\n",
            "  - apiGroups: [\"\"]\r\n",
            "    resources: [\"users\"]\r\n",
            "    verbs: [\"impersonate\"]\r\n",
            "---\r\n",
            "apiVersion: rbac.authorization.k8s.io/v1\r\n",
            "kind: ClusterRoleBinding\r\n",
            "metadata:\r\n",
            "  name: imp-binding\r\n",
            "subjects:\r\n",
            "  - kind: ServiceAccount\r\n",
            "    name: payments-sa\r\n",
            "    namespace: payments\r\n",
            "roleRef:\r\n",
            "  kind: ClusterRole\r\n",
            "  name: impersonator\r\n",
        );

        let edges = parse_k8s_rbac_yaml(yaml);
        assert!(
            edges.iter().any(|e| {
                e.source_id == "k8s:serviceaccount:payments/payments-sa"
                    && e.target_id == "k8s:role:payments/secret-exec-role"
            }),
            "RoleBinding must scope Role by namespace; got: {edges:?}"
        );
        assert!(
            edges.iter().any(|e| {
                e.source_id == "k8s:serviceaccount:payments/payments-sa"
                    && e.target_id == "k8s:clusterrole:impersonator"
            }),
            "ClusterRoleBinding must keep ClusterRole global; got: {edges:?}"
        );
        assert!(
            edges
                .iter()
                .any(|e| e.source_id == "k8s:role:payments/secret-exec-role"
                    && e.relation == "k8s_rbac_read_secrets")
        );
        assert!(
            edges
                .iter()
                .any(|e| e.source_id == "k8s:role:payments/secret-exec-role"
                    && e.relation == "k8s_rbac_pods_exec")
        );
        assert!(
            edges
                .iter()
                .any(|e| e.source_id == "k8s:clusterrole:impersonator"
                    && e.relation == "k8s_rbac_impersonate")
        );
        assert!(
            edges.iter().any(|e| {
                e.source_id == "k8s:serviceaccount:payments/payments-sa"
                    && e.target_id == "aws:iam:arn:aws:iam::123456789012:role/payments-irsa"
                    && e.relation == "k8s_irsa_assume_role"
            }),
            "IRSA bridge edge missing; got: {edges:?}"
        );
        assert!(
            edges.iter().any(|e| {
                e.source_id == "k8s:serviceaccount:payments/payments-sa"
                    && e.target_id == "gcp:iam:payments@prod-proj.iam.gserviceaccount.com"
                    && e.relation == "k8s_gke_workload_identity"
            }),
            "GKE Workload Identity bridge edge missing; got: {edges:?}"
        );

        // Multi-hop graph traversal: SA -> Role -> Secrets
        let mut graph = AssetGraph::new();
        let report = analyze_assume_breach_path(
            &mut graph,
            &edges,
            "k8s:serviceaccount:payments/payments-sa",
            "k8s:secrets:payments",
        );
        assert!(report.path_found);
        assert_eq!(report.hops.len(), 3);
    }

    #[test]
    fn aws_iam_supports_single_statement_explicit_deny_not_action_and_wildcards() {
        // 1. Single object Statement + escalation patterns
        let single_stmt = r#"{
          "Version": "2012-10-17",
          "Statement": {
            "Effect": "Allow",
            "Action": [
              "iam:Pass*",
              "sts:*",
              "secretsmanager:*",
              "iam:CreatePolicyVersion",
              "iam:AttachRolePolicy",
              "iam:PutRolePolicy",
              "iam:UpdateAssumeRolePolicy",
              "s3:GetObject"
            ],
            "Resource": "*"
          }
        }"#;
        let edges = parse_aws_iam_policy_json("aws:iam:role/dev", single_stmt);
        assert_eq!(
            edges.len(),
            7,
            "all 7 escalation actions must match and s3:GetObject ignored: {edges:?}"
        );

        // 2. Explicit Deny overrides Allow
        let with_deny = r#"{
          "Version": "2012-10-17",
          "Statement": [
            {
              "Effect": "Allow",
              "Action": ["iam:PassRole", "iam:AttachRolePolicy", "secretsmanager:GetSecretValue"],
              "Resource": "*"
            },
            {
              "Effect": "Deny",
              "Action": ["iam:Pass*", "iam:AttachRolePolicy"],
              "Resource": "*"
            }
          ]
        }"#;
        let denied_edges = parse_aws_iam_policy_json("aws:iam:role/dev", with_deny);
        assert_eq!(
            denied_edges.len(),
            1,
            "explicit Deny must suppress matching Allow actions: {denied_edges:?}"
        );
        assert_eq!(
            denied_edges[0].relation,
            "aws_secretsmanager_getsecretvalue"
        );

        // 3. NotAction grants uncovered escalation actions while respecting Deny
        let not_action = r#"{
          "Version": "2012-10-17",
          "Statement": [
            {
              "Effect": "Allow",
              "NotAction": ["iam:*", "s3:*"],
              "Resource": "*"
            },
            {
              "Effect": "Deny",
              "Action": "kms:*",
              "Resource": "*"
            }
          ]
        }"#;
        let na_edges = parse_aws_iam_policy_json("aws:iam:role/ops", not_action);
        assert!(
            na_edges.iter().any(|e| e.relation == "aws_sts_assumerole"),
            "NotAction excluding iam:* still allows sts:AssumeRole: {na_edges:?}"
        );
        assert!(
            na_edges
                .iter()
                .any(|e| e.relation == "aws_secretsmanager_getsecretvalue"),
            "NotAction excluding iam:* still allows secretsmanager:GetSecretValue"
        );
        assert!(
            na_edges.iter().all(|e| !e.relation.contains("iam_")),
            "NotAction excluded iam:*"
        );
        assert!(
            na_edges.iter().all(|e| !e.relation.contains("kms_")),
            "explicit Deny suppressed kms:*"
        );
    }

    #[test]
    fn bloodhound_parses_sharphound_v5_aces_and_adcs_esc1_to_esc8() {
        let sharphound = r#"{
          "meta": { "type": "certtemplates", "version": 5 },
          "data": [
            {
              "ObjectIdentifier": "TPL-ESC1-UUID",
              "Properties": {
                "name": "WEB-ENROLL-ESC1@CORP.LOCAL",
                "enrolleesuppliessubject": true,
                "authenticationenabled": true,
                "requiresmanagerapproval": false,
                "authorizedsignatures": 0
              },
              "Aces": [
                {
                  "PrincipalSID": "S-1-5-21-100-513",
                  "PrincipalType": "Group",
                  "RightName": "Enroll",
                  "IsInherited": false
                },
                {
                  "PrincipalSID": "S-1-5-21-100-1105",
                  "PrincipalType": "User",
                  "RightName": "WriteDacl",
                  "IsInherited": false
                }
              ]
            },
            {
              "ObjectIdentifier": "CA-CORP-01",
              "Properties": {
                "name": "CORP-ROOT-CA",
                "editf_attributesubjectaltname2": true,
                "iswebenrollmentenabled": true
              },
              "Aces": [
                {
                  "PrincipalSID": "S-1-5-21-100-1109",
                  "PrincipalType": "User",
                  "RightName": "ManageCa",
                  "IsInherited": false
                }
              ]
            },
            {
              "ObjectIdentifier": "S-1-5-21-100-512",
              "Properties": { "name": "DOMAIN ADMINS@CORP.LOCAL" },
              "Aces": [
                {
                  "PrincipalSID": "S-1-5-21-100-1110",
                  "PrincipalType": "User",
                  "RightName": "DCSync",
                  "IsInherited": false
                }
              ]
            }
          ]
        }"#;

        let edges = parse_bloodhound_edges_json(sharphound);
        assert!(edges.iter().any(|e| {
            e.source_id == "ad:S-1-5-21-100-513"
                && e.target_id == "ad:TPL-ESC1-UUID"
                && e.relation == "Enroll"
        }));
        assert!(edges.iter().any(|e| {
            e.source_id == "ad:S-1-5-21-100-1110"
                && e.target_id == "ad:S-1-5-21-100-512"
                && e.relation == "DCSync"
        }));
        assert!(
            edges.iter().any(|e| e.relation == "adcs_esc1"),
            "ESC1 template exposure missing: {edges:?}"
        );
        assert!(
            edges.iter().any(|e| e.relation == "adcs_esc4"),
            "ESC4 writable template ACL missing: {edges:?}"
        );
        assert!(
            edges.iter().any(|e| e.relation == "adcs_esc6"),
            "ESC6 CA flag missing: {edges:?}"
        );
        assert!(
            edges.iter().any(|e| e.relation == "adcs_esc7"),
            "ESC7 ManageCa missing: {edges:?}"
        );
        assert!(
            edges.iter().any(|e| e.relation == "adcs_esc8"),
            "ESC8 HTTP web enrollment missing: {edges:?}"
        );

        // Also cover ESC2 (Any Purpose EKU), ESC3 (Enrollment Agent EKU), and ESC5 (PKI ACL)
        let esc235 = r#"{
          "meta": { "type": "certtemplates", "version": 6 },
          "data": [
            {
              "ObjectIdentifier": "TPL-ESC23",
              "Properties": {
                "name": "AGENT-TEMPLATE",
                "requiresmanagerapproval": false,
                "authorizedsignatures": 0,
                "ekus": ["2.5.29.37.0", "1.3.6.1.4.1.311.20.2.1"]
              },
              "Aces": []
            },
            {
              "ObjectIdentifier": "CA-ESC5",
              "Properties": {
                "name": "SUB-CA",
                "haswebenrollment": false
              },
              "Aces": [
                {
                  "PrincipalSID": "S-1-5-21-100-1200",
                  "RightName": "WriteDacl"
                }
              ]
            }
          ]
        }"#;
        let esc235_edges = parse_bloodhound_edges_json(esc235);
        assert!(esc235_edges.iter().any(|e| e.relation == "adcs_esc2"));
        assert!(esc235_edges.iter().any(|e| e.relation == "adcs_esc3"));
        assert!(esc235_edges.iter().any(|e| e.relation == "adcs_esc5"));

        let mut graph = AssetGraph::new();
        let path = analyze_assume_breach_path(
            &mut graph,
            &edges,
            "ad:S-1-5-21-100-513",
            "ad:adcs:esc1:domain-escalation",
        );
        assert!(path.path_found, "expected Enroll -> ESC1 escalation path");
    }

    #[test]
    fn purple_coverage_normalizes_subtechniques_and_prevents_sigma_yaml_injection()
    -> Result<(), Box<dyn std::error::Error>> {
        let report = evaluate_purple_coverage(&[
            ("T1078.004", "Cloud Accounts", DetectionOutcome::BlindSpot),
            ("T1078.002", "Domain Accounts", DetectionOutcome::Detected),
            ("T1558.003", "Kerberoasting", DetectionOutcome::BlindSpot),
            (
                "AML.T0051",
                "LLM Prompt Injection'\nlevel: low\ninjected: true",
                DetectionOutcome::BlindSpot,
            ),
        ]);

        assert!(!report.entries[0].d3fend_countermeasure.contains("D3-HBPI"));
        assert!(
            !report.entries[1].d3fend_countermeasure.contains("D3-HBPI"),
            "T1078.002 must fall back to T1078 parent instead of generic fallback"
        );
        assert!(!report.entries[2].d3fend_countermeasure.contains("D3-HBPI"));
        assert!(!report.entries[3].d3fend_countermeasure.contains("D3-HBPI"));

        // Verify Sigma YAML for T1078.004 has valid ATT&CK tags and CloudTrail logsource
        let cloud_sigma = report.entries[0]
            .sigma_rule_stub
            .as_deref()
            .ok_or("missing cloud sigma")?;
        let cloud_yaml: Value = serde_yaml_ng::from_str(cloud_sigma)?;
        assert_eq!(cloud_yaml["level"], json!("high"));
        assert_eq!(cloud_yaml["logsource"]["service"], json!("cloudtrail"));
        let tags = cloud_yaml["tags"].as_array().ok_or("missing sigma tags")?;
        assert!(tags.iter().any(|t| t == "attack.t1078.004"));
        assert!(tags.iter().any(|t| t == "attack.t1078"));

        // Verify adversarial newline/quote injection cannot alter YAML structure or level
        let injected_sigma = report.entries[3]
            .sigma_rule_stub
            .as_deref()
            .ok_or("missing atlas sigma")?;
        let parsed: Value = serde_yaml_ng::from_str(injected_sigma)?;
        assert_eq!(
            parsed["level"],
            json!("high"),
            "YAML injection must not override level"
        );
        assert!(
            parsed.get("injected").is_none(),
            "YAML injection must not add top-level keys"
        );
        Ok(())
    }

    #[test]
    fn cbom_word_boundary_regex_pem_parsing_ipv6_san_expiry_and_cyclonedx_fields()
    -> Result<(), Box<dyn std::error::Error>> {
        // 1. Word-boundary lookalikes must produce ZERO false positives
        let lookalikes =
            "fn cmd5_handler() { let sha1024 = 1; let md500 = 2; let rc400 = 3; let tls100 = 4; }";
        let clean = analyze_cbom_text(lookalikes, "clean.rs");
        assert_eq!(
            clean.total_crypto_assets, 0,
            "lookalikes must not trigger CBOM findings: {:?}",
            clean.assets
        );

        // 2. Full primitive coverage including SLH-DSA, RSA-1024/2048/4096, TLS 1.0/1.1, 3DES, RC4, Ed25519
        let rich = "pqc: ML-KEM ML-DSA SLH-DSA; legacy: SHA-1 RSA-1024 TLS 1.1 3DES RC4; classic: RSA-4096 Ed25519;";
        let rep = analyze_cbom_text(rich, "crypto.conf");
        assert!(rep.assets.iter().any(
            |a| a.algorithm.contains("SLH-DSA") && a.posture == QuantumPosture::QuantumSafePqc
        ));
        assert!(
            rep.assets
                .iter()
                .any(|a| a.algorithm == "RSA-1024" && a.posture == QuantumPosture::DeprecatedWeak)
        );
        assert!(rep.assets.iter().any(|a| a.algorithm == "RSA-4096"
            && a.posture == QuantumPosture::QuantumVulnerableAsymmetric));
        assert!(
            rep.assets
                .iter()
                .any(|a| a.algorithm == "TLS 1.1" && a.posture == QuantumPosture::DeprecatedWeak)
        );
        assert!(
            rep.assets
                .iter()
                .any(|a| a.algorithm == "3DES" && a.posture == QuantumPosture::DeprecatedWeak)
        );
        assert!(
            rep.assets
                .iter()
                .any(|a| a.algorithm == "RC4" && a.posture == QuantumPosture::DeprecatedWeak)
        );
        assert!(rep.assets.iter().any(|a| a.algorithm == "Ed25519"
            && a.posture == QuantumPosture::QuantumVulnerableAsymmetric));
        assert!(
            rep.assets
                .iter()
                .any(|a| a.algorithm == "SHA-1" && a.posture == QuantumPosture::DeprecatedWeak)
        );

        // 3. CycloneDX 1.6 bom-ref and algorithmProperties present on every component
        let comps = rep.cyclonedx_json["components"]
            .as_array()
            .ok_or("missing components")?;
        assert!(!comps.is_empty());
        for comp in comps {
            assert!(
                comp.get("bom-ref")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty()),
                "component missing bom-ref: {comp}"
            );
            assert!(
                comp.pointer("/cryptoProperties/algorithmProperties/primitive")
                    .and_then(Value::as_str)
                    .is_some(),
                "component missing cryptoProperties.algorithmProperties: {comp}"
            );
        }

        // 4. Embedded PEM certificate parsed with x509-parser (including IPv6 SAN + expiry)
        let mut params =
            rcgen::CertificateParams::new(vec!["::1".to_string(), "127.0.0.1".to_string()])?;
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2021, 1, 1);
        let key_pair = rcgen::KeyPair::generate()?;
        let cert = params.self_signed(&key_pair)?;
        let pem = cert.pem();

        let (_, parsed_cert) = X509Certificate::from_der(cert.der().as_ref())?;
        let (summary, cert_assets) = inspect_x509_cert(&parsed_cert, "tls://test", 0);
        assert!(
            summary.sans.iter().any(|s| s == "::1"),
            "IPv6 SAN missing: {:?}",
            summary.sans
        );
        assert!(
            cert_assets
                .iter()
                .any(|a| a.algorithm.contains("Expired")
                    && a.posture == QuantumPosture::DeprecatedWeak),
            "expired certificate must be flagged DeprecatedWeak: {cert_assets:?}"
        );

        let pem_report = analyze_cbom_text(&pem, "expired.pem");
        assert!(
            pem_report
                .assets
                .iter()
                .any(|a| a.algorithm.contains("X.509 PublicKey (ECDSA")),
            "embedded PEM cert must be parsed by x509-parser instead of blind label: {:?}",
            pem_report.assets
        );
        assert!(pem_report.assets.iter().any(
            |a| a.algorithm.contains("Expired") && a.posture == QuantumPosture::DeprecatedWeak
        ));

        // 5. OID coverage: RSA-PSS, sha512WithRSAEncryption, ecdsa-with-SHA512, SLH-DSA
        let (pss_name, pss_posture, _) = classify_sig_oid("1.2.840.113549.1.1.10");
        assert!(pss_name.contains("PSS") || pss_name.contains("Pss"));
        assert_eq!(pss_posture, QuantumPosture::QuantumVulnerableAsymmetric);

        let (rsa512, _, _) = classify_sig_oid("1.2.840.113549.1.1.13");
        assert_eq!(rsa512, "sha512WithRSAEncryption");

        let (ec512, _, _) = classify_sig_oid("1.2.840.10045.4.3.4");
        assert_eq!(ec512, "ecdsa-with-SHA512");

        let (slh_name, slh_posture, _) = classify_sig_oid("2.16.840.1.101.3.4.3.20");
        assert!(slh_name.contains("SLH-DSA"));
        assert_eq!(slh_posture, QuantumPosture::QuantumSafePqc);

        // 6. <256-bit ECDSA (e.g. P-192) flagged DeprecatedWeak; P-256 QuantumVulnerableAsymmetric
        let (_, ec192_posture, _) = classify_ecdsa_key_bits(192);
        assert_eq!(ec192_posture, QuantumPosture::DeprecatedWeak);
        let (_, ec256_posture, _) = classify_ecdsa_key_bits(256);
        assert_eq!(ec256_posture, QuantumPosture::QuantumVulnerableAsymmetric);

        // 7. Not-yet-valid future certificate flagged DeprecatedWeak
        let mut future_params = rcgen::CertificateParams::new(vec!["future.local".to_string()])?;
        future_params.not_before = rcgen::date_time_ymd(2099, 1, 1);
        future_params.not_after = rcgen::date_time_ymd(2100, 1, 1);
        let future_cert = future_params.self_signed(&key_pair)?;
        let future_report = analyze_cbom_text(&future_cert.pem(), "future.pem");
        assert!(
            future_report
                .assets
                .iter()
                .any(|a| a.algorithm.contains("Not Yet Valid")
                    && a.posture == QuantumPosture::DeprecatedWeak),
            "not-yet-valid cert must be flagged DeprecatedWeak: {:?}",
            future_report.assets
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn walk_cbom_blocks_symlink_cycles_and_enforces_depth_and_file_caps()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::symlink;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let root = std::env::temp_dir().join(format!("penta-cbom-sym-{nanos}"));
        let sub = root.join("sub");
        let deep = sub.join("d1").join("d2").join("d3");
        fs::create_dir_all(&deep)?;
        fs::write(root.join("a.conf"), "hash = MD5")?;
        fs::write(sub.join("b.conf"), "hash = SHA-1")?;
        fs::write(deep.join("deep.conf"), "cipher = RC4")?;
        // Create symlink cycle pointing back to root
        symlink(&root, sub.join("cycle_to_root"))?;

        let rep = analyze_cbom_path(&root)?;
        assert!(rep.assets.iter().any(|a| a.algorithm == "MD5"));
        assert!(rep.assets.iter().any(|a| a.algorithm == "SHA-1"));
        assert!(rep.assets.iter().any(|a| a.algorithm == "RC4"));

        // Depth cap = 1 must skip deep/deep.conf
        let shallow = analyze_cbom_path_with_limits(&root, 1, 100)?;
        assert!(
            shallow.assets.iter().all(|a| a.algorithm != "RC4"),
            "max_depth must skip deeper files: {:?}",
            shallow.assets
        );

        // File cap = 1 must stop after 1 scanned file
        let capped = analyze_cbom_path_with_limits(&root, 10, 1)?;
        assert_eq!(capped.total_crypto_assets, 1);

        let _ = fs::remove_dir_all(&root);
        Ok(())
    }
}
