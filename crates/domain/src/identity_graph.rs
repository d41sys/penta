//! Identity attack edges across Kubernetes RBAC, cloud IAM and Active Directory: parsers for
//! RBAC manifests, AWS IAM policies and BloodHound exports.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::AssetKind;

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AssetGraph, AssetNode};
    use serde_json::json;

    /// The shortest directed path the edges give between two identities.
    fn hops_between(edges: &[IdentityAttackEdge], from: &str, to: &str) -> Vec<String> {
        let mut graph = AssetGraph::new();
        for edge in edges {
            for (id, kind, label) in [
                (&edge.source_id, edge.source_kind, &edge.source_label),
                (&edge.target_id, edge.target_kind, &edge.target_label),
            ] {
                graph.upsert_node(AssetNode {
                    id: id.clone(),
                    kind,
                    label: label.clone(),
                    metadata: json!({}),
                });
            }
            graph.connect(&edge.source_id, &edge.target_id, &edge.relation);
        }
        graph.shortest_path(from, to).unwrap_or_default()
    }

    #[test]
    fn assume_breach_path_and_real_format_parsers_work() {
        // 1. Assume-Breach K8s -> AWS IAM -> Secrets -> AD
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
        let hops = hops_between(&edges, "pod:web-frontend", "ad:domain-admin");
        assert_eq!(hops.len(), 4);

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
        let hops = hops_between(
            &edges,
            "k8s:serviceaccount:payments/payments-sa",
            "k8s:secrets:payments",
        );
        assert_eq!(hops.len(), 3);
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

        let hops = hops_between(
            &edges,
            "ad:S-1-5-21-100-513",
            "ad:adcs:esc1:domain-escalation",
        );
        assert!(!hops.is_empty(), "expected Enroll -> ESC1 escalation path");
    }
}
