//! Who can become whom: reads Kubernetes RBAC manifests, AWS IAM policies and BloodHound exports
//! into nodes and edges of the asset graph, and finds the shortest way from one identity to
//! another. Each edge is a right that lets its source act as, or take over, its target.
//!
//! Ids are the same whichever file names them, so a service account whose cloud role is in an
//! IAM policy leads on into that policy.

use std::collections::{BTreeMap, BTreeSet};

use domain::{AssetGraph, AssetKind, AssetNode, GraphEdgeView, GraphSnapshot};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use thiserror::Error;

use crate::traffic_detection::uses_anchor;

/// The most one identity file may hold.
pub const MAX_IDENTITY_BYTES: u64 = 16 * 1024 * 1024;
/// The most an IAM policy may hold: AWS itself stops at about ten kilobytes, and each statement
/// is held against each other one.
const MAX_POLICY_BYTES: usize = 64 * 1024;
/// The most identities one file may bring.
const MAX_IDENTITY_NODES: usize = 5_000;
/// The most links one file may bring.
const MAX_IDENTITY_EDGES: usize = 20_000;
/// The most characters of a name that are kept.
const MAX_NAME_CHARS: usize = 512;

/// The files that can be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityFormat {
    /// Roles, bindings and service accounts, as YAML or JSON.
    Kubernetes,
    /// One IAM policy document: what the identity it is attached to may do.
    AwsIam,
    /// `SharpHound` JSON, or a list of edges.
    BloodHound,
}

/// Why an identity file could not be read.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum IdentityFileError {
    #[error("the file is over {} KB, the most read at once", .0 / 1024)]
    TooLarge(u64),
    #[error("the file is not valid: {0}")]
    Broken(String),
    #[error("the file names no identity and no right that leads from one to another")]
    NoIdentities,
    #[error(
        "the file holds more than {MAX_IDENTITY_NODES} identities or {MAX_IDENTITY_EDGES} links"
    )]
    TooMany,
    #[error("an IAM policy does not say who it is attached to: name the user or role")]
    NoPrincipal,
}

/// What an identity file holds.
#[derive(Debug, Clone, PartialEq)]
pub struct IdentityFile {
    pub graph: GraphSnapshot<AssetNode>,
    /// Kubernetes roles that bindings name and the file does not hold: what they allow is not
    /// known, so a path through them cannot be seen.
    pub missing_roles: usize,
}

/// One step of a path: an identity, and the right that led to it (none for the start).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathHop {
    pub id: String,
    pub label: String,
    pub relation: Option<String>,
}

/// The shortest way from `from` to `to` along the graph's edges, or none.
#[must_use]
pub fn identity_path(graph: &AssetGraph, from: &str, to: &str) -> Option<Vec<PathHop>> {
    let ids = graph.shortest_path(from, to)?;
    Some(
        ids.iter()
            .enumerate()
            .map(|(i, id)| PathHop {
                id: id.clone(),
                label: graph
                    .node(id)
                    .map_or_else(|| id.clone(), |n| n.label.clone()),
                relation: (i > 0).then(|| graph.relations(&ids[i - 1], id).join(", ")),
            })
            .collect(),
    )
}

/// Reads an identity file. `principal` is who an IAM policy is attached to; the other formats
/// name their own identities.
///
/// # Errors
/// When the file is too large, is not the format, or holds nothing that leads anywhere.
pub fn read_identity_file(
    format: IdentityFormat,
    principal: &str,
    bytes: &[u8],
) -> Result<IdentityFile, IdentityFileError> {
    let max = match format {
        IdentityFormat::AwsIam => MAX_POLICY_BYTES as u64,
        IdentityFormat::Kubernetes | IdentityFormat::BloodHound => MAX_IDENTITY_BYTES,
    };
    if bytes.len() as u64 > max {
        return Err(IdentityFileError::TooLarge(max));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| IdentityFileError::Broken("it is not UTF-8 text".to_string()))?;
    // SharpHound starts its files with a byte order mark.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut links = Links::default();
    let mut missing_roles = 0;
    match format {
        IdentityFormat::Kubernetes => missing_roles = read_kubernetes(text, &mut links)?,
        IdentityFormat::AwsIam => read_iam_policy(principal, text, &mut links)?,
        IdentityFormat::BloodHound => read_bloodhound(text, &mut links)?,
    }
    links.finish(missing_roles)
}

/// One end of a link.
#[derive(Clone)]
struct End {
    id: String,
    kind: AssetKind,
    label: String,
}

impl End {
    fn new(id: impl Into<String>, kind: AssetKind, label: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            kind,
            label: label.into(),
        }
    }
}

/// The links read so far, each once, never more than the limits and one.
#[derive(Default)]
struct Links {
    nodes: BTreeMap<String, AssetNode>,
    edges: BTreeSet<(String, String, String)>,
}

impl Links {
    fn full(&self) -> bool {
        self.edges.len() > MAX_IDENTITY_EDGES || self.nodes.len() > MAX_IDENTITY_NODES
    }

    fn add(&mut self, from: &End, to: &End, relation: &str) {
        if self.full() {
            return;
        }
        let (from, to) = (self.node(from), self.node(to));
        self.edges.insert((from, to, clean(relation)));
    }

    /// Keeps the node and returns its id. A name that says more than the id wins.
    fn node(&mut self, end: &End) -> String {
        let id = clean(&end.id);
        let label = clean(&end.label);
        let bare = id.ends_with(&label);
        match self.nodes.get_mut(&id) {
            Some(known) if !bare => {
                known.kind = end.kind;
                known.label = label;
            }
            Some(_) => {}
            None => {
                let node = AssetNode {
                    id: id.clone(),
                    kind: end.kind,
                    label,
                    metadata: json!({ "plane": "cross_plane_identity" }),
                };
                self.nodes.insert(id.clone(), node);
            }
        }
        id
    }

    fn finish(self, missing_roles: usize) -> Result<IdentityFile, IdentityFileError> {
        if self.full() {
            return Err(IdentityFileError::TooMany);
        }
        if self.edges.is_empty() {
            return Err(IdentityFileError::NoIdentities);
        }
        Ok(IdentityFile {
            graph: GraphSnapshot {
                nodes: self.nodes.into_values().collect(),
                edges: self
                    .edges
                    .into_iter()
                    .map(|(source, target, relation)| GraphEdgeView::new(source, target, relation))
                    .collect(),
            },
            missing_roles,
        })
    }
}

/// A name from a file as it may be shown: no control characters, none that reorder text, and
/// not endless.
fn clean(name: &str) -> String {
    name.chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(
                    *c,
                    '\u{200B}'..='\u{200F}'
                        | '\u{2028}'..='\u{202E}'
                        | '\u{2060}'..='\u{2069}'
                        | '\u{FEFF}'
                )
        })
        .take(MAX_NAME_CHARS)
        .collect()
}

fn broken(e: impl std::fmt::Display) -> IdentityFileError {
    IdentityFileError::Broken(e.to_string())
}

fn text_at<'a>(value: &'a Value, pointer: &str) -> Option<&'a str> {
    value
        .pointer(pointer)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// A string, or a list of them.
fn strings(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(list)) => list
            .iter()
            .filter_map(|v| v.as_str().map(ToString::to_string))
            .collect(),
        _ => Vec::new(),
    }
}

// ---- Kubernetes ---------------------------------------------------------------------------

const RBAC_GROUP: &str = "rbac.authorization.k8s.io";

/// The manifests of `text`: its documents, with lists (`kubectl get -o yaml`) taken apart.
fn manifests(text: &str) -> Result<Vec<Value>, IdentityFileError> {
    let documents: Vec<Value> = if text.trim_start().starts_with('{') {
        vec![serde_json::from_str(text).map_err(broken)?]
    } else if uses_anchor(text) {
        return Err(IdentityFileError::Broken(
            "it uses YAML anchors, which can make a small file huge".to_string(),
        ));
    } else {
        serde_yaml_ng::Deserializer::from_str(text)
            .map(|d| Value::deserialize(d).map_err(broken))
            .collect::<Result<_, _>>()?
    };
    let mut out = Vec::new();
    for mut doc in documents {
        match doc.get_mut("items").map(Value::take) {
            Some(Value::Array(items)) => out.extend(items),
            _ => out.push(doc),
        }
    }
    Ok(out)
}

fn kind_of(doc: &Value) -> &str {
    doc.get("kind").and_then(Value::as_str).unwrap_or("")
}

fn namespace_of(doc: &Value) -> &str {
    text_at(doc, "/metadata/namespace").unwrap_or("default")
}

/// A role as bound in `scope` ("cluster", or a namespace).
fn role_end(cluster_role: bool, name: &str, scope: &str) -> End {
    let (id, label) = match (cluster_role, scope) {
        (true, "cluster") => (
            format!("k8s:clusterrole:{name}"),
            format!("ClusterRole {name}"),
        ),
        // A cluster role a RoleBinding names holds in that namespace only.
        (true, ns) => (
            format!("k8s:clusterrole:{name}@{ns}"),
            format!("ClusterRole {name} in {ns}"),
        ),
        (false, ns) => (format!("k8s:role:{ns}/{name}"), format!("Role {ns}/{name}")),
    };
    End::new(id, AssetKind::IdentityPrincipal, label)
}

/// Reads the manifests and returns how many roles bindings name that the file does not hold.
fn read_kubernetes(text: &str, links: &mut Links) -> Result<usize, IdentityFileError> {
    let docs = manifests(text)?;
    // (is a cluster role, its namespace or nothing, its name) -> its rules.
    let mut roles: BTreeMap<(bool, &str, &str), &[Value]> = BTreeMap::new();
    for doc in &docs {
        let cluster = match kind_of(doc) {
            "ClusterRole" => true,
            "Role" => false,
            _ => continue,
        };
        if let Some(name) = text_at(doc, "/metadata/name") {
            let ns = if cluster { "" } else { namespace_of(doc) };
            let rules = doc.get("rules").and_then(Value::as_array);
            roles.insert((cluster, ns, name), rules.map_or(&[], Vec::as_slice));
        }
    }
    // Each role allows what it allows where it is bound; one nothing binds, where it is defined.
    for (&(cluster, ns, name), &rules) in &roles {
        let scope = if cluster { "cluster" } else { ns };
        allow(&role_end(cluster, name, scope), scope, rules, links);
    }
    let all = [json!({ "apiGroups": ["*"], "resources": ["*"], "verbs": ["*"] })];
    let mut missing: BTreeSet<String> = BTreeSet::new();
    let mut bound: BTreeSet<String> = BTreeSet::new();
    let mut accounts: BTreeSet<(String, String)> = BTreeSet::new();
    for doc in &docs {
        match kind_of(doc) {
            kind @ ("ClusterRoleBinding" | "RoleBinding") => {
                let Some(name) = text_at(doc, "/roleRef/name") else {
                    continue;
                };
                let everywhere = kind == "ClusterRoleBinding";
                let cluster = everywhere
                    || text_at(doc, "/roleRef/kind")
                        .is_some_and(|k| k.eq_ignore_ascii_case("ClusterRole"));
                let ns = namespace_of(doc);
                let scope = if everywhere { "cluster" } else { ns };
                let role = role_end(cluster, name, scope);
                let rules = roles.get(&(cluster, if cluster { "" } else { ns }, name));
                match rules {
                    Some(rules) => {
                        if cluster && !everywhere && bound.insert(role.id.clone()) {
                            allow(&role, scope, rules, links);
                        }
                    }
                    // Every cluster has this one, and a file of bindings leaves it out.
                    None if cluster && name == "cluster-admin" => {
                        allow(&role, scope, &all, links);
                    }
                    None => {
                        missing.insert(role.id.clone());
                    }
                }
                let relation = if cluster && name == "cluster-admin" {
                    "k8s_cluster_admin_binding"
                } else {
                    "k8s_rbac_binding"
                };
                for subject in doc
                    .get("subjects")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    let Some(who) = text_at(subject, "/name") else {
                        continue;
                    };
                    let from = match text_at(subject, "/kind").unwrap_or("ServiceAccount") {
                        "ServiceAccount" => {
                            let home = text_at(subject, "/namespace").unwrap_or(ns);
                            accounts.insert((home.to_string(), who.to_string()));
                            account_end(home, who)
                        }
                        // Users and groups belong to no namespace.
                        kind => End::new(
                            format!("k8s:{}:{who}", kind.to_ascii_lowercase()),
                            AssetKind::IdentityPrincipal,
                            format!("{kind} {who}"),
                        ),
                    };
                    links.add(&from, &role, relation);
                }
            }
            "ServiceAccount" => {
                if let Some(name) = text_at(doc, "/metadata/name") {
                    accounts.insert((namespace_of(doc).to_string(), name.to_string()));
                    cloud_roles(doc, name, links);
                }
            }
            _ => {}
        }
    }
    join_groups(&accounts, links);
    join_scopes(links);
    Ok(missing.len())
}

fn account_end(ns: &str, name: &str) -> End {
    End::new(
        format!("k8s:serviceaccount:{ns}/{name}"),
        AssetKind::ClusterWorkload,
        format!("ServiceAccount {ns}/{name}"),
    )
}

/// What `rules` let `role` do in `scope` that leads on to something else.
fn allow(role: &End, scope: &str, rules: &[Value], links: &mut Links) {
    for rule in rules {
        let lower = |key| -> Vec<String> {
            strings(rule.get(key))
                .iter()
                .map(|s| s.to_ascii_lowercase())
                .collect()
        };
        let (groups, resources, verbs) = (lower("apiGroups"), lower("resources"), lower("verbs"));
        let any = |list: &[String], of: &[&str]| {
            list.iter().any(|v| v == "*" || of.contains(&v.as_str()))
        };
        let on = |group: &str, of: &[&str]| {
            (groups.is_empty() || any(&groups, &[group])) && any(&resources, of)
        };
        let names = strings(rule.get("resourceNames"));
        // What the rule reaches: everything of a kind in the scope, or only the ones it names.
        let mut reach = |what: &str, title: &str, kind: AssetKind, relation: &str| {
            let places = if names.is_empty() {
                vec![scope.to_string()]
            } else {
                names.iter().map(|n| format!("{scope}/{n}")).collect()
            };
            for place in places {
                let to = End::new(
                    format!("k8s:{what}:{place}"),
                    kind,
                    format!("{title} ({place})"),
                );
                links.add(role, &to, relation);
            }
        };
        let star = |list: &[String]| list.iter().any(|v| v == "*");
        if star(&groups) && star(&resources) && star(&verbs) && names.is_empty() {
            reach(
                "privilege",
                "Kubernetes admin",
                AssetKind::ClusterWorkload,
                "k8s_rbac_wildcard_admin",
            );
        }
        if on("", &["secrets"]) && any(&verbs, &["get", "list", "watch"]) {
            reach(
                "secrets",
                "Kubernetes secrets",
                AssetKind::ExposedSecret,
                "k8s_rbac_read_secrets",
            );
        }
        if on("", &["users", "groups", "serviceaccounts"]) && any(&verbs, &["impersonate"]) {
            reach(
                "impersonate",
                "Kubernetes impersonation",
                AssetKind::IdentityPrincipal,
                "k8s_rbac_impersonate",
            );
        }
        if on("", &["pods/exec", "pods/attach"]) && any(&verbs, &["create", "get"]) {
            reach(
                "pods-exec",
                "Kubernetes pod exec",
                AssetKind::ClusterWorkload,
                "k8s_rbac_pods_exec",
            );
        }
        if (on(RBAC_GROUP, &["roles", "clusterroles"]) && any(&verbs, &["escalate", "bind"]))
            || (on(RBAC_GROUP, &["rolebindings", "clusterrolebindings"])
                && any(&verbs, &["create", "patch", "update"]))
        {
            reach(
                "rbac-escalate",
                "Kubernetes role escalation",
                AssetKind::IdentityPrincipal,
                "k8s_rbac_escalate",
            );
        }
    }
}

/// The cloud identities a service account's annotations let it act as.
fn cloud_roles(doc: &Value, name: &str, links: &mut Links) {
    let from = account_end(namespace_of(doc), name);
    for (annotation, cloud, relation) in [
        ("eks.amazonaws.com/role-arn", "aws", "k8s_irsa_assume_role"),
        (
            "iam.gke.io/gcp-service-account",
            "gcp",
            "k8s_gke_workload_identity",
        ),
        (
            "azure.workload.identity/client-id",
            "azure",
            "k8s_azure_workload_identity",
        ),
    ] {
        let who = doc
            .pointer("/metadata/annotations")
            .and_then(|a| a.get(annotation))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(who) = who {
            let to = End::new(
                format!("{cloud}:iam:{who}"),
                AssetKind::IdentityPrincipal,
                who,
            );
            links.add(&from, &to, relation);
        }
    }
}

/// Every service account is in three groups without any file saying so.
fn join_groups(accounts: &BTreeSet<(String, String)>, links: &mut Links) {
    for (ns, name) in accounts {
        for group in [
            "system:serviceaccounts".to_string(),
            format!("system:serviceaccounts:{ns}"),
            "system:authenticated".to_string(),
        ] {
            let id = format!("k8s:group:{group}");
            if links.nodes.contains_key(&id) {
                let to = End::new(id, AssetKind::IdentityPrincipal, format!("Group {group}"));
                links.add(&account_end(ns, name), &to, "k8s_member_of");
            }
        }
    }
}

/// A right in the whole cluster holds in each namespace, and one in a namespace on each thing
/// in it.
fn join_scopes(links: &mut Links) {
    let mut wider: Vec<(End, End)> = Vec::new();
    let end = |n: &AssetNode| End::new(n.id.clone(), n.kind, n.label.clone());
    for node in links.nodes.values() {
        let mut parts = node.id.splitn(3, ':');
        let (Some("k8s"), Some(what), Some(place)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if !matches!(
            what,
            "secrets" | "privilege" | "impersonate" | "pods-exec" | "rbac-escalate"
        ) || place == "cluster"
        {
            continue;
        }
        // The namespace may not be in the file, so what is in it is joined to the cluster too.
        let space = place.split_once('/').map_or("cluster", |(ns, _)| ns);
        for scope in BTreeSet::from([space, "cluster"]) {
            if let Some(from) = links.nodes.get(&format!("k8s:{what}:{scope}")) {
                wider.push((end(from), end(node)));
            }
        }
    }
    for (from, to) in &wider {
        links.add(from, to, "k8s_scope_includes");
    }
}

// ---- AWS ----------------------------------------------------------------------------------

/// Actions that let an identity become another one, or read what it guards.
const AWS_ESCALATIONS: &[&str] = &[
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

/// A Deny statement that holds whatever the request is.
struct Deny {
    actions: Vec<String>,
    not_actions: Vec<String>,
    resources: Vec<String>,
    not_resources: Vec<String>,
}

impl Deny {
    fn matches(&self, action: &str, resource: &str) -> bool {
        let covers = |of: &[String], but: &[String], what: &str, otherwise: bool| {
            if !of.is_empty() {
                of.iter().any(|p| wildcard_match_ci(p, what))
            } else if !but.is_empty() {
                !but.iter().any(|p| wildcard_match_ci(p, what))
            } else {
                otherwise
            }
        };
        covers(&self.actions, &self.not_actions, action, false)
            && covers(&self.resources, &self.not_resources, resource, true)
    }
}

fn wildcard_match_ci(pattern: &str, text: &str) -> bool {
    let (p, t) = (pattern.as_bytes(), text.as_bytes());
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut from) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            from = ti;
            pi += 1;
        } else if pi < p.len() && (p[pi] == b'?' || p[pi].eq_ignore_ascii_case(&t[ti])) {
            pi += 1;
            ti += 1;
        } else if let Some(at) = star {
            pi = at + 1;
            from += 1;
            ti = from;
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|c| *c == b'*')
}

/// Reads one policy document, bare or as `aws iam get-policy-version` and `get-role-policy`
/// print it.
fn read_iam_policy(
    principal: &str,
    text: &str,
    links: &mut Links,
) -> Result<(), IdentityFileError> {
    let principal = principal.trim();
    if principal.is_empty() {
        return Err(IdentityFileError::NoPrincipal);
    }
    let value: Value = serde_json::from_str(text).map_err(broken)?;
    let policy = ["/PolicyVersion/Document", "/PolicyDocument"]
        .iter()
        .find_map(|p| value.pointer(p))
        .unwrap_or(&value);
    let statements: Vec<&Value> = match policy.get("Statement") {
        Some(Value::Array(list)) => list.iter().collect(),
        Some(one @ Value::Object(_)) => vec![one],
        _ => return Err(broken("it has no Statement, so it is not an IAM policy")),
    };
    let effect = |s: &Value, is: &str| {
        s.get("Effect")
            .and_then(Value::as_str)
            .is_some_and(|e| e.eq_ignore_ascii_case(is))
    };
    // A Deny with a condition may not hold, and then the way is open.
    let denies: Vec<Deny> = statements
        .iter()
        .filter(|s| effect(s, "Deny") && s.get("Condition").is_none())
        .map(|s| Deny {
            actions: strings(s.get("Action")),
            not_actions: strings(s.get("NotAction")),
            resources: strings(s.get("Resource")),
            not_resources: strings(s.get("NotResource")),
        })
        .collect();

    let from = End::new(
        aws_identity(principal),
        AssetKind::IdentityPrincipal,
        principal.strip_prefix("aws:iam:").unwrap_or(principal),
    );
    for statement in statements.iter().filter(|s| effect(s, "Allow")) {
        let mut resources = strings(statement.get("Resource"));
        if resources.is_empty() {
            resources.push("*".to_string());
        }
        let mut actions: Vec<String> = strings(statement.get("Action"))
            .iter()
            .map(|a| a.to_ascii_lowercase())
            .filter(|a| AWS_ESCALATIONS.iter().any(|e| wildcard_match_ci(a, e)))
            .collect();
        let except = strings(statement.get("NotAction"));
        if !except.is_empty() {
            actions.extend(
                AWS_ESCALATIONS
                    .iter()
                    .filter(|e| !except.iter().any(|x| wildcard_match_ci(x, e)))
                    .map(ToString::to_string),
            );
        }
        for action in &actions {
            for resource in &resources {
                if denies.iter().any(|d| d.matches(action, resource)) {
                    continue;
                }
                let to = if is_identity_arn(resource) {
                    End::new(
                        aws_identity(resource),
                        AssetKind::IdentityPrincipal,
                        resource,
                    )
                } else {
                    let kind = if action.contains("secret") {
                        AssetKind::ExposedSecret
                    } else {
                        AssetKind::CloudResource
                    };
                    End::new(format!("aws:resource:{resource}"), kind, resource)
                };
                links.add(&from, &to, &format!("aws_{}", action.replace(':', "_")));
            }
        }
    }
    Ok(())
}

/// The id a service account's role annotation gives the same role.
fn aws_identity(name: &str) -> String {
    if name.starts_with("aws:iam:") {
        name.to_string()
    } else {
        format!("aws:iam:{name}")
    }
}

/// Whether `arn` names one IAM role or user.
fn is_identity_arn(arn: &str) -> bool {
    let mut parts = arn.splitn(6, ':');
    parts.next() == Some("arn")
        && parts.nth(1) == Some("iam")
        && parts
            .nth(2)
            .is_some_and(|r| r.starts_with("role/") || r.starts_with("user/"))
        && !arn.contains(['*', '?'])
}

// ---- BloodHound ---------------------------------------------------------------------------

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

/// The value of the first property whose name is one of `names`, whatever its capitals and
/// underscores.
fn prop<'a>(props: &'a Map<String, Value>, names: &[&str]) -> Option<&'a Value> {
    props.iter().find_map(|(key, value)| {
        let plain: String = key
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .map(|c| c.to_ascii_lowercase())
            .collect();
        names.contains(&plain.as_str()).then_some(value)
    })
}

fn prop_true(props: &Map<String, Value>, names: &[&str]) -> bool {
    prop(props, names).and_then(Value::as_bool).unwrap_or(false)
}

/// Reads `SharpHound` v5 and v6 JSON (`{ "data": [..] }`: rights, group members, certificate
/// templates and authorities) and plain edge lists (`{ "edges": [..] }`).
fn read_bloodhound(text: &str, links: &mut Links) -> Result<(), IdentityFileError> {
    let value: Value = serde_json::from_str(text).map_err(broken)?;
    let list = value.get("edges").unwrap_or(&value).as_array();
    let data = value.get("data").and_then(Value::as_array);
    if list.is_none() && data.is_none() {
        return Err(broken(
            "it has no data and no edges, so it is not a BloodHound file",
        ));
    }
    let ad =
        |id: &str, label: &str| End::new(format!("ad:{id}"), AssetKind::IdentityPrincipal, label);
    for item in list.into_iter().flatten() {
        let relation = text_at(item, "/edge").or_else(|| text_at(item, "/relation"));
        if let (Some(from), Some(to), Some(relation)) =
            (text_at(item, "/source"), text_at(item, "/target"), relation)
        {
            links.add(&ad(from, from), &ad(to, to), relation);
        }
    }
    let meta = text_at(&value, "/meta/type")
        .unwrap_or("")
        .to_ascii_lowercase();
    let data = data.map_or(&[][..], Vec::as_slice);
    let names: BTreeMap<&str, &str> = data
        .iter()
        .filter_map(|item| {
            let id = text_at(item, "/ObjectIdentifier")?;
            Some((id, text_at(item, "/Properties/name")?))
        })
        .collect();
    let named = |id: &str| ad(id, names.get(id).copied().unwrap_or(id));

    for item in data {
        if item.get("IsDeleted").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        let Some(id) = text_at(item, "/ObjectIdentifier") else {
            continue;
        };
        let none = Map::new();
        let props = item
            .get("Properties")
            .and_then(Value::as_object)
            .unwrap_or(&none);
        let rights: Vec<(&str, &str)> = item
            .get("Aces")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|a| Some((text_at(a, "/PrincipalSID")?, text_at(a, "/RightName")?)))
            .filter(|(_, right)| is_exploitable_ad_right(right))
            .collect();
        let template = meta == "certtemplates"
            || prop(
                props,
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
            .is_some();
        let authority = matches!(meta.as_str(), "enterprisecas" | "rootcas" | "ntauthstores")
            || prop(
                props,
                &[
                    "editfattributesubjectaltname2",
                    "isuserspecifiessanenabled",
                    "iswebenrollmentenabled",
                    "haswebenrollment",
                    "httpwebenrollment",
                ],
            )
            .is_some()
            || rights.iter().any(|(_, r)| {
                r.eq_ignore_ascii_case("ManageCa") || r.eq_ignore_ascii_case("ManageCertificates")
            });
        let mut object = named(id);
        if template || authority {
            object.kind = AssetKind::Certificate;
        }

        for (who, right) in &rights {
            links.add(&named(who), &object, right);
        }
        for member in item
            .get("Members")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(who) = text_at(member, "/ObjectIdentifier") {
                links.add(&named(who), &object, "MemberOf");
            }
        }
        for (esc, slug, what) in certificate_escalations(props, &rights, template, authority) {
            let to = End::new(
                format!("ad:adcs:{esc}:{slug}"),
                AssetKind::IdentityPrincipal,
                format!(
                    "AD CS domain escalation ({}, {what})",
                    esc.to_ascii_uppercase()
                ),
            );
            links.add(&object, &to, &format!("adcs_{esc}"));
        }
    }
    Ok(())
}

/// The known ways (ESC1 to ESC8) a certificate template or authority leads to the domain.
fn certificate_escalations(
    props: &Map<String, Value>,
    rights: &[(&str, &str)],
    template: bool,
    authority: bool,
) -> Vec<(&'static str, &'static str, &'static str)> {
    let holds = |of: &[&str]| {
        rights
            .iter()
            .any(|(_, r)| of.iter().any(|o| r.eq_ignore_ascii_case(o)))
    };
    let mut found = Vec::new();
    let signatures = prop(props, &["authorizedsignatures"])
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let unapproved = template
        && signatures == 0
        && !prop_true(props, &["requiresmanagerapproval", "managerapproval"]);
    if unapproved {
        if prop_true(
            props,
            &[
                "enrolleesuppliessubject",
                "userspecifiedsan",
                "enrolleesuppliessubjectaltname",
            ],
        ) && prop_true(props, &["authenticationenabled", "clientauthentication"])
        {
            found.push(("esc1", "domain-escalation", "requester names the subject"));
        }
        if let Some(ekus) = prop(props, &["ekus", "extendedkeyusages"]).filter(|v| v.is_array()) {
            let ekus = strings(Some(ekus));
            if ekus.is_empty() || ekus.iter().any(|e| e == "2.5.29.37.0") {
                found.push(("esc2", "any-purpose-escalation", "any purpose"));
            }
            if ekus.iter().any(|e| e == "1.3.6.1.4.1.311.20.2.1") {
                found.push(("esc3", "enrollment-agent-escalation", "enrollment agent"));
            }
        }
    }
    if template
        && holds(&[
            "GenericAll",
            "WriteDacl",
            "WriteOwner",
            "GenericWrite",
            "WritePKIEnrollmentFlag",
            "WritePKINameFlag",
        ])
    {
        found.push(("esc4", "template-acl-escalation", "writable template"));
    }
    if authority {
        if holds(&["GenericAll", "WriteDacl", "WriteOwner"]) {
            found.push(("esc5", "pki-object-escalation", "writable authority"));
        }
        if prop_true(
            props,
            &["editfattributesubjectaltname2", "isuserspecifiessanenabled"],
        ) {
            found.push(("esc6", "san-impersonation", "authority accepts any subject"));
        }
        if holds(&["ManageCa", "ManageCertificates"]) {
            found.push((
                "esc7",
                "ca-permission-escalation",
                "authority can be managed",
            ));
        }
        if prop_true(
            props,
            &[
                "iswebenrollmentenabled",
                "haswebenrollment",
                "httpwebenrollment",
            ],
        ) {
            found.push(("esc8", "http-ntlm-relay", "web enrollment relay"));
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROLE: &str = "arn:aws:iam::123456789012:role/payments-irsa";

    fn read(format: IdentityFormat, text: &str) -> IdentityFile {
        read_identity_file(format, ROLE, text.as_bytes()).unwrap_or_else(|e| panic!("{e}: {text}"))
    }

    fn links(file: &IdentityFile) -> Vec<String> {
        file.graph
            .edges
            .iter()
            .map(|e| format!("{} -{}> {}", e.source, e.relation, e.target))
            .collect()
    }

    /// The files read into one workspace, and the path there.
    fn path(files: &[IdentityFile], from: &str, to: &str) -> Option<Vec<String>> {
        let store = domain::WorkspaceStore::open_in_memory().unwrap_or_else(|e| panic!("{e}"));
        for f in files {
            store
                .merge_asset_graph(&f.graph, 1)
                .unwrap_or_else(|e| panic!("{e}"));
        }
        let graph = store.load_asset_graph().unwrap_or_else(|e| panic!("{e}"));
        Some(
            identity_path(&graph, from, to)?
                .into_iter()
                .map(|h| h.label)
                .collect(),
        )
    }

    const RBAC: &str = r#"
apiVersion: v1
kind: List
items:
- kind: ServiceAccount
  metadata:
    name: payments-sa
    namespace: payments
    annotations: {eks.amazonaws.com/role-arn: "arn:aws:iam::123456789012:role/payments-irsa"}
- kind: Role
  metadata: {name: secret-reader, namespace: payments}
  rules:
  - {apiGroups: [""], resources: [secrets], verbs: [get, list]}
- kind: RoleBinding
  metadata: {name: b, namespace: payments}
  subjects: [{kind: ServiceAccount, name: payments-sa}]
  roleRef: {kind: Role, name: secret-reader}
- kind: ClusterRole
  metadata: {name: edit-all}
  rules:
  - {apiGroups: [""], resources: [secrets, pods/exec], verbs: ["*"]}
  - {apiGroups: [apps], resources: [secrets], verbs: [get], resourceNames: [other]}
- kind: RoleBinding
  metadata: {name: c, namespace: dev}
  subjects: [{kind: User, name: alice}]
  roleRef: {kind: ClusterRole, name: edit-all}
- kind: ClusterRoleBinding
  metadata: {name: d}
  subjects: [{kind: Group, name: "system:serviceaccounts:ops"}]
  roleRef: {kind: ClusterRole, name: cluster-admin}
- kind: ServiceAccount
  metadata: {name: deployer, namespace: ops}
- kind: RoleBinding
  metadata: {name: e, namespace: dev}
  subjects: [{kind: User, name: bob}]
  roleRef: {kind: ClusterRole, name: not-in-the-file}
"#;

    #[test]
    fn an_rbac_file_gives_the_path_each_binding_opens_and_no_other() {
        let file = read(IdentityFormat::Kubernetes, RBAC);
        let to = |from: &str, to: &str| path(std::slice::from_ref(&file), from, to);
        assert_eq!(
            to(
                "k8s:serviceaccount:payments/payments-sa",
                "k8s:secrets:payments"
            )
            .as_deref(),
            Some(
                &[
                    "ServiceAccount payments/payments-sa".to_string(),
                    "Role payments/secret-reader".to_string(),
                    "Kubernetes secrets (payments)".to_string(),
                ][..]
            )
        );
        // A cluster role bound in one namespace opens that namespace only.
        assert!(to("k8s:user:alice", "k8s:secrets:dev").is_some());
        assert_eq!(to("k8s:user:alice", "k8s:secrets:cluster"), None);
        assert_eq!(to("k8s:user:alice", "k8s:secrets:payments"), None);
        // A service account is in its namespace's group, cluster-admin is known without its
        // rules, and the whole cluster includes each namespace.
        assert!(to("k8s:serviceaccount:ops/deployer", "k8s:secrets:payments").is_some());
        assert_eq!(file.missing_roles, 1);
    }

    #[test]
    fn a_path_crosses_from_a_cluster_file_into_an_iam_policy() {
        let admin = "arn:aws:iam::123456789012:role/admin";
        let policy = format!(
            r#"{{"PolicyVersion": {{"Document": {{"Statement": [
                {{"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "{admin}"}}
            ]}}}}}}"#
        );
        let files = [
            read(IdentityFormat::Kubernetes, RBAC),
            read(IdentityFormat::AwsIam, &policy),
        ];
        let found = path(
            &files,
            "k8s:serviceaccount:payments/payments-sa",
            &format!("aws:iam:{admin}"),
        );
        assert_eq!(found.map(|p| p.len()), Some(3));
    }

    #[test]
    fn an_iam_deny_closes_what_an_allow_opens_unless_it_has_a_condition() {
        let policy = |more: &str| {
            format!(
                r#"{{"Statement": [
                    {{"Effect": "Allow", "NotAction": ["sts:*", "s3:*"], "Resource": "*"}},
                    {{"Effect": "Allow", "Action": ["s3:GetObject", "sts:Assume*"], "Resource": "*"}},
                    {{"Effect": "Deny", "Action": ["iam:*", "kms:*"], "Resource": "*"{more}}}
                ]}}"#
            )
        };
        let opened = links(&read(IdentityFormat::AwsIam, &policy("")));
        let of = |relation: &str| opened.iter().any(|l| l.contains(relation));
        assert!(of("aws_secretsmanager_getsecretvalue") && of("aws_sts_assume*"));
        assert!(!of("aws_iam_") && !of("aws_kms_") && !of("aws_s3_"));
        let conditional =
            policy(r#", "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "false"}}"#);
        let opened = links(&read(IdentityFormat::AwsIam, &conditional));
        assert!(opened.iter().any(|l| l.contains("aws_iam_passrole")));
    }

    #[test]
    fn a_sharphound_file_leads_through_groups_and_certificates_to_the_domain() {
        let groups = "\u{feff}".to_string()
            + r#"{"meta": {"type": "groups", "version": 5}, "data": [
                {"ObjectIdentifier": "S-1-5-21-100-513", "Properties": {"name": "STAFF@CORP.LOCAL"},
                 "Members": [{"ObjectIdentifier": "S-1-5-21-100-1105", "ObjectType": "User"}]}
            ]}"#;
        let templates = r#"{"meta": {"type": "certtemplates", "version": 5}, "data": [
            {"ObjectIdentifier": "TPL-1",
             "Properties": {"name": "WEB@CORP.LOCAL", "enrolleesuppliessubject": true,
                            "authenticationenabled": true, "requiresmanagerapproval": false,
                            "authorizedsignatures": 0,
                            "ekus": ["2.5.29.37.0", "1.3.6.1.4.1.311.20.2.1"]},
             "Aces": [{"PrincipalSID": "S-1-5-21-100-513", "RightName": "Enroll"},
                      {"PrincipalSID": "S-1-5-21-100-1106", "RightName": "WriteDacl"},
                      {"PrincipalSID": "S-1-5-21-100-1107", "RightName": "ReadProperty"}]},
            {"ObjectIdentifier": "TPL-2",
             "Properties": {"name": "SAFE@CORP.LOCAL", "enrolleesuppliessubject": true,
                            "authenticationenabled": true, "requiresmanagerapproval": true},
             "Aces": [{"PrincipalSID": "S-1-5-21-100-1108", "RightName": "Enroll"}]},
            {"ObjectIdentifier": "CA-1",
             "Properties": {"name": "CORP-CA", "editf_attributesubjectaltname2": true,
                            "iswebenrollmentenabled": true},
             "Aces": [{"PrincipalSID": "S-1-5-21-100-1109", "RightName": "ManageCa"},
                      {"PrincipalSID": "S-1-5-21-100-1109", "RightName": "WriteOwner"}]}
        ]}"#;
        let files = [
            read(IdentityFormat::BloodHound, &groups),
            read(IdentityFormat::BloodHound, templates),
        ];
        let esc1 = "ad:adcs:esc1:domain-escalation";
        let found = path(&files, "ad:S-1-5-21-100-1105", esc1).unwrap_or_default();
        // The template file knows the group only by its id: the name the group file gave stays.
        assert_eq!(found[1..3], ["STAFF@CORP.LOCAL", "WEB@CORP.LOCAL"]);
        assert_eq!(path(&files, "ad:S-1-5-21-100-1108", esc1), None);
        let all = links(&files[1]).join("\n");
        for esc in 1..=8 {
            assert!(
                all.contains(&format!("adcs_esc{esc}")),
                "no ESC{esc}: {all}"
            );
        }
        assert!(
            !all.contains("1107"),
            "a right to read leads nowhere: {all}"
        );
    }

    #[test]
    fn a_file_that_cannot_be_used_says_why() {
        let fails = |format, principal: &str, bytes: &[u8]| {
            read_identity_file(format, principal, bytes)
                .err()
                .unwrap_or_else(|| panic!("{format:?} was read"))
        };
        let (k8s, aws, ad) = (
            IdentityFormat::Kubernetes,
            IdentityFormat::AwsIam,
            IdentityFormat::BloodHound,
        );
        let big = vec![b'#'; usize::try_from(MAX_IDENTITY_BYTES).unwrap_or(usize::MAX) + 1];
        assert!(matches!(
            fails(k8s, "", &big),
            IdentityFileError::TooLarge(_)
        ));
        for (format, text) in [
            (k8s, "kind: [Role"),
            (k8s, "a: &x [1]\nb: [*x, *x]"),
            (aws, "{"),
            (aws, r#"{"Version": "2012-10-17"}"#),
            (ad, r#"{"meta": {}}"#),
        ] {
            let error = fails(format, ROLE, text.as_bytes());
            assert!(
                matches!(error, IdentityFileError::Broken(_)),
                "{text}: {error}"
            );
        }
        assert_eq!(fails(aws, " ", b"{}"), IdentityFileError::NoPrincipal);
        assert_eq!(
            fails(k8s, "", b"kind: ConfigMap\nmetadata: {name: x}"),
            IdentityFileError::NoIdentities
        );
        let crowd = (0..MAX_IDENTITY_NODES)
            .map(|i| format!("{{kind: User, name: u{i}}}"))
            .collect::<Vec<_>>()
            .join(",");
        let crowd = format!(
            "kind: ClusterRoleBinding\nmetadata: {{name: x}}\nsubjects: [{crowd}]\n\
             roleRef: {{kind: ClusterRole, name: cluster-admin}}"
        );
        assert_eq!(fails(k8s, "", crowd.as_bytes()), IdentityFileError::TooMany);
    }
}
