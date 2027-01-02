//! Kubernetes RBAC: what a cluster's roles, bindings and service accounts let each subject reach.
//! The facts of every file of one cluster are joined together, so a role and its binding may
//! come from two files.

use std::collections::{BTreeMap, BTreeSet};

use domain::AssetKind;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::aws::World;
use super::{Doubt, End, IdentityFileError, Links, Work, broken, strings, text_at};
use crate::traffic_detection::uses_anchor;

const RBAC_GROUP: &str = "rbac.authorization.k8s.io";
/// The scope of a right in the whole cluster. No namespace can have this name.
const WHOLE_CLUSTER: &str = "*";
/// What a role must be able to do with a role or binding to change it.
const WRITE: &[&str] = &["create", "update", "patch"];
/// What makes pods and may be given another account later, by API group.
const WORKLOADS: &[(&str, &[&str])] = &[
    ("", &["replicationcontrollers"]),
    (
        "apps",
        &["deployments", "daemonsets", "statefulsets", "replicasets"],
    ),
    ("batch", &["cronjobs"]),
];

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub(super) struct Facts {
    roles: Vec<Role>,
    bindings: Vec<Binding>,
    accounts: Vec<Account>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Role {
    /// A `ClusterRole`; its namespace is empty then.
    cluster: bool,
    namespace: String,
    name: String,
    rules: Vec<Rule>,
}

/// One rule, the first three in small letters.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Rule {
    groups: Vec<String>,
    resources: Vec<String>,
    verbs: Vec<String>,
    names: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Binding {
    /// A `ClusterRoleBinding`; its namespace is empty then.
    everywhere: bool,
    namespace: String,
    cluster_role: bool,
    role: String,
    subjects: Vec<Subject>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
enum Subject {
    Account {
        namespace: String,
        name: String,
    },
    /// A user or a group, which belongs to no namespace.
    Other {
        kind: String,
        name: String,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Account {
    namespace: String,
    name: String,
    /// The cloud identities its annotations name.
    cloud: Vec<(Cloud, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Cloud {
    Aws,
    Gcp,
    Azure,
}

impl Rule {
    fn any(list: &[String], of: &[&str]) -> bool {
        list.iter().any(|v| v == "*" || of.contains(&v.as_str()))
    }

    fn on(&self, group: &str, resources: &[&str], verbs: &[&str]) -> bool {
        // `*/token` is the token of any kind.
        let of_any = self.resources.iter().any(|v| {
            v.strip_prefix('*').is_some_and(|sub| {
                sub.starts_with('/') && resources.iter().any(|r| r.ends_with(sub))
            })
        });
        Self::any(&self.groups, &[group])
            && (of_any || Self::any(&self.resources, resources))
            && Self::any(&self.verbs, verbs)
    }

    /// The same for everything of a kind, not only what it names.
    fn on_all(&self, group: &str, resources: &[&str], verbs: &[&str]) -> bool {
        self.names.is_empty() && self.on(group, resources, verbs)
    }

    /// What it costs to ask it, with `accounts` service accounts to hold its names against.
    fn weight(&self, accounts: usize) -> usize {
        let of_accounts = self.on(
            "",
            &["serviceaccounts", "serviceaccounts/token"],
            &["impersonate", "create"],
        );
        let names = self.names.len();
        1 + self.groups.len()
            + self.resources.len()
            + self.verbs.len()
            // Each name is written into an id of its own, which costs more than to compare it.
            + names.saturating_mul(if of_accounts { accounts.max(10) } else { 10 })
    }

    fn is_admin(&self) -> bool {
        let star = |list: &[String]| list.iter().any(|v| v == "*");
        self.names.is_empty() && star(&self.groups) && star(&self.resources) && star(&self.verbs)
    }
}

// ---- Reading ------------------------------------------------------------------------------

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

pub(super) fn read(text: &str) -> Result<Facts, IdentityFileError> {
    let mut facts = Facts::default();
    for doc in manifests(text)? {
        let namespace = text_at(&doc, "/metadata/namespace").unwrap_or("default");
        let name = text_at(&doc, "/metadata/name");
        match doc.get("kind").and_then(Value::as_str).unwrap_or("") {
            kind @ ("ClusterRole" | "Role") => {
                let Some(name) = name else { continue };
                let cluster = kind == "ClusterRole";
                facts.roles.push(Role {
                    cluster,
                    namespace: if cluster { "" } else { namespace }.to_string(),
                    name: name.to_string(),
                    rules: doc
                        .get("rules")
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                        .map(rule)
                        .collect(),
                });
            }
            kind @ ("ClusterRoleBinding" | "RoleBinding") => {
                let Some(role) = text_at(&doc, "/roleRef/name") else {
                    continue;
                };
                let everywhere = kind == "ClusterRoleBinding";
                facts.bindings.push(Binding {
                    everywhere,
                    namespace: if everywhere { "" } else { namespace }.to_string(),
                    cluster_role: everywhere
                        || text_at(&doc, "/roleRef/kind")
                            .is_some_and(|k| k.eq_ignore_ascii_case("ClusterRole")),
                    role: role.to_string(),
                    subjects: doc
                        .get("subjects")
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                        .filter_map(|s| subject(s, namespace))
                        .collect(),
                });
            }
            "ServiceAccount" => {
                let Some(name) = name else { continue };
                facts.accounts.push(Account {
                    namespace: namespace.to_string(),
                    name: name.to_string(),
                    cloud: cloud_roles(&doc),
                });
            }
            _ => {}
        }
    }
    if facts == Facts::default() {
        return Err(IdentityFileError::NoIdentities);
    }
    Ok(facts)
}

fn rule(value: &Value) -> Rule {
    let lower = |key| -> Vec<String> {
        strings(value.get(key))
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect()
    };
    Rule {
        groups: lower("apiGroups"),
        resources: lower("resources"),
        verbs: lower("verbs"),
        names: strings(value.get("resourceNames")),
    }
}

/// `home` is the binding's own namespace.
fn subject(value: &Value, home: &str) -> Option<Subject> {
    let name = text_at(value, "/name")?.to_string();
    let kind = text_at(value, "/kind").unwrap_or("ServiceAccount");
    Some(if kind == "ServiceAccount" {
        Subject::Account {
            namespace: text_at(value, "/namespace").unwrap_or(home).to_string(),
            name,
        }
    } else {
        Subject::of_user(kind, name)
    })
}

impl Subject {
    /// A user by its name; a service account's user name is the account itself.
    fn of_user(kind: &str, name: String) -> Self {
        if kind == "User"
            && let Some((namespace, account)) = name
                .strip_prefix("system:serviceaccount:")
                .and_then(|rest| rest.split_once(':'))
        {
            return Self::Account {
                namespace: namespace.to_string(),
                name: account.to_string(),
            };
        }
        Self::Other {
            kind: kind.to_string(),
            name,
        }
    }
}

/// The cloud identities a service account's annotations let it act as.
fn cloud_roles(doc: &Value) -> Vec<(Cloud, String)> {
    [
        ("eks.amazonaws.com/role-arn", Cloud::Aws),
        ("iam.gke.io/gcp-service-account", Cloud::Gcp),
        ("azure.workload.identity/client-id", Cloud::Azure),
    ]
    .into_iter()
    .filter_map(|(annotation, cloud)| {
        let who = doc
            .pointer("/metadata/annotations")?
            .get(annotation)?
            .as_str()?
            .trim();
        (!who.is_empty()).then(|| (cloud, who.to_string()))
    })
    .collect()
}

// ---- Joining ------------------------------------------------------------------------------

/// The AWS roles the accounts of `facts` are annotated with.
pub(super) fn aws_roles(facts: &Facts) -> impl Iterator<Item = &str> {
    facts
        .accounts
        .iter()
        .flat_map(|a| &a.cloud)
        .filter(|(cloud, _)| *cloud == Cloud::Aws)
        .map(|(_, who)| who.as_str())
}

/// One cluster's nodes.
struct Cluster<'a> {
    name: &'a str,
}

impl Cluster<'_> {
    fn end(&self, what: &str, place: &str, kind: AssetKind, title: &str) -> End {
        let shown = if place == WHOLE_CLUSTER {
            "whole cluster"
        } else {
            place
        };
        self.named(what, place, kind, format!("{title} ({shown})"))
    }

    fn named(&self, what: &str, place: &str, kind: AssetKind, label: String) -> End {
        End::new(format!("k8s:{}:{what}:{place}", self.name), kind, label).at("cluster", self.name)
    }

    /// A role as bound in `scope`.
    fn role(&self, cluster_role: bool, name: &str, scope: &str) -> End {
        let (what, place, label) = match (cluster_role, scope) {
            (true, WHOLE_CLUSTER) => (
                "clusterrole",
                name.to_string(),
                format!("ClusterRole {name}"),
            ),
            // A cluster role a RoleBinding names holds in that namespace only.
            (true, ns) => (
                "clusterrole",
                format!("{name}@{ns}"),
                format!("ClusterRole {name} in {ns}"),
            ),
            (false, ns) => ("role", format!("{ns}/{name}"), format!("Role {ns}/{name}")),
        };
        self.named(what, &place, AssetKind::IdentityPrincipal, label)
    }

    fn subject(&self, subject: &Subject) -> End {
        match subject {
            Subject::Account { namespace, name } => self.account(namespace, name),
            Subject::Other { kind, name } => self.named(
                &kind.to_ascii_lowercase(),
                name,
                AssetKind::IdentityPrincipal,
                format!("{kind} {name}"),
            ),
        }
    }

    fn account(&self, ns: &str, name: &str) -> End {
        self.named(
            "serviceaccount",
            &format!("{ns}/{name}"),
            AssetKind::ClusterWorkload,
            format!("ServiceAccount {ns}/{name}"),
        )
    }

    fn admin(&self, scope: &str) -> End {
        self.end(
            "admin",
            scope,
            AssetKind::ClusterWorkload,
            "Kubernetes admin",
        )
    }

    fn secrets(&self, scope: &str) -> End {
        self.end(
            "secrets",
            scope,
            AssetKind::ExposedSecret,
            "Kubernetes secrets",
        )
    }

    /// Every service account in `scope`, as one step, so that many rights to all of them do
    /// not make a link for each pair.
    fn any_account(&self, scope: &str) -> End {
        self.end(
            "any-serviceaccount",
            scope,
            AssetKind::IdentityPrincipal,
            "Any service account",
        )
    }

    /// Every user (`User`) or group (`Group`) the files name, as one step.
    fn any_subject(&self, kind: &str) -> End {
        self.end(
            &format!("any-{}", kind.to_ascii_lowercase()),
            WHOLE_CLUSTER,
            AssetKind::IdentityPrincipal,
            &format!("Any {}", kind.to_ascii_lowercase()),
        )
    }
}

/// Joins what the files of one cluster say and returns how many roles its bindings name that
/// none of them holds.
///
/// # Errors
/// When it would take more comparing than [`Work`] allows.
pub(super) fn join(
    name: &str,
    files: &[&Facts],
    aws: &World<'_>,
    links: &mut Links,
    work: &mut Work,
) -> Result<usize, IdentityFileError> {
    let cluster = Cluster { name };
    // The newest file comes last, so what it says of a role counts.
    let roles: BTreeMap<(bool, &str, &str), &[Rule]> = files
        .iter()
        .flat_map(|f| &f.roles)
        .map(|r| {
            let key = (r.cluster, r.namespace.as_str(), r.name.as_str());
            (key, r.rules.as_slice())
        })
        .collect();
    let bindings = || files.iter().flat_map(|f| &f.bindings);

    let mut accounts: BTreeSet<(&str, &str)> = BTreeSet::new();
    let mut others: BTreeMap<String, (&str, End)> = BTreeMap::new();
    for account in files.iter().flat_map(|f| &f.accounts) {
        accounts.insert((&account.namespace, &account.name));
        let from = cluster.account(&account.namespace, &account.name);
        links.node(&from);
        for (cloud, who) in &account.cloud {
            let (to, relation, doubts) = match cloud {
                Cloud::Aws => {
                    let user = format!(
                        "system:serviceaccount:{}:{}",
                        account.namespace, account.name
                    );
                    work.spend(aws.web_identity_cost(who, &user))?;
                    let Some(doubt) = aws.web_identity(who, &user) else {
                        continue;
                    };
                    (
                        World::end(who),
                        "k8s_irsa_assume_role",
                        vec![doubt, Doubt::OtherPolicies],
                    )
                }
                Cloud::Gcp | Cloud::Azure => {
                    let (prefix, relation) = if *cloud == Cloud::Gcp {
                        ("gcp", "k8s_gke_workload_identity")
                    } else {
                        ("azure", "k8s_azure_workload_identity")
                    };
                    let to = End::new(
                        format!("{prefix}:iam:{who}"),
                        AssetKind::IdentityPrincipal,
                        who.clone(),
                    );
                    (to, relation, vec![Doubt::Trust])
                }
            };
            links.add(&from, &to, relation, &doubts);
        }
    }

    // Each role allows what it allows where it is bound; one nothing binds, where it is defined.
    let mut scoped: BTreeSet<(bool, &str, &str)> = BTreeSet::new();
    let mut bound: BTreeSet<(bool, &str, &str)> = BTreeSet::new();
    let mut missing: BTreeSet<(bool, &str, &str)> = BTreeSet::new();
    for binding in bindings() {
        let scope = if binding.everywhere {
            WHOLE_CLUSTER
        } else {
            binding.namespace.as_str()
        };
        let role = (binding.cluster_role, binding.role.as_str(), scope);
        let home = if binding.cluster_role { "" } else { scope };
        let admin = binding.cluster_role && binding.role == "cluster-admin";
        let key = (binding.cluster_role, home, binding.role.as_str());
        if admin || roles.contains_key(&key) {
            scoped.insert(role);
            bound.insert(key);
        } else {
            missing.insert(key);
        }
        for subject in &binding.subjects {
            let from = cluster.subject(subject);
            match subject {
                Subject::Account { namespace, name } => {
                    accounts.insert((namespace, name));
                }
                Subject::Other { kind, .. } => {
                    others.insert(from.id.clone(), (kind, from.clone()));
                }
            }
            let relation = if admin {
                "k8s_cluster_admin_binding"
            } else {
                "k8s_rbac_binding"
            };
            links.add(&from, &cluster.role(role.0, role.1, role.2), relation, &[]);
        }
    }
    for &(is_cluster, home, name) in roles.keys() {
        if !bound.contains(&(is_cluster, home, name)) {
            let scope = if is_cluster { WHOLE_CLUSTER } else { home };
            scoped.insert((is_cluster, name, scope));
        }
    }
    let namespaces: BTreeSet<&str> = accounts
        .iter()
        .map(|(ns, _)| *ns)
        .chain(roles.keys().map(|(_, ns, _)| *ns))
        .chain(bindings().map(|b| b.namespace.as_str()))
        .filter(|ns| !ns.is_empty())
        .collect();

    let all = [Rule {
        groups: vec!["*".to_string()],
        resources: vec!["*".to_string()],
        verbs: vec!["*".to_string()],
        names: Vec::new(),
    }];
    // A role counts again in each namespace it is bound in.
    let weights: BTreeMap<(bool, &str, &str), usize> = roles
        .iter()
        .map(|(key, rules)| {
            let weight = rules
                .iter()
                .map(|r| r.weight(accounts.len()))
                .fold(1, usize::saturating_add);
            (*key, weight)
        })
        .collect();
    for &(is_cluster, name, scope) in &scoped {
        let home = if is_cluster { "" } else { scope };
        work.spend(weights.get(&(is_cluster, home, name)).copied().unwrap_or(1))?;
        if scope == WHOLE_CLUSTER {
            work.spend(namespaces.len())?;
        }
    }
    for (is_cluster, name, scope) in scoped {
        let home = if is_cluster { "" } else { scope };
        // Every cluster has cluster-admin, and a file of bindings leaves it out.
        let rules = roles
            .get(&(is_cluster, home, name))
            .copied()
            .unwrap_or(&all[..]);
        let role = cluster.role(is_cluster, name, scope);
        links.node(&role);
        allow(&cluster, &role, scope, rules, &accounts, links);
        if links.full() {
            return Err(IdentityFileError::TooMany);
        }
        for to in role_escalation(is_cluster, scope, rules, &namespaces) {
            links.add(&role, &cluster.admin(to), "k8s_rbac_escalate", &[]);
        }
    }
    join_groups(&cluster, &accounts, links);
    join_scopes(&cluster, &accounts, &others, &namespaces, links);
    Ok(missing.len())
}

/// What `rules` let `role` do in `scope` that leads on to something else.
fn allow(
    cluster: &Cluster<'_>,
    role: &End,
    scope: &str,
    rules: &[Rule],
    accounts: &BTreeSet<(&str, &str)>,
    links: &mut Links,
) {
    // Kubernetes asks for a user to act as before it lets a request add a group.
    let acts_as_someone = rules
        .iter()
        .any(|r| r.on("", &["users", "serviceaccounts"], &["impersonate"]));
    for rule in rules {
        if rule.is_admin() {
            links.add(role, &cluster.admin(scope), "k8s_rbac_wildcard_admin", &[]);
        }
        // What the rule reaches: everything of a kind in the scope, or only what it names.
        let places = |rule: &Rule| -> Vec<String> {
            if rule.names.is_empty() {
                vec![scope.to_string()]
            } else {
                rule.names.iter().map(|n| format!("{scope}/{n}")).collect()
            }
        };
        if rule.on("", &["secrets"], &["get", "list", "watch"]) {
            for place in places(rule) {
                links.add(role, &cluster.secrets(&place), "k8s_rbac_read_secrets", &[]);
            }
        }
        if rule.on("", &["pods/exec", "pods/attach"], &["create", "get"])
            || rule.on("", &["pods/ephemeralcontainers"], WRITE)
        {
            for place in places(rule) {
                let pods = cluster.end(
                    "pods-exec",
                    &place,
                    AssetKind::ClusterWorkload,
                    "Kubernetes pod exec",
                );
                links.add(role, &pods, "k8s_rbac_pods_exec", &[]);
            }
        }
        // Who makes a pod, or what makes pods, chooses the account it runs as. A name cannot
        // hold back what is not there yet.
        if rule.on_all("", &["pods"], &["create"]) {
            links.add(
                role,
                &cluster.any_account(scope),
                "k8s_rbac_create_pod",
                &[],
            );
        }
        let verbs: &[&str] = if rule.names.is_empty() {
            WRITE
        } else {
            &["update", "patch"]
        };
        if WORKLOADS
            .iter()
            .any(|(group, kinds)| rule.on(group, kinds, verbs))
            // A job keeps the account it was made with.
            || rule.on_all("batch", &["jobs"], &["create"])
        {
            links.add(
                role,
                &cluster.any_account(scope),
                "k8s_rbac_run_workload",
                &[],
            );
        }
        let relation = "k8s_rbac_impersonate";
        for (resource, verb, relation) in [
            ("serviceaccounts", "impersonate", relation),
            ("serviceaccounts/token", "create", "k8s_rbac_create_token"),
        ] {
            if !rule.on("", &[resource], &[verb]) {
                continue;
            }
            if rule.names.is_empty() {
                links.add(role, &cluster.any_account(scope), relation, &[]);
                continue;
            }
            for (ns, name) in accounts {
                if rule.names.iter().any(|n| n == name) && (scope == WHOLE_CLUSTER || scope == *ns)
                {
                    links.add(role, &cluster.account(ns, name), relation, &[]);
                }
            }
        }
        // Users and groups belong to the cluster, so a right in one namespace is none on them.
        if scope != WHOLE_CLUSTER {
            continue;
        }
        for (resource, kind) in [("users", "User"), ("groups", "Group")] {
            if !rule.on("", &[resource], &["impersonate"]) || (kind == "Group" && !acts_as_someone)
            {
                continue;
            }
            if rule.names.is_empty() {
                links.add(role, &cluster.any_subject(kind), relation, &[]);
            }
            for name in &rule.names {
                let to = cluster.subject(&Subject::of_user(kind, name.clone()));
                links.add(role, &to, relation, &[]);
            }
        }
    }
}

/// The scopes a role can make its holder admin of. Kubernetes refuses to grant a right the
/// one who grants it lacks, unless they hold `bind` or `escalate` on the role.
fn role_escalation<'a>(
    cluster_role: bool,
    scope: &'a str,
    rules: &[Rule],
    namespaces: &BTreeSet<&'a str>,
) -> Vec<&'a str> {
    let can = |resource: &str, verbs: &[&str]| {
        rules
            .iter()
            .any(|r| r.on_all(RBAC_GROUP, &[resource], verbs))
    };
    // It can be made to hold any right: it is changed itself.
    let own = if cluster_role {
        "clusterroles"
    } else {
        "roles"
    };
    let changes_itself = (!cluster_role || scope == WHOLE_CLUSTER)
        && can(own, &["escalate"])
        && can(own, &["update", "patch"]);
    let binds_any = can("clusterroles", &["bind"]);
    if changes_itself
        || (binds_any && scope == WHOLE_CLUSTER && can("clusterrolebindings", WRITE))
        || (binds_any && scope != WHOLE_CLUSTER && can("rolebindings", WRITE))
    {
        vec![scope]
    } else if binds_any && can("rolebindings", WRITE) {
        namespaces.iter().copied().collect()
    } else {
        Vec::new()
    }
}

/// Every service account is in three groups without any file saying so.
fn join_groups(cluster: &Cluster<'_>, accounts: &BTreeSet<(&str, &str)>, links: &mut Links) {
    for (ns, name) in accounts {
        for group in [
            "system:serviceaccounts".to_string(),
            format!("system:serviceaccounts:{ns}"),
            "system:authenticated".to_string(),
        ] {
            let to = cluster.subject(&Subject::Other {
                kind: "Group".to_string(),
                name: group,
            });
            if links.has(&to) {
                links.add(&cluster.account(ns, name), &to, "k8s_member_of", &[]);
            }
        }
    }
}

/// An admin holds every other right in its scope, a right in the whole cluster holds in each
/// namespace, and a right to all of a kind leads to each of them the files name.
fn join_scopes(
    cluster: &Cluster<'_>,
    accounts: &BTreeSet<(&str, &str)>,
    others: &BTreeMap<String, (&str, End)>,
    namespaces: &BTreeSet<&str>,
    links: &mut Links,
) {
    const INCLUDES: &str = "k8s_scope_includes";
    let scopes = || std::iter::once(WHOLE_CLUSTER).chain(namespaces.iter().copied());
    let wide = cluster.admin(WHOLE_CLUSTER);
    for ns in namespaces {
        let narrow = cluster.admin(ns);
        if links.has(&wide) && links.has(&narrow) {
            links.add(&wide, &narrow, INCLUDES, &[]);
        }
    }
    for scope in scopes() {
        let admin = cluster.admin(scope);
        if links.has(&admin) {
            links.add(&admin, &cluster.secrets(scope), INCLUDES, &[]);
            links.add(&admin, &cluster.any_account(scope), INCLUDES, &[]);
            if scope == WHOLE_CLUSTER {
                links.add(&admin, &cluster.any_subject("User"), INCLUDES, &[]);
                links.add(&admin, &cluster.any_subject("Group"), INCLUDES, &[]);
            }
        }
        let pods = cluster.end(
            "pods-exec",
            scope,
            AssetKind::ClusterWorkload,
            "Kubernetes pod exec",
        );
        if links.has(&pods) {
            links.add(
                &pods,
                &cluster.any_account(scope),
                "k8s_pod_runs_as",
                &[Doubt::Pod],
            );
        }
    }
    // The secrets and pods the links name: one of a namespace is in the whole cluster too.
    let prefix = format!("k8s:{}:", cluster.name);
    let mut wider: Vec<(End, End)> = Vec::new();
    for what in ["secrets", "pods-exec"] {
        let start = format!("{prefix}{what}:");
        for node in links.of_prefix(&start) {
            let place = &node.id[start.len()..];
            if place == WHOLE_CLUSTER {
                continue;
            }
            let space = place.split_once('/').map_or(WHOLE_CLUSTER, |(ns, _)| ns);
            for scope in BTreeSet::from([space, WHOLE_CLUSTER]) {
                let from = links.of_id(&format!("{start}{scope}"));
                wider.extend(from.map(|from| (from, node.clone())));
            }
        }
    }
    for (from, to) in &wider {
        links.add(from, to, INCLUDES, &[]);
    }
    // Acting as any user includes acting as any service account.
    let users = cluster.any_subject("User");
    if links.has(&users) {
        links.add(&users, &cluster.any_account(WHOLE_CLUSTER), INCLUDES, &[]);
    }
    for (kind, to) in others.values() {
        let any = cluster.any_subject(kind);
        if links.has(&any) {
            links.add(&any, to, INCLUDES, &[]);
        }
    }
    for (ns, name) in accounts {
        for scope in [WHOLE_CLUSTER, *ns] {
            let any = cluster.any_account(scope);
            if links.has(&any) {
                links.add(&any, &cluster.account(ns, name), INCLUDES, &[]);
            }
        }
    }
}
