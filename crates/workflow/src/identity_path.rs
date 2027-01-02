//! Who can become whom: reads Kubernetes RBAC manifests, AWS IAM policies and BloodHound exports
//! into nodes and edges of the asset graph, and finds the shortest way from one identity to
//! another. Each edge is a right that lets its source act as, or take over, its target.
//!
//! What each file says is kept as it was read ([`IdentityFiles`]) and joined anew each time one
//! is added, read again or removed: a role, its binding and the account it is bound to may come
//! from three files, and a right that is gone from a file is gone from the graph. An edge that
//! depends on something no file says carries that as a [`Doubt`], and a path over it is only a
//! possible one.

mod active_directory;
mod aws;
mod kubernetes;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::sync::Mutex;

use domain::{AssetKind, AssetNode, GraphEdgeView, GraphSnapshot, WorkspaceStore};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

/// Where a workspace keeps what its identity files said.
const FILES_KV: &str = "identity.files.v1";
/// The mark of the asset nodes that come from identity files.
const PLANE: &str = "cross_plane_identity";
/// The most one identity file may hold.
pub const MAX_IDENTITY_BYTES: u64 = 16 * 1024 * 1024;
/// The most one IAM policy may hold: AWS itself stops at about ten kilobytes.
const MAX_POLICY_BYTES: usize = 64 * 1024;
/// The most a workspace's identity files may hold together, as kept.
const MAX_SAVED_BYTES: usize = 64 * 1024 * 1024;
/// The most identities, and links between them, that one graph holds.
const MAX_IDENTITY_NODES: usize = 20_000;
const MAX_IDENTITY_EDGES: usize = 60_000;
/// The most comparing that joining the files may take. It is counted before it is done: a small
/// file can name many identities and many rights, and each is held against each. The worst files
/// found reach it after about ten seconds in a release build; an AWS account of 5,000 users and
/// 200 policies is far below it.
const MAX_WORK: usize = 100_000_000;
/// The most characters of a name that are kept.
const MAX_NAME_CHARS: usize = 512;

/// The files that can be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IdentityFormat {
    /// Roles, bindings and service accounts, as YAML or JSON.
    Kubernetes,
    /// One IAM policy, or an account's users, groups, roles and policies.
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
        "the identity files together are too large: they give more than {MAX_IDENTITY_NODES} \
         identities or {MAX_IDENTITY_EDGES} links, or too many rights to compare"
    )]
    TooMany,
    #[error(
        "an IAM policy does not say who it is attached to: give the ARN of the user, group or role"
    )]
    NoPrincipal,
    #[error("a Kubernetes file does not say which cluster it is from: name the cluster")]
    NoCluster,
}

/// Something a step depends on that the files do not settle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Doubt {
    /// The right holds under a condition.
    Condition,
    /// The role's trust policy is in no file.
    Trust,
    /// `iam:PassRole` needs a service to start with the role.
    PassRole,
    /// It depends on settings that are in no file.
    Setup,
    /// A pod must run as the account.
    Pod,
    /// The certificate services must allow the rest of the way.
    Certificates,
    /// The password must be guessed from its hash.
    Crack,
    /// The identity's permissions boundary holds whatever policy it gets.
    Boundary,
    /// The files say the account is disabled, and who may change it can enable it.
    Disabled,
    /// A policy in no file may deny it.
    OtherPolicies,
}

impl fmt::Display for Doubt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Condition => "only when its condition holds",
            Self::Trust => {
                "only if the role trusts this identity: its trust policy was not checked"
            }
            Self::PassRole => "only with the right to start a service that runs as this role",
            Self::Setup => "depends on account settings the files do not hold",
            Self::Pod => "only if a pod it can reach runs as this account",
            Self::Certificates => {
                "only if an authority offers the template and nothing else blocks the request"
            }
            Self::Crack => "only if the password can be guessed from its hash",
            Self::Boundary => {
                "only by changing another identity, as its permissions boundary stays"
            }
            Self::Disabled => "only if the account is enabled: the files say it is disabled",
            Self::OtherPolicies => "only if no policy outside these files denies it",
        })
    }
}

/// One step of a path: an identity, the right that led to it (none for the start), and what
/// that right depends on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PathHop {
    pub id: String,
    pub label: String,
    pub relation: Option<String>,
    pub doubts: Vec<Doubt>,
}

/// Whether nothing is known that the path still depends on.
#[must_use]
pub fn path_is_certain(hops: &[PathHop]) -> bool {
    hops.iter().all(|h| h.doubts.is_empty())
}

// ---- Files --------------------------------------------------------------------------------

/// Which file it is: the same file read again takes its own place.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileId {
    pub format: IdentityFormat,
    /// The cluster a Kubernetes file is from, or who an IAM policy is attached to; empty for a
    /// file that says it itself.
    pub scope: String,
    pub source: FileSource,
}

/// Where an identity file came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileSource {
    /// The path it was read from.
    Path(String),
    /// Pasted text, by its hash: another text is another file.
    Pasted(String),
}

/// What one identity file said.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IdentityFile {
    id: FileId,
    read_ms: i64,
    facts: Facts,
}

/// A file a workspace keeps, without what it said.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct KeptFile {
    pub id: FileId,
    pub read_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
enum Facts {
    Kubernetes(kubernetes::Facts),
    Aws(aws::Facts),
    ActiveDirectory(active_directory::Facts),
}

impl IdentityFile {
    /// Reads an identity file, or pasted text when it has no `path`. `scope` is the cluster a
    /// Kubernetes file is from, or the ARN an IAM policy is attached to.
    ///
    /// # Errors
    /// When the file is too large, is not the format, holds nothing that leads anywhere, or
    /// needs a scope it was not given.
    pub fn read(
        format: IdentityFormat,
        scope: &str,
        path: Option<&str>,
        bytes: &[u8],
        read_ms: i64,
    ) -> Result<Self, IdentityFileError> {
        if bytes.len() as u64 > MAX_IDENTITY_BYTES {
            return Err(IdentityFileError::TooLarge(MAX_IDENTITY_BYTES));
        }
        let text = std::str::from_utf8(bytes)
            .map_err(|_| IdentityFileError::Broken("it is not UTF-8 text".to_string()))?;
        // SharpHound starts its files with a byte order mark.
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let scope = clean(scope.trim());
        let (facts, scope) = match format {
            IdentityFormat::Kubernetes if scope.is_empty() => {
                return Err(IdentityFileError::NoCluster);
            }
            IdentityFormat::Kubernetes => (Facts::Kubernetes(kubernetes::read(text)?), scope),
            IdentityFormat::AwsIam => {
                let facts = aws::read(&scope, text)?;
                let scope = if facts.is_of(&scope) {
                    scope
                } else {
                    String::new()
                };
                (Facts::Aws(facts), scope)
            }
            IdentityFormat::BloodHound => (
                Facts::ActiveDirectory(active_directory::read(text)?),
                String::new(),
            ),
        };
        Ok(Self {
            id: FileId {
                format,
                scope,
                source: match path {
                    Some(path) => FileSource::Path(clean(path)),
                    None => FileSource::Pasted(blake3::hash(bytes).to_hex().to_string()),
                },
            },
            read_ms,
            facts,
        })
    }
}

/// Every identity file of a workspace, the one read last at the end.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct IdentityFiles(Vec<IdentityFile>);

/// What identity files name and none of them holds, so that a path through it cannot be seen.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Missing {
    /// Kubernetes roles that bindings name.
    pub roles: usize,
    /// AWS policies, which may allow or deny.
    pub policies: usize,
    /// AWS groups that users are in.
    pub groups: usize,
}

/// What changing a workspace's identity files did to its asset graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdentityChange {
    /// Nodes and edges that were not there before.
    pub nodes: usize,
    pub edges: usize,
    /// Edges that were there and are gone.
    pub edges_gone: usize,
    pub missing: Missing,
}

impl IdentityFiles {
    /// What `store` keeps.
    ///
    /// # Errors
    /// When it cannot be read.
    pub fn load(store: &WorkspaceStore) -> Result<Self, String> {
        saved(store)
    }

    /// Which files `store` keeps, the one read last at the end.
    ///
    /// # Errors
    /// When they cannot be read.
    pub fn kept(store: &WorkspaceStore) -> Result<Vec<KeptFile>, String> {
        saved(store)
    }

    /// Changes what `store` keeps and its asset graph with it: both, or neither.
    ///
    /// # Errors
    /// When the files cannot be read or written, or give too large a graph together.
    pub fn update(
        store: &WorkspaceStore,
        now_ms: i64,
        change: impl FnOnce(&mut Self),
    ) -> Result<IdentityChange, String> {
        static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
        let _turn = ONE_AT_A_TIME
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut files = Self::load(store)?;
        change(&mut files);
        let graph = files.graph().map_err(|e| e.to_string())?;
        let raw = serde_json::to_string(&files).map_err(|e| e.to_string())?;
        if raw.len() > MAX_SAVED_BYTES {
            return Err(format!(
                "the identity files together are over {MAX_SAVED_BYTES} bytes"
            ));
        }
        let missing = graph.missing;
        let (nodes, edges, edges_gone) = store
            .replace_asset_plane(PLANE, &graph.into_snapshot(), (FILES_KV, &raw), now_ms)
            .map_err(|e| e.to_string())?;
        Ok(IdentityChange {
            nodes,
            edges,
            edges_gone,
            missing,
        })
    }

    /// Adds `file`, in place of what the same file said before.
    pub fn put(&mut self, file: IdentityFile) {
        self.remove(&file.id);
        self.0.push(file);
    }

    pub fn remove(&mut self, file: &FileId) {
        self.0.retain(|old| old.id != *file);
    }

    /// What the files say together.
    ///
    /// # Errors
    /// When that is more than one graph holds.
    pub fn graph(&self) -> Result<IdentityGraph, IdentityFileError> {
        let mut clusters: BTreeMap<&str, Vec<&kubernetes::Facts>> = BTreeMap::new();
        let (mut aws_files, mut directories) = (Vec::new(), Vec::new());
        for file in &self.0 {
            match &file.facts {
                Facts::Kubernetes(facts) => clusters.entry(&file.id.scope).or_default().push(facts),
                Facts::Aws(facts) => aws_files.push(facts),
                Facts::ActiveDirectory(facts) => directories.push(facts),
            }
        }
        let annotated = clusters
            .values()
            .flatten()
            .flat_map(|f| kubernetes::aws_roles(f));
        let aws = aws::World::new(&aws_files, annotated);
        let mut links = Links::default();
        let mut work = Work::default();
        let mut missing_roles = 0;
        for (name, files) in &clusters {
            missing_roles += kubernetes::join(name, files, &aws, &mut links, &mut work)?;
        }
        aws.join(&mut links, &mut work)?;
        active_directory::join(&directories, &mut links, &mut work)?;
        if links.full() {
            return Err(IdentityFileError::TooMany);
        }
        Ok(IdentityGraph {
            nodes: links.nodes,
            links: links.edges,
            disabled: links.disabled,
            missing: Missing {
                roles: missing_roles,
                policies: aws.missing_policies(),
                groups: aws.missing_groups(),
            },
        })
    }
}

fn saved<T: Default + for<'de> Deserialize<'de>>(store: &WorkspaceStore) -> Result<T, String> {
    let Some(raw) = store.get_kv(FILES_KV).map_err(|e| e.to_string())? else {
        return Ok(T::default());
    };
    if raw.len() > MAX_SAVED_BYTES {
        return Err(format!(
            "the saved identity files are over {MAX_SAVED_BYTES} bytes"
        ));
    }
    serde_json::from_str(&raw)
        .map_err(|e| format!("the saved identity files are not readable: {e}"))
}

/// Whether `node` comes from identity files, and so can be on a path.
#[must_use]
pub fn is_identity(node: &AssetNode) -> bool {
    node.metadata.get("plane").and_then(Value::as_str) == Some(PLANE)
}

// ---- The graph ----------------------------------------------------------------------------

/// The identities the files name, and the rights between them.
#[derive(Debug, Clone, PartialEq)]
pub struct IdentityGraph {
    nodes: BTreeMap<String, AssetNode>,
    links: Edges,
    /// The accounts that may not sign in.
    disabled: BTreeSet<String>,
    pub missing: Missing,
}

/// A right: the identity at its other end, its name, and what it depends on.
type Way<'a> = (&'a str, &'a str, &'a [Doubt]);

/// From, to and relation, with what the right depends on.
type Edges = BTreeMap<(String, String, String), Vec<Doubt>>;

impl IdentityGraph {
    pub fn nodes(&self) -> impl Iterator<Item = &AssetNode> {
        self.nodes.values()
    }

    fn into_snapshot(self) -> GraphSnapshot<AssetNode> {
        GraphSnapshot {
            nodes: self.nodes.into_values().collect(),
            edges: self
                .links
                .into_keys()
                .map(|(source, target, relation)| GraphEdgeView::new(source, target, relation))
                .collect(),
        }
    }

    /// The shortest way from `from` to `to`, or none. One that depends on nothing comes before
    /// a shorter one that does.
    #[must_use]
    pub fn path(&self, from: &str, to: &str) -> Option<Vec<PathHop>> {
        self.shortest(from, to, false)
            .or_else(|| self.shortest(from, to, true))
    }

    fn shortest(&self, from: &str, to: &str, doubtful: bool) -> Option<Vec<PathHop>> {
        let mut next: BTreeMap<&str, Vec<Way<'_>>> = BTreeMap::new();
        for ((source, target, relation), doubts) in &self.links {
            // No other way avoids a disabled account at either end.
            let avoidable = target != to && self.disabled.contains(target);
            if doubtful || (doubts.is_empty() && !avoidable) {
                next.entry(source)
                    .or_default()
                    .push((target, relation, doubts));
            }
        }
        // Each node met, with where it was met from and by which right.
        let (start, _) = self.nodes.get_key_value(from)?;
        let mut met: BTreeMap<&str, Option<Way<'_>>> = BTreeMap::new();
        met.insert(start, None);
        let mut queue = VecDeque::from([start.as_str()]);
        while let Some(at) = queue.pop_front() {
            if at == to {
                break;
            }
            let mut ways = next.remove(at).unwrap_or_default();
            // Of two rights to the same identity, the one that depends on less.
            ways.sort_by_key(|(_, _, doubts)| doubts.len());
            for (target, relation, doubts) in ways {
                met.entry(target).or_insert_with(|| {
                    queue.push_back(target);
                    Some((at, relation, doubts))
                });
            }
        }
        let mut hops = Vec::new();
        let mut at = to;
        loop {
            let step = *met.get(at)?;
            let mut doubts = step.map_or_else(Vec::new, |(_, _, doubts)| doubts.to_vec());
            if self.disabled.contains(at) {
                doubts.push(Doubt::Disabled);
            }
            hops.push(PathHop {
                id: at.to_string(),
                label: self.nodes.get(at)?.label.clone(),
                relation: step.map(|(_, relation, _)| relation.to_string()),
                doubts,
            });
            match step {
                Some((before, _, _)) => at = before,
                None => break,
            }
        }
        hops.reverse();
        Some(hops)
    }
}

/// One end of a link.
#[derive(Clone)]
struct End {
    id: String,
    kind: AssetKind,
    label: String,
    /// What it belongs to, when its label does not say: the cluster, and its name.
    home: Option<(&'static str, String)>,
}

impl End {
    fn new(id: impl Into<String>, kind: AssetKind, label: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            kind,
            label: label.into(),
            home: None,
        }
    }

    fn at(mut self, what: &'static str, name: &str) -> Self {
        self.home = Some((what, name.to_string()));
        self
    }
}

/// How much comparing the files have asked for.
#[derive(Default)]
struct Work(usize);

impl Work {
    /// Counts `steps` more, before they are taken.
    fn spend(&mut self, steps: usize) -> Result<(), IdentityFileError> {
        self.0 = self.0.saturating_add(steps);
        if self.0 > MAX_WORK {
            return Err(IdentityFileError::TooMany);
        }
        Ok(())
    }
}

/// The links read so far, each once, never more than the limits and one.
#[derive(Default)]
struct Links {
    nodes: BTreeMap<String, AssetNode>,
    edges: Edges,
    disabled: BTreeSet<String>,
}

impl Links {
    fn full(&self) -> bool {
        self.edges.len() > MAX_IDENTITY_EDGES || self.nodes.len() > MAX_IDENTITY_NODES
    }

    /// Adds a link; the same one added twice depends on what the surer of the two does.
    fn add(&mut self, from: &End, to: &End, relation: &str, doubts: &[Doubt]) {
        if self.full() {
            return;
        }
        let (from, to) = (self.node(from), self.node(to));
        let kept = self
            .edges
            .entry((from, to, clean(relation)))
            .or_insert_with(|| doubts.to_vec());
        if doubts.len() < kept.len() {
            *kept = doubts.to_vec();
        }
    }

    /// Keeps the node and returns its id.
    fn node(&mut self, end: &End) -> String {
        let id = clean(&end.id);
        if !self.full() {
            self.nodes.entry(id.clone()).or_insert_with(|| {
                let mut metadata = json!({ "plane": PLANE });
                if let Some((what, name)) = &end.home {
                    metadata[*what] = json!(name);
                }
                AssetNode {
                    id: id.clone(),
                    kind: end.kind,
                    label: clean(&end.label),
                    metadata,
                }
            });
        }
        id
    }

    fn has(&self, end: &End) -> bool {
        self.nodes.contains_key(&clean(&end.id))
    }

    fn of_id(&self, id: &str) -> Option<End> {
        self.nodes.get(id).map(End::of)
    }

    /// The nodes whose ids start with `prefix`.
    fn of_prefix(&self, prefix: &str) -> impl Iterator<Item = End> {
        self.nodes
            .range(prefix.to_string()..)
            .take_while(move |(id, _)| id.starts_with(prefix))
            .map(|(_, node)| End::of(node))
    }
}

impl End {
    /// A node the links hold already.
    fn of(node: &AssetNode) -> Self {
        Self::new(node.id.clone(), node.kind, node.label.clone())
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

#[cfg(test)]
mod tests {
    use super::*;

    const ROLE: &str = "arn:aws:iam::123456789012:role/payments-irsa";

    fn read(format: IdentityFormat, text: &str) -> IdentityFile {
        let scope = match format {
            IdentityFormat::Kubernetes => "prod",
            IdentityFormat::AwsIam | IdentityFormat::BloodHound => ROLE,
        };
        IdentityFile::read(format, scope, None, text.as_bytes(), 1)
            .unwrap_or_else(|e| panic!("{e}: {text}"))
    }

    /// What the files say together.
    fn graph(files: Vec<IdentityFile>) -> IdentityGraph {
        IdentityFiles(files)
            .graph()
            .unwrap_or_else(|e| panic!("{e}"))
    }

    fn links(graph: &IdentityGraph) -> String {
        graph
            .links
            .keys()
            .map(|(from, to, relation)| format!("{from} -{relation}> {to}\n"))
            .collect()
    }

    fn labels(graph: &IdentityGraph, from: &str, to: &str) -> Option<Vec<String>> {
        Some(graph.path(from, to)?.into_iter().map(|h| h.label).collect())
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
        let all = graph(vec![read(IdentityFormat::Kubernetes, RBAC)]);
        let to =
            |from: &str, to: &str| all.path(&format!("k8s:prod:{from}"), &format!("k8s:prod:{to}"));
        let found =
            to("serviceaccount:payments/payments-sa", "secrets:payments").unwrap_or_default();
        assert_eq!(
            found.iter().map(|h| h.label.as_str()).collect::<Vec<_>>(),
            [
                "ServiceAccount payments/payments-sa",
                "Role payments/secret-reader",
                "Kubernetes secrets (payments)",
            ]
        );
        assert!(path_is_certain(&found));
        // A cluster role bound in one namespace opens that namespace only.
        assert!(to("user:alice", "secrets:dev").is_some());
        assert_eq!(to("user:alice", "secrets:*"), None);
        assert_eq!(to("user:alice", "secrets:payments"), None);
        // A service account is in its namespace's group, cluster-admin is known without its
        // rules, and the whole cluster includes each namespace.
        assert!(to("serviceaccount:ops/deployer", "secrets:payments").is_some());
        assert_eq!(all.missing.roles, 1);
    }

    #[test]
    fn a_role_and_its_binding_join_from_two_files_and_only_within_one_cluster() {
        let role = "kind: ClusterRole\nmetadata: {name: reader}\nrules:\n\
                    - {apiGroups: [\"\"], resources: [secrets], verbs: [get]}";
        let binding = "kind: RoleBinding\nmetadata: {name: b, namespace: shop}\n\
                       subjects: [{kind: User, name: alice}]\n\
                       roleRef: {kind: ClusterRole, name: reader}";
        let file = |scope: &str, path: &str, text: &str| {
            IdentityFile::read(
                IdentityFormat::Kubernetes,
                scope,
                Some(path),
                text.as_bytes(),
                1,
            )
            .unwrap_or_else(|e| panic!("{e}"))
        };
        let found = |files| {
            graph(files)
                .path("k8s:prod:user:alice", "k8s:prod:secrets:shop")
                .is_some()
        };
        assert!(found(vec![
            file("prod", "/b", binding),
            file("prod", "/r", role)
        ]));
        assert!(!found(vec![
            file("prod", "/b", binding),
            file("test", "/r", role)
        ]));
        // The same file read again takes its own place: the right that is gone is gone.
        let store = WorkspaceStore::open_in_memory().unwrap_or_else(|e| panic!("{e}"));
        let add = |file: IdentityFile| {
            IdentityFiles::update(&store, 1, |files| files.put(file))
                .unwrap_or_else(|e| panic!("{e}"))
        };
        add(file("prod", "/b", binding));
        assert_eq!(add(file("prod", "/r", role)).missing.roles, 0);
        let gone = add(file("prod", "/r", &role.replace("secrets", "pods")));
        assert_eq!((gone.edges, gone.edges_gone), (0, 1));
        let left = store
            .load_asset_graph()
            .unwrap_or_else(|e| panic!("{e}"))
            .export_snapshot();
        assert!(!left.nodes.iter().any(|n| n.id == "k8s:prod:secrets:shop"));
        assert_eq!(left.edges.len(), 1);
    }

    #[test]
    fn a_right_over_rbac_objects_leads_to_admin_only_when_it_is_enough() {
        let bound = |rules: &str| {
            graph(vec![read(
                IdentityFormat::Kubernetes,
                &format!(
                    "kind: ClusterRole\nmetadata: {{name: r}}\nrules:\n{rules}\n---\n\
                     kind: ClusterRoleBinding\nmetadata: {{name: b}}\n\
                     subjects: [{{kind: User, name: alice}}]\nroleRef: {{kind: ClusterRole, name: r}}"
                ),
            )])
            .path("k8s:prod:user:alice", "k8s:prod:secrets:*")
            .is_some()
        };
        let rule = |resources: &str, verbs: &str| {
            format!(
                "- {{apiGroups: [rbac.authorization.k8s.io], resources: [{resources}], verbs: [{verbs}]}}"
            )
        };
        // Kubernetes refuses to grant what the one who grants it lacks.
        assert!(!bound(&rule("clusterrolebindings", "create")));
        assert!(!bound(&rule("clusterroles", "bind")));
        let both = [
            rule("clusterroles", "bind"),
            rule("clusterrolebindings", "create"),
        ];
        assert!(bound(&both.join("\n")));
        assert!(bound(&rule("clusterroles", "escalate, update")));
    }

    const ADMIN: &str = "arn:aws:iam::123456789012:role/admin";

    #[test]
    fn a_path_crosses_from_a_cluster_file_into_an_iam_policy() {
        let policy = format!(
            r#"{{"PolicyVersion": {{"Document": {{"Statement": [
                {{"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "{ADMIN}"}}
            ]}}}}}}"#
        );
        let role = |trust: &str| {
            format!(
                r#"{{"Role": {{"Arn": "{ADMIN}", "AssumeRolePolicyDocument": {{"Statement": [
                    {{"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {{"AWS": "{trust}"}}}}
                ]}}}}}}"#
            )
        };
        let from = "k8s:prod:serviceaccount:payments/payments-sa";
        let to = format!("aws:iam:{ADMIN}");
        let base = vec![
            read(IdentityFormat::Kubernetes, RBAC),
            read(IdentityFormat::AwsIam, &policy),
        ];
        let found = graph(base.clone()).path(from, &to).unwrap_or_default();
        assert_eq!(found.len(), 3);
        // What the trust policy says is not known, so the path is a possible one.
        assert!(found[2].doubts.contains(&Doubt::Trust), "{found:?}");
        let with = |trust: &str| {
            let mut files = base.clone();
            files.push(read(IdentityFormat::AwsIam, &role(trust)));
            graph(files).path(from, &to)
        };
        let trusted = with("arn:aws:iam::123456789012:root").unwrap_or_default();
        assert_eq!(trusted.len(), 3);
        assert!(!trusted[2].doubts.contains(&Doubt::Trust), "{trusted:?}");
        // A role that trusts another account only.
        assert_eq!(with("arn:aws:iam::999999999999:root"), None);
    }

    #[test]
    fn an_iam_deny_in_any_file_closes_what_an_allow_opens_unless_it_has_a_condition() {
        let allow = format!(
            r#"{{"Statement": [
                {{"Effect": "Allow", "NotAction": ["sts:*", "s3:*"], "Resource": "*"}},
                {{"Effect": "Allow", "Action": "sts:Assume*", "Resource": "{ADMIN}"}}
            ]}}"#
        );
        let deny = |more: &str| {
            format!(
                r#"{{"Statement": {{"Effect": "Deny", "Action": ["iam:*", "kms:*"], "Resource": "*"{more}}}}}"#
            )
        };
        let opened = |more: &str| {
            links(&graph(vec![
                read(IdentityFormat::AwsIam, &allow),
                read(IdentityFormat::AwsIam, &deny(more)),
            ]))
        };
        let plain = opened("");
        assert!(
            plain.contains("aws_secretsmanager_getsecretvalue"),
            "{plain}"
        );
        assert!(plain.contains("aws_sts_assumerole"), "{plain}");
        assert!(
            !plain.contains("aws_iam_") && !plain.contains("aws_kms_"),
            "{plain}"
        );
        let conditional =
            opened(r#", "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "false"}}"#);
        assert!(conditional.contains("aws_iam_passrole"), "{conditional}");
    }

    #[test]
    fn a_sharphound_file_leads_through_groups_and_certificates_only_for_who_holds_the_right() {
        let groups = "\u{feff}".to_string()
            + r#"{"meta": {"type": "groups", "version": 5}, "data": [
                {"ObjectIdentifier": "S-1-5-21-1-2-3-513", "Properties": {"name": "STAFF@CORP.LOCAL"},
                 "Members": [{"ObjectIdentifier": "S-1-5-21-1-2-3-1105", "ObjectType": "User"}]}
            ]}"#;
        let templates = r#"{"meta": {"type": "certtemplates", "version": 5}, "data": [
            {"ObjectIdentifier": "TPL-1",
             "Properties": {"name": "WEB@CORP.LOCAL", "domain": "CORP.LOCAL",
                            "enrolleesuppliessubject": true,
                            "authenticationenabled": true, "requiresmanagerapproval": false,
                            "authorizedsignatures": 0,
                            "ekus": ["2.5.29.37.0", "1.3.6.1.4.1.311.20.2.1"]},
             "Aces": [{"PrincipalSID": "S-1-5-21-1-2-3-513", "RightName": "Enroll"},
                      {"PrincipalSID": "S-1-5-21-1-2-3-1106", "RightName": "WriteDacl"},
                      {"PrincipalSID": "S-1-5-21-1-2-3-1107", "RightName": "ReadProperty"}]},
            {"ObjectIdentifier": "TPL-2",
             "Properties": {"name": "SAFE@CORP.LOCAL", "enrolleesuppliessubject": true,
                            "authenticationenabled": true, "requiresmanagerapproval": true},
             "Aces": [{"PrincipalSID": "S-1-5-21-1-2-3-1108", "RightName": "Enroll"}]},
            {"ObjectIdentifier": "CA-1",
             "Properties": {"name": "CORP-CA", "domain": "CORP.LOCAL",
                            "editf_attributesubjectaltname2": true,
                            "iswebenrollmentenabled": true},
             "Aces": [{"PrincipalSID": "S-1-5-21-1-2-3-1109", "RightName": "ManageCa"},
                      {"PrincipalSID": "S-1-5-21-1-2-3-1109", "RightName": "WriteOwner"}]},
            {"ObjectIdentifier": "S-1-5-21-1-2-3", "Properties": {"name": "CORP.LOCAL"},
             "Aces": [{"PrincipalSID": "S-1-5-21-1-2-3-1110", "RightName": "GetChanges"},
                      {"PrincipalSID": "S-1-5-21-1-2-3-1111", "RightName": "GetChanges"},
                      {"PrincipalSID": "S-1-5-21-1-2-3-1111", "RightName": "GetChangesAll"}]}
        ]}"#;
        let all = graph(vec![
            read(IdentityFormat::BloodHound, &groups),
            read(IdentityFormat::BloodHound, templates),
        ]);
        let goal = "ad:adcs:CORP.LOCAL";
        let found = labels(&all, "ad:S-1-5-21-1-2-3-1105", goal).unwrap_or_default();
        // The template file knows the group only by its id: the name the group file gave stays.
        assert_eq!(found.get(1).map(String::as_str), Some("STAFF@CORP.LOCAL"));
        assert_eq!(found.len(), 4);
        assert_eq!(all.path("ad:S-1-5-21-1-2-3-1108", goal), None);
        // One of the two rights that copying a domain's passwords takes is none.
        let domain = "ad:S-1-5-21-1-2-3";
        assert_eq!(all.path("ad:S-1-5-21-1-2-3-1110", domain), None);
        assert!(all.path("ad:S-1-5-21-1-2-3-1111", domain).is_some());
        let all = links(&all);
        // Who may only enroll cannot write the template.
        let writes = |who: &str| {
            all.lines()
                .any(|l| l.starts_with(&format!("ad:S-1-5-21-1-2-3-{who} ")) && l.contains("esc4"))
        };
        assert!(!writes("513") && writes("1106"), "{all}");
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
    fn a_domain_taken_over_leads_to_its_admins_and_every_account_is_an_authenticated_user() {
        let users = r#"{"meta": {"type": "users", "version": 6}, "data": [
            {"ObjectIdentifier": "S-1-5-21-1-2-3-1200", "PrimaryGroupSID": "S-1-5-21-1-2-3-513",
             "Properties": {"name": "ANN@CORP.LOCAL", "domain": "CORP.LOCAL"}}
        ]}"#;
        let domain = r#"{"meta": {"type": "domains", "version": 6}, "data": [
            {"ObjectIdentifier": "S-1-5-21-1-2-3", "Properties": {"name": "CORP.LOCAL"},
             "Aces": [{"PrincipalSID": "S-1-5-21-1-2-3-1300", "RightName": "GetChanges"},
                      {"PrincipalSID": "S-1-5-21-1-2-3-1300", "RightName": "GetChangesAll"}]}
        ]}"#;
        let admins = r#"{"meta": {"type": "groups", "version": 6}, "data": [
            {"ObjectIdentifier": "S-1-5-21-1-2-3-512", "Properties": {"name": "DOMAIN ADMINS@CORP.LOCAL"},
             "Members": [{"ObjectIdentifier": "S-1-5-21-1-2-3-500", "ObjectType": "User"}]}
        ]}"#;
        let template = r#"{"meta": {"type": "certtemplates", "version": 6}, "data": [
            {"ObjectIdentifier": "TPL-1",
             "Properties": {"name": "WEB@CORP.LOCAL", "domain": "CORP.LOCAL",
                            "enrolleesuppliessubject": true, "authenticationenabled": true,
                            "requiresmanagerapproval": false, "authorizedsignatures": 0},
             "Aces": [{"PrincipalSID": "CORP.LOCAL-S-1-5-11", "RightName": "Enroll"}]}
        ]}"#;
        // Each pasted text is a file of its own.
        let mut files = IdentityFiles::default();
        for text in [users, domain, admins] {
            files.put(read(IdentityFormat::BloodHound, text));
        }
        let goal = "ad:S-1-5-21-1-2-3-512";
        let found = |files: &IdentityFiles, from: &str| {
            let graph = files.graph().unwrap_or_else(|e| panic!("{e}"));
            graph.path(from, goal)
        };
        assert!(found(&files, "ad:S-1-5-21-1-2-3-1300").is_some());
        assert_eq!(found(&files, "ad:S-1-5-21-1-2-3-1200"), None);
        files.put(read(IdentityFormat::BloodHound, template));
        let way = found(&files, "ad:S-1-5-21-1-2-3-1200").unwrap_or_default();
        assert!(
            way.iter().any(|h| h.id == "ad:CORP.LOCAL-S-1-5-11"),
            "{way:?}"
        );
    }

    #[test]
    fn who_makes_pods_or_tokens_acts_as_the_accounts_of_that_namespace() {
        let reached = |rule: &str| {
            let all = graph(vec![read(
                IdentityFormat::Kubernetes,
                &format!(
                    "kind: Role\nmetadata: {{name: r, namespace: shop}}\nrules:\n- {{{rule}}}\n---\n\
                     kind: RoleBinding\nmetadata: {{name: b, namespace: shop}}\n\
                     subjects: [{{kind: User, name: alice}}]\nroleRef: {{kind: Role, name: r}}\n---\n\
                     kind: ServiceAccount\nmetadata: {{name: a, namespace: shop}}\n---\n\
                     kind: ServiceAccount\nmetadata: {{name: b, namespace: shop}}\n---\n\
                     kind: ServiceAccount\nmetadata: {{name: c, namespace: other}}"
                ),
            )]);
            ["shop/a", "shop/b", "other/c"].map(|to| {
                all.path(
                    "k8s:prod:user:alice",
                    &format!("k8s:prod:serviceaccount:{to}"),
                )
                .is_some()
            })
        };
        let token = r#"apiGroups: [""], resources: [serviceaccounts/token], verbs: [create]"#;
        for rule in [
            r#"apiGroups: [""], resources: [pods], verbs: [create]"#,
            r#"apiGroups: [apps], resources: [deployments], verbs: [patch], resourceNames: [web]"#,
            token,
        ] {
            assert_eq!(reached(rule), [true, true, false], "{rule}");
        }
        assert_eq!(
            reached(&format!("{token}, resourceNames: [b]")),
            [false, true, false]
        );
        let job = |verb: &str| {
            reached(&format!(
                "apiGroups: [batch], resources: [jobs], verbs: [{verb}]"
            ))
        };
        assert_eq!(job("create"), [true, true, false]);
        assert_eq!(job("patch"), [false; 3]);
        let reads = r#"apiGroups: [""], resources: [pods], verbs: [get, list]"#;
        assert_eq!(reached(reads), [false; 3]);
    }

    #[test]
    fn a_boundary_limits_what_policies_allow_and_a_policy_not_in_the_file_is_counted() {
        let account = |boundary: &str| {
            let text = format!(
                r#"{{"UserDetailList": [], "GroupDetailList": [],
                "RoleDetailList": [{{"Arn": "{ROLE}", {boundary}
                    "RolePolicyList": [{{"PolicyDocument": {{"Statement": [
                        {{"Effect": "Allow", "Action": "iam:*", "Resource": "*"}}]}}}}],
                    "AttachedManagedPolicies": [
                        {{"PolicyArn": "arn:aws:iam::aws:policy/SecurityAudit"}}]}}],
                "Policies": [{{"Arn": "arn:aws:iam::123456789012:policy/edge",
                    "PolicyVersionList": [{{"IsDefaultVersion": true, "Document": {{"Statement": [
                        {{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}}]}}}}]}}]}}"#
            );
            graph(vec![read(IdentityFormat::AwsIam, &text)])
        };
        let admin = |graph: &IdentityGraph| {
            graph
                .path(&format!("aws:iam:{ROLE}"), "aws:admin:123456789012")
                .is_some()
        };
        let free = account("");
        assert!(admin(&free));
        assert_eq!(free.missing.policies, 1);
        assert!(!admin(&account(
            r#""PermissionsBoundary": {"PermissionsBoundaryArn":
                "arn:aws:iam::123456789012:policy/edge"},"#
        )));
    }

    #[test]
    fn a_policy_in_another_file_holds_for_the_role_that_has_it() {
        let edge = "arn:aws:iam::123456789012:policy/edge";
        let role = |more: &str| {
            let text = format!(r#"{{"RoleDetailList": [{{"Arn": "{ROLE}", {more}}}]}}"#);
            read(IdentityFormat::AwsIam, &text)
        };
        let policies = |action: &str| {
            let text = format!(
                r#"{{"RoleDetailList": [], "Policies": [{{"Arn": "{edge}",
                "PolicyVersionList": [{{"IsDefaultVersion": true, "Document": {{"Statement": [
                    {{"Effect": "Allow", "Action": "{action}", "Resource": "*"}}]}}}}]}}]}}"#
            );
            read(IdentityFormat::AwsIam, &text)
        };
        // Whether the role reaches its account, and how many policies are not seen.
        let seen = |files: Vec<IdentityFile>| {
            let all = graph(files);
            let way = all.path(&format!("aws:iam:{ROLE}"), "aws:admin:123456789012");
            (way.is_some(), all.missing.policies)
        };
        let attached = || {
            role(&format!(
                r#""AttachedManagedPolicies": [{{"PolicyArn": "{edge}"}}]"#
            ))
        };
        assert_eq!(seen(vec![attached()]), (false, 1));
        assert_eq!(seen(vec![attached(), policies("iam:*")]), (true, 0));
        let bounded = || {
            role(&format!(
                r#""PermissionsBoundary": {{"PermissionsBoundaryArn": "{edge}"}},
                "AttachedManagedPolicies": [
                    {{"PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}}]"#
            ))
        };
        assert_eq!(seen(vec![bounded()]), (true, 1));
        assert_eq!(seen(vec![bounded(), policies("s3:*")]), (false, 0));
    }

    #[test]
    fn a_user_has_the_rights_of_a_group_in_another_file() {
        let user = "arn:aws:iam::123456789012:user/ann";
        let users = || {
            let text =
                format!(r#"{{"UserDetailList": [{{"Arn": "{user}", "GroupList": ["Admins"]}}]}}"#);
            read(IdentityFormat::AwsIam, &text)
        };
        let groups = |account: &str| {
            let text = format!(
                r#"{{"GroupDetailList": [{{"Arn": "arn:aws:iam::{account}:group/staff/Admins",
                "GroupPolicyList": [{{"PolicyDocument": {{"Statement": [
                    {{"Effect": "Allow", "Action": "iam:*", "Resource": "*"}}]}}}}]}}]}}"#
            );
            read(IdentityFormat::AwsIam, &text)
        };
        // Whether the user reaches its account, and how many groups are not seen.
        let seen = |files: Vec<IdentityFile>| {
            let all = graph(files);
            let way = all.path(&format!("aws:iam:{user}"), "aws:admin:123456789012");
            (way.is_some(), all.missing.groups)
        };
        assert_eq!(seen(vec![users()]), (false, 1));
        assert_eq!(seen(vec![users(), groups("123456789012")]), (true, 0));
        // A group of the same name in another account is another group.
        assert_eq!(seen(vec![users(), groups("999999999999")]), (false, 1));
    }

    #[test]
    fn a_path_through_a_disabled_account_says_so() {
        let users = |enabled: bool| {
            let text = format!(
                r#"{{"meta": {{"type": "users", "version": 6}}, "data": [
                {{"ObjectIdentifier": "S-1-5-21-1-2-3-1201",
                 "Properties": {{"name": "OLD@CORP.LOCAL", "enabled": {enabled}}},
                 "Aces": [{{"PrincipalSID": "S-1-5-21-1-2-3-1200", "RightName": "GenericAll"}}]}}]}}"#
            );
            read(IdentityFormat::BloodHound, &text)
        };
        let admins = || {
            let text = r#"{"meta": {"type": "groups", "version": 6}, "data": [
                {"ObjectIdentifier": "S-1-5-21-1-2-3-512", "Properties": {"name": "ADMINS@CORP.LOCAL"},
                 "Members": [{"ObjectIdentifier": "S-1-5-21-1-2-3-1201", "ObjectType": "User"}]}]}"#;
            read(IdentityFormat::BloodHound, text)
        };
        let doubts = |enabled: bool| {
            graph(vec![users(enabled), admins()])
                .path("ad:S-1-5-21-1-2-3-1200", "ad:S-1-5-21-1-2-3-512")
                .unwrap_or_default()
                .into_iter()
                .map(|h| h.doubts)
                .collect::<Vec<_>>()
        };
        assert_eq!(doubts(false), [vec![], vec![Doubt::Disabled], vec![]]);
        assert_eq!(doubts(true), [vec![], vec![], vec![]]);
    }

    #[test]
    fn a_file_that_cannot_be_used_says_why() {
        let fails = |format, scope: &str, bytes: &[u8]| {
            IdentityFile::read(format, scope, None, bytes, 1)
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
            fails(k8s, "prod", &big),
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
        let policy = br#"{"Statement": []}"#;
        assert_eq!(
            fails(aws, "123456789012", policy),
            IdentityFileError::NoPrincipal
        );
        assert_eq!(fails(k8s, " ", b"{}"), IdentityFileError::NoCluster);
        assert_eq!(
            fails(k8s, "prod", b"kind: ConfigMap\nmetadata: {name: x}"),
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
        let crowd = IdentityFiles(vec![read(k8s, &crowd)]);
        assert_eq!(crowd.graph(), Err(IdentityFileError::TooMany));
    }

    #[test]
    fn an_account_of_five_thousand_users_and_two_hundred_policies_is_joined() {
        for bounded in [false, true] {
            let edge = "arn:aws:iam::123456789012:policy/edge";
            let many = |n: usize, one: &dyn Fn(usize) -> Value| (0..n).map(one).collect::<Vec<_>>();
            let arn = |what: &str, i: usize| format!("arn:aws:iam::123456789012:{what}{i}");
            let all = "arn:aws:iam::aws:policy/AdministratorAccess";
            // Everyone manages their own keys, as AWS's own example has it, and is in one of 40
            // groups with five policies each; some are admins.
            let own_keys = json!({ "Statement": [{
                "Effect": "Allow", "Action": ["iam:*AccessKey*", "iam:*LoginProfile"],
                "Resource": "arn:aws:iam::*:user/${aws:username}"
            }] });
            let users = many(5_000, &|i| {
                let admin = if i < 50 {
                    json!([{ "PolicyArn": all }])
                } else {
                    json!([])
                };
                let mut user = json!({
                    "Arn": arn("user/u", i), "GroupList": [format!("g{}", i % 40)],
                    "UserPolicyList": [{ "PolicyDocument": own_keys }],
                    "AttachedManagedPolicies": admin
                });
                if bounded {
                    user["PermissionsBoundary"] = json!({ "PermissionsBoundaryArn": edge });
                }
                user
            });
            let groups = many(40, &|g| {
                let attached = many(5, &|p| json!({ "PolicyArn": arn("policy/p", g * 5 + p) }));
                json!({ "Arn": arn("group/g", g), "AttachedManagedPolicies": attached })
            });
            let policies = many(200, &|i| {
                let document = json!({ "Statement": [
                    { "Effect": "Allow", "Action": "iam:PassRole", "Resource": arn("role/app-", i) },
                    { "Effect": "Allow", "Action": "iam:CreateAccessKey",
                      "Resource": format!("arn:aws:iam::*:user/u{i}?") },
                    { "Effect": "Allow", "Action": "secretsmanager:GetSecretValue",
                      "Resource": format!("arn:aws:secretsmanager:*:*:secret:app-{i}/*") }
                ] });
                json!({
                    "Arn": arn("policy/p", i),
                    "PolicyVersionList": [{ "IsDefaultVersion": true, "Document": document }]
                })
            });
            let wide = json!({ "Statement": [{
                "Effect": "Allow", "Action": ["iam:*", "secretsmanager:*"], "Resource": "*"
            }] });
            let boundary = json!({
                "Arn": edge, "PolicyVersionList": [{ "IsDefaultVersion": true, "Document": wide }]
            });
            let policies = [policies, vec![boundary]].concat();
            let roles = many(200, &|i| json!({ "Arn": arn("role/app-", i) }));
            let account = json!({
                "UserDetailList": users, "GroupDetailList": groups,
                "RoleDetailList": roles, "Policies": policies
            });
            let all = graph(vec![read(IdentityFormat::AwsIam, &account.to_string())]);
            let way = |from: usize, to: &str| {
                all.path(&format!("aws:iam:{}", arn("user/u", from)), to)
                    .map(|hops| hops.len())
            };
            let role = |i: usize| format!("aws:iam:{}", arn("role/app-", i));
            // By its group; what another group may do only by taking over one of its users.
            assert_eq!(way(101, &role(105)), Some(3));
            assert_eq!(way(101, &role(150)), Some(5));
            // An admin gets to all of it.
            assert_eq!(way(7, &role(150)), Some(3));
        }
    }

    #[test]
    fn a_user_a_role_denies_by_name_does_not_reach_it_through_its_group() {
        let user = "arn:aws:iam::123456789012:user/ann";
        let way = |denied: &str, more: &str| {
            let text = format!(
                r#"{{"UserDetailList": [{{"Arn": "{user}", "GroupList": ["ops"]}}],
                "GroupDetailList": [{{"Arn": "arn:aws:iam::123456789012:group/ops",
                    "GroupPolicyList": [{{"PolicyDocument": {{"Statement": [
                        {{"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "{ROLE}"}}]}}}}]}}],
                "RoleDetailList": [{{"Arn": "{ROLE}", "AssumeRolePolicyDocument": {{"Statement": [
                    {{"Effect": "Allow", "Action": "sts:AssumeRole",
                      "Principal": {{"AWS": "arn:aws:iam::123456789012:root"}}}},
                    {{"Effect": "Deny", "Action": "sts:AssumeRole",
                      "Principal": {{"AWS": "arn:aws:iam::123456789012:user/{denied}"}}{more}}}]}}}}]}}"#
            );
            graph(vec![read(IdentityFormat::AwsIam, &text)])
                .path(&format!("aws:iam:{user}"), &format!("aws:iam:{ROLE}"))
        };
        assert!(way("bob", "").is_some());
        assert_eq!(way("ann", ""), None);
        assert_eq!(way("an*", ""), None);
        let maybe = way("ann", r#", "Condition": {"Bool": {"x": "y"}}"#).unwrap_or_default();
        assert!(
            maybe.iter().any(|h| h.doubts.contains(&Doubt::Condition)),
            "{maybe:?}"
        );
    }

    #[test]
    fn a_denied_user_does_not_have_the_right_of_its_group() {
        let user = "arn:aws:iam::123456789012:user/ann";
        // Alone, and with another user of the same rights.
        for twin in [false, true] {
            let way = |own: &str| {
                let one = |arn: &str| {
                    format!(
                        r#"{{"Arn": "{arn}", "GroupList": ["ops"], "UserPolicyList": [
                        {{"PolicyDocument": {{"Statement": [{own}]}}}}]}}"#
                    )
                };
                let mut users = one(user);
                if twin {
                    users = format!("{users}, {}", one("arn:aws:iam::123456789012:user/bob"));
                }
                let text = format!(
                    r#"{{"UserDetailList": [{users}],
                "GroupDetailList": [{{"Arn": "arn:aws:iam::123456789012:group/ops",
                    "GroupPolicyList": [{{"PolicyDocument": {{"Statement": [
                        {{"Effect": "Allow", "Action": "iam:PassRole", "Resource": "{ROLE}"}}]}}}}]}}]}}"#
                );
                graph(vec![read(IdentityFormat::AwsIam, &text)])
                    .path(&format!("aws:iam:{user}"), &format!("aws:iam:{ROLE}"))
            };
            let deny = r#""Effect": "Deny", "Action": "iam:PassRole", "Resource": "*""#;
            assert!(way("").is_some());
            assert_eq!(way(&format!("{{{deny}}}")), None);
            // A Deny of something else takes nothing away.
            let other = deny.replace("PassRole", "CreateAccessKey");
            assert!(way(&format!("{{{other}}}")).is_some());
            let maybe = way(&format!(
                r#"{{{deny}, "Condition": {{"Bool": {{"x": "y"}}}}}}"#
            ));
            let maybe = maybe.unwrap_or_default();
            assert!(
                maybe.iter().any(|h| h.doubts.contains(&Doubt::Condition)),
                "{maybe:?}"
            );
        }
    }

    #[test]
    fn a_right_that_needs_more_than_the_file_tells_makes_no_certain_path() {
        let certain = |meta: &str, right: &str| {
            let text = format!(
                r#"{{"meta": {{"type": "{meta}", "version": 6}}, "data": [
                {{"ObjectIdentifier": "S-1-5-21-1-2-3-1201", "Properties": {{"name": "X@CORP.LOCAL"}},
                 "Aces": [{{"PrincipalSID": "S-1-5-21-1-2-3-1200", "RightName": "{right}"}}]}}]}}"#
            );
            graph(vec![read(IdentityFormat::BloodHound, &text)])
                .path("ad:S-1-5-21-1-2-3-1200", "ad:S-1-5-21-1-2-3-1201")
                .map(|hops| path_is_certain(&hops))
        };
        for right in [
            "GenericWrite",
            "AddKeyCredentialLink",
            "WriteAccountRestrictions",
            "WriteSPN",
        ] {
            assert_eq!(certain("users", right), Some(false), "{right}");
        }
        assert_eq!(certain("users", "GenericAll"), Some(true));
        assert_eq!(certain("groups", "GenericWrite"), Some(true));
    }

    #[test]
    fn files_that_would_take_too_long_to_join_are_refused_though_they_give_few_links() {
        let many = |n: usize, one: &dyn Fn(usize) -> Value| (0..n).map(one).collect::<Vec<_>>();
        let accounts = many(
            10_000,
            &|i| json!({ "kind": "ServiceAccount", "metadata": { "name": format!("a{i}") } }),
        );
        let names = many(10_000, &|i| json!(format!("b{i}")));
        let role = json!({
            "kind": "ClusterRole", "metadata": { "name": "r" },
            "rules": [{
                "apiGroups": [""], "resources": ["serviceaccounts"],
                "verbs": ["impersonate"], "resourceNames": names
            }]
        });
        let items = [accounts, vec![role]].concat();
        let cluster = json!({ "items": items });

        let users = many(
            10_000,
            &|i| json!({ "Arn": format!("arn:aws:iam::123456789012:user/u{i}") }),
        );
        let patterns = many(3_000, &|i| json!(format!("*zq{i}")));
        let policy = json!({ "Statement": {
            "Effect": "Allow", "Action": "iam:CreateAccessKey", "Resource": patterns
        } });
        let account = json!({
            "UserDetailList": users,
            "RoleDetailList": [{ "Arn": ROLE, "RolePolicyList": [{ "PolicyDocument": policy }] }]
        });

        let domains = many(40_000, &|i| {
            json!({
                "ObjectIdentifier": format!("o{i}"),
                "Properties": { "domain": format!("D{i}"), "domainsid": format!("s{i}") }
            })
        });
        let edges = many(
            3_000,
            &|i| json!({ "source": "x", "target": format!("E{i}-S-1-5-11"), "edge": "MemberOf" }),
        );
        let forest = json!({ "data": domains, "edges": edges });

        for (format, file) in [
            (IdentityFormat::Kubernetes, cluster),
            (IdentityFormat::AwsIam, account),
            (IdentityFormat::BloodHound, forest),
        ] {
            let files = IdentityFiles(vec![read(format, &file.to_string())]);
            assert_eq!(
                files.graph().err(),
                Some(IdentityFileError::TooMany),
                "{format:?}"
            );
        }
    }
}
