//! `penta-cli workflow identity-path`: reads Kubernetes RBAC, AWS IAM and BloodHound files into
//! one graph and finds the shortest way from one identity to another, as the desktop's Attack
//! graph does.

use std::path::{Path, PathBuf};

use clap::Args;
use domain::{AssetGraph, AssetNode, WorkspaceStore};
use workflow::{IdentityFormat, MAX_IDENTITY_BYTES, identity_path, read_identity_file};

#[derive(Debug, Args)]
#[command(group(clap::ArgGroup::new("files").required(true).multiple(true).args(["k8s", "aws", "bloodhound"])))]
pub struct IdentityPathArgs {
    /// Kubernetes roles, bindings and service accounts, as YAML or JSON (repeatable).
    #[arg(long, value_name = "FILE")]
    pub k8s: Vec<PathBuf>,
    /// An AWS IAM policy and the identity it is attached to (repeatable).
    #[arg(long, value_name = "PRINCIPAL=FILE")]
    pub aws: Vec<String>,
    /// `BloodHound` or `SharpHound` JSON (repeatable).
    #[arg(long, value_name = "FILE")]
    pub bloodhound: Vec<PathBuf>,
    /// Where the path starts, by id or name; without --from and --to the identities are listed.
    #[arg(long, requires = "to")]
    pub from: Option<String>,
    /// Where the path should end, by id or name.
    #[arg(long, requires = "from")]
    pub to: Option<String>,
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

/// Merges `path` into `store`; what the file leaves unknown is said on stderr.
fn add(
    store: &WorkspaceStore,
    format: IdentityFormat,
    principal: &str,
    path: &Path,
) -> Result<(), String> {
    let full = std::path::absolute(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let bytes = policy::read_picked_file(&full, MAX_IDENTITY_BYTES).map_err(|e| e.to_string())?;
    let file = read_identity_file(format, principal, &bytes)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if file.missing_roles > 0 {
        eprintln!(
            "warning: {}: bindings name {} role(s) the file does not hold, so paths through them are not seen",
            path.display(),
            file.missing_roles
        );
    }
    store
        .merge_asset_graph(&file.graph, 0)
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// The node whose id is `asked`, or else the only one with that name.
fn find<'a>(nodes: &'a [AssetNode], asked: &str) -> Result<&'a AssetNode, String> {
    if let Some(node) = nodes.iter().find(|n| n.id == asked) {
        return Ok(node);
    }
    let mut named = nodes.iter().filter(|n| n.label.eq_ignore_ascii_case(asked));
    match (named.next(), named.next()) {
        (Some(node), None) => Ok(node),
        (Some(a), Some(b)) => Err(format!(
            "more than one identity is named '{asked}'; give its id, such as {} or {}",
            a.id, b.id
        )),
        (None, _) => Err(format!(
            "the files name no identity '{asked}'; leave out --from and --to to list them"
        )),
    }
}

pub fn run(args: &IdentityPathArgs) -> Result<(), String> {
    let store = WorkspaceStore::open_in_memory().map_err(|e| e.to_string())?;
    for path in &args.k8s {
        add(&store, IdentityFormat::Kubernetes, "", path)?;
    }
    for pair in &args.aws {
        let (principal, path) = pair
            .rsplit_once('=')
            .ok_or_else(|| format!("--aws takes PRINCIPAL=FILE, not '{pair}'"))?;
        add(&store, IdentityFormat::AwsIam, principal, Path::new(path))?;
    }
    for path in &args.bloodhound {
        add(&store, IdentityFormat::BloodHound, "", path)?;
    }
    let graph = store.load_asset_graph().map_err(|e| e.to_string())?;
    let nodes = graph.export_snapshot().nodes;
    match (&args.from, &args.to) {
        (Some(from), Some(to)) => path_between(&graph, &nodes, from, to, args.json),
        _ => list(&nodes, args.json),
    }
}

fn list(nodes: &[AssetNode], json: bool) -> Result<(), String> {
    if json {
        let rows: Vec<_> = nodes
            .iter()
            .map(|n| serde_json::json!({ "id": n.id, "label": n.label }))
            .collect();
        return print_json(&serde_json::json!({ "identities": rows }));
    }
    for n in nodes {
        println!("{}  {}", n.id, n.label);
    }
    Ok(())
}

fn path_between(
    graph: &AssetGraph,
    nodes: &[AssetNode],
    from: &str,
    to: &str,
    json: bool,
) -> Result<(), String> {
    let (from, to) = (find(nodes, from)?, find(nodes, to)?);
    let found = identity_path(graph, &from.id, &to.id);
    if json {
        return print_json(&serde_json::json!({ "path": found }));
    }
    let Some(hops) = found else {
        println!("No path leads from {} to {}.", from.label, to.label);
        return Ok(());
    };
    for (i, hop) in hops.iter().enumerate() {
        match &hop.relation {
            Some(relation) => println!("{}. {}  ({relation})", i + 1, hop.label),
            None => println!("{}. {}", i + 1, hop.label),
        }
    }
    Ok(())
}

fn print_json(value: &serde_json::Value) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    println!("{text}");
    Ok(())
}
