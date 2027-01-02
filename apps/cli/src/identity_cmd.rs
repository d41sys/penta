//! `penta-cli workflow identity-path`: reads Kubernetes RBAC, AWS IAM and BloodHound files into
//! one graph and finds the shortest way from one identity to another, as the desktop's Attack
//! graph does.

use std::path::{Path, PathBuf};

use clap::Args;
use domain::AssetNode;
use workflow::{
    IdentityFile, IdentityFiles, IdentityFormat, IdentityGraph, MAX_IDENTITY_BYTES, path_is_certain,
};

#[derive(Debug, Args)]
#[command(group(clap::ArgGroup::new("files").required(true).multiple(true).args(["k8s", "aws", "bloodhound"])))]
pub struct IdentityPathArgs {
    /// A cluster's name, and its roles, bindings and service accounts as YAML or JSON
    /// (repeatable).
    #[arg(long, value_name = "CLUSTER=FILE")]
    pub k8s: Vec<String>,
    /// What `aws iam get-account-authorization-details` or `get-role` printed, or one IAM policy
    /// after the ARN of the identity it is attached to (repeatable).
    #[arg(long, value_name = "[ARN=]FILE")]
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

fn read(format: IdentityFormat, scope: &str, path: &Path) -> Result<IdentityFile, String> {
    let full = std::path::absolute(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let bytes = policy::read_picked_file(&full, MAX_IDENTITY_BYTES).map_err(|e| e.to_string())?;
    IdentityFile::read(format, scope, Some(&full.display().to_string()), &bytes, 0)
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// The node whose id is `asked`, or else the only one with that name.
fn find<'a>(nodes: &[&'a AssetNode], asked: &str) -> Result<&'a AssetNode, String> {
    if let Some(node) = nodes.iter().copied().find(|n| n.id == asked) {
        return Ok(node);
    }
    let mut named = nodes
        .iter()
        .copied()
        .filter(|n| n.label.eq_ignore_ascii_case(asked));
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
    let mut files = IdentityFiles::default();
    for pair in &args.k8s {
        let (cluster, path) = pair
            .split_once('=')
            .ok_or_else(|| format!("--k8s takes CLUSTER=FILE, not '{pair}'"))?;
        files.put(read(IdentityFormat::Kubernetes, cluster, Path::new(path))?);
    }
    for pair in &args.aws {
        // A file that says itself who has what needs no principal.
        let (principal, path) = pair
            .rsplit_once('=')
            .filter(|(who, _)| who.starts_with("arn:"))
            .unwrap_or(("", pair));
        files.put(read(IdentityFormat::AwsIam, principal, Path::new(path))?);
    }
    for path in &args.bloodhound {
        files.put(read(IdentityFormat::BloodHound, "", path)?);
    }
    let graph = files.graph().map_err(|e| e.to_string())?;
    if graph.missing.roles > 0 {
        eprintln!(
            "warning: bindings name {} role(s) no file holds, so paths through them are not seen",
            graph.missing.roles
        );
    }
    if graph.missing.policies > 0 {
        eprintln!(
            "warning: {} AWS policies are named but in no file, so what they allow or deny is not seen",
            graph.missing.policies
        );
    }
    if graph.missing.groups > 0 {
        eprintln!(
            "warning: users are in {} AWS groups no file holds, so what those groups may do is not seen",
            graph.missing.groups
        );
    }
    let nodes: Vec<&AssetNode> = graph.nodes().collect();
    match (&args.from, &args.to) {
        (Some(from), Some(to)) => path_between(&graph, &nodes, from, to, args.json),
        _ => list(&graph, &nodes, args.json),
    }
}

fn list(graph: &IdentityGraph, nodes: &[&AssetNode], json: bool) -> Result<(), String> {
    if json {
        let rows: Vec<_> = nodes
            .iter()
            .map(|n| serde_json::json!({ "id": n.id, "label": n.label }))
            .collect();
        return print_json(&serde_json::json!({
            "identities": rows,
            "missing": graph.missing
        }));
    }
    for n in nodes {
        println!("{}  {}", n.id, n.label);
    }
    Ok(())
}

fn path_between(
    graph: &IdentityGraph,
    nodes: &[&AssetNode],
    from: &str,
    to: &str,
    json: bool,
) -> Result<(), String> {
    let (from, to) = (find(nodes, from)?, find(nodes, to)?);
    let found = graph.path(&from.id, &to.id);
    if json {
        let certain = found.as_deref().is_some_and(path_is_certain);
        return print_json(&serde_json::json!({
            "path": found,
            "certain": certain,
            "missing": graph.missing
        }));
    }
    let Some(hops) = found else {
        println!(
            "No path from {} to {} by the rights Penta follows; other rights may still lead there.",
            from.label, to.label
        );
        return Ok(());
    };
    if !path_is_certain(&hops) {
        println!("Possible path: some steps depend on what the files do not say.");
    }
    for (i, hop) in hops.iter().enumerate() {
        match &hop.relation {
            Some(relation) => println!("{}. {}  ({relation})", i + 1, hop.label),
            None => println!("{}. {}", i + 1, hop.label),
        }
        for doubt in &hop.doubts {
            println!("   {doubt}");
        }
    }
    Ok(())
}

fn print_json(value: &serde_json::Value) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    println!("{text}");
    Ok(())
}
