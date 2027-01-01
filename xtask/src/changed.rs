//! `cargo xtask changed`: the packages a change touches, as `-p` flags for cargo. The gate runs on
//! these alone, never on the whole workspace.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

use crate::{CargoMetadata, Package};

/// Folders outside any package, and the package whose tests read them.
const READ_BY: &[(&str, &str)] = &[("examples/plugins", "plugins"), ("registry", "plugins")];

/// Prints `-p <package>` for each package named in `args`, or changed since `PENTA_BASE`
/// (`origin/main`) when none is named. `--only a,b` keeps those of the list; other arguments
/// belong to the command the flags are for. Prints nothing when no package is left.
pub fn run(args: &[String]) -> Result<(), String> {
    let meta = crate::metadata()?;
    let (only, named) = parse(args);
    let packages = if named.is_empty() {
        let base = std::env::var("PENTA_BASE").unwrap_or_else(|_| "origin/main".to_string());
        let changed = since(&base, &meta)?;
        let list: Vec<&str> = changed.iter().map(String::as_str).collect();
        eprintln!("changed since {base}: {}", list.join(", "));
        changed
    } else {
        named
    };
    let flags: Vec<String> = packages
        .iter()
        .filter(|p| only.as_ref().is_none_or(|only| only.contains(*p)))
        .map(|p| format!("-p {p}"))
        .collect();
    println!("{}", flags.join(" "));
    Ok(())
}

/// The `--only` list and the packages named with `-p` or `--package`.
fn parse(args: &[String]) -> (Option<BTreeSet<String>>, BTreeSet<String>) {
    let mut only = None;
    let mut named = BTreeSet::new();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--only" => {
                only = args
                    .next()
                    .map(|list| list.split(',').map(str::to_string).collect());
            }
            "-p" | "--package" => named.extend(args.next().cloned()),
            _ => named.extend(arg.strip_prefix("--package=").map(str::to_string)),
        }
    }
    (only, named)
}

/// The packages changed between where the branch left `base` and the working tree.
fn since(base: &str, meta: &CargoMetadata) -> Result<BTreeSet<String>, String> {
    let root = Path::new(&meta.workspace_root);
    let fork = git(root, &["merge-base", base, "HEAD"])?;
    let fork = fork.trim();
    let mut paths = git(root, &["diff", "--name-only", "--no-renames", "-z", fork])?;
    paths.push_str(&git(
        root,
        &["ls-files", "--others", "--exclude-standard", "-z"],
    )?);
    let paths: Vec<&str> = paths.split('\0').filter(|p| !p.is_empty()).collect();
    let mut changed = owners(&paths, root, &meta.packages);
    if paths.contains(&"Cargo.lock") {
        let before = git(root, &["show", &format!("{fork}:Cargo.lock")])?;
        let after = std::fs::read_to_string(root.join("Cargo.lock"))
            .map_err(|e| format!("failed to read Cargo.lock: {e}"))?;
        changed.extend(users_of_changed_dependencies(
            &before,
            &after,
            &meta.packages,
        ));
    }
    Ok(changed)
}

fn git(root: &Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new("git")
        .args(args)
        .current_dir(root)
        .output()
        .map_err(|e| format!("failed to run git: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "`git {}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn owners(paths: &[&str], root: &Path, packages: &[Package]) -> BTreeSet<String> {
    let folders: Vec<(&Path, &str)> = packages
        .iter()
        .filter_map(|p| {
            let folder = Path::new(&p.manifest_path).parent()?;
            Some((folder.strip_prefix(root).ok()?, p.name.as_str()))
        })
        .chain(
            READ_BY
                .iter()
                .map(|(folder, name)| (Path::new(*folder), *name)),
        )
        .collect();
    paths
        .iter()
        .filter_map(|path| {
            let (_, name) = folders
                .iter()
                .find(|(folder, _)| Path::new(path).starts_with(folder))?;
            Some((*name).to_string())
        })
        .collect()
}

/// The packages that themselves name a dependency whose locked version changed. A dependency of
/// a dependency is not followed: nearly every package would be in reach.
fn users_of_changed_dependencies(
    before: &str,
    after: &str,
    packages: &[Package],
) -> BTreeSet<String> {
    let (before, after) = (locked(before), locked(after));
    packages
        .iter()
        .filter(|p| {
            p.dependencies
                .iter()
                .any(|dep| before.get(dep.name.as_str()) != after.get(dep.name.as_str()))
        })
        .map(|p| p.name.clone())
        .collect()
}

/// Name to version and source of every package of a lock file that comes from outside the
/// workspace.
fn locked(lock: &str) -> BTreeMap<&str, BTreeSet<(&str, &str)>> {
    let mut out: BTreeMap<&str, BTreeSet<(&str, &str)>> = BTreeMap::new();
    for entry in lock.split("[[package]]").skip(1) {
        let field = |key| {
            entry
                .lines()
                .find_map(|line| line.strip_prefix(key)?.strip_suffix('"'))
        };
        if let (Some(name), Some(version), Some(source)) = (
            field("name = \""),
            field("version = \""),
            field("source = \""),
        ) {
            out.entry(name).or_default().insert((version, source));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Dependency;

    fn package(name: &str, folder: &str, dependency: &str) -> Package {
        Package {
            id: name.to_string(),
            name: name.to_string(),
            manifest_path: format!("/repo/{folder}/Cargo.toml"),
            dependencies: vec![Dependency {
                name: dependency.to_string(),
                kind: None,
                features: Vec::new(),
            }],
        }
    }

    #[test]
    fn a_path_counts_for_the_package_it_lies_in_and_no_other() {
        let packages = [
            package("ui", "crates/ui", "weft"),
            package("plugins", "crates/plugins", "mlua"),
            package("penta", "apps/desktop", "weft"),
        ];
        let owners = |paths: &[&str]| owners(paths, Path::new("/repo"), &packages);
        assert_eq!(
            owners(&["crates/ui/src/lib.rs", "README.md", "crates/ui_old/a.rs"]),
            BTreeSet::from(["ui".to_string()])
        );
        assert_eq!(
            owners(&["registry/registry.json"]),
            BTreeSet::from(["plugins".to_string()])
        );
        assert!(owners(&["justfile", ".github/workflows/ci.yml"]).is_empty());
    }

    #[test]
    fn a_new_locked_version_counts_for_the_packages_that_name_it_and_a_release_for_none() {
        let lock = |ours: &str, weft: &str| {
            format!(
                "version = 4\n\n[[package]]\nname = \"ui\"\nversion = \"{ours}\"\n\n\
                 [[package]]\nname = \"weft\"\nversion = \"1.0.0\"\nsource = \"git+https://x#{weft}\"\n\n\
                 [[package]]\nname = \"mlua\"\nversion = \"0.10.0\"\nsource = \"registry+y\"\n"
            )
        };
        let packages = [
            package("ui", "crates/ui", "weft"),
            package("penta", "apps/desktop", "ui"),
            package("plugins", "crates/plugins", "mlua"),
        ];
        let users =
            |after: &str| users_of_changed_dependencies(&lock("0.1.0", "aa"), after, &packages);
        assert_eq!(
            users(&lock("0.1.0", "bb")),
            BTreeSet::from(["ui".to_string()])
        );
        assert!(users(&lock("0.2.0", "aa")).is_empty());
    }
}
