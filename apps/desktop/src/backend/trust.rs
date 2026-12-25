//! What a person allowed on this machine, as the desktop uses it: taking the workspaces used
//! before this was recorded as theirs, and whether an agent asks before it deletes.

use std::path::Path;

use agent::ToolDecision;
use domain::WorkspaceStore;

use super::workspace_catalog::{WorkspaceCatalog, desktop_config_path};

/// `"true"` once the person turned "Ask before an agent deletes data" off. A workspace from
/// elsewhere cannot set it: the entry reads as absent unless it was written on this machine.
pub(crate) const UNASKED_KV: &str = "agent_deletes_unasked";

pub(crate) fn asks_before_deleting(store: &WorkspaceStore) -> bool {
    store.get_kv(UNASKED_KV).ok().flatten().as_deref() != Some("true")
}

/// The person's yes to `call` as the agent loop reads it: only it lets a deletion through.
pub(crate) fn yes(deletes: bool) -> ToolDecision {
    if deletes {
        ToolDecision::AllowDestroy
    } else {
        ToolDecision::Allow
    }
}

/// Once, on the first run that records what is allowed: take what the workspaces in this
/// person's list already allow as allowed by them. Runs before the workspace being opened
/// joins the list.
pub(crate) fn adopt_used_workspaces() {
    if let Some(path) = desktop_config_path() {
        adopt_once(&path);
    }
}

/// Beside the workspace list, not in it or in the record: an older build rewrites the list,
/// and losing the record must not take anything opened since.
const ADOPTED: &str = "permissions-adopted";

fn adopt_once(path: &Path) {
    // Marked first: a failure below leaves things off, never a second adoption later. A list
    // that cannot be read now is left off too.
    let marker = path.with_file_name(ADOPTED);
    let marked = path
        .parent()
        .map_or(Ok(()), std::fs::create_dir_all)
        .and_then(|()| std::fs::File::create_new(&marker));
    match marked {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => return,
        Err(err) => {
            eprintln!("could not write {}: {err}", marker.display());
            return;
        }
    }
    let catalog = match WorkspaceCatalog::read(path) {
        Ok(catalog) => catalog,
        // No list yet: nothing was used before.
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
        Err(err) => {
            eprintln!("could not read Penta desktop config: {err}");
            return;
        }
    };
    let databases: Vec<_> = std::iter::once(&catalog.current)
        .chain(catalog.recent.iter().map(|r| &r.path))
        .filter(|folder| folder.is_absolute())
        .flat_map(|folder| {
            [folder.clone(), folder.join(".penta").join("workspace")]
                .into_iter()
                .flat_map(|data| [data.join("workspace.db"), data.join("workspace.sqlite")])
        })
        .collect();
    if let Err(err) = domain::adopt_used_workspaces(&databases) {
        eprintln!("{err}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A workspace holding an allow rule that was not given on this machine.
    fn from_elsewhere(root: &Path, name: &str) -> std::io::Result<std::path::PathBuf> {
        let other = std::io::Error::other::<domain::StoreError>;
        let author = root.join(format!("{name}-author"));
        let folder = root.join(name);
        for dir in [&author, &folder] {
            std::fs::create_dir_all(dir)?;
        }
        let store = WorkspaceStore::open(author.join("workspace.db")).map_err(other)?;
        store
            .upsert_approval_rule(&domain::ApprovalRuleRecord {
                id: "r".to_string(),
                name: "r".to_string(),
                enabled: true,
                match_kind: "string".to_string(),
                pattern: "api.test".to_string(),
                action: "allow".to_string(),
                created_at_ms: 1,
            })
            .map_err(other)?;
        drop(store);
        // What is allowed is recorded by path, so the copy starts with nothing.
        std::fs::copy(author.join("workspace.db"), folder.join("workspace.db"))?;
        Ok(folder)
    }

    fn off(folder: &Path) -> bool {
        WorkspaceStore::open(folder.join("workspace.db"))
            .and_then(|store| store.inactive_grants())
            .is_ok_and(|grants| !grants.is_empty())
    }

    #[test]
    fn workspaces_are_taken_as_the_persons_only_on_the_first_run() -> std::io::Result<()> {
        let root = std::env::temp_dir().join(format!("penta-adopt-once-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (used, later) = (
            from_elsewhere(&root, "used")?,
            from_elsewhere(&root, "later")?,
        );
        let list = root.join("desktop.json");
        let mut catalog = WorkspaceCatalog::default();
        catalog.select(&used, "used", 1);
        catalog.save(&list)?;
        adopt_once(&list);
        assert!(!off(&used), "used before the upgrade");

        let mut catalog = WorkspaceCatalog::load(&list);
        catalog.select(&later, "later", 2);
        catalog.save(&list)?;
        adopt_once(&list);
        assert!(off(&later), "opened after the upgrade");

        // With no list yet there is still a first run, and it is over.
        let empty = root.join("fresh").join("desktop.json");
        adopt_once(&empty);
        let mut catalog = WorkspaceCatalog::load(&empty);
        catalog.select(&later, "later", 3);
        catalog.save(&empty)?;
        adopt_once(&empty);
        assert!(off(&later));
        std::fs::remove_dir_all(root)
    }
}
