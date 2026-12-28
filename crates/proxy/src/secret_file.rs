//! The secrets a workspace keeps beside its database: files only their owner may read, under
//! names that keep them out of exports and sharing.

use domain::WorkspaceStore;
use policy::{FsConfinementError, WorkspaceRoot};

pub(crate) fn secret_root(store: &WorkspaceStore) -> Result<Option<WorkspaceRoot>, String> {
    store
        .folder()
        .map(WorkspaceRoot::open)
        .transpose()
        .map_err(|e| format!("cannot open the workspace folder: {e}"))
}

pub(crate) fn write_secret(root: &WorkspaceRoot, name: &str, data: &[u8]) -> Result<(), String> {
    root.write_private_atomic(name, data)
        .map_err(|e| format!("cannot write {name}: {e}"))
}

pub(crate) fn remove_secret(root: &WorkspaceRoot, name: &str) -> Result<(), String> {
    match root.remove_file(name) {
        Ok(()) => Ok(()),
        Err(FsConfinementError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("cannot remove {name}: {e}")),
    }
}
