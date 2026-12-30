//! The key of the stand-ins `penta-cli mcp serve` and the built-in agent put where a secret was.

use std::path::Path;

const KEY_FILE: &str = "mask.key";

/// The key of the stand-ins of one workspace. The file it comes from is made once, readable by
/// its owner only, in Penta's home: never in the workspace, a log or an export. Without a home
/// the key lasts as long as the process.
#[must_use]
pub fn mask_key(workspace: &Path) -> [u8; 32] {
    let master = os::penta_home()
        .and_then(|home| stored_master_key(&home).ok())
        .unwrap_or_else(rand::random);
    let workspace = std::fs::canonicalize(workspace).unwrap_or_else(|_| workspace.to_path_buf());
    *blake3::keyed_hash(&master, workspace.as_os_str().as_encoded_bytes()).as_bytes()
}

fn stored_master_key(home: &Path) -> std::io::Result<[u8; 32]> {
    use std::io::Write as _;
    let path = home.join(KEY_FILE);
    if !path.exists() {
        std::fs::create_dir_all(home)?;
        let fresh = home.join(format!("{KEY_FILE}.{:016x}", rand::random::<u64>()));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        options
            .open(&fresh)?
            .write_all(&rand::random::<[u8; 32]>())?;
        // A link fails when the key is there already, so two processes that start together
        // end with one key, and neither reads half of it.
        let linked = std::fs::hard_link(&fresh, &path);
        std::fs::remove_file(&fresh)?;
        if let Err(err) = linked
            && err.kind() != std::io::ErrorKind::AlreadyExists
        {
            return Err(err);
        }
    }
    std::fs::read(&path)?
        .try_into()
        .map_err(|_| std::io::Error::other("the mask key is not 32 bytes"))
}

/// What an agent may read of `workspace`, with its stand-ins.
#[must_use]
pub fn workspace_view(workspace: &Path) -> proxy::model_view::ModelView {
    proxy::model_view::ModelView::keyed(mask_key(workspace))
}
