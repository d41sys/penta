//! What export writes, restore takes back, however large the workspace is.

use std::fs;

use domain::{export_workspace_archive, restore_workspace_archive};

#[test]
fn a_workspace_over_every_former_limit_restores() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let workspace = dir.path().join("workspace");
    fs::create_dir_all(workspace.join("blobs/aa"))?;
    fs::create_dir_all(workspace.join("blobs/bb"))?;
    // More entries than the 10,000 once allowed.
    for n in 0..10_001 {
        fs::write(workspace.join(format!("blobs/aa/{n}")), b"x")?;
    }
    // Each over the 64 MiB a file could hold, together over the 256 MiB an archive could hold.
    let big: u64 = 65 * 1024 * 1024;
    for n in 0..4 {
        fs::File::create(workspace.join(format!("blobs/bb/{n}")))?.set_len(big)?;
    }

    let archive = dir.path().join("workspace.tar.gz");
    let exported = export_workspace_archive(&workspace, &archive, 1)?;
    let restored_dir = dir.path().join("restored");
    let restored = restore_workspace_archive(&archive, &restored_dir)?;

    assert_eq!(restored.file_count, exported.file_count);
    assert_eq!(restored.file_count, 10_005);
    assert_eq!(fs::read(restored_dir.join("blobs/aa/10000"))?, b"x");
    assert_eq!(fs::metadata(restored_dir.join("blobs/bb/3"))?.len(), big);
    Ok(())
}
