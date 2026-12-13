//! CLI command handler for synthesizing OpenAPI 3.1.0 specifications and safe
//! read-only replay action catalogs from captured workspace HTTP traffic.

use std::fs;
use std::io::{self, Write};
use std::path::Path;

use penta_core::{BlobStore, WorkspaceLayout, WorkspaceStore};
use penta_proxy::traffic_schema::synthesize_from_workspace_store;
use serde_json::json;

/// Export a zero-leak OpenAPI 3.1.0 specification and strictly read-only action catalog
/// synthesized from captured traffic in `workspace_dir`.
///
/// - When `out_path` is `Some(path)`, writes the canonical OpenAPI 3.1.0 JSON to `path`
///   refusing symlink/directory targets and enforcing `0o600` permissions on Unix.
/// - When `json_envelope` is `true`, prints a unified `{ "ok": true, "data": ... }` JSON
///   envelope to stdout.
pub fn run_export_openapi(
    workspace_dir: &Path,
    out_path: Option<&Path>,
    limit: usize,
    json_envelope: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    match run_export_openapi_inner(workspace_dir, out_path, limit, json_envelope) {
        Ok(()) => Ok(()),
        Err(err) => {
            if json_envelope {
                let envelope = json!({
                    "ok": false,
                    "error": {
                        "code": "export_openapi_failed",
                        "message": err.to_string(),
                        "hint": "verify the workspace directory contains a readable workspace.sqlite and any --out path is a writable regular file",
                    }
                });
                if let Ok(text) = serde_json::to_string_pretty(&envelope) {
                    println!("{text}");
                }
            }
            Err(err)
        }
    }
}

fn run_export_openapi_inner(
    workspace_dir: &Path,
    out_path: Option<&Path>,
    limit: usize,
    json_envelope: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let layout = WorkspaceLayout::from_root(workspace_dir);
    validate_workspace_db_path(&layout.db_file)?;

    let store = WorkspaceStore::open(&layout.db_file)?;
    let blobs = open_blobs_if_present(&layout.blobs_dir)?;

    let bundle = synthesize_from_workspace_store(&store, blobs.as_ref(), limit)?;

    if let Some(target_path) = out_path {
        write_private_no_symlink(target_path, bundle.openapi_json.as_bytes())?;
        if json_envelope {
            let envelope = json!({
                "ok": true,
                "data": {
                    "out_path": target_path.display().to_string(),
                    "digest_blake3": bundle.digest_blake3,
                    "stats": bundle.stats,
                    "read_only_catalog": bundle.read_only_catalog,
                }
            });
            println!("{}", serde_json::to_string_pretty(&envelope)?);
        } else {
            println!(
                "Exported OpenAPI 3.1.0 specification to {} ({} path template(s), {} read-only action(s), blake3:{})",
                target_path.display(),
                bundle.stats.path_templates_synthesized,
                bundle.stats.read_only_actions_emitted,
                bundle.digest_blake3,
            );
        }
    } else if json_envelope {
        let envelope = json!({
            "ok": true,
            "data": {
                "openapi": bundle.openapi,
                "read_only_catalog": bundle.read_only_catalog,
                "stats": bundle.stats,
                "digest_blake3": bundle.digest_blake3,
            }
        });
        println!("{}", serde_json::to_string_pretty(&envelope)?);
    } else {
        println!("{}", bundle.openapi_json);
    }

    Ok(())
}

fn validate_workspace_db_path(db_file: &Path) -> Result<(), io::Error> {
    let meta = fs::symlink_metadata(db_file).map_err(|err| {
        io::Error::new(
            err.kind(),
            format!(
                "workspace database '{}' is not accessible: {err}",
                db_file.display()
            ),
        )
    })?;
    if meta.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing to open symlinked workspace database '{}'",
                db_file.display()
            ),
        ));
    }
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "workspace database '{}' is not a regular file",
                db_file.display()
            ),
        ));
    }
    Ok(())
}

fn open_blobs_if_present(
    blobs_dir: &Path,
) -> Result<Option<BlobStore>, Box<dyn std::error::Error>> {
    match fs::symlink_metadata(blobs_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "refusing to open symlinked blobs directory '{}'",
                        blobs_dir.display()
                    ),
                )
                .into());
            }
            if meta.file_type().is_dir() {
                Ok(Some(BlobStore::open(blobs_dir)?))
            } else {
                Ok(None)
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err.into()),
    }
}

#[cfg(unix)]
const fn unix_o_nofollow_flag() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    {
        0x0100
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        )
    ))]
    {
        0x8000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        ))
    ))]
    {
        0x20000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "linux",
        target_os = "android"
    )))]
    {
        0
    }
}

fn write_private_no_symlink(path: &Path, bytes: &[u8]) -> Result<(), io::Error> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "refusing to write to symlink output path '{}'",
                        path.display()
                    ),
                ));
            }
            if meta.is_dir() || !meta.file_type().is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "refusing to write to directory or special file output path '{}'",
                        path.display()
                    ),
                ));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        let nofollow = unix_o_nofollow_flag();
        if nofollow != 0 {
            opts.custom_flags(nofollow);
        }
    }

    let mut file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(bytes)?;
    file.flush()?;
    Ok(())
}
