//! `penta sbom export`, `penta vex export` and `penta sca scan`: the supply-chain documents a
//! workspace produces and the offline lockfile scan that fills it.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use agent::sca::scan_lockfiles;
use clap::ValueEnum;
use domain::supply::lockfile::is_lockfile;
use domain::supply::osv_db::OsvDb;
use domain::supply::sbom::{sbom_from_store, to_cyclonedx, to_spdx};
use domain::supply::vex::{build_openvex, statements_from_store};
use domain::{ConfinedRepo, WorkspaceLayout, WorkspaceStore, load_manifest};
use serde_json::Value;

use crate::doctor::validate_workspace_and_sqlite;

/// Most files read from a project folder.
const MAX_FILES: usize = 50_000;
/// A lockfile of a large monorepo runs to megabytes.
const MAX_LOCKFILE_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SbomFormat {
    /// CycloneDX 1.5 JSON.
    #[value(name = "cyclonedx")]
    CycloneDx,
    /// SPDX 2.3 JSON.
    #[value(name = "spdx-json", alias = "spdx")]
    SpdxJson,
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

fn open(workspace: &Path) -> Result<(WorkspaceLayout, String, WorkspaceStore), String> {
    validate_workspace_and_sqlite(workspace).map_err(|e| e.to_string())?;
    let layout = WorkspaceLayout::from_root(workspace);
    let manifest = load_manifest(&layout).map_err(|e| e.to_string())?;
    let store = WorkspaceStore::open(&layout.db_file).map_err(|e| e.to_string())?;
    Ok((layout, manifest.name, store))
}

fn emit(doc: &Value, out: Option<&Path>) -> Result<(), String> {
    let text = serde_json::to_string_pretty(doc).map_err(|e| e.to_string())?;
    match out {
        Some(path) => {
            crate::write_private_no_symlink(path, text.as_bytes())?;
            println!("Wrote {}", path.display());
        }
        None => println!("{text}"),
    }
    Ok(())
}

pub fn sbom_export(workspace: &Path, format: SbomFormat, out: Option<&Path>) -> Result<(), String> {
    let (_, name, store) = open(workspace)?;
    let sbom = sbom_from_store(&store, &name).map_err(|e| e.to_string())?;
    if sbom.components.is_empty() {
        return Err(
            "the workspace holds no packages: run `penta sca scan` or ingest a trivy, osv, CycloneDX or SPDX report first"
                .to_string(),
        );
    }
    let version = env!("CARGO_PKG_VERSION");
    let doc = match format {
        SbomFormat::CycloneDx => to_cyclonedx(&sbom, version, now_secs()),
        SbomFormat::SpdxJson => to_spdx(&sbom, version, now_secs()),
    };
    emit(&doc, out)
}

pub fn vex_export(workspace: &Path, author: &str, out: Option<&Path>) -> Result<(), String> {
    let (_, _, store) = open(workspace)?;
    let statements = statements_from_store(&store).map_err(|e| e.to_string())?;
    emit(&build_openvex(&statements, author, now_secs()), out)
}

pub fn sca_scan(workspace: &Path, project: &Path, osv_db: Option<&Path>) -> Result<(), String> {
    let (layout, _, store) = open(workspace)?;
    let db_path = match osv_db {
        Some(p) => p.to_path_buf(),
        None => ["osv-db", "osv-db.zip"]
            .iter()
            .map(|n| layout.root.join(n))
            .find(|p| p.exists())
            .ok_or_else(|| {
                "no advisory database: pass --osv-db <DIR|ZIP> or put an OSV dump in the workspace folder as `osv-db`"
                    .to_string()
            })?,
    };
    let db = OsvDb::load(&db_path).map_err(|e| e.to_string())?;
    let repo = ConfinedRepo::open(project).map_err(|e| e.to_string())?;
    let mut files = Vec::new();
    let mut unread: Vec<String> = Vec::new();
    for path in repo.list_files(MAX_FILES).map_err(|e| e.to_string())? {
        if !is_lockfile(&path) {
            continue;
        }
        match repo.read_file_to_string_with_limit(&path, MAX_LOCKFILE_BYTES) {
            Ok(text) => files.push((path, text)),
            Err(e) => unread.push(format!("{path}: {e}")),
        }
    }
    if files.is_empty() {
        return Err(if unread.is_empty() {
            format!("no lockfile found under {}", project.display())
        } else {
            format!("no lockfile could be read: {}", unread.join("; "))
        });
    }
    let ts = now_secs().saturating_mul(1000);
    let mut report = scan_lockfiles(&store, &files, &db, ts)?;
    report.skipped.extend(unread);
    println!(
        "{} package(s) from {} lockfile(s); {} vulnerable; {} finding(s) added, {} already known.",
        report.packages,
        report.lockfiles.len(),
        report.vulnerable_packages,
        report.ingest.findings_added,
        report.ingest.findings_deduplicated,
    );
    match report.database_age_days {
        Some(days) => println!(
            "Database: {} advisories, {days} day(s) old.",
            report.advisories_in_database
        ),
        None => println!("Database: {} advisories.", report.advisories_in_database),
    }
    if report.database_stale {
        eprintln!("warning: the advisory database is more than 30 days old; replace the dump.");
    }
    for skipped in &report.skipped {
        eprintln!("skipped: {skipped}");
    }
    Ok(())
}
