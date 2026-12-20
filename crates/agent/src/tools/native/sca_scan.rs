//! `sca_scan`: the packages the source folder's lockfiles pin, matched against an offline
//! advisory database, or the package assets the workspace already holds (an imported SBOM).

use std::path::{Path, PathBuf};

use domain::ConfinedRepo;
use domain::supply::lockfile::is_lockfile;
use domain::supply::osv_db::OsvDb;
use plugins::{ToolCx, ToolDescriptor, ToolEffect, ToolError, ToolFuture, ToolOrigin, ToolOutput};
use policy::{ActionRisk, EffectClass};
use serde_json::{Value, json};

use super::{NativeEngine, bool_arg, clip, failed, invalid, opt_str_arg};
use crate::ingest::now_ms;
use crate::sca::{scan_lockfiles, scan_store_packages};

const MAX_FILES: usize = 20_000;
/// A lockfile of a large monorepo runs to megabytes.
const MAX_LOCKFILE_BYTES: u64 = 32 * 1024 * 1024;
const FINDINGS_LISTED: usize = 25;
/// Where the database is looked for when `osv_db` is not given.
const DEFAULT_DB_NAMES: [&str; 2] = ["osv-db", "osv-db.zip"];

pub(super) struct ScaScan;

/// The database path: `given` or a default name, inside the workspace folder.
fn database_path(workspace: &Path, given: Option<&str>) -> Result<PathBuf, ToolError> {
    let root = workspace.canonicalize().map_err(failed)?;
    let candidates: Vec<PathBuf> = match given {
        Some(rel) => {
            let rel = Path::new(rel);
            if rel.is_absolute() {
                return Err(invalid("'osv_db' is a path inside the workspace folder"));
            }
            vec![root.join(rel)]
        }
        None => DEFAULT_DB_NAMES.iter().map(|n| root.join(n)).collect(),
    };
    for candidate in &candidates {
        let Ok(real) = candidate.canonicalize() else {
            continue;
        };
        if !real.starts_with(&root) {
            return Err(invalid("'osv_db' leaves the workspace folder"));
        }
        // The workspace root holds the store and the captures; it is never an advisory dump.
        if real == root {
            return Err(invalid(
                "'osv_db' names the workspace folder itself; name the dump inside it",
            ));
        }
        return Ok(real);
    }
    Err(ToolError::Failed(
        "no advisory database: put an OSV dump (a folder or a .zip of advisory .json files) in the \
         workspace folder as `osv-db`, or name it with `osv_db`"
            .into(),
    ))
}

impl NativeEngine for ScaScan {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            name: "sca_scan".to_string(),
            description: "Find vulnerable dependencies without a network. Reads the lockfiles in the source folder \
                          (Cargo.lock, package-lock.json, yarn.lock, pnpm-lock.yaml, poetry.lock, requirements.txt, go.sum, \
                          Gemfile.lock, composer.lock, pom.xml) and matches each pinned package against an offline OSV \
                          dump in the workspace folder (`osv-db` folder or .zip, or `osv_db`). With `from_store` it matches \
                          the package assets already in the workspace (an imported SBOM) instead. Findings carry the package \
                          URL, every advisory id and the fixed version."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "osv_db": { "type": "string", "description": "Path of the OSV dump inside the workspace folder." },
                    "path": { "type": "string", "description": "Only lockfiles under this folder of the source folder." },
                    "from_store": { "type": "boolean", "description": "Match the package assets in the workspace." }
                },
                "additionalProperties": false
            }),
            effect: ToolEffect {
                risk: ActionRisk::Passive,
                class: EffectClass::Read,
                reaches_target: false,
                writes_workspace: true,
            },
            origin: ToolOrigin::Native,
            tags: plugins::tags(["code", "cloud"]),
            targets: Vec::new(),
        }
    }

    fn run<'a>(&'a self, args: &'a Value, cx: &'a ToolCx<'a>) -> ToolFuture<'a> {
        Box::pin(async move {
            let workspace = cx
                .workspace
                .ok_or_else(|| ToolError::Failed("no workspace folder is open".into()))?;
            let db_path = database_path(workspace, opt_str_arg(args, "osv_db")?)?;
            let db = tokio::task::spawn_blocking(move || OsvDb::load(&db_path))
                .await
                .map_err(failed)?
                .map_err(failed)?;
            let ts = now_ms();
            let report = if bool_arg(args, "from_store") {
                scan_store_packages(cx.store, &db, ts).map_err(ToolError::Failed)?
            } else {
                let root = cx.repo_root.ok_or_else(|| {
                    ToolError::Failed("no source folder is set for this workspace".into())
                })?;
                let repo = ConfinedRepo::open(root).map_err(failed)?;
                let prefix = opt_str_arg(args, "path")?
                    .map(|p| format!("{}/", p.trim_matches('/')))
                    .filter(|p| p != "/");
                let mut files = Vec::new();
                let mut unread: Vec<String> = Vec::new();
                for path in repo.list_files(MAX_FILES).map_err(failed)? {
                    if cx.is_cancelled() {
                        break;
                    }
                    if !is_lockfile(&path) || prefix.as_ref().is_some_and(|p| !path.starts_with(p))
                    {
                        continue;
                    }
                    match repo.read_file_to_string_with_limit(&path, MAX_LOCKFILE_BYTES) {
                        Ok(text) => files.push((path, text)),
                        Err(e) => unread.push(format!("{path}: {e}")),
                    }
                }
                if files.is_empty() {
                    return Err(ToolError::Failed(if unread.is_empty() {
                        "no lockfile found in the source folder".to_string()
                    } else {
                        format!("no lockfile could be read: {}", unread.join("; "))
                    }));
                }
                let mut report =
                    scan_lockfiles(cx.store, &files, &db, ts).map_err(ToolError::Failed)?;
                report.skipped.extend(unread);
                report
            };

            let mut text = format!(
                "sca_scan: {} package(s) from {} lockfile(s); {} vulnerable; {} finding(s) added, {} already known. \
                 Database: {} advisories{}.",
                report.packages,
                report.lockfiles.len(),
                report.vulnerable_packages,
                report.ingest.findings_added,
                report.ingest.findings_deduplicated,
                report.advisories_in_database,
                match report.database_age_days {
                    Some(d) => format!(", {d} day(s) old"),
                    None => String::new(),
                },
            );
            if report.database_files_skipped > 0 {
                text.push_str(&format!(
                    " {} database file(s) could not be read and were left out.",
                    report.database_files_skipped
                ));
            }
            if report.database_stale {
                text.push_str(
                    " WARNING: the database is more than 30 days old; advisories published since are missing. Replace the dump.",
                );
            }
            for s in &report.skipped {
                text.push_str(&format!("\nskipped: {s}"));
            }
            if report.findings_over_cap > 0 {
                text.push_str(&format!(
                    "\n{} further advisory match(es) were not stored.",
                    report.findings_over_cap
                ));
            }
            let mut findings = cx.store.list_findings().map_err(failed)?;
            findings.retain(|f| f.id.starts_with("sca-") && f.status == "candidate");
            findings.sort_by_key(|f| std::cmp::Reverse(severity_rank(&f.severity)));
            for f in findings.iter().take(FINDINGS_LISTED) {
                text.push_str(&format!("\n- [{}] {}", f.severity, f.title));
            }
            Ok(ToolOutput::text(clip(text)))
        })
    }
}

fn severity_rank(s: &str) -> u8 {
    match s {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}
