//! `penta intel sync | vulns` and the offline `intel cve`: the hash-verified local snapshot of
//! public vulnerability intel.

use std::path::PathBuf;

use agent::IntelClient;
use agent::knowledge::snapshot::{
    IntelSnapshot, SyncOptions, WORKSPACE_SUBDIR, build_from_feeds, read_feed_dir, sync,
};
use clap::Args;

#[derive(Debug, Args)]
pub struct Where {
    /// A workspace; its snapshot lives in `<workspace>/intel/snapshot`.
    #[arg(long)]
    workspace: Option<PathBuf>,
    /// A snapshot directory (overrides --workspace; `PENTA_INTEL_SNAPSHOT` is the fallback).
    #[arg(long)]
    dir: Option<PathBuf>,
}

impl Where {
    pub fn resolve(&self) -> Result<PathBuf, String> {
        if let Some(d) = &self.dir {
            return Ok(d.clone());
        }
        if let Some(w) = &self.workspace {
            return Ok(w.join(WORKSPACE_SUBDIR));
        }
        std::env::var_os("PENTA_INTEL_SNAPSHOT")
            .map(PathBuf::from)
            .ok_or_else(|| "give --workspace or --dir (or set PENTA_INTEL_SNAPSHOT)".to_string())
    }
}

#[derive(Debug, Args)]
pub struct SyncArgs {
    #[command(flatten)]
    at: Where,
    /// Build from feed files already downloaded into this directory (`nvd*.json`, `kev*.json`,
    /// `epss*.json`, `exploitdb*.csv`, `nuclei*.json`, `metasploit*.json`) instead of the
    /// network.
    #[arg(long)]
    from_dir: Option<PathBuf>,
    /// Stop after this many NVD pages of 2000 records.
    #[arg(long)]
    max_nvd_pages: Option<usize>,
}

#[derive(Debug, Args)]
pub struct VulnsArgs {
    #[command(flatten)]
    at: Where,
    #[arg(long)]
    product: String,
    #[arg(long)]
    version: String,
    #[arg(long)]
    vendor: Option<String>,
    #[arg(long, default_value_t = 25)]
    limit: usize,
}

fn open(at: &Where) -> Result<std::sync::Arc<IntelSnapshot>, String> {
    IntelSnapshot::cached(&at.resolve()?).map_err(|e| e.to_string())
}

pub async fn run_sync(a: &SyncArgs, client: &IntelClient) -> Result<(), String> {
    let dir = a.at.resolve()?;
    if let Some(parent) = dir.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    let labs = agent::lab_catalog::builtin();
    let now = crate::now_epoch_ms();
    let manifest = match &a.from_dir {
        Some(feeds) => {
            let raw = read_feed_dir(feeds).map_err(|e| e.to_string())?;
            if raw.is_empty() {
                return Err(format!("{} holds no feed files", feeds.display()));
            }
            build_from_feeds(&dir, &raw, &labs, now)
        }
        None => {
            sync(
                client,
                &dir,
                SyncOptions {
                    max_nvd_pages: a.max_nvd_pages,
                },
                &labs,
                now,
            )
            .await
        }
    }
    .map_err(|e| e.to_string())?;
    println!(
        "snapshot written to {} ({} CVEs, {} version ranges, {} KEV, {} EPSS, {} exploit links)",
        dir.display(),
        manifest.counts.cves,
        manifest.counts.ranges,
        manifest.counts.kev,
        manifest.counts.epss,
        manifest.counts.exploit_refs
    );
    println!("  {} {}", manifest.data.sha256, manifest.data.name);
    for s in &manifest.sources {
        println!("  {} {} ({} records)", s.sha256, s.feed, s.records);
    }
    Ok(())
}

pub fn run_vulns(a: &VulnsArgs) -> Result<(), String> {
    let snap = open(&a.at)?;
    let hits = snap
        .affected(a.vendor.as_deref(), &a.product, &a.version, a.limit)
        .map_err(|e| e.to_string())?;
    eprintln!("{}", snap.identity());
    println!(
        "{}",
        serde_json::to_string_pretty(&hits).map_err(|e| e.to_string())?
    );
    Ok(())
}

pub fn offline_cve(id: &str, at: &Where) -> Result<String, String> {
    let snap = open(at)?;
    let found = snap.cve_intel(id).map_err(|e| e.to_string())?;
    match found {
        Some(intel) => serde_json::to_string_pretty(&intel).map_err(|e| e.to_string()),
        None => Err(format!("{}: nothing for {id}", snap.identity())),
    }
}
