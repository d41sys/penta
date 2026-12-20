//! `penta lab catalog | verify | import`: the CVE lab catalogue. `catalog` lists it, `verify`
//! boots an entry's image, runs its probe and takes it down again, `import` turns a compose
//! index checkout or archive into catalogue entries.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use agent::lab_catalog::{CatalogEntry, builtin, for_cve, verify_entry};
use agent::lab_import::{Overlay, import, read_archive, read_checkout};
use clap::Args;
use plugins::DockerClient;

#[derive(Debug, Args)]
pub struct CatalogArgs {
    /// Extra entries: a JSON list in the catalogue format.
    #[arg(long)]
    catalog: Option<PathBuf>,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
pub struct VerifyArgs {
    /// CVE ids to verify. Give none with --all.
    cves: Vec<String>,
    /// Verify every entry.
    #[arg(long)]
    all: bool,
    #[arg(long)]
    catalog: Option<PathBuf>,
    /// Seconds an entry may take to boot and answer.
    #[arg(long, default_value_t = 240)]
    timeout_s: u64,
    /// Write the result back into this catalogue file: `verified_on` is set to --date for
    /// entries that passed and cleared for entries that did not.
    #[arg(long, requires = "date")]
    update: Option<PathBuf>,
    #[arg(long)]
    date: Option<String>,
}

#[derive(Debug, Args)]
pub struct ImportArgs {
    /// A checkout directory, or a .tar / .tar.gz / .tgz archive, of the compose index.
    path: PathBuf,
    /// JSON object `image:tag -> sha256:...`. Every image that is not already pinned needs an
    /// entry here.
    #[arg(long)]
    digests: Option<PathBuf>,
    /// JSON object `folder -> overlay` with names, version, category, probe and more.
    #[arg(long)]
    overlay: Option<PathBuf>,
    /// With an overlay, also import folders the overlay does not mention.
    #[arg(long)]
    all: bool,
    /// Write the entries here (stdout when omitted).
    #[arg(long)]
    out: Option<PathBuf>,
}

fn read_entries(path: &Path) -> Result<Vec<CatalogEntry>, String> {
    serde_json::from_str(&read_text(path)?).map_err(|e| format!("{}: {e}", path.display()))
}

fn read_text(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// The entries in `extra` followed by the shipped ones, so a user entry wins.
pub fn catalog_with(extra: Option<&Path>) -> Result<Vec<CatalogEntry>, String> {
    let mut all = match extra {
        Some(path) => read_entries(path)?,
        None => Vec::new(),
    };
    all.extend(builtin());
    Ok(all)
}

pub fn catalog(a: &CatalogArgs) -> Result<(), String> {
    let entries = catalog_with(a.catalog.as_deref())?;
    if a.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&entries).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    for e in &entries {
        println!(
            "{:<12} {:<26} {:<9} {:<22} {}",
            e.category.as_str(),
            e.cves.join(","),
            e.version,
            e.names.first().map_or("", String::as_str),
            e.verified_on
                .as_deref()
                .map_or("unverified".to_string(), |d| format!("verified {d}")),
        );
    }
    let verified = entries.iter().filter(|e| e.verified_on.is_some()).count();
    println!("{} entries, {verified} verified", entries.len());
    Ok(())
}

pub async fn verify(a: VerifyArgs) -> Result<(), String> {
    let mut entries = catalog_with(a.catalog.as_deref())?;
    let wanted: Vec<usize> = if a.all {
        (0..entries.len()).collect()
    } else if a.cves.is_empty() {
        return Err("give CVE ids or --all".to_string());
    } else {
        let mut idx = Vec::new();
        for cve in &a.cves {
            let hit = for_cve(cve, &entries)
                .and_then(|e| entries.iter().position(|x| std::ptr::eq(x, e)))
                .ok_or_else(|| format!("no catalogue entry for {cve}"))?;
            idx.push(hit);
        }
        idx
    };
    let client = DockerClient::prepare().await.map_err(|e| e.to_string())?;
    let run_dir = std::env::temp_dir().join(format!("penta-lab-verify-{}", std::process::id()));
    let mut failed = 0usize;
    let mut passed = Vec::new();
    for i in wanted {
        let entry = &entries[i];
        let label = entry.cves.join(",");
        let result = verify_entry(
            &client,
            entry,
            &run_dir,
            &format!("verify-{i}"),
            a.timeout_s,
        )
        .await;
        match result {
            Ok(v) if v.confirmed => {
                println!("PASS {label} {} {}", entry.image, v.observed);
                passed.push(i);
            }
            Ok(v) => {
                failed += 1;
                println!("FAIL {label} {}: saw {}", entry.image, v.observed);
            }
            Err(e) => {
                failed += 1;
                println!("FAIL {label} {}: {e}", entry.image);
            }
        }
    }
    let _ = std::fs::remove_dir_all(&run_dir);
    if let (Some(path), Some(date)) = (&a.update, &a.date) {
        let mut file = read_entries(path)?;
        let ran: Vec<(&CatalogEntry, bool)> = entries
            .iter()
            .enumerate()
            .filter(|(i, _)| a.all || a.cves.iter().any(|c| entries[*i].cves.contains(c)))
            .map(|(i, e)| (e, passed.contains(&i)))
            .collect();
        for e in &mut file {
            if let Some((_, ok)) = ran
                .iter()
                .find(|(r, _)| r.cves == e.cves && r.image == e.image)
            {
                e.verified_on = ok.then(|| date.clone());
            }
        }
        std::fs::write(
            path,
            serde_json::to_string_pretty(&file).map_err(|e| e.to_string())? + "\n",
        )
        .map_err(|e| e.to_string())?;
    }
    entries.clear();
    if failed > 0 {
        return Err(format!(
            "{failed} entr{} did not verify",
            if failed == 1 { "y" } else { "ies" }
        ));
    }
    Ok(())
}

pub fn import_index(a: &ImportArgs) -> Result<(), String> {
    let files = if a.path.is_dir() {
        read_checkout(&a.path)
    } else {
        read_archive(&a.path)
    }
    .map_err(|e| e.to_string())?;
    let digests: BTreeMap<String, String> = match &a.digests {
        Some(p) => {
            serde_json::from_str(&read_text(p)?).map_err(|e| format!("{}: {e}", p.display()))?
        }
        None => BTreeMap::new(),
    };
    let overlay: BTreeMap<String, Overlay> = match &a.overlay {
        Some(p) => {
            serde_json::from_str(&read_text(p)?).map_err(|e| format!("{}: {e}", p.display()))?
        }
        None => BTreeMap::new(),
    };
    let got = import(&files, &digests, &overlay, a.overlay.is_some() && !a.all);
    for s in &got.skipped {
        eprintln!("skipped {}: {}", s.source, s.reason);
    }
    eprintln!(
        "{} entries imported, {} skipped",
        got.entries.len(),
        got.skipped.len()
    );
    let json = serde_json::to_string_pretty(&got.entries).map_err(|e| e.to_string())? + "\n";
    match &a.out {
        Some(p) => std::fs::write(p, json).map_err(|e| format!("{}: {e}", p.display())),
        None => {
            print!("{json}");
            Ok(())
        }
    }
}
