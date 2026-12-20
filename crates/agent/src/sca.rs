//! Software composition analysis without a network: the packages a project's lockfiles pin, or
//! the package assets a workspace already holds (from an SBOM), matched against an offline
//! advisory database. Packages become assets, advisories become findings that carry the
//! package URL, every advisory id and whether a fix exists.

use std::collections::HashMap;
use std::time::SystemTime;

use domain::supply::lockfile::{Package, package_from_purl};
use domain::supply::osv_db::{OsvDb, STALE_AFTER_DAYS, VulnMatch};
use domain::supply::{fix_marker, lockfile};
use domain::{AssetKind, AssetNode, WorkspaceStore};
use serde::Serialize;
use serde_json::json;

use crate::ingest::{ScanIngestionReport, sanitize_untrusted_text};
use crate::ingest_sink::{NewFinding, Tally};

/// Most findings one scan stores; the rest are counted in [`ScaReport::findings_over_cap`].
const MAX_SCA_FINDINGS: usize = 20_000;

/// What a scan read, matched and stored.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ScaReport {
    /// Lockfiles (relative paths) that were read.
    pub lockfiles: Vec<String>,
    /// Files that look like lockfiles but could not be read, with why.
    pub skipped: Vec<String>,
    pub packages: usize,
    /// Packages with at least one advisory.
    pub vulnerable_packages: usize,
    pub advisories_in_database: usize,
    /// Age of the database in days, from the newest file in it.
    pub database_age_days: Option<u64>,
    /// Files of the database that could not be read and were left out.
    pub database_files_skipped: usize,
    /// The database is older than [`STALE_AFTER_DAYS`]: new advisories are missing from it.
    pub database_stale: bool,
    pub findings_over_cap: usize,
    pub ingest: ScanIngestionReport,
}

/// Package URL used as the asset id of a package.
fn asset_id(p: &Package) -> String {
    p.purl()
}

fn advisory_summary(p: &Package, m: &VulnMatch, purl: &str) -> String {
    let a = &m.advisory;
    let ids = a.all_ids().join(", ");
    let mut s = format!(
        "Advisory `{}` (ids: {ids}) affects `{}` {} ({}) pinned in `{}`; PURL {purl}.",
        a.primary_id(),
        p.name,
        p.version,
        p.ecosystem.osv_name(),
        p.file,
    );
    match (&a.cvss_score, &a.cvss_vector) {
        (Some(score), Some(vector)) => s.push_str(&format!(" CVSS {score:.1}: {vector}.")),
        (Some(score), None) => s.push_str(&format!(" CVSS {score:.1}.")),
        _ => {}
    }
    if p.dev {
        s.push_str(" Development dependency.");
    }
    if !a.references.is_empty() {
        let refs: Vec<&str> = a.references.iter().take(5).map(String::as_str).collect();
        s.push_str(&format!(" References: {}.", refs.join(", ")));
    }
    s.push_str(&match &m.fixed {
        Some(v) => format!(" Fixed in {v}."),
        None => " No fixed version is known.".to_string(),
    });
    s.push(' ');
    s.push_str(&fix_marker(m.fixed.as_deref()));
    s
}

/// Scan lockfiles given as `(relative path, text)`.
pub fn scan_lockfiles(
    store: &WorkspaceStore,
    files: &[(String, String)],
    db: &OsvDb,
    ts: i64,
) -> Result<ScaReport, String> {
    let mut packages: Vec<Package> = Vec::new();
    let mut read = Vec::new();
    let mut skipped = Vec::new();
    for (path, text) in files {
        match lockfile::parse_lockfile(path, text) {
            Ok(mut found) => {
                read.push(path.clone());
                packages.append(&mut found);
            }
            Err(e) => skipped.push(e.to_string()),
        }
    }
    let mut report = match_packages(store, &packages, db, ts, "lockfile")?;
    report.lockfiles = read;
    report.skipped = skipped;
    Ok(report)
}

/// Match the package assets the workspace already holds (an imported SBOM, an image scan)
/// against `db`. Assets without a package URL of a supported ecosystem are left out.
pub fn scan_store_packages(
    store: &WorkspaceStore,
    db: &OsvDb,
    ts: i64,
) -> Result<ScaReport, String> {
    let snapshot = store
        .load_asset_graph()
        .map_err(|e| format!("asset graph: {e}"))?
        .export_snapshot();
    let mut packages = Vec::new();
    for node in &snapshot.nodes {
        if node.kind != AssetKind::PackageDependency {
            continue;
        }
        let purl = node
            .metadata
            .get("purl")
            .and_then(serde_json::Value::as_str)
            .or_else(|| node.id.starts_with("pkg:").then_some(node.id.as_str()));
        if let Some(p) = purl.and_then(|p| package_from_purl(p, "workspace")) {
            packages.push(p);
        }
    }
    packages.sort_by(|a, b| (&a.name, &a.version).cmp(&(&b.name, &b.version)));
    packages.dedup_by(|a, b| a.purl() == b.purl());
    match_packages(store, &packages, db, ts, "workspace")
}

fn match_packages(
    store: &WorkspaceStore,
    packages: &[Package],
    db: &OsvDb,
    ts: i64,
    source: &str,
) -> Result<ScaReport, String> {
    let mut tally = Tally::new(store, ts, "sca");
    // `(file, name)` -> asset id, so a package's `depends_on` names resolve to assets.
    let mut by_name: HashMap<(&str, &str), String> = HashMap::new();
    for p in packages {
        by_name
            .entry((p.file.as_str(), p.name.as_str()))
            .or_insert_with(|| asset_id(p));
    }

    let mut vulnerable = 0usize;
    let mut findings_over_cap = 0usize;
    let mut stored = 0usize;
    let mut files: Vec<&str> = Vec::new();
    for p in packages {
        let id = asset_id(p);
        let purl = id.clone();
        tally.asset(&AssetNode {
            id: id.clone(),
            kind: AssetKind::PackageDependency,
            label: format!("{}@{}", sanitize_untrusted_text(&p.name), sanitize_untrusted_text(&p.version)),
            metadata: json!({
                "name": sanitize_untrusted_text(&p.name),
                "version": sanitize_untrusted_text(&p.version),
                "purl": purl,
                "ecosystem": p.ecosystem.osv_name(),
                "file": p.file,
                "dev": p.dev,
                "hash": p.hash.as_ref().map(|(alg, content)| json!({ "alg": alg, "content": content })),
                "source": "sca",
            }),
        })?;
        if !files.contains(&p.file.as_str()) {
            files.push(p.file.as_str());
            let file_id = format!("lockfile:{}", p.file);
            tally.asset(&AssetNode {
                id: file_id,
                kind: AssetKind::Repository,
                label: p.file.clone(),
                metadata: json!({ "source": "sca", "kind": "lockfile" }),
            })?;
        }
    }

    // Edges and advisories after every asset exists: an edge needs both ends.
    for p in packages {
        let id = asset_id(p);
        let purl = id.clone();
        tally.edge(&format!("lockfile:{}", p.file), &id, "depends_on")?;
        for dep in &p.depends_on {
            if let Some(to) = by_name.get(&(p.file.as_str(), dep.as_str())) {
                tally.edge(&id, to, "depends_on")?;
            }
        }

        let matches = db.matches(p);
        if matches.is_empty() {
            continue;
        }
        vulnerable += 1;
        for m in &matches {
            if stored >= MAX_SCA_FINDINGS {
                findings_over_cap += 1;
                continue;
            }
            stored += 1;
            let a = &m.advisory;
            let title = if a.summary.is_empty() {
                format!("{} in {}@{}", a.primary_id(), p.name, p.version)
            } else {
                format!(
                    "{} ({}): {}",
                    a.primary_id(),
                    p.name,
                    sanitize_untrusted_text(&a.summary)
                )
            };
            tally.finding(&NewFinding {
                tool: "sca",
                rule_id: a.primary_id().to_string(),
                title,
                severity: a.severity,
                asset_id: Some(id.clone()),
                location: vec![id.clone(), p.file.clone()],
                summary: advisory_summary(p, m, &purl),
            })?;
        }
    }

    let surface = format!("sca:{source}");
    tally.coverage(
        "sca",
        &surface,
        "Dependency Scanning",
        vulnerable,
        packages.len() - vulnerable,
    )?;
    let ingest = tally.finish("sca")?;

    let age = db.age_days(SystemTime::now());
    Ok(ScaReport {
        lockfiles: Vec::new(),
        skipped: Vec::new(),
        packages: packages.len(),
        vulnerable_packages: vulnerable,
        advisories_in_database: db.len(),
        database_age_days: age,
        database_files_skipped: db.skipped(),
        database_stale: age.is_some_and(|d| d > STALE_AFTER_DAYS),
        findings_over_cap,
        ingest,
    })
}
