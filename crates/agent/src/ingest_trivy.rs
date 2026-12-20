//! Trivy `--format json` reports: vulnerabilities, misconfigurations, secrets, licenses and the
//! package inventory (`--list-all-pkgs`), with CVSS vectors, package URLs, references and the
//! VEX status trivy attaches.
//!
//! A secret's value is never stored: the finding keeps the rule, the file, the lines, a masked
//! preview and a fingerprint of what trivy reported, and the code context trivy prints around the
//! match is dropped.

use std::collections::{HashMap, HashSet};

use domain::supply::fix_marker;
use domain::{
    AssetKind, AssetNode, CoverageEntryRecord, FindingRecord, FindingTriageRecord, WorkspaceStore,
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::autonomous::CoverageOutcome;
use crate::fingerprint::compute_finding_fingerprint;
use crate::ingest::{
    MAX_INGEST_RECORDS, ScanFormat, ScanIngestionReport, normalize_severity,
    sanitize_untrusted_text, short_digest,
};
use crate::ingest_inventory::backport_patched;

/// Packages one report may add to the inventory (`--list-all-pkgs` on a large image lists
/// thousands).
const MAX_PACKAGES: usize = 10_000;
/// Most references listed in a finding's summary.
const MAX_REFERENCES: usize = 5;
/// Licence categories that are a finding; the rest (permissive, notice, unencumbered) are not.
const LICENSE_FINDING_CATEGORIES: [&str; 4] = ["forbidden", "restricted", "reciprocal", "unknown"];

fn text<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn line(v: &Value, key: &str) -> Option<u64> {
    v.get(key).and_then(Value::as_u64)
}

/// `pkg:npm/lodash@4.17.15?arch=x` -> `pkg:npm/lodash@4.17.15`.
fn bare_purl(purl: &str) -> String {
    sanitize_untrusted_text(purl.split(['?', '#']).next().unwrap_or(purl))
}

/// A secret's preview: its first four characters, then one `*` per remaining character (at
/// most 24), so the preview never holds more of the secret than a prefix. Trivy masks the
/// match itself; this holds if a version of it does not.
fn mask_secret(raw: &str) -> String {
    let n = raw.chars().count();
    let head: String = raw.chars().take(4).collect();
    format!(
        "{}{}",
        sanitize_untrusted_text(&head),
        "*".repeat(n.saturating_sub(4).min(24))
    )
}

fn fingerprint_of(raw: &str) -> String {
    let h = hex::encode(Sha256::digest(raw.as_bytes()));
    h.get(..12).unwrap_or(&h).to_string()
}

/// The best CVSS entry of a vulnerability: `(source, version, score, vector)`. NVD first, then
/// whichever source has the highest score.
fn best_cvss(vuln: &Value) -> Option<(String, &'static str, f64, String)> {
    let cvss = vuln.get("CVSS")?.as_object()?;
    let mut best: Option<(String, &'static str, f64, String)> = None;
    let mut consider =
        |source: &str, version: &'static str, score: Option<f64>, vector: Option<&str>| {
            let (Some(score), Some(vector)) = (score, vector) else {
                return;
            };
            let better = best.as_ref().is_none_or(|(src, _, s, _)| {
                (source == "nvd" && src != "nvd") || (src != "nvd" && score > *s)
            });
            if better && (source == "nvd" || best.as_ref().is_none_or(|(src, ..)| src != "nvd")) {
                best = Some((
                    sanitize_untrusted_text(source),
                    version,
                    score,
                    sanitize_untrusted_text(vector),
                ));
            }
        };
    for (source, entry) in cvss {
        consider(
            source,
            "v3",
            entry.get("V3Score").and_then(Value::as_f64),
            text(entry, "V3Vector"),
        );
        consider(
            source,
            "v2",
            entry.get("V2Score").and_then(Value::as_f64),
            text(entry, "V2Vector"),
        );
    }
    best
}

struct Ingest<'a> {
    store: &'a WorkspaceStore,
    ts: i64,
    assets_added: usize,
    findings_added: usize,
    findings_deduplicated: usize,
    coverage_added: usize,
    processed: usize,
    packages: usize,
    truncated: bool,
    seen_assets: HashSet<String>,
}

struct Finding<'a> {
    id: &'a str,
    fp_path: String,
    severity: &'static str,
    status: &'static str,
    title: String,
    summary: String,
    asset: String,
    target: &'a str,
}

impl Ingest<'_> {
    fn take_record(&mut self) -> bool {
        if self.processed >= MAX_INGEST_RECORDS {
            self.truncated = true;
            return false;
        }
        self.processed += 1;
        true
    }

    fn asset(&mut self, node: &AssetNode) {
        if self.store.upsert_asset(node, self.ts).is_ok()
            && self.seen_assets.insert(node.id.clone())
        {
            self.assets_added += 1;
        }
    }

    fn edge(&self, from: &str, to: &str, relation: &str) {
        let _ = self.store.add_asset_edge(from, to, relation);
    }

    /// Store a finding unless the same one is already there.
    fn finding(&mut self, f: &Finding<'_>) {
        let fp = compute_finding_fingerprint(f.id, f.target, &f.fp_path);
        if self
            .store
            .find_finding_by_fingerprint(&fp)
            .ok()
            .flatten()
            .is_some()
        {
            self.findings_deduplicated += 1;
            return;
        }
        let fid = format!("trivy-{}", fp.get(..16).unwrap_or(&fp));
        let rec = FindingRecord {
            id: fid.clone(),
            title: f.title.clone(),
            severity: f.severity.to_string(),
            vuln_class: f.id.to_string(),
            status: f.status.to_string(),
            asset_id: Some(f.asset.clone()),
            traffic_id: None,
            summary: f.summary.clone(),
            poc_script: None,
            created_at_ms: self.ts,
        };
        if self.store.upsert_finding(&rec).is_err() {
            return;
        }
        let _ = self.store.upsert_finding_triage(&FindingTriageRecord {
            finding_id: fid,
            fingerprint: fp,
            poe_level: domain::PoeLevel::L1.as_str().to_string(),
            triage_status: if f.status == "candidate" {
                "pending"
            } else {
                f.status
            }
            .to_string(),
            verification_note: "Ingested deterministically from Trivy JSON.".to_string(),
            updated_at_ms: self.ts,
        });
        self.findings_added += 1;
    }
}

pub(crate) fn ingest_trivy_json(
    raw: &str,
    store: &WorkspaceStore,
    ts: i64,
) -> Result<ScanIngestionReport, String> {
    let val: Value = serde_json::from_str(raw).map_err(|e| format!("Invalid Trivy JSON: {e}"))?;
    let Some(root) = val.as_object() else {
        return Err("Invalid Trivy JSON: expected top-level object".to_string());
    };
    if !root.contains_key("Results") && !root.contains_key("SchemaVersion") {
        return Err("Invalid Trivy JSON: missing `Results` array".to_string());
    }
    let artifact_name = text(&val, "ArtifactName").unwrap_or("trivy-artifact");
    let mut ing = Ingest {
        store,
        ts,
        assets_added: 0,
        findings_added: 0,
        findings_deduplicated: 0,
        coverage_added: 0,
        processed: 0,
        packages: 0,
        truncated: false,
        seen_assets: HashSet::new(),
    };

    for result in val
        .get("Results")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice)
    {
        if ing.processed >= MAX_INGEST_RECORDS {
            ing.truncated = true;
            break;
        }
        ingest_result(&mut ing, result, artifact_name);
    }

    if ing.coverage_added == 0 {
        let _ = store.upsert_coverage_entry(&CoverageEntryRecord {
            id: format!("cov-trivy-{}", short_digest(artifact_name)),
            surface: artifact_name.to_string(),
            risk_area: "Dependency & Misconfiguration Scanning".to_string(),
            outcome: CoverageOutcome::NoIssueFound.as_str().to_string(),
            evidence: format!("trivy scan reported 0 results for {artifact_name}"),
            reason: String::new(),
            updated_at_ms: ts,
        });
        ing.coverage_added += 1;
    }
    if ing.truncated {
        let _ = store.upsert_coverage_entry(&CoverageEntryRecord {
            id: "cov-trivy-truncated".to_string(),
            surface: artifact_name.to_string(),
            risk_area: "Ingestion limits".to_string(),
            outcome: CoverageOutcome::NeedsFollowup.as_str().to_string(),
            evidence: format!("trivy report holds more than {MAX_INGEST_RECORDS} records or {MAX_PACKAGES} packages"),
            reason: "Only the first records were ingested; split the report and ingest the rest."
                .to_string(),
            updated_at_ms: ts,
        });
        ing.coverage_added += 1;
    }

    Ok(ScanIngestionReport {
        format: ScanFormat::TrivyJson.as_str().to_string(),
        assets_added: ing.assets_added,
        findings_added: ing.findings_added,
        findings_deduplicated: ing.findings_deduplicated,
        coverage_added: ing.coverage_added,
    })
}

fn ingest_result(ing: &mut Ingest<'_>, result: &Value, artifact_name: &str) {
    let target = text(result, "Target").unwrap_or(artifact_name);
    let class = result.get("Class").and_then(Value::as_str).unwrap_or("");
    let ty = result.get("Type").and_then(Value::as_str).unwrap_or("");
    let target_kind = match class {
        "config" | "secret" | "license" | "license-file" => AssetKind::Repository,
        "os-pkgs" | "lang-pkgs" => AssetKind::PackageDependency,
        _ => AssetKind::BinaryArtifact,
    };
    let target_asset = format!("trivy-target:{target}");
    ing.asset(&AssetNode {
        id: target_asset.clone(),
        kind: target_kind,
        label: target.to_string(),
        metadata: json!({
            "target": target,
            "artifact": artifact_name,
            "class": class,
            "type": ty,
            "source": "trivy",
        }),
    });

    let mut issues = 0usize;
    // Package asset metadata by asset id, so a vulnerability row adds to what the inventory
    // row recorded instead of replacing it.
    let mut package_meta: HashMap<String, Map<String, Value>> = HashMap::new();

    ingest_packages(ing, result, target, &target_asset, &mut package_meta);

    for vuln in array(result, "Vulnerabilities") {
        if !ing.take_record() {
            break;
        }
        issues += usize::from(ingest_vulnerability(
            ing,
            vuln,
            None,
            (target, class, ty),
            &target_asset,
            &mut package_meta,
        ));
    }
    for modified in array(result, "ExperimentalModifiedFindings") {
        if text(modified, "Type").is_some_and(|t| t != "vulnerability") {
            continue;
        }
        let Some(vuln) = modified.get("Finding") else {
            continue;
        };
        if !ing.take_record() {
            break;
        }
        ingest_vulnerability(
            ing,
            vuln,
            Some(modified),
            (target, class, ty),
            &target_asset,
            &mut package_meta,
        );
    }
    for mis in array(result, "Misconfigurations") {
        if mis["Status"]
            .as_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("PASS") || s.eq_ignore_ascii_case("OK"))
        {
            continue;
        }
        if !ing.take_record() {
            break;
        }
        issues += usize::from(ingest_misconfiguration(ing, mis, target, &target_asset));
    }
    for secret in array(result, "Secrets") {
        if !ing.take_record() {
            break;
        }
        issues += usize::from(ingest_secret(ing, secret, target, &target_asset));
    }
    for license in array(result, "Licenses") {
        if !ing.take_record() {
            break;
        }
        issues += usize::from(ingest_license(ing, license, target, &target_asset));
    }

    let outcome = if issues > 0 {
        CoverageOutcome::Reported
    } else {
        CoverageOutcome::NoIssueFound
    };
    let _ = ing.store.upsert_coverage_entry(&CoverageEntryRecord {
        id: format!("cov-trivy-{}", short_digest(target)),
        surface: target.to_string(),
        risk_area: "Dependency & Misconfiguration Scanning".to_string(),
        outcome: outcome.as_str().to_string(),
        evidence: format!("trivy reported {issues} issue(s) on {target}"),
        reason: String::new(),
        updated_at_ms: ing.ts,
    });
    ing.coverage_added += 1;
}

fn array<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v.get(key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn package_asset_id(target: &str, name: &str, version: &str) -> String {
    format!("pkg:{target}:{name}@{version}")
}

/// The `--list-all-pkgs` inventory of a result: one package asset each, with its package URL,
/// licences, digest and the packages it depends on.
fn ingest_packages(
    ing: &mut Ingest<'_>,
    result: &Value,
    target: &str,
    target_asset: &str,
    meta: &mut HashMap<String, Map<String, Value>>,
) {
    let packages = array(result, "Packages");
    // Trivy's package `ID` (`lodash@4.17.15`) names the entries of `DependsOn`.
    let mut by_trivy_id: HashMap<String, String> = HashMap::new();
    let mut staged: Vec<(String, &Value)> = Vec::new();
    for pkg in packages {
        if ing.packages >= MAX_PACKAGES {
            ing.truncated = true;
            break;
        }
        let Some(name) = text(pkg, "Name").map(sanitize_untrusted_text) else {
            continue;
        };
        let version = text(pkg, "Version")
            .map(sanitize_untrusted_text)
            .unwrap_or_else(|| "unknown".to_string());
        ing.packages += 1;
        let id = package_asset_id(target, &name, &version);
        let mut m = Map::new();
        m.insert("target".into(), json!(target));
        m.insert("package".into(), json!(name));
        m.insert("installed_version".into(), json!(version));
        m.insert("source".into(), json!("trivy"));
        if let Some(purl) = pkg
            .get("Identifier")
            .and_then(|i| text(i, "PURL"))
            .or_else(|| text(pkg, "PURL"))
        {
            m.insert("purl".into(), json!(bare_purl(purl)));
        }
        let licenses: Vec<String> = array(pkg, "Licenses")
            .iter()
            .filter_map(Value::as_str)
            .map(sanitize_untrusted_text)
            .collect();
        if !licenses.is_empty() {
            m.insert("licenses".into(), json!(licenses));
        }
        if let Some((alg, digest)) = text(pkg, "Digest").and_then(|d| d.split_once(':')) {
            let alg = match alg {
                "sha1" => Some("SHA-1"),
                "sha256" => Some("SHA-256"),
                "sha512" => Some("SHA-512"),
                _ => None,
            };
            if let Some(alg) = alg {
                m.insert("hash".into(), json!({ "alg": alg, "content": digest }));
            }
        }
        if let Some(tid) = text(pkg, "ID") {
            by_trivy_id.insert(tid.to_string(), id.clone());
        }
        ing.asset(&AssetNode {
            id: id.clone(),
            kind: AssetKind::PackageDependency,
            label: format!("{name}@{version}"),
            metadata: Value::Object(m.clone()),
        });
        ing.edge(target_asset, &id, "depends_on");
        meta.insert(id.clone(), m);
        staged.push((id, pkg));
    }
    for (id, pkg) in staged {
        for dep in array(pkg, "DependsOn").iter().filter_map(Value::as_str) {
            if let Some(to) = by_trivy_id.get(dep) {
                ing.edge(&id, to, "depends_on");
            }
        }
    }
}

/// One vulnerability row. `modified` is the `ExperimentalModifiedFindings` entry that
/// suppressed it, when it came from there. Returns whether a finding was newly stored.
fn ingest_vulnerability(
    ing: &mut Ingest<'_>,
    vuln: &Value,
    modified: Option<&Value>,
    (target, class, ty): (&str, &str, &str),
    target_asset: &str,
    package_meta: &mut HashMap<String, Map<String, Value>>,
) -> bool {
    let vuln_id = text(vuln, "VulnerabilityID").unwrap_or("TRIVY-VULN");
    let pkg_name = text(vuln, "PkgName").unwrap_or("unknown-package");
    let installed = vuln["InstalledVersion"].as_str().unwrap_or("unknown");
    let fixed = text(vuln, "FixedVersion").unwrap_or("none");
    let mut severity = normalize_severity(vuln["Severity"].as_str().unwrap_or("info"));
    let mut status = "candidate";
    let mut notes: Vec<String> = Vec::new();

    // A distro that backported the fix reports the package as vulnerable under its upstream
    // version; keep the row, at info, with the reason.
    let patched = class == "os-pkgs"
        && fixed != "none"
        && backport_patched(ty, installed, fixed) == Some(true);
    if patched {
        severity = "info";
        notes.push(
            "The installed version is at or beyond the distro fix: patched-by-backport."
                .to_string(),
        );
    }
    match text(vuln, "Status") {
        Some("not_affected") => {
            severity = "info";
            status = "false_positive";
            notes.push("Trivy marks it not_affected.".to_string());
        }
        Some(s @ ("will_not_fix" | "end_of_life" | "fix_deferred" | "under_investigation")) => {
            notes.push(format!("Vendor status: {s}."));
        }
        _ => {}
    }
    if let Some(m) = modified {
        // Suppressed by a VEX document: the row stays, at info, with the author's reason.
        let vex_status = text(m, "Status").unwrap_or("not_affected");
        severity = "info";
        status = match vex_status {
            "fixed" => "fixed",
            "not_affected" => "false_positive",
            _ => "candidate",
        };
        let source = text(m, "Source")
            .map(sanitize_untrusted_text)
            .unwrap_or_default();
        let statement = text(m, "Statement")
            .map(sanitize_untrusted_text)
            .unwrap_or_default();
        notes.push(format!(
            "Suppressed by VEX{}: {vex_status}{}.",
            if source.is_empty() {
                String::new()
            } else {
                format!(" ({source})")
            },
            if statement.is_empty() {
                String::new()
            } else {
                format!(" - {statement}")
            },
        ));
    }

    let pkg_id = package_asset_id(target, pkg_name, installed);
    let mut meta = package_meta.remove(&pkg_id).unwrap_or_default();
    meta.insert("target".into(), json!(target));
    meta.insert("package".into(), json!(pkg_name));
    meta.insert("installed_version".into(), json!(installed));
    meta.insert("fixed_version".into(), json!(fixed));
    meta.insert("patched_by_backport".into(), json!(patched));
    meta.insert("source".into(), json!("trivy"));
    let purl = vuln
        .get("PkgIdentifier")
        .and_then(|i| text(i, "PURL"))
        .map(bare_purl);
    if let Some(p) = &purl {
        meta.insert("purl".into(), json!(p));
    }
    ing.asset(&AssetNode {
        id: pkg_id.clone(),
        kind: AssetKind::PackageDependency,
        label: format!("{pkg_name}@{installed}"),
        metadata: Value::Object(meta.clone()),
    });
    package_meta.insert(pkg_id.clone(), meta);
    ing.edge(target_asset, &pkg_id, "depends_on");

    let mut summary = format!(
        "Trivy vulnerability `{vuln_id}` in `{pkg_name}` (installed={installed}, fixed={fixed}) on target `{target}`."
    );
    for note in &notes {
        summary.push(' ');
        summary.push_str(note);
    }
    if let Some((source, version, score, vector)) = best_cvss(vuln) {
        summary.push_str(&format!(" CVSS {version} {score:.1} ({source}): {vector}."));
    }
    if let Some(p) = &purl {
        summary.push_str(&format!(" PURL: {p}."));
    }
    let mut references: Vec<String> = Vec::new();
    for url in text(vuln, "PrimaryURL")
        .into_iter()
        .chain(array(vuln, "References").iter().filter_map(Value::as_str))
    {
        let url = sanitize_untrusted_text(url);
        if !references.contains(&url) && references.len() < MAX_REFERENCES {
            references.push(url);
        }
    }
    if !references.is_empty() {
        summary.push_str(&format!(" References: {}.", references.join(", ")));
    }
    summary.push(' ');
    summary.push_str(&fix_marker((fixed != "none").then_some(fixed)));

    let title = text(vuln, "Title").map_or_else(
        || format!("{vuln_id} in {pkg_name}@{installed}"),
        |t| format!("{vuln_id} ({pkg_name}): {}", sanitize_untrusted_text(t)),
    );
    let path = if modified.is_some() {
        format!("/trivy/vex/{pkg_name}/v-{installed}")
    } else {
        format!("/trivy/vuln/{pkg_name}/v-{installed}")
    };
    ing.finding(&Finding {
        id: vuln_id,
        fp_path: path,
        severity,
        status,
        title,
        summary,
        asset: pkg_id,
        target,
    });
    modified.is_none()
}

fn ingest_misconfiguration(
    ing: &mut Ingest<'_>,
    mis: &Value,
    target: &str,
    target_asset: &str,
) -> bool {
    let avd_id = text(mis, "AVDID")
        .or_else(|| text(mis, "ID"))
        .unwrap_or("TRIVY-MISCONFIG");
    let severity = normalize_severity(mis["Severity"].as_str().unwrap_or("info"));
    let resolution = mis["Resolution"].as_str().unwrap_or("");
    let resolution_suffix = if resolution.trim().is_empty() {
        String::new()
    } else {
        format!(" Resolution: {}", sanitize_untrusted_text(resolution))
    };
    let title = text(mis, "Title").map_or_else(
        || format!("{avd_id} in {target}"),
        |t| format!("{avd_id}: {}", sanitize_untrusted_text(t)),
    );
    ing.finding(&Finding {
        id: avd_id,
        fp_path: format!("/trivy/misconfig/{avd_id}"),
        severity,
        status: "candidate",
        title,
        summary: format!(
            "Trivy misconfiguration `{avd_id}` on target `{target}`.{resolution_suffix}"
        ),
        asset: target_asset.to_string(),
        target,
    });
    true
}

fn ingest_secret(ing: &mut Ingest<'_>, secret: &Value, target: &str, target_asset: &str) -> bool {
    let rule = text(secret, "RuleID").unwrap_or("trivy-secret");
    let category = text(secret, "Category")
        .map(sanitize_untrusted_text)
        .unwrap_or_default();
    let severity = normalize_severity(secret["Severity"].as_str().unwrap_or("high"));
    let start = line(secret, "StartLine").unwrap_or(0);
    let end = line(secret, "EndLine").unwrap_or(start);
    let matched = secret["Match"].as_str().unwrap_or("");
    let masked = mask_secret(matched);
    let fingerprint = fingerprint_of(matched);

    let secret_id = format!(
        "secret:{}",
        short_digest(&format!("{target}|{rule}|{start}"))
    );
    ing.asset(&AssetNode {
        id: secret_id.clone(),
        kind: AssetKind::ExposedSecret,
        label: format!("{rule} in {target}:{start}"),
        metadata: json!({
            "rule_id": rule,
            "category": category,
            "file": target,
            "start_line": start,
            "end_line": end,
            "masked": masked,
            "fingerprint": fingerprint,
            "source": "trivy",
        }),
    });
    ing.edge(target_asset, &secret_id, "contains");
    let title = text(secret, "Title").map_or_else(
        || format!("Secret ({rule}) in {target}"),
        |t| format!("{}: {target}:{start}", sanitize_untrusted_text(t)),
    );
    ing.finding(&Finding {
        id: rule,
        fp_path: format!("/trivy/secret/{start}/{end}"),
        severity,
        status: "candidate",
        title,
        summary: format!(
            "Trivy secret rule `{rule}`{} matched in `{target}` at lines {start}-{end}. Preview `{masked}` (fingerprint {fingerprint}); the value is not stored.",
            if category.is_empty() { String::new() } else { format!(" ({category})") },
        ),
        asset: secret_id,
        target,
    });
    true
}

fn ingest_license(ing: &mut Ingest<'_>, license: &Value, target: &str, target_asset: &str) -> bool {
    let name = text(license, "Name").map_or_else(|| "unknown".to_string(), sanitize_untrusted_text);
    let category = text(license, "Category")
        .map(|c| c.to_ascii_lowercase())
        .unwrap_or_else(|| "unknown".to_string());
    if !LICENSE_FINDING_CATEGORIES.contains(&category.as_str()) {
        return false;
    }
    let severity = normalize_severity(license["Severity"].as_str().unwrap_or("low"));
    let subject = text(license, "PkgName")
        .or_else(|| text(license, "FilePath"))
        .map_or_else(|| target.to_string(), sanitize_untrusted_text);
    let link = text(license, "Link").map(sanitize_untrusted_text);
    let rule = format!("license-{category}");
    ing.finding(&Finding {
        id: &rule,
        fp_path: format!("/trivy/license/{name}/{subject}"),
        severity,
        status: "candidate",
        title: format!("License {name} ({category}) in {subject}"),
        summary: format!(
            "Trivy found license `{name}` (category {category}) in `{subject}` on target `{target}`.{}",
            link.map_or_else(String::new, |l| format!(" See {l}."))
        ),
        asset: target_asset.to_string(),
        target,
    });
    true
}
