//! Inventory and dependency sources: host names from passive recon, `osv-scanner` JSON,
//! CycloneDX SBOMs, JavaScript bundles and Android APKs.
//!
//! Discovered names and packages are assets. Nothing here touches the scope store: a name a
//! recon tool reports is a lead for review, never a scope entry.

use std::collections::BTreeMap;
use std::io::Read;

use domain::{
    AssetKind, AssetNode, DistroEcosystem, JsSinkKind, WorkspaceStore, compare_ecosystem_versions,
    deobfuscate_and_analyze_js, parse_and_score_cvss4, parse_apk_manifest_axml,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::ingest::{
    MAX_INGEST_BYTES, ScanFormat, ScanIngestionReport, normalize_severity, now_ms,
    sanitize_untrusted_text,
};
use crate::ingest_sink::{NewFinding, Tally};

/// Entries an APK may hold before it is refused: a zip bomb names millions of members.
const MAX_APK_ENTRIES: usize = 50_000;
const MANIFEST_ENTRY: &str = "AndroidManifest.xml";

fn text<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

// ---- host names (amass, plain lists) --------------------------------------------------------

/// An RFC 1035 host name: dot-separated labels of letters, digits and inner hyphens, each at
/// most 63 bytes, 253 in all. Wildcards (`*.example.com`) are not names.
fn valid_host_name(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name);
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// One end of an `a (FQDN) --> relation --> b (IPAddress)` line: the node's name and type.
fn amass_node(part: &str) -> Option<(&str, &str)> {
    let part = part.trim();
    let open = part.rfind(" (")?;
    let name = part.get(..open)?.trim();
    let kind = part.get(open + 2..)?.strip_suffix(')')?;
    Some((name, kind))
}

fn host_asset(name: &str, source: &str) -> AssetNode {
    AssetNode {
        id: format!("host:{name}"),
        kind: AssetKind::Host,
        label: name.to_string(),
        metadata: json!({ "source": source, "review": "unreviewed" }),
    }
}

/// Names from `amass enum` text output (`name (FQDN) --> a_record --> 1.2.3.4 (IPAddress)`)
/// or a plain list with one name per line. Names become host assets and addresses origin
/// assets, joined by the relation amass saw; networks, ASNs and organisations are ignored.
pub(crate) fn ingest_host_list(
    raw: &str,
    store: &WorkspaceStore,
    ts: i64,
) -> Result<ScanIngestionReport, String> {
    let mut tally = Tally::new(store, ts, ScanFormat::HostList.as_str());
    let mut lines = 0usize;
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        lines += 1;
        let mut ends: Vec<(AssetNode, String)> = Vec::new();
        let mut relation = String::new();
        let parts: Vec<&str> = line.split(" --> ").collect();
        if parts.len() == 3 {
            relation = sanitize_untrusted_text(parts[1]);
            for part in [parts[0], parts[2]] {
                let Some((name, kind)) = amass_node(part) else {
                    continue;
                };
                match kind {
                    "FQDN" => {
                        let name = name.to_ascii_lowercase();
                        if valid_host_name(&name) {
                            ends.push((host_asset(name.trim_end_matches('.'), "amass"), name));
                        }
                    }
                    "IPAddress" => {
                        if let Ok(ip) = name.parse::<std::net::IpAddr>() {
                            ends.push((
                                AssetNode {
                                    id: format!("origin:{ip}"),
                                    kind: AssetKind::Origin,
                                    label: ip.to_string(),
                                    metadata: json!({ "ip": ip.to_string(), "source": "amass" }),
                                },
                                ip.to_string(),
                            ));
                        }
                    }
                    _ => {}
                }
            }
        } else if parts.len() == 1 {
            let name = line.to_ascii_lowercase();
            if valid_host_name(&name) {
                ends.push((host_asset(name.trim_end_matches('.'), "host_list"), name));
            }
        }
        if ends.is_empty() {
            continue;
        }
        if !tally.take_record() {
            break;
        }
        for (node, _) in &ends {
            tally.asset(node)?;
        }
        if let [(a, _), (b, _)] = ends.as_slice() {
            tally.edge(&a.id, &b.id, &relation)?;
        }
    }
    if lines == 0 {
        return Err("host list is empty".to_string());
    }
    tally.finish("host-list")
}

// ---- distro backport check ------------------------------------------------------------------

/// The version ordering a distro's packages follow, from a trivy result `Type` or an OSV
/// ecosystem name; `None` for ecosystems the comparators do not cover.
pub(crate) fn distro_ecosystem(name: &str) -> Option<DistroEcosystem> {
    let lower = name.to_ascii_lowercase();
    let family = lower.split([':', ' ']).next().unwrap_or("");
    match family {
        "debian" | "ubuntu" => Some(DistroEcosystem::DebianDpkg),
        "redhat" | "red" | "centos" | "rocky" | "alma" | "almalinux" | "oracle" | "amazon"
        | "fedora" | "photon" | "suse" | "sles" | "opensuse" => Some(DistroEcosystem::Rpm),
        _ => None,
    }
}

/// Whether `installed` is at or beyond the distro's `fixed` version, so the advisory was
/// backported. `None` when the ecosystem or either version cannot be compared.
pub(crate) fn backport_patched(ecosystem: &str, installed: &str, fixed: &str) -> Option<bool> {
    let eco = distro_ecosystem(ecosystem)?;
    compare_ecosystem_versions(eco, installed, fixed)
        .ok()
        .map(std::cmp::Ordering::is_ge)
}

// ---- osv-scanner ----------------------------------------------------------------------------

/// `pkg:npm/lodash@4.17.15?source=PUBLIC_REGISTRY` -> `pkg:npm/lodash@4.17.15`.
fn package_id(pkg: &Value, name: &str, version: &str, ecosystem: &str) -> String {
    match text(pkg, "purl") {
        Some(purl) => sanitize_untrusted_text(purl.split('?').next().unwrap_or(purl)),
        None => format!("pkg:{}/{name}@{version}", ecosystem.to_ascii_lowercase()),
    }
}

fn osv_severity(vuln: &Value, group_score: Option<f64>) -> &'static str {
    let id = text(vuln, "id").unwrap_or("");
    // A malicious-package report is critical whatever its score says.
    if id.starts_with("MAL-") {
        return "critical";
    }
    if let Some(score) = group_score {
        return match score {
            s if s >= 9.0 => "critical",
            s if s >= 7.0 => "high",
            s if s >= 4.0 => "medium",
            s if s > 0.0 => "low",
            _ => "info",
        };
    }
    if let Some(sev) = vuln.get("severity").and_then(Value::as_array) {
        for entry in sev {
            if text(entry, "type") == Some("CVSS_V4")
                && let Some(score) =
                    text(entry, "score").and_then(|v| parse_and_score_cvss4(v).ok())
            {
                return normalize_severity(&score.severity);
            }
        }
    }
    vuln.get("database_specific")
        .and_then(|d| text(d, "severity"))
        .map_or("medium", normalize_severity)
}

fn osv_fixed_version(vuln: &Value, name: &str, ecosystem: &str) -> Option<String> {
    vuln.get("affected")
        .and_then(Value::as_array)?
        .iter()
        .filter(|a| {
            a.get("package").is_some_and(|p| {
                text(p, "name") == Some(name) && text(p, "ecosystem") == Some(ecosystem)
            })
        })
        .flat_map(|a| {
            a.get("ranges")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
        })
        .flat_map(|r| {
            r.get("events")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
        })
        .find_map(|e| text(e, "fixed").map(str::to_string))
}

pub(crate) fn ingest_osv_json(
    raw: &str,
    store: &WorkspaceStore,
    ts: i64,
) -> Result<ScanIngestionReport, String> {
    let val: Value = serde_json::from_str(raw).map_err(|e| format!("Invalid OSV JSON: {e}"))?;
    let Some(results) = val.get("results").and_then(Value::as_array) else {
        return Err("Invalid OSV JSON: missing `results` array".to_string());
    };
    let mut tally = Tally::new(store, ts, ScanFormat::OsvJson.as_str());
    'results: for result in results {
        if !tally.take_record() {
            break;
        }
        let source = sanitize_untrusted_text(
            result
                .get("source")
                .and_then(|s| text(s, "path"))
                .unwrap_or("unknown-source"),
        );
        let source_id = format!("osv-source:{source}");
        tally.asset(&AssetNode {
            id: source_id.clone(),
            kind: AssetKind::Repository,
            label: source.to_string(),
            metadata: json!({ "source": "osv-scanner" }),
        })?;
        let (mut failed, mut clean) = (0usize, 0usize);
        for package in result
            .get("packages")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(pkg) = package.get("package") else {
                continue;
            };
            if !tally.take_record() {
                break 'results;
            }
            // The tool's own spelling decides version comparisons; stored text is bounded.
            let raw_name = text(pkg, "name").unwrap_or("unknown-package");
            let raw_version = text(pkg, "version").unwrap_or("unknown");
            let raw_ecosystem = text(pkg, "ecosystem").unwrap_or("unknown");
            let name = sanitize_untrusted_text(raw_name);
            let version = sanitize_untrusted_text(raw_version);
            let ecosystem = sanitize_untrusted_text(raw_ecosystem);
            let pkg_id = package_id(pkg, &name, &version, &ecosystem);
            tally.asset(&AssetNode {
                id: pkg_id.clone(),
                kind: AssetKind::PackageDependency,
                label: format!("{name}@{version}"),
                metadata: json!({
                    "name": name,
                    "version": version,
                    "ecosystem": ecosystem,
                    "source": "osv-scanner",
                }),
            })?;
            tally.edge(&source_id, &pkg_id, "depends_on")?;

            let vulns = package
                .get("vulnerabilities")
                .and_then(Value::as_array)
                .map_or(&[][..], Vec::as_slice);
            if vulns.is_empty() {
                clean += 1;
            }
            for vuln in vulns {
                let Some(raw_id) = text(vuln, "id") else {
                    continue;
                };
                if !tally.take_record() {
                    break 'results;
                }
                let id = sanitize_untrusted_text(raw_id);
                let id = id.as_str();
                failed += 1;
                let group_score = package
                    .get("groups")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .find(|g| {
                        g.get("ids")
                            .and_then(Value::as_array)
                            .is_some_and(|ids| ids.iter().any(|i| i.as_str() == Some(raw_id)))
                    })
                    .and_then(|g| text(g, "max_severity"))
                    .and_then(|s| s.parse::<f64>().ok());
                let mut severity = osv_severity(vuln, group_score);
                let raw_fixed = osv_fixed_version(vuln, raw_name, raw_ecosystem);
                let patched = raw_fixed
                    .as_deref()
                    .and_then(|f| backport_patched(raw_ecosystem, raw_version, f))
                    .unwrap_or(false);
                let fixed = raw_fixed.as_deref().map(sanitize_untrusted_text);
                if patched {
                    severity = "info";
                }
                let aliases: Vec<String> = vuln
                    .get("aliases")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .take(12)
                            .map(sanitize_untrusted_text)
                            .collect()
                    })
                    .unwrap_or_default();
                let summary_text = text(vuln, "summary")
                    .map(sanitize_untrusted_text)
                    .unwrap_or_default();
                tally.finding(&NewFinding {
                    tool: "osv",
                    rule_id: id.to_string(),
                    title: if summary_text.is_empty() {
                        format!("{id} in {name}@{version}")
                    } else {
                        format!("{id} ({name}): {summary_text}")
                    },
                    severity,
                    asset_id: Some(pkg_id.clone()),
                    location: vec![pkg_id.clone(), source.to_string()],
                    summary: format!(
                        "OSV advisory `{id}`{} affects `{name}` {version} ({ecosystem}) in `{source}`; fixed in {}.{} {}",
                        if aliases.is_empty() {
                            String::new()
                        } else {
                            format!(" (aliases: {})", aliases.join(", "))
                        },
                        fixed.as_deref().unwrap_or("no known version"),
                        if patched { " Installed version is at or beyond the distro fix: patched-by-backport." } else { "" },
                        domain::supply::fix_marker(fixed.as_deref()),
                    ),
                })?;
            }
        }
        tally.coverage("osv", &source, "Dependency Scanning", failed, clean)?;
    }
    tally.finish("osv")
}

// ---- CycloneDX ------------------------------------------------------------------------------

pub(crate) fn ingest_cyclonedx_json(
    raw: &str,
    store: &WorkspaceStore,
    ts: i64,
) -> Result<ScanIngestionReport, String> {
    let val: Value =
        serde_json::from_str(raw).map_err(|e| format!("Invalid CycloneDX JSON: {e}"))?;
    if text(&val, "bomFormat") != Some("CycloneDX") {
        return Err("Invalid CycloneDX JSON: `bomFormat` is not CycloneDX".to_string());
    }
    let spec_version = text(&val, "specVersion")
        .ok_or_else(|| "Invalid CycloneDX JSON: missing `specVersion`".to_string())?;
    let mut tally = Tally::new(store, ts, ScanFormat::CycloneDxJson.as_str());
    // `bom-ref` -> asset id, so `dependencies` can name components by reference.
    let mut by_ref: BTreeMap<String, String> = BTreeMap::new();
    let root = val.get("metadata").and_then(|m| m.get("component"));
    let components = val
        .get("components")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let mut count = 0usize;
    for component in root.into_iter().chain(components.iter()) {
        let Some(name) = text(component, "name").map(sanitize_untrusted_text) else {
            continue;
        };
        if !tally.take_record() {
            break;
        }
        let version = sanitize_untrusted_text(text(component, "version").unwrap_or(""));
        let purl = text(component, "purl");
        let id = purl.map_or_else(
            || format!("pkg:sbom/{name}@{version}"),
            |p| sanitize_untrusted_text(p.split('?').next().unwrap_or(p)),
        );
        if let Some(bom_ref) = text(component, "bom-ref") {
            by_ref.insert(bom_ref.to_string(), id.clone());
        }
        let label = if version.is_empty() {
            name.clone()
        } else {
            format!("{name}@{version}")
        };
        tally.asset(&AssetNode {
            id,
            kind: AssetKind::PackageDependency,
            label,
            metadata: json!({
                "name": name,
                "version": version,
                "component_type": sanitize_untrusted_text(text(component, "type").unwrap_or("library")),
                "sbom_spec_version": sanitize_untrusted_text(spec_version),
                "source": "cyclonedx",
                "licenses": cyclonedx_licenses(component),
                "hash": cyclonedx_hash(component),
            }),
        })?;
        count += 1;
    }
    'deps: for dep in val
        .get("dependencies")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(from) = text(dep, "ref").and_then(|r| by_ref.get(r)) else {
            continue;
        };
        for target in dep
            .get("dependsOn")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter_map(|r| by_ref.get(r))
        {
            if !tally.take_record() {
                break 'deps;
            }
            tally.edge(from, target, "depends_on")?;
        }
    }
    let surface = root.and_then(|c| text(c, "name")).map_or_else(
        || "sbom".to_string(),
        |n| format!("sbom:{}", sanitize_untrusted_text(n)),
    );
    tally.coverage("cyclonedx", &surface, "Software Inventory", 0, count)?;
    tally.finish("cyclonedx")
}

fn cyclonedx_licenses(component: &Value) -> Vec<String> {
    component
        .get("licenses")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|l| {
            text(l, "expression").or_else(|| {
                l.get("license")
                    .and_then(|x| text(x, "id").or_else(|| text(x, "name")))
            })
        })
        .map(sanitize_untrusted_text)
        .collect()
}

/// The first hash of a component, as `{alg, content}`.
fn cyclonedx_hash(component: &Value) -> Value {
    component
        .get("hashes")
        .and_then(Value::as_array)
        .and_then(|h| h.first())
        .and_then(|h| Some(json!({ "alg": text(h, "alg")?, "content": text(h, "content")? })))
        .unwrap_or(Value::Null)
}

// ---- SPDX -----------------------------------------------------------------------------------

pub(crate) fn ingest_spdx_json(
    raw: &str,
    store: &WorkspaceStore,
    ts: i64,
) -> Result<ScanIngestionReport, String> {
    let sbom = domain::supply::sbom::parse_spdx(raw)?;
    let mut tally = Tally::new(store, ts, ScanFormat::SpdxJson.as_str());
    let mut by_ref: BTreeMap<&str, String> = BTreeMap::new();
    let mut count = 0usize;
    for c in &sbom.components {
        if !tally.take_record() {
            break;
        }
        let name = sanitize_untrusted_text(&c.name);
        let version = sanitize_untrusted_text(&c.version);
        let purl = c
            .purl
            .as_deref()
            .map(|p| sanitize_untrusted_text(p.split('?').next().unwrap_or(p)));
        let id = purl
            .clone()
            .unwrap_or_else(|| format!("pkg:sbom/{name}@{version}"));
        by_ref.insert(c.reference.as_str(), id.clone());
        let label = if version.is_empty() {
            name.clone()
        } else {
            format!("{name}@{version}")
        };
        tally.asset(&AssetNode {
            id,
            kind: AssetKind::PackageDependency,
            label,
            metadata: json!({
                "name": name,
                "version": version,
                "purl": purl,
                "licenses": c.licenses.iter().map(|l| sanitize_untrusted_text(l)).collect::<Vec<_>>(),
                "hash": c.hash.as_ref().map(|(alg, content)| json!({ "alg": alg, "content": content })),
                "source": "spdx",
            }),
        })?;
        count += 1;
    }
    for (from, to) in &sbom.dependencies {
        let (Some(from), Some(to)) = (by_ref.get(from.as_str()), by_ref.get(to.as_str())) else {
            continue;
        };
        if !tally.take_record() {
            break;
        }
        tally.edge(from, to, "depends_on")?;
    }
    let surface = format!("sbom:{}", sanitize_untrusted_text(&sbom.name));
    tally.coverage("spdx", &surface, "Software Inventory", 0, count)?;
    tally.finish("spdx")
}

// ---- OpenVEX --------------------------------------------------------------------------------

pub(crate) fn ingest_openvex_json(
    raw: &str,
    store: &WorkspaceStore,
    ts: i64,
) -> Result<ScanIngestionReport, String> {
    let statements = domain::supply::vex::parse_openvex(raw)?;
    let applied = domain::supply::vex::apply_statements(store, &statements)
        .map_err(|e| format!("OpenVEX: {e}"))?;
    let mut tally = Tally::new(store, ts, ScanFormat::OpenVexJson.as_str());
    tally.coverage(
        "openvex",
        "vex",
        "Vulnerability Exploitability",
        applied.unmatched,
        applied.statements.saturating_sub(applied.unmatched),
    )?;
    let mut report = tally.finish("openvex")?;
    // The statements change findings that exist already; nothing is added, so the number of
    // findings a document touched is reported in the deduplicated count.
    report.findings_deduplicated = applied.findings_updated;
    Ok(report)
}

// ---- JavaScript bundles ---------------------------------------------------------------------

/// CWE and wording per dangerous sink class.
fn js_sink_class(kind: JsSinkKind) -> (&'static str, &'static str) {
    match kind {
        JsSinkKind::InnerHtml
        | JsSinkKind::OuterHtml
        | JsSinkKind::DocumentWrite
        | JsSinkKind::DangerouslySetInnerHtml => {
            ("CWE-79", "DOM sink reachable with unescaped data")
        }
        JsSinkKind::Eval | JsSinkKind::NewFunction => ("CWE-95", "dynamic code evaluation"),
        JsSinkKind::PostMessageWildcard => ("CWE-346", "postMessage to any origin"),
        JsSinkKind::LocationHrefAssign => ("CWE-601", "navigation to a computed location"),
    }
}

pub(crate) fn ingest_js_bundle(
    raw: &str,
    store: &WorkspaceStore,
    ts: i64,
) -> Result<ScanIngestionReport, String> {
    let report = deobfuscate_and_analyze_js(raw).map_err(|e| format!("JavaScript bundle: {e}"))?;
    let digest = hex::encode(Sha256::digest(raw.as_bytes()));
    let bundle_id = format!("js-bundle:{}", digest.get(..16).unwrap_or(&digest));
    let mut tally = Tally::new(store, ts, ScanFormat::JsBundle.as_str());
    tally.asset(&AssetNode {
        id: bundle_id.clone(),
        kind: AssetKind::BinaryArtifact,
        label: format!("JavaScript bundle {}", digest.get(..12).unwrap_or(&digest)),
        metadata: json!({
            "sha256": digest,
            "bytes": raw.len(),
            "source": "js_deobf",
        }),
    })?;
    for url in report.urls.iter().chain(&report.api_routes) {
        if !tally.take_record() {
            break;
        }
        let url = sanitize_untrusted_text(url);
        let endpoint_id = format!("endpoint:js:{url}");
        tally.asset(&AssetNode {
            id: endpoint_id.clone(),
            kind: AssetKind::Endpoint,
            label: url.clone(),
            metadata: json!({ "url": url, "source": "js_deobf" }),
        })?;
        tally.edge(&bundle_id, &endpoint_id, "references")?;
    }
    for hit in &report.dom_sinks {
        if !tally.take_record() {
            break;
        }
        let (cwe, what) = js_sink_class(hit.kind);
        tally.finding(&NewFinding {
            tool: "js",
            rule_id: cwe.to_string(),
            title: format!("{} in JavaScript bundle ({what})", hit.kind),
            severity: "medium",
            asset_id: Some(bundle_id.clone()),
            location: vec![
                bundle_id.clone(),
                hit.kind.as_str().to_string(),
                hit.line.to_string(),
            ],
            summary: format!(
                "`{}` at line {} of the deobfuscated bundle: `{}`.",
                hit.kind,
                hit.line,
                sanitize_untrusted_text(&hit.snippet)
            ),
        })?;
    }
    tally.coverage(
        "js",
        &bundle_id,
        "Client-side Code",
        report.dom_sinks.len(),
        0,
    )?;
    tally.finish("js")
}

// ---- Android APK ----------------------------------------------------------------------------

/// Ingest an APK: read its binary manifest, record a mobile-app asset and one finding per
/// manifest weakness. The file is a zip, so the entry count and the manifest size are capped
/// before anything is inflated.
pub fn ingest_apk_manifest(
    apk_bytes: &[u8],
    file_name: &str,
    store: &WorkspaceStore,
) -> Result<ScanIngestionReport, String> {
    if apk_bytes.len() > MAX_INGEST_BYTES * 4 {
        return Err("APK exceeds the maximum ingest size".to_string());
    }
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(apk_bytes))
        .map_err(|e| format!("not a readable APK (zip): {e}"))?;
    if archive.len() > MAX_APK_ENTRIES {
        return Err(format!("APK has more than {MAX_APK_ENTRIES} entries"));
    }
    let manifest = {
        let entry = archive
            .by_name(MANIFEST_ENTRY)
            .map_err(|_| format!("APK has no {MANIFEST_ENTRY}"))?;
        let cap = u64::try_from(domain::MAX_AXML_BYTES).unwrap_or(u64::MAX);
        if entry.size() > cap {
            return Err(format!("{MANIFEST_ENTRY} is larger than {cap} bytes"));
        }
        let mut bytes = Vec::new();
        // The declared size can lie; the reader enforces the cap itself.
        entry
            .take(cap + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("{MANIFEST_ENTRY} could not be read: {e}"))?;
        if bytes.len() as u64 > cap {
            return Err(format!("{MANIFEST_ENTRY} is larger than {cap} bytes"));
        }
        bytes
    };
    let report =
        parse_apk_manifest_axml(&manifest).map_err(|e| format!("{MANIFEST_ENTRY}: {e}"))?;
    let ts = now_ms();
    let package = report.package.as_deref().unwrap_or(file_name);
    let app_id = format!("apk:{package}");
    let mut tally = Tally::new(store, ts, "apk_manifest");
    tally.asset(&AssetNode {
        id: app_id.clone(),
        kind: AssetKind::MobileApp,
        label: package.to_string(),
        metadata: json!({
            "file": file_name,
            "min_sdk": report.min_sdk,
            "target_sdk": report.target_sdk,
            "debuggable": report.debuggable,
            "allow_backup": report.allow_backup,
            "dangerous_permissions": report.dangerous_permissions,
            "exported_components": report
                .exported_components
                .iter()
                .map(|c| format!("{} {}", c.kind, c.name))
                .collect::<Vec<_>>(),
            "source": "apk_manifest",
        }),
    })?;
    for finding in &report.security_findings {
        if !tally.take_record() {
            break;
        }
        tally.finding(&NewFinding {
            tool: "apk",
            rule_id: finding.id.clone(),
            title: sanitize_untrusted_text(&finding.title),
            severity: normalize_severity(&finding.severity),
            asset_id: Some(app_id.clone()),
            location: vec![app_id.clone(), finding.id.clone(), finding.detail.clone()],
            summary: format!(
                "{} ({}, {}) in `{package}`.",
                sanitize_untrusted_text(&finding.detail),
                finding.masvs_ref,
                finding.cwe
            ),
        })?;
    }
    tally.coverage(
        "apk",
        &app_id,
        "Mobile Manifest",
        report.security_findings.len(),
        0,
    )?;
    tally.finish("apk")
}
