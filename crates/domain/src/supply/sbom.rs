//! Software bills of materials: the packages in the workspace's asset graph written as
//! CycloneDX 1.5 or SPDX 2.3 JSON, and SPDX 2.3 JSON read back into packages.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

use super::{rfc3339_utc, uuid_from};
use crate::graph::{AssetKind, AssetNode};
use crate::store::{StoreError, WorkspaceStore};

/// Most components one document is read with.
pub const MAX_SBOM_COMPONENTS: usize = 100_000;
const NOASSERTION: &str = "NOASSERTION";

/// One package of a bill of materials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SbomComponent {
    /// Identity inside the document (`bom-ref`): the package URL when there is one.
    pub reference: String,
    pub name: String,
    pub version: String,
    pub purl: Option<String>,
    /// SPDX license ids or expressions.
    pub licenses: Vec<String>,
    /// `(algorithm, lowercase hex)`; the algorithm spelled as CycloneDX does (`SHA-256`).
    pub hash: Option<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Sbom {
    /// What the bill describes (a project, an image).
    pub name: String,
    pub components: Vec<SbomComponent>,
    /// `(from, to)` by component `reference`: `from` depends on `to`.
    pub dependencies: Vec<(String, String)>,
}

fn meta_str<'a>(node: &'a AssetNode, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|k| {
        node.metadata
            .get(*k)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "unknown" && *s != "none")
    })
}

/// The package behind an asset, when the asset is one: a name and a version are both known.
pub(super) fn component_of(node: &AssetNode) -> Option<SbomComponent> {
    if node.kind != AssetKind::PackageDependency {
        return None;
    }
    let name = meta_str(node, &["name", "package"])?;
    let version = meta_str(node, &["version", "installed_version"])?;
    let purl = meta_str(node, &["purl"]).map(str::to_string).or_else(|| {
        // An asset id that is itself a package URL (a target-scoped id is not).
        (node.id.starts_with("pkg:") && node.metadata.get("target").is_none())
            .then(|| node.id.clone())
    });
    let licenses = node
        .metadata
        .get("licenses")
        .and_then(Value::as_array)
        .map(|l| {
            l.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let hash = node.metadata.get("hash").and_then(|h| {
        Some((
            h.get("alg")?.as_str()?.to_string(),
            h.get("content")?.as_str()?.to_string(),
        ))
    });
    Some(SbomComponent {
        reference: purl.clone().unwrap_or_else(|| node.id.clone()),
        name: name.to_string(),
        version: version.to_string(),
        purl,
        licenses,
        hash,
    })
}

/// The bill of materials of the packages in the workspace's asset graph.
pub fn sbom_from_store(store: &WorkspaceStore, name: &str) -> Result<Sbom, StoreError> {
    let snapshot = store.load_asset_graph()?.export_snapshot();
    let mut by_asset: BTreeMap<String, SbomComponent> = BTreeMap::new();
    for node in &snapshot.nodes {
        if let Some(c) = component_of(node) {
            by_asset.insert(node.id.clone(), c);
        }
    }
    // Two assets for one package (the same URL from two reports) are one component.
    let mut components: BTreeMap<String, SbomComponent> = BTreeMap::new();
    for c in by_asset.values() {
        components
            .entry(c.reference.clone())
            .and_modify(|have| {
                if have.licenses.is_empty() {
                    have.licenses.clone_from(&c.licenses);
                }
                if have.hash.is_none() {
                    have.hash.clone_from(&c.hash);
                }
            })
            .or_insert_with(|| c.clone());
    }
    let mut dependencies = BTreeSet::new();
    for edge in &snapshot.edges {
        if edge.relation != "depends_on" {
            continue;
        }
        if let (Some(from), Some(to)) = (by_asset.get(&edge.source), by_asset.get(&edge.target))
            && from.reference != to.reference
        {
            dependencies.insert((from.reference.clone(), to.reference.clone()));
        }
    }
    Ok(Sbom {
        name: name.to_string(),
        components: components.into_values().collect(),
        dependencies: dependencies.into_iter().collect(),
    })
}

/// The components nothing else depends on: what the document's subject directly contains.
fn top_level(sbom: &Sbom) -> Vec<&str> {
    let depended: BTreeSet<&str> = sbom.dependencies.iter().map(|(_, t)| t.as_str()).collect();
    sbom.components
        .iter()
        .map(|c| c.reference.as_str())
        .filter(|r| !depended.contains(r))
        .collect()
}

fn depends_map(sbom: &Sbom) -> BTreeMap<&str, Vec<&str>> {
    let mut map: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (from, to) in &sbom.dependencies {
        map.entry(from.as_str()).or_default().push(to.as_str());
    }
    map
}

/// SPDX license ids CycloneDX may carry as `license.id`; any other value goes in `name`, which
/// the schema accepts as free text.
const COMMON_SPDX_IDS: [&str; 18] = [
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "MPL-2.0",
    "Unlicense",
    "0BSD",
    "CC0-1.0",
    "GPL-2.0-only",
    "GPL-3.0-only",
    "LGPL-2.1-only",
    "LGPL-3.0-only",
    "AGPL-3.0-only",
    "EPL-2.0",
    "Zlib",
    "BSL-1.0",
    "Python-2.0",
];

fn is_compound(l: &str) -> bool {
    l.contains(" AND ") || l.contains(" OR ") || l.contains(" WITH ")
}

/// A bare SPDX identifier: one token of letters, digits, dots, plus and hyphens.
fn is_spdx_id(l: &str) -> bool {
    COMMON_SPDX_IDS.contains(&l)
        || (!l.is_empty()
            && l.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-')))
}

/// CycloneDX allows either one `expression` entry or any number of `license` entries, never
/// both, so a lone compound licence is an expression and every other shape is a list.
fn cdx_licenses(licenses: &[String]) -> Vec<Value> {
    if let [only] = licenses
        && is_compound(only)
    {
        return vec![json!({ "expression": only })];
    }
    licenses
        .iter()
        .map(|l| {
            if is_spdx_id(l) && !is_compound(l) {
                json!({ "license": { "id": l } })
            } else {
                json!({ "license": { "name": l } })
            }
        })
        .collect()
}

fn license_ref(name: &str) -> String {
    let tail: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    format!("LicenseRef-{tail}")
}

/// The `licenseDeclared` of a package: ids as they are, compound expressions in parentheses,
/// free-text names as `LicenseRef-` entries (recorded in `extracted`).
fn spdx_declared(licenses: &[String], extracted: &mut BTreeMap<String, String>) -> String {
    if licenses.is_empty() {
        return NOASSERTION.to_string();
    }
    let parts: Vec<String> = licenses
        .iter()
        .map(|l| {
            if is_compound(l) {
                format!("({l})")
            } else if is_spdx_id(l) {
                l.clone()
            } else {
                let id = license_ref(l);
                extracted.insert(id.clone(), l.clone());
                id
            }
        })
        .collect();
    parts.join(" AND ")
}

/// A CycloneDX 1.5 document. `created_unix` stamps it; the serial number is derived from the
/// content, so the same bill always gets the same one.
#[must_use]
pub fn to_cyclonedx(sbom: &Sbom, tool_version: &str, created_unix: i64) -> Value {
    let deps = depends_map(sbom);
    let root_ref = format!("root:{}", sbom.name);
    let components: Vec<Value> = sbom
        .components
        .iter()
        .map(|c| {
            let mut v = json!({
                "type": "library",
                "bom-ref": c.reference,
                "name": c.name,
                "version": c.version,
            });
            if let Some(purl) = &c.purl {
                v["purl"] = json!(purl);
            }
            if !c.licenses.is_empty() {
                v["licenses"] = Value::Array(cdx_licenses(&c.licenses));
            }
            if let Some((alg, content)) = &c.hash {
                v["hashes"] = json!([{ "alg": alg, "content": content }]);
            }
            v
        })
        .collect();
    let mut dependencies = vec![json!({
        "ref": root_ref,
        "dependsOn": top_level(sbom),
    })];
    for c in &sbom.components {
        dependencies.push(json!({
            "ref": c.reference,
            "dependsOn": deps.get(c.reference.as_str()).cloned().unwrap_or_default(),
        }));
    }
    let seed = serde_json::to_vec(&components).unwrap_or_default();
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": format!("urn:uuid:{}", uuid_from(&[sbom.name.as_bytes(), &seed].concat())),
        "version": 1,
        "metadata": {
            "timestamp": rfc3339_utc(created_unix),
            "tools": { "components": [{ "type": "application", "name": "penta", "version": tool_version }] },
            "component": { "type": "application", "bom-ref": root_ref, "name": sbom.name },
        },
        "components": components,
        "dependencies": dependencies,
    })
}

fn spdx_hash_name(alg: &str) -> Option<&'static str> {
    match alg {
        "SHA-1" => Some("SHA1"),
        "SHA-256" => Some("SHA256"),
        "SHA-384" => Some("SHA384"),
        "SHA-512" => Some("SHA512"),
        _ => None,
    }
}

fn spdx_id(index: usize) -> String {
    format!("SPDXRef-Package-{index}")
}

/// An SPDX 2.3 JSON document.
#[must_use]
pub fn to_spdx(sbom: &Sbom, tool_version: &str, created_unix: i64) -> Value {
    let ids: BTreeMap<&str, String> = sbom
        .components
        .iter()
        .enumerate()
        .map(|(i, c)| (c.reference.as_str(), spdx_id(i)))
        .collect();
    let mut packages = vec![json!({
        "SPDXID": "SPDXRef-Root",
        "name": sbom.name,
        "downloadLocation": NOASSERTION,
        "filesAnalyzed": false,
        "licenseConcluded": NOASSERTION,
        "licenseDeclared": NOASSERTION,
        "copyrightText": NOASSERTION,
    })];
    let mut extracted: BTreeMap<String, String> = BTreeMap::new();
    for (i, c) in sbom.components.iter().enumerate() {
        let declared = spdx_declared(&c.licenses, &mut extracted);
        let mut p = json!({
            "SPDXID": spdx_id(i),
            "name": c.name,
            "versionInfo": c.version,
            "downloadLocation": NOASSERTION,
            "filesAnalyzed": false,
            "licenseConcluded": NOASSERTION,
            "licenseDeclared": declared,
            "copyrightText": NOASSERTION,
        });
        if let Some(purl) = &c.purl {
            p["externalRefs"] = json!([{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": purl,
            }]);
        }
        if let Some((alg, value)) = &c.hash
            && let Some(name) = spdx_hash_name(alg)
        {
            p["checksums"] = json!([{ "algorithm": name, "checksumValue": value }]);
        }
        packages.push(p);
    }
    let mut relationships = vec![json!({
        "spdxElementId": "SPDXRef-DOCUMENT",
        "relationshipType": "DESCRIBES",
        "relatedSpdxElement": "SPDXRef-Root",
    })];
    for top in top_level(sbom) {
        if let Some(id) = ids.get(top) {
            relationships.push(json!({
                "spdxElementId": "SPDXRef-Root",
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": id,
            }));
        }
    }
    for (from, to) in &sbom.dependencies {
        if let (Some(f), Some(t)) = (ids.get(from.as_str()), ids.get(to.as_str())) {
            relationships.push(json!({
                "spdxElementId": f,
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": t,
            }));
        }
    }
    let seed = serde_json::to_vec(&packages).unwrap_or_default();
    let uuid = uuid_from(&[sbom.name.as_bytes(), &seed].concat());
    let safe_name: String = sbom
        .name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let mut doc = json!({
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": sbom.name,
        "documentNamespace": format!("https://spdx.org/spdxdocs/{safe_name}-{uuid}"),
        "creationInfo": {
            "created": rfc3339_utc(created_unix),
            "creators": [format!("Tool: penta-{tool_version}")],
        },
        "packages": packages,
        "relationships": relationships,
    });
    if !extracted.is_empty() {
        doc["hasExtractedLicensingInfos"] = Value::Array(
            extracted
                .into_iter()
                .map(|(id, name)| json!({ "licenseId": id, "extractedText": name, "name": name }))
                .collect(),
        );
    }
    doc
}

/// The packages and dependency edges of an SPDX 2.3 JSON document.
pub fn parse_spdx(raw: &str) -> Result<Sbom, String> {
    let v: Value = serde_json::from_str(raw).map_err(|e| format!("Invalid SPDX JSON: {e}"))?;
    let version = v
        .get("spdxVersion")
        .and_then(Value::as_str)
        .ok_or("Invalid SPDX JSON: missing `spdxVersion`")?;
    if !version.starts_with("SPDX-2.") {
        return Err(format!(
            "Unsupported SPDX version `{version}`; read SPDX 2.x"
        ));
    }
    let name = v
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("spdx-document")
        .to_string();
    let packages = v
        .get("packages")
        .and_then(Value::as_array)
        .ok_or("Invalid SPDX JSON: missing `packages`")?;
    // The package a document describes is its subject, not a dependency.
    let described: BTreeSet<&str> = v
        .get("documentDescribes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .chain(
            v.get("relationships")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter(|r| r.get("relationshipType").and_then(Value::as_str) == Some("DESCRIBES"))
                .filter_map(|r| r.get("relatedSpdxElement").and_then(Value::as_str)),
        )
        .collect();
    let mut components = Vec::new();
    let extracted: Vec<(String, String)> = v
        .get("hasExtractedLicensingInfos")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|e| {
            Some((
                e.get("licenseId")?.as_str()?.to_string(),
                e.get("name")
                    .or_else(|| e.get("extractedText"))?
                    .as_str()?
                    .to_string(),
            ))
        })
        .collect();
    let mut by_spdx: BTreeMap<String, String> = BTreeMap::new();
    for p in packages.iter().take(MAX_SBOM_COMPONENTS) {
        let (Some(id), Some(pname)) = (
            p.get("SPDXID").and_then(Value::as_str),
            p.get("name").and_then(Value::as_str),
        ) else {
            continue;
        };
        let purl = p
            .get("externalRefs")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .find(|r| r.get("referenceType").and_then(Value::as_str) == Some("purl"))
            .and_then(|r| r.get("referenceLocator").and_then(Value::as_str))
            .map(str::to_string);
        let version = p
            .get("versionInfo")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let reference = purl.clone().unwrap_or_else(|| {
            if version.is_empty() {
                format!("pkg:generic/{pname}")
            } else {
                format!("pkg:generic/{pname}@{version}")
            }
        });
        by_spdx.insert(id.to_string(), reference.clone());
        if described.contains(id) {
            continue;
        }
        let licenses = ["licenseDeclared", "licenseConcluded"]
            .iter()
            .filter_map(|k| p.get(*k).and_then(Value::as_str))
            .find(|l| *l != NOASSERTION && *l != "NONE")
            .map(|l| {
                // `LicenseRef-` ids stand for the free-text names the document lists.
                let mut text = l.to_string();
                for (id, name) in &extracted {
                    text = text.replace(id.as_str(), name);
                }
                vec![text]
            })
            .unwrap_or_default();
        let hash = p
            .get("checksums")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .find_map(|c| {
                let alg = match c.get("algorithm")?.as_str()? {
                    "SHA1" => "SHA-1",
                    "SHA256" => "SHA-256",
                    "SHA384" => "SHA-384",
                    "SHA512" => "SHA-512",
                    _ => return None,
                };
                Some((
                    alg.to_string(),
                    c.get("checksumValue")?.as_str()?.to_ascii_lowercase(),
                ))
            });
        components.push(SbomComponent {
            reference,
            name: pname.to_string(),
            version,
            purl,
            licenses,
            hash,
        });
    }
    let mut dependencies = Vec::new();
    for r in v
        .get("relationships")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let (Some(kind), Some(a), Some(b)) = (
            r.get("relationshipType").and_then(Value::as_str),
            r.get("spdxElementId").and_then(Value::as_str),
            r.get("relatedSpdxElement").and_then(Value::as_str),
        ) else {
            continue;
        };
        let (from, to) = match kind {
            "DEPENDS_ON" => (a, b),
            "DEPENDENCY_OF" => (b, a),
            _ => continue,
        };
        if let (Some(f), Some(t)) = (by_spdx.get(from), by_spdx.get(to))
            && !described.contains(from)
            && !described.contains(to)
        {
            dependencies.push((f.clone(), t.clone()));
        }
    }
    Ok(Sbom {
        name,
        components,
        dependencies,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn sample() -> Sbom {
        Sbom {
            name: "shop".to_string(),
            components: vec![
                SbomComponent {
                    reference: "pkg:npm/express@4.17.1".to_string(),
                    name: "express".to_string(),
                    version: "4.17.1".to_string(),
                    purl: Some("pkg:npm/express@4.17.1".to_string()),
                    licenses: vec!["MIT".to_string()],
                    hash: Some(("SHA-512".to_string(), "ab".repeat(64))),
                },
                SbomComponent {
                    reference: "pkg:npm/qs@6.7.0".to_string(),
                    name: "qs".to_string(),
                    version: "6.7.0".to_string(),
                    purl: Some("pkg:npm/qs@6.7.0".to_string()),
                    licenses: vec!["BSD-3-Clause".to_string(), "Custom Terms".to_string()],
                    hash: None,
                },
            ],
            dependencies: vec![(
                "pkg:npm/express@4.17.1".to_string(),
                "pkg:npm/qs@6.7.0".to_string(),
            )],
        }
    }

    #[test]
    fn cyclonedx_has_purls_hashes_licenses_and_the_graph() {
        let doc = to_cyclonedx(&sample(), "1.0.0", 1_700_000_000);
        assert_eq!(doc["bomFormat"], "CycloneDX");
        assert_eq!(doc["specVersion"], "1.5");
        assert_eq!(doc["metadata"]["timestamp"], "2023-11-14T22:13:20Z");
        assert!(
            doc["serialNumber"]
                .as_str()
                .unwrap()
                .starts_with("urn:uuid:")
        );
        let express = &doc["components"][0];
        assert_eq!(express["purl"], "pkg:npm/express@4.17.1");
        assert_eq!(express["hashes"][0]["alg"], "SHA-512");
        assert_eq!(express["licenses"][0]["license"]["id"], "MIT");
        assert_eq!(
            doc["components"][1]["licenses"][1]["license"]["name"],
            "Custom Terms"
        );
        let deps = doc["dependencies"].as_array().unwrap();
        let of = |r: &str| deps.iter().find(|d| d["ref"] == r).unwrap()["dependsOn"].clone();
        assert_eq!(of("root:shop"), json!(["pkg:npm/express@4.17.1"]));
        assert_eq!(of("pkg:npm/express@4.17.1"), json!(["pkg:npm/qs@6.7.0"]));
        assert_eq!(doc, to_cyclonedx(&sample(), "1.0.0", 1_700_000_000));
    }

    #[test]
    fn spdx_round_trips_packages_licenses_hashes_and_edges() {
        let doc = to_spdx(&sample(), "1.0.0", 1_700_000_000);
        assert_eq!(doc["spdxVersion"], "SPDX-2.3");
        assert_eq!(doc["dataLicense"], "CC0-1.0");
        assert_eq!(
            doc["packages"][1]["externalRefs"][0]["referenceType"],
            "purl"
        );
        let back = parse_spdx(&doc.to_string()).unwrap();
        assert_eq!(back.name, "shop");
        assert_eq!(
            back.components.len(),
            2,
            "the described root is not a component"
        );
        assert_eq!(
            back.components[0].purl.as_deref(),
            Some("pkg:npm/express@4.17.1")
        );
        assert_eq!(back.components[0].licenses, ["MIT"]);
        assert_eq!(back.components[0].hash, sample().components[0].hash);
        assert_eq!(
            back.components[1].licenses,
            ["BSD-3-Clause AND Custom Terms"]
        );
        assert_eq!(back.dependencies, sample().dependencies);
    }

    #[test]
    fn licences_are_written_in_the_shape_each_format_allows() {
        let mut sbom = sample();
        sbom.components[0].licenses = vec!["MIT OR Apache-2.0".to_string()];
        sbom.components[1].licenses = vec![
            "BSD-3-Clause".to_string(),
            "Custom Terms".to_string(),
            "GPL-2.0-only WITH Classpath-exception-2.0".to_string(),
        ];
        let cdx = to_cyclonedx(&sbom, "1.0.0", 1_700_000_000);
        // A lone compound licence is an expression, alone.
        assert_eq!(
            cdx["components"][0]["licenses"],
            json!([{ "expression": "MIT OR Apache-2.0" }])
        );
        // Several licences are all `license` entries; none is an expression.
        let many = cdx["components"][1]["licenses"].as_array().unwrap();
        assert_eq!(many.len(), 3);
        assert!(
            many.iter()
                .all(|l| l.get("license").is_some() && l.get("expression").is_none())
        );
        assert_eq!(many[1]["license"]["name"], "Custom Terms");

        let spdx = to_spdx(&sbom, "1.0.0", 1_700_000_000);
        assert_eq!(
            spdx["packages"][1]["licenseDeclared"],
            "(MIT OR Apache-2.0)"
        );
        assert_eq!(
            spdx["packages"][2]["licenseDeclared"],
            "BSD-3-Clause AND LicenseRef-Custom-Terms AND (GPL-2.0-only WITH Classpath-exception-2.0)"
        );
        assert_eq!(
            spdx["hasExtractedLicensingInfos"][0]["licenseId"],
            "LicenseRef-Custom-Terms"
        );
        // The root package carries the fields SPDX 2.3 requires of every package.
        for key in ["licenseConcluded", "licenseDeclared", "copyrightText"] {
            assert_eq!(spdx["packages"][0][key], "NOASSERTION", "{key}");
        }
        // And the free-text name survives a round trip.
        let back = parse_spdx(&spdx.to_string()).unwrap();
        assert!(
            back.components[1].licenses[0].contains("Custom Terms"),
            "{:?}",
            back.components[1].licenses
        );
    }

    #[test]
    fn spdx_reader_refuses_other_documents() {
        assert!(parse_spdx("{}").is_err());
        assert!(parse_spdx(r#"{"spdxVersion":"SPDX-3.0","packages":[]}"#).is_err());
        assert!(parse_spdx("not json").is_err());
    }

    #[test]
    fn dependency_of_relationships_point_the_right_way() {
        let doc = r#"{"spdxVersion":"SPDX-2.3","name":"x","packages":[
          {"SPDXID":"SPDXRef-A","name":"a","versionInfo":"1"},
          {"SPDXID":"SPDXRef-B","name":"b","versionInfo":"2"}],
          "relationships":[{"spdxElementId":"SPDXRef-B","relationshipType":"DEPENDENCY_OF","relatedSpdxElement":"SPDXRef-A"}]}"#;
        let sbom = parse_spdx(doc).unwrap();
        assert_eq!(
            sbom.dependencies,
            [("pkg:generic/a@1".to_string(), "pkg:generic/b@2".to_string())]
        );
    }
}
