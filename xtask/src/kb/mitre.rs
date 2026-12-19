//! Parsers for the MITRE feeds (CWE, CAPEC, ATT&CK, D3FEND, ATLAS).

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;

use serde_json::Value;

use super::csv::Table;
use super::fetch::Feeds;
use super::{Record, SetInfo};

const CWE_VIEWS: &[&str] = &["1000"];
const ATTACK_VERSION: &str = "20.1";
const ATLAS_TAG: &str = "v2026.11";
const CLOUD_PLATFORMS: &[&str] = &[
    "IaaS",
    "SaaS",
    "Office Suite",
    "Identity Provider",
    "Office 365",
    "Azure AD",
    "Google Workspace",
];

pub(crate) fn parse_all(
    feeds: &Feeds,
    records: &mut Vec<Record>,
    sets: &mut Vec<SetInfo>,
) -> Result<(), String> {
    // CWE
    let mut csvs = Vec::new();
    let mut cwe_feeds = Vec::new();
    for view in CWE_VIEWS {
        let url = format!("https://cwe.mitre.org/data/csv/{view}.csv.zip");
        let zip = feeds.bytes(&format!("cwe-{view}.csv.zip"), &url)?;
        csvs.push(unzip_first(&zip)?);
        cwe_feeds.push(url);
    }
    let version_url = "https://cwe-api.mitre.org/api/v1/cwe/version";
    let version_json: Value = serde_json::from_str(&feeds.text("cwe-version.json", version_url)?)
        .map_err(|e| e.to_string())?;
    let cwe_version = version_json["ContentVersion"]
        .as_str()
        .ok_or("CWE version response has no ContentVersion")?
        .to_string();
    cwe_feeds.push(version_url.to_string());
    let csv_refs: Vec<&str> = csvs.iter().map(String::as_str).collect();
    records.extend(parse_cwe(&csv_refs));
    sets.push(SetInfo {
        set: "cwe",
        name: "Common Weakness Enumeration (weaknesses, research concepts view)",
        source: "https://cwe.mitre.org/",
        feeds: cwe_feeds,
        version: cwe_version,
        pin: None,
        license: "MITRE CWE Terms of Use",
        license_file: "licenses/cwe.txt",
        attribution: "CWE is a trademark of The MITRE Corporation. Copyright (c) 2006-2026, The MITRE Corporation. Used under the CWE Terms of Use, https://cwe.mitre.org/about/termsofuse.html",
    });

    // CAPEC
    let capec_url = "https://capec.mitre.org/data/csv/1000.csv.zip";
    let zip = feeds.bytes("capec-1000.csv.zip", capec_url)?;
    records.extend(parse_capec(&unzip_first(&zip)?));
    let capec_xml_url = "https://capec.mitre.org/data/xml/capec_latest.xml";
    let head = feeds.head("capec-head.xml", capec_xml_url, 4096)?;
    let capec_version = xml_attr(&head, "Version").ok_or("CAPEC feed header has no Version")?;
    sets.push(SetInfo {
        set: "capec",
        name: "Common Attack Pattern Enumeration and Classification",
        source: "https://capec.mitre.org/",
        feeds: vec![capec_url.to_string(), capec_xml_url.to_string()],
        version: capec_version,
        pin: None,
        license: "MITRE CAPEC Terms of Use",
        license_file: "licenses/capec.txt",
        attribution: "CAPEC is a trademark of The MITRE Corporation. Copyright (c) 2007-2026, The MITRE Corporation. Used under the CAPEC Terms of Use, https://capec.mitre.org/about/termsofuse.html",
    });

    // ATT&CK
    for (set, domain, name) in [
        ("attack_enterprise", "enterprise", "MITRE ATT&CK Enterprise"),
        ("attack_mobile", "mobile", "MITRE ATT&CK Mobile"),
        ("attack_ics", "ics", "MITRE ATT&CK ICS"),
    ] {
        let url = format!(
            "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/{domain}-attack/{domain}-attack-{ATTACK_VERSION}.json"
        );
        let bundle: Value = serde_json::from_str(
            &feeds.text(&format!("attack-{domain}-{ATTACK_VERSION}.json"), &url)?,
        )
        .map_err(|e| format!("{url}: {e}"))?;
        let (recs, version) = parse_attack(&bundle, set)?;
        records.extend(recs);
        sets.push(SetInfo {
            set,
            name,
            source: "https://attack.mitre.org/",
            feeds: vec![url],
            version,
            pin: None,
            license: "MITRE ATT&CK Terms of Use",
            license_file: "licenses/attack.txt",
            attribution: "(c) 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. ATT&CK is a registered trademark of The MITRE Corporation.",
        });
    }
    sets.push(SetInfo {
        set: "attack_cloud",
        name: "MITRE ATT&CK Cloud (Enterprise techniques for IaaS, SaaS, Office Suite and Identity Provider)",
        source: "https://attack.mitre.org/matrices/enterprise/cloud/",
        feeds: sets
            .iter()
            .find(|s| s.set == "attack_enterprise")
            .map(|s| s.feeds.clone())
            .unwrap_or_default(),
        version: sets
            .iter()
            .find(|s| s.set == "attack_enterprise")
            .map(|s| s.version.clone())
            .unwrap_or_default(),
        pin: None,
        license: "MITRE ATT&CK Terms of Use",
        license_file: "licenses/attack.txt",
        attribution: "(c) 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. ATT&CK is a registered trademark of The MITRE Corporation.",
    });

    // D3FEND
    let onto_url = "https://d3fend.mitre.org/ontologies/d3fend.json";
    let map_url = "https://d3fend.mitre.org/resources/d3fend-full-mappings.csv";
    let onto: Value = serde_json::from_str(&feeds.text("d3fend.json", onto_url)?)
        .map_err(|e| format!("{onto_url}: {e}"))?;
    let mappings = feeds.text("d3fend-full-mappings.csv", map_url)?;
    let (recs, version) = parse_d3fend(&onto, &mappings)?;
    records.extend(recs);
    sets.push(SetInfo {
        set: "d3fend",
        name: "MITRE D3FEND",
        source: "https://d3fend.mitre.org/",
        feeds: vec![onto_url.to_string(), map_url.to_string()],
        version,
        pin: None,
        license: "MIT",
        license_file: "licenses/d3fend.txt",
        attribution: "D3FEND is a trademark of The MITRE Corporation. Copyright (c) 2022 The MITRE Corporation, MIT License.",
    });

    // ATLAS
    let atlas_url = format!(
        "https://raw.githubusercontent.com/mitre-atlas/atlas-data/{ATLAS_TAG}/dist/v6/ATLAS-{}.yaml",
        ATLAS_TAG.trim_start_matches('v')
    );
    let atlas: Value = serde_yaml_ng::from_str(&feeds.text("atlas.yaml", &atlas_url)?)
        .map_err(|e| format!("{atlas_url}: {e}"))?;
    let (recs, version) = parse_atlas(&atlas)?;
    records.extend(recs);
    sets.push(SetInfo {
        set: "atlas",
        name: "MITRE ATLAS",
        source: "https://atlas.mitre.org/",
        feeds: vec![atlas_url],
        version,
        pin: Some(ATLAS_TAG.to_string()),
        license: "Apache-2.0",
        license_file: "licenses/atlas.txt",
        attribution: "Copyright 2021-2026 MITRE, Apache License 2.0. ATLAS is a trademark of The MITRE Corporation.",
    });
    Ok(())
}

fn unzip_first(zip: &[u8]) -> Result<String, String> {
    let mut archive =
        zip::ZipArchive::new(std::io::Cursor::new(zip)).map_err(|e| format!("bad zip: {e}"))?;
    let mut file = archive.by_index(0).map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    file.read_to_end(&mut raw).map_err(|e| e.to_string())?;
    Ok(String::from_utf8_lossy(&raw).into_owned())
}

/// Value of attribute `name` on the first element of an XML header.
fn xml_attr(xml: &str, name: &str) -> Option<String> {
    let key = format!("{name}=\"");
    let at = xml.find(&key)?;
    let rest = &xml[at + key.len()..];
    Some(rest[..rest.find('"')?].to_string())
}

/// `"::A:b:C:d::E:f::"` entries as lists of alternating key/value tokens.
fn mitre_entries(cell: &str) -> impl Iterator<Item = BTreeMap<&str, &str>> {
    cell.split("::").filter(|s| !s.is_empty()).map(|entry| {
        let toks: Vec<&str> = entry.split(':').collect();
        toks.chunks(2)
            .filter(|c| c.len() == 2)
            .map(|c| (c[0], c[1]))
            .collect()
    })
}

pub(crate) fn parse_cwe(csvs: &[&str]) -> Vec<Record> {
    let mut by_id: BTreeMap<String, Record> = BTreeMap::new();
    for csv in csvs {
        let table = Table::parse(csv);
        let (Some(id), Some(name), Some(desc)) = (
            table.col("CWE-ID"),
            table.col("Name"),
            table.col("Description"),
        ) else {
            continue;
        };
        let status = table.col("Status");
        let related = table.col("Related Weaknesses");
        let patterns = table.col("Related Attack Patterns");
        for row in &table.rows {
            let raw_id = Table::cell(row, id).trim();
            if raw_id.is_empty() || status.is_some_and(|s| Table::cell(row, s) == "Deprecated") {
                continue;
            }
            let cwe = format!("CWE-{raw_id}");
            let mut rec = Record::new(
                "cwe",
                cwe.clone(),
                Table::cell(row, name),
                Table::cell(row, desc),
            );
            if let Some(c) = related {
                for e in mitre_entries(Table::cell(row, c)) {
                    if e.get("NATURE") == Some(&"ChildOf")
                        && let Some(parent) = e.get("CWE ID")
                    {
                        rec.link("child_of", "cwe", format!("CWE-{parent}"));
                    }
                }
            }
            if let Some(c) = patterns {
                for n in Table::cell(row, c).split("::").filter(|s| !s.is_empty()) {
                    rec.link("attack_pattern", "capec", format!("CAPEC-{n}"));
                }
            }
            match by_id.get_mut(&cwe) {
                Some(existing) => existing.rel.extend(rec.rel),
                None => {
                    by_id.insert(cwe, rec);
                }
            }
        }
    }
    by_id.into_values().collect()
}

pub(crate) fn parse_capec(csv: &str) -> Vec<Record> {
    let table = Table::parse(csv);
    let (Some(id), Some(name), Some(desc)) =
        (table.col("ID"), table.col("Name"), table.col("Description"))
    else {
        return Vec::new();
    };
    let status = table.col("Status");
    let related = table.col("Related Attack Patterns");
    let weaknesses = table.col("Related Weaknesses");
    let taxonomy = table.col("Taxonomy Mappings");
    let mut out = Vec::new();
    for row in &table.rows {
        let raw_id = Table::cell(row, id).trim();
        if raw_id.is_empty() || status.is_some_and(|s| Table::cell(row, s) == "Deprecated") {
            continue;
        }
        let mut rec = Record::new(
            "capec",
            format!("CAPEC-{raw_id}"),
            Table::cell(row, name),
            Table::cell(row, desc),
        );
        if let Some(c) = related {
            for e in mitre_entries(Table::cell(row, c)) {
                if e.get("NATURE") == Some(&"ChildOf")
                    && let Some(parent) = e.get("CAPEC ID")
                {
                    rec.link("child_of", "capec", format!("CAPEC-{parent}"));
                }
            }
        }
        if let Some(c) = weaknesses {
            for n in Table::cell(row, c).split("::").filter(|s| !s.is_empty()) {
                rec.link("related_weakness", "cwe", format!("CWE-{n}"));
            }
        }
        if let Some(c) = taxonomy {
            for e in mitre_entries(Table::cell(row, c)) {
                if e.get("TAXONOMY NAME") == Some(&"ATTACK")
                    && let Some(n) = e.get("ENTRY ID")
                {
                    rec.link("technique", "attack", format!("T{n}"));
                }
            }
        }
        out.push(rec);
    }
    out
}

fn flag(obj: &Value, key: &str) -> bool {
    obj.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn attack_id(obj: &Value) -> Option<&str> {
    obj["external_references"]
        .as_array()?
        .iter()
        .find(|r| r["source_name"] == "mitre-attack")
        .and_then(|r| r["external_id"].as_str())
}

/// Techniques, tactics and mitigations of one ATT&CK domain bundle, plus the bundle version.
pub(crate) fn parse_attack(
    bundle: &Value,
    set: &'static str,
) -> Result<(Vec<Record>, String), String> {
    let objects = bundle["objects"]
        .as_array()
        .ok_or("STIX bundle has no objects")?;
    let version = objects
        .iter()
        .find(|o| o["type"] == "x-mitre-collection")
        .and_then(|o| o["x_mitre_version"].as_str())
        .ok_or("STIX bundle has no x-mitre-collection version")?
        .to_string();
    let mut records: BTreeMap<String, Record> = BTreeMap::new();
    let mut ids: BTreeMap<&str, String> = BTreeMap::new();
    for o in objects {
        let kind = o["type"].as_str().unwrap_or("");
        if !matches!(
            kind,
            "attack-pattern" | "x-mitre-tactic" | "course-of-action"
        ) || flag(o, "revoked")
            || flag(o, "x_mitre_deprecated")
        {
            continue;
        }
        let (Some(id), Some(stix), Some(name)) =
            (attack_id(o), o["id"].as_str(), o["name"].as_str())
        else {
            continue;
        };
        let mut rec = Record::new(
            set,
            id.to_string(),
            name,
            o["description"].as_str().unwrap_or(""),
        );
        if kind == "attack-pattern" {
            rec.cloud = o["x_mitre_platforms"].as_array().is_some_and(|p| {
                p.iter()
                    .filter_map(Value::as_str)
                    .any(|p| CLOUD_PLATFORMS.contains(&p))
            });
        }
        ids.insert(stix, id.to_string());
        records.insert(id.to_string(), rec);
    }
    for o in objects.iter().filter(|o| o["type"] == "relationship") {
        let (Some(kind), Some(src), Some(dst)) = (
            o["relationship_type"].as_str(),
            o["source_ref"].as_str(),
            o["target_ref"].as_str(),
        ) else {
            continue;
        };
        let (Some(src), Some(dst)) = (ids.get(src), ids.get(dst)) else {
            continue;
        };
        let rel = match kind {
            "subtechnique-of" => "child_of",
            "mitigates" => "mitigates",
            _ => continue,
        };
        if let Some(rec) = records.get_mut(src) {
            rec.link(rel, set, dst.clone());
        }
    }
    Ok((records.into_values().collect(), version))
}

/// Copy of the Enterprise records that belong to the Cloud matrix, with their relations re-pointed
/// at the Cloud copies where those exist.
pub(crate) fn cloud_records(records: &[Record]) -> Vec<Record> {
    let cloud: BTreeSet<&str> = records
        .iter()
        .filter(|r| r.set == "attack_enterprise" && r.cloud)
        .map(|r| r.id.as_str())
        .collect();
    records
        .iter()
        .filter(|r| r.set == "attack_enterprise" && r.cloud)
        .map(|r| {
            let mut copy = r.clone();
            copy.set = "attack_cloud";
            for rel in &mut copy.rel {
                if rel.set == "attack_enterprise" && cloud.contains(rel.id.as_str()) {
                    rel.set = "attack_cloud";
                }
            }
            copy
        })
        .collect()
}

fn local_name(iri: &str) -> &str {
    iri.rsplit(['#', '/']).next().unwrap_or(iri)
}

/// Defensive techniques with their ATT&CK counters, and the ontology version.
pub(crate) fn parse_d3fend(
    ontology: &Value,
    mappings_csv: &str,
) -> Result<(Vec<Record>, String), String> {
    let graph = ontology["@graph"]
        .as_array()
        .ok_or("D3FEND ontology has no @graph")?;
    let version = graph
        .iter()
        .find(|n| n["@type"] == "owl:Ontology")
        .and_then(|n| {
            n["owl:versionInfo"]
                .as_str()
                .map(str::to_string)
                .or_else(|| {
                    n["owl:versionIRI"]["@id"]
                        .as_str()
                        .and_then(|i| i.split('/').rev().nth(1))
                        .map(str::to_string)
                })
        })
        .ok_or("D3FEND ontology has no version")?;
    let mut records: BTreeMap<String, Record> = BTreeMap::new();
    let mut by_local: BTreeMap<String, String> = BTreeMap::new();
    for n in graph {
        let (Some(id), Some(label), Some(iri)) = (
            n["d3f:d3fend-id"].as_str(),
            n["rdfs:label"].as_str(),
            n["@id"].as_str(),
        ) else {
            continue;
        };
        by_local.insert(iri.trim_start_matches("d3f:").to_string(), id.to_string());
        records.insert(
            id.to_string(),
            Record::new(
                "d3fend",
                id.to_string(),
                label,
                n["d3f:definition"].as_str().unwrap_or(""),
            ),
        );
    }
    let table = Table::parse(mappings_csv);
    let (Some(def), Some(off)) = (table.col("def_tech"), table.col("off_tech")) else {
        return Err("D3FEND mappings have no def_tech/off_tech columns".to_string());
    };
    let mut pairs: BTreeSet<(String, String)> = BTreeSet::new();
    for row in &table.rows {
        let (d, o) = (
            local_name(Table::cell(row, def)),
            local_name(Table::cell(row, off)),
        );
        if let (Some(d3), true) = (by_local.get(d), o.starts_with('T')) {
            pairs.insert((d3.clone(), o.to_string()));
        }
    }
    for (d3, technique) in pairs {
        if let Some(rec) = records.get_mut(&d3) {
            rec.link("counters", "attack", technique);
        }
    }
    Ok((records.into_values().collect(), version))
}

/// ATLAS tactics, techniques and mitigations, and the collection version.
pub(crate) fn parse_atlas(doc: &Value) -> Result<(Vec<Record>, String), String> {
    let version = doc["collection"]["version"]
        .as_str()
        .ok_or("ATLAS data has no collection version")?
        .to_string();
    let mut records: BTreeMap<String, Record> = BTreeMap::new();
    for key in ["tactics", "techniques", "mitigations"] {
        let Some(map) = doc[key].as_object() else {
            continue;
        };
        for (id, o) in map {
            let mut rec = Record::new(
                "atlas",
                id.clone(),
                o["name"].as_str().unwrap_or(id),
                o["description"].as_str().unwrap_or(""),
            );
            if key == "techniques"
                && let Some((parent, _)) = id.rsplit_once('.')
                && parent
                    .rsplit('.')
                    .next()
                    .is_some_and(|p| p.starts_with('T'))
            {
                rec.link("child_of", "atlas", parent.to_string());
            }
            records.insert(id.clone(), rec);
        }
    }
    if let Some(rels) = doc["relationships"].as_object() {
        for (source, kinds) in rels {
            for edge in kinds["mitigates"].as_array().into_iter().flatten() {
                if let (Some(rec), Some(target)) =
                    (records.get_mut(source), edge["target"].as_str())
                {
                    rec.link("mitigates", "atlas", target.to_string());
                }
            }
        }
    }
    Ok((records.into_values().collect(), version))
}
