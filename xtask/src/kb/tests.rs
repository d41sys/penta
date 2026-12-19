use serde_json::json;

use super::*;
use crate::kb::{mitre, owasp};

type TestResult = Result<(), String>;

const CWE_CSV: &str = "CWE-ID,Name,Weakness Abstraction,Status,Description,Related Weaknesses,Related Attack Patterns\n\
79,\"Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')\",Base,Stable,\"The product does not neutralize user input. It then serves it.\",::NATURE:ChildOf:CWE ID:74:VIEW ID:1000:ORDINAL:Primary::NATURE:PeerOf:CWE ID:352:VIEW ID:1000::,::63::209::\n\
74,Injection,Class,Draft,\"Special elements are not neutralized.\",::NATURE:ChildOf:CWE ID:707:VIEW ID:1000::,::\n\
707,Improper Neutralization,Pillar,Incomplete,\"Messages are not neutralized.\",::,::\n\
1,Old,Base,Deprecated,\"Gone.\",::,::\n";

const CAPEC_CSV: &str = "'ID,Name,Abstraction,Status,Description,Related Attack Patterns,Related Weaknesses,Taxonomy Mappings\n\
63,Cross-Site Scripting (XSS),Standard,Stable,\"An attacker embeds script.\",::NATURE:ChildOf:CAPEC ID:242::,::79::,\n\
209,XSS Using MIME Type Mismatch,Detailed,Draft,\"MIME confusion.\",::NATURE:ChildOf:CAPEC ID:63::,::79::,::TAXONOMY NAME:ATTACK:ENTRY ID:1190:ENTRY NAME:Exploit Public-Facing Application::TAXONOMY NAME:WASC:ENTRY ID:8::\n\
242,Code Injection,Meta,Draft,\"Inject code.\",::,::,\n";

fn stix() -> Value {
    json!({"type": "bundle", "objects": [
        {"type": "x-mitre-collection", "x_mitre_version": "20.1"},
        {"type": "attack-pattern", "id": "attack-pattern--1", "name": "Exploit Public-Facing Application",
         "description": "Adversaries may <code>exploit</code> a weakness. (Citation: Foo)\n\nSecond paragraph.",
         "x_mitre_platforms": ["Windows", "IaaS"],
         "external_references": [{"source_name": "mitre-attack", "external_id": "T1190"}]},
        {"type": "attack-pattern", "id": "attack-pattern--2", "name": "Revoked", "revoked": true,
         "external_references": [{"source_name": "mitre-attack", "external_id": "T9999"}]},
        {"type": "attack-pattern", "id": "attack-pattern--3", "name": "Sub", "description": "Sub technique.",
         "x_mitre_platforms": ["Windows"],
         "external_references": [{"source_name": "mitre-attack", "external_id": "T1190.001"}]},
        {"type": "course-of-action", "id": "course-of-action--1", "name": "Application Isolation", "description": "Isolate.",
         "external_references": [{"source_name": "mitre-attack", "external_id": "M1048"}]},
        {"type": "relationship", "relationship_type": "subtechnique-of", "source_ref": "attack-pattern--3", "target_ref": "attack-pattern--1"},
        {"type": "relationship", "relationship_type": "mitigates", "source_ref": "course-of-action--1", "target_ref": "attack-pattern--1"},
        {"type": "relationship", "relationship_type": "uses", "source_ref": "course-of-action--1", "target_ref": "attack-pattern--1"}
    ]})
}

fn d3fend() -> (Value, String) {
    let onto = json!({"@graph": [
        {"@id": "http://d3fend.mitre.org/ontologies/d3fend.owl", "@type": "owl:Ontology",
         "owl:versionIRI": {"@id": "http://d3fend.mitre.org/ontologies/d3fend/1.6.0/d3fend.owl"}},
        {"@id": "d3f:ApplicationHardening", "d3f:d3fend-id": "D3-AH", "rdfs:label": "Application Hardening",
         "d3f:definition": "Making an application harder to exploit."},
        {"@id": "d3f:T1190", "d3f:attack-id": "T1190", "rdfs:label": "Exploit Public-Facing Application"}
    ]});
    let csv = "def_tech,off_tech\n\
http://d3fend.mitre.org/ontologies/d3fend.owl#ApplicationHardening,http://d3fend.mitre.org/ontologies/d3fend.owl#T1190\n\
http://d3fend.mitre.org/ontologies/d3fend.owl#ApplicationHardening,http://d3fend.mitre.org/ontologies/d3fend.owl#T1190\n\
http://d3fend.mitre.org/ontologies/d3fend.owl#ApplicationHardening,http://d3fend.mitre.org/ontologies/d3fend.owl#Sandbox\n"
        .to_string();
    (onto, csv)
}

fn atlas() -> Value {
    json!({
        "collection": {"version": "2026.11"},
        "tactics": {"AML.TA0002": {"name": "Reconnaissance", "description": "Gather info."}},
        "techniques": {
            "AML.T0051": {"name": "LLM Prompt Injection", "description": "Inject [prompts](/x)."},
            "AML.T0051.000": {"name": "Direct", "description": "Directly."}
        },
        "mitigations": {"AML.M0015": {"name": "Adversarial Input Detection", "description": "Detect."}},
        "relationships": {"AML.M0015": {"mitigates": [{"source": "AML.M0015", "target": "AML.T0051"}]}}
    })
}

fn parsed_fixture() -> Result<Parsed, String> {
    let mut records = Vec::new();
    records.extend(mitre::parse_cwe(&[CWE_CSV]));
    records.extend(mitre::parse_capec(CAPEC_CSV));
    let (attack, _) = mitre::parse_attack(&stix(), "attack_enterprise")?;
    records.extend(attack);
    let (onto, csv) = d3fend();
    records.extend(mitre::parse_d3fend(&onto, &csv)?.0);
    records.extend(mitre::parse_atlas(&atlas())?.0);
    Ok(Parsed {
        records,
        sets: Vec::new(),
    })
}

fn find<'a>(records: &'a [Record], set: &str, id: &str) -> Result<&'a Record, String> {
    records
        .iter()
        .find(|r| r.set == set && r.id == id)
        .ok_or_else(|| format!("{set}/{id} missing"))
}

fn has(rec: &Record, kind: &str, set: &str, id: &str) -> bool {
    rec.rel
        .iter()
        .any(|r| r.kind == kind && r.set == set && r.id == id)
}

#[test]
fn cwe_rows_become_records_without_deprecated_ones() -> TestResult {
    let recs = mitre::parse_cwe(&[CWE_CSV]);
    let ids: Vec<&str> = recs.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(ids, ["CWE-707", "CWE-74", "CWE-79"]);
    let xss = find(&recs, "cwe", "CWE-79")?;
    assert_eq!(
        xss.summary,
        "The product does not neutralize user input. It then serves it."
    );
    assert!(has(xss, "child_of", "cwe", "CWE-74"));
    assert!(has(xss, "attack_pattern", "capec", "CAPEC-209"));
    assert!(
        !xss.rel.iter().any(|r| r.id == "CWE-352"),
        "PeerOf is not a parent"
    );
    Ok(())
}

#[test]
fn attack_bundle_skips_revoked_and_links_sub_techniques_and_mitigations() -> TestResult {
    let (recs, version) = mitre::parse_attack(&stix(), "attack_enterprise")?;
    assert_eq!(version, "20.1");
    assert!(recs.iter().all(|r| r.id != "T9999"));
    let t = find(&recs, "attack_enterprise", "T1190")?;
    assert_eq!(t.summary, "Adversaries may exploit a weakness.");
    assert!(t.cloud);
    assert!(has(
        find(&recs, "attack_enterprise", "T1190.001")?,
        "child_of",
        "attack_enterprise",
        "T1190"
    ));
    assert!(has(
        find(&recs, "attack_enterprise", "M1048")?,
        "mitigates",
        "attack_enterprise",
        "T1190"
    ));
    Ok(())
}

#[test]
fn linking_adds_inverse_edges_drops_dangling_ones_and_builds_cloud() -> TestResult {
    let linked = link(parsed_fixture()?.records);
    // CWE <-> CAPEC in both directions, whichever side upstream listed.
    let xss = find(&linked, "cwe", "CWE-79")?;
    assert!(has(xss, "attack_pattern", "capec", "CAPEC-63"));
    assert!(has(xss, "attack_pattern", "capec", "CAPEC-209"));
    assert!(!has(xss, "parent_of", "cwe", "CWE-74"));
    assert!(has(
        find(&linked, "cwe", "CWE-74")?,
        "parent_of",
        "cwe",
        "CWE-79"
    ));
    let capec = find(&linked, "capec", "CAPEC-209")?;
    assert!(has(capec, "related_weakness", "cwe", "CWE-79"));
    assert!(has(capec, "technique", "attack_enterprise", "T1190"));
    assert!(has(
        find(&linked, "attack_enterprise", "T1190")?,
        "attack_pattern",
        "capec",
        "CAPEC-209"
    ));
    // D3FEND counters a technique, and the technique is countered by it; the dangling "Sandbox"
    // target is dropped.
    let d3 = find(&linked, "d3fend", "D3-AH")?;
    assert_eq!(d3.rel.len(), 1);
    assert!(has(d3, "counters", "attack_enterprise", "T1190"));
    assert!(has(
        find(&linked, "attack_enterprise", "T1190")?,
        "countered_by",
        "d3fend",
        "D3-AH"
    ));
    // ATLAS parents and mitigations.
    assert!(has(
        find(&linked, "atlas", "AML.T0051.000")?,
        "child_of",
        "atlas",
        "AML.T0051"
    ));
    assert!(has(
        find(&linked, "atlas", "AML.T0051")?,
        "mitigated_by",
        "atlas",
        "AML.M0015"
    ));
    // Cloud copy re-points relations at the cloud copy of a cloud technique.
    let cloud = find(&linked, "attack_cloud", "T1190")?;
    assert_eq!(cloud.title, "Exploit Public-Facing Application");
    assert!(has(cloud, "mitigated_by", "attack_enterprise", "M1048"));
    assert!(
        linked
            .iter()
            .all(|r| r.id != "T1190.001" || r.set != "attack_cloud")
    );
    // Every relation target exists.
    for r in &linked {
        for rel in &r.rel {
            assert!(
                find(&linked, rel.set, &rel.id).is_ok(),
                "dangling {} -> {}",
                r.id,
                rel.id
            );
        }
    }
    Ok(())
}

#[test]
fn building_twice_is_byte_identical_and_splits_licensed_data() -> TestResult {
    let sets = |p: Parsed| Parsed {
        sets: vec![SetInfo {
            set: "cwe",
            name: "CWE",
            source: "https://cwe.mitre.org/",
            feeds: vec!["f".to_string()],
            version: "4.22".to_string(),
            pin: None,
            license: "l",
            license_file: "licenses/cwe.txt",
            attribution: "a",
        }],
        ..p
    };
    let mut owasp_records = owasp::parse_wstg(
        r#"{"categories":{"Information Gathering":{"id":"WSTG-INFO","tests":[{"id":"WSTG-INFO-01","name":"Search Engine Recon","objectives":["Find leaks."]}]}}}"#,
    )?;
    let a = {
        let mut p = sets(parsed_fixture()?);
        p.records.append(&mut owasp_records.clone());
        build(p, &|_| "2026-12-19".to_string(), &BTreeMap::new())?
    };
    let b = {
        let mut p = sets(parsed_fixture()?);
        p.records.append(&mut owasp_records);
        build(p, &|_| "2026-12-19".to_string(), &BTreeMap::new())?
    };
    assert_eq!(a.files, b.files);
    assert_eq!(a.manifest, b.manifest);
    let names: Vec<&str> = a.files.iter().map(|(n, _)| *n).collect();
    assert_eq!(names, [MITRE_FILE, OWASP_FILE]);
    let mitre_json = String::from_utf8_lossy(&a.files[0].1).into_owned();
    let owasp_json = String::from_utf8_lossy(&a.files[1].1).into_owned();
    assert!(mitre_json.contains("CWE-79") && !mitre_json.contains("WSTG"));
    assert!(owasp_json.contains("WSTG-INFO-01") && !owasp_json.contains("CWE-79"));
    assert_eq!(a.manifest["sets"][0]["records"], 3);
    Ok(())
}

#[test]
fn d3fend_version_comes_from_the_ontology() -> TestResult {
    let (onto, csv) = d3fend();
    assert_eq!(mitre::parse_d3fend(&onto, &csv)?.1, "1.6.0");
    Ok(())
}

#[test]
fn owasp_pages_yield_ids_titles_and_summaries() -> TestResult {
    let api = owasp::parse_api_page(
        "0xa1",
        "# API1:2023 Broken Object Level Authorization\n\n| a | b |\n| - | - |\n\n## Is the API Vulnerable?\n\nObject level authorization is a control.\nIt checks ids.\n\n## How to Prevent\n\nDo it.\n",
    )
    .ok_or("api page")?;
    assert_eq!(api.id, "API1:2023");
    assert_eq!(api.title, "Broken Object Level Authorization");
    assert_eq!(
        api.summary,
        "Object level authorization is a control. It checks ids."
    );

    let llm = owasp::parse_llm_page(
        "LLM01",
        "## LLM01:2025 Prompt Injection\n\n### Description\n\nA prompt injection alters behaviour.\n",
    )
    .ok_or("llm page")?;
    assert_eq!(
        (llm.id.as_str(), llm.title.as_str()),
        ("LLM01:2025", "Prompt Injection")
    );

    let mastg = owasp::parse_mastg_page(
        "MASTG-TEST-0200",
        "---\nplatform: android\ntitle: Files Written to External Storage\nid: MASTG-TEST-0200\n---\n\n## Overview\n\nRetrieve the files.\n",
    )
    .ok_or("mastg page")?;
    assert_eq!(mastg.id, "MASTG-TEST-0200");
    assert_eq!(mastg.title, "Files Written to External Storage (android)");
    assert!(owasp::parse_api_page("0x00", "# About OWASP\n").is_none());

    let asvs = owasp::parse_asvs(
        r#"{"requirements":[{"chapter_name":"Encoding","section_name":"Architecture","req_id":"V1.1.1","req_description":"Verify decoding."}]}"#,
    )?;
    assert_eq!(asvs[0].id, "V1.1.1");
    Ok(())
}

#[test]
fn a_cache_that_hashes_differently_from_the_manifest_is_reported() {
    let committed = json!({"feeds_sha256": {"a.csv": "11", "b.json": "22"}});
    let same = json!({"feeds_sha256": {"a.csv": "11", "b.json": "22"}});
    let changed = json!({"feeds_sha256": {"a.csv": "11", "b.json": "99", "c.xml": "33"}});
    assert!(drifted_feeds(Some(&committed), &same).is_empty());
    assert_eq!(
        drifted_feeds(Some(&committed), &changed),
        ["b.json", "c.xml"]
    );
    assert_eq!(drifted_feeds(None, &same), ["a.csv", "b.json"]);
}
