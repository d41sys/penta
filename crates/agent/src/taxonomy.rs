//! A finding's place in the public taxonomies: its CWE, the CAPEC attack patterns that exploit
//! it and the ATT&CK techniques those patterns map to, all read from the offline knowledge
//! index so every id carries the dataset it came from. A class the index does not know maps to
//! nothing, and says so; no id is ever guessed.

use serde::{Deserialize, Serialize};

use crate::knowledge::{KbSet, KnowledgeEntry, RelationKind, cwe_number, lookup_knowledge};

/// Most CAPEC patterns and ATT&CK techniques listed.
const MAX_MAPPED: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mapped {
    pub id: String,
    pub title: String,
    /// The dataset and its version the id was read from.
    pub source: String,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Mapping {
    pub cwe: Option<Mapped>,
    pub capec: Vec<Mapped>,
    pub attack: Vec<Mapped>,
    /// Why the mapping is empty or partial.
    pub note: Option<String>,
}

fn mapped(e: &KnowledgeEntry) -> Mapped {
    Mapped {
        id: e.id.clone(),
        title: e.title.clone(),
        source: e.source.clone(),
        version: e.version.clone(),
    }
}

/// The CWE a rule id or class names: `CWE-89`, `cwe89`, or a built-in rule such as
/// `penta.sql-injection`.
#[must_use]
pub fn cwe_of(class: &str) -> Option<String> {
    cwe_number(class)
        .map(|n| format!("CWE-{n}"))
        .or_else(|| domain::review::rule_info(class).map(|r| r.cwe.to_string()))
}

/// Map a finding's `cwe` (or, without one, its `vuln_class`) to CAPEC and ATT&CK.
#[must_use]
pub fn map_finding(cwe: Option<&str>, vuln_class: Option<&str>) -> Mapping {
    let Some(id) = cwe.and_then(cwe_of).or_else(|| vuln_class.and_then(cwe_of)) else {
        return Mapping {
            note: Some(format!(
                "no CWE is named by {:?}, so there is nothing to map",
                cwe.or(vuln_class).unwrap_or("")
            )),
            ..Mapping::default()
        };
    };
    let Some(weakness) = lookup_knowledge(&id, Some(KbSet::Cwe)).into_iter().next() else {
        return Mapping {
            note: Some(format!("{id} is not in the offline knowledge index")),
            ..Mapping::default()
        };
    };
    let mut capec: Vec<KnowledgeEntry> = weakness
        .relations
        .iter()
        .filter(|r| r.kind == RelationKind::AttackPattern)
        .filter_map(|r| lookup_knowledge(&r.id, Some(r.set)).into_iter().next())
        .collect();
    capec.sort_by(|a, b| a.id.cmp(&b.id));
    capec.dedup_by(|a, b| a.id == b.id);
    capec.truncate(MAX_MAPPED);
    let mut attack: Vec<KnowledgeEntry> = capec
        .iter()
        .flat_map(|c| c.relations.iter())
        .filter(|r| r.kind == RelationKind::Technique)
        .filter_map(|r| lookup_knowledge(&r.id, Some(r.set)).into_iter().next())
        .collect();
    attack.sort_by(|a, b| a.id.cmp(&b.id));
    attack.dedup_by(|a, b| a.id == b.id);
    attack.truncate(MAX_MAPPED);
    let note = if capec.is_empty() {
        Some(format!("the index lists no CAPEC pattern for {id}"))
    } else if attack.is_empty() {
        Some("none of the patterns maps to an ATT&CK technique in the index".to_string())
    } else {
        None
    };
    Mapping {
        cwe: Some(mapped(&weakness)),
        capec: capec.iter().map(mapped).collect(),
        attack: attack.iter().map(mapped).collect(),
        note,
    }
}

/// Short labels a walkthrough links to: the CWE with its title.
#[must_use]
pub fn concept_links(cwe: &str) -> Vec<String> {
    cwe_of(cwe)
        .and_then(|id| lookup_knowledge(&id, Some(KbSet::Cwe)).into_iter().next())
        .map(|e| vec![format!("{} {}", e.id, e.title)])
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sql_injection_maps_to_cwe_capec_and_attack_with_provenance() {
        let m = map_finding(Some("CWE-89"), None);
        let cwe = m.cwe.unwrap_or_else(|| panic!("CWE-89 is in the index"));
        assert_eq!(cwe.id, "CWE-89");
        assert!(!cwe.version.is_empty() && !cwe.source.is_empty());
        assert!(m.capec.iter().any(|c| c.id == "CAPEC-66"), "{:?}", m.capec);
        assert!(m.attack.iter().all(|t| t.id.starts_with('T')));
        assert_eq!(
            map_finding(None, Some("penta.sql-injection"))
                .cwe
                .map(|c| c.id),
            Some("CWE-89".to_string())
        );
    }

    #[test]
    fn an_unknown_class_maps_to_nothing_and_says_why() {
        let m = map_finding(None, Some("missing-csp"));
        assert!(m.cwe.is_none() && m.capec.is_empty() && m.attack.is_empty());
        assert!(m.note.is_some());
        let m = map_finding(Some("CWE-99999999"), None);
        assert!(m.cwe.is_none() && m.note.is_some_and(|n| n.contains("not in the offline")));
    }

    #[test]
    fn concept_links_name_the_weakness() {
        let l = concept_links("CWE-89");
        assert_eq!(l.len(), 1);
        assert!(l[0].starts_with("CWE-89 "));
    }
}
