//! Which MITRE ATT&CK techniques a workspace would notice. Each technique its findings, its
//! detection rules or a person names is detected, only logged, or a blind spot, from what the
//! rules did when they were last run and from what the person says. A blind spot comes with the
//! D3FEND countermeasures for it and the start of a Sigma rule.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{LazyLock, Mutex};

use domain::{FindingRecord, WorkspaceStore, attack_techniques_in};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::detection_runner::{DetectionRuleKind, DetectionTestReport};
use crate::traffic_detection::Run;

const COVERAGE_KV: &str = "blue_crypto.coverage.v1";
/// The most the saved coverage may hold before it is parsed.
const MAX_SAVED_BYTES: usize = 4 * 1024 * 1024;
/// The most rules whose last result is kept; the oldest result goes first.
const MAX_RULES: usize = 1_000;

/// Whether an attack that uses a technique would be noticed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectionOutcome {
    /// Nothing shows it would be seen.
    BlindSpot,
    /// It leaves an event in a log, and no rule fires on it.
    Logged,
    /// A rule fires on it.
    Detected,
}

/// What one rule showed for the techniques it names when it last ran.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleProof {
    pub language: DetectionRuleKind,
    pub rule: String,
    pub at_ms: i64,
    pub techniques: Vec<String>,
    /// None when the run had nothing the rule should fire on, so it showed nothing.
    pub outcome: Option<DetectionOutcome>,
}

impl RuleProof {
    /// What a run over captured traffic and its test cases showed of each rule that names a
    /// technique. A test case the rule missed counts over the traffic it matched.
    #[must_use]
    pub fn of_run(run: &Run, at_ms: i64) -> Vec<Self> {
        let mut fired: HashSet<&str> = run.matches.iter().map(|m| m.rule.as_str()).collect();
        let mut missed: HashSet<&str> = HashSet::new();
        for (case, outcome) in run.cases.iter().filter(|(case, _)| case.expect_match) {
            match outcome {
                Ok(true) => fired.insert(&case.rule),
                Ok(false) => missed.insert(&case.rule),
                Err(_) => false,
            };
        }
        run.rules
            .iter()
            .map(|rule| {
                let title = rule.title.as_str();
                Self {
                    language: DetectionRuleKind::Sigma,
                    rule: rule.title.clone(),
                    at_ms,
                    techniques: rule.techniques.clone(),
                    outcome: if missed.contains(title) {
                        Some(DetectionOutcome::Logged)
                    } else {
                        fired.contains(title).then_some(DetectionOutcome::Detected)
                    },
                }
            })
            .collect()
    }

    /// What a test run of the one rule in `source` showed.
    #[must_use]
    pub fn of_report(report: &DetectionTestReport, source: &str, at_ms: i64) -> Self {
        Self {
            language: report.kind,
            rule: report.rule_name.clone(),
            at_ms,
            techniques: attack_techniques_in(source),
            outcome: if report.fn_count > 0 {
                Some(DetectionOutcome::Logged)
            } else {
                (report.tp > 0).then_some(DetectionOutcome::Detected)
            },
        }
    }
}

/// Why a technique has the outcome it has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Basis {
    /// The person said so.
    Own,
    /// This rule showed it, when it ran.
    Rule { rule: String, at_ms: i64 },
    /// This rule names it, and its last run had nothing to fire on.
    Unproven { rule: String },
    /// No rule names it.
    NoRule,
}

/// One technique of the workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TechniqueCoverage {
    pub id: String,
    /// Its ATT&CK name; none for an id Penta's copy of ATT&CK does not hold.
    pub name: Option<&'static str>,
    pub outcome: DetectionOutcome,
    pub basis: Basis,
    /// The first finding that names it, and how many do.
    pub finding: Option<String>,
    pub findings: usize,
    /// D3FEND countermeasures: id and name. None when D3FEND maps none to it.
    pub d3fend: Vec<(&'static str, &'static str)>,
}

/// What a workspace keeps: the last result of each rule, and the person's own verdicts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectionCoverage {
    #[serde(default)]
    rules: Vec<RuleProof>,
    #[serde(default)]
    own: BTreeMap<String, DetectionOutcome>,
}

impl DetectionCoverage {
    /// What `store` keeps.
    ///
    /// # Errors
    /// When it cannot be read.
    pub fn load(store: &WorkspaceStore) -> Result<Self, String> {
        let Some(raw) = store.get_kv(COVERAGE_KV).map_err(|e| e.to_string())? else {
            return Ok(Self::default());
        };
        if raw.len() > MAX_SAVED_BYTES {
            return Err(format!(
                "the saved coverage is over {MAX_SAVED_BYTES} bytes"
            ));
        }
        serde_json::from_str(&raw).map_err(|e| format!("the saved coverage is not readable: {e}"))
    }

    /// Changes what `store` keeps and returns it. Two changes at once both hold.
    ///
    /// # Errors
    /// When it cannot be read or written; nothing is changed then.
    pub fn update(
        store: &WorkspaceStore,
        now_ms: i64,
        change: impl FnOnce(&mut Self),
    ) -> Result<Self, String> {
        static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
        let _turn = ONE_AT_A_TIME
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut saved = Self::load(store)?;
        change(&mut saved);
        let raw = serde_json::to_string(&saved).map_err(|e| e.to_string())?;
        if raw.len() > MAX_SAVED_BYTES {
            return Err(format!(
                "the coverage would be over {MAX_SAVED_BYTES} bytes"
            ));
        }
        store
            .set_kv(COVERAGE_KV, &raw, now_ms)
            .map_err(|e| e.to_string())?;
        Ok(saved)
    }

    /// Takes in what rules showed, in place of what the same rules showed before.
    pub fn record(&mut self, proofs: Vec<RuleProof>) {
        self.rules.retain(|old| {
            !proofs
                .iter()
                .any(|new| new.language == old.language && new.rule == old.rule)
        });
        self.rules
            .extend(proofs.into_iter().filter(|p| !p.techniques.is_empty()));
        let over = self.rules.len().saturating_sub(MAX_RULES);
        self.rules.drain(..over);
    }

    /// Sets the person's own verdict on `technique`, or takes it back. It counts over every
    /// rule.
    pub fn judge(&mut self, technique: &str, outcome: Option<DetectionOutcome>) {
        match outcome {
            Some(outcome) => self.own.insert(technique.to_string(), outcome),
            None => self.own.remove(technique),
        };
    }

    /// Every technique the rules, the person and `findings` name, the blind spots first.
    /// Findings that were dismissed do not count, nor ids that only look like a technique's.
    #[must_use]
    pub fn techniques(&self, findings: &[FindingRecord]) -> Vec<TechniqueCoverage> {
        let mut all: BTreeMap<String, TechniqueCoverage> = BTreeMap::new();
        for finding in findings {
            if matches!(finding.status.as_str(), "dismissed" | "false_positive") {
                continue;
            }
            let text = format!(
                "{}\n{}\n{}",
                finding.title, finding.vuln_class, finding.summary
            );
            for id in attack_techniques_in(&text) {
                if CATALOG.contains_key(id.as_str()) {
                    let row = all.entry(id.clone()).or_insert_with(|| blank(id));
                    row.findings += 1;
                    row.finding.get_or_insert_with(|| finding.title.clone());
                }
            }
        }
        for proof in &self.rules {
            for id in &proof.techniques {
                let row = all.entry(id.clone()).or_insert_with(|| blank(id.clone()));
                match proof.outcome {
                    Some(outcome) if outcome > row.outcome => {
                        row.outcome = outcome;
                        row.basis = Basis::Rule {
                            rule: proof.rule.clone(),
                            at_ms: proof.at_ms,
                        };
                    }
                    None if row.basis == Basis::NoRule => {
                        row.basis = Basis::Unproven {
                            rule: proof.rule.clone(),
                        };
                    }
                    _ => {}
                }
            }
        }
        for (id, outcome) in &self.own {
            let row = all.entry(id.clone()).or_insert_with(|| blank(id.clone()));
            row.outcome = *outcome;
            row.basis = Basis::Own;
        }
        let mut rows: Vec<TechniqueCoverage> = all.into_values().collect();
        rows.sort_by_key(|r| r.outcome);
        rows
    }
}

fn blank(id: String) -> TechniqueCoverage {
    let known = CATALOG.get(id.as_str());
    TechniqueCoverage {
        name: known.map(|t| t.name),
        outcome: DetectionOutcome::BlindSpot,
        basis: Basis::NoRule,
        finding: None,
        findings: 0,
        d3fend: known.map(|t| t.d3fend.clone()).unwrap_or_default(),
        id,
    }
}

/// The technique id `text` is, in capitals: `T1059` or `T1059.004` and nothing else.
#[must_use]
pub fn attack_id(text: &str) -> Option<String> {
    let text = text.trim();
    let mut ids = attack_techniques_in(text);
    (ids.len() == 1 && ids[0].eq_ignore_ascii_case(text)).then(|| ids.remove(0))
}

struct Technique {
    name: &'static str,
    d3fend: Vec<(&'static str, &'static str)>,
}

/// ATT&CK's techniques, and the D3FEND countermeasures of each.
static CATALOG: LazyLock<HashMap<&'static str, Technique>> = LazyLock::new(|| {
    let mut countermeasures: HashMap<&str, &str> = HashMap::new();
    let mut techniques = HashMap::new();
    // The countermeasures come first in the file.
    for line in include_str!("../data/attack.tsv").lines() {
        let mut fields = line.split('\t');
        match (fields.next(), fields.next(), fields.next()) {
            (Some(id), Some(name), None) => {
                countermeasures.insert(id, name);
            }
            (Some(id), Some(name), Some(d3fend)) => {
                let d3fend = d3fend
                    .split_whitespace()
                    .filter_map(|d| Some((d, *countermeasures.get(d)?)))
                    .collect();
                techniques.insert(id, Technique { name, d3fend });
            }
            _ => {}
        }
    }
    techniques
});

/// A Sigma rule in the order Sigma's own rules are written.
#[derive(Serialize)]
struct Sigma {
    title: String,
    status: &'static str,
    description: String,
    references: Vec<String>,
    tags: Vec<String>,
    logsource: Value,
    detection: Value,
    level: &'static str,
}

/// The start of a Sigma rule for a technique: its tags and log source, and a detection where
/// one holds for everybody, or else a field to replace.
///
/// # Errors
/// When it cannot be written as YAML.
pub fn sigma_stub(row: &TechniqueCoverage) -> Result<String, String> {
    let id = row.id.to_ascii_lowercase();
    let parent = id.split('.').next().unwrap_or(&id).to_string();
    let mut tags = vec![format!("attack.{id}")];
    if parent != id {
        tags.push(format!("attack.{parent}"));
    }
    let (logsource, selection) = signal(&row.id).unwrap_or_else(|| {
        (
            json!({ "category": "application" }),
            json!({ "replace_with_a_field": format!("what {} leaves in this log", row.id) }),
        )
    });
    let countered = row
        .d3fend
        .iter()
        .map(|(id, name)| format!("{name} ({id})"))
        .collect::<Vec<_>>()
        .join(", ");
    let mut description = format!(
        "Starting point for {}. Set the log source and the selection to what your systems \
         record, then test it with an event that must match.",
        row.id
    );
    if !countered.is_empty() {
        description.push_str(&format!(" D3FEND: {countered}."));
    }
    serde_yaml_ng::to_string(&Sigma {
        title: match row.name {
            Some(name) => format!("{} {name}", row.id),
            None => row.id.clone(),
        },
        status: "experimental",
        description,
        references: vec![format!(
            "https://attack.mitre.org/techniques/{}/",
            row.id.replace('.', "/")
        )],
        tags,
        logsource,
        detection: json!({ "selection": selection, "condition": "selection" }),
        level: "medium",
    })
    .map_err(|e| e.to_string())
}

/// The log source and the events of a technique whose trace is the same everywhere.
fn signal(id: &str) -> Option<(Value, Value)> {
    let windows = |selection| {
        (
            json!({ "product": "windows", "service": "security" }),
            selection,
        )
    };
    Some(match id {
        "T1558.003" => windows(json!({
            "EventID": 4769, "TicketEncryptionType": ["0x17", "0x18"], "Status": "0x0"
        })),
        "T1558.004" => windows(json!({
            "EventID": 4768, "TicketEncryptionType": ["0x17", "0x18"], "PreAuthType": 0
        })),
        "T1003.006" => windows(json!({
            "EventID": 4662,
            "Properties|contains": [
                "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",
                "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
            ]
        })),
        "T1649" => windows(json!({ "EventID": [4886, 4887] })),
        "T1078.004" => (
            json!({ "product": "aws", "service": "cloudtrail" }),
            json!({ "eventName": ["AssumeRole", "AssumeRoleWithWebIdentity", "ConsoleLogin"] }),
        ),
        "T1611" | "T1610" | "T1609" => (
            json!({ "product": "kubernetes", "service": "audit" }),
            json!({ "verb": "create", "objectRef.subresource": ["exec", "attach"] }),
        ),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traffic_detection::RuleSet;

    fn finding(title: &str, status: &str) -> FindingRecord {
        FindingRecord {
            id: title.to_string(),
            title: title.to_string(),
            severity: "high".to_string(),
            vuln_class: String::new(),
            status: status.to_string(),
            asset_id: None,
            traffic_id: None,
            summary: String::new(),
            poc_script: None,
            created_at_ms: 0,
        }
    }

    fn proof(rule: &str, technique: &str, outcome: Option<DetectionOutcome>) -> RuleProof {
        RuleProof {
            language: DetectionRuleKind::Sigma,
            rule: rule.to_string(),
            at_ms: 5,
            techniques: vec![technique.to_string()],
            outcome,
        }
    }

    #[test]
    fn a_technique_is_a_blind_spot_until_a_rule_or_the_person_says_otherwise() {
        use DetectionOutcome::{BlindSpot, Detected, Logged};
        let findings = [
            finding("Injects into a process (T1055.012)", "open"),
            finding("Shell T1059.004", "open"),
            finding("Not real T1110", "dismissed"),
            finding("Part number T1999", "open"),
        ];
        let mut coverage = DetectionCoverage::default();
        coverage.record(vec![
            proof("fires", "T1059.004", Some(Detected)),
            proof("silent", "T1059.004", Some(Logged)),
            proof("untested", "T1190", None),
        ]);
        let of = |c: &DetectionCoverage| -> Vec<(String, DetectionOutcome)> {
            c.techniques(&findings)
                .into_iter()
                .map(|r| (r.id, r.outcome))
                .collect()
        };
        let row = |id: &str, o| (id.to_string(), o);
        assert_eq!(
            of(&coverage),
            [
                row("T1055.012", BlindSpot),
                row("T1190", BlindSpot),
                row("T1059.004", Detected)
            ]
        );
        // A rule's newer result replaces its older one; the person's verdict beats them all.
        coverage.record(vec![proof("fires", "T1059.004", None)]);
        coverage.judge("T1190", Some(Detected));
        assert_eq!(
            of(&coverage),
            [
                row("T1055.012", BlindSpot),
                row("T1059.004", Logged),
                row("T1190", Detected)
            ]
        );
        coverage.judge("T1190", None);
        assert!(of(&coverage).contains(&row("T1190", BlindSpot)));
    }

    #[test]
    fn a_stub_is_a_rule_penta_can_run_and_names_real_countermeasures() {
        for id in ["T1078.004", "T1055.012", "T1558.003", "T1595", "T1999"] {
            let row = blank(id.to_string());
            let stub = sigma_stub(&row).unwrap_or_else(|e| panic!("{e}"));
            let rules = RuleSet::load(&stub).unwrap_or_else(|e| panic!("{e}"));
            assert!(rules.errors.is_empty(), "{:?}\n{stub}", rules.errors);
            assert!(rules.infos()[0].techniques.contains(&id.to_string()));
        }
        let hollowing = blank("T1055.012".to_string());
        assert_eq!(hollowing.name, Some("Process Hollowing"));
        assert!(hollowing.d3fend.iter().all(|(id, _)| id.starts_with("D3-")));
        assert_eq!(hollowing.d3fend.len(), 3);
        // Nothing stops a scan from outside: no countermeasure is made up for it.
        assert!(blank("T1595".to_string()).d3fend.is_empty());
    }
}
