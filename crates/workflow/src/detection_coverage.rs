//! Which MITRE ATT&CK techniques a workspace would notice. Each technique its findings, its
//! detection rules or a person names is detected, only logged, or a blind spot, from what the
//! rules did when they were last run and from what the person says. Only a test case can show a
//! rule detects an attack: a match on captured traffic shows the traffic left a trace, and not
//! that it was the attack. A blind spot comes with some of the D3FEND countermeasures for it and
//! the start of a Sigma rule.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{LazyLock, Mutex};

use domain::{FindingRecord, WorkspaceStore, attack_techniques_in};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::detection_runner::{
    DetectionRuleInput, DetectionRuleKind, DetectionTestReport, tested_rule,
};
use crate::traffic_detection::{Run, text_hash};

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
    /// Something like it is on record, and no rule is shown to catch it.
    Logged,
    /// A rule is shown to catch it.
    Detected,
}

/// What its last run showed of a rule, the least first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleResult {
    /// It had nothing to fire on.
    Nothing,
    /// A test case of it could not be run.
    CaseNotRun,
    /// It fired on a test case it should stay quiet on.
    FalseAlarm,
    /// It stayed quiet on a test case it should fire on.
    Missed,
    /// It fired on a test case it should fire on, and no harmless one shows it can stay quiet.
    NoHarmlessCase,
    /// It matched captured traffic, and no test case says what that traffic was.
    Traffic,
    /// It fired on a test case it should fire on, stayed quiet on a harmless one, and got no
    /// other wrong.
    Caught,
}

impl RuleResult {
    fn outcome(self) -> DetectionOutcome {
        match self {
            Self::Nothing
            | Self::CaseNotRun
            | Self::FalseAlarm
            | Self::Missed
            | Self::NoHarmlessCase => DetectionOutcome::BlindSpot,
            Self::Traffic => DetectionOutcome::Logged,
            Self::Caught => DetectionOutcome::Detected,
        }
    }
}

/// How the test cases of one rule came out.
#[derive(Default)]
struct Tally {
    caught: usize,
    missed: usize,
    quiet: usize,
    false_alarms: usize,
    not_run: usize,
}

impl Tally {
    /// What they show. A case the rule got wrong counts over everything it got right.
    fn result(&self, in_traffic: bool) -> RuleResult {
        if self.missed > 0 {
            RuleResult::Missed
        } else if self.false_alarms > 0 {
            RuleResult::FalseAlarm
        } else if self.caught > 0 && self.quiet > 0 && self.not_run == 0 {
            RuleResult::Caught
        } else if in_traffic {
            RuleResult::Traffic
        } else if self.not_run > 0 {
            RuleResult::CaseNotRun
        } else if self.caught > 0 {
            RuleResult::NoHarmlessCase
        } else {
            RuleResult::Nothing
        }
    }
}

/// What one rule showed for the techniques it names when it last ran.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleProof {
    pub language: DetectionRuleKind,
    pub rule: String,
    pub at_ms: i64,
    pub techniques: Vec<String>,
    pub result: RuleResult,
    /// The hash of the rule's text: a result holds for the text that was run.
    text: String,
}

impl RuleProof {
    /// What a test of `rule` showed; `report` is none when the rule or a case could not be
    /// run. None when the rule cannot be read.
    #[must_use]
    pub fn of_test(
        rule: &DetectionRuleInput,
        report: Option<&DetectionTestReport>,
        at_ms: i64,
    ) -> Option<Self> {
        let (name, techniques) = tested_rule(rule).ok()?;
        let tally = report.map_or(
            Tally {
                not_run: 1,
                ..Tally::default()
            },
            |r| Tally {
                caught: r.tp,
                missed: r.fn_count,
                quiet: r.tn,
                false_alarms: r.fp,
                not_run: 0,
            },
        );
        Some(Self {
            language: rule.kind,
            rule: name,
            at_ms,
            techniques,
            result: tally.result(false),
            text: text_hash(&rule.source),
        })
    }

    /// What a run of Sigma rules over captured traffic and its test cases showed of each rule.
    #[must_use]
    pub fn of_run(run: &Run, at_ms: i64) -> RunProofs {
        let in_traffic: HashSet<usize> = run.matches.iter().map(|m| m.rule_at).collect();
        // By title, as the cases name them: a case of a title two rules share is not run.
        let mut tallies: HashMap<&str, Tally> = HashMap::new();
        for (case, outcome) in &run.cases {
            let tally = tallies.entry(&case.rule).or_default();
            match (outcome, case.expect_match) {
                (Ok(true), true) => tally.caught += 1,
                (Ok(false), true) => tally.missed += 1,
                (Ok(false), false) => tally.quiet += 1,
                (Ok(true), false) => tally.false_alarms += 1,
                (Err(_), _) => tally.not_run += 1,
            }
        }
        let untested = Tally::default();
        let proofs = run
            .rules
            .iter()
            .enumerate()
            .map(|(i, rule)| Self {
                language: DetectionRuleKind::Sigma,
                rule: rule.title.clone(),
                at_ms,
                techniques: rule.techniques.clone(),
                result: tallies
                    .get(rule.title.as_str())
                    .unwrap_or(&untested)
                    .result(in_traffic.contains(&i)),
                text: rule.text.clone(),
            })
            .collect();
        RunProofs {
            proofs,
            all_traffic: !(run.capped || run.timed_out),
            all_rules: !run.truncated,
        }
    }

    fn same_rule(&self, other: &Self) -> bool {
        self.language == other.language && self.rule == other.rule
    }
}

/// What one run showed of every Sigma rule in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunProofs {
    proofs: Vec<RuleProof>,
    /// It read all the traffic there is.
    all_traffic: bool,
    /// It read every rule there is.
    all_rules: bool,
}

/// Why a technique has the outcome it has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Basis {
    /// The person said so.
    Own,
    /// This rule names it, and this is what its last run showed.
    Rule {
        rule: String,
        at_ms: i64,
        result: RuleResult,
    },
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
    /// At most three of its D3FEND countermeasures: id and name. None when D3FEND maps none to it.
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

    /// Takes in what one rule's test showed, in place of what the same rule showed before.
    pub fn record(&mut self, proof: RuleProof) {
        self.rules.retain(|old| !old.same_rule(&proof));
        self.keep([proof]);
    }

    /// Takes in what a run of Sigma rules showed, in place of what they showed before. A rule
    /// that is no longer among them is dropped. A run stopped before the end of the traffic says
    /// nothing of a rule it has no result for: what that one showed stays, unless its text was
    /// changed since.
    pub fn record_run(&mut self, run: RunProofs) {
        let RunProofs {
            mut proofs,
            all_traffic,
            all_rules,
        } = run;
        let unknown = |p: &RuleProof| !all_traffic && p.result == RuleResult::Nothing;
        self.rules.retain(|old| {
            if old.language != DetectionRuleKind::Sigma {
                return true;
            }
            let mut same = proofs.iter().filter(|new| new.same_rule(old)).peekable();
            if same.peek().is_none() {
                return !all_rules;
            }
            same.any(|new| new.text == old.text && unknown(new))
        });
        proofs.retain(|p| !unknown(p));
        self.keep(proofs);
    }

    fn keep(&mut self, proofs: impl IntoIterator<Item = RuleProof>) {
        self.rules
            .extend(proofs.into_iter().filter(|p| !p.techniques.is_empty()));
        let over = self.rules.len().saturating_sub(MAX_RULES);
        self.rules.drain(..over);
    }

    /// Forgets what the rule called `rule` showed: it was renamed, or is no longer used.
    pub fn forget(&mut self, rule: &str) {
        self.rules.retain(|old| old.rule != rule);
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
                let better = match &row.basis {
                    Basis::Rule { result, .. } => proof.result > *result,
                    _ => true,
                };
                if better {
                    row.outcome = proof.result.outcome();
                    row.basis = Basis::Rule {
                        rule: proof.rule.clone(),
                        at_ms: proof.at_ms,
                        result: proof.result,
                    };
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

/// The start of a Sigma rule for a technique: its tags and log source, and a detection where its
/// trace is a known event, or else a field to replace.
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
        description.push_str(&format!(
            " D3FEND countermeasures, among others: {countered}."
        ));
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

/// The log source and the events of a technique whose trace is a known event.
fn signal(id: &str) -> Option<(Value, Value)> {
    let windows = |selection| {
        (
            json!({ "product": "windows", "service": "security" }),
            selection,
        )
    };
    let kubernetes = |selection| {
        (
            json!({ "product": "kubernetes", "service": "audit" }),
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
        "T1609" => kubernetes(json!({
            "verb": "create",
            "objectRef.resource": "pods",
            "objectRef.subresource": ["exec", "attach"]
        })),
        "T1610" => kubernetes(json!({
            "verb": "create", "objectRef.resource": "pods", "objectRef.subresource": null
        })),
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

    fn proof(rule: &str, technique: &str, result: RuleResult) -> RuleProof {
        RuleProof {
            language: DetectionRuleKind::Sigma,
            rule: rule.to_string(),
            at_ms: 5,
            techniques: vec![technique.to_string()],
            result,
            text: String::new(),
        }
    }

    #[test]
    fn a_technique_is_a_blind_spot_until_a_rule_or_the_person_says_otherwise() {
        use DetectionOutcome::{BlindSpot, Detected, Logged};
        use RuleResult::{Caught, FalseAlarm, Missed, Nothing, Traffic};
        let findings = [
            finding("Injects into a process (T1055.012)", "open"),
            finding("Shell T1059.004", "open"),
            finding("Not real T1110", "dismissed"),
            finding("Part number T1999", "open"),
        ];
        let mut coverage = DetectionCoverage::default();
        for p in [
            proof("fires", "T1059.004", Caught),
            proof("seen", "T1059.004", Traffic),
            proof("untested", "T1190", Nothing),
            proof("misses", "T1190", Missed),
            proof("noisy", "T1190", FalseAlarm),
        ] {
            coverage.record(p);
        }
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
        let t1190 = coverage.techniques(&findings).swap_remove(1);
        assert!(matches!(&t1190.basis, Basis::Rule { rule, .. } if rule == "misses"));
        // A rule's newer result replaces its older one; the person's verdict beats them all.
        coverage.record(proof("fires", "T1059.004", Nothing));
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
        coverage.forget("seen");
        assert!(of(&coverage).contains(&row("T1059.004", BlindSpot)));
    }

    /// A Sigma rule for T1190, with `field` in its detection.
    fn sigma(title: &str, field: &str) -> String {
        format!(
            "title: {title}\nlogsource: {{category: webserver}}\ntags: [attack.t1190]\n\
             detection: {{selection: {{method: {field}}}, condition: selection}}\n"
        )
    }

    /// A run of `rules`, of which those `in_traffic` matched, with a case of each rule, whether
    /// it should match and how it came out.
    fn run(
        rules: &[String],
        in_traffic: &[usize],
        cases: &[(&str, bool, Result<bool, String>)],
        capped: bool,
    ) -> Run {
        use crate::traffic_detection::{Case, MatchRow};
        let rules = RuleSet::load(&rules.join("---\n"))
            .map(|set| set.infos())
            .unwrap_or_else(|e| panic!("{e}"));
        Run {
            matches: in_traffic
                .iter()
                .map(|at| MatchRow {
                    traffic_id: 1,
                    rule: rules[*at].title.clone(),
                    rule_at: *at,
                    method: "GET".to_string(),
                    host: "a".to_string(),
                    path: "/".to_string(),
                    status: 200,
                })
                .collect(),
            rules,
            errors: Vec::new(),
            truncated: false,
            scanned: 1,
            capped,
            timed_out: false,
            cases: cases
                .iter()
                .map(|(rule, expect_match, outcome)| {
                    let case = Case {
                        rule: (*rule).to_string(),
                        label: String::new(),
                        expect_match: *expect_match,
                        exchange: None,
                        event: None,
                    };
                    (case, outcome.clone())
                })
                .collect(),
        }
    }

    #[test]
    fn a_run_proves_only_what_its_test_cases_show() {
        use DetectionOutcome::{BlindSpot, Detected, Logged};
        let (a, b) = (sigma("a", "GET"), sigma("b", "GET"));
        let mut c = DetectionCoverage::default();
        let mut after = |run: &Run| {
            c.record_run(RuleProof::of_run(run, 1));
            c.techniques(&[]).first().map(|r| r.outcome)
        };
        let of_a = [a.clone()];
        let attack = ("a", true, Ok(true));
        let harmless = ("a", false, Ok(false));
        // A match on ordinary traffic, and a rule that also fires on a harmless event.
        assert_eq!(after(&run(&of_a, &[0], &[], false)), Some(Logged));
        let noisy = [attack.clone(), ("a", false, Ok(true))];
        assert_eq!(after(&run(&of_a, &[0], &noisy, false)), Some(BlindSpot));
        // One that fires on everything catches its attack too.
        let alone = [attack.clone()];
        assert_eq!(after(&run(&of_a, &[], &alone, false)), Some(BlindSpot));
        // Nobody knows how a case that could not run would have come out.
        let broken = ("a", false, Err("no event".to_string()));
        let unsure = [attack.clone(), harmless.clone(), broken];
        assert_eq!(after(&run(&of_a, &[], &unsure, false)), Some(BlindSpot));
        let good = [attack, harmless];
        assert_eq!(after(&run(&of_a, &[], &good, false)), Some(Detected));
        // A scan that stopped early keeps the result; a full one without the rule drops it.
        let both = [a, b.clone()];
        assert_eq!(after(&run(&both, &[1], &[], true)), Some(Detected));
        assert_eq!(after(&run(&[b], &[], &[], false)), Some(BlindSpot));
    }

    #[test]
    fn a_result_holds_only_for_the_text_that_was_run() {
        let good = [("a", true, Ok(true)), ("a", false, Ok(false))];
        let outcome_after = |second: &Run| {
            let mut c = DetectionCoverage::default();
            let first = run(&[sigma("a", "GET")], &[], &good, false);
            c.record_run(RuleProof::of_run(&first, 1));
            c.record_run(RuleProof::of_run(second, 2));
            c.techniques(&[]).first().map(|r| r.outcome)
        };
        let stopped = |rule| outcome_after(&run(&[rule], &[], &[], true));
        assert_eq!(stopped(sigma("a", "GET")), Some(DetectionOutcome::Detected));
        for changed in [sigma("a", "POST"), sigma("renamed", "GET")] {
            assert_ne!(stopped(changed), Some(DetectionOutcome::Detected));
        }
    }

    #[test]
    fn of_two_rules_with_one_title_only_the_one_that_matched_is_logged() {
        let other = sigma("a", "POST").replace("t1190", "t1059");
        let twins = run(&[sigma("a", "GET"), other], &[0], &[], false);
        let mut c = DetectionCoverage::default();
        c.record_run(RuleProof::of_run(&twins, 1));
        let rows: Vec<_> = c
            .techniques(&[])
            .into_iter()
            .map(|r| (r.id, r.outcome))
            .collect();
        assert_eq!(
            rows,
            [
                ("T1059".to_string(), DetectionOutcome::BlindSpot),
                ("T1190".to_string(), DetectionOutcome::Logged)
            ]
        );
    }

    #[test]
    fn a_test_proves_only_the_rule_it_tried_and_only_with_both_kinds_of_case() {
        use crate::detection_runner::{DetectionTestCase, run_detection_test_suite};
        let case = |expected_match, payload: &str| DetectionTestCase {
            id: payload.to_string(),
            description: String::new(),
            expected_match,
            payload: payload.to_string(),
            payload_hex: None,
        };
        let shown = |kind, source: &str, cases: &[DetectionTestCase]| {
            let rule = DetectionRuleInput {
                kind,
                source: source.to_string(),
            };
            let report = run_detection_test_suite(&rule, cases).ok();
            RuleProof::of_test(&rule, report.as_ref(), 1).map(|p| (p.techniques, p.result))
        };
        let falco = "- rule: shell\n  desc: a shell\n  condition: proc.name = bash\n  \
                     tags: [T1059]\n\
                     - rule: dump\n  desc: a dump\n  condition: proc.name = dump\n  \
                     tags: [T1003]\n";
        let (attack, harmless) = (
            case(true, r#"{"proc.name":"bash"}"#),
            case(false, r#"{"proc.name":"ls"}"#),
        );
        let only = vec!["T1059".to_string()];
        let of = |cases: &[DetectionTestCase]| shown(DetectionRuleKind::Falco, falco, cases);
        assert_eq!(
            of(&[attack.clone(), harmless.clone()]),
            Some((only.clone(), RuleResult::Caught))
        );
        assert_eq!(
            of(std::slice::from_ref(&attack)),
            Some((only.clone(), RuleResult::NoHarmlessCase))
        );
        assert_eq!(
            of(&[attack.clone(), harmless.clone(), case(false, "not json")]),
            Some((only.clone(), RuleResult::CaseNotRun))
        );
        let yara = "// not T1003\nrule shell : T1059 { strings: $a = \"bash\" condition: $a }";
        assert_eq!(
            shown(DetectionRuleKind::Yara, yara, &[case(true, "bash")]),
            Some((only, RuleResult::NoHarmlessCase))
        );
        // Falco and YARA would read these as other rules, so nothing is run; each still says which
        // rule it is, so that what it showed before goes.
        let not_run = |technique: &str| Some((vec![technique.to_string()], RuleResult::CaseNotRun));
        let both = [attack, harmless];
        for more in [
            "  exceptions:\n  - {name: known, fields: [proc.name], values: [[bash]]}\n",
            "  enabled: false\n",
            "- rule: shell\n  append: true\n  condition: and proc.name != bash\n",
            "- list: shells\n  append: true\n  items: [zsh]\n",
        ] {
            let source = falco.replacen("- rule: dump", &format!("{more}- rule: dump"), 1);
            assert_eq!(
                shown(DetectionRuleKind::Falco, &source, &both),
                not_run("T1059"),
                "{more}"
            );
        }
        let empty = falco.replacen("  tags", "  exceptions: []\n  tags", 1);
        assert_eq!(
            shown(DetectionRuleKind::Falco, &empty, &both),
            Some((vec!["T1059".to_string()], RuleResult::Caught))
        );
        let private = yara.replace("rule shell", "private rule shell");
        assert_eq!(
            shown(DetectionRuleKind::Yara, &private, &[case(true, "bash")]),
            not_run("T1059")
        );
    }

    #[test]
    fn a_stub_is_a_rule_penta_can_run_and_names_real_countermeasures() {
        for id in [
            "T1078.004",
            "T1055.012",
            "T1558.003",
            "T1610",
            "T1595",
            "T1999",
        ] {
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
        // D3FEND maps nothing to these, though it does to the parent of the second.
        for id in ["T1595", "T1027.006"] {
            assert!(blank(id.to_string()).d3fend.is_empty());
        }
    }
}
