//! A person's verdict on a finding is never changed by a machine, and every report says what
//! the person said.
//!
//! The specification of S14, written before the code. Each group names the line of the contract
//! it holds; everything goes through the public store and the public exports.

use std::collections::BTreeSet;

use domain::{
    BlobStore, EndpointKey, FindingEvidenceRecord, FindingLane, FindingRecord, FindingRetestInput,
    FindingTriageRecord, FindingVerdict, ImageError, ImageSanitizer, MachineEffect, MachineResult,
    MaskRect, NewTry, ParamLocation, ParamRef, PocReplayRecord, ProvenFinding,
    RetestTransitionOutcome, Role, Sanitized, Screenshots, TryActor, Verdict, VerdictAnswer,
    VerdictBy, VerdictEffect, VerdictSource, WorkspaceStore, export_executive_report_html,
    export_findings_csv, export_findings_json, export_findings_markdown,
    export_findings_sarif_value, export_workspace_attestation, export_workspace_pdf,
    finding_verdict_label,
};
use serde_json::Value;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Res<T> = Result<T, Box<dyn std::error::Error>>;

const F: &str = "F";
const FP: &str = "fp-invoices";
const VECTOR: &str = "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N";
/// A second vector, so that a write of it would show.
const OTHER_VECTOR: &str = "CVSS:4.0/AV:N/AC:H/AT:N/PR:H/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N";
const NOTE: &str = "what the person wrote";

// ---- building blocks ----------------------------------------------------------------

fn finding(id: &str, status: &str) -> FindingRecord {
    FindingRecord {
        id: id.into(),
        title: "Invoice of another account".into(),
        severity: "medium".into(),
        vuln_class: "CWE-639".into(),
        status: status.into(),
        asset_id: Some("endpoint:/api/invoices/1".into()),
        traffic_id: Some(7),
        summary: "Read by number.".into(),
        poc_script: Some("curl -i https://shop.test/api/invoices/1".into()),
        created_at_ms: 100,
    }
}

/// What a machine would write over `finding` if nothing held it back.
fn louder(id: &str, status: &str) -> FindingRecord {
    FindingRecord {
        title: "Another title".into(),
        severity: "critical".into(),
        summary: "Another summary.".into(),
        poc_script: Some("curl -i https://shop.test/api/invoices/2".into()),
        traffic_id: Some(8),
        ..finding(id, status)
    }
}

fn triage(id: &str, state: &str, poe: &str, note: &str) -> FindingTriageRecord {
    FindingTriageRecord {
        finding_id: id.into(),
        fingerprint: String::new(),
        poe_level: poe.into(),
        triage_status: state.into(),
        verification_note: note.into(),
        updated_at_ms: 500,
    }
}

/// One finding as a scan left it, with a fingerprint, a vector, and a level and note that a
/// person chose without judging it.
fn workspace() -> Res<WorkspaceStore> {
    let store = WorkspaceStore::open_in_memory()?;
    add(&store, F, FP)?;
    Ok(store)
}

fn add(store: &WorkspaceStore, id: &str, fingerprint: &str) -> TestResult {
    store.upsert_finding_dedup_with_fingerprint(
        &finding(id, "candidate"),
        fingerprint,
        VerdictSource::Scan,
    )?;
    store.set_finding_cvss4_vector(id, VECTOR, 200)?;
    store.upsert_finding_triage(&triage(id, "pending", "L2", NOTE), VerdictSource::Person)?;
    Ok(())
}

/// Everything a machine may not change.
#[derive(Debug, Clone, PartialEq)]
struct State {
    finding: FindingRecord,
    lane: FindingLane,
    closed_at_ms: Option<i64>,
    reopened_at_ms: Option<i64>,
    triage: FindingTriageRecord,
    cvss4: Option<String>,
}

fn state(store: &WorkspaceStore, id: &str) -> Res<State> {
    let life = store
        .list_finding_lifecycles()?
        .into_iter()
        .find(|l| l.finding_id == id)
        .ok_or("no finding")?;
    Ok(State {
        finding: store.get_finding(id)?.ok_or("no finding")?,
        lane: life.lane,
        closed_at_ms: life.closed_at_ms,
        reopened_at_ms: store.finding_reopened_at(id)?,
        triage: store
            .list_finding_triages()?
            .into_iter()
            .find(|t| t.finding_id == id)
            .ok_or("no triage")?,
        cvss4: store
            .list_finding_cvss4_vectors()?
            .into_iter()
            .find(|v| v.finding_id == id)
            .map(|v| v.vector),
    })
}

fn rows(store: &WorkspaceStore, id: &str) -> Res<Vec<FindingVerdict>> {
    Ok(store.finding_verdicts(id)?)
}

fn last_row(store: &WorkspaceStore, id: &str) -> Res<FindingVerdict> {
    Ok(rows(store, id)?.pop().ok_or("no verdict row")?)
}

/// Whether the mark "New result disagrees" is on.
fn marked(store: &WorkspaceStore, id: &str) -> Res<bool> {
    Ok(store
        .verdict_standings()?
        .get(id)
        .is_some_and(|s| s.disagrees.is_some()))
}

fn judged(store: &WorkspaceStore, id: &str) -> Res<bool> {
    Ok(store.verdict_standings()?.get(id).is_some_and(|s| s.judged))
}

fn retest_by(
    store: &WorkspaceStore,
    id: &str,
    verdict: &str,
    given_by: VerdictBy,
    at_ms: i64,
) -> Res<RetestTransitionOutcome> {
    Ok(store.record_finding_retest_with_events(
        &FindingRetestInput {
            finding_id: id,
            timestamp_ms: at_ms,
            verdict,
            status_code: Some(200),
            summary: "retest",
            evidence_blob_hash: None,
            given_by,
        },
        None,
    )?)
}

fn run(store: &WorkspaceStore, verdict: &str) -> Res<RetestTransitionOutcome> {
    retest_by(store, F, verdict, VerdictBy::Run, 2_000)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Proof {
    Verified,
    Open,
    Dismissed,
}

/// What the proof gate writes for `id`: the same shapes it writes today.
fn prove(store: &WorkspaceStore, id: &str, proof: Proof) -> TestResult {
    let (status, lane, state, poe) = match proof {
        Proof::Verified => ("verified", FindingLane::Exploited, "confirmed", "L3"),
        Proof::Open => ("candidate", FindingLane::Candidate, "pending", "L2"),
        Proof::Dismissed => ("dismissed", FindingLane::Refuted, "pending", "L1"),
    };
    let verified = proof == Proof::Verified;
    let evidence = [FindingEvidenceRecord {
        id: 0,
        finding_id: id.into(),
        traffic_id: 41,
        poe_level: "L2".into(),
        note: "cited".into(),
        created_at_ms: 3_000,
    }];
    let replay = PocReplayRecord {
        id: 0,
        finding_id: id.into(),
        timestamp_ms: 3_000,
        passed: true,
        exit_code: 0,
        evidence_blob_hash: None,
    };
    let mut record = triage(id, state, poe, "what the gate wrote");
    record.fingerprint = FP.into();
    record.updated_at_ms = 3_000;
    store.record_proven_finding(&ProvenFinding {
        finding: &louder(id, status),
        cvss4_vector: Some(OTHER_VECTOR),
        lane,
        triage: &record,
        evidence: if proof == Proof::Dismissed {
            &[]
        } else {
            &evidence
        },
        replay: verified.then_some(&replay),
        retest_check: verified.then_some("{\"check\":1}"),
    })?;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Shown,
    Found,
    Gone,
}

impl Kind {
    fn result(self) -> MachineResult {
        match self {
            Self::Shown => MachineResult::Shown,
            Self::Found => MachineResult::Found,
            Self::Gone => MachineResult::Gone,
        }
    }
}

fn say(store: &WorkspaceStore, kind: Kind, note: &str, at_ms: i64) -> Res<MachineEffect> {
    Ok(store.note_machine_result(F, kind.result(), VerdictSource::Import, note, at_ms)?)
}

// ---- the people ---------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Said {
    Exploited,
    NotExploitable,
    FalsePositive,
    AcceptedRisk,
    Ignored,
    WontFix,
    Fixed,
    Duplicate,
    Confirmed,
    TypedFixed,
    TypedStillVulnerable,
}

const EVERY_VERDICT: [Said; 11] = [
    Said::Exploited,
    Said::NotExploitable,
    Said::FalsePositive,
    Said::AcceptedRisk,
    Said::Ignored,
    Said::WontFix,
    Said::Fixed,
    Said::Duplicate,
    Said::Confirmed,
    Said::TypedFixed,
    Said::TypedStillVulnerable,
];

fn judge(store: &WorkspaceStore, id: &str, said: Said) -> TestResult {
    let ids = [id.to_string()];
    let set = |state: &str| store.set_findings_triage_state(&ids, state).map(|_| ());
    match said {
        Said::Exploited => {
            store.set_findings_lane(&ids, FindingLane::Exploited)?;
        }
        Said::NotExploitable => {
            store.set_findings_lane(&ids, FindingLane::Refuted)?;
        }
        Said::FalsePositive => set("false_positive")?,
        // The finding form's way to the same.
        Said::AcceptedRisk => store.upsert_finding_triage(
            &triage(id, "accepted_risk", "L2", NOTE),
            VerdictSource::Person,
        )?,
        Said::Ignored => set("ignored")?,
        Said::WontFix => set("wont_fix")?,
        Said::Fixed => set("fixed")?,
        Said::Duplicate => set("duplicate")?,
        Said::Confirmed => set("confirmed")?,
        Said::TypedFixed => {
            store.record_finding_retest(id, 1_000, "fixed", None, "seen", None)?;
        }
        Said::TypedStillVulnerable => {
            store.record_finding_retest(id, 1_000, "still_vulnerable", None, "seen", None)?;
        }
    }
    Ok(())
}

fn judged_as(said: Said) -> Res<WorkspaceStore> {
    let store = workspace()?;
    judge(&store, F, said)?;
    Ok(store)
}

/// The table of "Does it disagree", row by row.
fn expected(said: Said, kind: Kind) -> MachineEffect {
    use Kind as K;
    use MachineEffect as E;
    match (said, kind) {
        (Said::Duplicate, _) => E::Silent,
        (Said::Fixed | Said::TypedFixed, K::Shown | K::Found) => E::Disagrees,
        (Said::Fixed | Said::TypedFixed, K::Gone) => E::Agrees,
        (Said::NotExploitable | Said::FalsePositive, K::Shown) => E::Disagrees,
        (Said::NotExploitable | Said::FalsePositive, K::Found) => E::Silent,
        (Said::NotExploitable | Said::FalsePositive, K::Gone) => E::Agrees,
        // Accepted and Real.
        (
            Said::AcceptedRisk
            | Said::Ignored
            | Said::WontFix
            | Said::Exploited
            | Said::Confirmed
            | Said::TypedStillVulnerable,
            kind,
        ) => match kind {
            K::Shown => E::Agrees,
            K::Found => E::Silent,
            K::Gone => E::Disagrees,
        },
    }
}

// ---- machine results ----------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Machine {
    /// A retest run, by the name of what it found.
    Retest(&'static str),
    Proof(Proof),
    /// A scan that writes the finding again by its id.
    Rescan,
    /// A tool that reports it as verified, by its id.
    VerifiedImport,
    /// The same fingerprint under a new id.
    ScanByFingerprint,
    VerifiedByFingerprint,
    /// A caller that writes nothing else.
    Note(Kind),
}

const EVERY_MACHINE: [Machine; 15] = [
    Machine::Retest("still_vulnerable"),
    Machine::Retest("fixed"),
    Machine::Retest("inconclusive"),
    Machine::Retest("auth_failed"),
    Machine::Retest("execution_failed"),
    Machine::Proof(Proof::Verified),
    Machine::Proof(Proof::Open),
    Machine::Proof(Proof::Dismissed),
    Machine::Rescan,
    Machine::VerifiedImport,
    Machine::ScanByFingerprint,
    Machine::VerifiedByFingerprint,
    Machine::Note(Kind::Shown),
    Machine::Note(Kind::Found),
    Machine::Note(Kind::Gone),
];

impl Machine {
    /// "What a machine result says".
    fn kind(self) -> Option<Kind> {
        match self {
            Self::Retest("still_vulnerable")
            | Self::Proof(Proof::Verified)
            | Self::VerifiedImport
            | Self::VerifiedByFingerprint => Some(Kind::Shown),
            Self::Retest("fixed") => Some(Kind::Gone),
            Self::Retest(_) | Self::Proof(Proof::Dismissed) => None,
            Self::Proof(Proof::Open) | Self::Rescan | Self::ScanByFingerprint => Some(Kind::Found),
            Self::Note(kind) => Some(kind),
        }
    }

    fn source(self) -> VerdictSource {
        match self {
            Self::Retest(_) => VerdictSource::Retest,
            Self::Proof(_) => VerdictSource::Proof,
            Self::Rescan | Self::ScanByFingerprint | Self::VerifiedByFingerprint => {
                VerdictSource::Scan
            }
            Self::VerifiedImport | Self::Note(_) => VerdictSource::Import,
        }
    }

    fn write(self, store: &WorkspaceStore) -> TestResult {
        match self {
            Self::Retest(verdict) => {
                run(store, verdict)?;
            }
            Self::Proof(proof) => prove(store, F, proof)?,
            Self::Rescan => store.upsert_finding(&louder(F, "candidate"), self.source())?,
            Self::VerifiedImport => {
                store.upsert_finding(&louder(F, "verified"), self.source())?;
            }
            Self::ScanByFingerprint | Self::VerifiedByFingerprint => {
                let status = if self == Self::VerifiedByFingerprint {
                    "verified"
                } else {
                    "candidate"
                };
                let got = store.upsert_finding_dedup_with_fingerprint(
                    &louder("F-again", status),
                    FP,
                    self.source(),
                )?;
                assert_eq!(got, (F.to_string(), true), "a second finding was made");
            }
            Self::Note(kind) => {
                say(store, kind, "seen", 2_000)?;
            }
        }
        Ok(())
    }
}

// ---- "A machine write to a judged finding changes nothing of the finding row, its triage
// row, its CVSS vector or its lane", the tables "What a machine result says" and "Does it
// disagree", and "Silent results add no row". ------------------------------------------

#[test]
fn no_machine_result_changes_what_a_person_judged() -> TestResult {
    for said in EVERY_VERDICT {
        for machine in EVERY_MACHINE {
            let case = format!("{said:?} then {machine:?}");
            let store = judged_as(said)?;
            let before = state(&store, F)?;
            let count = rows(&store, F)?.len();
            machine.write(&store)?;
            assert_eq!(state(&store, F)?, before, "{case}");
            assert_eq!(store.list_findings()?.len(), 1, "{case}");

            let effect = machine
                .kind()
                .map_or(MachineEffect::Silent, |kind| expected(said, kind));
            let standing = store
                .verdict_standings()?
                .remove(F)
                .ok_or_else(|| format!("{case}: no standing"))?;
            assert!(standing.judged, "{case}");
            assert_eq!(standing.given_by, VerdictSource::Person, "{case}");
            assert_eq!(
                standing.disagrees.is_some(),
                effect == MachineEffect::Disagrees,
                "{case}: the mark"
            );
            let now = rows(&store, F)?;
            if effect == MachineEffect::Silent {
                assert_eq!(now.len(), count, "{case}: a silent result added a row");
                continue;
            }
            assert_eq!(now.len(), count + 1, "{case}: rows");
            let row = now.last().ok_or("row")?;
            assert_eq!(row.given_by, machine.source(), "{case}");
            assert_eq!(
                row.result,
                machine.kind().map(Kind::result),
                "{case}: what it said"
            );
            assert_eq!(
                row.effect,
                if effect == MachineEffect::Agrees {
                    VerdictEffect::Agrees
                } else {
                    VerdictEffect::Disagrees
                },
                "{case}"
            );
            assert_eq!(row.status, before.finding.status, "{case}");
            assert_eq!(row.lane, before.lane, "{case}");
            assert_eq!(row.triage_status, before.triage.triage_status, "{case}");
        }
    }
    Ok(())
}

/// `note_machine_result` returns `Unjudged | Silent | Agrees | Disagrees` and never changes
/// the finding; `RetestTransitionOutcome.effect` says the same, and `new_status` is the
/// unchanged one.
#[test]
fn every_caller_is_told_what_became_of_its_result() -> TestResult {
    for said in EVERY_VERDICT {
        for kind in [Kind::Shown, Kind::Found, Kind::Gone] {
            let store = judged_as(said)?;
            let before = state(&store, F)?;
            assert_eq!(
                say(&store, kind, "seen", 2_000)?,
                expected(said, kind),
                "{said:?} {kind:?}"
            );
            assert_eq!(state(&store, F)?, before, "{said:?} {kind:?}");
        }
        for (verdict, effect) in [
            ("still_vulnerable", expected(said, Kind::Shown)),
            ("fixed", expected(said, Kind::Gone)),
            ("inconclusive", MachineEffect::Silent),
        ] {
            let store = judged_as(said)?;
            let status = state(&store, F)?.finding.status;
            let outcome = run(&store, verdict)?;
            assert_eq!(outcome.new_status, status, "{said:?} {verdict}");
            assert_eq!(outcome.previous_status, status, "{said:?} {verdict}");
            // A result that says nothing has no effect to name.
            if verdict != "inconclusive" {
                assert_eq!(outcome.effect, effect, "{said:?} {verdict}");
            }
            assert_eq!(
                store.list_finding_retests(Some(F))?.len(),
                1 + usize::from(matches!(
                    said,
                    Said::TypedFixed | Said::TypedStillVulnerable
                )),
                "{said:?} {verdict}: the retest row is kept"
            );
        }
    }
    Ok(())
}

/// "It may add evidence bindings, a replay row, a retest row, a retest check from a passing
/// proof, and one history row."
#[test]
fn a_proof_of_a_judged_finding_is_still_kept_as_evidence() -> TestResult {
    let store = judged_as(Said::FalsePositive)?;
    prove(&store, F, Proof::Verified)?;
    assert_eq!(store.list_finding_evidence(Some(F))?.len(), 1);
    assert_eq!(store.list_poc_replays(F)?.len(), 1);
    assert_eq!(
        store.finding_retest_check(F)?.as_deref(),
        Some("{\"check\":1}")
    );
    assert_eq!(last_row(&store, F)?.given_by, VerdictSource::Proof);
    Ok(())
}

/// "A machine write to a judged finding changes nothing": a triage state written by a machine
/// is one too, and its trigger would reopen the finding. Settled 17: `confirmed` is Shown,
/// `fixed` is Gone, anything else is Found.
#[test]
fn a_machine_cannot_write_a_triage_state_over_a_person() -> TestResult {
    for said in EVERY_VERDICT {
        for (wanted, kind) in [
            ("confirmed", Kind::Shown),
            ("fixed", Kind::Gone),
            ("pending", Kind::Found),
            ("false_positive", Kind::Found),
            ("accepted_risk", Kind::Found),
        ] {
            let case = format!("{said:?} then {wanted}");
            let store = judged_as(said)?;
            let before = state(&store, F)?;
            let count = rows(&store, F)?.len();
            store.upsert_finding_triage(
                &triage(F, wanted, "L4", "a machine's note"),
                VerdictSource::Agent,
            )?;
            assert_eq!(state(&store, F)?, before, "{case}");
            let effect = expected(said, kind);
            assert_eq!(
                marked(&store, F)?,
                effect == MachineEffect::Disagrees,
                "{case}: the mark"
            );
            if effect == MachineEffect::Silent {
                assert_eq!(rows(&store, F)?.len(), count, "{case}");
                continue;
            }
            assert_eq!(rows(&store, F)?.len(), count + 1, "{case}");
            let row = last_row(&store, F)?;
            assert_eq!(row.given_by, VerdictSource::Agent, "{case}");
            assert_eq!(row.result, Some(kind.result()), "{case}");
        }
    }
    Ok(())
}

/// Settled 6: "The guard is by finding id and by fingerprint, before anything is written."
#[test]
fn the_guard_holds_by_id_and_by_fingerprint() -> TestResult {
    // (what comes in, under which id, with which fingerprint)
    let cases = [
        ("the same id and fingerprint", F, FP),
        ("the same id, another fingerprint", F, "fp-other"),
        ("the same id, no fingerprint", F, ""),
        ("a new id, the same fingerprint", "F-new", FP),
    ];
    for (case, id, fingerprint) in cases {
        for status in ["candidate", "verified"] {
            let store = judged_as(Said::FalsePositive)?;
            let before = state(&store, F)?;
            let (kept, merged) = store.upsert_finding_dedup_with_fingerprint(
                &louder(id, status),
                fingerprint,
                VerdictSource::Agent,
            )?;
            assert_eq!(kept, F, "{case} {status}");
            assert!(merged, "{case} {status}: it is the finding already there");
            assert_eq!(state(&store, F)?, before, "{case} {status}");
            assert_eq!(store.list_findings()?.len(), 1, "{case} {status}");
        }
    }
    Ok(())
}

/// "Passing `Person` to the first two is an error."
#[test]
fn a_scans_way_in_refuses_to_speak_as_a_person() -> TestResult {
    let store = workspace()?;
    let before = state(&store, F)?;
    assert!(
        store
            .upsert_finding(&louder(F, "verified"), VerdictSource::Person)
            .is_err()
    );
    assert!(
        store
            .upsert_finding_dedup_with_fingerprint(
                &louder("F-new", "verified"),
                "fp-new",
                VerdictSource::Person
            )
            .is_err()
    );
    assert_eq!(state(&store, F)?, before);
    assert_eq!(store.list_findings()?.len(), 1);
    Ok(())
}

// ---- The mark: "on when the newest agreeing-or-disagreeing machine row after the last
// person row disagrees". ----------------------------------------------------------------

#[test]
fn the_newest_result_that_takes_a_side_sets_the_mark() -> TestResult {
    use Kind::{Found, Gone, Shown};
    type Steps = &'static [(Kind, bool)];
    let cases: [(&str, Said, Steps); 4] = [
        (
            "a fix that did not hold, then did",
            Said::Fixed,
            &[(Shown, true), (Gone, false), (Found, true)],
        ),
        (
            "shown to be gone, then shown again",
            Said::Exploited,
            &[(Gone, true), (Found, true), (Shown, false), (Gone, true)],
        ),
        (
            "a silent result leaves it on",
            Said::FalsePositive,
            &[(Found, false), (Shown, true), (Found, true), (Gone, false)],
        ),
        (
            "a duplicate is never marked",
            Said::Duplicate,
            &[(Shown, false), (Found, false), (Gone, false)],
        ),
    ];
    for (case, said, steps) in cases {
        let store = judged_as(said)?;
        for (at, (kind, on)) in steps.iter().enumerate() {
            say(&store, *kind, "seen", 2_000 + i64::try_from(at)?)?;
            assert_eq!(marked(&store, F)?, *on, "{case}, step {at}");
        }
    }
    // A result that says nothing does not take the mark away.
    let store = judged_as(Said::FalsePositive)?;
    run(&store, "still_vulnerable")?;
    run(&store, "inconclusive")?;
    prove(&store, F, Proof::Dismissed)?;
    assert!(marked(&store, F)?);
    Ok(())
}

#[test]
fn the_mark_carries_the_result_that_disagrees() -> TestResult {
    let store = judged_as(Said::FalsePositive)?;
    say(&store, Kind::Shown, "the scanner reproduced it", 7_000)?;
    let standing = store.verdict_standings()?.remove(F).ok_or("standing")?;
    let row = standing.disagrees.ok_or("no mark")?;
    assert_eq!(row.result, Some(MachineResult::Shown));
    assert_eq!(row.given_by, VerdictSource::Import);
    assert_eq!(row.note, "the scanner reproduced it");
    assert_eq!(row.at_ms, 7_000);
    // Settled 12: the row in force is the newest applied one, so still the person's.
    assert_eq!(standing.given_by, VerdictSource::Person);
    let applied = rows(&store, F)?
        .into_iter()
        .rfind(|r| r.effect == VerdictEffect::Applied)
        .ok_or("applied")?;
    assert_eq!(standing.at_ms, applied.at_ms);
    Ok(())
}

// ---- "Keep mine" and "Use new result"; settled 4. ------------------------------------

/// Each way a result disagrees: what was said, and by which kind.
const DISAGREEMENTS: [(Said, Kind); 8] = [
    (Said::Fixed, Kind::Shown),
    (Said::Fixed, Kind::Found),
    (Said::FalsePositive, Kind::Shown),
    (Said::NotExploitable, Kind::Shown),
    (Said::AcceptedRisk, Kind::Gone),
    (Said::WontFix, Kind::Gone),
    (Said::Exploited, Kind::Gone),
    (Said::Confirmed, Kind::Gone),
];

#[test]
fn keep_mine_takes_the_mark_away_and_silences_what_it_answered_except_for_fixed() -> TestResult {
    for (said, kind) in DISAGREEMENTS {
        let case = format!("{said:?} {kind:?}");
        let store = judged_as(said)?;
        say(&store, kind, "seen", 2_000)?;
        let before = state(&store, F)?;
        assert!(
            store.answer_new_result(F, VerdictAnswer::KeepMine)?,
            "{case}"
        );
        assert_eq!(state(&store, F)?, before, "{case}");
        assert!(!marked(&store, F)?, "{case}");
        let row = last_row(&store, F)?;
        assert_eq!(row.given_by, VerdictSource::Person, "{case}");
        assert_eq!(row.effect, VerdictEffect::Applied, "{case}");
        assert_eq!(row.result, Some(kind.result()), "{case}");

        // Answered: there is nothing left to answer, with either word.
        assert!(
            !store.answer_new_result(F, VerdictAnswer::KeepMine)?,
            "{case}"
        );
        assert!(
            !store.answer_new_result(F, VerdictAnswer::UseNew)?,
            "{case}"
        );
        assert_eq!(state(&store, F)?, before, "{case}");

        let count = rows(&store, F)?.len();
        let again = say(&store, kind, "seen again", 3_000)?;
        if said == Said::Fixed {
            assert_eq!(
                again,
                MachineEffect::Disagrees,
                "{case}: a fix can break again"
            );
            assert!(marked(&store, F)?, "{case}");
        } else {
            assert_eq!(again, MachineEffect::Silent, "{case}");
            assert!(!marked(&store, F)?, "{case}");
            assert_eq!(rows(&store, F)?.len(), count, "{case}");
        }
    }
    Ok(())
}

#[test]
fn what_keep_mine_silenced_speaks_again_after_the_next_person_verdict() -> TestResult {
    let store = judged_as(Said::FalsePositive)?;
    run(&store, "still_vulnerable")?;
    assert!(store.answer_new_result(F, VerdictAnswer::KeepMine)?);
    // From another source too it is the same kind.
    assert_eq!(
        say(&store, Kind::Shown, "seen", 3_000)?,
        MachineEffect::Silent
    );
    judge(&store, F, Said::FalsePositive)?;
    assert_eq!(
        say(&store, Kind::Shown, "seen", 4_000)?,
        MachineEffect::Disagrees
    );
    assert!(marked(&store, F)?);
    Ok(())
}

#[test]
fn an_answer_with_no_mark_does_nothing() -> TestResult {
    let unjudged = workspace()?;
    let agreed = judged_as(Said::Exploited)?;
    say(&agreed, Kind::Shown, "seen", 2_000)?;
    for store in [unjudged, agreed] {
        let before = (state(&store, F)?, rows(&store, F)?);
        for answer in [VerdictAnswer::KeepMine, VerdictAnswer::UseNew] {
            assert!(!store.answer_new_result(F, answer)?);
        }
        assert_eq!((state(&store, F)?, rows(&store, F)?), before);
    }
    Ok(())
}

/// "Use new result gives the finding the state that machine row would have given ... as a
/// person's act."
#[test]
fn use_new_result_gives_the_state_the_machine_would_have_given() -> TestResult {
    for (said, kind) in DISAGREEMENTS {
        let case = format!("{said:?} {kind:?}");
        let store = judged_as(said)?;
        say(&store, kind, "seen", 2_000)?;
        let was_closed = state(&store, F)?.closed_at_ms.is_some();
        assert!(store.answer_new_result(F, VerdictAnswer::UseNew)?, "{case}");
        let now = state(&store, F)?;
        assert!(!marked(&store, F)?, "{case}");
        assert_eq!(
            last_row(&store, F)?.given_by,
            VerdictSource::Person,
            "{case}"
        );
        assert_eq!(
            last_row(&store, F)?.effect,
            VerdictEffect::Applied,
            "{case}"
        );
        let got = (
            now.finding.status.as_str(),
            now.triage.triage_status.as_str(),
        );
        match kind {
            Kind::Shown => {
                assert_eq!(got, ("verified", "confirmed"), "{case}");
                assert_eq!(now.lane, FindingLane::Exploited, "{case}");
                assert_eq!(now.closed_at_ms, None, "{case}");
                assert_eq!(now.reopened_at_ms.is_some(), was_closed, "{case}");
                assert!(judged(&store, F)?, "{case}");
            }
            Kind::Found => {
                assert_eq!(got, ("candidate", "pending"), "{case}");
                assert_eq!(now.lane, FindingLane::Candidate, "{case}");
                assert_eq!(now.closed_at_ms, None, "{case}");
                // The not-judged state: the machine has the finding again.
                assert!(!judged(&store, F)?, "{case}");
                assert_eq!(run(&store, "still_vulnerable")?.new_status, "verified");
            }
            Kind::Gone => {
                assert_eq!(got, ("fixed", "fixed"), "{case}");
                assert!(now.closed_at_ms.is_some(), "{case}");
                assert!(judged(&store, F)?, "{case}");
                assert_eq!(
                    say(&store, Kind::Shown, "back", 3_000)?,
                    MachineEffect::Disagrees,
                    "{case}: the finding is judged Fixed from then on"
                );
            }
        }
    }
    Ok(())
}

// ---- "A machine row equal in kind, source and effect to the newest row of the finding only
// moves that row's time and note: rescans do not grow the table." -------------------------

#[test]
fn the_same_result_again_moves_one_row_instead_of_adding_one() -> TestResult {
    for (said, kind) in [
        (Said::FalsePositive, Kind::Shown),
        (Said::Exploited, Kind::Shown),
    ] {
        let store = judged_as(said)?;
        say(&store, kind, "first", 2_000)?;
        let count = rows(&store, F)?.len();
        for at in 0..20 {
            say(&store, kind, "latest", 3_000 + at)?;
        }
        assert_eq!(rows(&store, F)?.len(), count, "{said:?}");
        let row = last_row(&store, F)?;
        assert_eq!(
            (row.at_ms, row.note.as_str()),
            (3_019, "latest"),
            "{said:?}"
        );

        // Another source is another row, once.
        run(&store, "still_vulnerable")?;
        run(&store, "still_vulnerable")?;
        assert_eq!(rows(&store, F)?.len(), count + 1, "{said:?}");
        assert_eq!(store.list_finding_retests(Some(F))?.len(), 2, "{said:?}");
    }
    Ok(())
}

#[test]
fn rescans_of_any_finding_do_not_grow_its_history() -> TestResult {
    for said in [None, Some(Said::FalsePositive), Some(Said::Fixed)] {
        let store = workspace()?;
        if let Some(said) = said {
            judge(&store, F, said)?;
        }
        let rescan = || -> TestResult {
            store.upsert_finding_dedup_with_fingerprint(
                &finding("F-again", "candidate"),
                FP,
                VerdictSource::Scan,
            )?;
            Ok(())
        };
        rescan()?;
        let count = rows(&store, F)?.len();
        for _ in 0..10 {
            rescan()?;
        }
        assert_eq!(rows(&store, F)?.len(), count, "{said:?}");
    }
    Ok(())
}

// ---- "A machine write to a finding that is not judged behaves as today, and adds a history
// row when it changed status, lane or triage." --------------------------------------------

#[test]
fn a_finding_nobody_judged_follows_the_machine_as_today() -> TestResult {
    type Step = fn(&WorkspaceStore) -> TestResult;
    let cases: [(&str, Step, &str, &str, FindingLane, VerdictSource); 4] = [
        (
            "a retest shows it",
            |s| run(s, "still_vulnerable").map(drop),
            "verified",
            "confirmed",
            FindingLane::Exploited,
            VerdictSource::Retest,
        ),
        (
            "a retest finds it gone",
            |s| run(s, "fixed").map(drop),
            "fixed",
            "fixed",
            FindingLane::Candidate,
            VerdictSource::Retest,
        ),
        (
            "a proof verifies it",
            |s| prove(s, F, Proof::Verified),
            "verified",
            "confirmed",
            FindingLane::Exploited,
            VerdictSource::Proof,
        ),
        (
            "a proof dismisses it",
            |s| prove(s, F, Proof::Dismissed),
            "dismissed",
            "pending",
            FindingLane::Refuted,
            VerdictSource::Proof,
        ),
    ];
    for (case, step, status, triage_state, lane, source) in cases {
        let store = workspace()?;
        let count = rows(&store, F)?.len();
        step(&store)?;
        let now = state(&store, F)?;
        assert_eq!(now.finding.status, status, "{case}");
        assert_eq!(now.triage.triage_status, triage_state, "{case}");
        assert_eq!(now.lane, lane, "{case}");
        assert!(!judged(&store, F)?, "{case}");
        assert!(!marked(&store, F)?, "{case}");
        assert_eq!(rows(&store, F)?.len(), count + 1, "{case}");
        let row = last_row(&store, F)?;
        assert_eq!(row.effect, VerdictEffect::Applied, "{case}");
        // Settled 17: a proof that did not hold says no result, but what it changed is kept.
        if status == "dismissed" {
            assert_eq!(row.result, None, "{case}");
        }
        let standing = store.verdict_standings()?.remove(F).ok_or("standing")?;
        assert_eq!(standing.given_by, source, "{case}");
    }
    Ok(())
}

#[test]
fn an_unjudged_finding_answers_a_caller_that_it_is_unjudged() -> TestResult {
    let store = workspace()?;
    let before = state(&store, F)?;
    for kind in [Kind::Shown, Kind::Found, Kind::Gone] {
        assert_eq!(say(&store, kind, "seen", 2_000)?, MachineEffect::Unjudged);
    }
    assert_eq!(state(&store, F)?, before);
    assert!(!marked(&store, F)?);
    for verdict in ["inconclusive", "auth_failed", "execution_failed"] {
        let history = rows(&store, F)?;
        assert_eq!(
            run(&store, verdict)?.effect,
            MachineEffect::Unjudged,
            "{verdict}"
        );
        assert_eq!(state(&store, F)?, before, "{verdict}");
        assert_eq!(rows(&store, F)?, history, "{verdict}");
    }
    assert_eq!(run(&store, "fixed")?.effect, MachineEffect::Unjudged);
    assert_eq!(run(&store, "still_vulnerable")?.new_status, "verified");
    Ok(())
}

#[test]
fn a_rescan_still_raises_what_nobody_judged_and_reopens_what_only_the_gate_dismissed() -> TestResult
{
    let store = workspace()?;
    store.upsert_finding_dedup_with_fingerprint(
        &louder("F-again", "verified"),
        FP,
        VerdictSource::Scan,
    )?;
    let now = state(&store, F)?;
    assert_eq!(
        (now.finding.status.as_str(), now.finding.severity.as_str()),
        ("verified", "critical")
    );

    let store = workspace()?;
    prove(&store, F, Proof::Dismissed)?;
    assert!(store.dismissed_by_gate(F)?);
    store.upsert_finding_dedup_with_fingerprint(
        &finding("F-again", "candidate"),
        FP,
        VerdictSource::Scan,
    )?;
    assert_eq!(state(&store, F)?.finding.status, "candidate");
    assert_eq!(state(&store, F)?.lane, FindingLane::Candidate);
    Ok(())
}

/// "`dismissed_by_gate` also needs that no person has judged the finding", and settled 16:
/// "A person moving a gate-dismissed finding to Refuted also turns status `dismissed` into
/// `candidate`, so its label is Not exploitable, not Dismissed."
#[test]
fn what_a_person_refuted_after_the_gate_stays_refuted() -> TestResult {
    let store = workspace()?;
    prove(&store, F, Proof::Dismissed)?;
    judge(&store, F, Said::NotExploitable)?;
    assert!(!store.dismissed_by_gate(F)?);
    let now = state(&store, F)?;
    assert_eq!(now.finding.status, "candidate");
    assert_eq!(now.triage.triage_status, "pending");
    assert_eq!(now.lane, FindingLane::Refuted);
    assert_eq!(
        finding_verdict_label(&now.finding.status, &now.triage.triage_status, now.lane),
        "Not exploitable"
    );
    let r = reports(&store)?;
    check_machine_formats(
        &r,
        "refuted after the gate",
        "refuted",
        "Not exploitable",
        "person",
        false,
    )?;
    check_written_formats(
        &r,
        "refuted after the gate",
        "Not exploitable",
        "person",
        false,
    );
    let before = state(&store, F)?;
    for machine in [Machine::ScanByFingerprint, Machine::VerifiedByFingerprint] {
        machine.write(&store)?;
        assert_eq!(state(&store, F)?, before, "{machine:?}");
    }
    assert!(
        marked(&store, F)?,
        "shown, though the person said it is not exploitable"
    );
    Ok(())
}

/// "Judged = the finding's last person row left a state other than lane candidate + triage
/// pending with an unresolved status. Setting it back to that hands the finding to the machine
/// again."
#[test]
fn a_person_can_hand_a_finding_back_to_the_machine() -> TestResult {
    let lane = |s: &WorkspaceStore| -> TestResult {
        s.set_findings_lane(&[F.to_string()], FindingLane::Candidate)?;
        Ok(())
    };
    let pending = |s: &WorkspaceStore| -> TestResult {
        s.set_findings_triage_state(&[F.to_string()], "pending")?;
        Ok(())
    };
    for said in [Said::Exploited, Said::NotExploitable, Said::Confirmed] {
        for back in [&lane as &dyn Fn(&WorkspaceStore) -> TestResult, &pending] {
            let store = judged_as(said)?;
            assert!(judged(&store, F)?, "{said:?}");
            back(&store)?;
            assert!(!judged(&store, F)?, "{said:?}");
            assert_eq!(
                run(&store, "still_vulnerable")?.new_status,
                "verified",
                "{said:?}"
            );
        }
    }
    Ok(())
}

// ---- Settled 1: "A person's act writes one coherent state; the last act wins." ----------

#[derive(Debug, Clone, Copy)]
enum Act {
    Lane(FindingLane),
    Triage(&'static str),
}

fn now_is(store: &WorkspaceStore, act: Act) -> Res<bool> {
    Ok(matches!(act, Act::Triage(wanted) if state(store, F)?.triage.triage_status == wanted))
}

#[test]
fn every_act_of_a_person_writes_one_coherent_state() -> TestResult {
    use Act::{Lane, Triage};
    use FindingLane::{Candidate, Exploited, Refuted};
    use Said::{
        AcceptedRisk, Confirmed, Duplicate, FalsePositive, Fixed, Ignored, NotExploitable,
        TypedStillVulnerable, WontFix,
    };
    // (from, act, status, triage, lane, closed)
    type Row = (
        Option<Said>,
        Act,
        &'static str,
        &'static str,
        FindingLane,
        bool,
    );
    let table: [Row; 30] = [
        // Lane Exploited.
        (
            None,
            Lane(Exploited),
            "verified",
            "confirmed",
            Exploited,
            false,
        ),
        (
            Some(FalsePositive),
            Lane(Exploited),
            "verified",
            "confirmed",
            Exploited,
            false,
        ),
        (
            Some(NotExploitable),
            Lane(Exploited),
            "verified",
            "confirmed",
            Exploited,
            false,
        ),
        (
            Some(Fixed),
            Lane(Exploited),
            "fixed",
            "fixed",
            Exploited,
            true,
        ),
        (
            Some(Duplicate),
            Lane(Exploited),
            "duplicate",
            "duplicate",
            Exploited,
            true,
        ),
        (
            Some(AcceptedRisk),
            Lane(Exploited),
            "candidate",
            "accepted_risk",
            Exploited,
            false,
        ),
        (
            Some(Ignored),
            Lane(Exploited),
            "candidate",
            "ignored",
            Exploited,
            false,
        ),
        (
            Some(WontFix),
            Lane(Exploited),
            "candidate",
            "wont_fix",
            Exploited,
            false,
        ),
        // Lane Candidate.
        (
            Some(TypedStillVulnerable),
            Lane(Candidate),
            "candidate",
            "pending",
            Candidate,
            false,
        ),
        (
            Some(FalsePositive),
            Lane(Candidate),
            "candidate",
            "pending",
            Candidate,
            false,
        ),
        (
            Some(Fixed),
            Lane(Candidate),
            "fixed",
            "fixed",
            Candidate,
            true,
        ),
        (
            Some(Duplicate),
            Lane(Candidate),
            "duplicate",
            "duplicate",
            Candidate,
            true,
        ),
        (
            Some(AcceptedRisk),
            Lane(Candidate),
            "candidate",
            "accepted_risk",
            Candidate,
            false,
        ),
        // Lane Not exploitable.
        (None, Lane(Refuted), "candidate", "pending", Refuted, false),
        (
            Some(TypedStillVulnerable),
            Lane(Refuted),
            "candidate",
            "pending",
            Refuted,
            false,
        ),
        (
            Some(Confirmed),
            Lane(Refuted),
            "candidate",
            "pending",
            Refuted,
            false,
        ),
        (
            Some(Fixed),
            Lane(Refuted),
            "candidate",
            "pending",
            Refuted,
            false,
        ),
        (
            Some(Duplicate),
            Lane(Refuted),
            "candidate",
            "pending",
            Refuted,
            false,
        ),
        (
            Some(FalsePositive),
            Lane(Refuted),
            "false_positive",
            "false_positive",
            Refuted,
            true,
        ),
        // Triage pending.
        (
            Some(TypedStillVulnerable),
            Triage("pending"),
            "candidate",
            "pending",
            Candidate,
            false,
        ),
        (
            Some(NotExploitable),
            Triage("pending"),
            "candidate",
            "pending",
            Candidate,
            false,
        ),
        (
            Some(Fixed),
            Triage("pending"),
            "candidate",
            "pending",
            Candidate,
            false,
        ),
        // Triage confirmed.
        (
            Some(NotExploitable),
            Triage("confirmed"),
            "candidate",
            "confirmed",
            Candidate,
            false,
        ),
        (
            Some(Fixed),
            Triage("confirmed"),
            "candidate",
            "confirmed",
            Candidate,
            false,
        ),
        (
            Some(TypedStillVulnerable),
            Triage("confirmed"),
            "verified",
            "confirmed",
            Exploited,
            false,
        ),
        // Triage fixed, false positive, duplicate: as today.
        (
            Some(TypedStillVulnerable),
            Triage("fixed"),
            "fixed",
            "fixed",
            Exploited,
            true,
        ),
        (
            Some(TypedStillVulnerable),
            Triage("false_positive"),
            "false_positive",
            "false_positive",
            Exploited,
            true,
        ),
        (
            Some(Fixed),
            Triage("duplicate"),
            "duplicate",
            "duplicate",
            Candidate,
            true,
        ),
        (
            Some(FalsePositive),
            Triage("fixed"),
            "fixed",
            "fixed",
            Candidate,
            true,
        ),
        (
            None,
            Triage("false_positive"),
            "false_positive",
            "false_positive",
            Candidate,
            true,
        ),
    ];
    for (from, act, status, triage_state, lane, closed) in table {
        for through_the_form in [false, true] {
            let ids = [F.to_string()];
            let case = format!("{from:?} then {act:?} (form: {through_the_form})");
            let store = workspace()?;
            if let Some(from) = from {
                judge(&store, F, from)?;
            }
            // The form sends a triage state only when another one is picked (settled 2).
            if through_the_form && from == Some(TypedStillVulnerable) && now_is(&store, act)? {
                continue;
            }
            // A mark open before the act, where one can be: the act answers it.
            if let Some(from) = from {
                for kind in [Kind::Shown, Kind::Gone] {
                    if expected(from, kind) == MachineEffect::Disagrees {
                        say(&store, kind, "seen", 1_500)?;
                    }
                }
            }
            let count = rows(&store, F)?.len();
            match act {
                Lane(lane) if !through_the_form => {
                    store.set_findings_lane(&ids, lane)?;
                }
                Triage(wanted) if through_the_form => {
                    store.upsert_finding_triage(
                        &triage(F, wanted, "L2", NOTE),
                        VerdictSource::Person,
                    )?;
                }
                Triage(wanted) => {
                    store.set_findings_triage_state(&ids, wanted)?;
                }
                // The form has no lane.
                Lane(_) => continue,
            }
            let now = state(&store, F)?;
            assert_eq!(now.finding.status, status, "{case}");
            assert_eq!(now.triage.triage_status, triage_state, "{case}");
            assert_eq!(now.lane, lane, "{case}");
            assert_eq!(now.closed_at_ms.is_some(), closed, "{case}");
            assert_eq!(now.triage.poe_level, "L2", "{case}: the level stays");
            assert_eq!(now.triage.verification_note, NOTE, "{case}: the note stays");
            assert!(!marked(&store, F)?, "{case}: the act answers the mark");
            assert_eq!(rows(&store, F)?.len(), count + 1, "{case}");
            let row = last_row(&store, F)?;
            assert_eq!(row.given_by, VerdictSource::Person, "{case}");
            assert_eq!(row.effect, VerdictEffect::Applied, "{case}");
            assert_eq!(
                (row.status.as_str(), row.triage_status.as_str(), row.lane),
                (status, triage_state, lane),
                "{case}"
            );
        }
    }
    Ok(())
}

/// "A person's act always takes effect": also the retest a person types on a finding they
/// judged before.
#[test]
fn the_last_person_verdict_wins() -> TestResult {
    let store = judged_as(Said::FalsePositive)?;
    let outcome = retest_by(&store, F, "still_vulnerable", VerdictBy::Person, 2_000)?;
    assert_eq!(outcome.new_status, "verified");
    assert_eq!(outcome.effect, MachineEffect::Unjudged);
    assert_eq!(state(&store, F)?.lane, FindingLane::Exploited);
    judge(&store, F, Said::NotExploitable)?;
    assert_eq!(state(&store, F)?.lane, FindingLane::Refuted);
    let outcome = retest_by(&store, F, "fixed", VerdictBy::Person, 3_000)?;
    assert_eq!(outcome.new_status, "fixed");
    assert_eq!(
        say(&store, Kind::Shown, "back", 4_000)?,
        MachineEffect::Disagrees
    );
    Ok(())
}

/// Settled 3: "A typed retest of `inconclusive`, `auth_failed` or `execution_failed` writes
/// the retest row only: no verdict row."
#[test]
fn a_typed_retest_without_a_verdict_is_none() -> TestResult {
    for verdict in ["inconclusive", "auth_failed", "execution_failed"] {
        for marked_first in [false, true] {
            let case = format!("{verdict}, marked {marked_first}");
            let store = workspace()?;
            if marked_first {
                judge(&store, F, Said::FalsePositive)?;
                say(&store, Kind::Shown, "seen", 1_500)?;
            }
            let before = (state(&store, F)?, rows(&store, F)?);
            retest_by(&store, F, verdict, VerdictBy::Person, 2_000)?;
            assert_eq!((state(&store, F)?, rows(&store, F)?), before, "{case}");
            assert_eq!(judged(&store, F)?, marked_first, "{case}");
            assert_eq!(marked(&store, F)?, marked_first, "{case}");
            assert_eq!(store.list_finding_retests(Some(F))?.len(), 1, "{case}");
        }
    }
    Ok(())
}

/// "A form save that changed neither is no verdict", and settled 2:
/// "`upsert_finding_by_hand` never writes status or lane of an existing row."
#[test]
fn saving_the_form_without_touching_status_or_triage_judges_nothing() -> TestResult {
    let store = workspace()?;
    let count = rows(&store, F)?.len();
    store.upsert_finding_by_hand(&louder(F, "verified"))?;
    let now = state(&store, F)?;
    assert_eq!(now.finding.title, "Another title");
    assert_eq!(now.finding.status, "candidate");
    assert_eq!(now.lane, FindingLane::Candidate);
    assert_eq!(rows(&store, F)?.len(), count);
    assert!(!judged(&store, F)?);

    // On a judged one the text is the person's to change, and a stale status does not reopen.
    let store = judged_as(Said::AcceptedRisk)?;
    let before = state(&store, F)?;
    store.upsert_finding_by_hand(&louder(F, "verified"))?;
    let now = state(&store, F)?;
    assert_eq!(now.finding.title, "Another title");
    assert_eq!(now.finding.status, before.finding.status);
    assert_eq!(now.lane, before.lane);
    assert_eq!(now.triage, before.triage);
    assert!(judged(&store, F)?);
    Ok(())
}

/// "`finding_verdict_label`: one word for people."
#[test]
fn one_word_names_each_verdict() {
    use FindingLane::{Candidate, Exploited, Refuted};
    for (status, state, lane, word) in [
        ("duplicate", "duplicate", Candidate, "Duplicate"),
        ("fixed", "fixed", Exploited, "Fixed"),
        (
            "false_positive",
            "false_positive",
            Candidate,
            "False positive",
        ),
        ("candidate", "accepted_risk", Candidate, "Accepted risk"),
        ("candidate", "ignored", Candidate, "Ignored"),
        ("candidate", "wont_fix", Candidate, "Won't fix"),
        ("closed", "pending", Candidate, "Closed"),
        ("candidate", "pending", Refuted, "Not exploitable"),
        ("verified", "confirmed", Exploited, "Exploited"),
        ("candidate", "confirmed", Candidate, "Confirmed"),
        ("dismissed", "pending", Refuted, "Dismissed"),
        ("candidate", "pending", Candidate, "New"),
    ] {
        assert_eq!(
            finding_verdict_label(status, state, lane),
            word,
            "{status} {state} {lane}"
        );
    }
}

/// "One table `finding_verdicts`: ... finding_id (cascade)".
#[test]
fn a_deleted_finding_takes_its_history_with_it() -> TestResult {
    let store = judged_as(Said::FalsePositive)?;
    store.delete_findings(&[F.to_string()])?;
    assert!(store.finding_verdicts(F)?.is_empty());
    assert!(!store.verdict_standings()?.contains_key(F));
    Ok(())
}

// ---- Settled 7 and "Callers": the ledger of tries. ------------------------------------

fn found_again(store: &WorkspaceStore, at_ms: i64) -> TestResult {
    let key = EndpointKey::observed("GET", "https://shop.test/api/invoices").ok_or("url")?;
    store.record_tries(
        &key,
        None,
        &[NewTry {
            param: ParamRef::named(ParamLocation::Query, "id"),
            check: None,
            role: Role::Unknown,
            actor: TryActor::Scanner,
            verdict: Verdict::Issue,
            supersedes: None,
            run: "r".into(),
            at_ms,
            exchanges: Vec::new(),
            finding: Some(F.into()),
        }],
    )?;
    Ok(())
}

/// What the ledger says of the one place tried.
fn ledger_says(store: &WorkspaceStore) -> Res<String> {
    let ledger = store.ledger(None)?;
    let cell = ledger
        .first()
        .and_then(|e| e.cells.first())
        .ok_or("no cell")?;
    Ok(cell.standing.verdict.outcome().to_string())
}

#[test]
fn both_answers_end_the_tries_of_a_finding_left_fixed_or_rejected() -> TestResult {
    for (said, kind, answer, ledger) in [
        (
            Said::Fixed,
            Kind::Shown,
            VerdictAnswer::KeepMine,
            "no_issue",
        ),
        (
            Said::FalsePositive,
            Kind::Shown,
            VerdictAnswer::KeepMine,
            "no_issue",
        ),
        (
            Said::NotExploitable,
            Kind::Shown,
            VerdictAnswer::KeepMine,
            "no_issue",
        ),
        (
            Said::Exploited,
            Kind::Gone,
            VerdictAnswer::UseNew,
            "no_issue",
        ),
        (
            Said::Exploited,
            Kind::Gone,
            VerdictAnswer::KeepMine,
            "issue",
        ),
        (Said::Fixed, Kind::Shown, VerdictAnswer::UseNew, "issue"),
    ] {
        let case = format!("{said:?} {kind:?} {ledger}");
        let store = judged_as(said)?;
        found_again(&store, 1_500)?;
        assert_eq!(ledger_says(&store)?, "issue", "{case}");
        say(&store, kind, "seen", 2_000)?;
        assert!(store.answer_new_result(F, answer)?, "{case}");
        assert_eq!(ledger_says(&store)?, ledger, "{case}");
    }
    Ok(())
}

#[test]
fn a_retest_that_was_not_applied_ends_nothing_in_the_ledger() -> TestResult {
    for said in [Said::Exploited, Said::AcceptedRisk] {
        let store = judged_as(said)?;
        found_again(&store, 1_500)?;
        run(&store, "fixed")?;
        assert_eq!(ledger_says(&store)?, "issue", "{said:?}");
    }
    Ok(())
}

// ---- "Old data" and settled 10. -------------------------------------------------------

const SEEDED_NOTE: &str = "Set before verdicts were recorded";

/// A finding as an older Penta stored it.
#[derive(Debug, Clone, Copy)]
struct Old {
    id: &'static str,
    status: &'static str,
    /// `None`: no triage row.
    triage: Option<&'static str>,
    lane: &'static str,
    /// Retests, oldest first: the verdict and who gave it.
    retests: &'static [(&'static str, &'static str)],
}

const fn old(
    id: &'static str,
    status: &'static str,
    triage: &'static str,
    lane: &'static str,
) -> Old {
    Old {
        id,
        status,
        triage: Some(triage),
        lane,
        retests: &[],
    }
}

impl Old {
    const fn retested(mut self, retests: &'static [(&'static str, &'static str)]) -> Self {
        self.retests = retests;
        self
    }
}

const CREATED: i64 = 100;
const TRIAGED: i64 = 400;
const CLOSED: i64 = 300;

/// A database of the schema before 0037 that holds `findings`, then opened by today's code.
fn upgraded(findings: &[Old]) -> Res<(tempfile::TempDir, WorkspaceStore)> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("workspace.sqlite");
    drop(WorkspaceStore::open(&path)?);
    let conn = rusqlite::Connection::open(&path)?;
    conn.execute_batch("DROP TABLE finding_verdicts;")?;
    let gone = conn.execute("DELETE FROM schema_migrations WHERE name LIKE '0037%'", [])?;
    assert_eq!(gone, 1, "the verdict table comes with migration 0037");
    for f in findings {
        conn.execute(
            "INSERT INTO findings (id, title, severity, vuln_class, status, summary, created_at_ms)
             VALUES (?1, ?1, 'high', 'CWE-639', 'candidate', '', ?2)",
            rusqlite::params![f.id, CREATED],
        )?;
        if let Some(state) = f.triage {
            conn.execute(
                "INSERT INTO finding_triage
                    (finding_id, fingerprint, poe_level, triage_status, verification_note, updated_at_ms)
                 VALUES (?1, ?1, 'L1', ?2, '', ?3)",
                rusqlite::params![f.id, state, TRIAGED],
            )?;
        }
        // After the triage insert, whose trigger writes the status.
        conn.execute(
            "UPDATE findings SET status = ?2, lane = ?3 WHERE id = ?1",
            rusqlite::params![f.id, f.status, f.lane],
        )?;
        conn.execute(
            "UPDATE findings SET closed_at_ms = ?2 WHERE id = ?1",
            rusqlite::params![f.id, CLOSED],
        )?;
        for (at, (verdict, given_by)) in f.retests.iter().enumerate() {
            conn.execute(
                "INSERT INTO finding_retests
                    (finding_id, timestamp_ms, verdict, summary, recorded_as, given_by)
                 VALUES (?1, ?2, ?3, '', ?3, ?4)",
                rusqlite::params![f.id, 1_000 + i64::try_from(at)?, verdict, given_by],
            )?;
        }
    }
    drop(conn);
    // Opening twice seeds once.
    drop(WorkspaceStore::open(&path)?);
    let store = WorkspaceStore::open(&path)?;
    Ok((dir, store))
}

const SEEDED: [Old; 17] = [
    old(
        "triage-false-positive",
        "false_positive",
        "false_positive",
        "candidate",
    ),
    old("triage-accepted", "candidate", "accepted_risk", "candidate"),
    old("triage-duplicate", "duplicate", "duplicate", "candidate"),
    old("triage-ignored", "candidate", "ignored", "candidate"),
    old("triage-wont-fix", "candidate", "wont_fix", "candidate"),
    old(
        "status-false-positive",
        "false_positive",
        "pending",
        "candidate",
    ),
    old("status-accepted", "accepted_risk", "pending", "candidate"),
    old("status-duplicate", "duplicate", "pending", "candidate"),
    old("status-ignored", "ignored", "pending", "candidate"),
    old("status-wont-fix", "wont_fix", "pending", "candidate"),
    old("lane-refuted", "candidate", "pending", "refuted"),
    Old {
        id: "lane-refuted-no-triage",
        status: "candidate",
        triage: None,
        lane: "refuted",
        retests: &[],
    },
    old("fixed-no-retest", "fixed", "fixed", "candidate"),
    old("fixed-typed", "fixed", "fixed", "candidate").retested(&[("fixed", "person")]),
    old("fixed-typed-after-run", "fixed", "fixed", "candidate")
        .retested(&[("fixed", "run"), ("fixed", "person")]),
    // The newest of fixed and still_vulnerable is a person's; a later doubt says nothing.
    old("fixed-typed-then-doubt", "fixed", "fixed", "candidate")
        .retested(&[("fixed", "person"), ("inconclusive", "run")]),
    old("fixed-only-still-vulnerable", "fixed", "fixed", "exploited")
        .retested(&[("still_vulnerable", "run")]),
];

const NOT_SEEDED: [Old; 8] = [
    old("new", "candidate", "pending", "candidate"),
    old("proven", "verified", "confirmed", "exploited"),
    old("confirmed", "candidate", "confirmed", "candidate"),
    old("exploited-lane", "verified", "pending", "exploited"),
    old("gate-dismissed", "dismissed", "pending", "refuted"),
    old("fixed-by-run", "fixed", "fixed", "candidate").retested(&[("fixed", "run")]),
    old("fixed-by-run-after-typed", "fixed", "fixed", "candidate")
        .retested(&[("fixed", "person"), ("fixed", "run")]),
    // Written before retests said who gave them.
    old("fixed-before-given-by", "fixed", "fixed", "candidate").retested(&[("fixed", "")]),
];

#[test]
fn an_old_workspace_keeps_what_only_a_person_can_have_said() -> TestResult {
    let (_dir, store) = upgraded(&SEEDED)?;
    let standings = store.verdict_standings()?;
    for f in SEEDED {
        let history = rows(&store, f.id)?;
        assert_eq!(history.len(), 1, "{}", f.id);
        let row = &history[0];
        assert_eq!(row.given_by, VerdictSource::Person, "{}", f.id);
        assert_eq!(row.effect, VerdictEffect::Applied, "{}", f.id);
        assert_eq!(row.note, SEEDED_NOTE, "{}", f.id);
        // Settled 10: the triage row's time, else when it was closed.
        let at = if f.triage.is_some() { TRIAGED } else { CLOSED };
        assert_eq!(row.at_ms, at, "{}", f.id);
        assert!(standings.get(f.id).is_some_and(|s| s.judged), "{}", f.id);
    }
    // And it holds: a retest that shows the flaw changes nothing of any of them.
    for f in SEEDED {
        let before = state_without_triage(&store, f.id)?;
        retest_by(&store, f.id, "still_vulnerable", VerdictBy::Run, 9_000)?;
        assert_eq!(state_without_triage(&store, f.id)?, before, "{}", f.id);
    }
    assert!(marked(&store, "triage-false-positive")?);
    assert!(marked(&store, "fixed-typed")?);
    Ok(())
}

/// [`state`] for a finding that may have no triage row.
fn state_without_triage(
    store: &WorkspaceStore,
    id: &str,
) -> Res<(FindingRecord, FindingLane, Option<String>)> {
    let lane = store
        .list_finding_lifecycles()?
        .into_iter()
        .find(|l| l.finding_id == id)
        .ok_or("no finding")?
        .lane;
    let triage_state = store
        .list_finding_triages()?
        .into_iter()
        .find(|t| t.finding_id == id)
        .map(|t| t.triage_status);
    Ok((
        store.get_finding(id)?.ok_or("no finding")?,
        lane,
        triage_state,
    ))
}

#[test]
fn an_old_workspace_leaves_the_rest_to_the_machine() -> TestResult {
    let (_dir, store) = upgraded(&NOT_SEEDED)?;
    for f in NOT_SEEDED {
        assert!(rows(&store, f.id)?.is_empty(), "{}", f.id);
        assert!(!judged(&store, f.id)?, "{}", f.id);
    }
    assert!(store.dismissed_by_gate("gate-dismissed")?);
    for f in NOT_SEEDED {
        let outcome = retest_by(&store, f.id, "still_vulnerable", VerdictBy::Run, 9_000)?;
        assert_eq!(outcome.new_status, "verified", "{}", f.id);
    }
    Ok(())
}

// ---- "Reports (R7)": "Every format gives the same verdict." ---------------------------

struct NoImages;

impl ImageSanitizer for NoImages {
    fn sanitize(&self, _: &[u8], _: &[MaskRect]) -> Result<Sanitized, ImageError> {
        Err(ImageError::new("no screenshot expected"))
    }
}

fn unmasked(text: &str) -> String {
    text.to_string()
}

fn words(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The visible words of an HTML report.
fn visible(html: &str) -> String {
    let mut text = html.to_string();
    for tag in ["style", "script"] {
        while let Some(start) = text.find(&format!("<{tag}")) {
            let close = format!("</{tag}>");
            let end = text[start..]
                .find(&close)
                .map_or(text.len(), |at| start + at + close.len());
            text.replace_range(start..end, " ");
        }
    }
    let mut inside = false;
    text.chars()
        .map(|c| match c {
            '<' => {
                inside = true;
                ' '
            }
            '>' => {
                inside = false;
                ' '
            }
            _ if inside => ' ',
            c => c,
        })
        .collect()
}

/// The rows of a CSV text, quoted fields unquoted.
fn csv_rows(text: &str) -> Vec<Vec<String>> {
    let (mut all, mut row, mut field, mut quoted) = (Vec::new(), Vec::new(), String::new(), false);
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                field.push('"');
                chars.next();
            }
            '"' => quoted = !quoted,
            ',' if !quoted => row.push(std::mem::take(&mut field)),
            '\n' if !quoted => {
                row.push(std::mem::take(&mut field));
                all.push(std::mem::take(&mut row));
            }
            '\r' if !quoted => {}
            c => field.push(c),
        }
    }
    all
}

/// Settled 17: "`verdict` in CSV, JSON and SARIF is the label's snake_case form."
fn snake(label: &str) -> String {
    label.to_lowercase().replace(' ', "_")
}

struct Reports {
    csv: String,
    json: Value,
    sarif: Value,
    markdown: String,
    html: String,
    pdf: String,
    attestation: String,
}

fn reports(store: &WorkspaceStore) -> Res<Reports> {
    let items = store.enriched_findings()?;
    let dir = tempfile::tempdir()?;
    let blobs = BlobStore::open(dir.path().join("blobs"))?;
    let screenshots = Screenshots {
        blobs: &blobs,
        sanitizer: &NoImages,
    };
    let pdf = export_workspace_pdf(store, "lab", &unmasked, 0, screenshots)?;
    Ok(Reports {
        csv: export_findings_csv(&items),
        json: serde_json::from_str(&export_findings_json(&items))?,
        sarif: export_findings_sarif_value(&items),
        markdown: export_findings_markdown(&items),
        html: visible(&export_executive_report_html("lab", &items, &[], &[])),
        pdf: words(&pdf_extract::extract_text_from_mem(
            pdf.content.pdf().as_bytes(),
        )?),
        attestation: export_workspace_attestation(store, "lab", &[], &unmasked, 0)?.content,
    })
}

/// The last four values every machine format carries: lane, verdict, who, mark.
fn check_machine_formats(
    r: &Reports,
    case: &str,
    lane: &str,
    label: &str,
    by: &str,
    mark: bool,
) -> TestResult {
    let rows = csv_rows(&r.csv);
    let head = rows.first().ok_or("no header")?;
    // "existing fields and columns keep name, meaning and order (new CSV columns at the end)".
    assert_eq!(
        head[..14].join(","),
        "id,title,severity,vuln_class,status,triage_status,poe_level,asset_id,traffic_id,\
         evidence_count,fingerprint,cvss4_score,cvss4_vector,summary",
        "{case}"
    );
    assert_eq!(
        head[14..],
        ["lane", "verdict", "verdict_by", "new_result_disagrees"],
        "{case}"
    );
    let row = rows.get(1).ok_or("no row")?;
    assert_eq!(row[14], lane, "{case}: CSV lane");
    assert_eq!(row[15], snake(label), "{case}: CSV verdict");
    assert_eq!(row[16], by, "{case}: CSV verdict_by");
    assert_eq!(row[17], mark.to_string(), "{case}: CSV mark");

    let json = &r.json["findings"][0];
    let sarif = &r.sarif["runs"][0]["results"][0]["properties"];
    for (format, found) in [("JSON", json), ("SARIF", sarif)] {
        assert_eq!(found["lane"], lane, "{case}: {format} lane");
        assert_eq!(found["verdict"], snake(label), "{case}: {format} verdict");
        assert_eq!(found["verdict_by"], by, "{case}: {format} verdict_by");
        assert_eq!(found["new_result_disagrees"], mark, "{case}: {format} mark");
    }
    Ok(())
}

/// "Markdown, HTML, PDF and the attestation name the verdict and "given by a person" or "by
/// Penta", and "A newer result disagrees" when the mark is on."
fn check_written_formats(r: &Reports, case: &str, label: &str, by: &str, mark: bool) {
    for (format, text) in [
        ("Markdown", &r.markdown),
        ("HTML", &r.html),
        ("PDF", &r.pdf),
        ("attestation", &r.attestation),
    ] {
        let text = words(text);
        assert!(
            text.contains(label),
            "{case}: {format} lacks {label}: {text}"
        );
        if by == "person" {
            assert!(
                text.contains("given by a person"),
                "{case}: {format}: {text}"
            );
        } else {
            assert!(text.contains("by Penta"), "{case}: {format}: {text}");
            assert!(
                !text.contains("given by a person"),
                "{case}: {format}: {text}"
            );
        }
        assert_eq!(
            text.contains("A newer result disagrees"),
            mark,
            "{case}: {format}: {text}"
        );
    }
}

#[test]
fn every_format_gives_the_same_verdict() -> TestResult {
    type Step = fn(&WorkspaceStore) -> TestResult;
    let cases: [(&str, Step, &str, &str, &str, bool); 6] = [
        (
            "a person said Exploited",
            |s| judge(s, F, Said::Exploited),
            "exploited",
            "Exploited",
            "person",
            false,
        ),
        (
            "a person said Not exploitable",
            |s| judge(s, F, Said::NotExploitable),
            "refuted",
            "Not exploitable",
            "person",
            false,
        ),
        (
            "a person said False positive",
            |s| judge(s, F, Said::FalsePositive),
            "candidate",
            "False positive",
            "person",
            false,
        ),
        (
            "a retest disagrees with a false positive",
            |s| {
                judge(s, F, Said::FalsePositive)?;
                run(s, "still_vulnerable").map(drop)
            },
            "candidate",
            "False positive",
            "person",
            true,
        ),
        (
            "a retest disagrees with Exploited",
            |s| {
                judge(s, F, Said::Exploited)?;
                run(s, "fixed").map(drop)
            },
            "exploited",
            "Exploited",
            "person",
            true,
        ),
        (
            "a retest verified it and nobody judged it",
            |s| run(s, "still_vulnerable").map(drop),
            "exploited",
            "Exploited",
            "machine",
            false,
        ),
    ];
    for (case, step, lane, label, by, mark) in cases {
        let store = workspace()?;
        step(&store)?;
        let r = reports(&store)?;
        check_machine_formats(&r, case, lane, label, by, mark)?;
        check_written_formats(&r, case, label, by, mark);
    }
    Ok(())
}

/// "No report may call a finding a candidate or unverified in words when a person said
/// Exploited", and settled 18: "No format prints "Unverified" for a finding whose verdict in
/// force is a person's Exploited or Confirmed; it says given by a person." No retest and no
/// proof stand behind either.
#[test]
fn no_report_calls_what_a_person_exploited_or_confirmed_unverified() -> TestResult {
    for said in [Said::Exploited, Said::Confirmed] {
        let store = judged_as(said)?;
        let r = reports(&store)?;
        let written = [
            ("Markdown", r.markdown.clone()),
            ("HTML", r.html.clone()),
            ("PDF", r.pdf.clone()),
            ("attestation", r.attestation.clone()),
        ];
        let machine = [
            ("CSV", r.csv.clone()),
            ("JSON", r.json.to_string()),
            ("SARIF", r.sarif.to_string()),
        ];
        for (format, text) in written.iter().chain(&machine) {
            // A count of none is not a finding called one.
            let text = words(text)
                .to_lowercase()
                .replace("unverified 0", "")
                .replace("0 unverified", "");
            for word in ["unverified", "never verified"] {
                assert!(
                    !text.contains(word),
                    "{said:?}: {format} says {word}: {text}"
                );
            }
        }
        for (format, text) in &written {
            let text = words(text);
            assert!(
                text.contains("given by a person"),
                "{said:?}: {format}: {text}"
            );
            // A confirmed finding may still stand in the candidate lane.
            if said == Said::Exploited {
                let text = text
                    .to_lowercase()
                    .replace("0 candidates", "")
                    .replace("0 candidate", "");
                assert!(!text.contains("candidate"), "{format}: {text}");
            }
        }
    }
    Ok(())
}

/// Settled 13: "a retest whose result was not applied says "not applied"."
#[test]
fn the_attestation_says_that_a_retest_was_not_applied() -> TestResult {
    let row_of = |store: &WorkspaceStore| -> Res<String> {
        let text = export_workspace_attestation(store, "lab", &[], &unmasked, 0)?.content;
        Ok(text
            .lines()
            .find(|l| l.starts_with("| `F` |"))
            .ok_or("no row")?
            .to_string())
    };
    let store = judged_as(Said::Exploited)?;
    run(&store, "fixed")?;
    let row = row_of(&store)?;
    assert!(row.contains("not applied"), "{row}");

    let store = workspace()?;
    run(&store, "fixed")?;
    let row = row_of(&store)?;
    assert!(!row.contains("not applied"), "{row}");
    Ok(())
}

/// Settled 8: "Report dedup never merges a judged finding: its key is its id."
#[test]
fn a_report_never_merges_a_judged_finding_into_another() -> TestResult {
    let ids = |store: &WorkspaceStore| -> Res<BTreeSet<String>> {
        let items = store.enriched_findings()?;
        Ok(domain::deduplicate_enriched_findings(&items)
            .into_iter()
            .map(|i| i.finding.id)
            .collect())
    };
    let two = || -> Res<WorkspaceStore> {
        let store = WorkspaceStore::open_in_memory()?;
        // The same class at the same place, and no fingerprint: one entry in a report.
        for id in ["A", "B"] {
            store.upsert_finding(&finding(id, "candidate"), VerdictSource::Scan)?;
        }
        Ok(store)
    };
    assert_eq!(ids(&two()?)?.len(), 1, "nobody judged either");
    for judged_one in ["A", "B"] {
        let store = two()?;
        judge(&store, judged_one, Said::FalsePositive)?;
        assert_eq!(ids(&store)?.len(), 2, "{judged_one} judged");
        let csv = export_findings_csv(&store.enriched_findings()?);
        let verdicts: BTreeSet<(String, String, String)> = csv_rows(&csv)
            .into_iter()
            .skip(1)
            .map(|r| (r[0].clone(), r[4].clone(), r[16].clone()))
            .collect();
        let other = if judged_one == "A" { "B" } else { "A" };
        assert!(
            verdicts.contains(&(judged_one.into(), "false_positive".into(), "person".into())),
            "{verdicts:?}"
        );
        assert!(
            verdicts.contains(&(other.into(), "candidate".into(), "machine".into())),
            "{verdicts:?}"
        );
    }
    Ok(())
}
