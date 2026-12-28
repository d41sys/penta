//! A workspace's answers to a catalogue: the status of each control, who owns it, when it is
//! next reviewed, and the evidence behind it, plus the gaps that follow.
//!
//! Evidence is typed: a link names a finding, a scan, a History exchange or a workspace file.
//! The posture keeps only what the user set; whether the object still exists is asked of the
//! workspace when it is shown, and a link whose object is gone is a dangling one.

use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};

use super::ControlStatus;
use super::catalogue::{Catalogue, clip};

pub const MAX_STATES: usize = 20_000;
pub const MAX_EVIDENCE_PER_CONTROL: usize = 200;
pub const MAX_OWNER_CHARS: usize = 120;
pub const MAX_NOTE_CHARS: usize = 4_000;
pub const MAX_LABEL_CHARS: usize = 200;
pub const MAX_LINK_CHARS: usize = 500;
/// Largest stored posture read back (bytes).
pub const MAX_POSTURE_BYTES: usize = 16 * 1024 * 1024;

/// Where a control stands in this workspace.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ImplStatus {
    #[default]
    NotAssessed,
    Implemented,
    Partial,
    NotImplemented,
    NotApplicable,
}

impl ImplStatus {
    pub const ALL: [ImplStatus; 5] = [
        Self::NotAssessed,
        Self::Implemented,
        Self::Partial,
        Self::NotImplemented,
        Self::NotApplicable,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotAssessed => "not_assessed",
            Self::Implemented => "implemented",
            Self::Partial => "partial",
            Self::NotImplemented => "not_implemented",
            Self::NotApplicable => "not_applicable",
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::NotAssessed => "Not assessed",
            Self::Implemented => "Implemented",
            Self::Partial => "Partial",
            Self::NotImplemented => "Not implemented",
            Self::NotApplicable => "Not applicable",
        }
    }

    #[must_use]
    pub fn parse(s: &str) -> Option<ImplStatus> {
        let s = s.trim().to_ascii_lowercase().replace([' ', '-'], "_");
        Self::ALL.into_iter().find(|v| v.as_str() == s)
    }

    /// The status the drift engine knows it by.
    #[must_use]
    pub const fn control_status(self) -> ControlStatus {
        match self {
            Self::NotAssessed => ControlStatus::NotEvidenced,
            Self::Implemented => ControlStatus::Pass,
            Self::Partial => ControlStatus::Partial,
            Self::NotImplemented => ControlStatus::Fail,
            Self::NotApplicable => ControlStatus::NotApplicable,
        }
    }
}

/// The object a piece of evidence is.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "id",
    rename_all = "snake_case",
    from = "LinkWire"
)]
pub enum EvidenceLink {
    /// A finding of the workspace, by id.
    Finding(String),
    /// A scan, by task id. Task ids restart with the process, so the link also names the run
    /// that made it and only resolves in that run.
    Scan { session: ScanSession, task: u64 },
    /// A History exchange, by id.
    Traffic(i64),
    /// A file of the workspace, by its path inside it.
    File(String),
}

/// Which run of the app a scan link was made in: a random 64-bit number chosen at start-up.
/// [`Self::NONE`] is no run at all, which is what a link stored before sessions were recorded
/// reads as, so such a link can never match.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct ScanSession(pub u64);

impl ScanSession {
    pub const NONE: Self = Self(0);

    /// Whether this is `current`, a real run's session.
    #[must_use]
    pub fn is(self, current: Self) -> bool {
        self != Self::NONE && self == current
    }
}

/// What is stored: the current shape, and the bare task id older versions wrote.
#[derive(Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
enum LinkWire {
    Finding(String),
    Scan(ScanWire),
    Traffic(i64),
    File(String),
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ScanWire {
    Task(u64),
    Run { session: ScanSession, task: u64 },
}

impl From<LinkWire> for EvidenceLink {
    fn from(w: LinkWire) -> Self {
        match w {
            LinkWire::Finding(s) => Self::Finding(s),
            LinkWire::Scan(ScanWire::Task(task)) => Self::Scan {
                session: ScanSession::NONE,
                task,
            },
            LinkWire::Scan(ScanWire::Run { session, task }) => Self::Scan { session, task },
            LinkWire::Traffic(n) => Self::Traffic(n),
            LinkWire::File(s) => Self::File(s),
        }
    }
}

impl EvidenceLink {
    #[must_use]
    pub const fn kind_label(&self) -> &'static str {
        match self {
            Self::Finding(_) => "Finding",
            Self::Scan { .. } => "Scan",
            Self::Traffic(_) => "History",
            Self::File(_) => "File",
        }
    }

    fn kind_slug(&self) -> &'static str {
        match self {
            Self::Finding(_) => "finding",
            Self::Scan { .. } => "scan",
            Self::Traffic(_) => "traffic",
            Self::File(_) => "file",
        }
    }

    /// The id part, as shown.
    #[must_use]
    pub fn id_text(&self) -> String {
        match self {
            Self::Finding(s) | Self::File(s) => s.clone(),
            Self::Scan { session, task } => format!("{}-{task}", session.0),
            Self::Traffic(n) => n.to_string(),
        }
    }

    /// `kind:id`, the id percent-encoded where it holds `|`, `%` or a control character.
    #[must_use]
    pub fn reference(&self) -> String {
        format!("{}:{}", self.kind_slug(), encode(&self.id_text()))
    }

    /// The link a [`Self::reference`] names.
    #[must_use]
    pub fn parse_reference(text: &str) -> Option<EvidenceLink> {
        let (kind, id) = text.trim().split_once(':')?;
        let id = decode(id)?;
        if id.is_empty() || id.chars().count() > MAX_LINK_CHARS {
            return None;
        }
        Some(match kind {
            "finding" => Self::Finding(id),
            "file" => Self::File(id),
            "scan" => match id.split_once('-') {
                Some((session, task)) => Self::Scan {
                    session: ScanSession(session.parse().ok()?),
                    task: task.parse().ok()?,
                },
                None => Self::Scan {
                    session: ScanSession::NONE,
                    task: id.parse().ok()?,
                },
            },
            "traffic" => Self::Traffic(id.parse().ok()?),
            _ => return None,
        })
    }
}

fn encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if matches!(ch, '%' | '|' | '"') || ch.is_ascii_control() {
            out.push_str(&format!("%{:02X}", u32::from(ch)));
        } else {
            out.push(ch);
        }
    }
    out
}

fn decode(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = s.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// A link and what the object was called when it was linked (shown if it is gone).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceRef {
    pub link: EvidenceLink,
    #[serde(default)]
    pub label: String,
}

/// What the workspace says about one control.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlState {
    #[serde(default)]
    pub status: ImplStatus,
    #[serde(default)]
    pub owner: String,
    #[serde(default)]
    pub note: String,
    /// `YYYY-MM-DD`, or empty.
    #[serde(default)]
    pub review_date: String,
    #[serde(default)]
    pub evidence: Vec<EvidenceRef>,
}

impl ControlState {
    /// Whether the state says nothing (a control not touched).
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == ControlState::default()
    }

    fn sanitize(&mut self) {
        self.owner = clip(&self.owner, MAX_OWNER_CHARS);
        self.note = clip(&self.note, MAX_NOTE_CHARS);
        if !valid_date(&self.review_date) {
            self.review_date.clear();
        }
        self.evidence.truncate(MAX_EVIDENCE_PER_CONTROL);
        for e in &mut self.evidence {
            e.label = clip(&e.label, MAX_LABEL_CHARS);
        }
        let mut seen = HashSet::new();
        self.evidence.retain(|e| seen.insert(e.link.clone()));
    }
}

/// Whether `s` is a calendar date `YYYY-MM-DD` (or empty).
#[must_use]
pub fn valid_date(s: &str) -> bool {
    if s.is_empty() {
        return true;
    }
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let num = |r: std::ops::Range<usize>| s[r].parse::<u32>().ok();
    let (Some(y), Some(m), Some(d)) = (num(0..4), num(5..7), num(8..10)) else {
        return false;
    };
    if !s.is_char_boundary(4) || !(1..=12).contains(&m) || d == 0 {
        return false;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days = match m {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    d <= days
}

/// The UTC date `YYYY-MM-DD` of `ms` since the epoch.
#[must_use]
pub fn date_of_ms(ms: i64) -> String {
    let days = ms.div_euclid(86_400_000);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

/// The answers of one workspace to one catalogue.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Posture {
    pub catalogue_id: String,
    /// Only controls with something set.
    pub states: BTreeMap<String, ControlState>,
}

impl Posture {
    #[must_use]
    pub fn new(catalogue_id: &str) -> Posture {
        Posture {
            catalogue_id: catalogue_id.to_string(),
            states: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn get(&self, control_id: &str) -> Option<&ControlState> {
        self.states.get(control_id)
    }

    #[must_use]
    pub fn status_of(&self, control_id: &str) -> ImplStatus {
        self.get(control_id)
            .map_or(ImplStatus::NotAssessed, |s| s.status)
    }

    /// Changes the state of `control_id` with `f`; a state left as it began is dropped, the
    /// fields are bounded, and a posture at its limit refuses a new control.
    pub fn edit(&mut self, control_id: &str, f: impl FnOnce(&mut ControlState)) -> bool {
        if !self.states.contains_key(control_id) && self.states.len() >= MAX_STATES {
            return false;
        }
        let mut state = self.states.get(control_id).cloned().unwrap_or_default();
        f(&mut state);
        state.sanitize();
        if state.is_default() {
            self.states.remove(control_id);
        } else {
            self.states.insert(control_id.to_string(), state);
        }
        true
    }

    /// Links `evidence` to `control_id`; false when it already is, or the control is full.
    pub fn link(&mut self, control_id: &str, evidence: EvidenceRef) -> bool {
        if self.get(control_id).is_some_and(|s| {
            s.evidence.len() >= MAX_EVIDENCE_PER_CONTROL
                || s.evidence.iter().any(|e| e.link == evidence.link)
        }) {
            return false;
        }
        self.edit(control_id, |s| s.evidence.push(evidence))
    }

    pub fn unlink(&mut self, control_id: &str, link: &EvidenceLink) {
        self.edit(control_id, |s| s.evidence.retain(|e| &e.link != link));
    }

    /// How many controls of the posture each link is on.
    #[must_use]
    pub fn link_counts(&self) -> std::collections::HashMap<EvidenceLink, usize> {
        let mut counts = std::collections::HashMap::new();
        for s in self.states.values() {
            for e in &s.evidence {
                *counts.entry(e.link.clone()).or_insert(0) += 1;
            }
        }
        counts
    }

    /// The posture as stored.
    #[must_use]
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    /// A posture read from storage or an export; what is unusable is dropped, never trusted.
    ///
    /// # Errors
    /// The JSON is not a posture, or is longer than [`MAX_POSTURE_BYTES`].
    pub fn from_json(text: &str) -> Result<Posture, String> {
        if text.len() > MAX_POSTURE_BYTES {
            return Err("the stored posture is too large".to_string());
        }
        let mut p: Posture = serde_json::from_str(text).map_err(|e| e.to_string())?;
        let mut kept = BTreeMap::new();
        for (id, mut state) in std::mem::take(&mut p.states).into_iter().take(MAX_STATES) {
            state.sanitize();
            if !state.is_default() && id.chars().count() <= super::catalogue::MAX_ID_CHARS {
                kept.insert(id, state);
            }
        }
        p.states = kept;
        Ok(p)
    }

    /// The posture as a snapshot the drift engine can compare.
    #[must_use]
    pub fn snapshot(
        &self,
        cat: &Catalogue,
        snapshot_id: &str,
        captured_at: &str,
    ) -> super::ComplianceSnapshot {
        super::ComplianceSnapshot {
            snapshot_id: snapshot_id.to_string(),
            framework: super::FrameworkId::new(&cat.id),
            captured_at: captured_at.to_string(),
            controls: cat
                .controls
                .iter()
                .map(|c| {
                    let state = self.get(&c.id);
                    super::ControlRecord {
                        control_id: c.id.clone(),
                        title: c.title.clone(),
                        status: state
                            .map_or(ControlStatus::NotEvidenced, |s| s.status.control_status()),
                        owner: state.map(|s| s.owner.clone()).unwrap_or_default(),
                        evidence_ids: state
                            .map(|s| s.evidence.iter().map(|e| e.link.reference()).collect())
                            .unwrap_or_default(),
                        notes: state.map(|s| s.note.clone()).unwrap_or_default(),
                    }
                })
                .collect(),
        }
    }
}

/// Why an applicable control is a gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GapKind {
    NotAssessed,
    NotImplemented,
    Partial,
    /// Said to be (partly) in place, with no evidence that still exists behind it.
    MissingEvidence,
    /// Its review date has passed.
    ReviewOverdue,
}

impl GapKind {
    pub const ALL: [GapKind; 5] = [
        Self::NotAssessed,
        Self::NotImplemented,
        Self::Partial,
        Self::MissingEvidence,
        Self::ReviewOverdue,
    ];

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::NotAssessed => "Not assessed",
            Self::NotImplemented => "Not implemented",
            Self::Partial => "Partial",
            Self::MissingEvidence => "No evidence",
            Self::ReviewOverdue => "Review overdue",
        }
    }
}

/// An applicable control that falls short, and how.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gap {
    /// Place in [`Catalogue::controls`].
    pub index: usize,
    pub kinds: Vec<GapKind>,
}

/// How many of a control's links point at something that still exists.
#[must_use]
pub fn live_evidence(state: &ControlState, dangling: &HashSet<EvidenceLink>) -> usize {
    state
        .evidence
        .iter()
        .filter(|e| !dangling.contains(&e.link))
        .count()
}

/// The gaps of `posture` over `cat` on the date `today` (`YYYY-MM-DD`), in catalogue order.
/// A control that is not applicable is never a gap.
#[must_use]
pub fn gaps(
    cat: &Catalogue,
    posture: &Posture,
    today: &str,
    dangling: &HashSet<EvidenceLink>,
) -> Vec<Gap> {
    let empty = ControlState::default();
    let mut out = Vec::new();
    for (index, c) in cat.controls.iter().enumerate() {
        let state = posture.get(&c.id).unwrap_or(&empty);
        let mut kinds = Vec::new();
        match state.status {
            ImplStatus::NotApplicable => continue,
            ImplStatus::NotAssessed => kinds.push(GapKind::NotAssessed),
            ImplStatus::NotImplemented => kinds.push(GapKind::NotImplemented),
            ImplStatus::Partial => kinds.push(GapKind::Partial),
            ImplStatus::Implemented => {}
        }
        if matches!(state.status, ImplStatus::Implemented | ImplStatus::Partial)
            && live_evidence(state, dangling) == 0
        {
            kinds.push(GapKind::MissingEvidence);
        }
        if !state.review_date.is_empty() && state.review_date.as_str() < today {
            kinds.push(GapKind::ReviewOverdue);
        }
        if !kinds.is_empty() {
            out.push(Gap { index, kinds });
        }
    }
    out
}

/// Counts of a catalogue's controls by status.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Counts {
    pub total: usize,
    pub by_status: [usize; 5],
}

impl Counts {
    #[must_use]
    pub fn of(cat: &Catalogue, posture: &Posture) -> Counts {
        let mut counts = Counts {
            total: cat.controls.len(),
            by_status: [0; 5],
        };
        for c in &cat.controls {
            let at = ImplStatus::ALL
                .iter()
                .position(|s| *s == posture.status_of(&c.id))
                .unwrap_or(0);
            counts.by_status[at] += 1;
        }
        counts
    }

    #[must_use]
    pub fn of_status(&self, s: ImplStatus) -> usize {
        ImplStatus::ALL
            .iter()
            .position(|x| *x == s)
            .map_or(0, |at| self.by_status[at])
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn dates_are_checked_and_made() {
        assert!(valid_date("2028-02-29") && !valid_date("2027-02-29") && !valid_date("2027-13-01"));
        assert!(valid_date("") && !valid_date("2027-1-01") && !valid_date("2027/01/01"));
        assert_eq!(date_of_ms(0), "1970-01-01");
        assert_eq!(date_of_ms(1_796_119_200_000), "2026-12-01");
    }

    #[test]
    fn references_round_trip_with_awkward_ids() {
        for link in [
            EvidenceLink::Finding("f-1".into()),
            EvidenceLink::File("reports/a | b %20.md".into()),
            EvidenceLink::Scan {
                session: ScanSession(9),
                task: 7,
            },
            EvidenceLink::Traffic(-3),
        ] {
            assert_eq!(EvidenceLink::parse_reference(&link.reference()), Some(link));
        }
        assert_eq!(EvidenceLink::parse_reference("scan:x"), None);
        assert_eq!(EvidenceLink::parse_reference("nope:1"), None);
    }

    #[test]
    fn an_untouched_control_has_no_state_and_a_cleared_one_goes_away() {
        let mut p = Posture::new("c");
        p.edit("A", |s| s.status = ImplStatus::Partial);
        assert_eq!(p.states.len(), 1);
        p.edit("A", |s| s.status = ImplStatus::NotAssessed);
        assert!(p.states.is_empty());
        p.edit("A", |s| s.review_date = "garbage".into());
        assert!(p.states.is_empty(), "an invalid date is not kept");
    }

    #[test]
    fn a_link_is_added_once_and_removed() {
        let mut p = Posture::new("c");
        let e = EvidenceRef {
            link: EvidenceLink::Scan {
                session: ScanSession(1),
                task: 1,
            },
            label: "scan".into(),
        };
        assert!(p.link("A", e.clone()));
        assert!(!p.link("A", e));
        p.unlink(
            "A",
            &EvidenceLink::Scan {
                session: ScanSession(1),
                task: 1,
            },
        );
        assert!(p.states.is_empty());
    }

    #[test]
    fn gaps_follow_status_evidence_and_review_date() {
        let cat = Catalogue::bundled("iso_27001").unwrap();
        let mut p = Posture::new("iso_27001");
        let gone = EvidenceLink::Finding("gone".into());
        p.edit("A.5.1", |s| s.status = ImplStatus::Implemented);
        p.edit("A.5.2", |s| {
            s.status = ImplStatus::Implemented;
            s.evidence.push(EvidenceRef {
                link: gone.clone(),
                label: String::new(),
            });
        });
        p.edit("A.5.3", |s| {
            s.status = ImplStatus::Implemented;
            s.evidence.push(EvidenceRef {
                link: EvidenceLink::Scan {
                    session: ScanSession(1),
                    task: 1,
                },
                label: String::new(),
            });
            s.review_date = "2026-01-01".into();
        });
        p.edit("A.5.4", |s| s.status = ImplStatus::NotApplicable);
        let dangling: HashSet<_> = [gone].into();
        let list = gaps(&cat, &p, "2026-06-01", &dangling);
        let kinds = |id: &str| {
            list.iter()
                .find(|g| cat.controls[g.index].id == id)
                .map(|g| g.kinds.clone())
        };
        assert_eq!(kinds("A.5.1"), Some(vec![GapKind::MissingEvidence]));
        assert_eq!(kinds("A.5.2"), Some(vec![GapKind::MissingEvidence]));
        assert_eq!(kinds("A.5.3"), Some(vec![GapKind::ReviewOverdue]));
        assert_eq!(kinds("A.5.4"), None);
        assert_eq!(kinds("A.5.5"), Some(vec![GapKind::NotAssessed]));
        assert_eq!(list.len(), cat.controls.len() - 1);
    }

    #[test]
    fn a_scan_link_stored_without_a_session_can_never_match_one() {
        let old: EvidenceLink = serde_json::from_str(r#"{"kind":"scan","id":7}"#).unwrap();
        assert_eq!(
            old,
            EvidenceLink::Scan {
                session: ScanSession::NONE,
                task: 7
            }
        );
        assert!(!ScanSession::NONE.is(ScanSession::NONE));
        let now = EvidenceLink::Scan {
            session: ScanSession(5),
            task: 7,
        };
        let text = serde_json::to_string(&now).unwrap();
        assert_eq!(serde_json::from_str::<EvidenceLink>(&text).unwrap(), now);
        assert_eq!(EvidenceLink::parse_reference("scan:7"), Some(old));
        assert!(ScanSession(5).is(ScanSession(5)) && !ScanSession(5).is(ScanSession(6)));
    }

    #[test]
    fn a_stored_posture_is_read_bounded() {
        let json = r#"{"catalogue_id":"c","states":{"A":{"status":"partial","owner":"o","review_date":"nope"},"B":{}}}"#;
        let p = Posture::from_json(json).unwrap();
        assert_eq!(p.states.len(), 1);
        assert_eq!(p.states["A"].review_date, "");
        assert!(Posture::from_json("[1]").is_err());
    }
}
