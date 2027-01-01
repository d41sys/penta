//! What the Privacy pane keeps, with no view in it: where personal data was found (a
//! [`Group`] of matches, masked), the rules that hide or limit it, the records of processing
//! built from it, and the data-subject requests with their deadlines.
//!
//! Nothing here holds a personal value: a match is kept as its type, its place, a count and a
//! masked sample (its last characters), and a request holds a reference chosen by the person,
//! checked so that it is not itself personal data ([`holds_pii`]).

use protect::SecretScanner;
use std::collections::{BTreeMap, BTreeSet};

use protect::{PiiCategory, find_pii_matches};
use serde::{Deserialize, Serialize};

// ---- Categories and confidence ------------------------------------------------------------

/// The kinds of personal data the scan looks for, in the order the pane lists them.
pub const CATEGORIES: [PiiCategory; 9] = [
    PiiCategory::CreditCard,
    PiiCategory::Iban,
    PiiCategory::Ssn,
    PiiCategory::Email,
    PiiCategory::Phone,
    PiiCategory::IpAddress,
    PiiCategory::Dob,
    PiiCategory::MedicalRecord,
    PiiCategory::Biometric,
];

pub const fn label(c: PiiCategory) -> &'static str {
    match c {
        PiiCategory::Email => "Email address",
        PiiCategory::Ssn => "US social security number",
        PiiCategory::Phone => "Phone number",
        PiiCategory::Dob => "Date of birth",
        PiiCategory::Iban => "IBAN",
        PiiCategory::CreditCard => "Card number",
        PiiCategory::MedicalRecord => "Medical record",
        PiiCategory::Biometric => "Biometric data",
        PiiCategory::IpAddress => "IP address",
        PiiCategory::CredentialSecret => "Credential",
    }
}

/// The key of `c`'s name on screen; [`label`] is the name a file holds.
pub const fn label_key(c: PiiCategory) -> &'static str {
    match c {
        PiiCategory::Email => "privacy.pii.email",
        PiiCategory::Ssn => "privacy.pii.ssn",
        PiiCategory::Phone => "privacy.pii.phone",
        PiiCategory::Dob => "privacy.pii.dob",
        PiiCategory::Iban => "privacy.pii.iban",
        PiiCategory::CreditCard => "privacy.pii.card",
        PiiCategory::MedicalRecord => "privacy.pii.medical",
        PiiCategory::Biometric => "privacy.pii.biometric",
        PiiCategory::IpAddress => "privacy.pii.ip",
        PiiCategory::CredentialSecret => "privacy.pii.credential",
    }
}

/// Whether a checksum or a value range backs a match of `c`: its matches are high confidence.
pub const fn checksummed(c: PiiCategory) -> bool {
    matches!(
        c,
        PiiCategory::CreditCard | PiiCategory::Iban | PiiCategory::Ssn
    )
}

/// The category as a file names it.
pub const fn code(c: PiiCategory) -> &'static str {
    match c {
        PiiCategory::Email => "email",
        PiiCategory::Ssn => "ssn",
        PiiCategory::Phone => "phone",
        PiiCategory::Dob => "dob",
        PiiCategory::Iban => "iban",
        PiiCategory::CreditCard => "credit_card",
        PiiCategory::MedicalRecord => "medical_record",
        PiiCategory::Biometric => "biometric",
        PiiCategory::IpAddress => "ip_address",
        PiiCategory::CredentialSecret => "credential",
    }
}

/// How sure a match is: high when a checksum or value range held, medium when only its shape
/// or a context word says so.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Confidence {
    Medium,
    High,
}

impl Confidence {
    pub const fn key(self) -> &'static str {
        match self {
            Confidence::High => "privacy.severity.high",
            Confidence::Medium => "privacy.severity.medium",
        }
    }
}

// ---- Masking ------------------------------------------------------------------------------

/// The most characters of a value a mask leaves readable.
const MASK_TAIL_MAX: usize = 4;
/// The most stars a mask writes: it does not give the value's length away.
const MASK_STARS_MAX: usize = 12;

/// `value` with all but its last characters starred: a quarter of it, at most four. What the
/// pane shows, saves and exports of a match.
pub fn mask(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    let keep = (chars.len() / 4).min(MASK_TAIL_MAX);
    let stars = (chars.len() - keep).min(MASK_STARS_MAX);
    let mut out = "*".repeat(stars);
    out.extend(&chars[chars.len() - keep..]);
    out
}

/// Whether `text` holds a value any detector reads as personal data.
pub fn holds_pii(text: &str) -> bool {
    !find_pii_matches(text, |_| true, 1).is_empty()
}

/// `text` with every personal value in it masked: for what a person typed or a path carried
/// that a table or a file is about to show.
pub fn redact(text: &str) -> String {
    let found = find_pii_matches(text, |_| true, 64);
    if found.is_empty() {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for m in found {
        out.push_str(&text[at..m.start]);
        out.push_str(&mask(&text[m.start..m.end]));
        at = m.end;
    }
    out.push_str(&text[at..]);
    out
}

// ---- Where a match sits -------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Dir {
    Request,
    Response,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Part {
    Path,
    Query,
    Header,
    Cookie,
    Body,
}

impl Dir {
    pub const fn label(self) -> &'static str {
        match self {
            Dir::Request => "Request",
            Dir::Response => "Response",
        }
    }
}

impl Part {
    pub const fn label(self) -> &'static str {
        match self {
            Part::Path => "path",
            Part::Query => "query",
            Part::Header => "header",
            Part::Cookie => "cookie",
            Part::Body => "body",
        }
    }
}

/// "Request body", "Response cookie": where a match sits, as words a file holds.
pub fn place_label(dir: Dir, part: Part) -> String {
    format!("{} {}", dir.label(), part.label())
}

/// The key of where a match sits, on screen.
pub const fn place_key(dir: Dir, part: Part) -> &'static str {
    match (dir, part) {
        (Dir::Request, Part::Path) => "privacy.place.request_path",
        (Dir::Request, Part::Query) => "privacy.place.request_query",
        (Dir::Request, Part::Header) => "privacy.place.request_header",
        (Dir::Request, Part::Cookie) => "privacy.place.request_cookie",
        (Dir::Request, Part::Body) => "privacy.place.request_body",
        (Dir::Response, Part::Path) => "privacy.place.response_path",
        (Dir::Response, Part::Query) => "privacy.place.response_query",
        (Dir::Response, Part::Header) => "privacy.place.response_header",
        (Dir::Response, Part::Cookie) => "privacy.place.response_cookie",
        (Dir::Response, Part::Body) => "privacy.place.response_body",
    }
}

// ---- Groups -------------------------------------------------------------------------------

/// The matches of one type at one place of one host: what the table lists in a row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Group {
    pub category: PiiCategory,
    pub host: String,
    /// The path without its query; a personal value in it is masked.
    pub path: String,
    pub dir: Dir,
    pub part: Part,
    pub count: u32,
    pub validated: bool,
    pub first_ms: i64,
    pub last_ms: i64,
    /// A masked sample, from the earliest exchange of the group.
    pub sample: String,
    /// That exchange, the one the row opens; none for a demo row.
    pub exchange: Option<i64>,
}

pub type GroupKey = (PiiCategory, String, String, Dir, Part);

impl Group {
    pub fn key(&self) -> GroupKey {
        (
            self.category,
            self.host.clone(),
            self.path.clone(),
            self.dir,
            self.part,
        )
    }

    pub fn confidence(&self) -> Confidence {
        if self.validated {
            Confidence::High
        } else {
            Confidence::Medium
        }
    }

    /// Takes `other` (the same key) into this group: counts add, times widen, the earlier
    /// exchange's sample stays.
    pub fn merge(&mut self, other: &Group) {
        self.count = self.count.saturating_add(other.count);
        self.validated &= other.validated;
        if other.first_ms < self.first_ms {
            self.first_ms = other.first_ms;
            self.sample.clone_from(&other.sample);
            self.exchange = other.exchange;
        }
        self.last_ms = self.last_ms.max(other.last_ms);
    }
}

/// The most groups a scan keeps; more is counted as cut.
pub const MAX_GROUPS: usize = 20_000;

// ---- Rules --------------------------------------------------------------------------------

/// Hides the groups it matches: any of its parts left empty matches everything.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IgnoreRule {
    /// A host, with its port as the traffic names it; empty for any.
    pub host: String,
    /// The start of a path; empty for any.
    pub path: String,
    pub category: Option<PiiCategory>,
}

impl IgnoreRule {
    pub fn matches(&self, g: &Group) -> bool {
        (self.host.is_empty() || self.host.eq_ignore_ascii_case(&g.host))
            && g.path.starts_with(&self.path)
            && self.category.is_none_or(|c| c == g.category)
    }
}

/// What a scan covers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Window {
    #[default]
    Any,
    Hour,
    Day,
    Week,
    Month,
}

impl Window {
    pub const ALL: [Window; 5] = [
        Window::Any,
        Window::Hour,
        Window::Day,
        Window::Week,
        Window::Month,
    ];

    pub const fn key(self) -> &'static str {
        match self {
            Window::Any => "privacy.window.any",
            Window::Hour => "privacy.window.hour",
            Window::Day => "privacy.window.day",
            Window::Week => "privacy.window.week",
            Window::Month => "privacy.window.month",
        }
    }

    /// The oldest time the window takes, given `now`; none for any time.
    pub fn since(self, now_ms: i64) -> Option<i64> {
        let hours = match self {
            Window::Any => return None,
            Window::Hour => 1,
            Window::Day => 24,
            Window::Week => 24 * 7,
            Window::Month => 24 * 30,
        };
        Some(now_ms - hours * 3_600_000)
    }
}

/// Which exchanges a scan reads.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanFilter {
    pub in_scope_only: bool,
    /// Part of a host name; empty for every host.
    pub host: String,
    pub window: Window,
}

// ---- Inventory ----------------------------------------------------------------------------

/// A line the user adds to what the scan observed: why, on what basis, for how long, and to
/// whom the data goes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Annotation {
    pub purpose: String,
    pub basis: Basis,
    pub retention: String,
    pub recipient: String,
}

impl Annotation {
    pub fn is_empty(&self) -> bool {
        self.purpose.is_empty()
            && self.basis == Basis::Unset
            && self.retention.is_empty()
            && self.recipient.is_empty()
    }
}

/// The lawful bases of GDPR Article 6.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Basis {
    #[default]
    Unset,
    Consent,
    Contract,
    LegalObligation,
    VitalInterests,
    PublicTask,
    LegitimateInterests,
}

impl Basis {
    pub const ALL: [Basis; 7] = [
        Basis::Unset,
        Basis::Consent,
        Basis::Contract,
        Basis::LegalObligation,
        Basis::VitalInterests,
        Basis::PublicTask,
        Basis::LegitimateInterests,
    ];

    pub const fn key(self) -> &'static str {
        match self {
            Basis::Unset => "privacy.not_set",
            Basis::Consent => "privacy.basis.consent",
            Basis::Contract => "privacy.basis.contract",
            Basis::LegalObligation => "privacy.basis.legal_obligation",
            Basis::VitalInterests => "privacy.basis.vital_interests",
            Basis::PublicTask => "privacy.basis.public_task",
            Basis::LegitimateInterests => "privacy.basis.legitimate_interests",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Basis::Unset => "Not set",
            Basis::Consent => "Consent",
            Basis::Contract => "Contract",
            Basis::LegalObligation => "Legal obligation",
            Basis::VitalInterests => "Vital interests",
            Basis::PublicTask => "Public task",
            Basis::LegitimateInterests => "Legitimate interests",
        }
    }
}

/// One line of the records of processing as observed: a type of personal data at a host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvRow {
    pub host: String,
    pub category: PiiCategory,
    pub places: BTreeSet<(Dir, Part)>,
    pub count: u64,
    pub paths: usize,
    pub first_ms: i64,
    pub last_ms: i64,
}

impl InvRow {
    /// The key its annotation is kept under.
    pub fn note_key(&self) -> String {
        note_key(&self.host, self.category)
    }

    /// Where it was seen, as words: "Request body, Response header".
    pub fn places_words(&self) -> String {
        self.places
            .iter()
            .map(|&(d, p)| place_label(d, p))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

pub fn note_key(host: &str, category: PiiCategory) -> String {
    format!("{host}|{}", code(category))
}

/// Data categories by host, from the groups shown: the hosts in order, each with its types in
/// the pane's order.
pub fn inventory<'a>(groups: impl IntoIterator<Item = &'a Group>) -> Vec<InvRow> {
    let mut rows: BTreeMap<(String, usize), (InvRow, BTreeSet<&'a str>)> = BTreeMap::new();
    for g in groups {
        let order = CATEGORIES
            .iter()
            .position(|&c| c == g.category)
            .unwrap_or(CATEGORIES.len());
        let (row, paths) = rows.entry((g.host.clone(), order)).or_insert_with(|| {
            (
                InvRow {
                    host: g.host.clone(),
                    category: g.category,
                    places: BTreeSet::new(),
                    count: 0,
                    paths: 0,
                    first_ms: g.first_ms,
                    last_ms: g.last_ms,
                },
                BTreeSet::new(),
            )
        });
        row.places.insert((g.dir, g.part));
        row.count += u64::from(g.count);
        row.first_ms = row.first_ms.min(g.first_ms);
        row.last_ms = row.last_ms.max(g.last_ms);
        paths.insert(g.path.as_str());
    }
    rows.into_values()
        .map(|(mut row, paths)| {
            row.paths = paths.len();
            row
        })
        .collect()
}

// ---- Dates --------------------------------------------------------------------------------

/// A calendar date, as a request's deadline counts: no time of day, no zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Date {
    pub y: i32,
    pub m: u8,
    pub d: u8,
}

pub const fn days_in_month(y: i32, m: u8) -> u8 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        _ => 28,
    }
}

impl Date {
    pub fn new(y: i32, m: u8, d: u8) -> Option<Date> {
        ((1..=12).contains(&m) && d >= 1 && d <= days_in_month(y, m)).then_some(Date { y, m, d })
    }

    /// `2026-01-31`.
    pub fn parse(s: &str) -> Option<Date> {
        let mut it = s.trim().splitn(3, '-');
        let y = it.next()?.parse().ok()?;
        let m = it.next()?.parse().ok()?;
        let d = it.next()?.parse().ok()?;
        Date::new(y, m, d)
    }

    /// The UTC date of a Unix time in milliseconds.
    pub fn from_ms(ms: i64) -> Date {
        Date::from_days(ms.div_euclid(86_400_000))
    }

    /// Days since 1970-01-01 (Howard Hinnant's days-from-civil).
    pub fn days(self) -> i64 {
        let y = i64::from(self.y) - i64::from(self.m <= 2);
        let era = y.div_euclid(400);
        let yoe = y.rem_euclid(400);
        let mp = (i64::from(self.m) + 9) % 12;
        let doy = (153 * mp + 2) / 5 + i64::from(self.d) - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146_097 + doe - 719_468
    }

    pub fn from_days(days: i64) -> Date {
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = (doy - (153 * mp + 2) / 5 + 1) as u8;
        let m = if mp < 10 { mp + 3 } else { mp - 9 } as u8;
        let y = (yoe + era * 400 + i64::from(m <= 2)) as i32;
        Date { y, m, d }
    }

    pub fn add_days(self, n: i64) -> Date {
        Date::from_days(self.days() + n)
    }

    /// `n` calendar months on, the day kept or, when the month is shorter, its last day: 31
    /// January plus one month is 28 February.
    pub fn add_months(self, n: i32) -> Date {
        let total = self.y * 12 + i32::from(self.m) - 1 + n;
        let (y, m) = (total.div_euclid(12), (total.rem_euclid(12) + 1) as u8);
        Date {
            y,
            m,
            d: self.d.min(days_in_month(y, m)),
        }
    }
}

impl std::fmt::Display for Date {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.y, self.m, self.d)
    }
}

// ---- Requests -----------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Kind {
    Access,
    Erasure,
    Rectification,
    Portability,
    Objection,
}

impl Kind {
    pub const ALL: [Kind; 5] = [
        Kind::Access,
        Kind::Erasure,
        Kind::Rectification,
        Kind::Portability,
        Kind::Objection,
    ];

    pub const fn key(self) -> &'static str {
        match self {
            Kind::Access => "privacy.kind.access",
            Kind::Erasure => "privacy.kind.erasure",
            Kind::Rectification => "privacy.kind.rectification",
            Kind::Portability => "privacy.kind.portability",
            Kind::Objection => "privacy.kind.objection",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Kind::Access => "Access",
            Kind::Erasure => "Erasure",
            Kind::Rectification => "Rectification",
            Kind::Portability => "Portability",
            Kind::Objection => "Objection",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Regime {
    Gdpr,
    Ccpa,
}

impl Regime {
    pub const ALL: [Regime; 2] = [Regime::Gdpr, Regime::Ccpa];

    pub const fn label(self) -> &'static str {
        match self {
            Regime::Gdpr => "GDPR",
            Regime::Ccpa => "CCPA",
        }
    }

    /// The key of the rule in words, for the form's help.
    pub const fn rule_key(self) -> &'static str {
        match self {
            Regime::Gdpr => "privacy.regime.gdpr_rule",
            Regime::Ccpa => "privacy.regime.ccpa_rule",
        }
    }

    /// The deadline without an extension.
    pub fn base_due(self, received: Date) -> Date {
        match self {
            Regime::Gdpr => received.add_months(1),
            Regime::Ccpa => received.add_days(45),
        }
    }

    /// The deadline with the extension.
    pub fn extended_due(self, received: Date) -> Date {
        match self {
            Regime::Gdpr => received.add_months(3),
            Regime::Ccpa => received.add_days(90),
        }
    }
}

/// The steps a request goes through, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Step {
    Received,
    Verifying,
    Locating,
    Acting,
    Responded,
    Closed,
}

impl Step {
    pub const ALL: [Step; 6] = [
        Step::Received,
        Step::Verifying,
        Step::Locating,
        Step::Acting,
        Step::Responded,
        Step::Closed,
    ];

    pub const fn key(self) -> &'static str {
        match self {
            Step::Received => "privacy.step.received",
            Step::Verifying => "privacy.step.verifying",
            Step::Locating => "privacy.step.locating",
            Step::Acting => "privacy.step.acting",
            Step::Responded => "privacy.step.responded",
            Step::Closed => "privacy.step.closed",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Step::Received => "Received",
            Step::Verifying => "Checking identity",
            Step::Locating => "Locating data",
            Step::Acting => "Acting on it",
            Step::Responded => "Responded",
            Step::Closed => "Closed",
        }
    }

    pub fn next(self) -> Option<Step> {
        Step::ALL.get(self as usize + 1).copied()
    }
}

/// Why a change to a request, or the text given for one, is not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Closed,
    Extended,
    NoReason,
    PersonalReason,
    /// The first period ended on this day.
    PeriodEnded(Date),
    Unchecked,
    PersonalReference,
}

/// A recorded extension of the deadline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Extension {
    pub recorded_on: Date,
    pub reason: String,
}

/// The result of an erasure check run for a request: a verdict and a receipt, no data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErasureCheck {
    pub on: Date,
    #[serde(with = "super::evidence::saved_verdict")]
    pub verdict: proxy::DsarVerdict,
    pub receipt: String,
    pub retained: u32,
    /// Markers never seen before the erasure, by position: 1 is the canary marker.
    #[serde(default)]
    pub unseen_markers: Vec<usize>,
}

/// A data-subject request. It names its subject by a reference the person chose, never by
/// name, email or any other personal value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    pub id: u32,
    pub kind: Kind,
    pub regime: Regime,
    pub subject_ref: String,
    pub received: Date,
    pub step: Step,
    pub identity_verified: bool,
    pub extension: Option<Extension>,
    pub closed_on: Option<Date>,
    pub notes: String,
    pub erasure: Option<ErasureCheck>,
}

/// Where a request stands against its deadline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Due {
    /// Closed on a date.
    Done,
    /// Days past the deadline.
    Overdue(i64),
    Today,
    /// Days left.
    Left(i64),
}

impl Request {
    pub fn code(&self) -> String {
        format!("DSAR-{:04}", self.id)
    }

    /// Whether the extension counts: it has a reason and was recorded inside the first period.
    pub fn extension_in_force(&self) -> bool {
        self.extension.as_ref().is_some_and(|e| {
            !e.reason.trim().is_empty()
                && e.recorded_on >= self.received
                && e.recorded_on <= self.regime.base_due(self.received)
        })
    }

    /// The day the answer is due.
    pub fn due(&self) -> Date {
        if self.extension_in_force() {
            self.regime.extended_due(self.received)
        } else {
            self.regime.base_due(self.received)
        }
    }

    pub fn days_left(&self, today: Date) -> i64 {
        self.due().days() - today.days()
    }

    pub fn standing(&self, today: Date) -> Due {
        if self.closed_on.is_some() {
            return Due::Done;
        }
        match self.days_left(today) {
            0 => Due::Today,
            n if n < 0 => Due::Overdue(-n),
            n => Due::Left(n),
        }
    }

    /// Records an extension with its reason: refused once closed, with no reason, a second
    /// time, or after the first period has run out.
    pub fn record_extension(&mut self, today: Date, reason: &str) -> Result<(), Refusal> {
        let reason = reason.trim();
        if self.closed_on.is_some() {
            return Err(Refusal::Closed);
        }
        if self.extension.is_some() {
            return Err(Refusal::Extended);
        }
        if reason.is_empty() {
            return Err(Refusal::NoReason);
        }
        if holds_pii(reason) {
            return Err(Refusal::PersonalReason);
        }
        if today > self.regime.base_due(self.received) {
            return Err(Refusal::PeriodEnded(self.regime.base_due(self.received)));
        }
        self.extension = Some(Extension {
            recorded_on: today,
            reason: reason.to_string(),
        });
        Ok(())
    }

    /// Moves to the next step. Responding needs the requester's identity checked first.
    pub fn advance(&mut self, today: Date) -> Result<(), Refusal> {
        let Some(next) = self.step.next() else {
            return Err(Refusal::Closed);
        };
        if next >= Step::Responded && !self.identity_verified {
            return Err(Refusal::Unchecked);
        }
        self.step = next;
        if next == Step::Closed {
            self.closed_on = Some(today);
        }
        Ok(())
    }
}

/// What a subject reference may not be: personal data.
pub fn check_free_text(text: &str) -> Result<(), Refusal> {
    if holds_pii(text) {
        Err(Refusal::PersonalReference)
    } else {
        Ok(())
    }
}

// ---- Saved state --------------------------------------------------------------------------

/// What the pane keeps in the workspace across restarts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Saved {
    pub types_off: BTreeSet<PiiCategory>,
    pub ignores: Vec<IgnoreRule>,
    pub notes: BTreeMap<String, Annotation>,
    pub requests: Vec<Request>,
    pub next_id: u32,
    pub filter: ScanFilter,
}

impl Saved {
    pub fn enabled(&self, c: PiiCategory) -> bool {
        !self.types_off.contains(&c)
    }

    /// Whether any rule hides `g`.
    pub fn ignored(&self, g: &Group) -> bool {
        self.ignores.iter().any(|r| r.matches(g))
    }
}

/// What a scan covered and found, kept so that a stopped scan resumes and a reload shows it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SavedScan {
    /// What the results were made with: a scan resumes only under the same one.
    pub key: String,
    /// The last exchange read.
    pub cursor: i64,
    pub scanned: u64,
    pub finished: bool,
    pub cut: bool,
    pub groups: Vec<Group>,
}

// ---- Files --------------------------------------------------------------------------------

/// One field of a CSV row: quoted when it needs it, and a leading `=`, `+`, `-` or `@` made
/// text so a spreadsheet does not run it.
fn csv_field(s: &str) -> String {
    let risky = s.starts_with(['=', '+', '-', '@', '\t', '\r']);
    let text = if risky {
        format!("'{s}")
    } else {
        s.to_string()
    };
    if text.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", text.replace('"', "\"\""))
    } else {
        text
    }
}

fn csv_row<S: AsRef<str>>(fields: impl IntoIterator<Item = S>) -> String {
    let line: Vec<String> = fields.into_iter().map(|f| csv_field(f.as_ref())).collect();
    let mut out = line.join(",");
    out.push('\n');
    out
}

/// A record of processing: what was observed, what the person added.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RopaRecord {
    pub host: String,
    pub data_category: String,
    pub observed_in: String,
    pub occurrences: u64,
    pub first_seen: String,
    pub last_seen: String,
    pub purpose: String,
    pub lawful_basis: String,
    pub retention: String,
    pub recipient: String,
}

pub fn ropa_records(rows: &[InvRow], notes: &BTreeMap<String, Annotation>) -> Vec<RopaRecord> {
    let records = rows
        .iter()
        .map(|r| {
            let a = notes.get(&r.note_key()).cloned().unwrap_or_default();
            RopaRecord {
                host: r.host.clone(),
                data_category: label(r.category).to_string(),
                observed_in: r.places_words(),
                occurrences: r.count,
                first_seen: ui::utc_stamp(r.first_ms),
                last_seen: ui::utc_stamp(r.last_ms),
                purpose: redact(&a.purpose),
                lawful_basis: if a.basis == Basis::Unset {
                    String::new()
                } else {
                    a.basis.label().to_string()
                },
                retention: redact(&a.retention),
                recipient: redact(&a.recipient),
            }
        })
        .collect();
    safe_records(records)
}

/// The records as they may leave the app: what a person typed and a path carried is masked in
/// safe mode. Records that cannot be masked are not written at all.
fn safe_records<T: Serialize + serde::de::DeserializeOwned>(records: Vec<T>) -> Vec<T> {
    SecretScanner::new()
        .redact_safe_strings(&records)
        .map(|(records, _)| records)
        .unwrap_or_default()
}

pub fn ropa_csv(records: &[RopaRecord]) -> String {
    let mut out = csv_row([
        "host",
        "data_category",
        "observed_in",
        "occurrences",
        "first_seen",
        "last_seen",
        "purpose",
        "lawful_basis",
        "retention",
        "recipient",
    ]);
    for r in records {
        out.push_str(&csv_row([
            r.host.as_str(),
            r.data_category.as_str(),
            r.observed_in.as_str(),
            &r.occurrences.to_string(),
            r.first_seen.as_str(),
            r.last_seen.as_str(),
            r.purpose.as_str(),
            r.lawful_basis.as_str(),
            r.retention.as_str(),
            r.recipient.as_str(),
        ]));
    }
    out
}

pub fn ropa_json(records: &[RopaRecord], generated_ms: i64) -> String {
    let doc = serde_json::json!({
        "schema": "penta.ropa.v1",
        "generated_at": ui::utc_stamp(generated_ms),
        "note": "Observed in captured traffic by pattern and checksum detection. Values are masked. Purpose, lawful basis, retention and recipient are entered by hand.",
        "records": records,
    });
    serde_json::to_string_pretty(&doc).unwrap_or_default()
}

/// A request as the log lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogRecord {
    pub id: String,
    pub kind: String,
    pub regime: String,
    pub subject_ref: String,
    pub received: String,
    pub due: String,
    pub step: String,
    pub identity_verified: bool,
    pub extension_reason: String,
    pub closed_on: String,
    pub notes: String,
}

pub fn log_records(requests: &[Request]) -> Vec<LogRecord> {
    let records = requests
        .iter()
        .map(|r| LogRecord {
            id: r.code(),
            kind: r.kind.label().to_string(),
            regime: r.regime.label().to_string(),
            subject_ref: redact(&r.subject_ref),
            received: r.received.to_string(),
            due: r.due().to_string(),
            step: r.step.label().to_string(),
            identity_verified: r.identity_verified,
            extension_reason: r
                .extension
                .as_ref()
                .filter(|_| r.extension_in_force())
                .map(|e| redact(&e.reason))
                .unwrap_or_default(),
            closed_on: r.closed_on.map(|d| d.to_string()).unwrap_or_default(),
            notes: redact(&r.notes),
        })
        .collect();
    safe_records(records)
}

pub fn log_csv(records: &[LogRecord]) -> String {
    let mut out = csv_row([
        "id",
        "kind",
        "regime",
        "subject_ref",
        "received",
        "due",
        "step",
        "identity_verified",
        "extension_reason",
        "closed_on",
        "notes",
    ]);
    for r in records {
        out.push_str(&csv_row([
            r.id.as_str(),
            r.kind.as_str(),
            r.regime.as_str(),
            r.subject_ref.as_str(),
            r.received.as_str(),
            r.due.as_str(),
            r.step.as_str(),
            if r.identity_verified { "yes" } else { "no" },
            r.extension_reason.as_str(),
            r.closed_on.as_str(),
            r.notes.as_str(),
        ]));
    }
    out
}

pub fn log_json(records: &[LogRecord], generated_ms: i64) -> String {
    let doc = serde_json::json!({
        "schema": "penta.dsar-log.v1",
        "generated_at": ui::utc_stamp(generated_ms),
        "requests": records,
    });
    serde_json::to_string_pretty(&doc).unwrap_or_default()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn d(y: i32, m: u8, day: u8) -> Date {
        Date::new(y, m, day).unwrap()
    }

    fn request(regime: Regime, received: Date) -> Request {
        Request {
            id: 1,
            kind: Kind::Access,
            regime,
            subject_ref: "CASE-17".into(),
            received,
            step: Step::Received,
            identity_verified: false,
            extension: None,
            closed_on: None,
            notes: String::new(),
            erasure: None,
        }
    }

    #[test]
    fn a_month_ends_on_the_last_day_when_the_next_is_shorter() {
        assert_eq!(d(2026, 1, 31).add_months(1), d(2026, 2, 28));
        assert_eq!(d(2024, 1, 31).add_months(1), d(2024, 2, 29));
        assert_eq!(d(2026, 1, 31).add_months(3), d(2026, 4, 30));
        assert_eq!(d(2026, 11, 30).add_months(3), d(2027, 2, 28));
        assert_eq!(d(2026, 12, 15).add_months(1), d(2027, 1, 15));
        assert_eq!(d(2026, 3, 31).add_months(-1), d(2026, 2, 28));
    }

    #[test]
    fn days_round_trip_across_month_and_year_ends() {
        for days in [-1, 0, 59, 60, 365, 11_016, 20_000, 24_000] {
            assert_eq!(Date::from_days(days).days(), days);
        }
        assert_eq!(d(2026, 1, 31).add_days(45), d(2026, 3, 17));
        assert_eq!(d(2026, 12, 31).add_days(1), d(2027, 1, 1));
        assert_eq!(Date::from_ms(1_796_119_200_000), d(2026, 12, 1));
        assert_eq!(Date::parse("2026-02-29"), None);
        assert_eq!(Date::parse(" 2026-02-28 "), Some(d(2026, 2, 28)));
    }

    #[test]
    fn a_request_received_on_31_january_is_due_on_the_day_each_regime_says() {
        let received = d(2026, 1, 31);
        let gdpr = request(Regime::Gdpr, received);
        assert_eq!(gdpr.due(), d(2026, 2, 28));
        let ccpa = request(Regime::Ccpa, received);
        assert_eq!(ccpa.due(), d(2026, 3, 17));

        let mut gdpr = gdpr;
        gdpr.record_extension(d(2026, 2, 20), "Complex request")
            .unwrap();
        assert_eq!(gdpr.due(), d(2026, 4, 30));
        let mut ccpa = ccpa;
        ccpa.record_extension(d(2026, 3, 1), "Many records")
            .unwrap();
        assert_eq!(ccpa.due(), d(2026, 5, 1));
    }

    #[test]
    fn an_extension_needs_a_reason_the_first_period_and_one_only() {
        let mut r = request(Regime::Gdpr, d(2026, 1, 31));
        assert!(r.record_extension(d(2026, 2, 1), "  ").is_err());
        assert!(r.record_extension(d(2026, 3, 1), "Too late").is_err());
        assert!(r.record_extension(d(2026, 2, 1), "ada@corp.test").is_err());
        assert_eq!(r.due(), d(2026, 2, 28));
        r.record_extension(d(2026, 2, 28), "On the last day")
            .unwrap();
        assert!(r.record_extension(d(2026, 2, 28), "Twice").is_err());
        assert_eq!(r.due(), d(2026, 4, 30));
        // A stored extension with no reason does not move the deadline.
        r.extension = Some(Extension {
            recorded_on: d(2026, 2, 2),
            reason: String::new(),
        });
        assert_eq!(r.due(), d(2026, 2, 28));
    }

    #[test]
    fn days_left_count_across_month_ends_and_turn_to_overdue() {
        let r = request(Regime::Gdpr, d(2026, 1, 31));
        assert_eq!(r.days_left(d(2026, 1, 31)), 28);
        assert_eq!(r.days_left(d(2026, 2, 27)), 1);
        assert_eq!(r.standing(d(2026, 2, 28)), Due::Today);
        assert_eq!(r.standing(d(2026, 3, 2)), Due::Overdue(2));
        assert_eq!(r.standing(d(2026, 2, 20)), Due::Left(8));
        let mut closed = r;
        closed.closed_on = Some(d(2026, 2, 3));
        assert_eq!(closed.standing(d(2026, 6, 1)), Due::Done);
    }

    #[test]
    fn a_request_is_answered_only_after_the_identity_is_checked() {
        let mut r = request(Regime::Ccpa, d(2026, 5, 4));
        for _ in 0..3 {
            r.advance(d(2026, 5, 5)).unwrap();
        }
        assert_eq!(r.step, Step::Acting);
        assert!(r.advance(d(2026, 5, 6)).is_err());
        r.identity_verified = true;
        r.advance(d(2026, 5, 6)).unwrap();
        r.advance(d(2026, 5, 7)).unwrap();
        assert_eq!((r.step, r.closed_on), (Step::Closed, Some(d(2026, 5, 7))));
        assert!(r.advance(d(2026, 5, 8)).is_err());
    }

    #[test]
    fn a_mask_shows_the_last_characters_only() {
        assert_eq!(mask(&"7".repeat(16)), "************7777");
        assert_eq!(mask("ada@corp.test"), "**********est");
        assert_eq!(mask("abcd"), "***d");
        assert_eq!(mask("ab"), "**");
        assert_eq!(mask(""), "");
        // The length of a long value is not given away.
        assert_eq!(mask(&"x".repeat(200)).len(), 12 + 4);
    }

    #[test]
    fn privacy_exports_go_through_safe_mode() {
        use crate::panes::privacy::evidence::{ExportPreviewFormat as F, render_privacy_export};
        use crate::panes::privacy::samples::sample_evidence_pack_json;

        let secret = "Zq7Lm2Xa4Kp9";
        let header = format!("Set-Cookie: sid={secret}");
        let mut pack: domain::PrivacyEvidencePackInput =
            serde_json::from_str(&sample_evidence_pack_json(false)).unwrap();
        pack.organization = header.clone();
        pack.ai_governance_notes.push(header.clone());
        for activity in &mut pack.ropa_activities {
            activity.activity_name = header.clone();
        }
        for format in [
            F::RopaMarkdown,
            F::DpiaMarkdown,
            F::RegulatoryJson,
            F::SafeHtml,
        ] {
            let out = render_privacy_export(&pack, format).unwrap();
            assert!(!out.content.contains(secret), "{}", out.content);
            assert!(out.redaction_count > 0);
        }
        let mut logged = request(Regime::Gdpr, d(2026, 1, 2));
        logged.notes = header;
        let log = log_json(&log_records(&[logged]), 0);
        assert!(!log.contains(secret), "{log}");
    }

    #[test]
    fn free_text_with_personal_data_is_refused_and_redacted() {
        assert!(check_free_text("CASE-2026-17").is_ok());
        assert!(check_free_text("write to ada@corp.test").is_err());
        let masked = redact("mail ada@corp.test now");
        assert!(!masked.contains("ada@corp"), "{masked}");
        assert!(masked.starts_with("mail *"), "{masked}");
    }

    #[test]
    fn a_rule_hides_by_host_path_and_type() {
        let g = Group {
            category: PiiCategory::Email,
            host: "shop.example:443".into(),
            path: "/api/users".into(),
            dir: Dir::Response,
            part: Part::Body,
            count: 1,
            validated: false,
            first_ms: 0,
            last_ms: 0,
            sample: String::new(),
            exchange: None,
        };
        let rule = |host: &str, path: &str, category| IgnoreRule {
            host: host.into(),
            path: path.into(),
            category,
        };
        assert!(rule("SHOP.example:443", "", None).matches(&g));
        assert!(rule("", "/api", Some(PiiCategory::Email)).matches(&g));
        assert!(!rule("", "/admin", None).matches(&g));
        assert!(!rule("", "", Some(PiiCategory::Phone)).matches(&g));
        assert!(!rule("other.example", "", None).matches(&g));
    }

    #[test]
    fn the_inventory_joins_groups_by_host_and_type() {
        let g = |host: &str, path: &str, c, part, count| Group {
            category: c,
            host: host.into(),
            path: path.into(),
            dir: Dir::Request,
            part,
            count,
            validated: false,
            first_ms: 10,
            last_ms: 20,
            sample: String::new(),
            exchange: None,
        };
        let groups = [
            g("b.example", "/x", PiiCategory::Email, Part::Body, 2),
            g("a.example", "/x", PiiCategory::Email, Part::Body, 1),
            g("a.example", "/y", PiiCategory::Email, Part::Query, 3),
            g("a.example", "/y", PiiCategory::CreditCard, Part::Body, 1),
        ];
        let rows = inventory(&groups);
        let key: Vec<_> = rows
            .iter()
            .map(|r| (r.host.as_str(), r.category, r.count, r.paths))
            .collect();
        assert_eq!(
            key,
            vec![
                ("a.example", PiiCategory::CreditCard, 1, 1),
                ("a.example", PiiCategory::Email, 4, 2),
                ("b.example", PiiCategory::Email, 2, 1),
            ]
        );
        assert_eq!(rows[1].places_words(), "Request query, Request body");
    }

    #[test]
    fn csv_fields_are_quoted_and_cannot_start_a_formula() {
        assert_eq!(csv_row(["a", "b,c", "d\"e"]), "a,\"b,c\",\"d\"\"e\"\n");
        assert_eq!(csv_row(["=1+1", "-2"]), "'=1+1,'-2\n");
    }

    /// Header text has no token rule, so only safe mode takes it.
    #[test]
    fn records_and_the_request_log_mask_header_text() {
        let header = "Authorization: Bearer opaquecredentialvalue";
        let row = InvRow {
            host: "shop.lab.local".into(),
            category: PiiCategory::Email,
            places: BTreeSet::new(),
            count: 1,
            paths: 1,
            first_ms: 0,
            last_ms: 0,
        };
        let note = Annotation {
            purpose: header.into(),
            basis: Basis::Unset,
            retention: header.into(),
            recipient: header.into(),
        };
        let notes = BTreeMap::from([(row.note_key(), note)]);
        let records = ropa_records(&[row], &notes);
        assert_eq!(records.len(), 1);
        let mut logged = request(Regime::Gdpr, d(2026, 1, 2));
        logged.notes = header.into();
        let log = log_records(&[logged]);
        assert_eq!(log.len(), 1);
        for out in [ropa_csv(&records), log_csv(&log)] {
            assert!(!out.contains("opaquecredential"), "{out}");
        }
    }
}
