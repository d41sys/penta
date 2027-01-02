//! A scope somebody signed: the hosts of an engagement and the dates between which they may be
//! tested.
//!
//! The file ([`SignedEngagementScope`]) names the public key that signed it. A workspace keeps
//! the one it imported under [`SIGNED_SCOPE_KEY`], and [`ScopePolicy::with_signed_scope`] puts
//! it on the policy, where every decision on a target asks [`ScopePolicy::signed_refusal`]. Whom
//! a person trusts to sign ([`scope_signers`]) and which workspaces are held
//! ([`hold_workspace`]) are kept in Penta's own folder, not in the workspace, so a workspace
//! from somebody else cannot bring its own signer and a changed one cannot drop its dates.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::sandbox::is_invisible_format_char;
use crate::scope::{SavedScope, ScopePolicy, check_host_entries};
use crate::signing::{
    SignatureError, SigningKeyPair, public_key_from_hex, push_len_prefixed_bytes,
    sign_domain_payload, verify_domain_payload_strict,
};

/// The workspace store key of the signed scope a workspace is held to.
pub const SIGNED_SCOPE_KEY: &str = "signed_scope";
/// The largest signed scope file that is read.
pub const MAX_SIGNED_SCOPE_BYTES: u64 = 1024 * 1024;

const SIGNING_DOMAIN: &str = "penta-engagement-scope-v1";
const MAX_NAME_CHARS: usize = 200;
const SIGNERS_FILE: &str = "scope-signers.json";
const HELD_FILE: &str = "scope-held.json";
/// How far the clock may be behind a time already seen: a clock that is set right now and then
/// moves a little.
const CLOCK_SLACK_MS: i64 = 5 * 60 * 1000;
/// How often the latest time seen is written down.
const SEEN_SAVE_MS: i64 = 60 * 1000;

#[derive(Debug, Error)]
pub enum SignedScopeError {
    #[error("this is not a signed scope file: {0}")]
    Unreadable(String),
    #[error("the signed scope is not valid: {0}")]
    Invalid(String),
    #[error("the signature does not match: the file was changed after it was signed")]
    Signature(#[from] SignatureError),
    #[error("the list of keys you trust to sign scopes cannot be used: {0}")]
    Signers(#[from] io::Error),
}

/// Why a signed scope lets nothing be sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignedRefusal {
    NotStarted {
        engagement: String,
        at_ms: i64,
    },
    Ended {
        engagement: String,
        at_ms: i64,
    },
    /// Its key is not one the person trusts here.
    Untrusted {
        engagement: String,
    },
    /// It cannot be read, is missing or is not the one that was imported, with the reason.
    Unusable(String),
    /// The clock is well behind a time already seen while the workspace was held.
    ClockBehind {
        now_ms: i64,
        seen_ms: i64,
    },
    NoClock,
}

impl fmt::Display for SignedRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotStarted { engagement, at_ms } => write!(
                f,
                "the signed scope '{engagement}' starts on {}; nothing is sent before then",
                scope_time_text(*at_ms)
            ),
            Self::Ended { engagement, at_ms } => write!(
                f,
                "the signed scope '{engagement}' ended on {}; nothing is sent after that",
                scope_time_text(*at_ms)
            ),
            Self::Untrusted { engagement } => write!(
                f,
                "the signed scope '{engagement}' is signed by a key you do not trust on this \
                 computer. Trust the key or remove the signed scope, on the Scope page or with \
                 `penta-cli scope`"
            ),
            Self::Unusable(why) => write!(
                f,
                "this workspace's signed scope cannot be used ({why}). Import it again or remove \
                 it, on the Scope page or with `penta-cli scope`"
            ),
            Self::ClockBehind { now_ms, seen_ms } => write!(
                f,
                "this computer's clock says {}, but Penta already saw {} while this workspace was \
                 held to its signed scope. Set the clock right; if it is right now, say so on the \
                 Scope page or with `penta-cli scope clock-is-right`",
                scope_time_text(*now_ms),
                scope_time_text(*seen_ms)
            ),
            Self::NoClock => f.write_str(
                "the computer's clock cannot be read, so the dates of the signed scope cannot be \
                 checked",
            ),
        }
    }
}

/// What is signed: who may be tested, for which engagement, and when.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EngagementScopeSpec {
    pub engagement_id: String,
    pub issuer: String,
    /// Milliseconds since 1970 UTC; both ends count as inside.
    pub not_before_ms: i64,
    pub not_after_ms: i64,
    pub allow_hosts: Vec<String>,
    pub deny_hosts: Vec<String>,
    pub allow_loopback_lab: bool,
    pub passive_only_lock: bool,
}

impl EngagementScopeSpec {
    fn validate(&self) -> Result<(), SignedScopeError> {
        let invalid = |why: String| Err(SignedScopeError::Invalid(why));
        let unseen = |c: char| c.is_control() || is_invisible_format_char(c);
        for (what, text) in [
            ("engagement id", &self.engagement_id),
            ("issuer", &self.issuer),
        ] {
            if text.trim().is_empty() {
                return invalid(format!("the {what} is empty"));
            }
            if text.chars().count() > MAX_NAME_CHARS || text.chars().any(unseen) {
                return invalid(format!("the {what} is too long or holds unseen characters"));
            }
        }
        if self.allow_hosts.is_empty() {
            return invalid("it allows no host".to_string());
        }
        for host in self.allow_hosts.iter().chain(&self.deny_hosts) {
            if host.is_empty() || host.contains(|c| c == ',' || c == ' ' || unseen(c)) {
                return invalid(format!("'{}' is not one host", host.escape_debug()));
            }
        }
        if self.not_before_ms >= self.not_after_ms {
            return invalid("it ends before it starts".to_string());
        }
        for ms in [self.not_before_ms, self.not_after_ms] {
            if date_time(ms).is_none() {
                return invalid("a date is out of range".to_string());
            }
        }
        Ok(())
    }

    /// The scope a workspace saves when it takes this one over.
    #[must_use]
    pub fn saved_scope(&self) -> SavedScope {
        SavedScope::of(&self.hosts())
    }

    pub(crate) fn hosts(&self) -> ScopePolicy {
        ScopePolicy::new(
            self.allow_hosts.clone(),
            self.deny_hosts.clone(),
            self.allow_loopback_lab,
        )
    }
}

/// A signed scope file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedEngagementScope {
    pub spec: EngagementScopeSpec,
    /// The Ed25519 key that signed it, in hex. It is part of what is signed.
    pub public_key: String,
    pub signature_hex: String,
}

/// Sign `spec` with `key`.
pub fn sign_engagement_scope(
    spec: EngagementScopeSpec,
    key: &SigningKeyPair,
) -> Result<SignedEngagementScope, SignedScopeError> {
    spec.validate()?;
    // Only what is newly signed: one signed before this was checked still loads.
    check_host_entries(&spec.allow_hosts, &spec.deny_hosts)
        .map_err(|e| SignedScopeError::Invalid(e.to_string()))?;
    let public_key = key.public_key_hex();
    let signature_hex = sign_domain_payload(
        key.signing_key(),
        SIGNING_DOMAIN,
        &signed_bytes(&spec, &public_key),
    );
    Ok(SignedEngagementScope {
        spec,
        public_key,
        signature_hex,
    })
}

fn signed_bytes(spec: &EngagementScopeSpec, public_key: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    push_len_prefixed_bytes(&mut out, public_key.as_bytes());
    push_len_prefixed_bytes(&mut out, spec.engagement_id.as_bytes());
    push_len_prefixed_bytes(&mut out, spec.issuer.as_bytes());
    out.extend_from_slice(&spec.not_before_ms.to_be_bytes());
    out.extend_from_slice(&spec.not_after_ms.to_be_bytes());
    for hosts in [&spec.allow_hosts, &spec.deny_hosts] {
        out.extend_from_slice(&u64::try_from(hosts.len()).unwrap_or(u64::MAX).to_be_bytes());
        for host in hosts {
            push_len_prefixed_bytes(&mut out, host.as_bytes());
        }
    }
    out.push(u8::from(spec.allow_loopback_lab));
    out.push(u8::from(spec.passive_only_lock));
    out
}

impl SignedEngagementScope {
    /// Read a signed scope and check its signature against the key it names. Whether that key
    /// is trusted ([`Self::signer`]) and whether the dates hold now are separate questions.
    pub fn parse(raw: &str) -> Result<Self, SignedScopeError> {
        if raw.len() as u64 > MAX_SIGNED_SCOPE_BYTES {
            return Err(SignedScopeError::Unreadable("it is too large".to_string()));
        }
        let signed: Self =
            serde_json::from_str(raw).map_err(|e| SignedScopeError::Unreadable(e.to_string()))?;
        let key = public_key_from_hex(&signed.public_key)?;
        verify_domain_payload_strict(
            &key,
            SIGNING_DOMAIN,
            &signed_bytes(&signed.spec, &signed.public_key),
            &signed.signature_hex,
        )?;
        signed.spec.validate()?;
        Ok(signed)
    }

    pub fn to_json(&self) -> Result<String, SignedScopeError> {
        serde_json::to_string_pretty(self).map_err(|e| SignedScopeError::Unreadable(e.to_string()))
    }

    /// The person's entry for the key that signed it, when they trust that key.
    #[must_use]
    pub fn signer<'a>(&self, signers: &'a [ScopeSigner]) -> Option<&'a ScopeSigner> {
        signers.iter().find(|s| s.public_key == self.public_key)
    }

    /// Why nothing may be sent at `now_ms`, when the dates do not hold then.
    #[must_use]
    pub fn outside_dates(&self, now_ms: i64) -> Option<SignedRefusal> {
        let spec = &self.spec;
        if now_ms < spec.not_before_ms {
            Some(SignedRefusal::NotStarted {
                engagement: spec.engagement_id.clone(),
                at_ms: spec.not_before_ms,
            })
        } else if now_ms > spec.not_after_ms {
            Some(SignedRefusal::Ended {
                engagement: spec.engagement_id.clone(),
                at_ms: spec.not_after_ms,
            })
        } else {
            None
        }
    }
}

/// The signed scope a [`ScopePolicy`] is held to, as read when it was put there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignedScope {
    /// Its signature matches, by a key the person trusts.
    Trusted(Box<SignedEngagementScope>),
    /// Its signature matches, by a key the person does not trust here.
    Untrusted(Box<SignedEngagementScope>),
    /// It cannot be read or its signature is wrong, with the reason.
    Unusable(String),
}

impl SignedScope {
    fn read(raw: &str, signers: &io::Result<Vec<ScopeSigner>>) -> Self {
        let signed = match SignedEngagementScope::parse(raw) {
            Ok(signed) => signed,
            Err(err) => return Self::Unusable(err.to_string()),
        };
        match signers {
            Ok(signers) if signed.signer(signers).is_some() => Self::Trusted(Box::new(signed)),
            Ok(_) => Self::Untrusted(Box::new(signed)),
            Err(err) => Self::Unusable(format!("whom you trust to sign cannot be read: {err}")),
        }
    }

    /// The signed scope itself, unless it is unusable.
    #[must_use]
    pub fn scope(&self) -> Option<&SignedEngagementScope> {
        match self {
            Self::Trusted(scope) | Self::Untrusted(scope) => Some(scope),
            Self::Unusable(_) => None,
        }
    }

    /// Why nothing may be sent at `now_ms`. Only a scope by a trusted key, within its dates,
    /// lets anything through.
    fn refusal_at(&self, now_ms: i64) -> Option<SignedRefusal> {
        match self {
            Self::Trusted(scope) => scope.outside_dates(now_ms),
            Self::Untrusted(scope) => Some(SignedRefusal::Untrusted {
                engagement: scope.spec.engagement_id.clone(),
            }),
            Self::Unusable(why) => Some(SignedRefusal::Unusable(why.clone())),
        }
    }
}

/// The signed scope of one workspace, with what it takes to see that it still holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Held {
    scope: SignedScope,
    /// The workspace as [`HeldRecords`] names it.
    workspace: String,
    /// The times of its record when this was read.
    since_ms: i64,
    seen_ms: i64,
}

impl Held {
    pub(crate) const fn scope(&self) -> &SignedScope {
        &self.scope
    }

    /// Why nothing may be sent now. Asked at each decision, so a policy kept for hours still
    /// learns that the dates are over, that its key was forgotten or that the clock went back.
    pub(crate) fn refusal(&self) -> Option<SignedRefusal> {
        let Some(now) = now_ms() else {
            return Some(SignedRefusal::NoClock);
        };
        let clock = self.clock_refusal(now);
        match &self.scope {
            SignedScope::Trusted(signed) if !is_trusted_now(&signed.public_key) => {
                SignedScope::Untrusted(signed.clone()).refusal_at(now)
            }
            scope => scope.refusal_at(now),
        }
        .or(clock)
    }

    /// Why the clock cannot be relied on: it is well behind a time Penta already saw while the
    /// workspace was held. Also notes `now`, in memory at each call and on disk once a minute.
    fn clock_refusal(&self, now: i64) -> Option<SignedRefusal> {
        let behind = |latest: i64| now.saturating_add(CLOCK_SLACK_MS) < latest;
        let save = {
            let mut seen = SEEN.lock().unwrap_or_else(PoisonError::into_inner);
            let times = seen
                .entry(self.workspace.clone())
                .or_insert(Seen::from(self.since_ms, self.seen_ms));
            // The person may have said since, here or in another process, that the clock is right.
            if behind(times.latest)
                && let Ok(mut records) = held_records()
                && let Some(record) = records.remove(&self.workspace)
                && record.since_ms != times.since
            {
                *times = Seen::from(record.since_ms, record.seen_ms);
            }
            if behind(times.latest) {
                return Some(SignedRefusal::ClockBehind {
                    now_ms: now,
                    seen_ms: times.latest,
                });
            }
            times.latest = times.latest.max(now);
            let due = times.latest.saturating_sub(times.saved) >= SEEN_SAVE_MS;
            if due {
                times.saved = times.latest;
            }
            due.then_some(times.latest)
        };
        if let Some(latest) = save {
            // When it cannot be written now, the next minute tries again; the time in memory
            // holds for this process. A workspace released meanwhile is not recorded again.
            let _ = signers_dir().and_then(|dir| {
                let change = |records: &mut HeldRecords| {
                    if let Some(record) = records.get_mut(&self.workspace) {
                        record.seen_ms = record.seen_ms.max(latest);
                    }
                };
                change_own(&dir, HELD_FILE, Damaged::Refuse, change)
            });
        }
        None
    }
}

impl ScopePolicy {
    /// Hold this policy to the signed scope `workspace` stores, given what reading
    /// [`SIGNED_SCOPE_KEY`] answered. Everything is refused when the store could not be read,
    /// and when it holds another signed scope, or none, where Penta's own folder says the
    /// workspace is held to one. When what that folder says cannot be read, only a workspace
    /// that stores a signed scope is refused; [`held_file_problem`] is for warning about it.
    #[must_use]
    pub fn with_signed_scope<E: std::fmt::Display>(
        self,
        workspace: &Path,
        stored: Result<Option<String>, E>,
    ) -> Self {
        let name = record_name(workspace);
        let record = match held_records() {
            Ok(mut records) => Ok(records.remove(&name)),
            Err(err) => Err(err),
        };
        let unusable = SignedScope::Unusable;
        let times = |record: Option<&HeldRecord>| {
            record.map_or((0, 0), |record| (record.since_ms, record.seen_ms))
        };
        let (scope, (since_ms, seen_ms)) = match (stored, record) {
            (Ok(None), Ok(None) | Err(_)) => return self.held_to(None),
            (Err(err), _) => (unusable(format!("it cannot be read: {err}")), times(None)),
            (Ok(Some(_)), Err(err)) => (
                unusable(format!("what Penta keeps about it cannot be read: {err}")),
                times(None),
            ),
            (Ok(None), Ok(Some(record))) => (
                unusable("it is missing from the workspace's data".to_string()),
                times(Some(&record)),
            ),
            (Ok(Some(raw)), Ok(record)) => {
                let scope = SignedScope::read(&raw, &scope_signers());
                let signed = scope.scope().map(|signed| &signed.signature_hex);
                let kept = record.as_ref().map(|record| &record.signature_hex);
                let seen = times(record.as_ref());
                if signed.is_some() && kept.is_some() && signed != kept {
                    let why = "it is not the one that was imported here, as when an older backup \
                               of the workspace was restored";
                    (unusable(why.to_string()), seen)
                } else {
                    if record.is_none()
                        && let SignedScope::Trusted(signed) = &scope
                    {
                        // A workspace that came with its signed scope. Without the record the
                        // dates hold all the same, so failing to write it refuses nothing.
                        let _ = record_held(workspace, signed, Damaged::Refuse);
                    }
                    (scope, seen)
                }
            }
        };
        self.held_to(Some(Held {
            scope,
            workspace: name,
            since_ms,
            seen_ms,
        }))
    }
}

/// Sees, from one look at a workspace's policy to the next, when work that is already running has
/// to stop sending: it goes on with the scope it was started under.
#[derive(Debug)]
pub struct SignedWatch {
    held: bool,
    signature: Option<String>,
    refused: bool,
}

/// Why what runs has to stop sending.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignedStop {
    /// The signed scope began to let nothing be sent.
    Refused(SignedRefusal),
    /// Another signed scope took its place.
    Replaced,
}

impl SignedWatch {
    #[must_use]
    pub fn new(policy: &ScopePolicy) -> Self {
        Self::seen(policy, policy.signed_refusal_why().is_some())
    }

    fn seen(policy: &ScopePolicy, refused: bool) -> Self {
        let signed = policy.signed_scope();
        Self {
            held: signed.is_some(),
            signature: signed
                .and_then(SignedScope::scope)
                .map(|signed| signed.signature_hex.clone()),
            refused,
        }
    }

    /// Whether the workspace was held to a signed scope at the last look.
    #[must_use]
    pub const fn is_held(&self) -> bool {
        self.held
    }

    /// Look at the policy as it is now. A first signed scope that is in force stops nothing: what
    /// was started before it goes on under the scope it was started with.
    pub fn look(&mut self, policy: &ScopePolicy) -> Option<SignedStop> {
        let why = policy.signed_refusal_why();
        let now = Self::seen(policy, why.is_some());
        let before = std::mem::replace(self, now);
        if let Some(why) = why.filter(|_| !before.refused) {
            return Some(SignedStop::Refused(why));
        }
        let replaced = before.signature.is_some()
            && self.signature.is_some()
            && before.signature != self.signature;
        replaced.then_some(SignedStop::Replaced)
    }
}

/// How often what goes on sending looks again whether it still may.
pub const SENDING_CHECK: Duration = Duration::from_secs(1);

/// Resolves with the reason once `refusal` gives one: for a connection that was let through when
/// it was opened and sends for as long as it stays open.
pub async fn until_refused(refusal: impl Fn() -> Option<String>) -> String {
    loop {
        if let Some(reason) = refusal() {
            return reason;
        }
        tokio::time::sleep(SENDING_CHECK).await;
    }
}

fn now_ms() -> Option<i64> {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    i64::try_from(since.as_millis()).ok()
}

fn date_time(ms: i64) -> Option<OffsetDateTime> {
    (ms >= 0)
        .then(|| OffsetDateTime::from_unix_timestamp(ms / 1000).ok())
        .flatten()
}

/// `ms` since 1970 as people read it: `2027-01-05 09:00 UTC`.
#[must_use]
pub fn scope_time_text(ms: i64) -> String {
    let Some(at) = date_time(ms) else {
        return format!("{ms} ms since 1970");
    };
    let seconds = if at.second() == 0 {
        String::new()
    } else {
        format!(":{:02}", at.second())
    };
    format!(
        "{} {:02}:{:02}{seconds} UTC",
        at.date(),
        at.hour(),
        at.minute()
    )
}

/// A start or end written as RFC 3339, such as `2027-01-05T09:00:00Z`, in milliseconds.
pub fn parse_scope_time(raw: &str) -> Result<i64, String> {
    OffsetDateTime::parse(raw.trim(), &Rfc3339)
        .ok()
        .and_then(|at| i64::try_from(at.unix_timestamp_nanos() / 1_000_000).ok())
        .ok_or_else(|| {
            format!(
                "'{}' is not a date and time such as 2027-01-05T09:00:00Z or \
                 2027-01-05T09:00:00+07:00",
                raw.escape_debug()
            )
        })
}

// ---- Whom a person trusts ------------------------------------------------------------------

/// A key a person trusts to sign scopes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeSigner {
    /// The issuer named by the first scope of this key the person trusted.
    pub name: String,
    pub public_key: String,
}

fn signers_dir() -> io::Result<PathBuf> {
    os::penta_home().ok_or_else(|| io::Error::other("there is no home folder"))
}

/// The keys this person trusts to sign scopes, on this computer.
pub fn scope_signers() -> io::Result<Vec<ScopeSigner>> {
    read_signers(&signers_dir()?)
}

/// Trust `signed`'s key from now on.
pub fn trust_scope_signer(signed: &SignedEngagementScope) -> io::Result<()> {
    change_signers(&signers_dir()?, |signers| {
        if signed.signer(signers).is_none() {
            signers.push(ScopeSigner {
                name: signed.spec.issuer.clone(),
                public_key: signed.public_key.clone(),
            });
        }
    })
}

/// Stop trusting `public_key`. Returns whether it was trusted.
pub fn forget_scope_signer(public_key: &str) -> io::Result<bool> {
    let mut known = false;
    change_signers(&signers_dir()?, |signers| {
        signers.retain(|s| {
            let this = s.public_key.eq_ignore_ascii_case(public_key.trim());
            known |= this;
            !this
        });
    })?;
    Ok(known)
}

fn read_signers(dir: &Path) -> io::Result<Vec<ScopeSigner>> {
    read_own(dir, SIGNERS_FILE)
}

fn change_signers(dir: &Path, change: impl FnOnce(&mut Vec<ScopeSigner>)) -> io::Result<()> {
    change_own(dir, SIGNERS_FILE, Damaged::Refuse, change)
}

/// The trusted keys as last read, and the file and its state they were read from.
struct TrustedKeys {
    path: PathBuf,
    state: Option<(SystemTime, u64)>,
    keys: BTreeSet<String>,
}

static TRUSTED: Mutex<Option<TrustedKeys>> = Mutex::new(None);

/// Whether the person trusts `public_key` at this moment. The list is read again when its file
/// changed; one that cannot be read trusts nobody.
fn is_trusted_now(public_key: &str) -> bool {
    let Ok(dir) = signers_dir() else {
        return false;
    };
    let path = dir.join(SIGNERS_FILE);
    let state = fs::symlink_metadata(&path)
        .and_then(|meta| Ok((meta.modified()?, meta.len())))
        .ok();
    let mut trusted = TRUSTED.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(known) = trusted.as_ref()
        && known.path == path
        && known.state == state
    {
        return known.keys.contains(public_key);
    }
    let keys: BTreeSet<String> = read_signers(&dir)
        .unwrap_or_default()
        .into_iter()
        .map(|signer| signer.public_key)
        .collect();
    let found = keys.contains(public_key);
    *trusted = Some(TrustedKeys { path, state, keys });
    found
}

// ---- Which workspaces are held -------------------------------------------------------------

/// That a workspace is held to a signed scope, kept in Penta's own folder: taking the signed
/// scope out of the workspace, restoring an older copy of it or setting the clock back then
/// refuses everything instead of lifting the dates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct HeldRecord {
    /// The signature of the signed scope, which names it: it covers all the scope says.
    signature_hex: String,
    /// When a person last made the clock count from then: by importing, or by saying that it is
    /// right. Another process that sees a new time here forgets the times it saw before.
    since_ms: i64,
    /// The latest time seen since.
    seen_ms: i64,
}

/// By the workspace's folder.
type HeldRecords = BTreeMap<String, HeldRecord>;

/// The times this process saw, by workspace.
struct Seen {
    /// [`HeldRecord::since_ms`] of the record they belong to.
    since: i64,
    latest: i64,
    saved: i64,
}

impl Seen {
    const fn from(since: i64, seen: i64) -> Self {
        Self {
            since,
            latest: seen,
            saved: seen,
        }
    }
}

static SEEN: Mutex<BTreeMap<String, Seen>> = Mutex::new(BTreeMap::new());

fn record_name(workspace: &Path) -> String {
    fs::canonicalize(workspace)
        .as_deref()
        .unwrap_or(workspace)
        .to_string_lossy()
        .into_owned()
}

/// Without a home folder nothing was ever recorded.
fn held_records() -> io::Result<HeldRecords> {
    match os::penta_home() {
        Some(dir) => read_own(&dir, HELD_FILE),
        None => Ok(HeldRecords::new()),
    }
}

/// Why what Penta keeps about held workspaces cannot be read, naming the file. A workspace that
/// stores no signed scope is not refused for it, but nobody would notice if its signed scope was
/// taken out.
#[must_use]
pub fn held_file_problem() -> Option<String> {
    held_records().err().map(|err| err.to_string())
}

fn clock() -> io::Result<i64> {
    now_ms().ok_or_else(|| io::Error::other("the computer's clock cannot be read"))
}

fn count_from(workspace: String, now: i64) {
    SEEN.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(workspace, Seen::from(now, now));
}

/// Record that `workspace` is held to `signed` from now on, for a person who confirmed it. The
/// clock counts from now too. A damaged file is set aside: the other workspaces it named are
/// recorded again when they are opened with their signed scope.
pub fn hold_workspace(workspace: &Path, signed: &SignedEngagementScope) -> io::Result<()> {
    record_held(workspace, signed, Damaged::SetAside)
}

fn record_held(
    workspace: &Path,
    signed: &SignedEngagementScope,
    damaged: Damaged,
) -> io::Result<()> {
    let name = record_name(workspace);
    let now = clock()?;
    change_own(
        &signers_dir()?,
        HELD_FILE,
        damaged,
        |records: &mut HeldRecords| {
            records.insert(
                name.clone(),
                HeldRecord {
                    signature_hex: signed.signature_hex.clone(),
                    since_ms: now,
                    seen_ms: now,
                },
            );
        },
    )?;
    count_from(name, now);
    Ok(())
}

/// Forget that `workspace` is held. Returns whether it was recorded.
pub fn release_workspace(workspace: &Path, damaged: Damaged) -> io::Result<bool> {
    let name = record_name(workspace);
    match held_records() {
        Ok(records) if !records.contains_key(&name) => return Ok(false),
        Err(err) if damaged == Damaged::Refuse => return Err(err),
        _ => {}
    }
    let mut known = false;
    change_own(
        &signers_dir()?,
        HELD_FILE,
        damaged,
        |records: &mut HeldRecords| known = records.remove(&name).is_some(),
    )?;
    Ok(known)
}

/// The person says that the clock is right now, after it ran ahead: times seen before no longer
/// count. Refused for a workspace that is not recorded as held.
pub fn accept_clock(workspace: &Path) -> io::Result<()> {
    let name = record_name(workspace);
    if !held_records()?.contains_key(&name) {
        return Err(io::Error::other(
            "Penta has no record that this workspace is held to a signed scope",
        ));
    }
    let now = clock()?;
    change_own(
        &signers_dir()?,
        HELD_FILE,
        Damaged::Refuse,
        |records: &mut HeldRecords| {
            if let Some(record) = records.get_mut(&name) {
                record.since_ms = now;
                record.seen_ms = now;
            }
        },
    )?;
    count_from(name, now);
    Ok(())
}

// ---- Files of Penta's own folder -----------------------------------------------------------

/// What `file` of Penta's own folder holds; the default when there is none. A file that is not
/// plain, or that other users can write to, is refused.
fn read_own<T: DeserializeOwned + Default>(dir: &Path, file: &str) -> io::Result<T> {
    let path = dir.join(file);
    let refused = |why: String| io::Error::other(format!("{}: {why}", path.display()));
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(T::default()),
        Err(err) => return Err(refused(err.to_string())),
    };
    if !meta.is_file() {
        return Err(refused("it is not a plain file".to_string()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if meta.permissions().mode() & 0o022 != 0 {
            return Err(refused("other users can write to it".to_string()));
        }
    }
    let raw = fs::read(&path).map_err(|err| refused(err.to_string()))?;
    serde_json::from_slice(&raw).map_err(|err| refused(err.to_string()))
}

/// What a change does with a file that cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Damaged {
    Refuse,
    /// Rename it, so that it can still be looked at, and start with an empty one. Only for what
    /// a person confirmed.
    SetAside,
}

/// Change what `file` holds under an exclusive lock and replace it atomically, for its owner
/// only.
fn change_own<T: Serialize + DeserializeOwned + Default>(
    dir: &Path,
    file: &str,
    damaged: Damaged,
    change: impl FnOnce(&mut T),
) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
        builder.mode(0o700);
        options.mode(0o600);
    }
    builder.create(dir)?;
    let lock = options.open(dir.join(format!("{file}.lock")))?;
    lock.lock()?;
    let mut held = match read_own(dir, file) {
        Err(_) if damaged == Damaged::SetAside => {
            let aside = format!("{file}.damaged-{}", now_ms().unwrap_or(0));
            fs::rename(dir.join(file), dir.join(aside))?;
            T::default()
        }
        read => read?,
    };
    change(&mut held);
    let tmp = dir.join(format!("{file}.tmp"));
    let mut out = options.truncate(true).open(&tmp)?;
    out.write_all(&serde_json::to_vec_pretty(&held)?)?;
    out.sync_all()?;
    fs::rename(tmp, dir.join(file))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::scope::{ActionRisk, PolicyDecision};
    use crate::{evaluate_remote_host, evaluate_shell_command_with_policy};

    const HOUR: i64 = 3_600_000;
    const ALLOW: PolicyDecision = PolicyDecision::Allow;

    fn spec(from_hours: i64, until_hours: i64) -> EngagementScopeSpec {
        let now = now_ms().unwrap();
        EngagementScopeSpec {
            engagement_id: "ENG-7".to_string(),
            issuer: "Acme security".to_string(),
            not_before_ms: now + from_hours * HOUR,
            not_after_ms: now + until_hours * HOUR,
            allow_hosts: vec!["app.example".to_string(), "10.0.0.5".to_string()],
            deny_hosts: vec!["db.app.example".to_string()],
            allow_loopback_lab: false,
            passive_only_lock: false,
        }
    }

    /// A workspace held to `spec`, signed by a key that is trusted here.
    fn held(spec: EngagementScopeSpec) -> ScopePolicy {
        let signed = sign_engagement_scope(spec, &SigningKeyPair::generate()).unwrap();
        trust_scope_signer(&signed).unwrap();
        let workspace = tempfile::tempdir().unwrap();
        signed.spec.hosts().with_signed_scope(
            workspace.path(),
            Ok::<_, String>(Some(signed.to_json().unwrap())),
        )
    }

    fn refusal(decision: PolicyDecision) -> String {
        match decision {
            PolicyDecision::Deny { reason } => reason,
            other => panic!("not refused: {other:?}"),
        }
    }

    #[test]
    fn nothing_is_sent_before_the_start_or_after_the_end() {
        let now = held(spec(-1, 1));
        assert_eq!(
            now.evaluate_url("https://app.example/", ActionRisk::Active),
            ALLOW
        );
        assert_eq!(now.evaluate_action_risk(ActionRisk::Active, "scan"), ALLOW);
        for (early_or_late, words) in [
            (held(spec(1, 2)), "starts on"),
            (held(spec(-2, -1)), "ended on"),
        ] {
            for policy in [
                early_or_late.clone(),
                early_or_late.for_operator(),
                early_or_late.opened(),
            ] {
                for risk in [
                    ActionRisk::Passive,
                    ActionRisk::Active,
                    ActionRisk::Intrusive,
                ] {
                    let why = refusal(policy.evaluate_url("https://app.example/", risk));
                    assert!(why.contains(words), "{why}");
                }
                assert!(
                    refusal(policy.evaluate_http_request("app.example", "/", "GET"))
                        .contains(words)
                );
                assert!(
                    refusal(policy.evaluate_action_risk(ActionRisk::Active, "scan"))
                        .contains(words)
                );
                assert!(
                    refusal(evaluate_shell_command_with_policy(
                        "nmap app.example",
                        &policy
                    ))
                    .contains(words)
                );
            }
            for command in [
                "curl https://app.example/",
                "ls && wget -q app.example",
                "timeout 5 dig app.example",
                "git -C repo fetch",
                "sh -c 'nc app.example 80'",
                "echo hi > /dev/tcp/10.0.0.5/80",
                "git remote update",
                "git archive --remote=ssh://app.example/repo HEAD",
            ] {
                let why = refusal(evaluate_shell_command_with_policy(command, &early_or_late));
                assert!(why.contains(words), "{command}: {why}");
            }
            assert!(!early_or_late.lets_programs_online());
            for local in ["git status", "git submodule status", "git remote -v"] {
                assert_eq!(
                    evaluate_shell_command_with_policy(local, &early_or_late),
                    ALLOW,
                    "{local}"
                );
            }
            // Reading what is there already is not sending.
            assert_eq!(
                early_or_late.evaluate_action_risk(ActionRisk::Passive, "report"),
                ALLOW
            );
            assert_eq!(
                evaluate_shell_command_with_policy("ls", &early_or_late),
                ALLOW
            );
            // A lab address is let through outside the scope, not for a host the scope names.
            assert!(
                evaluate_remote_host(&early_or_late, "10.0.0.5", 22, "root", None, true).is_err()
            );
            // A host the scope leaves out says so, not that the dates are over.
            assert!(
                refusal(early_or_late.evaluate_host("other.example", ActionRisk::Passive))
                    .contains("outside")
            );
        }
    }

    #[test]
    fn a_changed_forged_or_untrusted_signed_scope_lets_nothing_through() {
        let key = SigningKeyPair::generate();
        let signed = sign_engagement_scope(spec(-1, 1), &key).unwrap();
        let mut later = signed.clone();
        later.spec.not_after_ms += 1000 * HOUR;
        let mut wider = signed.clone();
        wider.spec.allow_hosts.push("bank.example".to_string());
        // Somebody else's key under the same words, and that key's name over the old signature.
        let other = SigningKeyPair::generate();
        let mut swapped = signed.clone();
        swapped.public_key = other.public_key_hex();
        trust_scope_signer(&signed).unwrap();
        trust_scope_signer(&swapped).unwrap();
        let workspace = tempfile::tempdir().unwrap();
        for changed in [later, wider, swapped] {
            let raw = changed.to_json().unwrap();
            assert!(matches!(
                SignedEngagementScope::parse(&raw),
                Err(SignedScopeError::Signature(_))
            ));
            let policy = changed
                .spec
                .hosts()
                .with_signed_scope(workspace.path(), Ok::<_, String>(Some(raw)));
            refusal(policy.evaluate_host("app.example", ActionRisk::Passive));
        }

        let raw = signed.to_json().unwrap();
        let policy = |raw: Result<Option<String>, String>| {
            let hosts = signed.spec.hosts();
            hosts.with_signed_scope(workspace.path(), raw)
        };
        let running = policy(Ok(Some(raw.clone())));
        assert_eq!(
            running.evaluate_host("app.example", ActionRisk::Passive),
            ALLOW
        );
        assert!(forget_scope_signer(&signed.public_key).unwrap());
        assert!(
            refusal(running.evaluate_host("app.example", ActionRisk::Passive))
                .contains("do not trust"),
            "what runs already learns that the key was forgotten"
        );
        assert!(
            refusal(policy(Ok(Some(raw))).evaluate_host("app.example", ActionRisk::Passive))
                .contains("do not trust")
        );
        refusal(
            policy(Ok(Some("{}".to_string()))).evaluate_host("app.example", ActionRisk::Passive),
        );
        refusal(
            policy(Err("disk error".to_string())).evaluate_host("app.example", ActionRisk::Passive),
        );
    }

    #[test]
    fn a_held_workspace_without_its_signed_scope_or_with_the_clock_set_back_sends_nothing() {
        let key = SigningKeyPair::generate();
        let signed = sign_engagement_scope(spec(-1, 1), &key).unwrap();
        let older = sign_engagement_scope(spec(-1, 2), &key).unwrap();
        trust_scope_signer(&signed).unwrap();
        let workspace = tempfile::tempdir().unwrap();
        hold_workspace(workspace.path(), &signed).unwrap();
        let stored = |row: Option<&SignedEngagementScope>| {
            signed
                .spec
                .hosts()
                .with_signed_scope(
                    workspace.path(),
                    Ok::<_, String>(row.map(|s| s.to_json().unwrap())),
                )
                .evaluate_host("app.example", ActionRisk::Passive)
        };
        assert_eq!(stored(Some(&signed)), ALLOW);
        assert!(refusal(stored(None)).contains("missing"));
        assert!(refusal(stored(Some(&older))).contains("not the one"));

        // An hour that was seen already, as after the clock was set back by one.
        let name = record_name(workspace.path());
        let ran_ahead = || {
            let later = now_ms().unwrap() + HOUR;
            SEEN.lock().unwrap().get_mut(&name).unwrap().latest = later;
        };
        ran_ahead();
        assert!(refusal(stored(Some(&signed))).contains("clock"));
        accept_clock(workspace.path()).unwrap();
        assert_eq!(stored(Some(&signed)), ALLOW, "the person said it is right");

        // The same word given in another process, which this one only sees in the file.
        ran_ahead();
        let dir = signers_dir().unwrap();
        change_own(
            &dir,
            HELD_FILE,
            Damaged::Refuse,
            |records: &mut HeldRecords| records.get_mut(&name).unwrap().since_ms += 1,
        )
        .unwrap();
        assert_eq!(stored(Some(&signed)), ALLOW);

        assert!(release_workspace(workspace.path(), Damaged::Refuse).unwrap());
        assert_eq!(stored(None), ALLOW);
        assert!(accept_clock(workspace.path()).is_err(), "nothing is held");
    }

    #[test]
    fn a_damaged_list_of_held_workspaces_is_set_aside_once_a_person_confirms() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(HELD_FILE);
        fs::write(&file, "{").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let hold = |damaged| {
            change_own(
                dir.path(),
                HELD_FILE,
                damaged,
                |records: &mut HeldRecords| {
                    let (signature_hex, since_ms, seen_ms) = (String::new(), 1, 1);
                    records.insert(
                        "w".to_string(),
                        HeldRecord {
                            signature_hex,
                            since_ms,
                            seen_ms,
                        },
                    );
                },
            )
        };
        let refused = hold(Damaged::Refuse).unwrap_err().to_string();
        assert!(refused.contains(HELD_FILE), "{refused}");
        assert_eq!(fs::read_to_string(&file).unwrap(), "{");

        hold(Damaged::SetAside).unwrap();
        let records: HeldRecords = read_own(dir.path(), HELD_FILE).unwrap();
        assert!(records.contains_key("w"));
        let kept = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|entry| fs::read_to_string(entry.unwrap().path()).ok())
            .any(|text| text == "{");
        assert!(kept, "the damaged file can still be looked at");
    }

    #[test]
    fn running_work_stops_when_nothing_may_be_sent_and_for_another_signed_scope_but_not_for_the_first()
     {
        let free = ScopePolicy::new(vec!["app.example".to_string()], Vec::new(), false);
        let (now, other, over) = (held(spec(-1, 1)), held(spec(-1, 2)), held(spec(-2, -1)));
        let mut watch = SignedWatch::new(&free);
        assert_eq!(watch.look(&now), None, "the first one");
        assert_eq!(watch.look(&now), None);
        assert_eq!(watch.look(&other), Some(SignedStop::Replaced));
        assert!(matches!(
            watch.look(&over),
            Some(SignedStop::Refused(SignedRefusal::Ended { .. }))
        ));
        assert_eq!(watch.look(&over), None, "said once");
        assert_eq!(watch.look(&free), None, "removing it stops nothing");
        assert!(matches!(
            watch.look(&held(spec(1, 2))),
            Some(SignedStop::Refused(SignedRefusal::NotStarted { .. }))
        ));
    }

    #[test]
    fn a_change_by_hand_drops_the_signed_status_and_keeps_the_dates() {
        let over = held(spec(-2, -1));
        assert!(over.is_as_signed());
        let same = over.with_hosts(
            vec!["10.0.0.5".to_string(), " App.Example ".to_string()],
            vec!["db.app.example".to_string()],
            false,
        );
        assert!(same.is_as_signed(), "order and case are not a change");
        let allowed = || vec!["app.example".to_string(), "10.0.0.5".to_string()];
        let denies = |hosts: &[&str]| {
            let hosts = hosts.iter().map(ToString::to_string).collect();
            over.with_hosts(allowed(), hosts, false)
        };
        assert!(denies(&["db.app.example", "pay.app.example"]).is_as_signed());
        assert!(!denies(&["pay.app.example"]).is_as_signed());
        let changed = over.with_hosts(vec!["app.example".to_string()], Vec::new(), false);
        assert!(!changed.is_as_signed());
        assert!(
            refusal(changed.evaluate_host("app.example", ActionRisk::Passive)).contains("ended on")
        );
    }

    #[test]
    fn a_signed_passive_only_lock_holds_until_the_signed_scope_is_removed() {
        let policy = held(EngagementScopeSpec {
            passive_only_lock: true,
            ..spec(-1, 1)
        })
        .with_passive_only_lock(false);
        refusal(policy.evaluate_host("app.example", ActionRisk::Active));
    }

    #[test]
    fn what_cannot_be_enforced_is_not_signed() {
        let key = SigningKeyPair::generate();
        let refused = |change: fn(&mut EngagementScopeSpec)| {
            let mut spec = spec(-1, 1);
            change(&mut spec);
            assert!(matches!(
                sign_engagement_scope(spec, &key),
                Err(SignedScopeError::Invalid(_))
            ));
        };
        refused(|s| s.allow_hosts.clear());
        refused(|s| s.allow_hosts.push("a.example, b.example".to_string()));
        refused(|s| s.allow_hosts.push("https://a.example/".to_string()));
        refused(|s| s.deny_hosts.push("a.example:https".to_string()));
        refused(|s| s.not_after_ms = s.not_before_ms);
        refused(|s| s.not_after_ms = i64::MAX);
        refused(|s| s.issuer = "Acme\u{202e}".to_string());
        assert_eq!(
            parse_scope_time("2027-01-05T16:00:00+07:00")
                .map(scope_time_text)
                .unwrap(),
            "2027-01-05 09:00 UTC"
        );
        assert!(parse_scope_time("2027-01-05").is_err());
    }
}
