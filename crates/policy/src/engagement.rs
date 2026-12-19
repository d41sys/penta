//! The engagement record: who authorized testing of what, under which rules, until when.
//!
//! One validated record per workspace. Scope is derived from it ([`Engagement::to_scope_policy`]),
//! never edited next to it. Evaluation is deny-first and fail-closed: a missing, unfinished,
//! not-yet-active or expired record means no agent job starts.

use std::fmt;
use std::net::{IpAddr, Ipv6Addr};

use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

use crate::effect::EffectRules;
use crate::pace::PaceConfig;
use crate::public_suffix::is_public_suffix;
use crate::scope::{ScopePolicy, cidr_contains, parse_cidr};
use crate::signing::{
    EngagementScopeSpec, SignatureError, SignedEngagementScope, sign_engagement_scope,
    verify_engagement_scope_strict,
};

/// Marker for a record whose authorizer the operator has not filled in yet (a migrated scope).
pub const UNSET_AUTHORIZER: &str = "unset";

/// Cloud metadata endpoints no engagement reaches unless the record says otherwise.
pub const DEFAULT_FORBIDDEN: &[&str] = &[
    "169.254.169.254",
    "fd00:ec2::254",
    "100.100.100.200",
    "metadata.google.internal",
];

const MS_PER_MINUTE: i64 = 60_000;
const MS_PER_DAY: i64 = 86_400_000;
const MINUTES_PER_DAY: u16 = 1440;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EngagementError {
    #[error("no usable engagement record: add one with a named authorizer")]
    Missing,
    #[error("engagement expired at {not_after_ms} (now {now_ms})")]
    Expired { not_after_ms: i64, now_ms: i64 },
    #[error("engagement starts at {not_before_ms} (now {now_ms})")]
    NotYetActive { not_before_ms: i64, now_ms: i64 },
    #[error("outside the allowed hours of the engagement")]
    OutsideHours,
    #[error("inside a blackout window of the engagement")]
    InBlackout,
    #[error("target '{0}' is a bare wildcard; name the hosts, or use '*.domain.tld'")]
    WildcardTarget(String),
    #[error("target is empty")]
    EmptyTarget,
    #[error("the engagement has no targets")]
    EmptyTargets,
    #[error("target '{0}' is not a host, an address range or a 'repo:' name")]
    InvalidTarget(String),
    #[error("invalid time window: {0}")]
    BadWindow(&'static str),
    #[error("range '{0}' is broader than the engagement's minimum prefix")]
    TooBroadCidr(String),
    #[error("engagement field '{0}' is empty")]
    MissingField(&'static str),
    #[error("invalid rule: {0}")]
    BadRule(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Authorizer {
    pub name: String,
    #[serde(default)]
    pub organization: String,
    #[serde(default)]
    pub contact: String,
    #[serde(default)]
    pub reference: Option<String>,
}

impl Authorizer {
    /// The placeholder a migrated record carries until the operator names a real authorizer.
    #[must_use]
    pub fn unset() -> Self {
        Self {
            name: UNSET_AUTHORIZER.to_string(),
            organization: String::new(),
            contact: String::new(),
            reference: None,
        }
    }

    #[must_use]
    pub fn is_set(&self) -> bool {
        let name = self.name.trim();
        !name.is_empty() && !name.eq_ignore_ascii_case(UNSET_AUTHORIZER)
    }
}

/// What an engagement covers. A bare wildcard cannot be built: [`Target::parse`] refuses it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// A host name, optionally `*.`-prefixed for subdomains, an IP address, with an optional port.
    Host(String),
    /// An address range, `address/prefix`.
    Cidr(String),
    /// A source repository, `repo:owner/name`.
    Repo(String),
}

fn valid_host_labels(host: &str) -> bool {
    host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

impl Target {
    /// The one constructor. `*.example.com` (at least two labels after the `*.`) is the only
    /// wildcard form; `*`, `*.*`, `*x`, `*.com` and a wildcard under any public suffix
    /// (`*.co.uk`, `*.github.io`) are refused.
    pub fn parse(raw: &str) -> Result<Self, EngagementError> {
        let t = raw.trim().to_ascii_lowercase();
        if t.is_empty() {
            return Err(EngagementError::EmptyTarget);
        }
        if t.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(EngagementError::InvalidTarget(raw.to_string()));
        }
        if let Some(repo) = t.strip_prefix("repo:") {
            let ok = repo.split_once('/').is_some_and(|(owner, name)| {
                !owner.is_empty() && !name.is_empty() && !repo.contains('*')
            });
            return if ok {
                Ok(Self::Repo(t))
            } else if repo.contains('*') {
                Err(EngagementError::WildcardTarget(raw.to_string()))
            } else {
                Err(EngagementError::InvalidTarget(raw.to_string()))
            };
        }
        if t.contains('/') {
            if t.contains('*') {
                return Err(EngagementError::WildcardTarget(raw.to_string()));
            }
            return parse_cidr(&t)
                .map(|_| Self::Cidr(t))
                .ok_or_else(|| EngagementError::InvalidTarget(raw.to_string()));
        }
        if t.contains('*') {
            let ok = t.strip_prefix("*.").is_some_and(|rest| {
                !rest.contains('*')
                    && rest.contains('.')
                    && !rest.contains(':')
                    && !is_public_suffix(rest)
            }) && Self::host_ok(&t[2..]);
            return if ok {
                Ok(Self::Host(t))
            } else {
                Err(EngagementError::WildcardTarget(raw.to_string()))
            };
        }
        if Self::host_ok(&t) {
            Ok(Self::Host(t))
        } else {
            Err(EngagementError::InvalidTarget(raw.to_string()))
        }
    }

    /// `host`, `host:port`, an IPv4 address or a bare IPv6 address.
    fn host_ok(candidate: &str) -> bool {
        if candidate.parse::<IpAddr>().is_ok() {
            return true;
        }
        let (host, port) = match candidate.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (candidate, None),
        };
        port.is_none_or(|p| p.parse::<u16>().is_ok_and(|p| p != 0)) && valid_host_labels(host)
    }

    fn as_str(&self) -> &str {
        match self {
            Self::Host(s) | Self::Cidr(s) | Self::Repo(s) => s,
        }
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for Target {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Target {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(d)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Whether `range` (IPv6) overlaps `::ffff:0:0/96`, the IPv4-mapped block.
fn overlaps_ipv4_mapped(range: (IpAddr, u8)) -> bool {
    let mapped = (
        IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0)),
        96_u8,
    );
    cidr_contains(range, mapped.0) || cidr_contains(mapped, range.0)
}

/// A weekly window in UTC: the listed weekdays (0 = Monday) from `start_minute` up to, not
/// including, `end_minute`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HoursWindow {
    pub days: Vec<u8>,
    pub start_minute: u16,
    pub end_minute: u16,
}

/// A span of wall-clock time, `from_ms` inclusive to `to_ms` exclusive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeWindow {
    pub from_ms: i64,
    pub to_ms: i64,
}

/// The widest ranges any engagement may name: a `/16` of IPv4 and a `/48` of IPv6. A record's
/// own floor can only raise these, never lower them.
pub const MIN_CIDR_PREFIX_V4: u8 = 16;
pub const MIN_CIDR_PREFIX_V6: u8 = 48;

const fn default_min_prefix_v4() -> u8 {
    MIN_CIDR_PREFIX_V4
}

const fn default_min_prefix_v6() -> u8 {
    MIN_CIDR_PREFIX_V6
}

fn default_forbidden() -> Vec<String> {
    DEFAULT_FORBIDDEN.iter().map(|s| (*s).to_string()).collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rules {
    #[serde(default)]
    pub effects: EffectRules,
    /// Allowed hours; empty means any time.
    #[serde(default)]
    pub hours: Vec<HoursWindow>,
    #[serde(default)]
    pub blackout: Vec<TimeWindow>,
    #[serde(default)]
    pub max_rps: Option<u32>,
    /// The passive-only lock: only `read` calls run.
    #[serde(default)]
    pub passive_only: bool,
    /// Hosts and addresses the engagement never reaches.
    #[serde(default = "default_forbidden")]
    pub forbidden: Vec<String>,
    #[serde(default = "default_min_prefix_v4")]
    pub min_cidr_prefix_v4: u8,
    #[serde(default = "default_min_prefix_v6")]
    pub min_cidr_prefix_v6: u8,
    /// Lab targets on loopback may be dialed.
    #[serde(default)]
    pub allow_loopback_lab: bool,
}

impl Default for Rules {
    fn default() -> Self {
        Self {
            effects: EffectRules::default(),
            hours: Vec::new(),
            blackout: Vec::new(),
            max_rps: None,
            passive_only: false,
            forbidden: default_forbidden(),
            min_cidr_prefix_v4: default_min_prefix_v4(),
            min_cidr_prefix_v6: default_min_prefix_v6(),
            allow_loopback_lab: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Engagement {
    pub id: String,
    pub authorizer: Authorizer,
    pub targets: Vec<Target>,
    #[serde(default)]
    pub rules: Rules,
    pub not_before_ms: i64,
    pub not_after_ms: i64,
    #[serde(default)]
    pub signature: Option<SignedEngagementScope>,
}

impl Engagement {
    /// The `owner/name` of each source repository the engagement covers.
    pub fn source_repos(&self) -> impl Iterator<Item = &str> {
        self.targets.iter().filter_map(|t| match t {
            Target::Repo(name) => Some(name.strip_prefix("repo:").unwrap_or(name)),
            Target::Host(_) | Target::Cidr(_) => None,
        })
    }

    /// A record with the default rules, no signature and the window `not_before_ms` to
    /// `not_after_ms` (Unix ms).
    #[must_use]
    pub fn new(
        id: impl Into<String>,
        authorizer: Authorizer,
        targets: Vec<Target>,
        not_before_ms: i64,
        not_after_ms: i64,
    ) -> Self {
        Self {
            id: id.into(),
            authorizer,
            targets,
            rules: Rules::default(),
            not_before_ms,
            not_after_ms,
            signature: None,
        }
    }

    /// A record wrapping an existing scope, for migrating a workspace: the authorizer is
    /// [`Authorizer::unset`] and the window is the single instant `now_ms`, so no agent job
    /// runs until the operator names an authorizer and an expiry.
    pub fn draft_from_scope(
        allow: &[String],
        deny: &[String],
        allow_loopback_lab: bool,
        passive_only: bool,
        now_ms: i64,
    ) -> Result<Self, EngagementError> {
        let mut rules = Rules {
            passive_only,
            allow_loopback_lab,
            ..Rules::default()
        };
        rules.forbidden.extend(deny.iter().cloned());
        Ok(Self {
            id: format!("migrated-{now_ms}"),
            authorizer: Authorizer::unset(),
            targets: allow
                .iter()
                .map(|t| Target::parse(t))
                .collect::<Result<_, _>>()?,
            rules,
            not_before_ms: now_ms,
            not_after_ms: now_ms,
            signature: None,
        })
    }

    /// Save-time validation. Does not look at the clock.
    pub fn validate(&self) -> Result<(), EngagementError> {
        if self.id.trim().is_empty() {
            return Err(EngagementError::MissingField("id"));
        }
        if self.authorizer.name.trim().is_empty() {
            return Err(EngagementError::MissingField("authorizer.name"));
        }
        if self.targets.is_empty() {
            return Err(EngagementError::EmptyTargets);
        }
        for target in &self.targets {
            // A `Target` built by hand skips `parse`; check it again.
            let reparsed = Target::parse(target.as_str())?;
            if &reparsed != target {
                return Err(EngagementError::InvalidTarget(target.to_string()));
            }
            if let Target::Cidr(cidr) = target {
                let (addr, prefix) =
                    parse_cidr(cidr).ok_or_else(|| EngagementError::InvalidTarget(cidr.clone()))?;
                let min = if addr.is_ipv4() {
                    self.rules.min_cidr_prefix_v4.max(MIN_CIDR_PREFIX_V4)
                } else {
                    self.rules.min_cidr_prefix_v6.max(MIN_CIDR_PREFIX_V6)
                };
                if prefix < min {
                    return Err(EngagementError::TooBroadCidr(cidr.clone()));
                }
                // An IPv4 range written as IPv6 would slip past the IPv4 floor.
                if let IpAddr::V6(_) = addr
                    && overlaps_ipv4_mapped((addr, prefix))
                {
                    return Err(EngagementError::InvalidTarget(cidr.clone()));
                }
            }
        }
        if self.not_after_ms <= 0 {
            return Err(EngagementError::BadWindow("expiry is missing"));
        }
        if self.not_after_ms < self.not_before_ms {
            return Err(EngagementError::BadWindow("expiry is before the start"));
        }
        for w in &self.rules.hours {
            if w.days.is_empty()
                || w.days.iter().any(|d| *d > 6)
                || w.start_minute >= w.end_minute
                || w.end_minute > MINUTES_PER_DAY
            {
                return Err(EngagementError::BadWindow("invalid weekly hours"));
            }
        }
        if self.rules.blackout.iter().any(|w| w.from_ms >= w.to_ms) {
            return Err(EngagementError::BadWindow("blackout ends before it starts"));
        }
        if self.rules.max_rps == Some(0) {
            return Err(EngagementError::BadRule("max_rps must be at least 1"));
        }
        if self.rules.forbidden.iter().any(|f| f.trim().is_empty()) {
            return Err(EngagementError::BadRule("a forbidden entry is empty"));
        }
        Ok(())
    }

    /// Whether agent jobs may run at `now_ms`. The window is inclusive at both ends; a record
    /// without a named authorizer counts as missing.
    pub fn check_active(&self, now_ms: i64) -> Result<(), EngagementError> {
        self.validate()?;
        if !self.authorizer.is_set() {
            return Err(EngagementError::Missing);
        }
        if now_ms < self.not_before_ms {
            return Err(EngagementError::NotYetActive {
                not_before_ms: self.not_before_ms,
                now_ms,
            });
        }
        if now_ms > self.not_after_ms {
            return Err(EngagementError::Expired {
                not_after_ms: self.not_after_ms,
                now_ms,
            });
        }
        if self
            .rules
            .blackout
            .iter()
            .any(|w| w.from_ms <= now_ms && now_ms < w.to_ms)
        {
            return Err(EngagementError::InBlackout);
        }
        if !self.rules.hours.is_empty() {
            let minutes = now_ms.div_euclid(MS_PER_MINUTE);
            let day = now_ms.div_euclid(MS_PER_DAY);
            // 1970-01-01 was a Thursday; 0 = Monday.
            let weekday = u8::try_from((day + 3).rem_euclid(7)).unwrap_or(0);
            let minute_of_day =
                u16::try_from(minutes.rem_euclid(i64::from(MINUTES_PER_DAY))).unwrap_or(0);
            let inside = self.rules.hours.iter().any(|w| {
                w.days.contains(&weekday)
                    && w.start_minute <= minute_of_day
                    && minute_of_day < w.end_minute
            });
            if !inside {
                return Err(EngagementError::OutsideHours);
            }
        }
        Ok(())
    }

    /// The scope this record grants. Repositories are not hosts and add nothing to it.
    #[must_use]
    pub fn to_scope_policy(&self) -> ScopePolicy {
        ScopePolicy::new(
            self.allow_hosts(),
            self.rules.forbidden.clone(),
            self.rules.allow_loopback_lab,
        )
        .with_passive_only_lock(self.rules.passive_only)
        .with_expiry(self.not_after_ms)
    }

    fn allow_hosts(&self) -> Vec<String> {
        self.targets
            .iter()
            .filter(|t| !matches!(t, Target::Repo(_)))
            .map(ToString::to_string)
            .collect()
    }

    #[must_use]
    pub fn pace_config(&self) -> PaceConfig {
        self.rules.max_rps.map_or_else(PaceConfig::default, |rps| {
            let rps = f64::from(rps);
            PaceConfig {
                requests_per_second: rps,
                burst: rps.max(1.0),
            }
        })
    }

    fn scope_spec(&self) -> EngagementScopeSpec {
        EngagementScopeSpec {
            engagement_id: self.id.clone(),
            issuer: self.authorizer.name.clone(),
            not_before_ms: self.not_before_ms,
            not_after_ms: self.not_after_ms,
            allow_hosts: self.targets.iter().map(ToString::to_string).collect(),
            deny_hosts: self.rules.forbidden.clone(),
            allow_loopback_lab: self.rules.allow_loopback_lab,
            passive_only_lock: self.rules.passive_only,
            // Every rule is covered, so editing one breaks the signature.
            rules: serde_json::to_string(&self.rules).unwrap_or_default(),
        }
    }

    /// Sign the record's scope (id, authorizer, window, targets, forbidden hosts, lab and
    /// passive flags). Changing any of these afterwards breaks [`Self::verify_signature`].
    pub fn sign(&mut self, key_id: &str, key: &SigningKey) -> Result<(), SignatureError> {
        self.signature = Some(sign_engagement_scope(self.scope_spec(), key_id, key)?);
        Ok(())
    }

    /// The signature is valid, current at `now_ms`, and covers exactly what the record says now.
    pub fn verify_signature(&self, key: &VerifyingKey, now_ms: i64) -> Result<(), SignatureError> {
        let signed = self
            .signature
            .as_ref()
            .ok_or(SignatureError::VerificationFailed)?;
        verify_engagement_scope_strict(signed, key, now_ms)?;
        if signed.spec != self.scope_spec() {
            return Err(SignatureError::VerificationFailed);
        }
        Ok(())
    }

    /// Whether the record carries a signature that one of `trusted` verifies and that covers
    /// the record as it is now. The window is not held against it: a report of a finished
    /// engagement still shows that its scope was signed.
    #[must_use]
    pub fn signature_verified(&self, trusted: &[VerifyingKey]) -> bool {
        let at = self.not_before_ms;
        trusted
            .iter()
            .any(|key| self.verify_signature(key, at).is_ok())
    }

    /// The record without secrets, for exported reports. `signed` is true only when the
    /// signature verifies against a key in `trusted` and covers the record as it is now.
    #[must_use]
    pub fn report_summary(&self, trusted: &[VerifyingKey]) -> Value {
        json!({
            "id": self.id,
            "authorizer": {
                "name": self.authorizer.name,
                "organization": self.authorizer.organization,
                "contact": self.authorizer.contact,
                "reference": self.authorizer.reference,
            },
            "targets": self.targets.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "window": { "not_before_ms": self.not_before_ms, "not_after_ms": self.not_after_ms },
            "rules": {
                "effects": self.rules.effects,
                "hours": self.rules.hours,
                "blackout": self.rules.blackout,
                "max_rps": self.rules.max_rps,
                "passive_only": self.rules.passive_only,
                "forbidden": self.rules.forbidden,
            },
            "signed": self.signature_verified(trusted),
            "signature_present": self.signature.is_some(),
            "signature_key_id": self.signature.as_ref().map(|s| s.key_id.clone()),
        })
    }
}

/// The signing keys this machine trusts for engagement records: one Ed25519 public key in hex
/// per line of `~/.penta/trusted-engagement-keys` (`#` starts a comment). Missing or unreadable
/// means no key is trusted, so nothing reports as signed.
#[must_use]
pub fn trusted_engagement_keys() -> Vec<VerifyingKey> {
    let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) else {
        return Vec::new();
    };
    let path = std::path::Path::new(&home)
        .join(".penta")
        .join("trusted-engagement-keys");
    std::fs::read_to_string(path)
        .map(|raw| parse_trusted_keys(&raw))
        .unwrap_or_default()
}

/// The keys in `raw`, one hex public key per line; lines that are not keys are skipped.
#[must_use]
pub fn parse_trusted_keys(raw: &str) -> Vec<VerifyingKey> {
    raw.lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|l| !l.is_empty())
        .filter_map(|l| {
            let bytes: [u8; 32] = hex::decode(l).ok()?.try_into().ok()?;
            VerifyingKey::from_bytes(&bytes).ok()
        })
        .collect()
}

/// The gate every agent job passes at start (and per tool call): the record exists, names an
/// authorizer, and is active at `now_ms`.
pub fn require_active_engagement(
    engagement: Option<&Engagement>,
    now_ms: i64,
) -> Result<&Engagement, EngagementError> {
    let record = engagement.ok_or(EngagementError::Missing)?;
    record.check_active(now_ms)?;
    Ok(record)
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::scope::{ActionRisk, PolicyDecision};
    use crate::signing::SigningKeyPair;

    const T0: i64 = 1_700_000_000_000;

    fn record() -> Engagement {
        Engagement {
            id: "ENG-1".into(),
            authorizer: Authorizer {
                name: "Ada Lovelace".into(),
                organization: "Acme".into(),
                contact: "ada@acme.example".into(),
                reference: Some("SOW-7".into()),
            },
            targets: vec![
                Target::parse("app.acme.example").expect("host"),
                Target::parse("10.1.2.0/24").expect("cidr"),
            ],
            rules: Rules::default(),
            not_before_ms: T0,
            not_after_ms: T0 + MS_PER_DAY,
            signature: None,
        }
    }

    #[test]
    fn source_repos_lists_only_the_repo_targets() {
        let mut e = record();
        assert_eq!(e.source_repos().count(), 0);
        e.targets
            .push(Target::parse("repo:acme/app").expect("repo"));
        assert_eq!(e.source_repos().collect::<Vec<_>>(), ["acme/app"]);
    }

    #[test]
    fn bare_wildcards_and_junk_targets_are_rejected() {
        for bad in [
            "*",
            "*.*",
            "**.x",
            "*x",
            "*.com",
            "a*.example.com",
            "",
            "  ",
            "repo:*/x",
            "10.0.0.0/*",
        ] {
            assert!(Target::parse(bad).is_err(), "{bad:?} must be rejected");
        }
        assert!(matches!(
            Target::parse("*"),
            Err(EngagementError::WildcardTarget(_))
        ));
        assert!(matches!(
            Target::parse(" "),
            Err(EngagementError::EmptyTarget)
        ));
        for good in [
            "*.acme.example",
            "App.Acme.Example:8443",
            "10.0.0.5",
            "fd00::1",
            "10.1.0.0/16",
            "repo:acme/shop",
        ] {
            assert!(Target::parse(good).is_ok(), "{good:?} must be accepted");
        }
    }

    #[test]
    fn a_wildcard_cannot_arrive_through_a_saved_file() {
        let yaml = serde_json::json!({
            "id": "e", "authorizer": {"name": "a"}, "targets": ["*"],
            "not_before_ms": 1, "not_after_ms": 2
        });
        assert!(serde_json::from_value::<Engagement>(yaml).is_err());
    }

    #[test]
    fn validate_rejects_empty_targets_bad_windows_and_broad_ranges() {
        let mut e = record();
        assert!(e.validate().is_ok());
        e.targets.clear();
        assert_eq!(e.validate(), Err(EngagementError::EmptyTargets));

        let mut e = record();
        e.not_after_ms = e.not_before_ms - 1;
        assert!(matches!(e.validate(), Err(EngagementError::BadWindow(_))));
        e.not_after_ms = 0;
        assert!(matches!(e.validate(), Err(EngagementError::BadWindow(_))));

        let mut e = record();
        e.targets = vec![Target::parse("10.0.0.0/8").expect("cidr")];
        assert!(matches!(
            e.validate(),
            Err(EngagementError::TooBroadCidr(_))
        ));
        // A record cannot lower the floor.
        e.rules.min_cidr_prefix_v4 = 8;
        assert!(matches!(
            e.validate(),
            Err(EngagementError::TooBroadCidr(_))
        ));

        let mut e = record();
        e.targets = vec![Target::Host("*".into())];
        assert!(matches!(
            e.validate(),
            Err(EngagementError::WildcardTarget(_))
        ));
    }

    #[test]
    fn missing_expired_early_and_unset_records_start_no_job() {
        assert_eq!(
            require_active_engagement(None, T0).err(),
            Some(EngagementError::Missing)
        );
        let e = record();
        assert!(require_active_engagement(Some(&e), T0).is_ok());
        assert!(require_active_engagement(Some(&e), e.not_after_ms).is_ok());
        assert!(matches!(
            require_active_engagement(Some(&e), e.not_after_ms + 1),
            Err(EngagementError::Expired { .. })
        ));
        assert!(matches!(
            require_active_engagement(Some(&e), T0 - 1),
            Err(EngagementError::NotYetActive { .. })
        ));
        let mut unset = record();
        unset.authorizer = Authorizer::unset();
        assert_eq!(unset.check_active(T0), Err(EngagementError::Missing));
    }

    #[test]
    fn hours_and_blackout_are_enforced() {
        // T0 = 2023-11-14 22:13:20 UTC, a Tuesday (weekday 1).
        let mut e = record();
        e.rules.hours = vec![HoursWindow {
            days: vec![0, 1],
            start_minute: 9 * 60,
            end_minute: 17 * 60,
        }];
        assert_eq!(e.check_active(T0), Err(EngagementError::OutsideHours));
        e.rules.hours = vec![HoursWindow {
            days: vec![1],
            start_minute: 22 * 60,
            end_minute: 23 * 60,
        }];
        assert!(e.check_active(T0).is_ok());
        e.rules.hours = vec![HoursWindow {
            days: vec![2],
            start_minute: 0,
            end_minute: 1440,
        }];
        assert_eq!(e.check_active(T0), Err(EngagementError::OutsideHours));

        let mut e = record();
        e.rules.blackout = vec![TimeWindow {
            from_ms: T0 + 10,
            to_ms: T0 + 20,
        }];
        assert!(e.check_active(T0 + 9).is_ok());
        assert_eq!(e.check_active(T0 + 10), Err(EngagementError::InBlackout));
        assert!(e.check_active(T0 + 20).is_ok());
    }

    #[test]
    fn scope_is_derived_from_the_record() {
        let mut e = record();
        e.rules.forbidden.push("admin.acme.example".into());
        let scope = e.to_scope_policy();
        assert_eq!(
            scope.evaluate_host("app.acme.example", ActionRisk::Active),
            PolicyDecision::Allow
        );
        assert_eq!(
            scope.evaluate_host("10.1.2.77:8080", ActionRisk::Active),
            PolicyDecision::Allow
        );
        for denied in [
            "other.example",
            "10.1.3.1",
            "admin.acme.example",
            "169.254.169.254",
        ] {
            assert!(
                matches!(
                    scope.evaluate_host(denied, ActionRisk::Passive),
                    PolicyDecision::Deny { .. }
                ),
                "{denied}"
            );
        }
        assert!(!scope.passive_only_lock());
        assert_eq!(scope.expires_at_ms(), Some(e.not_after_ms));
        e.rules.passive_only = true;
        let locked = e.to_scope_policy();
        assert!(locked.passive_only_lock());
        assert!(matches!(
            locked.evaluate_host("app.acme.example", ActionRisk::Active),
            PolicyDecision::Deny { .. }
        ));
    }

    #[test]
    fn rate_limit_feeds_the_pacer() {
        let mut e = record();
        assert_eq!(e.pace_config(), PaceConfig::default());
        e.rules.max_rps = Some(5);
        assert!((e.pace_config().requests_per_second - 5.0).abs() < f64::EPSILON);
    }

    #[test]
    fn signed_record_detects_tampered_targets() {
        let kp = SigningKeyPair::generate();
        let mut e = record();
        e.sign("key-1", kp.signing_key()).expect("sign");
        assert!(e.verify_signature(&kp.verifying_key(), T0 + 1).is_ok());
        // Signed on the report only for a trusted key; a stranger's key or none says unsigned.
        assert!(
            e.report_summary(&[kp.verifying_key()])["signed"]
                .as_bool()
                .unwrap_or(false)
        );
        let stranger = SigningKeyPair::generate();
        assert_eq!(
            e.report_summary(&[stranger.verifying_key()])["signed"],
            false
        );
        assert_eq!(e.report_summary(&[])["signed"], false);
        assert_eq!(e.report_summary(&[])["signature_present"], true);

        let mut tampered = e.clone();
        tampered
            .targets
            .push(Target::parse("evil.example").expect("host"));
        assert!(
            tampered
                .verify_signature(&kp.verifying_key(), T0 + 1)
                .is_err()
        );
        let mut moved = e.clone();
        moved.rules.passive_only = true;
        assert!(moved.verify_signature(&kp.verifying_key(), T0 + 1).is_err());
        // Every rule is covered, not only the scope-shaped ones.
        for edit in [
            |e: &mut Engagement| e.rules.max_rps = Some(1000),
            |e: &mut Engagement| {
                e.rules.effects = e.rules.effects.clone().with(
                    crate::effect::EffectClass::Destructive,
                    crate::effect::EffectAction::Allow,
                );
            },
            |e: &mut Engagement| e.rules.min_cidr_prefix_v4 = 0,
            |e: &mut Engagement| e.rules.blackout.clear(),
        ] {
            let mut edited = e.clone();
            edit(&mut edited);
            if edited == e {
                continue;
            }
            assert!(!edited.signature_verified(&[kp.verifying_key()]));
        }
        assert!(record().verify_signature(&kp.verifying_key(), T0).is_err());
    }

    #[test]
    fn report_summary_lists_authorizer_targets_and_window() {
        let s = record().report_summary(&[]);
        assert_eq!(s["authorizer"]["name"], "Ada Lovelace");
        assert_eq!(s["targets"][0], "app.acme.example");
        assert_eq!(s["window"]["not_after_ms"], T0 + MS_PER_DAY);
        assert_eq!(s["signed"], false);
    }

    #[test]
    fn the_address_floor_is_a_constant_a_record_can_only_raise() {
        let mut e = record();
        e.targets = vec![Target::Cidr("0.0.0.0/0".into())];
        e.rules.min_cidr_prefix_v4 = 0;
        assert!(matches!(
            e.validate(),
            Err(EngagementError::TooBroadCidr(_))
        ));
        e.targets = vec![Target::Cidr("10.0.0.0/20".into())];
        e.rules.min_cidr_prefix_v4 = 24;
        assert!(matches!(
            e.validate(),
            Err(EngagementError::TooBroadCidr(_))
        ));
        e.rules.min_cidr_prefix_v4 = 16;
        assert!(e.validate().is_ok());
    }

    #[test]
    fn ipv4_ranges_written_as_ipv6_are_refused() {
        for cidr in ["::ffff:0:0/96", "::ffff:10.0.0.0/104", "::/48"] {
            let mut e = record();
            e.targets = vec![Target::Cidr(cidr.into())];
            e.rules.min_cidr_prefix_v6 = 0;
            assert!(e.validate().is_err(), "{cidr}");
        }
        let mut ok = record();
        ok.targets = vec![Target::Cidr("2001:db8:1::/48".into())];
        assert!(ok.validate().is_ok());
    }

    #[test]
    fn wildcards_under_a_public_suffix_are_refused() {
        for t in [
            "*.co.uk",
            "*.com.au",
            "*.github.io",
            "*.amazonaws.com",
            "*.cloudfront.net",
        ] {
            assert!(
                matches!(Target::parse(t), Err(EngagementError::WildcardTarget(_))),
                "{t}"
            );
        }
        assert!(Target::parse("*.acme.co.uk").is_ok());
        assert!(Target::parse("*.acme.com").is_ok());
    }

    #[test]
    fn trusted_keys_file_lines_that_are_not_keys_are_skipped() {
        let kp = SigningKeyPair::generate();
        let raw = format!("# keys\n\n{}  # ours\nnot-hex\n", kp.public_key_hex());
        assert_eq!(parse_trusted_keys(&raw), vec![kp.verifying_key()]);
    }

    #[test]
    fn draft_from_scope_runs_no_agent_until_completed() {
        let e = Engagement::draft_from_scope(&["lab.example".into()], &[], true, false, T0)
            .expect("draft");
        assert!(e.validate().is_ok());
        assert_eq!(e.check_active(T0), Err(EngagementError::Missing));
    }
}
