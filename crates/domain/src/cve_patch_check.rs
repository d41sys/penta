//! Pure-Rust distro backport version comparators and CVE patch-guard heuristic evaluator.
//!
//! Inspired by `pgarba/kraftwerk` CVE matching, this module implements exact pure-Rust Debian
//! `dpkg` (Debian Policy §5.6.12), RPM `evr` (`rpmvercmp`), and SemVer 2.0.0 version comparison
//! alongside whitespace-normalized lifted pseudo-code / string security-guard verification.

use std::cmp::Ordering;
use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum accepted length of a version string passed to comparators.
pub const MAX_VERSION_LEN: usize = 256;
/// Maximum number of guard or vulnerable patterns evaluated from an advisory.
pub const MAX_ADVISORY_PATTERNS: usize = 128;
/// Maximum lifted pseudo-code or string dump size scanned by [`evaluate_cve_patch_status`] (1 MiB).
pub const MAX_LIFTED_CODE_BYTES: usize = 1024 * 1024;

/// Errors returned while parsing Debian `dpkg`, RPM `evr`, or SemVer version strings.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum VersionParseError {
    /// Input string was empty or whitespace-only.
    #[error("version string must not be empty")]
    Empty,
    /// Input string exceeded [`MAX_VERSION_LEN`].
    #[error("version string too long: {actual} bytes exceeds hard cap of {max} bytes")]
    TooLong { actual: usize, max: usize },
    /// Epoch prefix contained non-digits or overflowed `u64`.
    #[error("invalid epoch in version '{0}'")]
    InvalidEpoch(String),
    /// Upstream/main version segment was empty or contained invalid characters.
    #[error("invalid version segment in '{0}'")]
    InvalidVersion(String),
    /// Debian revision or RPM release segment was empty or contained invalid characters.
    #[error("invalid revision/release segment in '{0}'")]
    InvalidRevision(String),
}

/// Package ecosystem governing backport version comparison rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DistroEcosystem {
    DebianDpkg,
    Rpm,
    Semver,
}

impl DistroEcosystem {
    /// Stable lowercase identifier for logs and evidence strings.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DebianDpkg => "debian_dpkg",
            Self::Rpm => "rpm",
            Self::Semver => "semver",
        }
    }
}

impl fmt::Display for DistroEcosystem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Serializable representation of [`std::cmp::Ordering`] for version comparisons.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionComparison {
    Less,
    Equal,
    Greater,
}

impl From<Ordering> for VersionComparison {
    fn from(value: Ordering) -> Self {
        match value {
            Ordering::Less => Self::Less,
            Ordering::Equal => Self::Equal,
            Ordering::Greater => Self::Greater,
        }
    }
}

impl From<VersionComparison> for Ordering {
    fn from(value: VersionComparison) -> Self {
        match value {
            VersionComparison::Less => Self::Less,
            VersionComparison::Equal => Self::Equal,
            VersionComparison::Greater => Self::Greater,
        }
    }
}

/// Advisory describing a CVE fix version and optional lifted-code guard/vulnerable markers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CvePatchAdvisory {
    pub cve_id: String,
    pub package: String,
    pub ecosystem: DistroEcosystem,
    pub fixed_version: String,
    pub required_guard_patterns: Vec<String>,
    pub vulnerable_patterns: Vec<String>,
}

/// Final verdict emitted by [`evaluate_cve_patch_status`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CvePatchVerdict {
    PatchedByVersion,
    VulnerableByVersion,
    PatchedByGuard,
    MissingGuard,
    Inconclusive,
}

impl CvePatchVerdict {
    /// Stable lowercase identifier for reports and logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PatchedByVersion => "patched_by_version",
            Self::VulnerableByVersion => "vulnerable_by_version",
            Self::PatchedByGuard => "patched_by_guard",
            Self::MissingGuard => "missing_guard",
            Self::Inconclusive => "inconclusive",
        }
    }
}

impl fmt::Display for CvePatchVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured assessment explaining how a CVE patch status verdict was derived.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CvePatchAssessment {
    pub cve_id: String,
    pub package: String,
    pub ecosystem: DistroEcosystem,
    pub verdict: CvePatchVerdict,
    pub installed_version: Option<String>,
    pub fixed_version: String,
    pub version_ordering: Option<VersionComparison>,
    pub matched_guards: Vec<String>,
    pub missing_guards: Vec<String>,
    pub matched_vulnerable_patterns: Vec<String>,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ParsedDpkgVersion<'a> {
    epoch: u64,
    upstream: &'a str,
    revision: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ParsedRpmVersion<'a> {
    epoch: u64,
    version: &'a str,
    release: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedSemver<'a> {
    major: u64,
    minor: u64,
    patch: u64,
    prerelease: Vec<&'a str>,
}

/// Compare two Debian `dpkg` version strings according to Debian Policy §5.6.12.
///
/// Format: `[epoch:]upstream_version[-debian_revision]` (split at the last `-`).
/// Ordering rules:
/// - `epoch` compares numerically (default `0`).
/// - `~` sorts before everything, including the empty end-of-part (`1.0~~ < 1.0~ < 1.0~beta1 < 1.0`).
/// - ASCII letters sort before non-letters (`+`, `.`, `-`, `:`).
/// - Contiguous ASCII digit runs compare numerically ignoring leading zeroes.
pub fn compare_dpkg_versions(a: &str, b: &str) -> Result<Ordering, VersionParseError> {
    let va = parse_dpkg_version(a)?;
    let vb = parse_dpkg_version(b)?;

    match va.epoch.cmp(&vb.epoch) {
        Ordering::Equal => {}
        ord => return Ok(ord),
    }
    match dpkg_verrevcmp(va.upstream.as_bytes(), vb.upstream.as_bytes()) {
        Ordering::Equal => {}
        ord => return Ok(ord),
    }
    Ok(dpkg_verrevcmp(
        va.revision.as_bytes(),
        vb.revision.as_bytes(),
    ))
}

/// Compare two RPM `evr` version strings using exact `rpmvercmp` rules.
///
/// Format: `[epoch:]version[-release]` (split at the last `-`).
/// Ordering rules:
/// - `epoch` compares numerically (default `0`).
/// - `~` sorts before everything including end-of-string (`1.0~rc1 < 1.0`).
/// - `^` sorts after end-of-string and before any other following segment (`1.0 < 1.0^20240101 < 1.0.1`).
/// - Numeric segments always sort after alphabetic segments.
/// - Numeric runs compare numerically ignoring leading zeroes.
pub fn compare_rpm_versions(a: &str, b: &str) -> Result<Ordering, VersionParseError> {
    let va = parse_rpm_version(a)?;
    let vb = parse_rpm_version(b)?;

    match va.epoch.cmp(&vb.epoch) {
        Ordering::Equal => {}
        ord => return Ok(ord),
    }
    match rpmvercmp(va.version.as_bytes(), vb.version.as_bytes()) {
        Ordering::Equal => {}
        ord => return Ok(ord),
    }
    Ok(rpmvercmp(va.release.as_bytes(), vb.release.as_bytes()))
}

/// Compare two SemVer 2.0.0 version strings (with optional leading `v`).
pub fn compare_semver_versions(a: &str, b: &str) -> Result<Ordering, VersionParseError> {
    let va = parse_semver(a)?;
    let vb = parse_semver(b)?;

    match (va.major, va.minor, va.patch).cmp(&(vb.major, vb.minor, vb.patch)) {
        Ordering::Equal => {}
        ord => return Ok(ord),
    }

    match (va.prerelease.is_empty(), vb.prerelease.is_empty()) {
        (true, true) => Ok(Ordering::Equal),
        (true, false) => Ok(Ordering::Greater),
        (false, true) => Ok(Ordering::Less),
        (false, false) => {
            for (pa, pb) in va.prerelease.iter().zip(vb.prerelease.iter()) {
                let ord = compare_semver_ident(pa, pb);
                if ord != Ordering::Equal {
                    return Ok(ord);
                }
            }
            Ok(va.prerelease.len().cmp(&vb.prerelease.len()))
        }
    }
}

/// Compare two versions using the specified [`DistroEcosystem`].
pub fn compare_ecosystem_versions(
    ecosystem: DistroEcosystem,
    a: &str,
    b: &str,
) -> Result<Ordering, VersionParseError> {
    match ecosystem {
        DistroEcosystem::DebianDpkg => compare_dpkg_versions(a, b),
        DistroEcosystem::Rpm => compare_rpm_versions(a, b),
        DistroEcosystem::Semver => compare_semver_versions(a, b),
    }
}

/// Evaluate CVE patch status by checking distro backport version order first when an installed
/// version is available, and inspecting lifted pseudo-code or strings for required security guards
/// versus vulnerable markers.
#[must_use]
pub fn evaluate_cve_patch_status(
    advisory: &CvePatchAdvisory,
    installed_version: Option<&str>,
    lifted_code_or_strings: Option<&str>,
) -> CvePatchAssessment {
    let mut evidence = Vec::new();
    let mut matched_guards = Vec::new();
    let mut missing_guards = Vec::new();
    let mut matched_vulnerable_patterns = Vec::new();

    let clean_installed = installed_version
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    // 1. Inspect lifted pseudo-code / strings when provided.
    let mut inspected_code = false;
    if let Some(raw_code) = lifted_code_or_strings
        && !raw_code.trim().is_empty()
    {
        inspected_code = true;
        let bounded_code = truncate_utf8_prefix(raw_code, MAX_LIFTED_CODE_BYTES);
        if bounded_code.len() < raw_code.len() {
            evidence.push(format!(
                "lifted code input truncated to {MAX_LIFTED_CODE_BYTES} bytes for bounded guard matching"
            ));
        }
        let normalized_code = normalize_code_whitespace(bounded_code);

        for pattern in advisory
            .required_guard_patterns
            .iter()
            .take(MAX_ADVISORY_PATTERNS)
        {
            let norm_pat = normalize_code_whitespace(pattern);
            if norm_pat.is_empty() {
                continue;
            }
            if normalized_code.contains(&norm_pat) {
                matched_guards.push(pattern.clone());
            } else {
                missing_guards.push(pattern.clone());
            }
        }

        for pattern in advisory
            .vulnerable_patterns
            .iter()
            .take(MAX_ADVISORY_PATTERNS)
        {
            let norm_pat = normalize_code_whitespace(pattern);
            if norm_pat.is_empty() {
                continue;
            }
            if normalized_code.contains(&norm_pat) {
                matched_vulnerable_patterns.push(pattern.clone());
            }
        }

        if !matched_guards.is_empty() {
            evidence.push(format!(
                "guard check: matched {} required guard pattern(s): {}",
                matched_guards.len(),
                matched_guards.join(", ")
            ));
        }
        if !missing_guards.is_empty() {
            evidence.push(format!(
                "guard check: missing {} required guard pattern(s): {}",
                missing_guards.len(),
                missing_guards.join(", ")
            ));
        }
        if !matched_vulnerable_patterns.is_empty() {
            evidence.push(format!(
                "vulnerable marker check: matched {} pattern(s): {}",
                matched_vulnerable_patterns.len(),
                matched_vulnerable_patterns.join(", ")
            ));
        }
    }

    // 2. Evaluate distro backport version ordering first when installed_version is provided.
    let mut version_ordering = None;
    if let Some(ref installed) = clean_installed {
        match compare_ecosystem_versions(advisory.ecosystem, installed, &advisory.fixed_version) {
            Ok(ord) => {
                version_ordering = Some(VersionComparison::from(ord));
                let verdict = match ord {
                    Ordering::Greater | Ordering::Equal => {
                        evidence.insert(
                            0,
                            format!(
                                "version check ({}): installed '{installed}' >= fixed '{}'",
                                advisory.ecosystem, advisory.fixed_version
                            ),
                        );
                        CvePatchVerdict::PatchedByVersion
                    }
                    Ordering::Less => {
                        evidence.insert(
                            0,
                            format!(
                                "version check ({}): installed '{installed}' < fixed '{}'",
                                advisory.ecosystem, advisory.fixed_version
                            ),
                        );
                        CvePatchVerdict::VulnerableByVersion
                    }
                };
                return CvePatchAssessment {
                    cve_id: advisory.cve_id.clone(),
                    package: advisory.package.clone(),
                    ecosystem: advisory.ecosystem,
                    verdict,
                    installed_version: clean_installed,
                    fixed_version: advisory.fixed_version.clone(),
                    version_ordering,
                    matched_guards,
                    missing_guards,
                    matched_vulnerable_patterns,
                    evidence,
                };
            }
            Err(err) => {
                evidence.push(format!(
                    "version check ({}) failed for installed '{installed}' vs fixed '{}': {err}",
                    advisory.ecosystem, advisory.fixed_version
                ));
            }
        }
    }

    // 3. Fall back to lifted-code guard heuristics when version comparison was unavailable.
    let verdict = if !inspected_code {
        evidence.push(
            "no usable installed version or lifted code/strings provided to determine patch status"
                .to_string(),
        );
        CvePatchVerdict::Inconclusive
    } else {
        let has_required_guards = !matched_guards.is_empty() || !missing_guards.is_empty();
        if has_required_guards {
            if missing_guards.is_empty() && matched_vulnerable_patterns.is_empty() {
                CvePatchVerdict::PatchedByGuard
            } else if !missing_guards.is_empty() {
                CvePatchVerdict::MissingGuard
            } else {
                evidence.push(
                    "conflicting signals: all required guards matched alongside vulnerable markers"
                        .to_string(),
                );
                CvePatchVerdict::Inconclusive
            }
        } else if !matched_vulnerable_patterns.is_empty() {
            CvePatchVerdict::MissingGuard
        } else {
            evidence.push(
                "advisory defines no required guard patterns and no vulnerable markers matched"
                    .to_string(),
            );
            CvePatchVerdict::Inconclusive
        }
    };

    CvePatchAssessment {
        cve_id: advisory.cve_id.clone(),
        package: advisory.package.clone(),
        ecosystem: advisory.ecosystem,
        verdict,
        installed_version: clean_installed,
        fixed_version: advisory.fixed_version.clone(),
        version_ordering,
        matched_guards,
        missing_guards,
        matched_vulnerable_patterns,
        evidence,
    }
}

fn validate_raw_version(raw: &str) -> Result<&str, VersionParseError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(VersionParseError::Empty);
    }
    if trimmed.len() > MAX_VERSION_LEN {
        return Err(VersionParseError::TooLong {
            actual: trimmed.len(),
            max: MAX_VERSION_LEN,
        });
    }
    if !trimmed.is_ascii() || trimmed.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(VersionParseError::InvalidVersion(raw.to_string()));
    }
    Ok(trimmed)
}

fn parse_dpkg_version(raw: &str) -> Result<ParsedDpkgVersion<'_>, VersionParseError> {
    let s = validate_raw_version(raw)?;

    let (epoch, has_epoch, rest) = if let Some((epoch_str, tail)) = s.split_once(':') {
        if epoch_str.is_empty() || !epoch_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(VersionParseError::InvalidEpoch(raw.to_string()));
        }
        let epoch = epoch_str
            .parse::<u64>()
            .map_err(|_| VersionParseError::InvalidEpoch(raw.to_string()))?;
        (epoch, true, tail)
    } else {
        (0, false, s)
    };

    let (upstream, revision) = match rest.rsplit_once('-') {
        Some((up, rev)) => {
            if rev.is_empty()
                || !rev
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'~'))
            {
                return Err(VersionParseError::InvalidRevision(raw.to_string()));
            }
            (up, rev)
        }
        None => (rest, "0"),
    };

    if upstream.is_empty() {
        return Err(VersionParseError::InvalidVersion(raw.to_string()));
    }
    let upstream_valid = upstream.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(b, b'.' | b'+' | b'-' | b'~')
            || (has_epoch && b == b':')
    });
    if !upstream_valid {
        return Err(VersionParseError::InvalidVersion(raw.to_string()));
    }

    Ok(ParsedDpkgVersion {
        epoch,
        upstream,
        revision,
    })
}

fn dpkg_char_order(c: u8) -> i32 {
    if c == b'~' {
        -1
    } else if c.is_ascii_digit() {
        0
    } else if c.is_ascii_alphabetic() {
        i32::from(c)
    } else {
        i32::from(c) + 256
    }
}

fn dpkg_verrevcmp(a: &[u8], b: &[u8]) -> Ordering {
    let mut ia = 0usize;
    let mut ib = 0usize;

    while ia < a.len() || ib < b.len() {
        // 1. Compare non-digit prefix using Debian Policy §5.6.12 ordering.
        while (ia < a.len() && !a[ia].is_ascii_digit()) || (ib < b.len() && !b[ib].is_ascii_digit())
        {
            let ac = if ia < a.len() && !a[ia].is_ascii_digit() {
                dpkg_char_order(a[ia])
            } else {
                0
            };
            let bc = if ib < b.len() && !b[ib].is_ascii_digit() {
                dpkg_char_order(b[ib])
            } else {
                0
            };
            if ac != bc {
                return ac.cmp(&bc);
            }
            if ia < a.len() && !a[ia].is_ascii_digit() {
                ia += 1;
            }
            if ib < b.len() && !b[ib].is_ascii_digit() {
                ib += 1;
            }
        }

        // 2. Compare numeric run ignoring leading zeroes.
        while ia < a.len() && a[ia] == b'0' {
            ia += 1;
        }
        while ib < b.len() && b[ib] == b'0' {
            ib += 1;
        }

        let mut first_diff = Ordering::Equal;
        while ia < a.len() && a[ia].is_ascii_digit() && ib < b.len() && b[ib].is_ascii_digit() {
            if first_diff == Ordering::Equal {
                first_diff = a[ia].cmp(&b[ib]);
            }
            ia += 1;
            ib += 1;
        }

        if ia < a.len() && a[ia].is_ascii_digit() {
            return Ordering::Greater;
        }
        if ib < b.len() && b[ib].is_ascii_digit() {
            return Ordering::Less;
        }
        if first_diff != Ordering::Equal {
            return first_diff;
        }
    }

    Ordering::Equal
}

fn parse_rpm_version(raw: &str) -> Result<ParsedRpmVersion<'_>, VersionParseError> {
    let s = validate_raw_version(raw)?;

    let (epoch, rest) = if let Some((epoch_str, tail)) = s.split_once(':') {
        if epoch_str.is_empty() || !epoch_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(VersionParseError::InvalidEpoch(raw.to_string()));
        }
        let epoch = epoch_str
            .parse::<u64>()
            .map_err(|_| VersionParseError::InvalidEpoch(raw.to_string()))?;
        (epoch, tail)
    } else {
        (0, s)
    };

    let (version, release) = match rest.rsplit_once('-') {
        Some((ver, rel)) => {
            if rel.is_empty() || rel.bytes().any(|b| !is_valid_rpm_char(b)) {
                return Err(VersionParseError::InvalidRevision(raw.to_string()));
            }
            (ver, rel)
        }
        None => (rest, ""),
    };

    if version.is_empty() || version.bytes().any(|b| !is_valid_rpm_char(b)) {
        return Err(VersionParseError::InvalidVersion(raw.to_string()));
    }

    Ok(ParsedRpmVersion {
        epoch,
        version,
        release,
    })
}

const fn is_valid_rpm_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'~' | b'^')
}

fn strip_leading_zeros(digits: &[u8]) -> &[u8] {
    let mut i = 0;
    while i < digits.len() && digits[i] == b'0' {
        i += 1;
    }
    &digits[i..]
}

fn rpmvercmp(a: &[u8], b: &[u8]) -> Ordering {
    if a == b {
        return Ordering::Equal;
    }

    let mut ia = 0usize;
    let mut ib = 0usize;

    while ia < a.len() || ib < b.len() {
        // 1. Skip non-alphanumeric separators except '~' and '^'.
        while ia < a.len() && !a[ia].is_ascii_alphanumeric() && a[ia] != b'~' && a[ia] != b'^' {
            ia += 1;
        }
        while ib < b.len() && !b[ib].is_ascii_alphanumeric() && b[ib] != b'~' && b[ib] != b'^' {
            ib += 1;
        }

        // 2. Tilde (~) sorts before everything, including end-of-string.
        if (ia < a.len() && a[ia] == b'~') || (ib < b.len() && b[ib] == b'~') {
            if ia >= a.len() || a[ia] != b'~' {
                return Ordering::Greater;
            }
            if ib >= b.len() || b[ib] != b'~' {
                return Ordering::Less;
            }
            ia += 1;
            ib += 1;
            continue;
        }

        // 3. Caret (^) sorts after end-of-string, and before any other non-caret segment.
        if (ia < a.len() && a[ia] == b'^') || (ib < b.len() && b[ib] == b'^') {
            if ia >= a.len() {
                return Ordering::Less;
            }
            if ib >= b.len() {
                return Ordering::Greater;
            }
            if a[ia] != b'^' {
                return Ordering::Greater;
            }
            if b[ib] != b'^' {
                return Ordering::Less;
            }
            ia += 1;
            ib += 1;
            continue;
        }

        if ia >= a.len() || ib >= b.len() {
            break;
        }

        // 4. Extract contiguous digit or alpha segment from each string.
        let a_is_num = a[ia].is_ascii_digit();
        let a_start = ia;
        if a_is_num {
            while ia < a.len() && a[ia].is_ascii_digit() {
                ia += 1;
            }
        } else {
            while ia < a.len() && a[ia].is_ascii_alphabetic() {
                ia += 1;
            }
        }

        let b_is_num = b[ib].is_ascii_digit();
        let b_start = ib;
        if b_is_num {
            while ib < b.len() && b[ib].is_ascii_digit() {
                ib += 1;
            }
        } else {
            while ib < b.len() && b[ib].is_ascii_alphabetic() {
                ib += 1;
            }
        }

        // 5. Numeric segments always beat alphabetic segments.
        if a_is_num && !b_is_num {
            return Ordering::Greater;
        }
        if !a_is_num && b_is_num {
            return Ordering::Less;
        }

        let seg_a = &a[a_start..ia];
        let seg_b = &b[b_start..ib];

        if a_is_num {
            let trimmed_a = strip_leading_zeros(seg_a);
            let trimmed_b = strip_leading_zeros(seg_b);
            match trimmed_a.len().cmp(&trimmed_b.len()) {
                Ordering::Equal => match trimmed_a.cmp(trimmed_b) {
                    Ordering::Equal => {}
                    ord => return ord,
                },
                ord => return ord,
            }
        } else {
            match seg_a.cmp(seg_b) {
                Ordering::Equal => {}
                ord => return ord,
            }
        }
    }

    match (ia < a.len(), ib < b.len()) {
        (true, false) => Ordering::Greater,
        (false, true) => Ordering::Less,
        (false, false) | (true, true) => Ordering::Equal,
    }
}

fn parse_semver(raw: &str) -> Result<ParsedSemver<'_>, VersionParseError> {
    let s = validate_raw_version(raw)?;
    let s = s
        .strip_prefix('v')
        .or_else(|| s.strip_prefix('V'))
        .unwrap_or(s);

    // Strip +build metadata (ignored for precedence per SemVer 2.0.0 §10).
    let without_build = match s.split_once('+') {
        Some((head, build)) => {
            if build.is_empty() {
                return Err(VersionParseError::InvalidVersion(raw.to_string()));
            }
            head
        }
        None => s,
    };

    let (core, prerelease_str) = match without_build.split_once('-') {
        Some((c, pre)) => {
            if pre.is_empty() {
                return Err(VersionParseError::InvalidRevision(raw.to_string()));
            }
            (c, Some(pre))
        }
        None => (without_build, None),
    };

    let mut parts = core.split('.');
    let major_str = parts
        .next()
        .ok_or_else(|| VersionParseError::InvalidVersion(raw.to_string()))?;
    let minor_str = parts
        .next()
        .ok_or_else(|| VersionParseError::InvalidVersion(raw.to_string()))?;
    let patch_str = parts
        .next()
        .ok_or_else(|| VersionParseError::InvalidVersion(raw.to_string()))?;
    if parts.next().is_some() {
        return Err(VersionParseError::InvalidVersion(raw.to_string()));
    }

    let major = parse_semver_num(major_str, raw)?;
    let minor = parse_semver_num(minor_str, raw)?;
    let patch = parse_semver_num(patch_str, raw)?;

    let mut prerelease = Vec::new();
    if let Some(pre) = prerelease_str {
        for ident in pre.split('.') {
            if ident.is_empty()
                || !ident
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return Err(VersionParseError::InvalidRevision(raw.to_string()));
            }
            prerelease.push(ident);
        }
    }

    Ok(ParsedSemver {
        major,
        minor,
        patch,
        prerelease,
    })
}

fn parse_semver_num(part: &str, raw: &str) -> Result<u64, VersionParseError> {
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return Err(VersionParseError::InvalidVersion(raw.to_string()));
    }
    part.parse::<u64>()
        .map_err(|_| VersionParseError::InvalidVersion(raw.to_string()))
}

fn compare_semver_ident(a: &str, b: &str) -> Ordering {
    let a_num = a.bytes().all(|c| c.is_ascii_digit());
    let b_num = b.bytes().all(|c| c.is_ascii_digit());
    match (a_num, b_num) {
        (true, true) => {
            let ta = strip_leading_zeros(a.as_bytes());
            let tb = strip_leading_zeros(b.as_bytes());
            ta.len().cmp(&tb.len()).then_with(|| ta.cmp(tb))
        }
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        (false, false) => a.cmp(b),
    }
}

fn truncate_utf8_prefix(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn normalize_code_whitespace(input: &str) -> String {
    let mut collapsed = String::with_capacity(input.len());
    let mut prev_space = true;
    for ch in input.chars() {
        if ch.is_whitespace() {
            if !prev_space {
                collapsed.push(' ');
                prev_space = true;
            }
        } else {
            collapsed.push(ch);
            prev_space = false;
        }
    }
    if collapsed.ends_with(' ') {
        collapsed.pop();
    }

    // Tighten interior padding immediately adjacent to parentheses: "( len > 260 )" -> "(len > 260)".
    let mut out = String::with_capacity(collapsed.len());
    let chars: Vec<char> = collapsed.chars().collect();
    for (idx, &ch) in chars.iter().enumerate() {
        if ch == ' ' {
            let prev = idx.checked_sub(1).and_then(|p| chars.get(p).copied());
            let next = chars.get(idx + 1).copied();
            if prev == Some('(') || next == Some(')') {
                continue;
            }
        }
        out.push(ch);
    }
    out
}
