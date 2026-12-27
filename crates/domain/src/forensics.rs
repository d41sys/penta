//! Audit-log timeline normalization, Compromise Assessment (DFIR), and Purple-Team MTTD analytics.
//!
//! Provides strictly bounded (`MAX_AUDIT_LOG_BYTES = 8 MiB`, `MAX_AUDIT_EVENTS = 25_000`),
//! pure-Rust ingestion for Okta System Logs, Microsoft Entra ID Audit/Sign-in Logs, and
//! GitHub Audit Logs (JSON arrays or JSONL), high-signal account-takeover & persistence
//! chain detection mapped to MITRE ATT&CK (`T1098`, `T1528`, `T1556`, `T1078`), and
//! deterministic Purple-Team Mean/Median/p95 Time-To-Detect (MTTD) blind-spot reporting.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// Maximum raw audit log payload size accepted by [`ingest_audit_timeline`] (8 MiB).
pub const MAX_AUDIT_LOG_BYTES: usize = 8 * 1024 * 1024;
/// Maximum number of audit events accepted per timeline ingest.
pub const MAX_AUDIT_EVENTS: usize = 25_000;
/// Maximum character length retained for any single normalized audit field.
pub const MAX_AUDIT_FIELD_CHARS: usize = 2_048;

const MFA_FOLLOWUP_WINDOW_SECS: i64 = 24 * 3_600;
const MASS_CLONE_WINDOW_SECS: i64 = 3_600;
const MASS_CLONE_MIN_EVENTS: usize = 3;
const IMPOSSIBLE_TRAVEL_WINDOW_SECS: i64 = 2 * 3_600;
const MULTI_IP_BURST_WINDOW_SECS: i64 = 15 * 60;
const MULTI_IP_BURST_MIN_IPS: usize = 3;

/// Supported identity & source-control audit log sources.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditLogSource {
    Okta,
    EntraId,
    GitHub,
}

impl AuditLogSource {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Okta => "okta",
            Self::EntraId => "entra_id",
            Self::GitHub => "github",
        }
    }
}

impl fmt::Display for AuditLogSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Normalized outcome of an audited security event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Success,
    Failure,
    Denied,
    Unknown,
}

impl AuditOutcome {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failure => "failure",
            Self::Denied => "denied",
            Self::Unknown => "unknown",
        }
    }

    #[must_use]
    pub const fn is_failure_or_denied(self) -> bool {
        matches!(self, Self::Failure | Self::Denied)
    }
}

impl fmt::Display for AuditOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Severity classification for detected compromise chains.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForensicSeverity {
    Low,
    Medium,
    High,
    Critical,
}

impl ForensicSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    #[must_use]
    pub const fn risk_weight(self) -> u8 {
        match self {
            Self::Low => 10,
            Self::Medium => 20,
            Self::High => 32,
            Self::Critical => 45,
        }
    }
}

impl fmt::Display for ForensicSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Typed errors returned during forensic audit-log ingestion.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ForensicsError {
    #[error("audit log payload is empty")]
    EmptyInput,
    #[error("audit log payload too large: {bytes} bytes exceeds limit of {max_bytes} bytes")]
    InputTooLarge { bytes: usize, max_bytes: usize },
    #[error("audit log contains {count} events, exceeding limit of {max_events}")]
    TooManyEvents { count: usize, max_events: usize },
    #[error("invalid audit log JSON{}: {detail}", line.map_or_else(String::new, |l| format!(" at line {l}")))]
    InvalidJson { line: Option<usize>, detail: String },
    #[error("unsupported audit log payload structure: {0}")]
    UnsupportedPayload(String),
    #[error("invalid audit event timestamp '{0}'")]
    InvalidTimestamp(String),
}

/// Canonical normalized audit event produced from Okta, Entra ID, or GitHub logs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedAuditEvent {
    pub event_id: String,
    pub source: AuditLogSource,
    /// UTC Unix timestamp in seconds.
    pub timestamp_secs: i64,
    pub timestamp_raw: String,
    pub actor: String,
    pub action: String,
    pub target: Option<String>,
    pub source_ip: Option<String>,
    pub location: Option<String>,
    pub outcome: AuditOutcome,
    pub detail: Option<String>,
}

/// Chronologically ordered forensic audit timeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForensicTimeline {
    pub source: AuditLogSource,
    pub events: Vec<NormalizedAuditEvent>,
    pub earliest_timestamp_secs: Option<i64>,
    pub latest_timestamp_secs: Option<i64>,
    pub unique_actors: usize,
    pub unique_source_ips: usize,
    pub parse_warnings: Vec<String>,
}

/// Single high-signal compromise or persistence finding derived from a [`ForensicTimeline`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompromiseFinding {
    pub id: String,
    pub title: String,
    pub severity: ForensicSeverity,
    pub attack_techniques: Vec<String>,
    pub actor: String,
    pub summary: String,
    pub evidence_event_ids: Vec<String>,
    pub first_seen_secs: i64,
    pub last_seen_secs: i64,
    pub recommended_containment: String,
}

/// Structured output of [`run_compromise_assessment`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompromiseAssessmentReport {
    pub source: AuditLogSource,
    pub events_analyzed: usize,
    pub findings: Vec<CompromiseFinding>,
    pub affected_actors: Vec<String>,
    pub attack_techniques_observed: Vec<String>,
    /// Deterministic aggregate risk score (`0..=100`).
    pub risk_score: u8,
    pub summary: String,
}

/// Single Purple-Team adversary emulation execution and detection observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurpleSimulationEvent {
    pub simulation_id: String,
    /// MITRE ATT&CK technique ID (e.g. `"T1098"`, `"T1556"`).
    pub attack_technique_id: String,
    pub technique_name: String,
    /// UTC Unix epoch seconds when the simulated technique ran.
    pub executed_at_secs: i64,
    /// UTC Unix epoch seconds when telemetry/SIEM alerted (`None` = undetected miss).
    pub detected_at_secs: Option<i64>,
    pub alert_source: Option<String>,
}

/// Per-ATT&CK-technique detection effectiveness and MTTD breakdown.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TechniqueDetectionStats {
    pub attack_technique_id: String,
    pub technique_name: String,
    pub total_simulations: usize,
    pub detected_count: usize,
    pub missed_count: usize,
    /// Fraction of simulations detected in `[0.0, 1.0]`.
    pub detection_rate: f64,
    pub median_mttd_secs: Option<f64>,
    pub p95_mttd_secs: Option<f64>,
    /// `true` when zero simulations for this technique triggered a detection.
    pub is_blind_spot: bool,
}

/// Purple-Team detection coverage, MTTD percentiles, and ATT&CK blind spots.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PurpleMttdReport {
    pub total_simulations: usize,
    pub detected_simulations: usize,
    pub missed_simulations: usize,
    /// Overall detection rate in `[0.0, 1.0]` (`0.0` when `total_simulations == 0`).
    pub detection_rate: f64,
    pub median_mttd_secs: Option<f64>,
    pub p95_mttd_secs: Option<f64>,
    pub per_technique: Vec<TechniqueDetectionStats>,
    /// Sorted ATT&CK technique IDs with zero detections across all simulations.
    pub blind_spots: Vec<String>,
}

/// Parse and normalize an Okta, Entra ID, or GitHub audit log payload into a bounded
/// [`ForensicTimeline`].
///
/// Accepts JSON arrays (`[...]`), wrapped objects (`{"value":[...]}`, `{"events":[...]}`,
/// `{"logs":[...]}`), or newline-delimited JSONL.
pub fn ingest_audit_timeline(
    source: AuditLogSource,
    raw: &str,
) -> Result<ForensicTimeline, ForensicsError> {
    if raw.len() > MAX_AUDIT_LOG_BYTES {
        return Err(ForensicsError::InputTooLarge {
            bytes: raw.len(),
            max_bytes: MAX_AUDIT_LOG_BYTES,
        });
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ForensicsError::EmptyInput);
    }

    let raw_objects = parse_json_or_jsonl_objects(trimmed)?;
    if raw_objects.len() > MAX_AUDIT_EVENTS {
        return Err(ForensicsError::TooManyEvents {
            count: raw_objects.len(),
            max_events: MAX_AUDIT_EVENTS,
        });
    }

    let mut events = Vec::with_capacity(raw_objects.len());
    let mut parse_warnings = Vec::new();
    for (idx, val) in raw_objects.iter().enumerate() {
        let obj = val.as_object().ok_or_else(|| {
            ForensicsError::UnsupportedPayload(format!("audit record #{idx} must be a JSON object"))
        })?;
        events.push(normalize_event(source, obj, idx, &mut parse_warnings)?);
    }

    events.sort_by(|a, b| {
        a.timestamp_secs
            .cmp(&b.timestamp_secs)
            .then_with(|| a.event_id.cmp(&b.event_id))
    });

    let earliest_timestamp_secs = events.first().map(|e| e.timestamp_secs);
    let latest_timestamp_secs = events.last().map(|e| e.timestamp_secs);
    let unique_actors = events
        .iter()
        .map(|e| e.actor.to_ascii_lowercase())
        .collect::<BTreeSet<_>>()
        .len();
    let unique_source_ips = events
        .iter()
        .filter_map(|e| e.source_ip.as_ref())
        .map(|ip| ip.to_ascii_lowercase())
        .collect::<BTreeSet<_>>()
        .len();

    Ok(ForensicTimeline {
        source,
        events,
        earliest_timestamp_secs,
        latest_timestamp_secs,
        unique_actors,
        unique_source_ips,
        parse_warnings,
    })
}

/// Run deterministic Compromise Assessment across a normalized [`ForensicTimeline`],
/// surfacing high-signal account takeover and persistence chains with MITRE ATT&CK IDs.
#[must_use]
pub fn run_compromise_assessment(timeline: &ForensicTimeline) -> CompromiseAssessmentReport {
    let mut by_actor: BTreeMap<String, Vec<&NormalizedAuditEvent>> = BTreeMap::new();
    for ev in &timeline.events {
        let key = ev.actor.trim().to_ascii_lowercase();
        if key.is_empty() || key == "unknown" {
            continue;
        }
        by_actor.entry(key).or_default().push(ev);
    }

    let mut findings: Vec<CompromiseFinding> = Vec::new();

    for events in by_actor.values_mut() {
        events.sort_by(|a, b| {
            a.timestamp_secs
                .cmp(&b.timestamp_secs)
                .then_with(|| a.event_id.cmp(&b.event_id))
        });
        let display_actor = events
            .first()
            .map_or_else(|| "unknown".to_string(), |e| e.actor.clone());

        detect_mfa_reset_and_session_chain(&display_actor, events, &mut findings);
        detect_suspicious_oauth_consent(&display_actor, events, &mut findings);
        detect_token_persistence_and_mass_clone(&display_actor, events, &mut findings);
        detect_privilege_escalation(&display_actor, events, &mut findings);
        detect_impossible_location_or_ip_burst(&display_actor, events, &mut findings);
    }

    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.first_seen_secs.cmp(&b.first_seen_secs))
            .then_with(|| a.actor.cmp(&b.actor))
            .then_with(|| a.title.cmp(&b.title))
    });

    for (idx, finding) in findings.iter_mut().enumerate() {
        finding.id = format!("CA-{:03}", idx + 1);
    }

    let affected_actors: Vec<String> = findings
        .iter()
        .map(|f| f.actor.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let attack_techniques_observed: Vec<String> = findings
        .iter()
        .flat_map(|f| f.attack_techniques.iter().cloned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let risk_score = findings
        .iter()
        .fold(0u8, |acc, f| acc.saturating_add(f.severity.risk_weight()))
        .min(100);

    let source = match timeline.source.as_str() {
        "okta" => "Okta",
        "entra_id" => "Microsoft Entra ID",
        "github" => "GitHub",
        other => other,
    };
    let summary = if findings.is_empty() {
        format!(
            "Analyzed {} {} audit events; no high-signal compromise chains detected.",
            timeline.events.len(),
            source
        )
    } else {
        format!(
            "Analyzed {} {} audit events; detected {} compromise finding(s) across {} actor(s) (risk score {}/100).",
            timeline.events.len(),
            source,
            findings.len(),
            affected_actors.len(),
            risk_score
        )
    };

    CompromiseAssessmentReport {
        source: timeline.source,
        events_analyzed: timeline.events.len(),
        findings,
        affected_actors,
        attack_techniques_observed,
        risk_score,
        summary,
    }
}

/// Compute Purple-Team detection coverage, median & p95 MTTD (seconds), and per-technique
/// ATT&CK blind spots from adversary simulation events.
#[must_use]
pub fn compute_purple_mttd(simulations: &[PurpleSimulationEvent]) -> PurpleMttdReport {
    if simulations.is_empty() {
        return PurpleMttdReport {
            total_simulations: 0,
            detected_simulations: 0,
            missed_simulations: 0,
            detection_rate: 0.0,
            median_mttd_secs: None,
            p95_mttd_secs: None,
            per_technique: Vec::new(),
            blind_spots: Vec::new(),
        };
    }

    struct TechBucket {
        technique_name: String,
        total: usize,
        mttds: Vec<i64>,
    }

    let mut all_mttds: Vec<i64> = Vec::new();
    let mut by_tech: BTreeMap<String, TechBucket> = BTreeMap::new();

    for sim in simulations {
        let tech_id = sim.attack_technique_id.trim().to_ascii_uppercase();
        let bucket = by_tech.entry(tech_id).or_insert_with(|| TechBucket {
            technique_name: sim.technique_name.clone(),
            total: 0,
            mttds: Vec::new(),
        });
        bucket.total += 1;
        if let Some(detected_at) = sim.detected_at_secs {
            let delta = detected_at.saturating_sub(sim.executed_at_secs).max(0);
            bucket.mttds.push(delta);
            all_mttds.push(delta);
        }
    }

    let total_simulations = simulations.len();
    let detected_simulations = all_mttds.len();
    let missed_simulations = total_simulations.saturating_sub(detected_simulations);
    let detection_rate = ratio_f64(detected_simulations, total_simulations);

    all_mttds.sort_unstable();
    let median_mttd_secs = median_i64(&all_mttds);
    let p95_mttd_secs = percentile_i64(&all_mttds, 0.95);

    let mut per_technique = Vec::with_capacity(by_tech.len());
    let mut blind_spots = Vec::new();
    for (tech_id, mut bucket) in by_tech {
        bucket.mttds.sort_unstable();
        let detected_count = bucket.mttds.len();
        let missed_count = bucket.total.saturating_sub(detected_count);
        let rate = ratio_f64(detected_count, bucket.total);
        let is_blind_spot = detected_count == 0;
        if is_blind_spot {
            blind_spots.push(tech_id.clone());
        }
        per_technique.push(TechniqueDetectionStats {
            attack_technique_id: tech_id,
            technique_name: bucket.technique_name,
            total_simulations: bucket.total,
            detected_count,
            missed_count,
            detection_rate: rate,
            median_mttd_secs: median_i64(&bucket.mttds),
            p95_mttd_secs: percentile_i64(&bucket.mttds, 0.95),
            is_blind_spot,
        });
    }

    per_technique.sort_by(|a, b| {
        a.detection_rate
            .total_cmp(&b.detection_rate)
            .then_with(|| a.attack_technique_id.cmp(&b.attack_technique_id))
    });
    blind_spots.sort();

    PurpleMttdReport {
        total_simulations,
        detected_simulations,
        missed_simulations,
        detection_rate,
        median_mttd_secs,
        p95_mttd_secs,
        per_technique,
        blind_spots,
    }
}

fn ratio_f64(numerator: usize, denominator: usize) -> f64 {
    if denominator == 0 {
        return 0.0;
    }
    (numerator as f64) / (denominator as f64)
}

fn median_i64(sorted: &[i64]) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        Some(sorted[mid] as f64)
    } else {
        Some(((sorted[mid - 1] as f64) + (sorted[mid] as f64)) / 2.0)
    }
}

/// Nearest-rank percentile (`p` in `(0.0, 1.0]`) over a sorted slice.
fn percentile_i64(sorted: &[i64], p: f64) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    let rank = ((sorted.len() as f64) * p).ceil() as usize;
    let idx = rank.saturating_sub(1).min(sorted.len() - 1);
    Some(sorted[idx] as f64)
}

fn detect_mfa_reset_and_session_chain(
    actor: &str,
    events: &[&NormalizedAuditEvent],
    out: &mut Vec<CompromiseFinding>,
) {
    let mfa_events: Vec<&NormalizedAuditEvent> = events
        .iter()
        .copied()
        .filter(|e| !e.outcome.is_failure_or_denied() && is_mfa_disable_or_reset(&e.action))
        .collect();
    if mfa_events.is_empty() {
        return;
    }

    let followup_events: Vec<&NormalizedAuditEvent> = events
        .iter()
        .copied()
        .filter(|e| {
            !e.outcome.is_failure_or_denied()
                && (is_session_or_token_creation(&e.action) || is_mfa_enrollment(&e.action))
        })
        .collect();

    let mut evidence_ids: BTreeSet<String> = BTreeSet::new();
    let mut first_seen = i64::MAX;
    let mut last_seen = i64::MIN;
    for mfa_ev in &mfa_events {
        evidence_ids.insert(mfa_ev.event_id.clone());
        first_seen = first_seen.min(mfa_ev.timestamp_secs);
        last_seen = last_seen.max(mfa_ev.timestamp_secs);
    }

    // Two-pointer sliding window over sorted `mfa_events` for each sorted follow-up event.
    let mut window_mfa_ids: BTreeMap<&str, usize> = BTreeMap::new();
    let mut mfa_left = 0usize;
    let mut mfa_right = 0usize;
    let mut chained_followups = 0usize;

    for ev in &followup_events {
        while mfa_right < mfa_events.len()
            && mfa_events[mfa_right].timestamp_secs <= ev.timestamp_secs
        {
            *window_mfa_ids
                .entry(mfa_events[mfa_right].event_id.as_str())
                .or_insert(0) += 1;
            mfa_right += 1;
        }
        while mfa_left < mfa_right
            && ev
                .timestamp_secs
                .saturating_sub(mfa_events[mfa_left].timestamp_secs)
                > MFA_FOLLOWUP_WINDOW_SECS
        {
            let id = mfa_events[mfa_left].event_id.as_str();
            if let Some(count) = window_mfa_ids.get_mut(id) {
                if *count <= 1 {
                    window_mfa_ids.remove(id);
                } else {
                    *count -= 1;
                }
            }
            mfa_left += 1;
        }

        let window_len = mfa_right - mfa_left;
        let same_id_count = window_mfa_ids
            .get(ev.event_id.as_str())
            .copied()
            .unwrap_or(0);
        if window_len > same_id_count {
            chained_followups += 1;
            evidence_ids.insert(ev.event_id.clone());
            last_seen = last_seen.max(ev.timestamp_secs);
        }
    }

    let (severity, title, summary) = if chained_followups > 0 {
        (
            ForensicSeverity::Critical,
            "MFA factor reset/disable followed by session or token creation".to_string(),
            format!(
                "Actor '{actor}' disabled/reset MFA ({} event(s)) followed by {} session, MFA enrollment, or token creation event(s) within 24h.",
                mfa_events.len(),
                chained_followups
            ),
        )
    } else {
        (
            ForensicSeverity::High,
            "MFA factor reset or disabled".to_string(),
            format!(
                "Actor '{actor}' performed {} MFA factor deactivation/reset action(s).",
                mfa_events.len()
            ),
        )
    };

    out.push(CompromiseFinding {
        id: String::new(),
        title,
        severity,
        attack_techniques: vec!["T1556".to_string(), "T1078".to_string()],
        actor: actor.to_string(),
        summary,
        evidence_event_ids: evidence_ids.into_iter().collect(),
        first_seen_secs: first_seen,
        last_seen_secs: last_seen,
        recommended_containment:
            "Revoke active sessions/tokens, suspend the account, verify out-of-band with the user, and re-enroll phishing-resistant MFA."
                .to_string(),
    });
}

fn detect_suspicious_oauth_consent(
    actor: &str,
    events: &[&NormalizedAuditEvent],
    out: &mut Vec<CompromiseFinding>,
) {
    let oauth_events: Vec<&NormalizedAuditEvent> = events
        .iter()
        .copied()
        .filter(|e| !e.outcome.is_failure_or_denied() && is_oauth_consent_or_app_cred(&e.action))
        .collect();
    if oauth_events.is_empty() {
        return;
    }

    let high_risk = oauth_events.iter().any(|e| {
        let combined = format!(
            "{} {} {}",
            e.action,
            e.target.as_deref().unwrap_or(""),
            e.detail.as_deref().unwrap_or("")
        )
        .to_ascii_lowercase();
        combined.contains("admin")
            || combined.contains("offline_access")
            || combined.contains("mail.read")
            || combined.contains("files.read.all")
            || combined.contains("directory.readwrite")
            || combined.contains("repo")
            || combined.contains("service principal credentials")
            || combined.contains("application credentials")
    });

    let first_seen = oauth_events
        .iter()
        .map(|e| e.timestamp_secs)
        .min()
        .unwrap_or(0);
    let last_seen = oauth_events
        .iter()
        .map(|e| e.timestamp_secs)
        .max()
        .unwrap_or(0);

    out.push(CompromiseFinding {
        id: String::new(),
        title: if high_risk {
            "High-privilege OAuth consent grant or app credential persistence".to_string()
        } else {
            "Suspicious OAuth application consent grant".to_string()
        },
        severity: if high_risk {
            ForensicSeverity::Critical
        } else {
            ForensicSeverity::High
        },
        attack_techniques: vec!["T1528".to_string(), "T1098".to_string()],
        actor: actor.to_string(),
        summary: format!(
            "Actor '{actor}' granted OAuth application consent or added application credentials ({} event(s)).",
            oauth_events.len()
        ),
        evidence_event_ids: oauth_events.iter().map(|e| e.event_id.clone()).collect(),
        first_seen_secs: first_seen,
        last_seen_secs: last_seen,
        recommended_containment:
            "Revoke the OAuth application grant and refresh tokens, audit granted scopes, and disable unverified enterprise applications."
                .to_string(),
    });
}

fn detect_token_persistence_and_mass_clone(
    actor: &str,
    events: &[&NormalizedAuditEvent],
    out: &mut Vec<CompromiseFinding>,
) {
    let cred_events: Vec<&NormalizedAuditEvent> = events
        .iter()
        .copied()
        .filter(|e| !e.outcome.is_failure_or_denied() && is_pat_or_ssh_key_creation(&e.action))
        .collect();
    if cred_events.is_empty() {
        return;
    }

    let clone_events: Vec<&NormalizedAuditEvent> = events
        .iter()
        .copied()
        .filter(|e| !e.outcome.is_failure_or_denied() && is_repo_clone_or_export(&e.action))
        .collect();

    // Two-pointer sliding window over sorted `cred_events` for each sorted clone event.
    let mut matched_clones: Vec<&NormalizedAuditEvent> = Vec::new();
    let mut matched_clone_ids: BTreeSet<&str> = BTreeSet::new();
    let mut cred_left = 0usize;
    let mut cred_right = 0usize;

    for clone_ev in &clone_events {
        while cred_right < cred_events.len()
            && cred_events[cred_right].timestamp_secs <= clone_ev.timestamp_secs
        {
            cred_right += 1;
        }
        while cred_left < cred_right
            && clone_ev
                .timestamp_secs
                .saturating_sub(cred_events[cred_left].timestamp_secs)
                > MASS_CLONE_WINDOW_SECS
        {
            cred_left += 1;
        }
        if cred_left < cred_right && matched_clone_ids.insert(clone_ev.event_id.as_str()) {
            matched_clones.push(clone_ev);
        }
    }

    let distinct_repos = matched_clones
        .iter()
        .filter_map(|e| e.target.as_deref())
        .collect::<BTreeSet<_>>()
        .len();

    let mut evidence_ids: BTreeSet<String> =
        cred_events.iter().map(|e| e.event_id.clone()).collect();
    let mut first_seen = cred_events
        .iter()
        .map(|e| e.timestamp_secs)
        .min()
        .unwrap_or(0);
    let mut last_seen = cred_events
        .iter()
        .map(|e| e.timestamp_secs)
        .max()
        .unwrap_or(0);

    if matched_clones.len() >= MASS_CLONE_MIN_EVENTS {
        for ev in &matched_clones {
            evidence_ids.insert(ev.event_id.clone());
            first_seen = first_seen.min(ev.timestamp_secs);
            last_seen = last_seen.max(ev.timestamp_secs);
        }
        out.push(CompromiseFinding {
            id: String::new(),
            title: "PAT/SSH key persistence followed by mass repository clone/export".to_string(),
            severity: ForensicSeverity::Critical,
            attack_techniques: vec!["T1098".to_string(), "T1078".to_string()],
            actor: actor.to_string(),
            summary: format!(
                "Actor '{actor}' created {} token/SSH key credential(s) followed by {} clone/export operation(s) across {} target(s) within 1h.",
                cred_events.len(),
                matched_clones.len(),
                distinct_repos.max(matched_clones.len())
            ),
            evidence_event_ids: evidence_ids.into_iter().collect(),
            first_seen_secs: first_seen,
            last_seen_secs: last_seen,
            recommended_containment:
                "Revoke newly minted PATs/SSH keys/API tokens immediately, rotate secrets in accessed repositories, and inspect egress logs."
                    .to_string(),
        });
    } else {
        out.push(CompromiseFinding {
            id: String::new(),
            title: "Long-lived PAT, API token, or SSH key persistence created".to_string(),
            severity: ForensicSeverity::Medium,
            attack_techniques: vec!["T1098".to_string()],
            actor: actor.to_string(),
            summary: format!(
                "Actor '{actor}' provisioned {} new PAT, API token, or SSH key credential(s).",
                cred_events.len()
            ),
            evidence_event_ids: evidence_ids.into_iter().collect(),
            first_seen_secs: first_seen,
            last_seen_secs: last_seen,
            recommended_containment:
                "Verify credential creation with the account owner and enforce short-lived scoped tokens."
                    .to_string(),
        });
    }
}

fn detect_privilege_escalation(
    actor: &str,
    events: &[&NormalizedAuditEvent],
    out: &mut Vec<CompromiseFinding>,
) {
    let priv_events: Vec<&NormalizedAuditEvent> = events
        .iter()
        .copied()
        .filter(|e| !e.outcome.is_failure_or_denied() && is_privilege_or_role_grant(e))
        .collect();
    if priv_events.is_empty() {
        return;
    }

    let first_seen = priv_events
        .iter()
        .map(|e| e.timestamp_secs)
        .min()
        .unwrap_or(0);
    let last_seen = priv_events
        .iter()
        .map(|e| e.timestamp_secs)
        .max()
        .unwrap_or(0);

    out.push(CompromiseFinding {
        id: String::new(),
        title: "Privilege escalation or administrative role grant".to_string(),
        severity: ForensicSeverity::High,
        attack_techniques: vec!["T1098".to_string(), "T1078".to_string()],
        actor: actor.to_string(),
        summary: format!(
            "Actor '{actor}' performed {} administrative role or privilege grant operation(s).",
            priv_events.len()
        ),
        evidence_event_ids: priv_events.iter().map(|e| e.event_id.clone()).collect(),
        first_seen_secs: first_seen,
        last_seen_secs: last_seen,
        recommended_containment:
            "Audit target principals granted elevated roles, revert unauthorized assignments, and require PIM/JIT approval for admin roles."
                .to_string(),
    });
}

fn detect_impossible_location_or_ip_burst(
    actor: &str,
    events: &[&NormalizedAuditEvent],
    out: &mut Vec<CompromiseFinding>,
) {
    let active_events: Vec<&NormalizedAuditEvent> = events
        .iter()
        .copied()
        .filter(|e| !e.outcome.is_failure_or_denied())
        .collect();
    if active_events.len() < 2 {
        return;
    }

    // 1. Impossible travel: >= 2 distinct geo locations within IMPOSSIBLE_TRAVEL_WINDOW_SECS
    let geo_events: Vec<(&NormalizedAuditEvent, String)> = active_events
        .iter()
        .copied()
        .filter_map(|e| {
            let loc = e.location.as_deref()?.trim();
            if loc.is_empty() {
                return None;
            }
            // Compare country prefix when formatted as "COUNTRY/City"
            let country = loc.split('/').next().unwrap_or(loc).to_ascii_uppercase();
            Some((e, country))
        })
        .collect();

    let mut travel_evidence: BTreeSet<String> = BTreeSet::new();
    let mut travel_countries = BTreeSet::new();
    let mut travel_first = i64::MAX;
    let mut travel_last = i64::MIN;

    for pair in geo_events.windows(2) {
        let (e1, c1) = &pair[0];
        let (e2, c2) = &pair[1];
        let dt = e2.timestamp_secs.saturating_sub(e1.timestamp_secs);
        if c1 != c2 && (0..=IMPOSSIBLE_TRAVEL_WINDOW_SECS).contains(&dt) {
            travel_countries.insert(c1.clone());
            travel_countries.insert(c2.clone());
            travel_evidence.insert(e1.event_id.clone());
            travel_evidence.insert(e2.event_id.clone());
            travel_first = travel_first.min(e1.timestamp_secs);
            travel_last = travel_last.max(e2.timestamp_secs);
        }
    }

    if !travel_evidence.is_empty() {
        let countries: Vec<String> = travel_countries.into_iter().collect();
        out.push(CompromiseFinding {
            id: String::new(),
            title: "Impossible-location activity across geographies".to_string(),
            severity: ForensicSeverity::High,
            attack_techniques: vec!["T1078".to_string()],
            actor: actor.to_string(),
            summary: format!(
                "Actor '{actor}' appeared across distinct geographies ({}) within 2 hours.",
                countries.join(", ")
            ),
            evidence_event_ids: travel_evidence.into_iter().collect(),
            first_seen_secs: travel_first,
            last_seen_secs: travel_last,
            recommended_containment:
                "Invalidate active sessions, enforce token binding/device compliance, and verify VPN/proxy usage."
                    .to_string(),
        });
    }

    // 2. Multi-IP burst: >= MULTI_IP_BURST_MIN_IPS distinct IPs within MULTI_IP_BURST_WINDOW_SECS
    let ip_events: Vec<(&NormalizedAuditEvent, String)> = active_events
        .iter()
        .copied()
        .filter_map(|e| {
            let ip = e.source_ip.as_deref()?.trim();
            if ip.is_empty() {
                None
            } else {
                Some((e, ip.to_ascii_lowercase()))
            }
        })
        .collect();

    // Two-pointer sliding window tracking distinct source IPs in `[left..=right]`.
    let mut window_ip_counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut left = 0usize;
    let mut best_window: Option<(usize, usize, usize)> = None;

    for (right, (right_ev, right_ip)) in ip_events.iter().enumerate() {
        *window_ip_counts.entry(right_ip.as_str()).or_insert(0) += 1;

        while left < right
            && right_ev
                .timestamp_secs
                .saturating_sub(ip_events[left].0.timestamp_secs)
                > MULTI_IP_BURST_WINDOW_SECS
        {
            let left_ip = ip_events[left].1.as_str();
            if let Some(count) = window_ip_counts.get_mut(left_ip) {
                if *count <= 1 {
                    window_ip_counts.remove(left_ip);
                } else {
                    *count -= 1;
                }
            }
            left += 1;
        }

        let distinct = window_ip_counts.len();
        if distinct >= MULTI_IP_BURST_MIN_IPS
            && best_window.is_none_or(|(_, _, best_distinct)| distinct > best_distinct)
        {
            best_window = Some((left, right, distinct));
        }
    }

    if let Some((best_left, best_right, best_distinct)) = best_window {
        let best_evidence: Vec<String> = ip_events[best_left..=best_right]
            .iter()
            .map(|(ev, _)| ev.event_id.clone())
            .collect();
        let best_first = ip_events[best_left].0.timestamp_secs;
        let best_last = ip_events[best_right].0.timestamp_secs;

        out.push(CompromiseFinding {
            id: String::new(),
            title: "Multi-IP activity burst indicating token replay or account takeover".to_string(),
            severity: ForensicSeverity::High,
            attack_techniques: vec!["T1078".to_string()],
            actor: actor.to_string(),
            summary: format!(
                "Actor '{actor}' operated from {best_distinct} distinct source IP addresses within 15 minutes."
            ),
            evidence_event_ids: best_evidence,
            first_seen_secs: best_first,
            last_seen_secs: best_last,
            recommended_containment:
                "Revoke session cookies and bearer tokens, block anomalous source IPs, and force re-authentication."
                    .to_string(),
        });
    }
}

fn is_mfa_disable_or_reset(action: &str) -> bool {
    let a = action.to_ascii_lowercase();
    (a.contains("mfa")
        || a.contains("two_factor")
        || a.contains("2fa")
        || a.contains("strong authentication")
        || a.contains("factor"))
        && (a.contains("disable")
            || a.contains("deactivate")
            || a.contains("reset")
            || a.contains("delete")
            || a.contains("remove")
            || a.contains("suspend"))
}

fn is_mfa_enrollment(action: &str) -> bool {
    let a = action.to_ascii_lowercase();
    (a.contains("mfa") || a.contains("factor") || a.contains("strong authentication"))
        && (a.contains("activate")
            || a.contains("enroll")
            || a.contains("register")
            || a.contains("add"))
}

fn is_session_or_token_creation(action: &str) -> bool {
    let a = action.to_ascii_lowercase();
    a.contains("session.start")
        || a.contains("sign-in")
        || a.contains("signin")
        || a.contains("authentication.sso")
        || a.contains("api_token.create")
        || a.contains("token.create")
        || a.contains("personal_access_token")
        || a.contains("oauth_access.create")
}

fn is_oauth_consent_or_app_cred(action: &str) -> bool {
    let a = action.to_ascii_lowercase();
    a.contains("consent to application")
        || a.contains("consent.grant")
        || a.contains("oauth_authorization.create")
        || a.contains("oauth_access.create")
        || a.contains("oauth2.as.consent")
        || a.contains("integration_installation.create")
        || a.contains("add service principal credentials")
        || a.contains("add application credentials")
}

fn is_pat_or_ssh_key_creation(action: &str) -> bool {
    let a = action.to_ascii_lowercase();
    a.contains("personal_access_token")
        || a.contains("public_key.create")
        || a.contains("ssh_key.create")
        || a.contains("deploy_key.create")
        || a.contains("system.api_token.create")
        || a.contains("api_token.create")
}

fn is_repo_clone_or_export(action: &str) -> bool {
    let a = action.to_ascii_lowercase();
    a.contains("git.clone")
        || a.contains("repo.download_zip")
        || a.contains("repo.export")
        || a.contains("repo.archive")
        || a.contains("git.fetch")
}

fn is_privilege_or_role_grant(event: &NormalizedAuditEvent) -> bool {
    let a = event.action.to_ascii_lowercase();
    if a.contains("privilege.grant")
        || a.contains("add member to role")
        || a.contains("add eligible member to role")
        || a.contains("add app role assignment")
        || a.contains("role.assign")
        || a.contains("super_admin")
    {
        return true;
    }
    if a.contains("org.update_member") || a.contains("group.user_membership.add") {
        let context = format!(
            "{} {}",
            event.target.as_deref().unwrap_or(""),
            event.detail.as_deref().unwrap_or("")
        )
        .to_ascii_lowercase();
        return context.contains("admin")
            || context.contains("owner")
            || context.contains("privileged");
    }
    false
}

fn parse_json_or_jsonl_objects(trimmed: &str) -> Result<Vec<Value>, ForensicsError> {
    if trimmed.starts_with('[') {
        let val: Value =
            serde_json::from_str(trimmed).map_err(|err| ForensicsError::InvalidJson {
                line: None,
                detail: err.to_string(),
            })?;
        return match val {
            Value::Array(arr) => Ok(arr),
            _ => Err(ForensicsError::UnsupportedPayload(
                "expected JSON array".to_string(),
            )),
        };
    }

    // Try single JSON document first (wrapped object or single object) if it's not multi-line JSONL.
    if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        return match val {
            Value::Array(arr) => Ok(arr),
            Value::Object(mut map) => {
                for wrapper_key in ["value", "events", "logs", "items", "records"] {
                    if let Some(Value::Array(arr)) = map.remove(wrapper_key) {
                        return Ok(arr);
                    }
                }
                Ok(vec![Value::Object(map)])
            }
            _ => Err(ForensicsError::UnsupportedPayload(
                "audit payload must be a JSON array, wrapper object, or JSONL stream".to_string(),
            )),
        };
    }

    // Parse as JSONL (newline-delimited JSON objects).
    let mut out = Vec::new();
    for (idx, line) in trimmed.lines().enumerate() {
        let line_trimmed = line.trim();
        if line_trimmed.is_empty() {
            continue;
        }
        if out.len() >= MAX_AUDIT_EVENTS {
            return Err(ForensicsError::TooManyEvents {
                count: out.len() + 1,
                max_events: MAX_AUDIT_EVENTS,
            });
        }
        let val: Value =
            serde_json::from_str(line_trimmed).map_err(|err| ForensicsError::InvalidJson {
                line: Some(idx + 1),
                detail: err.to_string(),
            })?;
        out.push(val);
    }
    if out.is_empty() {
        return Err(ForensicsError::EmptyInput);
    }
    Ok(out)
}

fn normalize_event(
    source: AuditLogSource,
    obj: &serde_json::Map<String, Value>,
    idx: usize,
    warnings: &mut Vec<String>,
) -> Result<NormalizedAuditEvent, ForensicsError> {
    match source {
        AuditLogSource::Okta => normalize_okta_event(obj, idx, warnings),
        AuditLogSource::EntraId => normalize_entra_event(obj, idx, warnings),
        AuditLogSource::GitHub => normalize_github_event(obj, idx, warnings),
    }
}

fn normalize_okta_event(
    obj: &serde_json::Map<String, Value>,
    idx: usize,
    warnings: &mut Vec<String>,
) -> Result<NormalizedAuditEvent, ForensicsError> {
    let val = Value::Object(obj.clone());
    let (timestamp_secs, timestamp_raw) = parse_timestamp_field(
        obj.get("published").or_else(|| obj.get("timestamp")),
        "okta",
        idx,
        warnings,
    )?;

    let event_id = first_str(&[val.pointer("/uuid"), val.pointer("/id")])
        .map(clean_field)
        .unwrap_or_else(|| format!("okta-{idx}"));

    let actor = first_str(&[
        val.pointer("/actor/alternateId"),
        val.pointer("/actor/displayName"),
        val.pointer("/actor/id"),
        val.pointer("/actor"),
    ])
    .map(clean_field)
    .unwrap_or_else(|| "unknown".to_string());

    let action = first_str(&[val.pointer("/eventType"), val.pointer("/action")])
        .map(clean_field)
        .unwrap_or_else(|| "unknown".to_string());

    let target = first_str(&[
        val.pointer("/target/0/alternateId"),
        val.pointer("/target/0/displayName"),
        val.pointer("/target/0/id"),
        val.pointer("/target"),
    ])
    .map(clean_field);

    let source_ip = first_str(&[
        val.pointer("/client/ipAddress"),
        val.pointer("/ipAddress"),
        val.pointer("/source_ip"),
    ])
    .map(clean_field);

    let country = first_str(&[val.pointer("/client/geographicalContext/country")]);
    let city = first_str(&[val.pointer("/client/geographicalContext/city")]);
    let location = combine_location(country, city);

    let outcome = parse_outcome_str(first_str(&[
        val.pointer("/outcome/result"),
        val.pointer("/outcome"),
    ]));

    let detail = first_str(&[
        val.pointer("/displayMessage"),
        val.pointer("/outcome/reason"),
    ])
    .map(clean_field);

    Ok(NormalizedAuditEvent {
        event_id,
        source: AuditLogSource::Okta,
        timestamp_secs,
        timestamp_raw,
        actor,
        action,
        target,
        source_ip,
        location,
        outcome,
        detail,
    })
}

fn normalize_entra_event(
    obj: &serde_json::Map<String, Value>,
    idx: usize,
    warnings: &mut Vec<String>,
) -> Result<NormalizedAuditEvent, ForensicsError> {
    let val = Value::Object(obj.clone());
    let (timestamp_secs, timestamp_raw) = parse_timestamp_field(
        obj.get("activityDateTime")
            .or_else(|| obj.get("createdDateTime"))
            .or_else(|| obj.get("timestamp")),
        "entra_id",
        idx,
        warnings,
    )?;

    let event_id = first_str(&[val.pointer("/id"), val.pointer("/correlationId")])
        .map(clean_field)
        .unwrap_or_else(|| format!("entra-{idx}"));

    let actor = first_str(&[
        val.pointer("/initiatedBy/user/userPrincipalName"),
        val.pointer("/initiatedBy/user/displayName"),
        val.pointer("/initiatedBy/app/displayName"),
        val.pointer("/userPrincipalName"),
        val.pointer("/actor"),
    ])
    .map(clean_field)
    .unwrap_or_else(|| "unknown".to_string());

    let action = first_str(&[
        val.pointer("/activityDisplayName"),
        val.pointer("/operationName"),
        val.pointer("/action"),
    ])
    .map(clean_field)
    .unwrap_or_else(|| "unknown".to_string());

    let target = first_str(&[
        val.pointer("/targetResources/0/userPrincipalName"),
        val.pointer("/targetResources/0/displayName"),
        val.pointer("/resourceDisplayName"),
        val.pointer("/appDisplayName"),
        val.pointer("/target"),
    ])
    .map(clean_field);

    let source_ip = first_str(&[
        val.pointer("/initiatedBy/user/ipAddress"),
        val.pointer("/ipAddress"),
        val.pointer("/source_ip"),
    ])
    .map(clean_field);

    let country = first_str(&[
        val.pointer("/location/countryOrRegion"),
        val.pointer("/country"),
    ]);
    let city = first_str(&[val.pointer("/location/city")]);
    let location = combine_location(country, city);

    let outcome = if let Some(res) = first_str(&[val.pointer("/result"), val.pointer("/outcome")]) {
        parse_outcome_str(Some(res))
    } else if let Some(code) = val.pointer("/status/errorCode").and_then(Value::as_i64) {
        if code == 0 {
            AuditOutcome::Success
        } else {
            AuditOutcome::Failure
        }
    } else {
        AuditOutcome::Unknown
    };

    let detail = first_str(&[
        val.pointer("/resultReason"),
        val.pointer("/status/failureReason"),
        val.pointer("/additionalDetails/0/value"),
    ])
    .map(clean_field);

    Ok(NormalizedAuditEvent {
        event_id,
        source: AuditLogSource::EntraId,
        timestamp_secs,
        timestamp_raw,
        actor,
        action,
        target,
        source_ip,
        location,
        outcome,
        detail,
    })
}

fn normalize_github_event(
    obj: &serde_json::Map<String, Value>,
    idx: usize,
    warnings: &mut Vec<String>,
) -> Result<NormalizedAuditEvent, ForensicsError> {
    let val = Value::Object(obj.clone());
    let (timestamp_secs, timestamp_raw) = parse_timestamp_field(
        obj.get("@timestamp")
            .or_else(|| obj.get("created_at"))
            .or_else(|| obj.get("timestamp")),
        "github",
        idx,
        warnings,
    )?;

    let event_id = first_str(&[val.pointer("/_document_id"), val.pointer("/id")])
        .map(clean_field)
        .unwrap_or_else(|| format!("github-{idx}"));

    let actor = first_str(&[val.pointer("/actor"), val.pointer("/user")])
        .map(clean_field)
        .unwrap_or_else(|| "unknown".to_string());

    let action = first_str(&[val.pointer("/action"), val.pointer("/event")])
        .map(clean_field)
        .unwrap_or_else(|| "unknown".to_string());

    let target = first_str(&[
        val.pointer("/repo"),
        val.pointer("/org"),
        val.pointer("/user"),
        val.pointer("/name"),
        val.pointer("/target"),
    ])
    .map(clean_field);

    let source_ip = first_str(&[
        val.pointer("/actor_ip"),
        val.pointer("/ip"),
        val.pointer("/source_ip"),
    ])
    .map(clean_field);

    let country = first_str(&[
        val.pointer("/actor_location/country_code"),
        val.pointer("/country"),
    ]);
    let location = combine_location(country, None);

    let outcome = match first_str(&[val.pointer("/outcome"), val.pointer("/status")]) {
        Some(raw) => parse_outcome_str(Some(raw)),
        // GitHub audit logs record completed events unless explicitly marked failed/denied.
        None => AuditOutcome::Success,
    };

    let detail = first_str(&[
        val.pointer("/permission"),
        val.pointer("/operation_type"),
        val.pointer("/scopes"),
        val.pointer("/application_name"),
    ])
    .map(clean_field);

    Ok(NormalizedAuditEvent {
        event_id,
        source: AuditLogSource::GitHub,
        timestamp_secs,
        timestamp_raw,
        actor,
        action,
        target,
        source_ip,
        location,
        outcome,
        detail,
    })
}

fn first_str<'a>(candidates: &[Option<&'a Value>]) -> Option<&'a str> {
    for candidate in candidates {
        if let Some(s) = candidate.and_then(Value::as_str) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

fn combine_location(country: Option<&str>, city: Option<&str>) -> Option<String> {
    match (country.map(str::trim), city.map(str::trim)) {
        (Some(co), Some(ci)) if !co.is_empty() && !ci.is_empty() => {
            Some(clean_field(&format!("{co}/{ci}")))
        }
        (Some(co), _) if !co.is_empty() => Some(clean_field(co)),
        (_, Some(ci)) if !ci.is_empty() => Some(clean_field(ci)),
        _ => None,
    }
}

fn parse_outcome_str(raw: Option<&str>) -> AuditOutcome {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("success" | "allow" | "allowed" | "ok" | "completed") => AuditOutcome::Success,
        Some("failure" | "failed" | "error") => AuditOutcome::Failure,
        Some("deny" | "denied" | "blocked" | "forbidden") => AuditOutcome::Denied,
        _ => AuditOutcome::Unknown,
    }
}

fn clean_field(raw: &str) -> String {
    raw.trim().chars().take(MAX_AUDIT_FIELD_CHARS).collect()
}

fn parse_timestamp_field(
    val: Option<&Value>,
    source_name: &str,
    idx: usize,
    warnings: &mut Vec<String>,
) -> Result<(i64, String), ForensicsError> {
    let Some(v) = val else {
        warnings.push(format!(
            "{source_name} event #{idx} missing timestamp; defaulted to 0"
        ));
        return Ok((0, String::new()));
    };
    match v {
        Value::Number(n) => {
            if let Some(raw_num) = n.as_i64() {
                let secs = normalize_epoch_secs(raw_num);
                Ok((secs, raw_num.to_string()))
            } else {
                Err(ForensicsError::InvalidTimestamp(n.to_string()))
            }
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Err(ForensicsError::InvalidTimestamp(s.clone()));
            }
            if let Ok(raw_num) = trimmed.parse::<i64>() {
                return Ok((normalize_epoch_secs(raw_num), trimmed.to_string()));
            }
            let secs = parse_iso8601_utc_secs(trimmed)?;
            Ok((secs, trimmed.to_string()))
        }
        other => Err(ForensicsError::InvalidTimestamp(other.to_string())),
    }
}

/// Normalize Unix timestamps expressed in either seconds or milliseconds to seconds.
fn normalize_epoch_secs(raw: i64) -> i64 {
    if raw.unsigned_abs() >= 100_000_000_000 {
        raw / 1_000
    } else {
        raw
    }
}

/// Pure-Rust RFC 3339 / ISO-8601 timestamp parser (`YYYY-MM-DDTHH:MM:SS[.fff](Z|+HH:MM|-HH:MM)`).
fn parse_iso8601_utc_secs(input: &str) -> Result<i64, ForensicsError> {
    let bytes = input.as_bytes();
    if bytes.len() < 19 {
        return Err(ForensicsError::InvalidTimestamp(input.to_string()));
    }
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || (bytes[10] != b'T' && bytes[10] != b't' && bytes[10] != b' ')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return Err(ForensicsError::InvalidTimestamp(input.to_string()));
    }

    let year = parse_digits_i64(input.get(0..4), input)?;
    let month = parse_digits_u32(input.get(5..7), input)?;
    let day = parse_digits_u32(input.get(8..10), input)?;
    let hour = parse_digits_u32(input.get(11..13), input)?;
    let minute = parse_digits_u32(input.get(14..16), input)?;
    let second = parse_digits_u32(input.get(17..19), input)?;

    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 60 {
        return Err(ForensicsError::InvalidTimestamp(input.to_string()));
    }
    let max_day = days_in_month(year, month);
    if day < 1 || day > max_day {
        return Err(ForensicsError::InvalidTimestamp(input.to_string()));
    }

    let mut pos = 19usize;
    // Skip optional fractional seconds (e.g., `.123456`).
    if pos < bytes.len() && bytes[pos] == b'.' {
        pos += 1;
        let frac_start = pos;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            pos += 1;
        }
        if pos == frac_start {
            return Err(ForensicsError::InvalidTimestamp(input.to_string()));
        }
    }

    // Parse timezone designator (`Z`, `+HH:MM`, `-HH:MM`, `+HHMM`, or empty UTC).
    let tz_offset_secs: i64 = if pos == bytes.len() {
        0
    } else if bytes[pos] == b'Z' || bytes[pos] == b'z' {
        if pos + 1 != bytes.len() {
            return Err(ForensicsError::InvalidTimestamp(input.to_string()));
        }
        0
    } else if bytes[pos] == b'+' || bytes[pos] == b'-' {
        let sign: i64 = if bytes[pos] == b'+' { 1 } else { -1 };
        let rest = input.get(pos + 1..).unwrap_or("");
        let (tz_h, tz_m) = if rest.len() == 5 && rest.as_bytes()[2] == b':' {
            (
                parse_digits_u32(rest.get(0..2), input)?,
                parse_digits_u32(rest.get(3..5), input)?,
            )
        } else if rest.len() == 4 {
            (
                parse_digits_u32(rest.get(0..2), input)?,
                parse_digits_u32(rest.get(2..4), input)?,
            )
        } else {
            return Err(ForensicsError::InvalidTimestamp(input.to_string()));
        };
        if tz_h > 23 || tz_m > 59 {
            return Err(ForensicsError::InvalidTimestamp(input.to_string()));
        }
        sign * (i64::from(tz_h) * 3_600 + i64::from(tz_m) * 60)
    } else {
        return Err(ForensicsError::InvalidTimestamp(input.to_string()));
    };

    let days = days_from_civil(year, month, day);
    let secs = days
        .checked_mul(86_400)
        .and_then(|d| d.checked_add(i64::from(hour) * 3_600))
        .and_then(|d| d.checked_add(i64::from(minute) * 60))
        .and_then(|d| d.checked_add(i64::from(second.min(59))))
        .and_then(|d| d.checked_sub(tz_offset_secs))
        .ok_or_else(|| ForensicsError::InvalidTimestamp(input.to_string()))?;

    Ok(secs)
}

fn parse_digits_u32(slice: Option<&str>, full: &str) -> Result<u32, ForensicsError> {
    let s = slice.ok_or_else(|| ForensicsError::InvalidTimestamp(full.to_string()))?;
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ForensicsError::InvalidTimestamp(full.to_string()));
    }
    s.parse::<u32>()
        .map_err(|_| ForensicsError::InvalidTimestamp(full.to_string()))
}

fn parse_digits_i64(slice: Option<&str>, full: &str) -> Result<i64, ForensicsError> {
    let s = slice.ok_or_else(|| ForensicsError::InvalidTimestamp(full.to_string()))?;
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ForensicsError::InvalidTimestamp(full.to_string()));
    }
    s.parse::<i64>()
        .map_err(|_| ForensicsError::InvalidTimestamp(full.to_string()))
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's civil-to-days algorithm returning days since 1970-01-01.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn okta_mfa_reset_and_session_chain_triggers_critical_t1556_t1078()
    -> Result<(), Box<dyn std::error::Error>> {
        let okta_json = json!([
            {
                "uuid": "okta-ev-1",
                "published": "2026-04-01T10:00:00.000Z",
                "eventType": "user.mfa.factor.deactivate",
                "actor": { "alternateId": "alice@corp.example" },
                "target": [{ "alternateId": "alice@corp.example" }],
                "client": {
                    "ipAddress": "198.51.100.20",
                    "geographicalContext": { "country": "US", "city": "Ashburn" }
                },
                "outcome": { "result": "SUCCESS" },
                "displayMessage": "User deactivated Okta Verify"
            },
            {
                "uuid": "okta-ev-2",
                "published": "2026-04-01T10:08:00.000Z",
                "eventType": "user.session.start",
                "actor": { "alternateId": "alice@corp.example" },
                "client": {
                    "ipAddress": "203.0.113.88",
                    "geographicalContext": { "country": "DE", "city": "Frankfurt" }
                },
                "outcome": { "result": "SUCCESS" }
            }
        ])
        .to_string();

        let timeline = ingest_audit_timeline(AuditLogSource::Okta, &okta_json)?;
        assert_eq!(timeline.events.len(), 2);
        assert_eq!(timeline.unique_actors, 1);
        assert_eq!(timeline.unique_source_ips, 2);

        let report = run_compromise_assessment(&timeline);
        assert!(report.findings.iter().any(|f| {
            f.severity == ForensicSeverity::Critical
                && f.attack_techniques.contains(&"T1556".to_string())
                && f.attack_techniques.contains(&"T1078".to_string())
        }));
        // Also detects US -> DE within 8 minutes as impossible location
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.title.contains("Impossible-location"))
        );
        assert!(report.risk_score >= 70);
        Ok(())
    }

    #[test]
    fn entra_id_oauth_consent_and_role_grant_detected_from_wrapped_value()
    -> Result<(), Box<dyn std::error::Error>> {
        let entra_json = json!({
            "value": [
                {
                    "id": "entra-1",
                    "activityDateTime": "2026-04-02T12:00:00Z",
                    "activityDisplayName": "Consent to application",
                    "initiatedBy": {
                        "user": {
                            "userPrincipalName": "bob@corp.example",
                            "ipAddress": "198.51.100.55"
                        }
                    },
                    "targetResources": [{ "displayName": "SyncHelperApp" }],
                    "result": "success",
                    "resultReason": "Granted Mail.Read offline_access"
                },
                {
                    "id": "entra-2",
                    "activityDateTime": "2026-04-02T12:05:00Z",
                    "activityDisplayName": "Add member to role",
                    "initiatedBy": {
                        "user": {
                            "userPrincipalName": "bob@corp.example",
                            "ipAddress": "198.51.100.55"
                        }
                    },
                    "targetResources": [{ "displayName": "Global Administrator" }],
                    "result": "success"
                }
            ]
        })
        .to_string();

        let timeline = ingest_audit_timeline(AuditLogSource::EntraId, &entra_json)?;
        assert_eq!(timeline.events.len(), 2);

        let report = run_compromise_assessment(&timeline);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.attack_techniques.contains(&"T1528".to_string()))
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.title.contains("Privilege escalation"))
        );
        assert!(
            report
                .attack_techniques_observed
                .contains(&"T1098".to_string())
        );
        Ok(())
    }

    #[test]
    fn github_jsonl_pat_creation_plus_mass_clone_and_multi_ip_burst()
    -> Result<(), Box<dyn std::error::Error>> {
        let base_ms: i64 = 1_775_000_000_000;
        let lines = [
            json!({
                "_document_id": "gh-1",
                "@timestamp": base_ms,
                "actor": "carol",
                "action": "personal_access_token.access_granted",
                "org": "acme",
                "actor_ip": "198.51.100.1"
            })
            .to_string(),
            json!({
                "_document_id": "gh-2",
                "@timestamp": base_ms + 60_000,
                "actor": "carol",
                "action": "git.clone",
                "repo": "acme/payments",
                "actor_ip": "198.51.100.2"
            })
            .to_string(),
            json!({
                "_document_id": "gh-3",
                "@timestamp": base_ms + 120_000,
                "actor": "carol",
                "action": "git.clone",
                "repo": "acme/auth-core",
                "actor_ip": "198.51.100.3"
            })
            .to_string(),
            json!({
                "_document_id": "gh-4",
                "@timestamp": base_ms + 180_000,
                "actor": "carol",
                "action": "repo.download_zip",
                "repo": "acme/infra-terraform",
                "actor_ip": "198.51.100.3"
            })
            .to_string(),
        ]
        .join("\n");

        let timeline = ingest_audit_timeline(AuditLogSource::GitHub, &lines)?;
        assert_eq!(timeline.events.len(), 4);

        let report = run_compromise_assessment(&timeline);
        assert!(report.findings.iter().any(|f| {
            f.severity == ForensicSeverity::Critical
                && f.title.contains("mass repository clone")
                && f.attack_techniques.contains(&"T1098".to_string())
        }));
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.title.contains("Multi-IP activity burst"))
        );
        Ok(())
    }

    #[test]
    fn enforces_audit_log_size_bounds_and_rejects_empty_input() {
        assert!(matches!(
            ingest_audit_timeline(AuditLogSource::Okta, "   \n "),
            Err(ForensicsError::EmptyInput)
        ));
        let huge = " ".repeat(MAX_AUDIT_LOG_BYTES + 1);
        assert!(matches!(
            ingest_audit_timeline(AuditLogSource::GitHub, &huge),
            Err(ForensicsError::InputTooLarge { .. })
        ));
    }

    #[test]
    fn computes_purple_mttd_percentiles_and_blind_spots() {
        let sims = vec![
            PurpleSimulationEvent {
                simulation_id: "sim-1".to_string(),
                attack_technique_id: "T1098".to_string(),
                technique_name: "Account Manipulation".to_string(),
                executed_at_secs: 1_000,
                detected_at_secs: Some(1_030), // 30s
                alert_source: Some("siem".to_string()),
            },
            PurpleSimulationEvent {
                simulation_id: "sim-2".to_string(),
                attack_technique_id: "T1098".to_string(),
                technique_name: "Account Manipulation".to_string(),
                executed_at_secs: 2_000,
                detected_at_secs: Some(2_090), // 90s
                alert_source: Some("siem".to_string()),
            },
            PurpleSimulationEvent {
                simulation_id: "sim-3".to_string(),
                attack_technique_id: "T1556".to_string(),
                technique_name: "Modify Authentication Process".to_string(),
                executed_at_secs: 3_000,
                detected_at_secs: Some(3_300), // 300s
                alert_source: Some("edr".to_string()),
            },
            PurpleSimulationEvent {
                simulation_id: "sim-4".to_string(),
                attack_technique_id: "T1528".to_string(),
                technique_name: "Steal Application Access Token".to_string(),
                executed_at_secs: 4_000,
                detected_at_secs: None,
                alert_source: None,
            },
        ];

        let report = compute_purple_mttd(&sims);
        assert_eq!(report.total_simulations, 4);
        assert_eq!(report.detected_simulations, 3);
        assert_eq!(report.missed_simulations, 1);
        assert!((report.detection_rate - 0.75).abs() < 1e-9);
        assert_eq!(report.median_mttd_secs, Some(90.0));
        assert_eq!(report.p95_mttd_secs, Some(300.0));
        assert_eq!(report.blind_spots, vec!["T1528".to_string()]);
        assert_eq!(report.per_technique.len(), 3);
        assert!(report.per_technique[0].is_blind_spot);
        assert_eq!(report.per_technique[0].attack_technique_id, "T1528");
    }

    #[test]
    fn parses_iso8601_timezone_offsets_leap_years_and_empty_purple_mttd()
    -> Result<(), Box<dyn std::error::Error>> {
        let leap_utc = parse_iso8601_utc_secs("2024-02-29T00:00:00Z")?;
        let leap_plus_two = parse_iso8601_utc_secs("2024-02-29T02:00:00+02:00")?;
        assert_eq!(leap_utc, leap_plus_two);

        // 2025 is not a leap year
        assert!(parse_iso8601_utc_secs("2025-02-29T00:00:00Z").is_err());

        let empty_mttd = compute_purple_mttd(&[]);
        assert_eq!(empty_mttd.total_simulations, 0);
        assert_eq!(empty_mttd.detection_rate, 0.0);
        assert_eq!(empty_mttd.median_mttd_secs, None);
        assert_eq!(empty_mttd.p95_mttd_secs, None);
        assert!(empty_mttd.blind_spots.is_empty());
        Ok(())
    }

    #[test]
    fn parses_i64_min_timestamp_without_overflow_panic() -> Result<(), Box<dyn std::error::Error>> {
        let payload = json!([
            {
                "_document_id": "gh-min-num",
                "@timestamp": i64::MIN,
                "actor": "alice",
                "action": "git.clone",
                "repo": "acme/core",
                "actor_ip": "198.51.100.10"
            },
            {
                "_document_id": "gh-min-str",
                "@timestamp": i64::MIN.to_string(),
                "actor": "alice",
                "action": "git.clone",
                "repo": "acme/core",
                "actor_ip": "198.51.100.10"
            }
        ])
        .to_string();

        let timeline = ingest_audit_timeline(AuditLogSource::GitHub, &payload)?;
        assert_eq!(timeline.events.len(), 2);
        assert_eq!(timeline.events[0].timestamp_secs, i64::MIN / 1_000);
        assert_eq!(timeline.events[1].timestamp_secs, i64::MIN / 1_000);

        let report = run_compromise_assessment(&timeline);
        assert_eq!(report.events_analyzed, 2);
        Ok(())
    }

    #[test]
    fn compromise_assessment_scales_linearly_for_5000_single_actor_events()
    -> Result<(), Box<dyn std::error::Error>> {
        let base_ts: i64 = 1_775_000_000;
        let mut events = Vec::with_capacity(5_000);
        for i in 0..5_000usize {
            let action = match i % 4 {
                0 => "user.mfa.factor.deactivate",
                1 => "user.session.start",
                2 => "personal_access_token.access_granted",
                _ => "git.clone",
            };
            let country = if i % 2 == 0 {
                "US/Ashburn"
            } else {
                "DE/Frankfurt"
            };
            let ip = format!("198.51.{}.{}", (i / 250) % 250, (i % 250) + 1);
            events.push(NormalizedAuditEvent {
                event_id: format!("ev-{i:05}"),
                source: AuditLogSource::Okta,
                timestamp_secs: base_ts + i64::try_from(i / 4)?,
                timestamp_raw: (base_ts + i64::try_from(i / 4)?).to_string(),
                actor: "burst-actor@corp.example".to_string(),
                action: action.to_string(),
                target: Some(format!("acme/repo-{}", i % 20)),
                source_ip: Some(ip),
                location: Some(country.to_string()),
                outcome: AuditOutcome::Success,
                detail: None,
            });
        }

        let timeline = ForensicTimeline {
            source: AuditLogSource::Okta,
            events,
            earliest_timestamp_secs: Some(base_ts),
            latest_timestamp_secs: Some(base_ts + 1_249),
            unique_actors: 1,
            unique_source_ips: 5_000,
            parse_warnings: Vec::new(),
        };

        let started = std::time::Instant::now();
        let report = run_compromise_assessment(&timeline);
        let elapsed = started.elapsed();

        assert!(
            elapsed < std::time::Duration::from_secs(1),
            "expected 5,000 single-actor events to finish in <1s, took {elapsed:?}"
        );
        assert_eq!(report.events_analyzed, 5_000);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.title.contains("MFA factor reset/disable followed by"))
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.title.contains("mass repository clone"))
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.title.contains("Impossible-location"))
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.title.contains("Multi-IP activity burst"))
        );
        Ok(())
    }
}
