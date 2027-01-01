//! The path a finding takes into the store: a validated draft, cited evidence checked in code,
//! an L3 proof run by the harness, then one write that records the verdict. A finding that fails
//! a gate is stored as dismissed with the reason; a draft missing an id, a CWE or CVSS metrics is
//! an error and stores nothing.

use protect::AgentVaultBroker;
use proxy::authz::{roles, saved_config};
use std::borrow::Cow;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use domain::blobs::{BlobError, BlobStore};
use domain::{
    CvssV4Metrics, FindingEvidenceRecord, FindingLane, FindingRecord, FindingTriageRecord,
    HeaderList, MachineResult, PocReplayRecord, ProofManifest, ProvenFinding, ProvenWrite, Role,
    StoreError, TrafficRecord, TrafficScheme, TrafficState, VerdictSource, WorkspaceStore,
    compute_finding_fingerprint, severity_label,
};
use policy::ScopePolicy;
use proxy::browser::find_chromium;
use proxy::{AccountLogin, Caller, SentAs, Upstream, account_login, two_rules_named};
use serde::Deserialize;
use serde_json::Value;
use thiserror::Error;
use url::Position;

use crate::auth_diff::RunLogins;
use crate::evidence::{EvidenceClaim, check_evidence, check_traffic_matches_target};
use crate::verifier::access::{Shown, is_access_control};
use crate::verifier::acting::Acting;
use crate::verifier::{
    DismissalReason, FindingStage, Oracle, PocProof, PocRequest, ProofLevel, ProofReport,
    ProxyRoute, RetestCheck, SavedAccounts, ScriptHistory, VerifyError, Victim, check_filled_in,
    control_fit, delay_not_refuted, is_framing_header, look_at_access, run_proof_in,
    shown_beyond_echo, shown_beyond_status,
};

const MAX_ID_CHARS: usize = 128;
const MAX_TITLE_CHARS: usize = 300;
const MAX_TEXT_CHARS: usize = 8_000;

/// Every problem with a draft, so a caller can fix them in one pass.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("invalid finding: {}", problems.join("; "))]
pub struct DraftError {
    pub problems: Vec<String>,
}

/// A finding as a model proposes it. No field has a default: identity, class and the metrics
/// that determine severity must come from the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingDraft {
    pub id: String,
    pub title: String,
    /// Normalised `CWE-<n>`.
    pub cwe: String,
    pub metrics: CvssV4Metrics,
    pub summary: String,
    /// What was checked that could show this is a false positive. Required to pass L2.
    pub counterevidence: Option<Counterevidence>,
}

/// Counterevidence is the negative control as it was run: the History exchange and what it
/// showed. Free text is not enough, so anything else parses as none.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Counterevidence {
    pub control_traffic_id: i64,
    pub note: String,
}

pub(crate) fn normalize_cwe(raw: &str) -> Option<String> {
    let upper = raw.trim().to_ascii_uppercase();
    let digits = upper.strip_prefix("CWE-")?;
    let n: u32 = digits
        .parse()
        .ok()
        .filter(|n| *n > 0 && digits.len() <= 6)?;
    Some(format!("CWE-{n}"))
}

impl TryFrom<&Value> for FindingDraft {
    type Error = DraftError;

    fn try_from(v: &Value) -> Result<Self, DraftError> {
        let mut problems = Vec::new();
        let mut text = |key: &str, max: usize, required: bool| -> Option<String> {
            match v.get(key).and_then(Value::as_str).map(str::trim) {
                Some(s) if !s.is_empty() && s.chars().count() <= max => Some(s.to_string()),
                Some(s) if s.chars().count() > max => {
                    problems.push(format!("'{key}' is longer than {max} characters"));
                    None
                }
                _ => {
                    if required {
                        problems.push(format!("missing '{key}'"));
                    }
                    None
                }
            }
        };
        let id = text("finding_id", MAX_ID_CHARS, true);
        let title = text("title", MAX_TITLE_CHARS, true);
        let cwe_raw = text("cwe", 32, true);
        let summary = text("summary", MAX_TEXT_CHARS, false);

        let counterevidence = v
            .get("counterevidence")
            .and_then(|c| Counterevidence::deserialize(c).ok())
            .filter(|c| !c.note.trim().is_empty());
        if counterevidence
            .as_ref()
            .is_some_and(|c| c.note.chars().count() > MAX_TEXT_CHARS)
        {
            problems.push(format!(
                "'counterevidence.note' is longer than {MAX_TEXT_CHARS} characters"
            ));
        }
        if let Some(id) = &id
            && !id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            problems.push("'finding_id' may only contain letters, digits, '-', '_' and '.'".into());
        }
        let cwe = cwe_raw.and_then(|raw| {
            let parsed = normalize_cwe(&raw);
            if parsed.is_none() {
                problems.push(format!("'cwe' must look like CWE-79, got '{raw}'"));
            }
            parsed
        });
        let metrics = match v.get("cvss_metrics") {
            None => {
                problems.push("missing 'cvss_metrics'".to_string());
                None
            }
            Some(m) => match CvssV4Metrics::try_from(m) {
                Ok(m) => Some(m),
                Err(e) => {
                    problems.extend(e.problems.into_iter().map(|p| format!("cvss_metrics: {p}")));
                    None
                }
            },
        };
        match (id, title, cwe, metrics) {
            (Some(id), Some(title), Some(cwe), Some(metrics)) if problems.is_empty() => Ok(Self {
                id,
                title,
                cwe,
                metrics,
                summary: summary.unwrap_or_default(),
                counterevidence,
            }),
            _ => Err(DraftError { problems }),
        }
    }
}

/// A `verify_poc` tool call, parsed. The roles name credentials a caller may attach to the
/// attack and control requests; the gate itself never sees secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSubmission {
    pub draft: FindingDraft,
    pub proof: PocProof,
    pub evidence: EvidenceClaim,
    pub attack_role: Option<String>,
    pub control_role: Option<String>,
}

/// What [`ParsedSubmission::apply_roles`] put on a proof.
#[derive(Debug)]
pub struct ProofRoles {
    /// Sends the proof: it fills in the handles of the named roles and no other role's.
    pub vault: AgentVaultBroker,
    /// Says which role each request is sent as, and whose session looks over.
    pub note: String,
    /// As whom the attack was sent, for the ledger of tries: unknown when no role was named
    /// for it.
    pub tried_as: Role,
}

impl ParsedSubmission {
    /// Put the credentials of the roles the call names on the attack and the control.
    ///
    /// # Errors
    /// A role that cannot be used on its request, or one that sends a header the call also
    /// sets. Nothing may be sent then.
    pub fn apply_roles(
        &mut self,
        store: &WorkspaceStore,
        vault: &AgentVaultBroker,
    ) -> Result<ProofRoles, String> {
        put_roles(
            &mut self.proof,
            self.attack_role.as_deref(),
            self.control_role.as_deref(),
            store,
            vault,
        )
    }
}

/// [`ParsedSubmission::apply_roles`] on a proof that came from no call.
fn put_roles(
    proof: &mut PocProof,
    attack_role: Option<&str>,
    control_role: Option<&str>,
    store: &WorkspaceStore,
    vault: &AgentVaultBroker,
) -> Result<ProofRoles, String> {
    let mut granted = Vec::new();
    let mut notes = Vec::new();
    let mut tried_as = Role::Unknown;
    for (side, request, name) in [
        ("attack", &mut proof.attack, attack_role),
        ("control", &mut proof.control, control_role),
    ] {
        let Some(name) = name else { continue };
        let role = roles::apply(store, vault, name, &request.url)?;
        let role_name = role.name.clone();
        role.refuse_conflict(
            request
                .headers
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str())),
        )?;
        let expired = if role.expired() {
            " (its session looks expired)"
        } else {
            ""
        };
        notes.push(format!("{side} sent as {}{expired}", role.name));
        if side == "attack" {
            tried_as = if role.name == roles::ANONYMOUS {
                Role::Anonymous
            } else {
                Role::Named(role.name)
            };
        }
        request.account = role
            .account
            .as_ref()
            .map(|account| account.name().to_string());
        if !role.headers.is_empty() {
            let sent_as = match side {
                "attack" => &mut proof.sent_as.attack,
                _ => &mut proof.sent_as.control,
            };
            *sent_as = Some(role_name);
        }
        granted.extend(request.put_role(role.headers));
    }
    if let Some(victim) = &mut proof.victim {
        if victim.role.trim().eq_ignore_ascii_case(roles::ANONYMOUS) {
            return Err(format!(
                "victim_role names the account the data belongs to, and '{}' is none; \
                 nothing was sent",
                roles::ANONYMOUS
            ));
        }
        let role = roles::apply(store, vault, &victim.role, &proof.attack.url)
            .map_err(|e| format!("victim_role: {e}"))?;
        let expired = if role.expired() {
            " (its session looks expired)"
        } else {
            ""
        };
        notes.push(format!("victim is {}{expired}", role.name));
        granted.extend(role.headers.iter().map(|(_, handle)| handle.clone()));
        victim.headers = role.headers.into_iter().collect();
        victim.account = role.account.map(|account| account.name().to_string());
        victim.attacker = match &tried_as {
            Role::Named(name) => Some(name.clone()),
            Role::Anonymous | Role::Unknown => None,
        };
        victim.role = role.name;
    }
    let handles: Vec<&str> = granted.iter().map(String::as_str).collect();
    Ok(ProofRoles {
        vault: vault.granting(&handles),
        note: notes.join(", "),
        tried_as,
    })
}

fn request_part(
    v: &Value,
    key: &str,
    problems: &mut Vec<String>,
) -> Option<(PocRequest, Option<String>)> {
    let Some(Value::Object(obj)) = v.get(key) else {
        problems.push(format!("missing '{key}' request object"));
        return None;
    };
    let mut obj = obj.clone();
    if obj.contains_key("account") {
        problems.push(format!(
            "{key}.account cannot be set; name the role to send as in 'role'"
        ));
    }
    let role = match obj.remove("role") {
        None | Some(Value::Null) => None,
        Some(Value::String(r)) => Some(r),
        Some(_) => {
            problems.push(format!("{key}.role must be a string"));
            None
        }
    };
    match serde_json::from_value::<PocRequest>(Value::Object(obj)) {
        Ok(req) => Some((req, role)),
        Err(e) => {
            problems.push(format!("{key}: {e}"));
            None
        }
    }
}

/// Parse the arguments of a `verify_poc` call: `finding_id`, `title`, `cwe`, `cvss_metrics`,
/// `summary`, `counterevidence`, `attack`, `control`, `oracle` and `evidence`. Every problem is
/// reported at once.
pub fn parse_submission(args: &Value) -> Result<ParsedSubmission, DraftError> {
    let mut problems = Vec::new();
    let draft = match FindingDraft::try_from(args) {
        Ok(d) => Some(d),
        Err(e) => {
            problems.extend(e.problems);
            None
        }
    };
    let attack = request_part(args, "attack", &mut problems);
    let control = request_part(args, "control", &mut problems);
    let oracle = match args.get("oracle") {
        None => {
            problems.push("missing 'oracle'".to_string());
            None
        }
        Some(o) => match serde_json::from_value::<Oracle>(o.clone()) {
            Ok(o) => Some(o),
            Err(e) => {
                problems.push(format!("oracle: {e}"));
                None
            }
        },
    };
    let expected_control_status = match args.get("expected_control_status") {
        None | Some(Value::Null) => None,
        Some(v) => match v.as_u64().and_then(|n| u16::try_from(n).ok()) {
            Some(n) if (100..=599).contains(&n) => Some(n),
            _ => {
                problems.push("'expected_control_status' must be an HTTP status".to_string());
                None
            }
        },
    };
    let victim = match args.get("victim_role") {
        None | Some(Value::Null) => None,
        Some(Value::String(role)) if !role.trim().is_empty() => Some(role.trim().to_string()),
        Some(_) => {
            problems.push("'victim_role' must be a role's name".to_string());
            None
        }
    };
    let evidence = match args.get("evidence") {
        None => {
            problems.push("missing 'evidence'".to_string());
            None
        }
        Some(e) => match serde_json::from_value::<EvidenceClaim>(e.clone()) {
            Ok(e) => Some(e),
            Err(e) => {
                problems.push(format!("evidence: {e}"));
                None
            }
        },
    };
    match (draft, attack, control, oracle, evidence) {
        (
            Some(draft),
            Some((attack, attack_role)),
            Some((control, control_role)),
            Some(oracle),
            Some(evidence),
        ) if problems.is_empty() => Ok(ParsedSubmission {
            proof: PocProof {
                expected_control_status,
                sent_as: Default::default(),
                attack,
                control,
                oracle,
                // No other weakness is judged by whose data came back.
                victim: victim
                    .filter(|_| is_access_control(&draft.cwe))
                    .map(|role| Victim {
                        role,
                        headers: std::collections::BTreeMap::new(),
                        account: None,
                        attacker: None,
                    }),
            },
            draft,
            evidence,
            attack_role,
            control_role,
        }),
        _ => Err(DraftError { problems }),
    }
}

/// What a proof has to show before findings of a weakness are verified, beyond an oracle that
/// holds. A CWE that is not in the table falls under the general rule of [`missing`].
const NEEDED_PROOF: [(&str, NeededProof); 12] = [
    ("CWE-79", NeededProof::ScriptRan),
    ("CWE-80", NeededProof::ScriptRan),
    ("CWE-83", NeededProof::ScriptRan),
    ("CWE-87", NeededProof::ScriptRan),
    ("CWE-77", NeededProof::ServerWork),
    ("CWE-78", NeededProof::ServerWork),
    ("CWE-89", NeededProof::ServerWork),
    ("CWE-94", NeededProof::ServerWork),
    ("CWE-95", NeededProof::ServerWork),
    ("CWE-564", NeededProof::ServerWork),
    ("CWE-917", NeededProof::ServerWork),
    ("CWE-1336", NeededProof::ServerWork),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NeededProof {
    /// The oracle includes `script_executed`.
    ScriptRan,
    /// The oracle includes `computed` or `timed`.
    ServerWork,
}

impl NeededProof {
    fn of(cwe: &str) -> Option<Self> {
        NEEDED_PROOF
            .iter()
            .find(|(of, _)| *of == cwe)
            .map(|(_, needed)| *needed)
    }

    fn shown_by(self, proof: &PocProof, report: &ProofReport) -> bool {
        match self {
            Self::ScriptRan => report.attack.script_ran == Some(true),
            Self::ServerWork => proof.oracle.asks_server_work(),
        }
    }

    /// Why a finding whose proof held stays open, and what would verify it.
    const fn note(self) -> &'static str {
        match self {
            Self::ScriptRan => {
                "The oracle held on the attack and its replay and not on the control, but it does \
                 not show that the script ran. To verify an XSS, submit it with a script_executed \
                 oracle, which needs Chrome, Chromium, Edge or Brave installed. An XSS that is \
                 stored first, or that needs a click, cannot be verified this way and stays open."
            }
            Self::ServerWork => {
                "Not verified: an injection is shown by what the server computed. Send \
                 {{calc_a}}*{{calc_b}} where the injected code runs, with a computed oracle, or a \
                 delay of {{delay_s}} seconds with a timed oracle. An injection that answers only \
                 true or false stays open."
            }
        }
    }
}

const SLOW_UNDELAYED_NOTE: &str = "Not verified: each delayed answer took the delay asked for, but \
    the answer without a delay was slow too, so the delay is not shown and not ruled out. Submit \
    it again when the server answers quickly.";

const STATUS_ONLY_NOTE: &str = "Not verified: a status code alone does not show the flaw. Add a \
    body_regex or header_regex that matches what the flaw gave away.";

const ECHO_NOTE: &str = "Not verified: the text that matched came from the request itself, so a \
    page that only repeats its input would match too. Match text that only the flaw can produce, \
    such as the content of a file or a value the server computed.";

const REDIRECT_NOTE: &str = "Not verified: an open redirect is shown only by where the answer \
    sends the visitor. Add a header_regex on Location that matches a 3xx to another host, one the \
    attack sent.";

/// Why a proof that held does not verify a finding of `cwe`; `None` when it does.
fn missing(
    cwe: &str,
    proof: &PocProof,
    report: &ProofReport,
) -> Result<Option<&'static str>, VerifyError> {
    if let Some(needed) = NeededProof::of(cwe) {
        return Ok((!needed.shown_by(proof, report)).then(|| needed.note()));
    }
    // An open redirect is shown by its `Location` and nothing else.
    if cwe == "CWE-601" {
        let shown = proof.oracle.reads_location() && shown_beyond_echo(proof, cwe, report)?;
        return Ok((!shown).then_some(REDIRECT_NOTE));
    }
    if !shown_beyond_status(proof, report)? {
        return Ok(Some(STATUS_ONLY_NOTE));
    }
    Ok((!shown_beyond_echo(proof, cwe, report)?).then_some(ECHO_NOTE))
}

/// Why a finding stays open when its script oracle had no browser to run in.
const NO_BROWSER_NOTE: &str = "Whether the script runs was not checked: a script_executed oracle \
    needs Chrome, Chromium, Edge or Brave, and none is installed. Install one, then submit the \
    finding again.";

/// What the gate decided, and the stored record.
#[derive(Debug, Clone)]
pub enum GateOutcome {
    /// L3 reached; the finding is stored as verified.
    Verified {
        finding: FindingRecord,
        report: ProofReport,
        /// What to say when a person judged the finding: nothing of it was changed.
        person: Option<String>,
    },
    /// The proof held but is not of the kind this weakness needs, or that kind could not be run
    /// here. The finding is stored open at L2, or left as it is when it was already verified or
    /// decided by hand.
    Open {
        finding: FindingRecord,
        /// What is missing, as stored with the finding.
        note: Cow<'static, str>,
        person: Option<String>,
    },
    /// A gate failed; the finding is stored as dismissed with `reason`.
    Dismissed {
        finding: FindingRecord,
        reason: DismissalReason,
        /// The proof report when the PoC ran, `None` when an earlier gate stopped it.
        report: Option<ProofReport>,
        person: Option<String>,
    },
}

impl GateOutcome {
    /// The stored record.
    #[must_use]
    pub const fn finding(&self) -> &FindingRecord {
        match self {
            Self::Verified { finding, .. }
            | Self::Open { finding, .. }
            | Self::Dismissed { finding, .. } => finding,
        }
    }

    /// A short, serializable verdict for a tool result.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let mut verdict = self.result_json();
        if let Some(said) = self.person() {
            verdict["person_verdict"] = Value::String(said.to_string());
        }
        verdict
    }

    /// What to say when a person judged the finding.
    #[must_use]
    pub fn person(&self) -> Option<&str> {
        match self {
            Self::Verified { person, .. }
            | Self::Open { person, .. }
            | Self::Dismissed { person, .. } => person.as_deref(),
        }
    }

    fn result_json(&self) -> Value {
        match self {
            Self::Verified {
                finding, report, ..
            } => serde_json::json!({
                "stage": FindingStage::Verified.as_str(),
                "finding_id": finding.id,
                "poe_level": report.level.as_str(),
                "severity": finding.severity,
                "attack_status": report.attack.status,
                "control_status": report.control.as_ref().map(|c| c.status),
                "curl": report.curl_command,
            }),
            Self::Open { finding, note, .. } => serde_json::json!({
                "stage": FindingStage::Candidate.as_str(),
                "finding_id": finding.id,
                "poe_level": ProofLevel::L2Evidence.as_str(),
                "note": note,
            }),
            Self::Dismissed {
                finding,
                reason,
                report,
                ..
            } => serde_json::json!({
                "stage": FindingStage::Dismissed.as_str(),
                "finding_id": finding.id,
                "reason": reason,
                "note": reason.note(),
                "scripts_note": report.as_ref().and_then(ProofReport::scripts_note),
            }),
        }
    }
}

#[derive(Debug, Error)]
pub enum GateError {
    #[error(transparent)]
    Draft(#[from] DraftError),
    #[error("proof could not run: {0}")]
    Verify(#[from] VerifyError),
    #[error("finding id '{0}' already belongs to a different finding; choose another id")]
    IdInUse(String),
    #[error(
        "a verified finding keeps its proof artifacts as blobs, and no blob store is available"
    )]
    NoBlobStore,
    #[error("could not store the finding: {0}")]
    Store(#[from] StoreError),
    #[error("could not store the proof artifacts: {0}")]
    Blob(#[from] BlobError),
    #[error("could not serialize proof artifacts: {0}")]
    Serde(#[from] serde_json::Error),
}

/// Where the gate reads from and writes to.
#[derive(Debug)]
pub struct GateContext<'a> {
    pub policy: &'a ScopePolicy,
    pub store: &'a WorkspaceStore,
    pub blobs: Option<&'a BlobStore>,
    /// Root that `code_refs` are read from, through the confined filesystem capability.
    pub repo_root: Option<&'a Path>,
    pub proxy: Option<ProxyRoute<'a>>,
    /// Fills in the `{{vault:...}}` handles of the proof's requests.
    pub vault: Option<&'a protect::AgentVaultBroker>,
    /// Signs in the accounts the proof's requests are sent as, within one run's budget.
    pub logins: &'a RunLogins,
    pub now_ms: i64,
}

impl<'a> GateContext<'a> {
    /// Where the page of a script oracle gets the scripts it loads.
    fn scripts(&self) -> Option<ScriptHistory<'a>> {
        let store = self.store;
        self.blobs.map(|blobs| ScriptHistory { store, blobs })
    }
}

fn record(
    draft: &FindingDraft,
    severity: &str,
    stage: FindingStage,
    proof: &PocProof,
    claim: &EvidenceClaim,
    curl: Option<String>,
    now_ms: i64,
) -> FindingRecord {
    FindingRecord {
        id: draft.id.clone(),
        title: draft.title.clone(),
        severity: severity.to_string(),
        vuln_class: draft.cwe.clone(),
        status: stage.as_str().to_string(),
        asset_id: None,
        traffic_id: claim.traffic_ids.first().copied(),
        summary: draft.summary.clone(),
        poc_script: curl.or_else(|| Some(proof.attack.to_curl_command())),
        created_at_ms: now_ms,
    }
}

/// Run the gates for `draft` in order (evidence, counterevidence, PoC) and store the verdict.
///
/// An `Err` means nothing was decided: the draft was invalid, the proof could not run (policy
/// denial, transport failure, bad spec) or a write failed. An XSS whose script oracle has no
/// browser to run in is stored open instead. The proof's three requests are sent
/// only after evidence and counterevidence pass.
pub async fn submit_finding(
    ctx: &GateContext<'_>,
    draft: &FindingDraft,
    proof: &PocProof,
    claim: &EvidenceClaim,
) -> Result<GateOutcome, GateError> {
    submit_finding_in(find_chromium(), ctx, draft, proof, claim).await
}

/// [`submit_finding`] with the browser a script oracle loads pages in.
async fn submit_finding_in(
    browser: Option<PathBuf>,
    ctx: &GateContext<'_>,
    draft: &FindingDraft,
    proof: &PocProof,
    claim: &EvidenceClaim,
) -> Result<GateOutcome, GateError> {
    let score = draft.metrics.score().map_err(|e| DraftError {
        problems: vec![e.to_string()],
    })?;
    let severity = severity_label(&score).to_string();
    // A control that holds a placeholder is no request History could hold.
    check_filled_in(proof)?;
    let fp = fingerprint(draft, proof);

    // The store never lets a failed proof overwrite a finding, nor a passing one take over a
    // finding that belongs to something else; it says so in the transaction that would write.
    let dismiss = |reason: DismissalReason, level: ProofLevel, report: Option<ProofReport>| {
        let mut finding = record(
            draft,
            &severity,
            FindingStage::Dismissed,
            proof,
            claim,
            None,
            ctx.now_ms,
        );
        let mut note = format!("Dismissed: {}", reason.note());
        if let Some(scripts) = report.as_ref().and_then(ProofReport::scripts_note) {
            note.push(' ');
            note.push_str(&scripts);
        }
        let write = match store_dismissed(ctx, &fp, &finding, &score.vector, &note, level) {
            Err(StoreError::FindingHeld { .. }) => {
                finding.id = format!("{}-dismissed-{}", draft.id, ctx.now_ms);
                store_dismissed(ctx, &fp, &finding, &score.vector, &note, level)?
            }
            write => write?,
        };
        let (finding, person) = stored(ctx, &write, finding)?;
        Ok::<_, StoreError>(GateOutcome::Dismissed {
            finding,
            reason,
            report,
            person,
        })
    };

    let mut evidence_errors = check_evidence(ctx.store, ctx.blobs, ctx.repo_root, claim)
        .err()
        .unwrap_or_default();
    if evidence_errors.is_empty() {
        evidence_errors
            .extend(check_traffic_matches_target(ctx.store, &proof.attack.url, claim).err());
    }
    if !evidence_errors.is_empty() {
        let why = evidence_errors
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ");
        return Ok(dismiss(
            DismissalReason::EvidenceMissing(why),
            ProofLevel::L1Claim,
            None,
        )?);
    }
    let mut untold = None;
    let refused = match &draft.counterevidence {
        Some(c) => match control_mismatch(ctx, c.control_traffic_id, proof, claim)? {
            Some(ControlDoubt::Mismatch(why)) => Some(DismissalReason::ControlMismatch(why)),
            Some(ControlDoubt::Untold(why)) => {
                untold = Some(why);
                None
            }
            None => None,
        },
        None => Some(DismissalReason::NoCounterevidence),
    };
    if let Some(reason) = refused {
        return Ok(dismiss(reason, ProofLevel::L1Claim, None)?);
    }

    // `curl` is the attack as the proof sent it, numbers filled in; `None` when none was sent.
    let hold_open = |note: Cow<'static, str>, curl: Option<String>, exchanges: &[(String, i64)]| {
        let finding = record(
            draft,
            &severity,
            FindingStage::Candidate,
            proof,
            claim,
            curl,
            ctx.now_ms,
        );
        let write = match store_open(ctx, &fp, &finding, &score.vector, claim, &note, exchanges) {
            // Verified or judged already: seen again, not proven; a person who called it fixed
            // is shown that.
            Err(StoreError::FindingHeld { id, same_bug: true }) => {
                let effect = ctx.store.note_machine_result(
                    &id,
                    MachineResult::Found,
                    VerdictSource::Proof,
                    &note,
                    ctx.now_ms,
                )?;
                return Ok(GateOutcome::Open {
                    finding: ctx.store.get_finding(&id)?.unwrap_or(finding),
                    note,
                    person: ctx.store.judged_reply(&id, effect)?,
                });
            }
            Err(StoreError::FindingHeld { id, .. }) => return Err(GateError::IdInUse(id)),
            write => write?,
        };
        let (finding, person) = stored(ctx, &write, finding)?;
        Ok(GateOutcome::Open {
            finding,
            note,
            person,
        })
    };

    if let Some(why) = untold {
        return hold_open(why.into(), None, &[]);
    }

    let acting = Acting::new(
        ctx.store,
        ctx.blobs,
        &ctx.logins.sessions,
        Caller::Agent(Arc::clone(&ctx.logins.budget)),
    );
    let (report, others) = match judge(browser, ctx, &draft.cwe, proof, &acting).await? {
        Judged::Held {
            why,
            curl,
            exchanges,
        } => return hold_open(why.note(), curl, &exchanges),
        Judged::Dismissed { reason, report } => {
            return Ok(dismiss(reason, ProofLevel::L1Claim, Some(*report))?);
        }
        Judged::Proven { report, others } => (*report, *others),
    };
    let finding = record(
        draft,
        &severity,
        FindingStage::Verified,
        proof,
        claim,
        Some(report.curl_command.clone()),
        ctx.now_ms,
    );
    let write = match store_verified(
        ctx,
        &fp,
        &finding,
        Some(&score.vector),
        claim,
        &report,
        &others,
    ) {
        Err(GateError::Store(StoreError::FindingHeld { id, .. })) => {
            return Err(GateError::IdInUse(id));
        }
        write => write?,
    };
    let (finding, person) = stored(ctx, &write, finding)?;
    Ok(GateOutcome::Verified {
        finding,
        report,
        person,
    })
}

/// Why a proof that could have held verifies nothing.
enum Why {
    /// Proving it would delete data: nothing was sent.
    Destroys,
    /// An account the proof signs in did not get in, or did not stay in.
    NotSignedIn(VerifyError),
    /// A script oracle had no browser to run in.
    NoBrowser,
    /// The undelayed answer of a timed proof was slow too.
    Slow,
    /// The proof held but is not of the kind the weakness needs: what is missing.
    Missing(&'static str),
    /// The control is another request, differing in these parts.
    Differs(String),
    /// Access control: whose data came back, or who else gets it, is not shown.
    Access(Cow<'static, str>),
}

impl Why {
    /// The note stored with the finding that is held open.
    fn note(self) -> Cow<'static, str> {
        match self {
            Self::Destroys => DESTRUCTIVE_PROOF_NOTE.into(),
            Self::NotSignedIn(error) => error.to_string().into(),
            Self::NoBrowser => NO_BROWSER_NOTE.into(),
            Self::Slow => SLOW_UNDELAYED_NOTE.into(),
            Self::Missing(note) => note.into(),
            Self::Differs(differ) => format!(
                "Not verified: the control is another request, differing in its {differ}. Send \
                 the attack again with only the payload changed."
            )
            .into(),
            Self::Access(note) => note,
        }
    }
}

/// What came of running a proof, before anything is stored.
enum Judged {
    Held {
        why: Why,
        /// The attack as it was sent; `None` when none was.
        curl: Option<String>,
        /// The History rows of the requests sent besides the proof's own.
        exchanges: Vec<(String, i64)>,
    },
    Dismissed {
        reason: DismissalReason,
        report: Box<ProofReport>,
    },
    Proven {
        report: Box<ProofReport>,
        others: Box<Others>,
    },
}

/// Send `proof` and decide what it shows of a finding of `cwe`. An `Err` means nothing was
/// decided. An agent's proof and a person's are judged here alike.
async fn judge(
    browser: Option<PathBuf>,
    ctx: &GateContext<'_>,
    cwe: &str,
    proof: &PocProof,
    acting: &Acting<'_>,
) -> Result<Judged, GateError> {
    let held = |why: Why, curl: Option<String>| {
        Ok(Judged::Held {
            why,
            curl,
            exchanges: Vec::new(),
        })
    };
    // The gate sends the attack twice. A second deletion finds nothing and would refute a
    // finding that is true, so none is sent.
    if proof.destroys() {
        return held(Why::Destroys, None);
    }

    // With no proxy named, the proof leaves as the workspace saved.
    let saved;
    let proxy = match ctx.proxy {
        Some(proxy) => proxy,
        None => {
            saved = Upstream::load(ctx.store).map_err(VerifyError::PolicyDenied)?;
            ProxyRoute::Direct(&saved)
        }
    };
    let ran = run_proof_in(
        browser,
        ctx.policy,
        proof,
        proxy,
        ctx.vault,
        Some(acting),
        ctx.scripts(),
    )
    .await;
    // Whatever was seen, it says nothing of the site if a session that gave it has ended.
    let ran = match ran {
        Ok(report) => acting.confirm_all(ctx.policy).await.map(|()| report),
        failed => failed,
    };
    let report = match ran {
        Err(error @ VerifyError::NotSignedIn { .. }) => {
            return held(Why::NotSignedIn(error), None);
        }
        Err(VerifyError::NoBrowser) if NeededProof::of(cwe) == Some(NeededProof::ScriptRan) => {
            return held(Why::NoBrowser, None);
        }
        ran => ran?,
    };
    let curl = || Some(report.curl_command.clone());
    if delay_not_refuted(proof, &report)? {
        return held(Why::Slow, curl());
    }
    if let Some(reason) = report.dismissal.clone() {
        return Ok(Judged::Dismissed {
            reason,
            report: Box::new(report),
        });
    }
    if let Some(note) = missing(cwe, proof, &report)? {
        return held(Why::Missing(note), curl());
    }
    let differed = match control_fit(proof) {
        Ok(differed) => differed,
        Err(differ) => return held(Why::Differs(differ), curl()),
    };
    // Access control: the answer has to show whose data came back, and that somebody without a
    // login does not get it.
    let mut accounts = None;
    let mut others = Others::default();
    if is_access_control(cwe) {
        let saved = SavedAccounts::of(saved_config(ctx.store));
        let looked = look_at_access(ctx, proof, &report, proxy, &saved, acting).await;
        let looked = match looked {
            Ok(looked) => acting.confirm_all(ctx.policy).await.map(|()| looked),
            failed => failed,
        };
        let looked = match looked {
            Err(error @ VerifyError::NotSignedIn { .. }) => {
                return held(Why::NotSignedIn(error), curl());
            }
            looked => looked?,
        };
        others.exchanges = looked.exchanges;
        match looked.shown {
            Shown::Flaw(what) => others.seen = Some(what),
            Shown::Held(note) => {
                return Ok(Judged::Held {
                    why: Why::Access(note),
                    curl: curl(),
                    exchanges: others.exchanges,
                });
            }
        }
        accounts = Some(saved);
    }
    // What a retest runs later: the attack, control and oracle that proved it.
    others.differed = differed;
    others.check = report
        .control
        .as_ref()
        .map(|control| {
            let mut check = RetestCheck::new(proof.clone(), control, &report.attack.scripts);
            check.accounts = accounts;
            serde_json::to_string(&check)
        })
        .transpose()
        .map_err(StoreError::from)?;
    Ok(Judged::Proven {
        report: Box::new(report),
        others: Box::new(others),
    })
}

/// Whether a finding held open with `note` had its proof sent.
pub(crate) fn proof_ran(note: &str) -> bool {
    note != DESTRUCTIVE_PROOF_NOTE && note != NO_BROWSER_NOTE
}

const DESTRUCTIVE_PROOF_NOTE: &str = "Not verified: proving this would send a request that \
    deletes data more than once, so nothing was sent. Send it once yourself and cite the \
    recorded exchange.";

/// Fingerprint of a finding: class, host and attack URL, so the same bug found twice shares one.
fn fingerprint(draft: &FindingDraft, proof: &PocProof) -> String {
    fingerprint_for(&draft.cwe, &proof.attack.method, &proof.attack.url)
}

/// [`fingerprint`] from a CWE, the method and the attacked URL.
pub(crate) fn fingerprint_for(cwe: &str, method: &str, attack_url: &str) -> String {
    let host = url::Url::parse(attack_url)
        .ok()
        .and_then(|u| u.host_str().map(ToString::to_string))
        .unwrap_or_else(|| "workspace".to_string());
    compute_finding_fingerprint(cwe, &host, &format!("{} {attack_url}", method.trim()))
}

/// Why History row `id` is not the control of `proof`, which is an answered exchange of the
/// control request as the gate will send it and not one of the attack's. `None` when it is.
fn control_mismatch(
    ctx: &GateContext<'_>,
    id: i64,
    proof: &PocProof,
    claim: &EvidenceClaim,
) -> Result<Option<ControlDoubt>, GateError> {
    let mismatch = |why: &str| Ok(Some(ControlDoubt::Mismatch(why.to_string())));
    let Some(row) = ctx.store.get_traffic_by_id(id)? else {
        return mismatch("History has no exchange with that id");
    };
    if row.state != TrafficState::Complete || row.status_code == 0 || row.response_body_cut() {
        return mismatch("it got no complete answer");
    }
    let mut headers = HeaderList::from_json(&row.request_headers_json)?;
    let body = match (&row.request_blob_hash, ctx.blobs) {
        (None, _) => Vec::new(),
        (Some(hash), Some(blobs)) => blobs.get(hash)?,
        // What was sent cannot be read, so nothing says it was the control.
        (Some(_), None) => return mismatch("its request body cannot be read"),
    };
    let as_recorded = headers.clone();
    // Which account a row was sent as, its headers no longer say: the login put its session on.
    if let Some(name) = &proof.control.account {
        let account = account_for(ctx, name, &proof.control.url);
        let shared = account.as_ref().and_then(AccountLogin::shared_rule_name);
        match account
            .as_ref()
            .map_or(SentAs::Untold, |account| account.sent_as(&mut headers))
        {
            SentAs::Same | SentAs::Nobody => {}
            SentAs::Other => return mismatch("it was sent as somebody else"),
            SentAs::Untold => {
                let next = shared.map_or_else(
                    || "Send the control again, then verify.".to_string(),
                    two_rules_named,
                );
                return Ok(Some(ControlDoubt::Untold(format!(
                    "Not verified: History cannot say whose session exchange {id} was sent \
                     with, so it cannot stand as the control sent as {name}. {next}"
                ))));
            }
        }
    }
    let mut sent = Sent {
        row: &row,
        headers,
        body: String::from_utf8_lossy(&body).into_owned(),
    };
    let differing = sent.differences(&proof.control, &proof.attack);
    if !differing.is_empty() {
        // A hook changes what `send_http` and the proxy send and never what a proof sends,
        // so no difference then says the control is another request.
        let hooks = request_hooks(ctx.store)?;
        if !hooks.is_empty() {
            return Ok(Some(ControlDoubt::Untold(format!(
                "Not verified: exchange {id} differs from the control in its {} while request \
                 hooks are on ({hooks}), which proofs do not run; switch them off, send the \
                 control again, then verify.",
                differing.join(", ")
            ))));
        }
        return mismatch(&format!("these parts differ: {}", differing.join(", ")));
    }
    // A redacted row can read as both requests; if it is cited as the attack's evidence, it
    // is the attack.
    let mut may_be_attack = claim.traffic_ids.contains(&id);
    if may_be_attack && let Some(name) = &proof.attack.account {
        sent.headers = as_recorded;
        may_be_attack = account_for(ctx, name, &proof.attack.url)
            .is_none_or(|account| account.sent_as(&mut sent.headers) != SentAs::Other);
    }
    if may_be_attack && sent.differences(&proof.attack, &proof.control).is_empty() {
        return mismatch("it is the attack's own exchange");
    }
    Ok(None)
}

/// The names of the workspace's request hooks that are on.
fn request_hooks(store: &WorkspaceStore) -> Result<String, StoreError> {
    let mut names = Vec::new();
    for hook in store.list_luau_hooks()? {
        if hook.enabled && hook.phase == "request" {
            names.push(hook.name);
        }
    }
    Ok(names.join(", "))
}

/// Why a cited exchange does not stand as the control.
enum ControlDoubt {
    Mismatch(String),
    /// History cannot say, so the finding is held rather than dismissed.
    Untold(String),
}

/// The account `name` as its login is taken up for `url`, when it can be.
fn account_for(ctx: &GateContext<'_>, name: &str, url: &str) -> Option<AccountLogin> {
    url::Url::parse(url)
        .ok()
        .and_then(|url| account_login(ctx.store, name, &url).ok().flatten())
}

/// Headers that say who is asking: a request that does not state one must not have carried it.
const CREDENTIAL_HEADERS: [&str; 5] = [
    "authorization",
    "cookie",
    "proxy-authorization",
    "x-api-key",
    "x-auth-token",
];

/// A History row's request.
struct Sent<'a> {
    row: &'a TrafficRecord,
    headers: HeaderList,
    body: String,
}

impl Sent<'_> {
    /// The parts in which this is not `request`. Headers only `other` states count too: they
    /// are what sets the two requests apart, so their absence is part of `request`.
    fn differences(&self, request: &PocRequest, other: &PocRequest) -> Vec<&'static str> {
        let method = self.row.method.eq_ignore_ascii_case(&request.method);
        let url = self.has_url(&request.url);
        // The gate leaves a stated `Host` out and asks for the URL's own.
        let host = url::Url::parse(&request.url).is_ok_and(|url| {
            url.host_str()
                .zip(url.port_or_known_default())
                .is_some_and(|(host, port)| proxy::asks_for_host(&self.headers, host, port))
        });
        let headers = request
            .headers
            .keys()
            .chain(other.headers.keys())
            .map(String::as_str)
            .chain(CREDENTIAL_HEADERS)
            .filter(|name| !is_framing_header(name))
            .all(|name| {
                let stated = request
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(name))
                    .map(|(_, v)| v);
                match (self.headers.get_joined(name), stated) {
                    (None, None) => true,
                    (Some(sent), Some(stated)) => same_value(&sent, stated),
                    _ => false,
                }
            });
        let wanted = request.body.as_deref().unwrap_or_default();
        let body = same_value(&self.body, wanted)
            || serde_json::from_str::<Value>(&self.body)
                .is_ok_and(|sent| serde_json::from_str::<Value>(wanted).is_ok_and(|b| sent == b));
        [
            (method, "method"),
            (url, "URL"),
            (host, "Host"),
            (headers, "headers"),
            (body, "body"),
        ]
        .into_iter()
        .filter_map(|(same, part)| (!same).then_some(part))
        .collect()
    }

    /// Whether this went to `wanted` as the gate sends it. The row's path is compared as it was
    /// sent: `/a/../b` is not the request for `/b`.
    fn has_url(&self, wanted: &str) -> bool {
        let Ok(wanted) = url::Url::parse(wanted) else {
            return false;
        };
        let scheme = match self.row.scheme {
            TrafficScheme::Http => "http",
            TrafficScheme::Https => "https",
            // Rows that never recorded a scheme cannot disagree about it.
            TrafficScheme::Unknown => wanted.scheme(),
        };
        let Ok(server) = url::Url::parse(&format!("{scheme}://{}", self.row.host)) else {
            return false;
        };
        server[..Position::BeforePath] == wanted[..Position::BeforePath]
            && same_value(
                &comparable_path(&self.row.path),
                &comparable_path(&wanted[Position::BeforePath..Position::AfterQuery]),
            )
    }
}

/// `path` with vault handles as `Url` writes them (History keeps their braces) and percent
/// escapes in one case.
fn comparable_path(path: &str) -> String {
    upper_percent_hex(
        &path
            .replace("{{vault:", "%7B%7Bvault:")
            .replace("}}", "%7D%7D"),
    )
}

/// `url` with the two digits of every percent escape in upper case: `%c3` and `%C3` are the
/// same byte.
fn upper_percent_hex(url: &str) -> String {
    let mut escaped = 0;
    url.chars()
        .map(|c| {
            if c == '%' {
                escaped = 2;
                c
            } else if escaped > 0 {
                escaped -= 1;
                c.to_ascii_uppercase()
            } else {
                c
            }
        })
        .collect()
}

/// Whether what History holds can be `wanted`: the same text, or the same around the parts
/// that were redacted. A vault handle names one credential, so it must be the same handle.
fn same_value(stored: &str, wanted: &str) -> bool {
    let mut parts = stored.split("[REDACTED]");
    let first = parts.next().unwrap_or_default();
    let Some(mut part) = parts.next() else {
        return stored == wanted;
    };
    let Some(mut rest) = wanted.strip_prefix(first) else {
        return false;
    };
    for next in parts {
        let Some(at) = rest.find(part) else {
            return false;
        };
        rest = &rest[at + part.len()..];
        part = next;
    }
    rest.ends_with(part)
}

fn store_dismissed(
    ctx: &GateContext<'_>,
    fingerprint: &str,
    finding: &FindingRecord,
    vector: &str,
    note: &str,
    level: ProofLevel,
) -> Result<ProvenWrite, StoreError> {
    ctx.store.record_gated_finding(&ProvenFinding {
        finding,
        cvss4_vector: Some(vector),
        lane: FindingLane::Refuted,
        triage: &FindingTriageRecord {
            finding_id: finding.id.clone(),
            fingerprint: fingerprint.to_string(),
            poe_level: level.as_str().to_string(),
            triage_status: "pending".to_string(),
            verification_note: note.to_string(),
            updated_at_ms: ctx.now_ms,
        },
        evidence: &[],
        replay: None,
        retest_check: None,
    })
}

/// The record the gate answers with, and what to tell about a person's verdict: for a finding
/// a person judged, the stored one, which the proof did not change.
fn stored(
    ctx: &GateContext<'_>,
    write: &ProvenWrite,
    finding: FindingRecord,
) -> Result<(FindingRecord, Option<String>), StoreError> {
    Ok(
        match ctx.store.judged_reply(&write.finding_id, write.effect)? {
            Some(said) => (
                ctx.store.get_finding(&write.finding_id)?.unwrap_or(finding),
                Some(said),
            ),
            None => (finding, None),
        },
    )
}

fn store_open(
    ctx: &GateContext<'_>,
    fingerprint: &str,
    finding: &FindingRecord,
    vector: &str,
    claim: &EvidenceClaim,
    note: &str,
    exchanges: &[(String, i64)],
) -> Result<ProvenWrite, StoreError> {
    let mut evidence = cited_evidence(ctx, finding, claim)?;
    evidence.extend(exchange_evidence(
        ctx,
        finding,
        ProofLevel::L2Evidence,
        exchanges,
    ));
    ctx.store.record_gated_finding(&ProvenFinding {
        finding,
        cvss4_vector: Some(vector),
        lane: FindingLane::Candidate,
        triage: &FindingTriageRecord {
            finding_id: finding.id.clone(),
            fingerprint: fingerprint.to_string(),
            poe_level: ProofLevel::L2Evidence.as_str().to_string(),
            triage_status: "pending".to_string(),
            verification_note: note.to_string(),
            updated_at_ms: ctx.now_ms,
        },
        evidence: &evidence,
        replay: None,
        retest_check: None,
    })
}

/// What is stored with a verified finding besides the proof's own runs.
#[derive(Default)]
struct Others {
    /// What a retest sends and judges by.
    check: Option<String>,
    /// The parts in which the control differed from the attack.
    differed: String,
    /// Whose data the answer showed.
    seen: Option<String>,
    exchanges: Vec<(String, i64)>,
    /// The note the finding keeps in place of this proof's.
    note: Option<String>,
}

/// The requests the gate sent besides the proof's own, bound to `finding` with what each was.
fn exchange_evidence<'a>(
    ctx: &GateContext<'_>,
    finding: &'a FindingRecord,
    level: ProofLevel,
    exchanges: &'a [(String, i64)],
) -> impl Iterator<Item = FindingEvidenceRecord> + 'a {
    let now_ms = ctx.now_ms;
    exchanges
        .iter()
        .map(move |(what, traffic_id)| FindingEvidenceRecord {
            id: 0,
            finding_id: finding.id.clone(),
            traffic_id: *traffic_id,
            poe_level: level.as_str().to_string(),
            note: what.clone(),
            created_at_ms: now_ms,
        })
}

/// The exchanges `claim` cites that are not bound to `finding` yet.
fn cited_evidence(
    ctx: &GateContext<'_>,
    finding: &FindingRecord,
    claim: &EvidenceClaim,
) -> Result<Vec<FindingEvidenceRecord>, StoreError> {
    let bound = ctx.store.list_finding_evidence(Some(&finding.id))?;
    let mut ids = claim.traffic_ids.clone();
    ids.sort_unstable();
    ids.dedup();
    ids.retain(|id| bound.iter().all(|e| e.traffic_id != *id));
    Ok(ids
        .into_iter()
        .map(|traffic_id| FindingEvidenceRecord {
            id: 0,
            finding_id: finding.id.clone(),
            traffic_id,
            poe_level: ProofLevel::L2Evidence.as_str().to_string(),
            note: "Cited by the finding and found in the workspace.".to_string(),
            created_at_ms: ctx.now_ms,
        })
        .collect())
}

/// Write the observation blobs first, then the finding and everything that belongs to it in a
/// single transaction.
fn store_verified(
    ctx: &GateContext<'_>,
    fingerprint: &str,
    finding: &FindingRecord,
    vector: Option<&str>,
    claim: &EvidenceClaim,
    report: &ProofReport,
    others: &Others,
) -> Result<ProvenWrite, GateError> {
    // L3 keeps the observations as blobs; without a blob store there is nothing to point at.
    let Some(blobs) = ctx.blobs else {
        return Err(GateError::NoBlobStore);
    };
    // Pinned from writing the blobs until the replay row names them.
    let pin = domain::blobs::pin();
    let put = |obs: &crate::verifier::Observation| blobs.put(&obs.to_blob_json(), &pin);
    let attack = put(&report.attack)?;
    let control = report.control.as_ref().map(put).transpose()?;
    let replay = report.replay.as_ref().map(put).transpose()?;
    let manifest = serde_json::to_vec(&ProofManifest {
        attack,
        control,
        replay,
    })
    .map_err(StoreError::from)?;
    let manifest_hash = blobs.put(&manifest, &pin)?;

    let mut evidence = cited_evidence(ctx, finding, claim)?;
    evidence.extend(exchange_evidence(
        ctx,
        finding,
        report.level,
        &others.exchanges,
    ));
    let mut note =
        "Oracle held on the attack and on a fresh replay and failed on the control.".to_string();
    if !others.differed.is_empty() {
        note = format!(
            "{note} The control differed from the attack in its {}.",
            others.differed
        );
    }
    if let Some(seen) = &others.seen {
        note = format!("{note} {seen}");
    }
    if let Some(kept) = &others.note {
        note.clone_from(kept);
    }
    let write = ctx.store.record_gated_finding(&ProvenFinding {
        finding,
        cvss4_vector: vector,
        lane: FindingLane::Exploited,
        triage: &FindingTriageRecord {
            finding_id: finding.id.clone(),
            fingerprint: fingerprint.to_string(),
            poe_level: report.level.as_str().to_string(),
            triage_status: "confirmed".to_string(),
            verification_note: note,
            updated_at_ms: ctx.now_ms,
        },
        evidence: &evidence,
        replay: Some(&PocReplayRecord {
            id: 0,
            finding_id: finding.id.clone(),
            timestamp_ms: ctx.now_ms,
            passed: true,
            exit_code: 0,
            evidence_blob_hash: Some(manifest_hash),
        }),
        retest_check: others.check.as_deref(),
    })?;
    drop(pin);
    Ok(write)
}

pub mod person;

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use domain::{HeaderList, TrafficRecord, TrafficState, TrafficTool};
    use serde_json::json;

    use super::*;

    static IDLE_LOGINS: std::sync::LazyLock<RunLogins> =
        std::sync::LazyLock::new(RunLogins::default);
    use crate::test_support::{serve, serve_raw};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// What the page under test gives away on the payload: nothing a request sends.
    const LEAK: &str = "template app/views/results.tpl failed at line 14";

    fn traffic() -> TrafficRecord {
        TrafficRecord {
            request_body_missing: false,
            id: 0,
            timestamp_ms: 1,
            method: "GET".to_string(),
            host: "127.0.0.1".to_string(),
            path: "/search".to_string(),
            status_code: 200,
            request_blob_hash: None,
            response_blob_hash: None,
            request_headers_json: "[]".to_string(),
            response_headers_json: "[]".to_string(),
            scheme: TrafficScheme::Http,
            tool: TrafficTool::default(),
            http_version: String::new(),
            state: TrafficState::default(),
            state_reason: String::new(),
        }
    }

    /// A submission whose negative control is on record and cited.
    fn args(store: &WorkspaceStore, addr: std::net::SocketAddr, traffic_id: i64) -> Value {
        let mut a = base_args(addr, traffic_id, 0);
        cite_control(store, &mut a);
        a
    }

    /// Record the exchange `a["control"]` describes, as sending it would, and cite it.
    fn cite_control(store: &WorkspaceStore, a: &mut Value) {
        let Ok(url) = url::Url::parse(a["control"]["url"].as_str().unwrap_or_default()) else {
            panic!("the control has no url");
        };
        let mut row = traffic();
        row.host = url.host_str().map_or_else(String::new, |h| {
            url.port()
                .map_or_else(|| h.to_string(), |p| format!("{h}:{p}"))
        });
        row.path = url
            .query()
            .map_or_else(|| url.path().to_string(), |q| format!("{}?{q}", url.path()));
        let Ok(id) = store.record_traffic(&row) else {
            panic!("the control was not recorded");
        };
        a["counterevidence"]["control_traffic_id"] = json!(id);
    }

    fn base_args(addr: std::net::SocketAddr, traffic_id: i64, control_id: i64) -> Value {
        json!({
            "finding_id": "F-ECHO-1",
            "title": "Unescaped output in /search",
            "cwe": "cwe-116",
            "summary": "q is echoed without encoding",
            "cvss_metrics": {
                "AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "P",
                "VC": "N", "VI": "N", "VA": "N", "SC": "L", "SI": "L", "SA": "N"
            },
            "attack": {
                "method": "GET",
                "url": format!("http://{addr}/search?q=%3Csvg%2Fonload%3Dalert(1)%3E")
            },
            "control": { "method": "GET", "url": format!("http://{addr}/search?q=harmless") },
            "oracle": { "type": "body_regex", "pattern": "results\\.tpl failed" },
            "evidence": { "traffic_ids": [traffic_id] },
            "counterevidence": {
                "control_traffic_id": control_id,
                "note": "A benign q value is not reflected as markup."
            }
        })
    }

    #[tokio::test]
    async fn a_proof_records_its_try_and_stands_when_the_ledger_refuses_it() -> TestResult {
        let (_, server) = leaking_server();
        let addr = server.await?;
        let dir = scratch_dir()?;
        let db = dir.join("workspace.sqlite");
        let store = WorkspaceStore::open(&db)?;
        let blobs = BlobStore::open(dir.join("blobs"))?;
        let traffic_id = store.record_traffic(&traffic())?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let ctx = GateContext {
            policy: &policy,
            store: &store,
            blobs: Some(&blobs),
            repo_root: None,
            proxy: None,
            vault: None,
            logins: &IDLE_LOGINS,
            now_ms: 5,
        };
        let good = args(&store, addr, traffic_id);
        let mut unmatched = good.clone();
        unmatched["finding_id"] = json!("F-ECHO-2");
        unmatched["oracle"]["pattern"] = json!("never there");
        // The role the attack names is the one the try is recorded as.
        let vault = AgentVaultBroker::ephemeral();
        let hosts = json!({ "config": {
            "identities": [{ "name": "alice", "headers": { "Authorization": "Bearer a" } }],
            "roleHosts": { "alice": [format!("http://{addr}")] },
        } });
        store.set_kv(domain::AUTHZ_SETTINGS_KEY, &hosts.to_string(), 1)?;
        let mut as_role = good.clone();
        as_role["attack"]["role"] = json!("alice");
        let as_alice = parse_submission(&as_role)?
            .apply_roles(&store, &vault)?
            .tried_as;
        for (submitted, expected) in [(&good, "issue"), (&unmatched, "unclear")] {
            let parsed = parse_submission(submitted)?;
            let outcome =
                submit_finding(&ctx, &parsed.draft, &parsed.proof, &parsed.evidence).await;
            crate::ledger::record_proof(&store, Some(&blobs), &parsed.draft, &outcome, &as_alice)?;
            let tried = store.tries()?.pop().ok_or("no try")?;
            assert_eq!(tried.verdict.outcome(), expected);
            assert_eq!(tried.actor, domain::TryActor::Proof);
            assert_eq!(tried.role, domain::Role::Named("alice".into()));
        }

        rusqlite::Connection::open(&db)?.execute_batch(
            "CREATE TRIGGER no_tries BEFORE INSERT ON tries
             BEGIN SELECT RAISE(ABORT, 'refused'); END;",
        )?;
        let parsed = parse_submission(&good)?;
        let outcome = submit_finding(&ctx, &parsed.draft, &parsed.proof, &parsed.evidence).await;
        let why =
            crate::ledger::record_proof(&store, Some(&blobs), &parsed.draft, &outcome, &as_alice);
        assert!(matches!(outcome, Ok(GateOutcome::Verified { .. })));
        let said = why.err().map(|e| crate::ledger::not_recorded(&e));
        assert!(said.is_some_and(|said| said.contains("could not be recorded")));
        assert_eq!(store.tries()?.len(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn counterevidence_must_cite_the_recorded_negative_control() -> TestResult {
        let (hits, server) = leaking_server();
        let addr = server.await?;
        let store = WorkspaceStore::open_in_memory()?;
        let traffic_id = store.record_traffic(&traffic())?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let ctx = GateContext {
            policy: &policy,
            store: &store,
            blobs: None,
            repo_root: None,
            proxy: None,
            vault: None,
            logins: &IDLE_LOGINS,
            now_ms: 5,
        };
        let good = args(&store, addr, traffic_id);
        let control_id = good["counterevidence"]["control_traffic_id"]
            .as_i64()
            .ok_or("control id")?;
        let mut posted = store.get_traffic_by_id(control_id)?.ok_or("row")?;
        posted.method = "POST".to_string();
        let other_method = store.record_traffic(&posted)?;
        for dummy in [
            json!("none"),
            json!("A benign q value is not reflected as markup."),
            json!({ "note": "checked" }),
            json!({ "control_traffic_id": control_id, "note": "  " }),
            json!({ "control_traffic_id": 9_999, "note": "checked" }),
            // Another exchange with the same host, but not the control request.
            json!({ "control_traffic_id": traffic_id, "note": "checked" }),
            json!({ "control_traffic_id": other_method, "note": "checked" }),
        ] {
            let mut a = good.clone();
            a["counterevidence"] = dummy.clone();
            let parsed = parse_submission(&a)?;
            let outcome =
                submit_finding(&ctx, &parsed.draft, &parsed.proof, &parsed.evidence).await?;
            assert!(
                matches!(
                    outcome,
                    GateOutcome::Dismissed {
                        reason: DismissalReason::NoCounterevidence
                            | DismissalReason::ControlMismatch(_),
                        ..
                    }
                ),
                "{dummy}: {:?}",
                outcome.to_json()
            );
        }
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        Ok(())
    }

    /// Cite History row `row` for `request`, and say why the gate did not take it as the
    /// control, if it did not.
    async fn control_refusal(
        store: &WorkspaceStore,
        blobs: &BlobStore,
        addr: std::net::SocketAddr,
        attack: &Value,
        control: &Value,
        row: &(TrafficRecord, &str),
        evidence: Option<i64>,
    ) -> Result<Option<String>, Box<dyn std::error::Error>> {
        let (row, body) = row;
        let mut row = row.clone();
        row.host = addr.to_string();
        if !body.is_empty() {
            row.request_blob_hash = Some(blobs.put(body.as_bytes(), &domain::blobs::pin())?);
        }
        let id = store.record_traffic(&row)?;
        let evidence = match evidence {
            Some(other) => other,
            // The attack's own row is the evidence when that is what is cited.
            None => id,
        };
        let mut a = base_args(addr, evidence, id);
        a["attack"] = attack.clone();
        a["control"] = control.clone();
        let parsed = parse_submission(&a)?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let ctx = GateContext {
            policy: &policy,
            store,
            blobs: Some(blobs),
            repo_root: None,
            proxy: None,
            vault: None,
            logins: &IDLE_LOGINS,
            now_ms: 5,
        };
        Ok(
            match submit_finding(&ctx, &parsed.draft, &parsed.proof, &parsed.evidence).await {
                Ok(GateOutcome::Dismissed {
                    reason:
                        reason @ (DismissalReason::NoCounterevidence
                        | DismissalReason::ControlMismatch(_)),
                    ..
                }) => Some(reason.note()),
                _ => None,
            },
        )
    }

    fn sent(method: &str, headers: &[(&str, &str)]) -> TrafficRecord {
        let headers: HeaderList = headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        TrafficRecord {
            method: method.to_string(),
            request_headers_json: headers.to_json(),
            ..traffic()
        }
    }

    /// A control shows that something does not happen, which part of an answer cannot.
    #[tokio::test]
    async fn a_cut_answer_is_not_a_control() -> TestResult {
        let (_, server) = leaking_server();
        let addr = server.await?;
        let store = WorkspaceStore::open_in_memory()?;
        let dir = scratch_dir()?;
        let blobs = BlobStore::open(dir.join("blobs"))?;
        let evidence = Some(store.record_traffic(&traffic())?);
        let url = |q: &str| format!("http://{addr}/search?q={q}");
        let attack = json!({ "method": "GET", "url": url("x") });
        let control = json!({ "method": "GET", "url": url("harmless") });
        let mut row = sent("GET", &[]);
        row.path = "/search?q=harmless".to_string();
        for (reason, taken) in [
            (String::new(), true),
            (
                format!("{}: the first 5 bytes are kept", domain::CAPTURE_CUT_REASON),
                false,
            ),
        ] {
            row.state_reason = reason;
            let refusal = control_refusal(
                &store,
                &blobs,
                addr,
                &attack,
                &control,
                &(row.clone(), ""),
                evidence,
            )
            .await?;
            assert_eq!(refusal.is_none(), taken, "{refusal:?}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn the_cited_exchange_must_be_the_control_request_and_not_the_attack() -> TestResult {
        let (_, server) = leaking_server();
        let addr = server.await?;
        let store = WorkspaceStore::open_in_memory()?;
        let dir = scratch_dir()?;
        let blobs = BlobStore::open(dir.join("blobs"))?;
        let other = Some(store.record_traffic(&traffic())?);
        let url = format!("http://{addr}/search");
        let method = "GET";
        let take = |attack: &Value, control: &Value, row, evidence| {
            let (attack, control) = (attack.clone(), control.clone());
            let (store, blobs) = (&store, &blobs);
            async move {
                control_refusal(store, blobs, addr, &attack, &control, &row, evidence)
                    .await
                    .map(|refusal| refusal.is_none())
            }
        };

        // IDOR: only the credential differs.
        let as_a = json!({ "method": method, "url": url, "headers": { "Authorization": "Bearer {{vault:a}}" } });
        let as_b = json!({ "method": method, "url": url, "headers": { "Authorization": "Bearer {{vault:b}}" } });
        let row_a = sent("GET", &[("authorization", "Bearer {{vault:a}}")]);
        let row_b = sent("GET", &[("authorization", "Bearer {{vault:b}}")]);
        assert!(
            !take(&as_a, &as_b, (row_a.clone(), ""), None).await?,
            "the attack's row"
        );
        assert!(
            !take(&as_a, &as_b, (row_a.clone(), ""), other).await?,
            "another credential"
        );
        assert!(
            take(&as_a, &as_b, (row_b.clone(), ""), other).await?,
            "its own handle"
        );
        let redacted = sent("GET", &[("Authorization", "Bearer [REDACTED]")]);
        assert!(
            take(&as_a, &as_b, (redacted.clone(), ""), other).await?,
            "redacted"
        );
        assert!(
            !take(&as_a, &as_b, (redacted, ""), None).await?,
            "the redacted attack"
        );
        // No credential against one: the control must not carry what it does not state.
        let anonymous = json!({ "method": method, "url": url });
        assert!(!take(&as_a, &anonymous, (row_a, ""), other).await?);
        assert!(take(&as_a, &anonymous, (sent("GET", &[]), ""), other).await?);

        // POST: only the body differs.
        let post = |body: &str| json!({ "method": "POST", "url": url, "body": body });
        let attack = post("q=<svg>");
        let control = post("q=harmless");
        let row = sent("POST", &[]);
        assert!(!take(&attack, &control, (row.clone(), "q=<svg>"), None).await?);
        assert!(!take(&attack, &control, (row.clone(), "q=<svg>"), other).await?);
        assert!(
            !take(&attack, &control, (row.clone(), ""), other).await?,
            "no body"
        );
        assert!(take(&attack, &control, (row.clone(), "q=harmless"), other).await?);
        let json_control = post(r#"{"a":1,"token":"{{vault:a}}"}"#);
        let stored = r#"{ "token": "{{vault:a}}", "a": 1 }"#;
        assert!(take(&attack, &json_control, (row, stored), other).await?);

        // The exchange has to be the same resource, over the same scheme, and answered.
        let over_tls = TrafficRecord {
            scheme: TrafficScheme::Https,
            ..sent("GET", &[])
        };
        assert!(
            !take(&as_a, &anonymous, (over_tls, ""), other).await?,
            "scheme"
        );
        let failed = TrafficRecord {
            status_code: 0,
            state: TrafficState::Failed,
            ..sent("GET", &[])
        };
        assert!(
            !take(&as_a, &anonymous, (failed, ""), other).await?,
            "unanswered"
        );

        // Percent-encoding reads the same in either case.
        let encoded = json!({ "method": "GET", "url": format!("{url}?q=%c3%a9") });
        let canonical = TrafficRecord {
            path: "/search?q=%C3%A9".into(),
            ..sent("GET", &[])
        };
        assert!(take(&as_a, &encoded, (canonical, ""), other).await?);

        // The gate resolves dot segments and asks for the URL's own host, so an exchange that
        // sent anything else is another request.
        let own = sent("GET", &[("Host", &addr.to_string())]);
        assert!(
            take(&as_a, &anonymous, (own, ""), other).await?,
            "its own Host"
        );
        let foreign = sent("GET", &[("Host", "other.example")]);
        assert!(
            !take(&as_a, &anonymous, (foreign, ""), other).await?,
            "another virtual host"
        );
        for typed in ["/app/../search", "/app/%2e%2e/search", "/search#f"] {
            let row = TrafficRecord {
                path: typed.into(),
                ..sent("GET", &[])
            };
            assert!(!take(&as_a, &anonymous, (row, ""), other).await?, "{typed}");
        }

        // History keeps the braces of a handle that `Url` encodes in a path.
        let keyed = json!({ "method": "GET", "url": format!("http://{addr}/u/{{{{vault:a}}}}/x?k={{{{vault:a}}}}") });
        let row = TrafficRecord {
            path: "/u/{{vault:a}}/x?k={{vault:a}}".into(),
            ..sent("GET", &[])
        };
        assert!(
            take(&as_a, &keyed, (row, ""), other).await?,
            "a handle in the path"
        );

        // The refusal names what differed, and none of the values.
        let wrong = TrafficRecord {
            path: "/elsewhere".into(),
            ..sent("PUT", &[("Cookie", "sid=hunter2")])
        };
        let why = control_refusal(
            &store,
            &blobs,
            addr,
            &as_a,
            &anonymous,
            &(wrong, "q=hunter2"),
            other,
        )
        .await?
        .ok_or("a different request was taken as the control")?;
        assert!(why.contains("method, URL, headers, body"), "{why}");
        assert!(
            !why.contains("hunter2") && !why.contains("elsewhere"),
            "{why}"
        );
        Ok(())
    }

    fn leaking_server() -> (
        Arc<AtomicUsize>,
        impl std::future::Future<Output = Result<std::net::SocketAddr, Box<dyn std::error::Error>>>,
    ) {
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&hits);
        let fut = serve(move |target, _| {
            counter.fetch_add(1, Ordering::SeqCst);
            let query = target.split_once('?').map_or("", |(_, q)| q);
            let q = url::form_urlencoded::parse(query.as_bytes())
                .find(|(k, _)| k == "q")
                .map(|(_, v)| v.into_owned())
                .unwrap_or_default();
            let leak = if q.contains("<svg") { LEAK } else { "" };
            (
                200,
                format!("<html>results for {q}</html>{leak}"),
                Duration::ZERO,
            )
        });
        (hits, fut)
    }

    fn context<'a>(
        policy: &'a ScopePolicy,
        store: &'a WorkspaceStore,
        blobs: &'a BlobStore,
    ) -> GateContext<'a> {
        GateContext {
            policy,
            store,
            blobs: Some(blobs),
            repo_root: None,
            proxy: None,
            vault: None,
            logins: &IDLE_LOGINS,
            now_ms: 5,
        }
    }

    fn scratch_dir() -> Result<std::path::PathBuf, std::io::Error> {
        let dir = std::env::temp_dir().join(format!(
            "penta-gate-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    /// The gate gives the page's scripts from its own History, through the same path the agent,
    /// the CLI and MCP take.
    #[tokio::test]
    async fn the_gate_runs_a_pages_recorded_script_and_says_when_it_lacks_one() -> TestResult {
        if proxy::browser::find_chromium().is_none() {
            eprintln!("no Chromium-family browser installed; skipping");
            return Ok(());
        }
        let page = "<body><script src=/app.js></script>";
        let addr = serve(move |_, _| (200, page.to_string(), Duration::ZERO)).await?;
        let store = WorkspaceStore::open_in_memory()?;
        let traffic_id = store.record_traffic(&traffic())?;
        let dir = scratch_dir()?;
        let blobs = BlobStore::open(dir.join("blobs"))?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let ctx = GateContext {
            policy: &policy,
            store: &store,
            blobs: Some(&blobs),
            repo_root: None,
            proxy: None,
            vault: None,
            logins: &IDLE_LOGINS,
            now_ms: 5,
        };
        let mut a = args(&store, addr, traffic_id);
        a["attack"]["url"] = json!(format!(
            "http://{addr}/search?q=%3Cimg%20src%3Dx%20onerror%3D{{{{xss_marker}}}}()%3E"
        ));
        a["oracle"] = json!({ "type": "script_executed" });
        let parsed = parse_submission(&a)?;

        let outcome = submit_finding(&ctx, &parsed.draft, &parsed.proof, &parsed.evidence).await?;
        let told = outcome.to_json();
        assert_eq!(told["stage"], "dismissed", "{told}");
        assert!(
            told["scripts_note"]
                .as_str()
                .is_some_and(|note| note.starts_with("1 of the page's scripts")),
            "{told}"
        );
        // Whoever opens the finding later reads it too.
        let kept = store.list_finding_triages()?.remove(0).verification_note;
        assert!(
            kept.starts_with("Dismissed: ") && kept.contains("1 of the page's scripts"),
            "{kept}"
        );

        let pin = domain::blobs::pin();
        let script = b"const d = document.createElement('div'); d.innerHTML = new URLSearchParams(location.search).get('q'); document.body.append(d);";
        let script_id = store.record_traffic(&TrafficRecord {
            host: addr.to_string(),
            path: "/app.js".to_string(),
            response_blob_hash: Some(blobs.put(script, &pin)?),
            tool: TrafficTool::Proxy,
            state: TrafficState::Complete,
            ..traffic()
        })?;
        let outcome = submit_finding(&ctx, &parsed.draft, &parsed.proof, &parsed.evidence).await?;
        let GateOutcome::Verified { report, .. } = &outcome else {
            return Err(format!("expected Verified, got {}", outcome.to_json()).into());
        };
        assert_eq!(report.attack.scripts.served[0].traffic_id, script_id);
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    /// An echoed payload is not a script that ran: a page may escape it or keep it in a comment.
    #[tokio::test]
    async fn an_xss_shown_only_by_its_text_stays_open_at_l2() -> TestResult {
        let (_, server) = leaking_server();
        let addr = server.await?;
        for cwe in ["CWE-79", "cwe-80", "CWE-83", "CWE-87"] {
            let store = WorkspaceStore::open_in_memory()?;
            let traffic_id = store.record_traffic(&traffic())?;
            let mut a = args(&store, addr, traffic_id);
            a["cwe"] = json!(cwe);
            a["oracle"]["pattern"] = json!("<svg/onload=alert\\(1\\)>");
            let dir = scratch_dir()?;
            let blobs = BlobStore::open(dir.join("blobs"))?;
            let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
            let ctx = context(&policy, &store, &blobs);
            // Twice: the second submission is the same finding, with the same evidence.
            for _ in 0..2 {
                let told = submit(&ctx, &a).await?.to_json();
                assert_eq!(told["stage"], "candidate", "{cwe}: {told}");
                assert_eq!(told["poe_level"], "L2", "{cwe}: {told}");
                let note = told["note"].as_str().unwrap_or_default();
                assert!(
                    note.contains("script_executed") && note.contains("Chromium"),
                    "{cwe}: {told}"
                );
                let stored = store.list_findings()?;
                assert_eq!(stored.len(), 1);
                assert_eq!(stored[0].status, "candidate");
                let triage = &store.list_finding_triages()?[0];
                assert_eq!(triage.poe_level, "L2");
                assert_eq!(triage.triage_status, "pending");
                assert_eq!(triage.verification_note, note);
                assert_eq!(
                    store.list_finding_lifecycles()?[0].lane,
                    FindingLane::Candidate
                );
                assert_eq!(store.list_finding_evidence(Some("F-ECHO-1"))?.len(), 1);
            }

            // What a person decided about it stands.
            store.set_findings_lane(&["F-ECHO-1".to_string()], FindingLane::Refuted)?;
            submit(&ctx, &a).await?;
            assert_eq!(
                store.list_finding_lifecycles()?[0].lane,
                FindingLane::Refuted
            );
            std::fs::remove_dir_all(dir)?;
        }
        Ok(())
    }

    /// A person who reproduced what the gate had dismissed has the last word.
    #[tokio::test]
    async fn a_dismissed_finding_a_person_judged_is_not_rewritten() -> TestResult {
        let (_, server) = leaking_server();
        let addr = server.await?;
        let store = WorkspaceStore::open_in_memory()?;
        let traffic_id = store.record_traffic(&traffic())?;
        let mut xss = args(&store, addr, traffic_id);
        xss["cwe"] = json!("CWE-79");
        let mut fails = xss.clone();
        fails["oracle"] = json!({ "type": "body_regex", "pattern": "never there" });
        let dir = scratch_dir()?;
        let blobs = BlobStore::open(dir.join("blobs"))?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let ctx = context(&policy, &store, &blobs);
        assert_eq!(submit(&ctx, &fails).await?.to_json()["stage"], "dismissed");
        store.set_findings_lane(&["F-ECHO-1".to_string()], FindingLane::Exploited)?;
        let judged = store.get_finding("F-ECHO-1")?.ok_or("stored")?;

        // Another bug under its id is refused, not lost in it.
        let mut other = xss.clone();
        other["cwe"] = json!("CWE-80");
        let parsed = parse_submission(&other)?;
        let refused = submit_finding(&ctx, &parsed.draft, &parsed.proof, &parsed.evidence).await;
        assert!(matches!(refused, Err(GateError::IdInUse(id)) if id == "F-ECHO-1"));

        for mut again in [xss, fails] {
            again["title"] = json!("Another title");
            submit(&ctx, &again).await?;
            let kept = store.get_finding("F-ECHO-1")?.ok_or("kept")?;
            assert_eq!(
                (kept.title, kept.status),
                (judged.title.clone(), judged.status.clone())
            );
            let lanes = store.list_finding_lifecycles()?;
            let lane = lanes.iter().find(|l| l.finding_id == "F-ECHO-1");
            assert_eq!(lane.map(|l| l.lane), Some(FindingLane::Exploited));
        }
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    /// Without a browser the finding is kept, and its note says what is missing.
    #[tokio::test]
    async fn an_xss_stays_open_at_l2_when_no_browser_is_installed() -> TestResult {
        let (_, server) = leaking_server();
        let addr = server.await?;
        let store = WorkspaceStore::open_in_memory()?;
        let traffic_id = store.record_traffic(&traffic())?;
        let dir = scratch_dir()?;
        let blobs = BlobStore::open(dir.join("blobs"))?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let ctx = context(&policy, &store, &blobs);
        let mut a = args(&store, addr, traffic_id);
        a["attack"]["url"] = json!(format!(
            "http://{addr}/search?q=%3Cimg%20src%3Dx%20onerror%3D{{{{xss_marker}}}}()%3E"
        ));
        a["oracle"] = json!({ "type": "script_executed" });

        // The oracle is the proof itself for any other weakness, so it could not be run.
        let parsed = parse_submission(&a)?;
        let other =
            submit_finding_in(None, &ctx, &parsed.draft, &parsed.proof, &parsed.evidence).await;
        assert!(
            matches!(other, Err(GateError::Verify(VerifyError::NoBrowser))),
            "{other:?}"
        );
        assert!(store.list_findings()?.is_empty());

        a["cwe"] = json!("CWE-79");
        let parsed = parse_submission(&a)?;
        let told = submit_finding_in(None, &ctx, &parsed.draft, &parsed.proof, &parsed.evidence)
            .await?
            .to_json();
        assert_eq!(told["stage"], "candidate", "{told}");
        assert_eq!(told["poe_level"], "L2", "{told}");
        let note = told["note"].as_str().unwrap_or_default();
        assert!(
            note.contains("Brave") && note.contains("none is installed"),
            "{note}"
        );
        assert_eq!(store.list_findings()?[0].status, "candidate");
        let triage = &store.list_finding_triages()?[0];
        assert_eq!(triage.poe_level, "L2");
        assert_eq!(triage.verification_note, note);
        assert_eq!(store.list_finding_evidence(Some("F-ECHO-1"))?.len(), 1);
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[tokio::test]
    async fn an_xss_whose_script_runs_is_verified_and_stays_so() -> TestResult {
        if proxy::browser::find_chromium().is_none() {
            eprintln!("no Chromium-family browser installed; skipping");
            return Ok(());
        }
        let (_, server) = leaking_server();
        let addr = server.await?;
        let store = WorkspaceStore::open_in_memory()?;
        let traffic_id = store.record_traffic(&traffic())?;
        let mut text_only = args(&store, addr, traffic_id);
        text_only["cwe"] = json!("CWE-79");
        let mut runs = text_only.clone();
        runs["attack"]["url"] = json!(format!(
            "http://{addr}/search?q=%3Cimg%20src%3Dx%20onerror%3D{{{{xss_marker}}}}()%3E"
        ));
        runs["oracle"] = json!({ "type": "all", "oracles": [
            { "type": "script_executed" }, { "type": "status", "status": 200 }
        ] });
        let dir = scratch_dir()?;
        let blobs = BlobStore::open(dir.join("blobs"))?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let ctx = context(&policy, &store, &blobs);

        assert_eq!(
            submit(&ctx, &text_only).await?.to_json()["stage"],
            "candidate"
        );
        let told = submit(&ctx, &runs).await?.to_json();
        assert_eq!(told["stage"], "verified", "{told}");
        assert_eq!(told["poe_level"], "L3", "{told}");
        assert_eq!(store.list_finding_evidence(Some("F-ECHO-1"))?.len(), 1);

        // A weaker proof later says so and takes nothing away.
        let told = submit(&ctx, &text_only).await?.to_json();
        assert_eq!(told["stage"], "candidate", "{told}");
        let stored = store.list_findings()?;
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].status, "verified");
        assert_eq!(store.list_finding_triages()?[0].poe_level, "L3");

        // An escaped payload does not run.
        let escaping = serve(|target, _| {
            let q = target.replace("%3C", "&lt;").replace("%3E", "&gt;");
            (200, format!("<html>results for {q}</html>"), Duration::ZERO)
        })
        .await?;
        let store = WorkspaceStore::open_in_memory()?;
        let traffic_id = store.record_traffic(&traffic())?;
        let mut escaped = args(&store, escaping, traffic_id);
        escaped["cwe"] = json!("CWE-79");
        escaped["attack"]["url"] = json!(format!(
            "http://{escaping}/search?q=%3Cimg%20src%3Dx%20onerror%3D{{{{xss_marker}}}}()%3E"
        ));
        escaped["oracle"] = json!({ "type": "script_executed" });
        let policy = ScopePolicy::new(vec![escaping.to_string()], vec![], true);
        let ctx = context(&policy, &store, &blobs);
        assert_eq!(
            submit(&ctx, &escaped).await?.to_json()["stage"],
            "dismissed"
        );
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[tokio::test]
    async fn a_proof_that_holds_reaches_l3_and_is_stored_with_its_observations() -> TestResult {
        let (_, server) = leaking_server();
        let addr = server.await?;
        let store = WorkspaceStore::open_in_memory()?;
        let traffic_id = store.record_traffic(&traffic())?;
        let dir = scratch_dir()?;
        let blobs = BlobStore::open(dir.join("blobs"))?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let ctx = GateContext {
            policy: &policy,
            store: &store,
            blobs: Some(&blobs),
            repo_root: None,
            proxy: None,
            vault: None,
            logins: &IDLE_LOGINS,
            now_ms: 5,
        };
        let parsed = parse_submission(&args(&store, addr, traffic_id))?;
        let outcome = submit_finding(&ctx, &parsed.draft, &parsed.proof, &parsed.evidence).await?;

        let GateOutcome::Verified {
            finding, report, ..
        } = &outcome
        else {
            return Err(format!("expected Verified, got {:?}", outcome.to_json()).into());
        };
        assert_eq!(report.level, ProofLevel::L3Replayed);
        // Severity comes from the metrics (CVSS-B 5.1 is medium), not from the caller.
        assert_eq!(finding.severity, "medium");
        assert_eq!(finding.vuln_class, "CWE-116");

        let stored = store.list_findings()?;
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].status, "verified");
        assert_eq!(store.list_finding_triages()?[0].poe_level, "L3");
        assert_eq!(store.list_finding_triages()?[0].triage_status, "confirmed");
        assert_eq!(store.list_finding_evidence(Some("F-ECHO-1"))?.len(), 1);
        assert_eq!(store.list_finding_cvss4_vectors()?.len(), 1);

        let saved = store
            .finding_retest_check("F-ECHO-1")?
            .ok_or("retest check")?;
        assert_eq!(
            serde_json::from_str::<RetestCheck>(&saved)?.proof,
            parsed.proof
        );

        // The replay row names a manifest of the three observations.
        let replays = store.list_poc_replays("F-ECHO-1")?;
        let manifest_hash = replays[0].evidence_blob_hash.clone().ok_or("manifest")?;
        let manifest: Value = serde_json::from_slice(&blobs.get(&manifest_hash)?)?;
        for key in ["attack", "control", "replay"] {
            let hash = manifest[key].as_str().ok_or(key)?;
            let obs: Value = serde_json::from_slice(&blobs.get(hash)?)?;
            assert_eq!(obs["status"], 200);
        }
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[tokio::test]
    async fn an_always_matching_page_is_stored_as_dismissed_at_the_control_step() -> TestResult {
        let addr = serve(|_, _| (200, format!("{LEAK} is on every page"), Duration::ZERO)).await?;
        let store = WorkspaceStore::open_in_memory()?;
        let traffic_id = store.record_traffic(&traffic())?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let ctx = GateContext {
            policy: &policy,
            store: &store,
            blobs: None,
            repo_root: None,
            proxy: None,
            vault: None,
            logins: &IDLE_LOGINS,
            now_ms: 5,
        };
        let parsed = parse_submission(&args(&store, addr, traffic_id))?;
        let outcome = submit_finding(&ctx, &parsed.draft, &parsed.proof, &parsed.evidence).await?;
        let GateOutcome::Dismissed { reason, .. } = outcome else {
            return Err("an always-matching page must not verify".into());
        };
        assert_eq!(reason, DismissalReason::OracleHeldOnControl);

        let stored = store.list_findings()?;
        assert_eq!(stored[0].status, "dismissed");
        let triage = &store.list_finding_triages()?[0];
        // A proof that failed verified nothing, so the record stays a claim.
        assert_eq!(triage.poe_level, "L1");
        assert!(triage.verification_note.contains("control"));
        assert!(store.list_poc_replays("F-ECHO-1")?.is_empty());
        let lanes = store.list_finding_lifecycles()?;
        assert_eq!(lanes[0].lane, FindingLane::Refuted);
        Ok(())
    }

    #[tokio::test]
    async fn a_missing_traffic_id_is_refused_before_anything_is_sent() -> TestResult {
        let (hits, server) = leaking_server();
        let addr = server.await?;
        let store = WorkspaceStore::open_in_memory()?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let ctx = GateContext {
            policy: &policy,
            store: &store,
            blobs: None,
            repo_root: None,
            proxy: None,
            vault: None,
            logins: &IDLE_LOGINS,
            now_ms: 5,
        };
        let parsed = parse_submission(&args(&store, addr, 4_242))?;
        let outcome = submit_finding(&ctx, &parsed.draft, &parsed.proof, &parsed.evidence).await?;
        let GateOutcome::Dismissed {
            reason, finding, ..
        } = outcome
        else {
            return Err("a finding citing a missing traffic id must not verify".into());
        };
        assert!(matches!(&reason, DismissalReason::EvidenceMissing(why) if why.contains("4242")));
        assert_eq!(finding.status, "dismissed");
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "no request is sent before L2 passes"
        );
        assert!(
            store
                .list_findings()?
                .iter()
                .all(|f| f.status != "verified")
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_control_with_a_placeholder_stores_nothing_and_sends_nothing() -> TestResult {
        let (hits, server) = leaking_server();
        let addr = server.await?;
        let r = rig(addr)?;
        let mut a = args(&r.store, addr, r.traffic_id);
        a["cwe"] = json!("CWE-89");
        a["attack"]["url"] = json!(format!(
            "http://{addr}/search?q={{{{calc_a}}}}*{{{{calc_b}}}}"
        ));
        a["control"]["url"] = json!(format!("http://{addr}/search?q={{{{calc_a}}}}"));
        a["oracle"] = json!({ "type": "computed" });
        let parsed = parse_submission(&a)?;
        let refused = submit_finding(
            &r.ctx(5, true),
            &parsed.draft,
            &parsed.proof,
            &parsed.evidence,
        )
        .await;
        assert!(
            matches!(refused, Err(GateError::Verify(VerifyError::InvalidSpec(_)))),
            "{refused:?}"
        );
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        assert!(r.store.list_findings()?.is_empty());
        std::fs::remove_dir_all(&r.dir)?;
        Ok(())
    }

    #[tokio::test]
    async fn a_status_beside_a_term_that_tells_nothing_is_a_status_alone() -> TestResult {
        let addr = serve_raw(|target, _| {
            if target.contains("harmless") {
                return (404, Vec::new(), "none".to_string(), Duration::ZERO);
            }
            (
                200,
                Vec::new(),
                "file not found".to_string(),
                Duration::ZERO,
            )
        })
        .await?;
        let r = rig(addr)?;
        for (id, term) in [
            ("F-any", json!({ "type": "body_regex", "pattern": ".*" })),
            ("F-time", json!({ "type": "time_at_least_ms", "ms": 1 })),
        ] {
            let mut a = args(&r.store, addr, r.traffic_id);
            a["finding_id"] = json!(id);
            a["cwe"] = json!(format!("CWE-22{}", id.len()));
            a["expected_control_status"] = json!(404);
            a["oracle"] = json!({ "type": "all", "oracles": [
                { "type": "status", "status": 200 }, term,
            ] });
            let told = submit(&r.ctx(5, true), &a).await?.to_json();
            assert_eq!(told["stage"], "candidate", "{told}");
            let note = told["note"].as_str().unwrap_or_default();
            assert!(note.contains("status code alone"), "{told}");
        }
        std::fs::remove_dir_all(&r.dir)?;
        Ok(())
    }

    #[tokio::test]
    async fn a_delay_behind_a_slow_undelayed_answer_is_held_open() -> TestResult {
        let addr = serve_raw(|target, _| {
            let asked = target
                .rsplit(';')
                .next()
                .and_then(|s| s.parse::<u64>().ok());
            // 3 s without a delay; the control has its own page.
            let secs = asked.map_or(0, |d| if d == 0 { 3 } else { d });
            (200, Vec::new(), "ok".to_string(), Duration::from_secs(secs))
        })
        .await?;
        let r = rig(addr)?;
        let mut a = args(&r.store, addr, r.traffic_id);
        a["cwe"] = json!("CWE-78");
        a["attack"]["url"] = json!(format!("http://{addr}/search?q=1;{{{{delay_s}}}}"));
        a["oracle"] = json!({ "type": "timed" });
        let told = submit(&r.ctx(5, true), &a).await?.to_json();
        assert_eq!(told["stage"], "candidate", "{told}");
        let note = told["note"].as_str().unwrap_or_default();
        assert!(note.contains("not ruled out"), "{told}");
        std::fs::remove_dir_all(&r.dir)?;
        Ok(())
    }

    #[tokio::test]
    async fn a_computed_proof_left_open_keeps_a_command_that_runs() -> TestResult {
        let addr = serve_raw(|target, _| {
            let product = target
                .rsplit('=')
                .next()
                .and_then(|asked| asked.split_once('*'))
                .and_then(|(a, b)| Some(a.parse::<u64>().ok()? * b.parse::<u64>().ok()?));
            let body = product.map_or_else(String::new, |p| p.to_string());
            (200, Vec::new(), body, Duration::ZERO)
        })
        .await?;
        let r = rig(addr)?;
        let mut a = args(&r.store, addr, r.traffic_id);
        // Held open: a redirect is not shown by a number.
        a["cwe"] = json!("CWE-601");
        a["attack"]["url"] = json!(format!(
            "http://{addr}/search?q={{{{calc_a}}}}*{{{{calc_b}}}}"
        ));
        a["oracle"] = json!({ "type": "computed" });
        let outcome = submit(&r.ctx(5, true), &a).await?;
        assert_eq!(
            outcome.to_json()["stage"],
            "candidate",
            "{}",
            outcome.to_json()
        );
        let script = outcome.finding().poc_script.clone().unwrap_or_default();
        assert!(
            !script.contains("calc_a") && script.contains('*'),
            "{script}"
        );
        std::fs::remove_dir_all(&r.dir)?;
        Ok(())
    }

    #[tokio::test]
    async fn an_open_redirect_and_an_expression_injection_need_their_own_proof() -> TestResult {
        // Anything but the control is sent on to the site's own sign-on.
        let addr = serve_raw(|target, _| {
            if target.contains("harmless") {
                return (200, Vec::new(), String::new(), Duration::ZERO);
            }
            let to = ("Location".to_string(), "https://sso.corp.test/".to_string());
            (302, vec![to], LEAK.to_string(), Duration::ZERO)
        })
        .await?;
        let r = rig(addr)?;
        for (cwe, oracle, wanted) in [
            (
                "CWE-601",
                json!({ "type": "header_regex", "name": "Location", "pattern": "^https://sso\\." }),
                "header_regex on Location",
            ),
            (
                "CWE-601",
                json!({ "type": "body_regex", "pattern": "results\\.tpl" }),
                "header_regex on Location",
            ),
            (
                "CWE-564",
                json!({ "type": "body_regex", "pattern": "results\\.tpl" }),
                "what the server computed",
            ),
            (
                "CWE-917",
                json!({ "type": "body_regex", "pattern": "results\\.tpl" }),
                "what the server computed",
            ),
        ] {
            let mut a = args(&r.store, addr, r.traffic_id);
            a["finding_id"] = json!(format!(
                "F-{cwe}-{}",
                oracle["type"].as_str().unwrap_or_default()
            ));
            a["cwe"] = json!(cwe);
            a["oracle"] = oracle;
            let told = submit(&r.ctx(5, true), &a).await?.to_json();
            assert_eq!(told["stage"], "candidate", "{cwe}: {told}");
            let note = told["note"].as_str().unwrap_or_default();
            assert!(note.contains(wanted), "{cwe}: {told}");
        }
        std::fs::remove_dir_all(&r.dir)?;
        Ok(())
    }

    #[tokio::test]
    async fn a_finding_without_counterevidence_cannot_pass_l2() -> TestResult {
        let (hits, server) = leaking_server();
        let addr = server.await?;
        let store = WorkspaceStore::open_in_memory()?;
        let traffic_id = store.record_traffic(&traffic())?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let ctx = GateContext {
            policy: &policy,
            store: &store,
            blobs: None,
            repo_root: None,
            proxy: None,
            vault: None,
            logins: &IDLE_LOGINS,
            now_ms: 5,
        };
        for blank in [json!(null), json!("   ")] {
            let mut a = args(&store, addr, traffic_id);
            a["counterevidence"] = blank;
            let parsed = parse_submission(&a)?;
            let outcome =
                submit_finding(&ctx, &parsed.draft, &parsed.proof, &parsed.evidence).await?;
            assert!(matches!(
                outcome,
                GateOutcome::Dismissed {
                    reason: DismissalReason::NoCounterevidence,
                    ..
                }
            ));
        }
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        Ok(())
    }

    #[tokio::test]
    async fn an_excerpt_that_does_not_match_the_repo_is_dismissed() -> TestResult {
        let (hits, server) = leaking_server();
        let addr = server.await?;
        let store = WorkspaceStore::open_in_memory()?;
        let dir = scratch_dir()?;
        std::fs::write(dir.join("a.rs"), "let q = escape(user);\n")?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let ctx = GateContext {
            policy: &policy,
            store: &store,
            blobs: None,
            repo_root: Some(&dir),
            proxy: None,
            vault: None,
            logins: &IDLE_LOGINS,
            now_ms: 5,
        };
        let mut a = args(&store, addr, 0);
        a["evidence"] = json!({ "code_refs": [{
            "path": "a.rs", "line_start": 1, "line_end": 1, "excerpt": "let q = user;"
        }]});
        let parsed = parse_submission(&a)?;
        let outcome = submit_finding(&ctx, &parsed.draft, &parsed.proof, &parsed.evidence).await?;
        assert!(matches!(
            outcome,
            GateOutcome::Dismissed {
                reason: DismissalReason::EvidenceMissing(_),
                ..
            }
        ));
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn a_draft_missing_id_cwe_or_metrics_is_an_error_naming_every_gap() {
        let Err(err) = parse_submission(&json!({
            "title": "t",
            "cwe": "not-a-cwe",
            "cvss_metrics": { "AV": "N" }
        })) else {
            panic!("an incomplete draft must be an error");
        };
        let all = err.problems.join(" | ");
        for needle in [
            "missing 'finding_id'",
            "'cwe' must look like CWE-79",
            "missing metric AC",
            "missing 'attack'",
            "missing 'control'",
            "missing 'oracle'",
            "missing 'evidence'",
        ] {
            assert!(all.contains(needle), "{needle} not in {all}");
        }
        // No severity, id or CWE is ever filled in for the caller.
        let Err(err) = FindingDraft::try_from(&json!({})) else {
            panic!("an empty draft must be an error");
        };
        assert!(err.problems.len() >= 4);
    }

    #[test]
    fn an_out_of_band_oracle_and_a_free_text_severity_are_not_accepted() -> TestResult {
        let mut a = base_args("127.0.0.1:1".parse()?, 1, 2);
        a["oracle"] = json!({ "type": "oob_hit", "token": "t" });
        assert!(
            parse_submission(&a)
                .is_err_and(|e| e.problems.iter().any(|p| p.starts_with("oracle:")))
        );

        // A `severity` field is simply not read: severity is derived from the metrics.
        let mut b = base_args("127.0.0.1:1".parse()?, 1, 2);
        b["severity"] = json!("critical");
        let parsed = parse_submission(&b)?;
        assert_eq!(severity_label(&parsed.draft.metrics.score()?), "medium");
        Ok(())
    }

    struct Rig {
        store: WorkspaceStore,
        policy: ScopePolicy,
        blobs: BlobStore,
        dir: std::path::PathBuf,
        traffic_id: i64,
    }

    fn rig(addr: std::net::SocketAddr) -> Result<Rig, Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        let traffic_id = store.record_traffic(&traffic())?;
        let dir = scratch_dir()?;
        let blobs = BlobStore::open(dir.join("blobs"))?;
        Ok(Rig {
            store,
            policy: ScopePolicy::new(vec![addr.to_string()], vec![], true),
            blobs,
            dir,
            traffic_id,
        })
    }

    impl Rig {
        fn ctx(&self, now_ms: i64, with_blobs: bool) -> GateContext<'_> {
            GateContext {
                policy: &self.policy,
                store: &self.store,
                blobs: with_blobs.then_some(&self.blobs),
                repo_root: None,
                proxy: None,
                vault: None,
                logins: &IDLE_LOGINS,
                now_ms,
            }
        }
    }

    async fn submit(
        ctx: &GateContext<'_>,
        a: &Value,
    ) -> Result<GateOutcome, Box<dyn std::error::Error>> {
        let parsed = parse_submission(a)?;
        Ok(submit_finding(ctx, &parsed.draft, &parsed.proof, &parsed.evidence).await?)
    }

    /// Both proofs find the id free; the failing one finishes after the other was stored.
    #[tokio::test]
    async fn a_proof_that_ran_beside_a_verifying_one_overwrites_nothing() -> TestResult {
        let (_, server) = leaking_server();
        let good = server.await?;
        let r = rig(good)?;
        let slow = serve(|_, _| (200, "nothing".to_string(), Duration::from_millis(700))).await?;
        let policy = ScopePolicy::new(vec![slow.to_string()], vec![], true);
        let slow_ctx = GateContext {
            policy: &policy,
            ..r.ctx(9, true)
        };
        let failing = args(&r.store, slow, r.traffic_id);
        let verifying = args(&r.store, good, r.traffic_id);
        let good_ctx = r.ctx(5, true);
        // Polled in this order: the failing one starts, and reads, first.
        let (failed, verified) =
            tokio::join!(submit(&slow_ctx, &failing), submit(&good_ctx, &verifying));
        assert!(matches!(verified?, GateOutcome::Verified { .. }));
        let GateOutcome::Dismissed { finding, .. } = failed? else {
            return Err("the page without the leak must be dismissed".into());
        };
        assert_eq!(finding.id, "F-ECHO-1-dismissed-9");
        let kept = r.store.get_finding("F-ECHO-1")?.ok_or("kept")?;
        assert_eq!(kept.status, "verified");

        // A proof that verifies nothing is refused by the write itself.
        let parsed = parse_submission(&verifying)?;
        let mut open = kept.clone();
        open.status = FindingStage::Candidate.as_str().to_string();
        let fp = fingerprint(&parsed.draft, &parsed.proof);
        let vector = parsed.draft.metrics.score()?.vector;
        let claim = &parsed.evidence;
        let weaker = store_open(&good_ctx, &fp, &open, &vector, claim, "weaker", &[]);
        assert!(matches!(
            weaker,
            Err(StoreError::FindingHeld { same_bug: true, .. })
        ));
        Ok(())
    }

    #[tokio::test]
    async fn a_failed_reproof_never_overwrites_a_verified_finding() -> TestResult {
        let (_, server) = leaking_server();
        let good = server.await?;
        let r = rig(good)?;
        let first = submit(&r.ctx(5, true), &args(&r.store, good, r.traffic_id)).await?;
        assert!(matches!(first, GateOutcome::Verified { .. }));

        // The same id again, against a page that matches everything: dismissed, but under a new id.
        let always = serve(|_, _| (200, LEAK.to_string(), Duration::ZERO)).await?;
        let policy = ScopePolicy::new(vec![always.to_string()], vec![], true);
        let ctx = GateContext {
            policy: &policy,
            ..r.ctx(9, true)
        };
        let second = submit(&ctx, &args(&r.store, always, r.traffic_id)).await?;
        let GateOutcome::Dismissed { finding, .. } = second else {
            return Err("the always-matching page must be dismissed".into());
        };
        assert_eq!(finding.id, "F-ECHO-1-dismissed-9");

        let original = r.store.get_finding("F-ECHO-1")?.ok_or("original kept")?;
        assert_eq!(original.status, "verified");
        assert_eq!(original.title, "Unescaped output in /search");
        assert_eq!(r.store.list_poc_replays("F-ECHO-1")?.len(), 1);
        let triage = r.store.list_finding_triages()?;
        let kept = triage
            .iter()
            .find(|t| t.finding_id == "F-ECHO-1")
            .ok_or("triage")?;
        assert_eq!(
            (kept.poe_level.as_str(), kept.triage_status.as_str()),
            ("L3", "confirmed")
        );
        assert_eq!(
            r.store
                .get_finding("F-ECHO-1-dismissed-9")?
                .map(|f| f.status),
            Some("dismissed".to_string())
        );
        std::fs::remove_dir_all(&r.dir)?;
        Ok(())
    }

    #[tokio::test]
    async fn a_passing_proof_cannot_take_over_another_findings_id() -> TestResult {
        let (_, server) = leaking_server();
        let addr = server.await?;
        let r = rig(addr)?;
        assert!(matches!(
            submit(&r.ctx(5, true), &args(&r.store, addr, r.traffic_id)).await?,
            GateOutcome::Verified { .. }
        ));
        // Same id, different endpoint (so a different fingerprint).
        let mut other = args(&r.store, addr, r.traffic_id);
        other["attack"]["url"] = json!(format!(
            "http://{addr}/other?q=%3Csvg%2Fonload%3Dalert(1)%3E"
        ));
        other["control"]["url"] = json!(format!("http://{addr}/other?q=harmless"));
        cite_control(&r.store, &mut other);
        let parsed = parse_submission(&other)?;
        let err = submit_finding(
            &r.ctx(6, true),
            &parsed.draft,
            &parsed.proof,
            &parsed.evidence,
        )
        .await
        .err()
        .ok_or("must refuse")?;
        assert!(matches!(err, GateError::IdInUse(id) if id == "F-ECHO-1"));
        assert_eq!(r.store.list_findings()?.len(), 1);

        // The same finding proven again is fine and keeps one row.
        assert!(matches!(
            submit(&r.ctx(7, true), &args(&r.store, addr, r.traffic_id)).await?,
            GateOutcome::Verified { .. }
        ));
        assert_eq!(r.store.list_findings()?.len(), 1);
        std::fs::remove_dir_all(&r.dir)?;
        Ok(())
    }

    #[tokio::test]
    async fn l3_is_refused_without_a_blob_store_and_stores_nothing() -> TestResult {
        let (_, server) = leaking_server();
        let addr = server.await?;
        let r = rig(addr)?;
        let parsed = parse_submission(&args(&r.store, addr, r.traffic_id))?;
        let err = submit_finding(
            &r.ctx(5, false),
            &parsed.draft,
            &parsed.proof,
            &parsed.evidence,
        )
        .await
        .err()
        .ok_or("L3 needs somewhere to keep its artifacts")?;
        assert!(matches!(err, GateError::NoBlobStore));
        assert!(r.store.list_findings()?.is_empty());
        assert!(r.store.list_finding_triages()?.is_empty());
        std::fs::remove_dir_all(&r.dir)?;
        Ok(())
    }

    #[tokio::test]
    async fn traffic_for_another_host_does_not_count_as_evidence() -> TestResult {
        let (hits, server) = leaking_server();
        let addr = server.await?;
        let r = rig(addr)?;
        let mut elsewhere = traffic();
        elsewhere.host = "unrelated.example".to_string();
        let unrelated = r.store.record_traffic(&elsewhere)?;
        let outcome = submit(&r.ctx(5, true), &args(&r.store, addr, unrelated)).await?;
        let GateOutcome::Dismissed { reason, .. } = outcome else {
            return Err("unrelated traffic must not verify".into());
        };
        assert!(
            matches!(&reason, DismissalReason::EvidenceMissing(why) if why.contains("127.0.0.1"))
        );
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        std::fs::remove_dir_all(&r.dir)?;
        Ok(())
    }
}
