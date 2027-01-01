//! A proof a person states: the request that attacks, the one that does not, and what shows the
//! problem. It is judged by the gate exactly as an agent's is. Only a proof that holds writes
//! anything: one that does not creates no finding and leaves any there is as it was.

use std::sync::Arc;

use domain::blobs::BlobStore;
use domain::{FindingRecord, HeaderList, MachineEffect, WorkspaceStore, fingerprint_id};
use policy::{ActionRisk, PolicyDecision, ScopePolicy};
use protect::{AgentVaultBroker, SecretScanner, WrittenHandles, extract_vault_handles};
use proxy::authz::{holds_token, is_login_redirect, roles, saved_config};
use proxy::browser::find_chromium;
use proxy::{Caller, SessionRegistry, account_login};
use url::Url;

use super::{
    GateContext, GateError, Judged, NeededProof, Why, fingerprint_for, judge, normalize_cwe,
    put_roles, store_verified, stored,
};
use crate::auth_diff::RunLogins;
use crate::evidence::EvidenceClaim;
use crate::verifier::access::{self, Victim, is_access_control, only_reads};
use crate::verifier::acting::Acting;
use crate::verifier::{
    DismissalReason, Observation, Oracle, PocProof, PocRequest, ProofReport, ProxyRoute,
    REQUEST_TIMEOUT, RetestCheck, VerifyError, check_proof, control_fit, has_password_field,
    holds_handle, holds_on, is_sensitive_header, send_recorded, text_is_input,
};

/// The longest title a finding takes, in characters.
pub const MAX_TITLE_CHARS: usize = super::MAX_TITLE_CHARS;

/// What a person says shows the problem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Shows {
    /// This text stands in the response body.
    Text(String),
    /// A regular expression matches the response body.
    Pattern(String),
    /// `Name: pattern`, a regular expression on one response header.
    Header(String),
    /// The server works out `{{calc_a}}*{{calc_b}}`.
    Computed,
    /// The server waits `{{delay_s}}` seconds.
    Delay,
    /// The script calling `{{xss_marker}}()` runs in a browser.
    Script,
}

/// A control's answer as the person has already seen it.
#[derive(Debug, Clone)]
pub struct Seen {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// A proof as a person states it.
#[derive(Debug, Clone)]
pub struct Claim {
    pub title: String,
    /// `CWE-<n>` or the number alone.
    pub cwe: String,
    /// `critical`, `high`, `medium`, `low` or `info`.
    pub severity: String,
    pub attack: PocRequest,
    pub control: PocRequest,
    /// Send the control as this role in place of the credentials it holds.
    pub control_role: Option<String>,
    /// For access control: the account whose data the attack gets.
    pub victim_role: Option<String>,
    /// For access control, where it is required: who sends the attack, as a saved role, or
    /// [`roles::ANONYMOUS`]. The attack is sent with that login in place of the one it holds.
    pub attack_as: Option<String>,
    pub shows: Shows,
    /// The status the attack is answered with, asked for beside [`Self::shows`].
    pub status: Option<u16>,
    /// The status the control is answered with when that is a refusal.
    pub control_status: Option<u16>,
    /// The control's last answer, when there is one.
    pub control_seen: Option<Seen>,
}

/// A claim that passed every check that needs no request. Nothing has been sent.
#[derive(Debug)]
pub struct Ready {
    title: String,
    cwe: String,
    severity: String,
    proof: PocProof,
    vault: AgentVaultBroker,
    /// The control goes out with a login, and nobody chose to send it without one.
    control_signs_in: bool,
}

impl Ready {
    /// How many requests a proof that changes data sends, and whether that is the most rather
    /// than the number; `None` when it only reads.
    #[must_use]
    pub fn writes(&self) -> Option<(usize, bool)> {
        if only_reads(&self.proof.attack) && only_reads(&self.proof.control) {
            return None;
        }
        // A timed attack is sent with three delays, and again as the replay; a run that fails
        // on a slow answer is made once more, each time.
        Some(if matches_timed(&self.proof.oracle) {
            (13, true)
        } else {
            (3, false)
        })
    }

    /// The attack's method and URL.
    #[must_use]
    pub fn attack(&self) -> (&str, &str) {
        (&self.proof.attack.method, &self.proof.attack.url)
    }
}

fn matches_timed(oracle: &Oracle) -> bool {
    match oracle {
        Oracle::Timed => true,
        Oracle::All { oracles } => oracles.iter().any(matches_timed),
        _ => false,
    }
}

/// Whether findings of `cwe` are about who may see or do something.
#[must_use]
pub fn about_access(cwe: &str) -> bool {
    parse_cwe(cwe).is_some_and(|cwe| is_access_control(&cwe))
}

fn parse_cwe(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.starts_with(|c: char| c.is_ascii_digit()) {
        normalize_cwe(&format!("CWE-{raw}"))
    } else {
        normalize_cwe(raw)
    }
}

/// Why nothing is proven.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unproven {
    // Found before anything is sent.
    NoTitle,
    BadCwe,
    TextTooShort,
    /// The text is part of what the attack sends, so a page that repeats its input holds it.
    TextIsInput,
    /// The control's last answer already shows it.
    ControlShows,
    SameRequest,
    /// The control is another request than the attack, differing in these parts.
    OtherRequest(String),
    /// A script has to be shown to run.
    NeedsScript,
    /// An injection is shown by what the server computed or how long it waited.
    NeedsServerWork,
    /// A redirect is shown by its `Location`.
    NeedsLocation,
    /// An access-control proof that does not say who sends the attack.
    WhoAttacks,
    /// The attack is sent as the account whose data it is said to get.
    OwnData,
    /// It would delete data more than once.
    Destroys,
    /// A request that changes data is not repeated as other accounts.
    WritesNotCompared,
    OutOfScope(String),
    /// A role cannot be used.
    Role(String),
    /// The proof cannot be run as stated.
    Invalid(String),

    // Found by sending.
    AttackMissed,
    ControlHolds,
    RepeatMissed,
    Cached,
    ControlAnswered(u16),
    AttackAnswered(u16),
    /// An answer asked to sign in.
    SignIn(String),
    /// The control, sent with a login, was asked to sign in: it shows nothing.
    ControlSignIn(String),
    /// An answer's compression cannot be undone.
    Unreadable,
    /// The `Location` does not send the visitor to another host the attack named.
    RedirectEchoed,
    StatusOnly,
    /// What matched came from the request itself.
    Echoed,
    NoBrowser,
    Slow,
    /// The response does not show whose data came back.
    Whose,
    /// A visitor without a login gets the same.
    Anyone,
    /// Anything else the gate held back, in its words.
    Held(String),
}

/// A proof that held, and the finding it is kept in.
#[derive(Debug)]
pub struct Proven {
    pub finding: FindingRecord,
    /// The finding was there already.
    pub joined: bool,
    /// What to say when a person judged the finding: nothing of it was changed.
    pub person: Option<String>,
    /// The finding's earlier retest check is the stronger one, and Retest still uses it.
    pub retest_kept: bool,
    /// The retest check now stored holds a secret as it was typed.
    pub typed_secret: bool,
}

fn spec_words(error: VerifyError) -> String {
    match error {
        VerifyError::InvalidSpec(words) => words,
        other => other.to_string(),
    }
}

/// Check `claim` without sending anything.
///
/// # Errors
/// Why it can not prove a finding, so that it is said before anything leaves.
pub fn ready(
    claim: Claim,
    store: &WorkspaceStore,
    vault: &AgentVaultBroker,
    sessions: &SessionRegistry,
    policy: &ScopePolicy,
) -> Result<Ready, Unproven> {
    let title = claim.title.trim().to_string();
    if title.is_empty() || title.chars().count() > MAX_TITLE_CHARS {
        return Err(Unproven::NoTitle);
    }
    let cwe = parse_cwe(&claim.cwe).ok_or(Unproven::BadCwe)?;
    let text = match &claim.shows {
        Shows::Text(text) => {
            let text = text.trim();
            if text.chars().count() < 2 {
                return Err(Unproven::TextTooShort);
            }
            Some(text)
        }
        _ => None,
    };
    let mut oracle = match &claim.shows {
        Shows::Text(_) => Oracle::BodyRegex {
            pattern: regex::escape(text.unwrap_or_default()),
        },
        Shows::Pattern(pattern) => Oracle::BodyRegex {
            pattern: pattern.clone(),
        },
        Shows::Header(line) => {
            let (name, pattern) = line
                .split_once(':')
                .ok_or_else(|| Unproven::Invalid("Name: pattern".to_string()))?;
            Oracle::HeaderRegex {
                name: name.trim().to_string(),
                pattern: pattern.trim().to_string(),
            }
        }
        Shows::Computed => Oracle::Computed,
        Shows::Delay => Oracle::Timed,
        Shows::Script => Oracle::ScriptExecuted,
    };
    if let Some(status) = claim.status {
        oracle = Oracle::All {
            oracles: vec![oracle, Oracle::Status { status }],
        };
    }
    oracle
        .validate()
        .map_err(|e| Unproven::Invalid(spec_words(e)))?;
    match NeededProof::of(&cwe) {
        Some(NeededProof::ScriptRan) if claim.shows != Shows::Script => {
            return Err(Unproven::NeedsScript);
        }
        Some(NeededProof::ServerWork) if !oracle.asks_server_work() => {
            return Err(Unproven::NeedsServerWork);
        }
        _ => {}
    }
    if cwe == "CWE-601" && !oracle.reads_location() {
        return Err(Unproven::NeedsLocation);
    }

    let access = is_access_control(&cwe);
    let attack_as = claim
        .attack_as
        .filter(|_| access)
        .map(|role| role.trim().to_string())
        .filter(|role| !role.is_empty());
    let mut attack = claim.attack;
    if attack_as.is_some() {
        without_credentials(store, &mut attack)?;
    }
    let mut control = claim.control;
    // A control that holds the attacker's own saved sign-in is sent as that account too: a
    // retest reads a fix only when the control signs in as the attack does.
    let victim_role = claim.victim_role.filter(|_| access);
    let control_role = claim.control_role.or_else(|| {
        let attacker = attack_as.as_ref()?;
        account_of(
            std::slice::from_ref(attacker),
            &control,
            store,
            vault,
            policy,
        )
        .or_else(|| {
            holds_live_session(store, sessions, attacker, victim_role.as_deref(), &control)
                .then(|| attacker.clone())
        })
    });
    if control_role.is_some() {
        without_credentials(store, &mut control)?;
    }
    // Checked after the role is put on: one with a login of its own carries it then.
    let chosen_anonymous = control_role
        .as_deref()
        .is_some_and(|role| role.trim().eq_ignore_ascii_case(roles::ANONYMOUS));
    let mut proof = PocProof {
        attack,
        control,
        oracle,
        victim: victim_role.map(|role| Victim {
            role,
            headers: std::collections::BTreeMap::new(),
            account: None,
            attacker: None,
        }),
        expected_control_status: claim.control_status,
        sent_as: Default::default(),
    };
    let roles = put_roles(
        &mut proof,
        attack_as.as_deref(),
        control_role.as_deref(),
        store,
        vault,
    )
    .map_err(Unproven::Role)?;

    if proof.destroys() {
        return Err(Unproven::Destroys);
    }
    if access && !only_reads(&proof.attack) {
        return Err(Unproven::WritesNotCompared);
    }
    if access {
        let Some(attacker) = &attack_as else {
            return Err(Unproven::WhoAttacks);
        };
        if proof
            .victim
            .as_ref()
            .is_some_and(|victim| victim.role.trim().eq_ignore_ascii_case(attacker))
        {
            return Err(Unproven::OwnData);
        }
    }
    for url in [&proof.attack.url, &proof.control.url] {
        if let PolicyDecision::Deny { reason } = policy.evaluate_url(url, ActionRisk::Passive) {
            return Err(Unproven::OutOfScope(reason));
        }
    }
    if proof.attack == proof.control {
        return Err(Unproven::SameRequest);
    }
    check_proof(&proof).map_err(|e| Unproven::Invalid(spec_words(e)))?;
    control_fit(&proof).map_err(Unproven::OtherRequest)?;
    if let Some(text) = text
        && text_is_input(&cwe, text, &proof.attack, &proof.control)
    {
        return Err(Unproven::TextIsInput);
    }
    if let Some(seen) = claim.control_seen
        && matches!(
            claim.shows,
            Shows::Text(_) | Shows::Pattern(_) | Shows::Header(_)
        )
        && holds_on(&proof.oracle, seen.status, seen.headers, seen.body)
    {
        return Err(Unproven::ControlShows);
    }
    let control_signs_in = !chosen_anonymous && signs_in(store, &proof.control)?;
    Ok(Ready {
        title,
        cwe,
        severity: claim.severity,
        proof,
        vault: roles.vault,
        control_signs_in,
    })
}

/// Whether `request` holds the session that the login of `attacker`, an account that signs in
/// by itself, holds now, and not one the victim's holds too.
fn holds_live_session(
    store: &WorkspaceStore,
    sessions: &SessionRegistry,
    attacker: &str,
    victim: Option<&str>,
    request: &PocRequest,
) -> bool {
    let Ok(url) = Url::parse(&request.url) else {
        return false;
    };
    let headers: HeaderList = request
        .headers
        .iter()
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    let holds = |name: &str| {
        matches!(account_login(store, name, &url), Ok(Some(account))
            if sessions.holds_session_of(&account, &headers))
    };
    holds(attacker) && !victim.is_some_and(holds)
}

fn without_credentials(store: &WorkspaceStore, request: &mut PocRequest) -> Result<(), Unproven> {
    let mut headers: HeaderList = std::mem::take(&mut request.headers).into_iter().collect();
    roles::strip_credentials(store, &mut headers).map_err(Unproven::Role)?;
    request.headers = headers
        .iter()
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect();
    Ok(())
}

/// Whether `request` goes out with a login.
fn signs_in(store: &WorkspaceStore, request: &PocRequest) -> Result<bool, Unproven> {
    if request.account.is_some() || holds_handle(request) {
        return Ok(true);
    }
    let mut stripped = request.clone();
    without_credentials(store, &mut stripped)?;
    Ok(stripped.headers != request.headers)
}

/// The one account of `names` whose saved credential `request` holds, to fill in who sends the
/// attack. An account that signs in by itself has none to compare.
#[must_use]
pub fn account_of(
    names: &[String],
    request: &PocRequest,
    store: &WorkspaceStore,
    vault: &AgentVaultBroker,
    policy: &ScopePolicy,
) -> Option<String> {
    let held: HeaderList = request
        .headers
        .iter()
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    let pairs = |value: &str| {
        value
            .split(';')
            .map(|pair| pair.trim().to_string())
            .filter(|pair| !pair.is_empty())
            .collect::<Vec<_>>()
    };
    let mut found = names.iter().filter(|name| {
        let Ok(role) = roles::apply(store, vault, name, &request.url) else {
            return false;
        };
        if role.headers.is_empty() {
            return false;
        }
        let saved: HeaderList = role.headers.into_iter().collect();
        let written = WrittenHandles::of(&request.url, &saved, b"");
        let Ok(real) = role.vault.inject_http_request(
            "verify_poc",
            &request.method,
            &request.url,
            &saved,
            b"",
            policy,
            None,
            &written,
        ) else {
            return false;
        };
        real.headers.iter().all(|(header, value)| {
            let Some(own) = held.get_joined(header) else {
                return false;
            };
            if header.eq_ignore_ascii_case("cookie") {
                let own = pairs(&own);
                pairs(value).iter().all(|pair| own.contains(pair))
            } else {
                own == value
            }
        })
    });
    let first = found.next()?;
    found.next().is_none().then(|| first.clone())
}

/// Whether the answer to a request for `url` asks to sign in: a 401, a redirect to a sign-in
/// page or a sign-in form.
fn asks_sign_in(url: &str, seen: &Observation) -> bool {
    seen.status == 401
        || ((300..400).contains(&seen.status)
            && seen.headers.iter().any(|(name, to)| {
                name.eq_ignore_ascii_case("location") && is_login_redirect(url, to)
            }))
        || ((200..300).contains(&seen.status) && has_password_field(seen.read()))
}

fn dismissed(reason: &DismissalReason, report: &ProofReport, proof: &PocProof) -> Unproven {
    let asked = match reason {
        DismissalReason::OracleFailedOnAttack | DismissalReason::AttackNotSuccessful(_) => {
            Some((&proof.attack.url, &report.attack))
        }
        DismissalReason::ControlInvalid(_) => report
            .control
            .as_ref()
            .map(|seen| (&proof.control.url, seen)),
        DismissalReason::ReplayDiverged => {
            report.replay.as_ref().map(|seen| (&proof.attack.url, seen))
        }
        _ => None,
    };
    if let Some((_, seen)) = asked.filter(|(url, seen)| asks_sign_in(url, seen)) {
        return Unproven::SignIn(format!("HTTP {}", seen.status));
    }
    match reason {
        DismissalReason::OracleFailedOnAttack => Unproven::AttackMissed,
        DismissalReason::OracleHeldOnControl => Unproven::ControlHolds,
        DismissalReason::ReplayDiverged => Unproven::RepeatMissed,
        DismissalReason::ReplayCached => Unproven::Cached,
        DismissalReason::ControlInvalid(status) => Unproven::ControlAnswered(*status),
        DismissalReason::AttackNotSuccessful(status) => Unproven::AttackAnswered(*status),
        // Said of cited evidence, which a person cites none of.
        other => Unproven::Held(other.note()),
    }
}

fn held(why: Why) -> Unproven {
    match why {
        Why::Destroys => Unproven::Destroys,
        Why::NotSignedIn(error) => Unproven::SignIn(error.to_string()),
        Why::NoBrowser => Unproven::NoBrowser,
        Why::Slow => Unproven::Slow,
        Why::Missing(super::STATUS_ONLY_NOTE) => Unproven::StatusOnly,
        Why::Missing(super::ECHO_NOTE) => Unproven::Echoed,
        Why::Missing(super::REDIRECT_NOTE) => Unproven::RedirectEchoed,
        Why::Missing(note) => Unproven::Held(note.to_string()),
        Why::Differs(differ) => Unproven::OtherRequest(differ),
        Why::Access(note) => match note.as_ref() {
            access::ANYONE | access::CARRIED => Unproven::Anyone,
            access::WHOSE | access::WHOSE_NAMED => Unproven::Whose,
            access::CHANGES => Unproven::WritesNotCompared,
            _ => Unproven::Held(note.into_owned()),
        },
    }
}

/// Send the proof of `ready` and keep it when it holds. The exchanges stay in History.
///
/// # Errors
/// The proof could not be run (no answer, a stop, a send the policy refused) or a write failed.
pub async fn prove(
    ready: Ready,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    blobs: &BlobStore,
    sessions: &Arc<SessionRegistry>,
    now_ms: i64,
) -> Result<Result<Proven, Unproven>, GateError> {
    let logins = RunLogins {
        sessions: Arc::clone(sessions),
        budget: Arc::default(),
    };
    let ctx = GateContext {
        policy,
        store,
        blobs: Some(blobs),
        repo_root: None,
        proxy: Some(ProxyRoute::History {
            store,
            blobs: Some(blobs),
        }),
        vault: Some(&ready.vault),
        logins: &logins,
        now_ms,
    };
    // A person's run: their own logins, and what is answered is kept as evidence.
    let acting = Acting::new(store, Some(blobs), sessions, Caller::Retest);
    let judged = judge(find_chromium(), &ctx, &ready.cwe, &ready.proof, &acting).await;
    let (report, mut others) = match judged {
        Err(GateError::Verify(VerifyError::Unreadable)) => return Ok(Err(Unproven::Unreadable)),
        Err(error) => return Err(error),
        Ok(Judged::Held { why, .. }) => return Ok(Err(held(why))),
        Ok(Judged::Dismissed { reason, report }) => {
            return Ok(Err(dismissed(&reason, &report, &ready.proof)));
        }
        Ok(Judged::Proven { report, others }) => (*report, *others),
    };
    // A session that ran out answers the control with a sign-in, and anything differs from that.
    if ready.control_signs_in
        && let Some(control) = &report.control
        && asks_sign_in(&ready.proof.control.url, control)
        && !((200..300).contains(&control.status) && has_password_field(report.attack.read()))
        && !refusal_is_meant(&ready, control.status, policy, store, blobs).await
    {
        return Ok(Err(Unproven::ControlSignIn(format!(
            "HTTP {}",
            control.status
        ))));
    }

    let runs = [
        ("The attack.", Some(&report.attack)),
        ("The control.", report.control.as_ref()),
        ("The attack repeated.", report.replay.as_ref()),
    ];
    let mut exchanges: Vec<(String, i64)> = runs
        .into_iter()
        .filter_map(|(what, seen)| Some((what.to_string(), seen?.traffic_id?)))
        .collect();
    exchanges.append(&mut others.exchanges);
    others.exchanges = exchanges;

    let attack = &ready.proof.attack;
    let fingerprint = fingerprint_for(&ready.cwe, &attack.method, &attack.url);
    let known = match store.find_finding_by_fingerprint(&fingerprint)? {
        Some(id) => store.get_finding(&id)?,
        None => None,
    };
    let judged = match &known {
        Some(f) => store
            .judged_reply(&f.id, MachineEffect::Disagrees)?
            .is_some(),
        None => false,
    };
    // One only a failed proof left is written as this one; any other keeps its words, and one
    // a person judged is left as they had it.
    let joined = known
        .as_ref()
        .is_some_and(|f| judged || f.status != "dismissed");
    let reused = known.is_some() && !joined;
    let retest_kept = match &known {
        Some(f) if joined => store
            .finding_retest_check(&f.id)?
            .is_some_and(|check| outlasts(&check, judged, store, &ready.vault, sessions)),
        _ => false,
    };
    if retest_kept && let Some(f) = &known {
        others.check = None;
        others.note = store
            .list_finding_triages()?
            .into_iter()
            .find(|t| t.finding_id == f.id)
            .map(|t| t.verification_note);
    }
    let typed_secret = others.check.is_some()
        && [&ready.proof.attack, &ready.proof.control]
            .into_iter()
            .any(holds_typed_secret);
    let curl = Some(masked(&report.curl_command));
    let finding = match known {
        Some(known) if joined => FindingRecord {
            status: "verified".to_string(),
            traffic_id: known.traffic_id.or(report.attack.traffic_id),
            poc_script: if retest_kept {
                known.poc_script.clone()
            } else {
                curl
            },
            ..known
        },
        known => FindingRecord {
            id: known.map_or_else(
                || format!("F-proof-{}", fingerprint_id(&fingerprint)),
                |f| f.id,
            ),
            title: ready.title,
            severity: ready.severity,
            vuln_class: ready.cwe,
            status: "verified".to_string(),
            asset_id: None,
            traffic_id: report.attack.traffic_id,
            summary: masked(&format!("{} {}", attack.method, attack.url)),
            poc_script: curl,
            created_at_ms: now_ms,
        },
    };
    let write = store_verified(
        &ctx,
        &fingerprint,
        &finding,
        None,
        &EvidenceClaim::default(),
        &report,
        &others,
    )?;
    // The score of the failed proof whose record this one takes says nothing of it.
    if reused {
        store.clear_finding_cvss4_vector(&write.finding_id)?;
    }
    let (finding, person) = stored(&ctx, &write, finding)?;
    Ok(Ok(Proven {
        finding,
        joined,
        person,
        retest_kept,
        typed_secret,
    }))
}

/// Whether the sign-in answer `status` on a signed-in control is the refusal the person
/// declared, and not a login that ran out: the login is shown to work in this run.
async fn refusal_is_meant(
    ready: &Ready,
    status: u16,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    blobs: &BlobStore,
) -> bool {
    let proof = &ready.proof;
    if proof.expected_control_status != Some(status) || (200..300).contains(&status) {
        return false;
    }
    // An account's answer is kept only while its session is shown to be signed in.
    if proof.control.account.is_some() {
        return true;
    }
    match &proof.sent_as.control {
        Some(name) => {
            let url = &proof.control.url;
            role_works(policy, store, blobs, &ready.vault, name, url).await
        }
        None => false,
    }
}

/// Whether the retest check a finding holds stays when it is proven again: it can still sign
/// in, and either a person judged the finding or the check signs in by role alone, with no
/// typed cookie that will run out.
fn outlasts(
    check: &str,
    judged: bool,
    store: &WorkspaceStore,
    vault: &AgentVaultBroker,
    sessions: &SessionRegistry,
) -> bool {
    let Ok(check) = serde_json::from_str::<RetestCheck>(check) else {
        return false;
    };
    let Ok((proof, _)) = check.signed_in(Some(store), Some(vault), sessions) else {
        return false;
    };
    let requests = [&proof.attack, &proof.control];
    judged
        || (requests
            .into_iter()
            .any(|request| request.account.is_some() || holds_handle(request))
            && !requests.into_iter().any(holds_typed_secret))
}

/// Whether the saved role `name`'s check page shows its login working now, as Authz asks it:
/// a 2xx that holds a value named for the account, from the request's own origin.
async fn role_works(
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    blobs: &BlobStore,
    vault: &AgentVaultBroker,
    name: &str,
    request: &str,
) -> bool {
    let config = saved_config(store);
    let Some((_, account)) = config
        .accounts
        .iter()
        .find(|(held, _)| held.eq_ignore_ascii_case(name))
    else {
        return false;
    };
    let (Some(page), Ok(request)) = (&account.check_url, Url::parse(request)) else {
        return false;
    };
    if Url::parse(page).map(|page| page.origin()) != Ok(request.origin()) {
        return false;
    }
    let Ok(role) = roles::apply(store, vault, name, page) else {
        return false;
    };
    let mut ask = PocRequest {
        method: "GET".to_string(),
        url: page.clone(),
        headers: std::collections::BTreeMap::new(),
        body: None,
        account: None,
    };
    ask.put_role(role.headers);
    let Ok((seen, _)) = send_recorded(
        policy,
        &ask,
        Some(&role.vault),
        store,
        Some(blobs),
        None,
        REQUEST_TIMEOUT,
    )
    .await
    else {
        return false;
    };
    let text = String::from_utf8_lossy(seen.read()).to_lowercase();
    (200..300).contains(&seen.status)
        && account.values.iter().any(|value| {
            let value = value.trim().to_lowercase();
            !value.is_empty() && holds_token(&text, &value)
        })
}

fn masked(text: &str) -> String {
    SecretScanner::new().redact_safe(text).0
}

/// Whether `request`, as a retest stores it, holds a secret and not what stands for one.
fn holds_typed_secret(request: &PocRequest) -> bool {
    let header = request
        .headers
        .iter()
        .any(|(name, value)| is_sensitive_header(name) && extract_vault_handles(value).is_empty());
    let scanner = SecretScanner::new();
    header
        || std::iter::once(&request.url)
            .chain(&request.body)
            .any(|text| scanner.redact_safe(text).1 > 0)
}

#[cfg(test)]
#[path = "person_tests.rs"]
mod tests;
