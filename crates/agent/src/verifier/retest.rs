//! Retesting a proven finding: the control first, then the finding's own request, and a verdict
//! from [`RetestVerdict::judge`]. A verdict of `fixed` needs a control that passed and an answer
//! that can show the oracle does not hold.

use std::collections::BTreeSet;

use domain::{AttackCheck, ControlCheck, RetestVerdict, WorkspaceStore};
use policy::ScopePolicy;
use protect::AgentVaultBroker;
use proxy::authz::roles;
use proxy::{Caller, SessionRegistry};
use serde::{Deserialize, Serialize};

use super::access::{self, Held, SavedAccounts, Shown};
use super::acting::{self, Acting};
use super::{
    CompiledOracle, Observation, PageScripts, PocProof, PocRequest, ProxyRoute, ReadAs,
    ScriptCheck, ScriptHistory, Sending, VerifyError, Via, check_proof, extract_vault_handles,
    holds_handle, is_sensitive_header, is_success, route, sample, served_from_cache, uncached,
};

/// What a retest says when what the proof signed in with cannot be had again.
const SIGN_IN_GONE: &str = "The saved sign-in is gone: prove it again.";

/// Words of an answer that asks to sign in.
const SIGN_IN_WORDS: [&str; 7] = [
    "session expired",
    "session has expired",
    "please log in",
    "please sign in",
    "not logged in",
    "authentication required",
    "unauthorized",
];
/// The most of a proven control's body a saved check keeps.
const MAX_RECORDED_BODY_BYTES: usize = 64 * 1024;
/// Words of an answer from something standing in front of the application. A plain refusal by
/// the application ("access denied") is not among them: that is what a fix looks like.
const BLOCK_PAGE_WORDS: [&str; 15] = [
    "captcha",
    "request blocked",
    "request has been blocked",
    "you have been blocked",
    "web application firewall",
    "attention required",
    "rate limit",
    "too many requests",
    // Azure Front Door and Application Gateway.
    "the request is blocked",
    "microsoft-azure-application-gateway",
    // Imperva (Incapsula).
    "incapsula incident id",
    // Akamai, whose reference line is written in entities.
    "errors.edgesuite.net",
    "reference&#32;&#35;",
    // Sucuri.
    "sucuri website firewall",
    // F5 BIG-IP ASM, answered as a 200.
    "the requested url was rejected",
];

/// What one retest saw and what follows from it.
/// What a retest of a finding runs, saved when the finding was proven.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetestCheck {
    pub proof: PocProof,
    /// The control's answer when the finding was proven. A control that no longer reads like
    /// it says nothing about the session the retest relies on.
    pub control_then: RecordedControl,
    /// The scripts the attack's page asked for when the finding was proven; `None` in a check
    /// saved before pages were given any.
    #[serde(default)]
    pub scripts_then: Option<PageScripts>,
    /// What a proof of access control was judged by; `None` for any other.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accounts: Option<SavedAccounts>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordedControl {
    pub status: u16,
    /// The decoded body, as far as two answers are compared.
    pub body: String,
    /// The key paths of a JSON answer, read from the whole body.
    #[serde(default)]
    pub key_paths: Option<BTreeSet<String>>,
}

impl RetestCheck {
    #[must_use]
    pub fn new(proof: PocProof, control: &Observation, scripts: &PageScripts) -> Self {
        let (control, _) = decoded(control.clone());
        Self {
            proof,
            control_then: RecordedControl {
                status: control.status,
                body: String::from_utf8_lossy(comparable(&control.body)).into_owned(),
                key_paths: key_paths(&control.body),
            },
            scripts_then: Some(scripts.clone()),
            accounts: None,
        }
    }

    /// The proof as it is to be sent now, and the vault that fills it in. A role's handle
    /// lasts only as long as the app runs, so each role's credential is put on again, as the
    /// workspace has it at this moment. A check saved before it named its roles names them in
    /// its handles, which is read only once a handle is dead.
    ///
    /// # Errors
    /// A sign-in that cannot be had again, in words to show: nothing may be sent then.
    pub(crate) fn signed_in(
        &self,
        store: Option<&WorkspaceStore>,
        vault: Option<&AgentVaultBroker>,
        sessions: &SessionRegistry,
    ) -> Result<(PocProof, Option<AgentVaultBroker>), String> {
        let mut proof = self.proof.clone();
        let mut granted = Vec::new();
        let (Some(store), Some(vault)) = (store, vault) else {
            let dead = |value: &String| {
                value.contains("{{vault:") && !vault.is_some_and(|vault| vault.knows(value))
            };
            return if [&proof.attack, &proof.control]
                .into_iter()
                .flat_map(|request| request.headers.values())
                .chain(
                    proof
                        .victim
                        .iter()
                        .flat_map(|victim| victim.headers.values()),
                )
                .any(dead)
            {
                Err(SIGN_IN_GONE.to_string())
            } else {
                Ok((proof, vault.cloned()))
            };
        };
        let apply = |name: &str, url: &str| {
            let roles = roles::list(store, vault, sessions)?;
            if !roles
                .iter()
                .any(|role| role.name.eq_ignore_ascii_case(name))
            {
                return Err(format!(
                    "The saved role '{name}' no longer exists. Prove it again."
                ));
            }
            roles::apply(store, vault, name, url)
                .map_err(|why| format!("{SIGN_IN_GONE} ({name}: {why})"))
        };
        let sent_as = proof.sent_as.clone();
        for (request, recorded) in [
            (&mut proof.attack, sent_as.attack),
            (&mut proof.control, sent_as.control),
        ] {
            let dead: Vec<String> = request
                .headers
                .values()
                .filter(|value| !vault.knows(value))
                .flat_map(|value| extract_vault_handles(value))
                .collect();
            let name = match recorded {
                Some(name) => name,
                None if dead.is_empty() => continue,
                None => dead
                    .iter()
                    .find_map(|key| role_of_handle(store, vault, sessions, key))
                    .ok_or_else(|| SIGN_IN_GONE.to_string())?,
            };
            let role = apply(&name, &request.url)?;
            request.drop_role(&role.headers);
            if let Some(account) = &role.account {
                request.account = Some(account.name().to_string());
            }
            granted.extend(request.put_role(role.headers));
        }
        // A credential given as it is needs no role to be had again.
        if let Some(victim) = &mut proof.victim
            && victim
                .headers
                .values()
                .any(|value| !extract_vault_handles(value).is_empty())
        {
            let role = apply(&victim.role, &proof.attack.url)?;
            granted.extend(role.headers.iter().map(|(_, handle)| handle.clone()));
            victim.headers = role.headers.into_iter().collect();
            if let Some(account) = &role.account {
                victim.account = Some(account.name().to_string());
            }
        }
        let handles: Vec<&str> = granted.iter().map(String::as_str).collect();
        Ok((proof, Some(vault.granting(&handles))))
    }
}

/// The saved role the handle `key` (`role/<label>_<random>`) was sealed for. A label spells
/// several names alike, so only the role whose name is the label itself is taken.
fn role_of_handle(
    store: &WorkspaceStore,
    vault: &AgentVaultBroker,
    sessions: &SessionRegistry,
    key: &str,
) -> Option<String> {
    let (label, _) = key.strip_prefix("role/")?.rsplit_once('_')?;
    let mut found = roles::list(store, vault, sessions)
        .ok()?
        .into_iter()
        .map(|role| role.name)
        .filter(|name| name.eq_ignore_ascii_case(label));
    let first = found.next()?;
    found.next().is_none().then_some(first)
}

/// `seen` with its body decoded per `Content-Encoding`, and whether it could be read. A body
/// that cannot be decoded is left out, so no oracle is judged on encoded bytes.
fn decoded(mut seen: Observation) -> (Observation, bool) {
    let codings = seen
        .headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("content-encoding"))
        .map(|(_, value)| value.as_str())
        .collect::<Vec<_>>()
        .join(",");
    if codings.is_empty() {
        return (seen, true);
    }
    match proxy::encoding::unpack_for_export(&codings, &seen.body) {
        Some(body) => {
            seen.body = body;
            seen.read_as = ReadAs::AsSent;
            (seen, true)
        }
        None => {
            seen.body = Vec::new();
            seen.read_as = ReadAs::AsSent;
            (seen, false)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetestReport {
    pub verdict: RetestVerdict,
    /// Why, in plain words.
    pub summary: String,
    pub control_check: ControlCheck,
    /// `None` when the finding's own request was not sent.
    pub attack_check: Option<AttackCheck>,
    pub control: Option<Observation>,
    pub attack: Option<Observation>,
}

impl RetestReport {
    fn new(
        control_check: ControlCheck,
        control: Option<Observation>,
        attack: Option<(AttackCheck, Option<Observation>)>,
        summary: String,
    ) -> Self {
        let (attack_check, attack) = match attack {
            Some((check, seen)) => (Some(check), seen),
            None => (None, None),
        };
        let verdict = RetestVerdict::judge(control_check, attack_check);
        let summary = match verdict.next_step() {
            Some(step) => format!("{summary} {step}"),
            None => summary,
        };
        Self {
            verdict,
            summary,
            control_check,
            attack_check,
            control,
            attack,
        }
    }

    /// The status of the answer the verdict rests on.
    #[must_use]
    pub fn status_code(&self) -> Option<u16> {
        self.attack
            .as_ref()
            .or(self.control.as_ref())
            .map(|seen| seen.status)
    }

    /// Both answers and how they were read, to keep as the retest's evidence. Values of
    /// credential headers are left out.
    #[must_use]
    pub fn evidence_json(&self) -> Vec<u8> {
        let kept = |seen: &Observation| {
            let mut seen = seen.clone();
            for (name, value) in &mut seen.headers {
                if is_sensitive_header(name) {
                    *value = "<REDACTED>".to_string();
                }
            }
            serde_json::from_slice::<serde_json::Value>(&seen.to_blob_json()).unwrap_or_default()
        };
        serde_json::json!({
            "verdict": self.verdict,
            "summary": self.summary,
            "control_check": self.control_check,
            "attack_check": self.attack_check,
            "control": self.control.as_ref().map(kept),
            "attack": self.attack.as_ref().map(kept),
        })
        .to_string()
        .into_bytes()
    }
}

/// Retest `check` against the target as it is now. Every way of not finding out is a verdict
/// too, so there is nothing to fail with.
pub async fn run_retest(
    policy: &ScopePolicy,
    check: &RetestCheck,
    proxy: ProxyRoute<'_>,
    vault: Option<&AgentVaultBroker>,
    history: Option<ScriptHistory<'_>>,
    sessions: &SessionRegistry,
) -> RetestReport {
    // Logins and the record of their attempts are in History.
    let kept = match proxy {
        ProxyRoute::History { store, blobs } | ProxyRoute::Listener { store, blobs, .. } => {
            Some((store, blobs))
        }
        ProxyRoute::External(..) | ProxyRoute::Direct(_) => {
            history.map(|history| (history.store, Some(history.blobs)))
        }
    };
    let (proof, vault) = match check.signed_in(kept.map(|(store, _)| store), vault, sessions) {
        Ok(signed_in) => signed_in,
        Err(why) => {
            return RetestReport::new(ControlCheck::ExecutionFailed, None, None, why);
        }
    };
    let check = &RetestCheck {
        proof,
        ..check.clone()
    };
    let (proof, vault) = (&check.proof, vault.as_ref());
    let oracle = match check_proof(proof) {
        Ok(oracle) => oracle,
        Err(err) => {
            return RetestReport::new(
                ControlCheck::NotConfigured,
                None,
                None,
                format!("The saved check cannot be used, so nothing was sent: {err}"),
            );
        }
    };
    if proof.destroys() {
        return RetestReport::new(
            ControlCheck::NotConfigured,
            None,
            None,
            "Not verified: this check deletes data, and a deletion is never sent again on its \
             own, so nothing was sent."
                .to_string(),
        );
    }
    let via = match route(proof, proxy) {
        Ok(via) => via,
        Err(err) => {
            return RetestReport::new(
                ControlCheck::ExecutionFailed,
                None,
                None,
                format!("Nothing was sent: {err}"),
            );
        }
    };
    if vault.is_some_and(|vault| {
        [&proof.control, &proof.attack]
            .iter()
            .flat_map(|request| request.headers.values())
            .chain(
                proof
                    .victim
                    .iter()
                    .flat_map(|victim| victim.headers.values()),
            )
            .any(|value| vault.credential_expired(value))
    }) {
        return RetestReport::new(
            ControlCheck::AuthFailed,
            None,
            None,
            "The saved sign-in has expired, so nothing was sent.".to_string(),
        );
    }
    let not_used = |why: String| {
        RetestReport::new(
            ControlCheck::AuthFailed,
            None,
            None,
            format!("Nothing was concluded. {why}"),
        )
    };
    let acting = match (acting::acts(proof), kept) {
        (false, _) => None,
        (true, Some((store, blobs))) => Some(Acting::new(store, blobs, sessions, Caller::Retest)),
        (true, None) => {
            return not_used(
                "The saved check signs an account in, and there is no History to do it from, \
                 so nothing was sent."
                    .to_string(),
            );
        }
    };
    if let Some(Err(error)) = acting.as_ref().map(|acting| acting.check(proof)) {
        return not_used(format!("Nothing was sent: {error}"));
    }
    let mut scripts = ScriptCheck::new(proxy::browser::find_chromium(), history);
    let report = retest(
        policy,
        check,
        via,
        vault,
        acting.as_ref(),
        &oracle,
        &mut scripts,
    )
    .await;
    scripts.close().await;
    if let Some(acting) = &acting {
        if let Some(why) = acting.refusal() {
            return not_used(why);
        }
        if let Err(error) = acting.confirm_all(policy).await {
            return not_used(error.to_string());
        }
    }
    report
}

async fn retest(
    policy: &ScopePolicy,
    saved: &RetestCheck,
    via: Via<'_>,
    vault: Option<&AgentVaultBroker>,
    acting: Option<&Acting<'_>>,
    oracle: &CompiledOracle,
    scripts: &mut ScriptCheck<'_>,
) -> RetestReport {
    let proof = &saved.proof;
    let (delays, _) = super::fill::delays();
    let sending = Sending { via, vault, acting };
    let sent = sample(policy, &proof.control, sending, oracle, scripts, delays).await;
    let control_as_sent;
    let (control, readable) = match sent {
        Ok(control) => {
            control_as_sent = saved.accounts.is_some().then(|| control.clone());
            decoded(control)
        }
        Err(err) => {
            return RetestReport::new(
                ControlCheck::ExecutionFailed,
                None,
                None,
                format!("The control request got no answer: {err}"),
            );
        }
    };
    let (check, why) = read_control(saved, oracle, &control, readable);
    if check != ControlCheck::Passed {
        return RetestReport::new(check, Some(control), None, why);
    }
    let sent = sample(
        policy,
        &uncached(&proof.attack),
        sending,
        oracle,
        scripts,
        delays,
    )
    .await;
    let (attack_check, attack, why) = match sent {
        Ok(attack) => {
            // Kept as it came: the access judgement decodes for itself.
            let raw = saved.accounts.as_ref().map(|by| (by, attack.clone()));
            let (attack, readable) = decoded(attack);
            let (mut check, mut why) = read_attack(saved, oracle, &control, &attack, readable);
            if check == AttackCheck::Reproduced
                && let Some((accounts, raw)) = raw
            {
                let held = Held {
                    policy,
                    proof,
                    oracle,
                    attack: &raw,
                    control: control_as_sent.as_ref().unwrap_or(&control),
                    vault,
                    acting,
                    accounts,
                };
                match access::look(held, via, None)
                    .await
                    .map(|looked| looked.shown)
                {
                    Ok(Shown::Flaw(seen)) => why = format!("{why} {seen}"),
                    Ok(Shown::Held(note)) => {
                        check = AttackCheck::Ambiguous;
                        why = note.into_owned();
                    }
                    Err(err) => {
                        check = AttackCheck::ExecutionFailed;
                        why = format!("Who else gets the answer could not be asked: {err}");
                    }
                }
            }
            (check, Some(attack), why)
        }
        Err(err @ VerifyError::ResponseTooLarge { .. }) => (
            AttackCheck::Ambiguous,
            None,
            format!("The answer could not be read whole: {err}"),
        ),
        Err(err) => (
            AttackCheck::ExecutionFailed,
            None,
            format!("The control passed, and then the request got no answer: {err}"),
        ),
    };
    RetestReport::new(check, Some(control), Some((attack_check, attack)), why)
}

fn read_control(
    saved: &RetestCheck,
    oracle: &CompiledOracle,
    seen: &Observation,
    readable: bool,
) -> (ControlCheck, String) {
    let proof = &saved.proof;
    let status = seen.status;
    let expected = proof.expected_control_status == Some(status);
    let (check, why) = if is_server_trouble(status) {
        (
            ControlCheck::ExecutionFailed,
            format!("The control request was answered HTTP {status}."),
        )
    } else if !expected
        && (matches!(status, 401 | 403)
            || asks_to_sign_in(&proof.control, seen, &saved.control_then))
    {
        (
            ControlCheck::AuthFailed,
            format!("The control request was not let in (HTTP {status}). Sign in again."),
        )
    } else if !expected && (proof.expected_control_status.is_some() || !is_success(status)) {
        (
            ControlCheck::Ambiguous,
            format!("The control request was answered HTTP {status}, which is not how it should."),
        )
    } else if served_from_cache(seen) {
        (
            ControlCheck::Ambiguous,
            "The control request was answered from a cache.".to_string(),
        )
    } else if !readable {
        (
            ControlCheck::Ambiguous,
            "The control request was answered in an encoding that cannot be decoded.".to_string(),
        )
    } else if oracle.holds(seen) {
        (
            ControlCheck::Ambiguous,
            "The check also holds on the control request, so it cannot tell the two apart."
                .to_string(),
        )
    } else if says_sign_in(&saved.control_then, seen) {
        // Before the comparison: an expired session can keep every field of the answer.
        (
            ControlCheck::AuthFailed,
            format!("The control request was answered with a request to sign in (HTTP {status})."),
        )
    } else if !resembles(&saved.control_then, seen) {
        (
            ControlCheck::Ambiguous,
            "The control request no longer reads as it did when the finding was proven (its \
             fields, its words, or a value such as `success`, `status` or `code`), so the saved \
             sign-in may no longer work, or the record itself has moved on."
                .to_string(),
        )
    } else {
        (ControlCheck::Passed, String::new())
    };
    (check, why)
}

/// Whether `seen` is still the answer recorded when the finding was proven, by what outlives an
/// ordinary day: a JSON answer keeps the places its values stand in, however many a list holds
/// and whatever they say; any other keeps its words, leaving out tokens and numbers.
fn resembles(then: &RecordedControl, seen: &Observation) -> bool {
    if then.status != seen.status || then.body.is_empty() != seen.body.is_empty() {
        return false;
    }
    let paths = then
        .key_paths
        .clone()
        .or_else(|| key_paths(then.body.as_bytes()));
    if let Some(paths) = paths {
        // A list that emptied loses the places its items had, and so does not read the same.
        return key_paths(&seen.body).is_some_and(|now| {
            if paths.is_empty() {
                now.is_empty()
            } else {
                paths.is_subset(&now)
            }
        });
    }
    // Both cut to the same length, or an unchanged long page would differ from its record.
    let before = words(comparable(then.body.as_bytes()));
    let now = words(comparable(&seen.body));
    let union = before.union(&now).count();
    union == 0
        || before.intersection(&now).count() as f64 / union as f64
            >= proxy::authz::DEFAULT_SIMILARITY_THRESHOLD
}

fn comparable(body: &[u8]) -> &[u8] {
    &body[..body.len().min(MAX_RECORDED_BODY_BYTES)]
}

/// The words of `body` that are not numbers or random-looking tokens.
fn words(body: &[u8]) -> BTreeSet<String> {
    String::from_utf8_lossy(body)
        .split(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | '-')))
        .filter(|word| !word.is_empty() && !is_token(word))
        .map(str::to_lowercase)
        .collect()
}

/// A number, or something no one wrote by hand: it has a digit, is very long, or keeps
/// switching case.
fn is_token(word: &str) -> bool {
    let switches = word
        .chars()
        .zip(word.chars().skip(1))
        .filter(|(a, b)| a.is_lowercase() && b.is_uppercase())
        .count();
    word.chars().any(|c| c.is_ascii_digit())
        || word.len() >= 24
        || (word.len() >= 12 && switches > 1)
}

/// Keys whose value says how a request went, in any case.
const STATE_KEYS: [&str; 12] = [
    "success",
    "ok",
    "status",
    "code",
    "error",
    "result",
    "errcode",
    "errorcode",
    "error_code",
    "statuscode",
    "resultcode",
    "retcode",
];
/// Objects that hold an answer's state apart from its data, besides the answer itself.
const ENVELOPES: [&str; 7] = [
    "",
    ".meta",
    "._meta",
    ".metadata",
    ".response",
    ".header",
    ".status",
];

/// Every place a value stands in a JSON object or array, list positions merged and keys that
/// are identifiers taken as one. A flag or a state at the top or in an envelope counts with its
/// value, so it must not change. `None` when `body` is neither.
fn key_paths(body: &[u8]) -> Option<BTreeSet<String>> {
    fn walk(value: &serde_json::Value, path: &str, paths: &mut BTreeSet<String>) {
        match value {
            serde_json::Value::Object(map) => {
                for (key, value) in map {
                    let key = if key.chars().any(|c| c.is_ascii_digit()) {
                        "*"
                    } else {
                        key
                    };
                    let path = format!("{path}.{key}");
                    walk(value, &path, paths);
                    let envelope = path.rsplit_once('.').is_some_and(|(parent, _)| {
                        ENVELOPES.iter().any(|at| parent.eq_ignore_ascii_case(at))
                    });
                    let scalar = !value.is_object() && !value.is_array();
                    let states = || STATE_KEYS.iter().any(|name| key.eq_ignore_ascii_case(name));
                    if envelope && (value.is_boolean() || (scalar && states())) {
                        paths.insert(format!("{path}={value}"));
                    }
                    paths.insert(path);
                }
            }
            serde_json::Value::Array(items) => {
                let path = format!("{path}[]");
                for value in items {
                    paths.insert(path.clone());
                    walk(value, &path, paths);
                }
            }
            _ => {}
        }
    }
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    (value.is_object() || value.is_array()).then(|| {
        let mut paths = BTreeSet::new();
        walk(&value, "", &mut paths);
        paths
    })
}

/// Whether `seen` holds `words` where the recorded answer did not.
fn newly_says(then: &RecordedControl, seen: &Observation, words: &[&str]) -> bool {
    let body = String::from_utf8_lossy(&seen.body).to_ascii_lowercase();
    let before = then.body.to_ascii_lowercase();
    words
        .iter()
        .any(|words| body.contains(words) && !before.contains(words))
}

fn says_sign_in(then: &RecordedControl, seen: &Observation) -> bool {
    (has_password_field(&seen.body) && !has_password_field(then.body.as_bytes()))
        || newly_says(then, seen, &SIGN_IN_WORDS)
}

fn read_attack(
    saved: &RetestCheck,
    oracle: &CompiledOracle,
    control: &Observation,
    seen: &Observation,
    readable: bool,
) -> (AttackCheck, String) {
    let proof = &saved.proof;
    let status = seen.status;
    let answered = |check, why: &str| (check, format!("{why} (HTTP {status})."));
    if is_server_trouble(status) {
        return answered(AttackCheck::ExecutionFailed, "The server could not answer");
    }
    if served_from_cache(seen) {
        return answered(AttackCheck::Ambiguous, "The answer came from a cache");
    }
    // Before the oracle: a block page may echo what was sent to it.
    if is_block_page(&saved.control_then, seen) {
        return answered(
            AttackCheck::Ambiguous,
            "The answer looks like a block page, not the application",
        );
    }
    // A check of another header was written for this page's headers, not another's.
    if oracle.reads_headers()
        && !oracle.reads_header("location")
        && redirects_elsewhere(&proof.attack, seen)
    {
        return answered(
            AttackCheck::Ambiguous,
            "The request was sent on to another page, whose headers the check does not know",
        );
    }
    // The proof's own copy of a script cannot show that anything changed since.
    let scripts_then = saved.scripts_then.as_ref();
    let from_history = !seen.scripts.served.is_empty();
    let old_scripts = scripts_then.is_some_and(|then| seen.scripts.reuses(then));
    let old_scripts_why = "History holds a script of the page only as it was at the proof; reload the \
                           page without its cache through Penta's proxy, then retest";
    if oracle.holds(seen) {
        return if old_scripts {
            answered(AttackCheck::Ambiguous, old_scripts_why)
        } else if is_success(status) || oracle.names_status() {
            answered(
                AttackCheck::Reproduced,
                if from_history {
                    "The problem still happens, with the page's scripts as History last recorded them"
                } else {
                    "The problem still happens"
                },
            )
        } else {
            answered(
                AttackCheck::Ambiguous,
                "The check matched an error page, which is not proof",
            )
        };
    }
    if !readable {
        return answered(
            AttackCheck::Ambiguous,
            "The answer is in an encoding that cannot be decoded",
        );
    }
    // A busy server's delay can be there and still not be in step.
    if oracle.is_timed() && seen.filled.waited_as_asked() {
        return answered(
            AttackCheck::Ambiguous,
            "Each answer was as slow as the delay asked for, though not in step with it",
        );
    }
    let carried = credentials(&proof.attack);
    let sent_to_sign_in = asks_to_sign_in(&proof.attack, seen, &saved.control_then);
    // In a 2xx only: a 403 that says "unauthorized" is the application refusing.
    let told_to_sign_in =
        is_success(status) && newly_says(&saved.control_then, seen, &SIGN_IN_WORDS);
    // Without a sign-in there is none to lose: asking for one is how the request is refused.
    if !carried.is_empty() && (status == 401 || sent_to_sign_in || told_to_sign_in) {
        return answered(AttackCheck::AuthFailed, "The request was asked to sign in");
    }
    // What the application says no with. The control, let in just now, shows it is not the
    // application or the session that is gone.
    let denied = matches!(status, 401 | 403)
        || sent_to_sign_in
        || (matches!(status, 404 | 410)
            && is_success(control.status)
            && same_route(&proof.control, &proof.attack));
    // Only a header can show anything in a redirect.
    let header_redirect = (300..400).contains(&status) && oracle.reads_headers();
    if !denied {
        if !(200..300).contains(&status) && !header_redirect {
            return answered(
                AttackCheck::Ambiguous,
                "The request was refused or moved, which may be a block rather than a fix",
            );
        }
        if !oracle.can_clear() {
            return answered(
                AttackCheck::Ambiguous,
                "The check reads only the status, which cannot show a fix",
            );
        }
        if status == 206 || is_stream(seen) {
            return answered(
                AttackCheck::Ambiguous,
                "Only part of the answer was read, and the rest may hold the problem",
            );
        }
        if seen.body.is_empty() && !oracle.reads_headers() {
            return answered(AttackCheck::Ambiguous, "The answer was empty");
        }
        if old_scripts {
            return answered(AttackCheck::Ambiguous, old_scripts_why);
        }
        // One of them may be the script that holds the problem.
        if scripts_then.is_some_and(|then| seen.scripts.lacks_more_than(then)) {
            return answered(
                AttackCheck::Ambiguous,
                "The page now loads scripts that are out of scope or not in History; reload it \
                 through Penta's proxy, then retest",
            );
        }
    }
    if !carried.is_subset(&credentials(&proof.control)) {
        return answered(
            AttackCheck::Ambiguous,
            "The control does not sign in as the attacker does, so nothing shows that the \
             attacker's sign-in still works; repeat the attack by hand with a fresh sign-in",
        );
    }
    answered(
        AttackCheck::NotReproduced,
        if from_history {
            "The control passed and the problem no longer happens, with the page's scripts as \
             History last recorded them"
        } else {
            "The control passed and the problem no longer happens"
        },
    )
}

/// Whether two requests reach the same handler: one method, one origin, and paths that differ
/// at most where a segment is an identifier.
fn same_route(a: &PocRequest, b: &PocRequest) -> bool {
    let (Ok(x), Ok(y)) = (url::Url::parse(&a.url), url::Url::parse(&b.url)) else {
        return false;
    };
    // `v1` is not another record of what `v2` holds: it is another API.
    let version = |segment: &str| {
        segment
            .strip_prefix(['v', 'V'])
            .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
    };
    let identifier =
        |segment: &str| segment.chars().any(|c| c.is_ascii_digit()) && !version(segment);
    let segments = |url: &url::Url| {
        url.path()
            .split('/')
            .map(str::to_string)
            .collect::<Vec<_>>()
    };
    let (from, to) = (segments(&x), segments(&y));
    a.method.eq_ignore_ascii_case(&b.method)
        && x.origin() == y.origin()
        && from.len() == to.len()
        && from
            .iter()
            .zip(&to)
            .all(|(a, b)| a == b || (identifier(a) && identifier(b)))
}

/// The credential headers and vault handles `request` carries.
fn credentials(request: &PocRequest) -> BTreeSet<(String, String)> {
    let headers = request
        .headers
        .iter()
        .filter(|(name, _)| is_sensitive_header(name))
        .map(|(name, value)| (name.to_ascii_lowercase(), value.clone()));
    let handles = std::iter::once(&request.url)
        .chain(request.headers.values())
        .chain(request.body.iter())
        .flat_map(|text| extract_vault_handles(text))
        .map(|handle| (String::new(), handle));
    headers.chain(handles).collect()
}

/// Whether `seen` redirects to a path other than the one `request` asked for.
fn redirects_elsewhere(request: &PocRequest, seen: &Observation) -> bool {
    if !(300..400).contains(&seen.status) {
        return false;
    }
    let Some((_, to)) = seen
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("location"))
    else {
        return false;
    };
    let Ok(from) = url::Url::parse(&request.url) else {
        return true;
    };
    from.join(to).map_or(true, |to| {
        to.origin() != from.origin() || to.path() != from.path()
    })
}

/// A stream is read only up to a limit.
fn is_stream(seen: &Observation) -> bool {
    seen.headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("content-type")
            && value.to_ascii_lowercase().contains("text/event-stream")
    })
}

fn is_server_trouble(status: u16) -> bool {
    status >= 500 || status == 429
}

pub(crate) fn has_password_field(body: &[u8]) -> bool {
    let body = String::from_utf8_lossy(body).to_ascii_lowercase();
    ["type=\"password\"", "type='password'", "type=password"]
        .iter()
        .any(|field| body.contains(field))
}

/// A redirect to a sign-in page, or a sign-in form in answer to a request that carried a
/// credential, unless the answer recorded when it was proven had one too.
fn asks_to_sign_in(request: &PocRequest, seen: &Observation, then: &RecordedControl) -> bool {
    let redirected = (300..400).contains(&seen.status)
        && seen.headers.iter().any(|(name, to)| {
            name.eq_ignore_ascii_case("location")
                && proxy::authz::is_login_redirect(&request.url, to)
        });
    let credential =
        holds_handle(request) || request.headers.keys().any(|name| is_sensitive_header(name));
    let new_form = has_password_field(&seen.body) && !has_password_field(then.body.as_bytes());
    redirected || (credential && new_form)
}

fn is_block_page(then: &RecordedControl, seen: &Observation) -> bool {
    seen.headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("retry-after"))
        || newly_says(then, seen, &BLOCK_PAGE_WORDS)
}

impl CompiledOracle {
    fn reads_headers(&self) -> bool {
        self.any(&|oracle| matches!(oracle, Self::Header(..)))
    }

    fn reads_header(&self, header: &str) -> bool {
        self.any(
            &|oracle| matches!(oracle, Self::Header(name, _) if name.eq_ignore_ascii_case(header)),
        )
    }

    /// Whether an answer on which it does not hold says more than its status.
    fn can_clear(&self) -> bool {
        self.any(&|oracle| {
            matches!(
                oracle,
                Self::Body(_)
                    | Self::Header(..)
                    | Self::Time(_)
                    | Self::Computed
                    | Self::Timed
                    | Self::Script
            )
        })
    }
}
