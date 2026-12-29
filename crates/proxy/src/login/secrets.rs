//! The passwords of login steps. A stored step holds `{{secret:name}}`; the value is in a file
//! beside the database that only its owner reads, bound to the step it was typed for, so a
//! workspace that is exported, shared or changed takes no password with it.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::time::Duration;

use domain::{WorkspaceStore, is_credential_header};
use url::form_urlencoded;
use zeroize::{Zeroize, Zeroizing};

use super::wire::{Secret, is_form, looks_like_json};
use crate::credential_names::{is_password_field, is_secret_field};
use crate::secret_file::{secret_root, write_secret};
use crate::session_rules::{LoginStep, SessionAction, SessionRule};

const FILE: &str = ".penta-vault-logins.json";
const LOCK: &str = ".penta-vault-logins.lock";
const MAX_FILE_BYTES: u64 = 1 << 20;

/// The format of [`FILE`]; a file of another one is left as it is.
const VERSION: u64 = 1;

/// Rule id, then step digest, then name, then value.
type Saved = BTreeMap<String, BTreeMap<String, BTreeMap<String, String>>>;

/// The values one step's literals were taken out into.
pub(crate) type Literals = Vec<(String, Secret)>;

fn placeholder(name: &str) -> String {
    format!("{{{{secret:{name}}}}}")
}

/// The names of the placeholders in `text`.
fn names_in<'a>(text: &'a str, into: &mut Vec<&'a str>) {
    let mut rest = text;
    while let Some(at) = rest.find("{{secret:") {
        rest = &rest[at + "{{secret:".len()..];
        let Some(end) = rest.find("}}") else {
            return;
        };
        if !into.contains(&&rest[..end]) {
            into.push(&rest[..end]);
        }
        rest = &rest[end..];
    }
}

/// The placeholders a step needs filled.
pub(crate) fn names(step: &LoginStep) -> Vec<&str> {
    let mut out = Vec::new();
    names_in(&step.url, &mut out);
    for (_, value) in &step.headers {
        names_in(value, &mut out);
    }
    names_in(&step.body, &mut out);
    out
}

/// What the stored value is bound to: the step as it is sent.
pub(crate) fn step_digest(step: &LoginStep) -> String {
    let parts = serde_json::json!([
        step.method.trim().to_ascii_uppercase(),
        step.url,
        step.headers,
        step.body,
    ]);
    blake3::hash(parts.to_string().as_bytes())
        .to_hex()
        .to_string()
}

struct Taker {
    taken: Literals,
}

impl Taker {
    /// Keep `value` aside under a name not yet used in this step, and return its placeholder.
    fn take(&mut self, name: &str, value: String) -> String {
        let name: String = name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            .collect();
        let name = if name.is_empty() { "secret" } else { &name };
        let mut unique = name.to_string();
        let mut n = 1;
        while self.taken.iter().any(|(taken, _)| *taken == unique) {
            n += 1;
            unique = format!("{name}-{n}");
        }
        let written = placeholder(&unique);
        self.taken.push((unique, Zeroizing::new(value)));
        written
    }
}

/// Whether `value` is a secret typed out, not a placeholder or a vault handle.
fn is_literal(value: &str) -> bool {
    !value.is_empty() && !value.contains("{{secret:") && !value.contains("{{vault:")
}

fn is_secret_name(name: &str) -> bool {
    is_password_field(name) || is_secret_field(name)
}

fn decoded(value: &str) -> String {
    form_urlencoded::parse(format!("v={value}").as_bytes())
        .next()
        .map_or_else(String::new, |(_, value)| value.into_owned())
}

/// The secret fields of a `name=value&…` string, sealed; the rest as written.
fn seal_form(form: &str, taker: &mut Taker) -> String {
    form.split('&')
        .map(|pair| match pair.split_once('=') {
            Some((name, value)) if is_secret_name(&decoded(name)) && is_literal(value) => {
                format!("{name}={}", taker.take(&decoded(name), decoded(value)))
            }
            _ => pair.to_string(),
        })
        .collect::<Vec<_>>()
        .join("&")
}

/// Seal the userinfo and the secret query fields of a step's URL, leaving the rest as written.
fn seal_url(url: &str, taker: &mut Taker) -> String {
    let Some(start) = url.find("://").map(|at| at + 3) else {
        return url.to_string();
    };
    let authority_end = url[start..]
        .find(['/', '?', '#'])
        .map_or(url.len(), |at| start + at);
    let mut out = url[..start].to_string();
    let authority = &url[start..authority_end];
    match authority.rsplit_once('@') {
        Some((userinfo, host)) => {
            let percent = |v: &str| decoded(&v.replace('+', "%2B"));
            let sealed = match userinfo.split_once(':') {
                Some((user, password)) if is_literal(password) => {
                    format!("{user}:{}", taker.take("url-password", percent(password)))
                }
                None if is_literal(userinfo) => taker.take("url-user", percent(userinfo)),
                _ => userinfo.to_string(),
            };
            out.push_str(&sealed);
            out.push('@');
            out.push_str(host);
        }
        None => out.push_str(authority),
    }
    let rest = &url[authority_end..];
    let (before_fragment, fragment) = rest.find('#').map_or((rest, ""), |at| rest.split_at(at));
    match before_fragment.split_once('?') {
        Some((path, query)) => {
            out.push_str(path);
            out.push('?');
            out.push_str(&seal_form(query, taker));
        }
        None => out.push_str(before_fragment),
    }
    out.push_str(fragment);
    out
}

/// The end of the JSON string that starts after the quote at `from - 1`.
fn string_end(bytes: &[u8], from: usize) -> usize {
    let mut at = from;
    while at < bytes.len() {
        match bytes[at] {
            b'\\' => at += 2,
            b'"' => return at,
            _ => at += 1,
        }
    }
    bytes.len()
}

/// Seal the string and number values of secret fields, leaving the text otherwise as written.
fn seal_json(body: &str, taker: &mut Taker) -> String {
    let bytes = body.as_bytes();
    let skip_space = |mut at: usize| {
        while bytes.get(at).is_some_and(u8::is_ascii_whitespace) {
            at += 1;
        }
        at
    };
    let mut out = String::with_capacity(body.len());
    let mut copied = 0;
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] != b'"' {
            at += 1;
            continue;
        }
        let end = string_end(bytes, at + 1);
        if end >= bytes.len() {
            break;
        }
        let name = serde_json::from_str::<String>(&body[at..=end]).unwrap_or_default();
        at = end + 1;
        let colon = skip_space(at);
        if bytes.get(colon) != Some(&b':') || !is_secret_name(&name) {
            continue;
        }
        let value = skip_space(colon + 1);
        let (from, to, text) = match bytes.get(value) {
            Some(b'"') => {
                let end = string_end(bytes, value + 1);
                if end >= bytes.len() {
                    break;
                }
                let text = serde_json::from_str::<String>(&body[value..=end]).unwrap_or_default();
                at = end + 1;
                (value + 1, end, text)
            }
            Some(b'-' | b'0'..=b'9') => {
                let end = bytes[value..]
                    .iter()
                    .position(|b| matches!(b, b',' | b'}' | b']') || b.is_ascii_whitespace())
                    .map_or(bytes.len(), |n| value + n);
                at = end;
                (value, end, body[value..end].to_string())
            }
            _ => continue,
        };
        if is_literal(&text) {
            out.push_str(&body[copied..from]);
            out.push_str(&taker.take(&name, text));
            copied = to;
        }
    }
    out.push_str(&body[copied..]);
    out
}

/// The step with each secret typed into it replaced by a placeholder, and the values taken out.
pub(crate) fn seal_step(step: &LoginStep) -> (LoginStep, Literals) {
    let mut taker = Taker { taken: Vec::new() };
    let url = seal_url(&step.url, &mut taker);
    let headers: Vec<(String, String)> = step
        .headers
        .iter()
        .map(|(name, value)| {
            let secret = is_credential_header(name) || is_secret_field(name);
            let value = if secret && is_literal(value) {
                taker.take(name, value.clone())
            } else {
                value.clone()
            };
            (name.clone(), value)
        })
        .collect();
    let typed = domain::HeaderList::from_iter(headers.iter().cloned());
    let body = if looks_like_json(&step.body) {
        seal_json(&step.body, &mut taker)
    } else if is_form(&typed) || (!step.body.contains(['<', '\n']) && step.body.contains('=')) {
        seal_form(&step.body, &mut taker)
    } else {
        step.body.clone()
    };
    (
        LoginStep {
            url,
            headers,
            body,
            ..step.clone()
        },
        taker.taken,
    )
}

fn parse(bytes: &[u8]) -> Result<Saved, String> {
    if bytes.is_empty() {
        return Ok(Saved::new());
    }
    // The parser's message could quote a password, so it is not passed on.
    let unreadable = |_| "the saved login passwords are unreadable".to_string();
    let mut file: serde_json::Value = serde_json::from_slice(bytes).map_err(unreadable)?;
    if file["version"].as_u64() != Some(VERSION) {
        return Err(format!(
            "{FILE} is not of a format this version of Penta knows, so the saved login \
             passwords cannot be used and the file is left as it is"
        ));
    }
    serde_json::from_value(file["rules"].take()).map_err(unreadable)
}

fn read(store: &WorkspaceStore) -> Result<Saved, String> {
    let bytes: Zeroizing<Vec<u8>> = match secret_root(store)? {
        Some(root) => match root.read_bytes(FILE, MAX_FILE_BYTES) {
            Ok(bytes) => Zeroizing::new(bytes),
            Err(policy::FsConfinementError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                Zeroizing::default()
            }
            Err(e) => return Err(format!("cannot read the saved login passwords: {e}")),
        },
        None => Zeroizing::new(
            store
                .secrets_in_memory()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone(),
        ),
    };
    parse(&bytes)
}

/// Change the saved values under the file's lock.
fn update(store: &WorkspaceStore, change: impl FnOnce(&mut Saved)) -> Result<(), String> {
    let root = secret_root(store)?;
    let _lock = match &root {
        Some(root) => Some(
            root.lock_exclusive(LOCK, Duration::from_secs(5))
                .map_err(|e| format!("cannot lock the saved login passwords: {e}"))?,
        ),
        None => None,
    };
    let mut saved = read(store)?;
    let before = saved.clone();
    change(&mut saved);
    saved.retain(|_, steps| {
        steps.retain(|_, values| !values.is_empty());
        !steps.is_empty()
    });
    if saved == before {
        return Ok(());
    }
    let file = serde_json::json!({ "version": VERSION, "rules": saved });
    let bytes = Zeroizing::new(serde_json::to_vec(&file).map_err(|e| e.to_string())?);
    match &root {
        Some(root) => write_secret(root, FILE, &bytes),
        None => {
            let mut held = store
                .secrets_in_memory()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            held.zeroize();
            held.extend_from_slice(&bytes);
            Ok(())
        }
    }
}

/// The values of a step's placeholders, or `None` when one is missing.
pub(crate) fn values_for(
    store: &WorkspaceStore,
    rule_id: &str,
    step: &LoginStep,
    literals: &Literals,
) -> Result<Option<Vec<(String, Secret)>>, String> {
    let needed = names(step);
    if needed.is_empty() {
        return Ok(Some(Vec::new()));
    }
    let digest = step_digest(step);
    let saved = read(store)?;
    let held = saved.get(rule_id).and_then(|steps| steps.get(&digest));
    Ok(needed
        .into_iter()
        .map(|name| {
            let value = literals
                .iter()
                .find(|(literal, _)| literal == name)
                .map(|(_, value)| value.clone())
                .or_else(|| held?.get(name).map(|v| Zeroizing::new(v.clone())))?;
            Some((placeholder(name), value))
        })
        .collect())
}

/// The placeholders of `rule`'s login that have no value here, each with its step, from 0. A
/// secrets file that cannot be read holds none.
#[must_use]
pub fn missing_login_secrets(store: &WorkspaceStore, rule: &SessionRule) -> Vec<(usize, String)> {
    let saved = read(store).unwrap_or_default();
    let held = saved.get(&rule.id);
    let steps = rule.actions.iter().find_map(|action| match action {
        SessionAction::LoginMacro { steps, .. } => Some(steps),
        _ => None,
    });
    let mut out = Vec::new();
    for (index, step) in steps.into_iter().flatten().enumerate() {
        let values = held.and_then(|held| held.get(&step_digest(step)));
        for name in names(step) {
            if values.is_none_or(|values| !values.contains_key(name)) {
                out.push((index, name.to_string()));
            }
        }
    }
    out
}

fn login_steps(rule: &mut SessionRule) -> impl Iterator<Item = &mut LoginStep> {
    rule.actions
        .iter_mut()
        .filter_map(|action| match action {
            SessionAction::LoginMacro { steps, .. } => Some(steps),
            _ => None,
        })
        .flatten()
}

/// The values taken out of one rule: step digest, then the values.
pub(crate) type Sealed = Vec<(String, Literals)>;

/// Seal every login step of `rule` in place.
pub(crate) fn seal_rule(rule: &mut SessionRule) -> Sealed {
    let mut out = Vec::new();
    for step in login_steps(rule) {
        let (sealed, literals) = seal_step(step);
        if !literals.is_empty() {
            out.push((step_digest(&sealed), literals));
            *step = sealed;
        }
    }
    out
}

/// Write the values taken out of the rules.
pub(crate) fn keep(store: &WorkspaceStore, sealed: &[(String, Sealed)]) -> Result<(), String> {
    update(store, |saved| {
        for (rule_id, steps) in sealed {
            for (digest, literals) in steps {
                let held = saved
                    .entry(rule_id.clone())
                    .or_default()
                    .entry(digest.clone())
                    .or_default();
                for (name, value) in literals {
                    held.insert(name.clone(), value.to_string());
                }
            }
        }
    })
}

/// Forget the values no step of `rules` is bound to any more.
pub(crate) fn drop_unused(store: &WorkspaceStore, rules: &[SessionRule]) -> Result<(), String> {
    let used: Vec<(&str, String)> = rules
        .iter()
        .flat_map(|rule| {
            rule.actions
                .iter()
                .filter_map(|action| match action {
                    SessionAction::LoginMacro { steps, .. } => Some(steps),
                    _ => None,
                })
                .flatten()
                .map(|step| (rule.id.as_str(), step_digest(step)))
        })
        .collect();
    update(store, |saved| {
        for (rule_id, steps) in saved.iter_mut() {
            steps.retain(|digest, _| {
                used.iter()
                    .any(|(id, held)| id == rule_id && held == digest)
            });
        }
    })
}

/// Take the passwords out of the login steps already stored, for the rules allowed on this
/// machine: one that arrived with the workspace is left as it came until it is allowed.
///
/// # Errors
/// When the rules or the secrets file cannot be read or written.
pub fn seal_stored_logins(store: &WorkspaceStore) -> Result<usize, String> {
    let rows = store
        .stored_session_rules_with_trust()
        .map_err(|e| e.to_string())?;
    let mut sealed = Vec::new();
    let mut texts = Vec::new();
    for (json, held) in rows {
        if !held {
            continue;
        }
        let Ok(mut rule) = serde_json::from_str::<SessionRule>(&json) else {
            continue;
        };
        let taken = seal_rule(&mut rule);
        if taken.is_empty() {
            continue;
        }
        let new = serde_json::to_string(&rule).map_err(|e| e.to_string())?;
        texts.push((json, new));
        sealed.push((rule.id, taken));
    }
    if sealed.is_empty() {
        return Ok(0);
    }
    // The file first: a password is never in neither.
    keep(store, &sealed)?;
    let replaced = store
        .replace_session_rules_text(&texts)
        .map_err(|e| e.to_string())?;
    // A rule that changed meanwhile keeps its own text, and nothing of it is kept here.
    if replaced < sealed.len() {
        drop_unused(store, &crate::session_rules::load_session_rules(store)?)?;
    }
    store.empty_log().map_err(|e| e.to_string())?;
    Ok(replaced)
}

/// Type the value of the placeholder `name` of the rule's login again.
///
/// # Errors
/// When no step of the rule takes `name`, or the value cannot be saved.
pub fn set_login_secret(
    store: &WorkspaceStore,
    rule_id: &str,
    name: &str,
    value: &str,
) -> Result<(), String> {
    let mut rules = crate::session_rules::load_session_rules(store)?;
    let rule = rules
        .iter_mut()
        .find(|rule| rule.id == rule_id)
        .ok_or_else(|| format!("no session rule '{rule_id}'"))?;
    let digests: Vec<String> = login_steps(rule)
        .filter_map(|step| {
            let (sealed, _) = seal_step(step);
            names(&sealed).contains(&name).then(|| step_digest(&sealed))
        })
        .collect();
    if digests.is_empty() {
        return Err(format!("the login takes no secret named '{name}'"));
    }
    let taken = digests
        .into_iter()
        .map(|digest| {
            let literal = (name.to_string(), Zeroizing::new(value.to_string()));
            (digest, vec![literal])
        })
        .collect();
    keep(store, &[(rule_id.to_string(), taken)])?;
    let key: Cow<'_, str> = super::login_key(rule);
    store.reset_login(&key).map_err(|e| e.to_string())
}
