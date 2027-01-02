//! What a model may read. Target responses, tool errors and history pass through
//! [`ModelVisibleScrubber`] before they are put in a prompt: retained evidence keeps ordinary
//! session cookies for replay, the model never sees them. Everything here is safe mode
//! ([`SecretScanner::redact_safe`]).

use std::sync::Arc;

use domain::{HeaderList, is_credential_header, is_csrf_name, is_ordinary_value};
use zeroize::Zeroizing;

use crate::agent_vault::{AgentVaultBroker, REDACTED_MARKER, secret_parts};
use crate::known::{Hit, SecretMatcher};
use crate::mask::mask_header_value;
use crate::scanner::SecretScanner;

/// A value shorter than this is masked without a stand-in that tells it apart: there are few
/// enough short values that equal stand-ins would let one be guessed.
const MIN_LABELLED_LEN: usize = 12;

/// The pairs of a `Cookie` header, or the one a `Set-Cookie` line sets.
fn cookie_pairs<'v>(name: &str, value: &'v str) -> impl Iterator<Item = (&'v str, &'v str)> {
    let lines = if name.eq_ignore_ascii_case("set-cookie") {
        1
    } else {
        usize::MAX
    };
    value
        .split(';')
        .take(lines)
        .filter_map(|pair| pair.split_once('='))
        .map(|(name, value)| (name.trim(), value.trim()))
}

/// Whether the value of a cookie is one any page could use as a word, such as a theme or a
/// locale, or has too little in it to be a session.
#[must_use]
pub fn is_ordinary_cookie(value: &str) -> bool {
    let mut distinct = std::collections::BTreeSet::new();
    is_ordinary_value(value)
        || value.len() <= 32 && value.bytes().filter(|b| distinct.insert(*b)).count() < 6
}

/// The secrets the header `name` carries: its value and the pieces of it a server may echo on
/// their own. Of cookies only the values that are neither ordinary nor anti-forgery tokens.
#[must_use]
pub fn header_secrets(name: &str, value: &str) -> Vec<Zeroizing<String>> {
    if value.contains("{{vault:") || is_csrf_name(name) {
        return Vec::new();
    }
    if name.eq_ignore_ascii_case("cookie") || name.eq_ignore_ascii_case("set-cookie") {
        return cookie_pairs(name, value)
            .filter(|(name, value)| !is_csrf_name(name) && !is_ordinary_cookie(value))
            .map(|(_, value)| Zeroizing::new(value.to_string()))
            .collect();
    }
    secret_parts(value.trim())
}

/// Scrubs credential headers, API keys and every echo of a tracked secret.
pub struct ModelVisibleScrubber<'a> {
    vault: Option<&'a AgentVaultBroker>,
    /// Credential values seen in real headers; their echoes are scrubbed wherever they turn up.
    learned: Vec<Zeroizing<String>>,
    /// What was read from the workspace.
    known: Vec<Arc<SecretMatcher>>,
}

impl std::fmt::Debug for ModelVisibleScrubber<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ModelVisibleScrubber")
            .field("learned_count", &self.learned.len())
            .finish_non_exhaustive()
    }
}

/// The stretches to mask. Of values that hold another the inner one is left, so that
/// `Bearer x` is left to `x` and a token reads the same wherever it is; what overlaps is one.
fn stretches(mut hits: Vec<Hit>) -> Vec<(usize, usize, bool)> {
    hits.sort_unstable_by_key(|hit| (std::cmp::Reverse(hit.start), hit.end, !hit.raw));
    hits.dedup_by_key(|hit| (hit.start, hit.end));
    let mut inner_end = usize::MAX;
    hits.retain(|hit| {
        let holds_another = hit.raw && inner_end <= hit.end;
        if hit.raw && hit.end - hit.start >= 8 {
            inner_end = inner_end.min(hit.end);
        }
        !holds_another
    });
    let mut out: Vec<(usize, usize, bool)> = Vec::new();
    for hit in hits.iter().rev() {
        match out.last_mut() {
            Some(last) if hit.start < last.1 => {
                if hit.end > last.1 {
                    (last.1, last.2) = (hit.end, last.2 && hit.raw);
                }
            }
            _ => out.push((hit.start, hit.end, hit.raw)),
        }
    }
    out
}

/// What a vault holds, to be taken out of what leaves the app, in whatever form it is written.
/// It masks those values only: the patterns of a scanner go over the text after it.
#[derive(Debug, Default)]
pub struct HeldSecrets(Option<SecretMatcher>);

impl HeldSecrets {
    /// The values `vault` holds now.
    #[must_use]
    pub fn of(vault: &AgentVaultBroker) -> Self {
        let values: Vec<(Arc<str>, bool)> = vault
            .tracked_secrets()
            .iter()
            .flat_map(|value| secret_parts(value))
            .map(|part| (Arc::from(part.as_str()), true))
            .collect();
        Self((!values.is_empty()).then(|| SecretMatcher::new(values)))
    }
}

impl domain::ExportRedactor for HeldSecrets {
    fn redact(&self, input: &str) -> (String, usize) {
        let mut hits = Vec::new();
        if let Some(matcher) = &self.0 {
            matcher.hits(input, &mut hits);
        }
        if hits.is_empty() {
            return (input.to_string(), 0);
        }
        let mut out = String::with_capacity(input.len());
        let (mut done, mut count) = (0, 0);
        for (start, end, _) in stretches(hits) {
            out.push_str(&input[done..start]);
            out.push_str(REDACTED_MARKER);
            (done, count) = (end, count + 1);
        }
        out.push_str(&input[done..]);
        (out, count)
    }
}

impl<'a> ModelVisibleScrubber<'a> {
    /// Tracks every live secret of `vault`, including ones sealed after this call.
    #[must_use]
    pub fn new(vault: Option<&'a AgentVaultBroker>) -> Self {
        Self {
            vault,
            learned: Vec::new(),
            known: Vec::new(),
        }
    }

    /// Also mask what `matchers` know, in place of the ones given before.
    pub fn know(&mut self, matchers: Vec<Arc<SecretMatcher>>) {
        self.known = matchers;
    }

    /// Remember the credential values in `headers`, so their echoes are scrubbed too.
    pub fn learn_headers(&mut self, headers: &HeaderList) {
        for (name, value) in headers {
            if is_credential_header(name) {
                for part in header_secrets(name, value) {
                    self.learn(&part);
                }
            }
        }
    }

    /// `text` in safe mode, with every tracked echo replaced too.
    #[must_use]
    pub fn scrub(&self, text: &str) -> String {
        if text.is_empty() {
            return String::new();
        }
        let mut own: Vec<(Arc<str>, bool)> = self
            .learned
            .iter()
            .map(|value| (Arc::from(value.as_str()), true))
            .collect();
        if let Some(vault) = self.vault {
            own.extend(
                vault
                    .tracked_secrets()
                    .iter()
                    .flat_map(|value| secret_parts(value))
                    .map(|part| (Arc::from(part.as_str()), true)),
            );
        }
        let mut hits = Vec::new();
        if !own.is_empty() {
            SecretMatcher::new(own).hits(text, &mut hits);
        }
        for matcher in &self.known {
            matcher.hits(text, &mut hits);
        }
        let key = self.vault.and_then(AgentVaultBroker::mask_key);
        let label = |value: &str| match key {
            Some(key) if value.len() >= MIN_LABELLED_LEN => {
                let digest = blake3::keyed_hash(key, value.as_bytes()).to_hex();
                format!("[REDACTED:ID-{}]", digest[..12].to_ascii_uppercase())
            }
            Some(_) => "[REDACTED]".to_string(),
            None => REDACTED_MARKER.to_string(),
        };
        let mut out = String::with_capacity(text.len());
        let mut done = 0;
        for (start, end, raw) in stretches(hits) {
            out.push_str(&text[done..start]);
            if raw {
                out.push_str(&label(&text[start..end]));
            } else {
                out.push_str(REDACTED_MARKER);
            }
            done = end;
        }
        out.push_str(&text[done..]);
        let scanner = SecretScanner { include_pii: false };
        match key {
            Some(_) => scanner.redact_safe_with(&out, Some(&label)).0,
            None => scanner.redact_safe(&out).0,
        }
    }

    /// Remember a value that is a secret wherever it turns up.
    pub fn learn(&mut self, value: &str) {
        // A short value would blank ordinary words wherever they appear.
        if value.len() >= 8 && !self.learned.iter().any(|known| known.as_str() == value) {
            self.learned.push(Zeroizing::new(value.to_string()));
        }
    }

    /// Headers with credential values masked and every other value scrubbed.
    #[must_use]
    pub fn scrub_headers(&self, headers: &HeaderList) -> HeaderList {
        headers
            .iter()
            .map(|(name, value)| {
                let lower = name.to_ascii_lowercase();
                let clean = if is_credential_header(&lower) {
                    mask_header_value(&lower, value)
                } else if matches!(
                    lower.as_str(),
                    "location" | "content-location" | "refresh" | "referer"
                ) {
                    // Only its name says that a `code` in this URL may be an OAuth code.
                    let line = self.scrub(&format!("{name}: {value}"));
                    line.strip_prefix(&format!("{name}: "))
                        .map_or_else(|| REDACTED_MARKER.to_string(), str::to_string)
                } else {
                    self.scrub(value)
                };
                (name.to_string(), clean)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_value_the_vault_holds_is_masked_wherever_it_is_written() {
        use domain::ExportRedactor as _;
        let vault = AgentVaultBroker::ephemeral();
        vault
            .seal_identities(&[("X-Login", "correct-horse-battery-staple")])
            .unwrap();
        let held = HeldSecrets::of(&vault);
        let echoed = "welcome, correct-horse-battery-staple!";
        assert_eq!(held.redact(echoed), ("welcome, [REDACTED]!".to_string(), 1));
        let bytes = [&[0xff_u8, 0x00][..], echoed.as_bytes()].concat();
        let (safe, _) = held.redact_bytes(&bytes);
        assert!(!safe.windows(7).any(|w| w == b"battery"), "{safe:?}");
        assert_eq!(HeldSecrets::default().redact(echoed).1, 0);
    }

    #[test]
    fn credentials_written_in_text_are_masked_and_cookie_names_and_attributes_stay() {
        let scrubber = ModelVisibleScrubber::new(None);
        for (text, secret) in [
            ("Cookie: sid=9Qm2Lx7aa; t=4", "9Qm2Lx7aa"),
            (r#"{"set-cookie":"sid=9Qm2Lx7aa; HttpOnly"}"#, "9Qm2Lx7aa"),
            (r#"[\"Authorization\",\"Bearer 9Qm2Lx7aa\"]"#, "9Qm2Lx7aa"),
            (r#"{"access_token": "9Qm2Lx7aa"}"#, "9Qm2Lx7aa"),
            ("x-api-key: 9Qm2Lx7aa", "9Qm2Lx7aa"),
            ("PASSWORD=hunter2hunter2", "hunter2hunter2"),
            ("DB_PASSWORD=hunter2hunter2", "hunter2hunter2"),
            (r#"authorization = "abcdefghijklmnop""#, "abcdefghijklmnop"),
            (
                "Authorization: Bearer 12|AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcd",
                "AbCdEfGhIjKlMnOp",
            ),
        ] {
            let out = scrubber.scrub(text);
            assert!(!out.contains(secret), "{text} -> {out}");
        }
        assert_eq!(
            scrubber.scrub("Uses bearer authentication"),
            "Uses bearer authentication"
        );
        assert_eq!(
            scrubber.scrub("Set-Cookie: sid=9Qm2Lx7aa; Path=/; HttpOnly"),
            "Set-Cookie: sid=[REDACTED]; Path=/; HttpOnly"
        );
    }
}
