//! What a model may read. Target responses, tool errors and history pass through
//! [`ModelVisibleScrubber`] before they are put in a prompt: retained evidence keeps ordinary
//! session cookies for replay, the model never sees them. Everything here is safe mode
//! ([`SecretScanner::redact_safe`]).

use domain::{HeaderList, is_credential_header};
use zeroize::Zeroizing;

use crate::agent_vault::{AgentVaultBroker, ResponseRedactor, secret_parts};
use crate::mask::mask_header_value;
use crate::scanner::SecretScanner;

/// Scrubs credential headers, API keys and every echo of a tracked secret.
pub struct ModelVisibleScrubber<'a> {
    vault: Option<&'a AgentVaultBroker>,
    /// Credential values seen in real headers; their echoes are scrubbed wherever they turn up.
    learned: Vec<Zeroizing<String>>,
}

impl std::fmt::Debug for ModelVisibleScrubber<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ModelVisibleScrubber")
            .field("learned_count", &self.learned.len())
            .finish_non_exhaustive()
    }
}

impl<'a> ModelVisibleScrubber<'a> {
    /// Tracks every live secret of `vault`, including ones sealed after this call.
    #[must_use]
    pub fn new(vault: Option<&'a AgentVaultBroker>) -> Self {
        Self {
            vault,
            learned: Vec::new(),
        }
    }

    /// Remember the credential values in `headers`, so their echoes are scrubbed too.
    pub fn learn_headers(&mut self, headers: &HeaderList) {
        for (name, value) in headers {
            let lower = name.to_ascii_lowercase();
            if !is_credential_header(&lower) || value.contains("{{vault:") {
                continue;
            }
            let value = match lower.as_str() {
                "set-cookie" => value.split(';').next().unwrap_or(value),
                _ => value,
            };
            for part in secret_parts(value.trim()) {
                // A short value would blank ordinary words wherever they appear.
                if part.len() >= 8 && !self.learned.iter().any(|known| **known == *part) {
                    self.learned.push(part);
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
        let mut secrets: Vec<Zeroizing<String>> = self.learned.clone();
        if let Some(vault) = self.vault {
            secrets.extend(
                vault
                    .tracked_secrets()
                    .iter()
                    .flat_map(|value| secret_parts(value)),
            );
        }
        let out = ResponseRedactor::from_secrets(secrets).redact_text(text);
        SecretScanner { include_pii: false }.redact_safe(&out).0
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
