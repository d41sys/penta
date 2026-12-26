//! Many known secrets, found in one pass: the matcher is built once and reused for every text,
//! and grows in steps, so that one new value does not rebuild what is known already.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use aho_corasick::AhoCorasick;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use crate::agent_vault::{build_secret_variants, percent_encode};

/// One form of a secret to look for.
struct Form {
    text: String,
    /// The value as it is, not an encoding of it.
    raw: bool,
    /// Hex is found in any letter case, the others only as written.
    any_case: bool,
}

/// Where a form stands in a text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Hit {
    pub start: usize,
    pub end: usize,
    pub raw: bool,
}

/// One automaton over every form of a set of values.
pub struct SecretMatcher {
    /// Each value, and whether every encoding of it is looked for or only the common ones.
    values: Vec<(Arc<str>, bool)>,
    forms: Vec<Form>,
    /// `None` when it could not be built, and then nothing is let through.
    automaton: Option<AhoCorasick>,
}

impl std::fmt::Debug for SecretMatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretMatcher")
            .field("values", &self.values.len())
            .finish_non_exhaustive()
    }
}

impl SecretMatcher {
    pub(crate) fn new(values: Vec<(Arc<str>, bool)>) -> Self {
        let mut seen = BTreeSet::new();
        let mut forms = Vec::new();
        for (value, full) in &values {
            let raw: &str = value;
            if raw.len() < 4 {
                continue;
            }
            let hex = hex::encode(raw.as_bytes());
            let mut push = |text: String, any_case: bool| {
                if text.len() >= 4 && seen.insert(text.clone()) {
                    forms.push(Form {
                        raw: text == raw,
                        any_case,
                        text,
                    });
                }
            };
            push(raw.to_string(), false);
            if *full {
                for variant in build_secret_variants(raw) {
                    let any_case = variant.eq_ignore_ascii_case(&hex);
                    push(variant.to_string(), any_case);
                }
            } else {
                push(percent_encode(raw, true, false), false);
                if let Ok(quoted) = serde_json::to_string(raw) {
                    push(quoted[1..quoted.len() - 1].to_string(), false);
                }
                push(STANDARD.encode(raw), false);
                push(hex, true);
            }
        }
        let automaton = AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build(forms.iter().map(|form| form.text.as_bytes()))
            .ok();
        Self {
            values,
            forms,
            automaton,
        }
    }

    pub(crate) fn hits(&self, text: &str, out: &mut Vec<Hit>) {
        let Some(automaton) = &self.automaton else {
            out.push(Hit {
                start: 0,
                end: text.len(),
                raw: false,
            });
            return;
        };
        if self.forms.is_empty() {
            return;
        }
        for found in automaton.find_overlapping_iter(text) {
            let form = &self.forms[found.pattern().as_usize()];
            let (start, end) = (found.start(), found.end());
            if (form.any_case || &text.as_bytes()[start..end] == form.text.as_bytes())
                && text.is_char_boundary(start)
                && text.is_char_boundary(end)
            {
                out.push(Hit {
                    start,
                    end,
                    raw: form.raw,
                });
            }
        }
    }
}

/// A growing set of secrets and the matchers over it. A new batch is merged with the matchers
/// no larger than twice its size, so there are few of them and each value is built rarely.
#[derive(Debug, Default)]
pub struct KnownSecrets {
    /// Each value, and whether every encoding of it is looked for already.
    seen: HashMap<Arc<str>, bool>,
    pending: Vec<(Arc<str>, bool)>,
    tiers: Vec<Arc<SecretMatcher>>,
}

impl KnownSecrets {
    /// Remember `value`; `full` looks for every encoding of it. Values shorter than eight
    /// bytes would blank ordinary words and are left out.
    pub fn add(&mut self, value: &str, full: bool) {
        if value.len() < 8 {
            return;
        }
        let value: Arc<str> = match self.seen.get_key_value(value) {
            // Known in the common encodings only: all of them are asked for now.
            Some((known, &had_full)) if full && !had_full => Arc::clone(known),
            Some(_) => return,
            None => Arc::from(value),
        };
        self.seen.insert(Arc::clone(&value), full);
        self.pending.push((value, full));
    }

    /// How many values are known.
    #[must_use]
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    /// The matchers over everything added so far.
    pub fn matchers(&mut self) -> Vec<Arc<SecretMatcher>> {
        if !self.pending.is_empty() {
            let mut batch = std::mem::take(&mut self.pending);
            while let Some(last) = self
                .tiers
                .pop_if(|last| last.values.len() <= batch.len() * 2)
            {
                batch.extend(last.values.iter().cloned());
            }
            self.tiers.push(Arc::new(SecretMatcher::new(batch)));
        }
        self.tiers.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Values arrive a few at a time; every one of them stays found, whenever it came.
    #[test]
    fn a_value_added_at_any_time_stays_found() {
        let mut known = KnownSecrets::default();
        let values: Vec<String> = (0..700).map(|i| format!("value-{i:05}-secret")).collect();
        for chunk in values.chunks(7) {
            for value in chunk {
                known.add(value, true);
            }
            drop(known.matchers());
        }
        let matchers = known.matchers();
        for value in &values {
            let text = format!("a {value} b");
            let found = matchers.iter().any(|matcher| {
                let mut hits = Vec::new();
                matcher.hits(&text, &mut hits);
                !hits.is_empty()
            });
            assert!(found, "{value}");
        }
        assert_eq!(known.len(), values.len());
    }

    /// A value first read from History is looked for in every encoding once a role or a
    /// quoted exchange holds it.
    #[test]
    fn a_known_value_is_upgraded_to_every_encoding() {
        let mut known = KnownSecrets::default();
        let value = "~~~~????~~~~????";
        known.add(value, false);
        drop(known.matchers());
        known.add(value, true);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(value);
        let found = known.matchers().iter().any(|matcher| {
            let mut hits = Vec::new();
            matcher.hits(&encoded, &mut hits);
            !hits.is_empty()
        });
        assert!(found, "{encoded}");
        assert_eq!(known.len(), 1);
    }
}
