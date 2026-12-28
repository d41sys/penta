//! A payload set as the Payloads section edits it: its type (a list, user names, recursive
//! grep, a copy of another set, a custom iterator or the ECB block shuffler), each type's
//! fields as typed, and its processing rules; [`EditablePayloadSet::to_set`] reads them into
//! the engine's `PayloadSet`.

use super::{BuildError, RangeField};
use proxy::payloads::{
    CaseRule, DEFAULT_URL_ENCODE_CHARS, IteratorPosition, MAX_ITERATOR_POSITIONS, PayloadCodec,
    PayloadHash, PayloadSet, PayloadSource, ProcessingRule, RecursiveGrep,
};

/// A payload set's type, in the type select's order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PayloadKind {
    #[default]
    List,
    Usernames,
    RecursiveGrep,
    CopyOther,
    CustomIterator,
    EcbBlockShuffler,
}

pub const KINDS: [(PayloadKind, &str); 6] = [
    (PayloadKind::List, "intruder.kind.list"),
    (PayloadKind::Usernames, "intruder.kind.usernames"),
    (PayloadKind::RecursiveGrep, "intruder.kind.recursive_grep"),
    (PayloadKind::CopyOther, "intruder.kind.copy_other"),
    (PayloadKind::CustomIterator, "intruder.kind.iterator"),
    (PayloadKind::EcbBlockShuffler, "intruder.kind.ecb"),
];

/// A processing rule's kind, in the rule select's order. Encodings and hashes are one kind
/// each, so a rule is one choice and at most two fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleKind {
    Prefix,
    Suffix,
    MatchReplace,
    Substring,
    ReverseSubstring,
    Case(CaseRule),
    Encode(PayloadCodec),
    Decode(PayloadCodec),
    Hash(PayloadHash),
    SkipIfMatches,
    AddRaw { prepend: bool },
    ReplaceBase,
}

pub const RULES: [(RuleKind, &str); 25] = [
    (RuleKind::Prefix, "intruder.rule.prefix"),
    (RuleKind::Suffix, "intruder.rule.suffix"),
    (RuleKind::MatchReplace, "intruder.rule.match_replace"),
    (RuleKind::Substring, "intruder.rule.substring"),
    (
        RuleKind::ReverseSubstring,
        "intruder.rule.reverse_substring",
    ),
    (RuleKind::Case(CaseRule::Lower), "intruder.rule.lower"),
    (RuleKind::Case(CaseRule::Upper), "intruder.rule.upper"),
    (
        RuleKind::Case(CaseRule::Capitalize),
        "intruder.rule.capitalize",
    ),
    (
        RuleKind::Encode(PayloadCodec::Url),
        "intruder.rule.url_encode",
    ),
    (
        RuleKind::Encode(PayloadCodec::Html),
        "intruder.rule.html_encode",
    ),
    (
        RuleKind::Encode(PayloadCodec::Base64),
        "intruder.rule.base64_encode",
    ),
    (
        RuleKind::Encode(PayloadCodec::Base64Url),
        "intruder.rule.base64url_encode",
    ),
    (
        RuleKind::Encode(PayloadCodec::Hex),
        "intruder.rule.hex_encode",
    ),
    (
        RuleKind::Encode(PayloadCodec::Unicode),
        "intruder.rule.unicode_escape",
    ),
    (
        RuleKind::Decode(PayloadCodec::Url),
        "intruder.rule.url_decode",
    ),
    (
        RuleKind::Decode(PayloadCodec::Base64),
        "intruder.rule.base64_decode",
    ),
    (
        RuleKind::Decode(PayloadCodec::Hex),
        "intruder.rule.hex_decode",
    ),
    (RuleKind::Hash(PayloadHash::Md5), "intruder.rule.md5"),
    (RuleKind::Hash(PayloadHash::Sha1), "intruder.rule.sha1"),
    (RuleKind::Hash(PayloadHash::Sha256), "intruder.rule.sha256"),
    (RuleKind::Hash(PayloadHash::Sha512), "intruder.rule.sha512"),
    (RuleKind::SkipIfMatches, "intruder.rule.skip"),
    (
        RuleKind::AddRaw { prepend: true },
        "intruder.rule.raw_before",
    ),
    (
        RuleKind::AddRaw { prepend: false },
        "intruder.rule.raw_after",
    ),
    (RuleKind::ReplaceBase, "intruder.rule.replace_base"),
];

impl RuleKind {
    /// The keys of the labels of the rule's fields; empty for a rule without any.
    pub fn fields(self) -> &'static [&'static str] {
        match self {
            RuleKind::Prefix | RuleKind::Suffix => &["intruder.rule.text"],
            RuleKind::MatchReplace => &["intruder.rule.regex", "intruder.rule.replace_with"],
            RuleKind::Substring | RuleKind::ReverseSubstring => {
                &["intruder.rule.from", "intruder.rule.to"]
            }
            RuleKind::SkipIfMatches => &["intruder.rule.regex"],
            RuleKind::ReplaceBase => &["intruder.rule.placeholder"],
            _ => &[],
        }
    }

    pub fn index(self) -> usize {
        RULES.iter().position(|(k, _)| *k == self).unwrap_or(0)
    }
}

/// One processing rule as typed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EditableRule {
    pub kind: RuleKind,
    pub a: String,
    pub b: String,
}

impl EditableRule {
    pub fn new(kind: RuleKind) -> Self {
        let a = match kind {
            RuleKind::ReplaceBase => "{base}".to_string(),
            RuleKind::Substring | RuleKind::ReverseSubstring => "0".to_string(),
            _ => String::new(),
        };
        EditableRule {
            kind,
            a,
            b: String::new(),
        }
    }

    /// The engine's rule; `set` and `n` are the set's and the rule's numbers, for the messages.
    fn to_rule(&self, set: usize, n: usize) -> Result<ProcessingRule, BuildError> {
        let number = |text: &str, field: RangeField| {
            text.trim()
                .parse::<usize>()
                .map_err(|_| BuildError::NotWhole {
                    set,
                    rule: n,
                    field,
                })
        };
        Ok(match self.kind {
            RuleKind::Prefix => ProcessingRule::Prefix {
                value: self.a.clone(),
            },
            RuleKind::Suffix => ProcessingRule::Suffix {
                value: self.a.clone(),
            },
            RuleKind::MatchReplace => ProcessingRule::MatchReplace {
                pattern: self.a.clone(),
                replacement: self.b.clone(),
            },
            RuleKind::Substring | RuleKind::ReverseSubstring => {
                let start = number(&self.a, RangeField::From)?;
                let end = if self.b.trim().is_empty() {
                    None
                } else {
                    Some(number(&self.b, RangeField::To)?)
                };
                if self.kind == RuleKind::Substring {
                    ProcessingRule::Substring { start, end }
                } else {
                    ProcessingRule::ReverseSubstring { start, end }
                }
            }
            RuleKind::Case(case) => ProcessingRule::Case { case },
            RuleKind::Encode(codec) => ProcessingRule::Encode { codec },
            RuleKind::Decode(codec) => ProcessingRule::Decode { codec },
            RuleKind::Hash(algorithm) => ProcessingRule::Hash { algorithm },
            RuleKind::SkipIfMatches => ProcessingRule::SkipIfMatches {
                pattern: self.a.clone(),
            },
            RuleKind::AddRaw { prepend } => ProcessingRule::AddRaw { prepend },
            RuleKind::ReplaceBase => ProcessingRule::ReplaceBase {
                placeholder: self.a.clone(),
            },
        })
    }
}

/// One position of a custom iterator as typed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EditablePosition {
    pub items_text: String,
    pub separator: String,
}

#[derive(Clone, Debug)]
pub struct EditablePayloadSet {
    pub kind: PayloadKind,
    /// The list (Simple list) or the people's names and addresses (Username generator).
    pub items_text: String,
    pub url_encode_chars: String,
    pub keep_domain: bool,
    pub grep: RecursiveGrep,
    /// The set Copy other payload copies, 0-based.
    pub copy_from: usize,
    pub iterator: Vec<EditablePosition>,
    /// The value the shuffler works on; empty takes the position's base value.
    pub ecb_value: String,
    pub ecb_hex: bool,
    pub ecb_block: String,
    pub ecb_every_order: bool,
    pub rules: Vec<EditableRule>,
}

impl EditablePayloadSet {
    pub fn new(items: &[&str]) -> Self {
        Self {
            kind: PayloadKind::List,
            items_text: items.join("\n"),
            url_encode_chars: DEFAULT_URL_ENCODE_CHARS.to_string(),
            keep_domain: false,
            grep: RecursiveGrep {
                initial: String::new(),
                start_after: String::new(),
                end_at: String::new(),
                regex: String::new(),
                stop_on_duplicate: true,
                exclude_headers: false,
            },
            copy_from: 0,
            iterator: vec![EditablePosition::default(), EditablePosition::default()],
            ecb_value: String::new(),
            ecb_hex: true,
            ecb_block: "16".to_string(),
            ecb_every_order: false,
            rules: Vec::new(),
        }
    }

    pub fn parsed_items(&self) -> Vec<String> {
        lines(&self.items_text)
    }

    /// Add an iterator position, up to [`MAX_ITERATOR_POSITIONS`].
    pub fn add_position(&mut self) {
        if self.iterator.len() < MAX_ITERATOR_POSITIONS {
            self.iterator.push(EditablePosition::default());
        }
    }

    /// The engine's set; `index` is this set's own (0-based), for the messages.
    pub fn to_set(&self, index: usize) -> Result<PayloadSet, BuildError> {
        let source = match self.kind {
            PayloadKind::List => PayloadSource::List {
                items: self.parsed_items(),
            },
            PayloadKind::Usernames => PayloadSource::Usernames {
                names: self.parsed_items(),
                keep_domain: self.keep_domain,
            },
            PayloadKind::RecursiveGrep => PayloadSource::RecursiveGrep(self.grep.clone()),
            PayloadKind::CopyOther => PayloadSource::CopyOther {
                set: self.copy_from,
            },
            PayloadKind::CustomIterator => PayloadSource::CustomIterator {
                positions: self
                    .iterator
                    .iter()
                    .map(|p| IteratorPosition {
                        items: lines(&p.items_text),
                        separator: p.separator.clone(),
                    })
                    .collect(),
            },
            PayloadKind::EcbBlockShuffler => PayloadSource::EcbBlockShuffler {
                value: (!self.ecb_value.is_empty()).then(|| self.ecb_value.clone()),
                hex: self.ecb_hex,
                block_size: self
                    .ecb_block
                    .trim()
                    .parse()
                    .map_err(|_| BuildError::BlockSize { set: index + 1 })?,
                every_order: self.ecb_every_order,
            },
        };
        let processing = self
            .rules
            .iter()
            .enumerate()
            .map(|(n, r)| r.to_rule(index + 1, n + 1))
            .collect::<Result<_, _>>()?;
        Ok(PayloadSet {
            source,
            processing,
            url_encode_chars: Some(self.url_encode_chars.clone()),
        })
    }
}

fn lines(text: &str) -> Vec<String> {
    text.lines()
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn english(why: BuildError) -> String {
        why.say(|key, args| {
            crate::i18n::catalogs()
                .map(|c| c.strings_for::<&str>(&[]).format(key, args))
                .unwrap_or_default()
        })
    }

    #[test]
    fn each_type_reads_into_its_engine_source() {
        let mut set = EditablePayloadSet::new(&["Jane Doe", "", "bob@a.test"]);
        assert_eq!(
            set.to_set(0).map(|s| s.source),
            Ok(PayloadSource::List {
                items: vec!["Jane Doe".into(), "bob@a.test".into()]
            })
        );
        set.kind = PayloadKind::Usernames;
        set.keep_domain = true;
        assert!(matches!(
            set.to_set(0).map(|s| s.source),
            Ok(PayloadSource::Usernames { keep_domain: true, ref names }) if names.len() == 2
        ));
        set.kind = PayloadKind::CopyOther;
        set.copy_from = 1;
        assert_eq!(
            set.to_set(0).map(|s| s.source),
            Ok(PayloadSource::CopyOther { set: 1 })
        );
        set.kind = PayloadKind::CustomIterator;
        set.iterator[0].items_text = "a\nb".into();
        set.iterator[0].separator = "-".into();
        set.iterator[1].items_text = "1".into();
        let Ok(PayloadSource::CustomIterator { positions }) = set.to_set(0).map(|s| s.source)
        else {
            panic!("expected a custom iterator");
        };
        assert_eq!(positions[0].items, ["a", "b"]);
        assert_eq!(positions[0].separator, "-");
        set.kind = PayloadKind::EcbBlockShuffler;
        set.ecb_block = "x".into();
        assert!(
            set.to_set(2)
                .map_err(english)
                .is_err_and(|e| e.contains("payload set 3"))
        );
        set.ecb_block = " 8 ".into();
        assert_eq!(
            set.to_set(0).map(|s| s.source),
            Ok(PayloadSource::EcbBlockShuffler {
                value: None,
                hex: true,
                block_size: 8,
                every_order: false
            })
        );
    }

    #[test]
    fn rules_read_in_order_and_bad_numbers_are_named() {
        let mut set = EditablePayloadSet::new(&["x"]);
        set.rules = vec![
            EditableRule::new(RuleKind::Hash(PayloadHash::Md5)),
            EditableRule::new(RuleKind::AddRaw { prepend: false }),
            EditableRule::new(RuleKind::ReplaceBase),
            EditableRule {
                kind: RuleKind::Substring,
                a: "1".into(),
                b: String::new(),
            },
        ];
        assert_eq!(
            set.to_set(0).map(|s| s.processing),
            Ok(vec![
                ProcessingRule::Hash {
                    algorithm: PayloadHash::Md5
                },
                ProcessingRule::AddRaw { prepend: false },
                ProcessingRule::ReplaceBase {
                    placeholder: "{base}".into()
                },
                ProcessingRule::Substring {
                    start: 1,
                    end: None
                },
            ])
        );
        set.rules[3].b = "two".into();
        assert!(
            set.to_set(0)
                .map_err(english)
                .is_err_and(|e| e.contains("processing rule 4") && e.contains("To"))
        );
        assert_eq!(RuleKind::ReplaceBase.index(), RULES.len() - 1);
    }
}
