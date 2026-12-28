//! What find and replace counts as a match, and what replacing one does. Pure: text in, byte
//! ranges and new text out, so a field's caret and selection can take the ranges as they are.

use std::ops::Range;

use regex::{Regex, RegexBuilder};

/// How the query is read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// `a` and `A` are different.
    pub case_sensitive: bool,
    /// A match is a whole word: no letter, digit or `_` touches it on either side.
    pub whole_word: bool,
    /// The query is a regular expression; a replacement may name its groups (`$1`, `${name}`).
    pub regex: bool,
}

/// A query ready to search with.
#[derive(Debug)]
pub struct Finder {
    re: Regex,
    options: Options,
}

impl Finder {
    /// The finder for `query`: `Ok(None)` for an empty query, which matches nothing, and the
    /// error in words for a regular expression that does not parse.
    pub fn new(query: &str, options: Options) -> Result<Option<Finder>, String> {
        if query.is_empty() {
            return Ok(None);
        }
        let pattern = if options.regex {
            std::borrow::Cow::Borrowed(query)
        } else {
            std::borrow::Cow::Owned(regex::escape(query))
        };
        RegexBuilder::new(&pattern)
            .case_insensitive(!options.case_sensitive)
            .multi_line(true)
            .build()
            .map(|re| Some(Finder { re, options }))
            .map_err(|e| error_words(&e))
    }

    /// Every match in `text`, in order, not overlapping, never empty.
    pub fn matches(&self, text: &str) -> Vec<Range<usize>> {
        let mut out = Vec::new();
        let mut at = 0;
        while at <= text.len() {
            let Some(m) = self.re.find_at(text, at) else {
                break;
            };
            let r = m.range();
            if !r.is_empty() && (!self.options.whole_word || whole_word(text, &r)) {
                at = r.end;
                out.push(r);
            } else {
                // An empty match, or one inside a word: look again from the next letter.
                match text[r.start..].chars().next() {
                    Some(c) => at = r.start + c.len_utf8(),
                    None => break,
                }
            }
        }
        out
    }

    /// `text` with the match at `at` replaced by `replacement`, or `None` when `at` is not a
    /// match of `text` (the text changed under it).
    pub fn replace_one(&self, text: &str, at: Range<usize>, replacement: &str) -> Option<String> {
        if !self.matches(text).contains(&at) {
            return None;
        }
        let mut out = String::with_capacity(text.len() + replacement.len());
        out.push_str(&text[..at.start]);
        self.expand(text, &at, replacement, &mut out);
        out.push_str(&text[at.end..]);
        Some(out)
    }

    /// `text` with every match replaced, and how many were.
    pub fn replace_all(&self, text: &str, replacement: &str) -> (String, usize) {
        let found = self.matches(text);
        let mut out = String::with_capacity(text.len());
        let mut last = 0;
        for r in &found {
            out.push_str(&text[last..r.start]);
            self.expand(text, r, replacement, &mut out);
            last = r.end;
        }
        out.push_str(&text[last..]);
        (out, found.len())
    }

    /// What the match at `at` becomes: the replacement as typed, or with a regular
    /// expression's groups put in.
    fn expand(&self, text: &str, at: &Range<usize>, replacement: &str, out: &mut String) {
        if !self.options.regex {
            out.push_str(replacement);
            return;
        }
        // The groups of this very match: searched for where it starts, it is found again.
        match self.re.captures_at(text, at.start) {
            Some(caps) if caps.get(0).is_some_and(|m| m.range() == *at) => {
                caps.expand(replacement, out);
            }
            _ => out.push_str(replacement),
        }
    }
}

/// The last line of a regex error, which says what is wrong ("unclosed group").
fn error_words(e: &regex::Error) -> String {
    let words = e.to_string();
    words
        .lines()
        .rev()
        .find_map(|l| l.trim().strip_prefix("error: "))
        .unwrap_or_else(|| words.lines().last().unwrap_or_default().trim())
        .to_string()
}

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// No word letter touches a word letter of the match across either of its ends.
fn whole_word(text: &str, r: &Range<usize>) -> bool {
    let touches = |at: usize| {
        let before = text[..at].chars().next_back().is_some_and(is_word);
        let after = text[at..].chars().next().is_some_and(is_word);
        before && after
    };
    !touches(r.start) && !touches(r.end)
}

/// The match `delta` places from `current` among `total`, going round at either end.
pub fn step(current: usize, delta: isize, total: usize) -> usize {
    if total == 0 {
        return 0;
    }
    (current as isize + delta).rem_euclid(total as isize) as usize
}

/// Which of `matches` is current: `current` while the text is the one it was chosen in
/// (`moved` is `None`), held to the last match; once the text has changed under it, the
/// first match at or after where it started (`moved`), going round to the first.
pub fn resolve(current: usize, moved: Option<usize>, matches: &[Range<usize>]) -> usize {
    match moved {
        _ if matches.is_empty() => 0,
        Some(start) => first_from(matches, start),
        None => current.min(matches.len() - 1),
    }
}

/// The first match that starts at or after `offset`, or the first match when none does.
pub fn first_from(matches: &[Range<usize>], offset: usize) -> usize {
    matches.iter().position(|r| r.start >= offset).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finder(query: &str, options: Options) -> Finder {
        match Finder::new(query, options) {
            Ok(Some(f)) => f,
            other => panic!("no finder for {query:?}: {other:?}"),
        }
    }

    const PLAIN: Options = Options {
        case_sensitive: false,
        whole_word: false,
        regex: false,
    };

    #[test]
    fn literal_ignores_case_by_default_and_reads_regex_characters_as_letters() {
        let f = finder("a.b", PLAIN);
        assert_eq!(f.matches("A.B axb a.b"), vec![0..3, 8..11]);
    }

    #[test]
    fn match_case_tells_capitals_apart() {
        let o = Options {
            case_sensitive: true,
            ..PLAIN
        };
        assert_eq!(finder("Host", o).matches("host Host HOST"), vec![5..9]);
    }

    #[test]
    fn whole_word_skips_matches_inside_words() {
        let o = Options {
            whole_word: true,
            ..PLAIN
        };
        let text = "id=1&uid=2&id_x=3 id";
        assert_eq!(finder("id", o).matches(text), vec![0..2, 18..20]);
        // A query that starts or ends with punctuation is bounded by what touches its letters.
        assert_eq!(finder("=1", o).matches("id=1 id=10"), vec![2..4]);
    }

    #[test]
    fn regex_matches_and_skips_empty_matches() {
        let o = Options {
            regex: true,
            ..PLAIN
        };
        assert_eq!(finder(r"\d+", o).matches("a1 b22 c"), vec![1..2, 4..6]);
        assert_eq!(finder("x*", o).matches("axxb"), vec![1..3]);
    }

    #[test]
    fn regex_honours_case_and_whole_word() {
        let o = Options {
            regex: true,
            case_sensitive: true,
            whole_word: true,
        };
        assert_eq!(finder("[a-z]+", o).matches("Get get gets2"), vec![4..7]);
    }

    #[test]
    fn invalid_regex_is_an_error_in_words() {
        let o = Options {
            regex: true,
            ..PLAIN
        };
        let err = Finder::new("(unclosed", o).err().unwrap_or_default();
        assert!(err.contains("unclosed"), "{err}");
        // The same query as a literal is fine.
        assert!(matches!(Finder::new("(unclosed", PLAIN), Ok(Some(_))));
    }

    #[test]
    fn empty_query_finds_nothing() {
        assert!(matches!(Finder::new("", PLAIN), Ok(None)));
        let o = Options {
            regex: true,
            ..PLAIN
        };
        assert!(matches!(Finder::new("", o), Ok(None)));
    }

    #[test]
    fn offsets_are_bytes_of_multibyte_text() {
        let text = "héllo wörld héllo";
        let f = finder("HÉLLO", PLAIN);
        let found = f.matches(text);
        assert_eq!(found, vec![0..6, 14..20]);
        for r in found {
            assert_eq!(text[r].to_lowercase(), "héllo");
        }
        let w = Options {
            whole_word: true,
            ..PLAIN
        };
        assert_eq!(finder("ö", w).matches("wörld ö"), vec![7..9]);
    }

    #[test]
    fn replace_all_counts_and_expands_groups_only_for_regex() {
        let lit = finder("a", PLAIN);
        assert_eq!(lit.replace_all("banana", "$1"), ("b$1n$1n$1".into(), 3));
        let o = Options {
            regex: true,
            ..PLAIN
        };
        let re = finder(r"(\w+)=(\w+)", o);
        assert_eq!(re.replace_all("a=1&b=2", "$2=$1"), ("1=a&2=b".into(), 2));
        let named = finder(r"(?P<k>\w+)=1", o);
        assert_eq!(
            named.replace_all("x=1 y=2", "${k}=0"),
            ("x=0 y=2".into(), 1)
        );
        assert_eq!(lit.replace_all("xyz", "q"), ("xyz".into(), 0));
    }

    #[test]
    fn replace_one_replaces_only_a_current_match() {
        let o = Options {
            regex: true,
            ..PLAIN
        };
        let f = finder(r"(\d)", o);
        assert_eq!(f.replace_one("a1b2", 3..4, "[$1]"), Some("a1b[2]".into()));
        // Not a match any more: nothing happens.
        assert_eq!(f.replace_one("a1b2", 0..1, "x"), None);
        assert_eq!(f.replace_one("a1", 1..9, "x"), None);
        let m = finder("ü", PLAIN);
        assert_eq!(
            m.replace_one("Über über", 0..2, "u"),
            Some("uber über".into())
        );
    }

    #[test]
    fn step_goes_round_both_ways() {
        assert_eq!(step(0, 1, 3), 1);
        assert_eq!(step(2, 1, 3), 0);
        assert_eq!(step(0, -1, 3), 2);
        assert_eq!(step(5, 1, 0), 0);
        assert_eq!(step(7, -1, 3), 0);
    }

    #[test]
    fn resolve_holds_the_index_while_the_text_is_unchanged() {
        let m = [0..3, 4..7, 8..11];
        assert_eq!(resolve(1, None, &m), 1);
        assert_eq!(resolve(7, None, &m), 2);
        assert_eq!(resolve(4, None, &[]), 0);
    }

    #[test]
    fn resolve_after_deleting_a_match_takes_the_next_one() {
        let f = finder("=1", PLAIN);
        let before = "x=1 y=1 z=1";
        let current = 2;
        let start = f.matches(before)[current].start;
        // The current (last) match is deleted: past the end, so round to the first.
        let after = "x=1 y=1 z";
        assert_eq!(resolve(current, Some(start), &f.matches(after)), 0);
        // The middle one is deleted while it is current: the one after it.
        let start = f.matches(before)[1].start;
        let after = "x=1 y z=1";
        let m = f.matches(after);
        assert_eq!(&after[m[resolve(1, Some(start), &m)].clone()], "=1");
        assert_eq!(m[resolve(1, Some(start), &m)].start, 7);
    }

    #[test]
    fn resolve_after_inserting_before_stays_on_a_match_at_or_after_the_old_place() {
        let f = finder("=1", PLAIN);
        let before = "a=1 b=1";
        let start = f.matches(before)[1].start;
        let after = "c=1 a=1 b=1";
        let m = f.matches(after);
        let at = resolve(1, Some(start), &m);
        assert!(m[at].start >= start);
        assert_eq!(at, 1);
        // Never past the end, whatever was inserted.
        assert_eq!(resolve(9, Some(100), &m), 0);
    }

    #[test]
    fn first_from_wraps_to_the_start() {
        let m = [2..4, 8..9, 12..15];
        assert_eq!(first_from(&m, 0), 0);
        assert_eq!(first_from(&m, 3), 1);
        assert_eq!(first_from(&m, 8), 1);
        assert_eq!(first_from(&m, 13), 0);
        assert_eq!(first_from(&[], 3), 0);
    }
}
