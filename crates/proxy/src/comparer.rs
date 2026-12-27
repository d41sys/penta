//! Comparer diff engine: line, word and byte diffs with bounded alignment cost.
//!
//! All modes trim the common prefix and suffix first, then align the middle with an LCS table
//! of at most [`MAX_LCS_CELLS`] cells. Larger middles fall back to a positional comparison
//! (equal lengths) or one replaced block, flagged as `coarse`.

use std::borrow::Cow;
use std::collections::HashMap;
use std::ops::Range;

use regex::Regex;
use serde::{Deserialize, Serialize};

const MAX_DIFF_LINES: usize = 2000;
const MAX_DIFF_TOKENS: usize = 50_000;
const MAX_DIFF_BYTES: usize = 1024 * 1024;
const MAX_LCS_CELLS: usize = 4_000_000;
/// Masks a diff takes, and the compiled size each may reach.
pub const MAX_DIFF_MASKS: usize = 32;
const MAX_MASK_REGEX_BYTES: usize = 1 << 20;
/// What a masked run compares as: any two masked runs are equal.
const MASKED: &str = "\u{fffc}";

/// Regular expressions whose matches a text diff ignores: a matched run on one side equals any
/// matched run on the other (timestamps, CSRF tokens, request ids). The text shown is the
/// original. `^` and `$` match at line ends.
#[derive(Debug, Clone, Default)]
pub struct DiffMasks {
    rules: Vec<Regex>,
}

impl DiffMasks {
    /// Compile `patterns`; blank ones are skipped.
    pub fn compile<S: AsRef<str>>(patterns: &[S]) -> Result<DiffMasks, String> {
        let patterns: Vec<&str> = patterns
            .iter()
            .map(|p| p.as_ref().trim())
            .filter(|p| !p.is_empty())
            .collect();
        if patterns.len() > MAX_DIFF_MASKS {
            return Err(format!("at most {MAX_DIFF_MASKS} masks"));
        }
        let rules = patterns
            .iter()
            .map(|p| {
                regex::RegexBuilder::new(p)
                    .multi_line(true)
                    .size_limit(MAX_MASK_REGEX_BYTES)
                    .build()
                    .map_err(|e| {
                        // The parser draws a caret picture; its last line says what is wrong.
                        let why = e.to_string();
                        let why = why
                            .lines()
                            .rev()
                            .find_map(|l| l.strip_prefix("error: "))
                            .unwrap_or(&why);
                        format!("\"{p}\" is not a valid expression: {why}.")
                    })
            })
            .collect::<Result<_, _>>()?;
        Ok(DiffMasks { rules })
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// The byte ranges of `text` any mask matches, merged and in order.
    fn ranges(&self, text: &str) -> Vec<Range<usize>> {
        let mut out: Vec<Range<usize>> = self
            .rules
            .iter()
            .flat_map(|r| r.find_iter(text).map(|m| m.range()))
            .filter(|r| !r.is_empty())
            .collect();
        out.sort_by_key(|r| r.start);
        let mut merged: Vec<Range<usize>> = Vec::with_capacity(out.len());
        for r in out {
            match merged.last_mut() {
                Some(last) if r.start <= last.end => last.end = last.end.max(r.end),
                _ => merged.push(r),
            }
        }
        merged
    }

    /// `text` with each masked run replaced by one marker, borrowed when nothing matches.
    fn apply<'a>(&self, text: &'a str) -> Cow<'a, str> {
        let ranges = self.ranges(text);
        if ranges.is_empty() {
            return Cow::Borrowed(text);
        }
        let mut out = String::with_capacity(text.len());
        let mut at = 0;
        for r in ranges {
            out.push_str(&text[at..r.start]);
            out.push_str(MASKED);
            at = r.end;
        }
        out.push_str(&text[at..]);
        Cow::Owned(out)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffOp {
    Equal,
    Removed,
    Added,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffLine {
    pub op: DiffOp,
    pub left_line: Option<usize>,
    pub right_line: Option<usize>,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffResult {
    pub added_lines: usize,
    pub removed_lines: usize,
    pub equal_lines: usize,
    pub left_bytes: usize,
    pub right_bytes: usize,
    #[serde(default)]
    pub truncated: bool,
    pub lines: Vec<DiffLine>,
}

/// A run of words (and the whitespace or punctuation between them) with one diff op.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffSpan {
    pub op: DiffOp,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WordDiffResult {
    pub added_words: usize,
    pub removed_words: usize,
    pub equal_words: usize,
    pub left_bytes: usize,
    pub right_bytes: usize,
    pub truncated: bool,
    pub coarse: bool,
    pub spans: Vec<DiffSpan>,
}

/// A contiguous byte range with one diff op. `Removed` ranges point into the left input and
/// give the right-hand insertion point; `Added` ranges the reverse.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByteDiffRange {
    pub op: DiffOp,
    pub left_offset: usize,
    pub right_offset: usize,
    pub len: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByteDiffResult {
    pub left_len: usize,
    pub right_len: usize,
    pub equal_bytes: usize,
    pub added_bytes: usize,
    pub removed_bytes: usize,
    pub truncated: bool,
    pub coarse: bool,
    pub ranges: Vec<ByteDiffRange>,
}

/// Edit script turning `a` into `b`, plus whether the middle was too large to align exactly.
fn diff_sequences<T: PartialEq>(a: &[T], b: &[T]) -> (Vec<DiffOp>, bool) {
    let prefix = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let suffix = a[prefix..]
        .iter()
        .rev()
        .zip(b[prefix..].iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let am = &a[prefix..a.len() - suffix];
    let bm = &b[prefix..b.len() - suffix];
    let (n, m) = (am.len(), bm.len());

    let mut ops = Vec::with_capacity(a.len().max(b.len()) + n.min(m));
    ops.extend(std::iter::repeat_n(DiffOp::Equal, prefix));
    let coarse = n.saturating_mul(m) > MAX_LCS_CELLS;
    if coarse && n == m {
        for (x, y) in am.iter().zip(bm) {
            if x == y {
                ops.push(DiffOp::Equal);
            } else {
                ops.extend([DiffOp::Removed, DiffOp::Added]);
            }
        }
    } else if coarse {
        ops.extend(std::iter::repeat_n(DiffOp::Removed, n));
        ops.extend(std::iter::repeat_n(DiffOp::Added, m));
    } else {
        let cols = m + 1;
        let mut dp = vec![0_u32; (n + 1) * cols];
        for i in (0..n).rev() {
            for j in (0..m).rev() {
                dp[i * cols + j] = if am[i] == bm[j] {
                    dp[(i + 1) * cols + j + 1] + 1
                } else {
                    dp[(i + 1) * cols + j].max(dp[i * cols + j + 1])
                };
            }
        }
        let (mut i, mut j) = (0, 0);
        while i < n && j < m {
            if am[i] == bm[j] {
                ops.push(DiffOp::Equal);
                i += 1;
                j += 1;
            } else if dp[(i + 1) * cols + j] >= dp[i * cols + j + 1] {
                ops.push(DiffOp::Removed);
                i += 1;
            } else {
                ops.push(DiffOp::Added);
                j += 1;
            }
        }
        ops.extend(std::iter::repeat_n(DiffOp::Removed, n - i));
        ops.extend(std::iter::repeat_n(DiffOp::Added, m - j));
    }
    ops.extend(std::iter::repeat_n(DiffOp::Equal, suffix));
    (ops, coarse)
}

/// Compute a line diff between `left` and `right` (bounded at 2000 lines per side).
#[must_use]
pub fn compute_text_diff(left: &str, right: &str, ignore_whitespace: bool) -> DiffResult {
    compute_text_diff_masked(left, right, ignore_whitespace, &DiffMasks::default())
}

/// [`compute_text_diff`], lines compared with `masks`' matches ignored.
#[must_use]
pub fn compute_text_diff_masked(
    left: &str,
    right: &str,
    ignore_whitespace: bool,
    masks: &DiffMasks,
) -> DiffResult {
    let mut left_iter = left.lines();
    let a: Vec<&str> = left_iter.by_ref().take(MAX_DIFF_LINES).collect();
    let left_truncated = left_iter.next().is_some();
    let mut right_iter = right.lines();
    let b: Vec<&str> = right_iter.by_ref().take(MAX_DIFF_LINES).collect();
    let right_truncated = right_iter.next().is_some();

    // Intern normalized lines into compact IDs so the alignment compares integers.
    let mut interner: HashMap<Cow<'_, str>, u32> = HashMap::with_capacity(a.len() + b.len());
    let mut next_id = 0_u32;
    let a_ids = intern_lines(&a, ignore_whitespace, masks, &mut interner, &mut next_id);
    let b_ids = intern_lines(&b, ignore_whitespace, masks, &mut interner, &mut next_id);
    let (ops, _) = diff_sequences(&a_ids, &b_ids);

    let mut lines = Vec::with_capacity(ops.len());
    let (mut i, mut j) = (0, 0);
    let (mut added_lines, mut removed_lines, mut equal_lines) = (0, 0, 0);
    for op in ops {
        let (left_line, right_line, text) = match op {
            DiffOp::Equal => {
                equal_lines += 1;
                i += 1;
                j += 1;
                (Some(i), Some(j), b[j - 1])
            }
            DiffOp::Removed => {
                removed_lines += 1;
                i += 1;
                (Some(i), None, a[i - 1])
            }
            DiffOp::Added => {
                added_lines += 1;
                j += 1;
                (None, Some(j), b[j - 1])
            }
        };
        lines.push(DiffLine {
            op,
            left_line,
            right_line,
            text: text.to_string(),
        });
    }

    DiffResult {
        added_lines,
        removed_lines,
        equal_lines,
        left_bytes: left.len(),
        right_bytes: right.len(),
        truncated: left_truncated || right_truncated,
        lines,
    }
}

fn intern_lines<'a>(
    lines: &[&'a str],
    ignore_whitespace: bool,
    masks: &DiffMasks,
    interner: &mut HashMap<Cow<'a, str>, u32>,
    next_id: &mut u32,
) -> Vec<u32> {
    lines
        .iter()
        .map(|&s| {
            let masked = masks.apply(s);
            let key: Cow<'a, str> = match (ignore_whitespace, masked) {
                (true, m) => Cow::Owned(m.split_whitespace().collect::<Vec<_>>().join(" ")),
                (false, m) => m,
            };
            if let Some(&id) = interner.get(&key) {
                id
            } else {
                let id = *next_id;
                *next_id = next_id.saturating_add(1);
                interner.insert(key, id);
                id
            }
        })
        .collect()
}

/// Split text into word runs, whitespace runs and single punctuation characters.
fn tokenize(text: &str) -> Vec<&str> {
    #[derive(PartialEq)]
    enum Class {
        Word,
        Space,
        Other,
    }
    let class = |c: char| {
        if c.is_alphanumeric() || c == '_' {
            Class::Word
        } else if c.is_whitespace() {
            Class::Space
        } else {
            Class::Other
        }
    };
    let mut tokens = Vec::new();
    let mut start = 0;
    let mut prev: Option<Class> = None;
    for (idx, c) in text.char_indices() {
        let cls = class(c);
        let split = match &prev {
            None => false,
            Some(p) => *p != cls || cls == Class::Other,
        };
        if split {
            tokens.push(&text[start..idx]);
            start = idx;
        }
        prev = Some(cls);
    }
    if start < text.len() {
        tokens.push(&text[start..]);
    }
    tokens
}

/// Word-level diff: words, whitespace runs and punctuation are aligned as units, and runs
/// with the same op are merged into spans. With `ignore_whitespace`, any two whitespace runs
/// compare equal.
#[must_use]
pub fn compute_word_diff(left: &str, right: &str, ignore_whitespace: bool) -> WordDiffResult {
    compute_word_diff_masked(left, right, ignore_whitespace, &DiffMasks::default())
}

/// The tokens of `text`, each flagged when it is a masked run: the tokens a mask's match
/// touches are joined into one, so masked runs of any length align as one unit.
fn masked_tokens<'a>(text: &'a str, masks: &DiffMasks) -> Vec<(&'a str, bool)> {
    let tokens = tokenize(text);
    if masks.is_empty() {
        return tokens.into_iter().map(|t| (t, false)).collect();
    }
    let ranges = masks.ranges(text);
    let base = text.as_ptr() as usize;
    let mut out: Vec<(&'a str, bool)> = Vec::with_capacity(tokens.len());
    let mut run = 0;
    // Start offset of the joined token of the current masked run, and that run's index.
    let mut open: Option<(usize, usize)> = None;
    for t in tokens {
        let at = t.as_ptr() as usize - base;
        let end = at + t.len();
        while run < ranges.len() && ranges[run].end <= at {
            run += 1;
        }
        let inside = ranges.get(run).is_some_and(|r| r.start < end);
        match (inside, open) {
            (true, Some((start, r))) if r == run => {
                if let Some(last) = out.last_mut() {
                    *last = (&text[start..end], true);
                }
            }
            (true, _) => {
                open = Some((at, run));
                out.push((t, true));
            }
            (false, _) => {
                open = None;
                out.push((t, false));
            }
        }
    }
    out
}

/// [`compute_word_diff`], with `masks`' matches ignored.
#[must_use]
pub fn compute_word_diff_masked<'a>(
    left: &'a str,
    right: &'a str,
    ignore_whitespace: bool,
    masks: &DiffMasks,
) -> WordDiffResult {
    let mut ta = masked_tokens(left, masks);
    let mut tb = masked_tokens(right, masks);
    let truncated = ta.len() > MAX_DIFF_TOKENS || tb.len() > MAX_DIFF_TOKENS;
    ta.truncate(MAX_DIFF_TOKENS);
    tb.truncate(MAX_DIFF_TOKENS);
    let key = |&(t, masked): &(&'a str, bool)| -> &'a str {
        if masked {
            MASKED
        } else if ignore_whitespace && t.chars().all(char::is_whitespace) {
            " "
        } else {
            t
        }
    };
    let ka: Vec<&str> = ta.iter().map(key).collect();
    let kb: Vec<&str> = tb.iter().map(key).collect();
    let a: Vec<&str> = ta.iter().map(|&(t, _)| t).collect();
    let b: Vec<&str> = tb.iter().map(|&(t, _)| t).collect();
    let (ops, coarse) = diff_sequences(&ka, &kb);

    let is_word = |t: &str| !t.chars().all(char::is_whitespace);
    let mut spans: Vec<DiffSpan> = Vec::new();
    let (mut i, mut j) = (0, 0);
    let (mut added_words, mut removed_words, mut equal_words) = (0, 0, 0);
    for op in ops {
        let token = match op {
            DiffOp::Equal => {
                i += 1;
                j += 1;
                let t = a[i - 1];
                if is_word(t) {
                    equal_words += 1;
                }
                t
            }
            DiffOp::Removed => {
                i += 1;
                let t = a[i - 1];
                if is_word(t) {
                    removed_words += 1;
                }
                t
            }
            DiffOp::Added => {
                j += 1;
                let t = b[j - 1];
                if is_word(t) {
                    added_words += 1;
                }
                t
            }
        };
        match spans.last_mut() {
            Some(last) if last.op == op => last.text.push_str(token),
            _ => spans.push(DiffSpan {
                op,
                text: token.to_string(),
            }),
        }
    }
    WordDiffResult {
        added_words,
        removed_words,
        equal_words,
        left_bytes: left.len(),
        right_bytes: right.len(),
        truncated,
        coarse,
        spans,
    }
}

/// Byte-level diff (bounded at 1 MiB per side) reporting the changed byte ranges.
#[must_use]
pub fn compute_byte_diff(left: &[u8], right: &[u8]) -> ByteDiffResult {
    let truncated = left.len() > MAX_DIFF_BYTES || right.len() > MAX_DIFF_BYTES;
    let a = &left[..left.len().min(MAX_DIFF_BYTES)];
    let b = &right[..right.len().min(MAX_DIFF_BYTES)];
    let (ops, coarse) = diff_sequences(a, b);

    let mut ranges: Vec<ByteDiffRange> = Vec::new();
    let (mut i, mut j) = (0, 0);
    let (mut equal_bytes, mut added_bytes, mut removed_bytes) = (0, 0, 0);
    for op in ops {
        match ranges.last_mut() {
            Some(last) if last.op == op => last.len += 1,
            _ => ranges.push(ByteDiffRange {
                op,
                left_offset: i,
                right_offset: j,
                len: 1,
            }),
        }
        match op {
            DiffOp::Equal => {
                equal_bytes += 1;
                i += 1;
                j += 1;
            }
            DiffOp::Removed => {
                removed_bytes += 1;
                i += 1;
            }
            DiffOp::Added => {
                added_bytes += 1;
                j += 1;
            }
        }
    }
    ByteDiffResult {
        left_len: left.len(),
        right_len: right.len(),
        equal_bytes,
        added_bytes,
        removed_bytes,
        truncated,
        coarse,
        ranges,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_hide_matching_runs_in_line_and_word_diffs() -> Result<(), String> {
        let left = "Date: Mon, 01 Jan 2024 10:00:00 GMT\ncsrf=abc123\nrole=user";
        let right = "Date: Tue, 02 Jan 2024 11:30:59 GMT\ncsrf=zz-99-yy\nrole=admin";
        let masks = DiffMasks::compile(&["^Date: .*$", r"csrf=[\w-]+", "  "])?;
        let lines = compute_text_diff_masked(left, right, false, &masks);
        assert_eq!(
            (lines.equal_lines, lines.removed_lines, lines.added_lines),
            (2, 1, 1)
        );
        assert_eq!(lines.lines[0].text, "Date: Tue, 02 Jan 2024 11:30:59 GMT");
        let plain = compute_text_diff(left, right, false);
        assert_eq!(plain.equal_lines, 0);

        let words = compute_word_diff_masked(left, right, false, &masks);
        assert_eq!((words.removed_words, words.added_words), (1, 1));
        let changed: Vec<&str> = words
            .spans
            .iter()
            .filter(|s| s.op != DiffOp::Equal)
            .map(|s| s.text.as_str())
            .collect();
        assert_eq!(changed, ["user", "admin"]);
        Ok(())
    }

    #[test]
    fn masks_refuse_bad_or_too_many_patterns() {
        assert!(DiffMasks::compile(&["("]).is_err());
        let many = vec!["a"; MAX_DIFF_MASKS + 1];
        assert!(DiffMasks::compile(&many).is_err());
        assert!(DiffMasks::compile::<&str>(&[]).is_ok_and(|m| m.is_empty()));
    }

    #[test]
    fn computes_line_diff_and_whitespace_mode() {
        let left = "HTTP/1.1 200 OK\nX-Role: user_a\n{\"id\": 1}\n";
        let right = "HTTP/1.1 200 OK\nX-Role: user_b\n{\"id\": 1}\nX-Extra: yes\n";
        let diff = compute_text_diff(left, right, false);
        assert_eq!(diff.equal_lines, 2);
        assert_eq!(diff.removed_lines, 1);
        assert_eq!(diff.added_lines, 2);
        assert!(!diff.truncated);

        let ws = compute_text_diff("a   b\n", "a b\n", true);
        assert_eq!(ws.equal_lines, 1);
        assert_eq!(ws.added_lines, 0);
        assert!(!ws.truncated);
    }

    #[test]
    fn marks_truncated_when_exceeding_line_limit_and_handles_long_lines_quickly() {
        let long_left = (0..=MAX_DIFF_LINES)
            .map(|i| format!("line-{i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let diff = compute_text_diff(&long_left, "line-0\n", false);
        assert!(diff.truncated);
        assert_eq!(diff.equal_lines, 1);
        assert_eq!(diff.removed_lines, MAX_DIFF_LINES - 1);

        let prefix = "X".repeat(8192);
        let a = (0..200)
            .map(|i| format!("{prefix}-{i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let b = (1..201)
            .map(|i| format!("{prefix}-{i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let fast = compute_text_diff(&a, &b, false);
        assert!(!fast.truncated);
        assert_eq!(fast.equal_lines, 199);
        assert_eq!(fast.removed_lines, 1);
        assert_eq!(fast.added_lines, 1);
    }

    #[test]
    fn word_diff_marks_changed_words_inside_a_line() {
        let diff = compute_word_diff(
            r#"{"owner": "alice", "role": "user"}"#,
            r#"{"owner": "alice", "role": "admin"}"#,
            false,
        );
        assert_eq!(diff.removed_words, 1);
        assert_eq!(diff.added_words, 1);
        let changed: Vec<(DiffOp, &str)> = diff
            .spans
            .iter()
            .filter(|s| s.op != DiffOp::Equal)
            .map(|s| (s.op, s.text.as_str()))
            .collect();
        assert_eq!(
            changed,
            vec![(DiffOp::Removed, "user"), (DiffOp::Added, "admin")]
        );

        let ws = compute_word_diff("a  b\tc", "a b c", true);
        assert!(ws.spans.iter().all(|s| s.op == DiffOp::Equal));
    }

    #[test]
    fn byte_diff_reports_changed_offsets() {
        let left = [0x00, 0x01, 0x02, 0x03, 0xff, 0x05];
        let right = [0x00, 0x01, 0xaa, 0x03, 0xff, 0x05, 0x06];
        let diff = compute_byte_diff(&left, &right);
        let changed: Vec<(DiffOp, usize, usize, usize)> = diff
            .ranges
            .iter()
            .filter(|r| r.op != DiffOp::Equal)
            .map(|r| (r.op, r.left_offset, r.right_offset, r.len))
            .collect();
        assert_eq!(
            changed,
            vec![
                (DiffOp::Removed, 2, 2, 1),
                (DiffOp::Added, 3, 2, 1),
                (DiffOp::Added, 6, 6, 1),
            ]
        );
        assert_eq!(diff.equal_bytes, 5);

        // Equal-length inputs too large to align still report exact positional changes.
        let big_left = vec![7_u8; 3000];
        let mut big_right = big_left.clone();
        big_right[0] = 1;
        big_right[2999] = 2;
        let mut middle_left = big_left.clone();
        middle_left[1] = 9;
        let coarse = compute_byte_diff(&middle_left, &big_right);
        assert!(coarse.coarse);
        let removed: Vec<usize> = coarse
            .ranges
            .iter()
            .filter(|r| r.op == DiffOp::Removed)
            .map(|r| r.left_offset)
            .collect();
        assert_eq!(removed, vec![0, 1, 2999]);
    }
}
