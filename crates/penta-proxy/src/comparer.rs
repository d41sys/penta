//! Visual Comparer / Diff engine (Burp Comparer / Caido Diff parity).
//!
//! Computes LCS line diffs with optional whitespace normalization plus byte/line/word delta stats.

use std::borrow::Cow;
use std::collections::HashMap;

use serde::{Deserialize, Serialize};

const MAX_DIFF_LINES: usize = 2000;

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

/// Compute a clean LCS line diff between `left` and `right` (bounded at 2000 lines per side).
#[must_use]
pub fn compute_text_diff(left: &str, right: &str, ignore_whitespace: bool) -> DiffResult {
    let mut left_iter = left.lines();
    let a: Vec<&str> = left_iter.by_ref().take(MAX_DIFF_LINES).collect();
    let left_truncated = left_iter.next().is_some();

    let mut right_iter = right.lines();
    let b: Vec<&str> = right_iter.by_ref().take(MAX_DIFF_LINES).collect();
    let right_truncated = right_iter.next().is_some();

    let truncated = left_truncated || right_truncated;
    let n = a.len();
    let m = b.len();

    // Intern normalized lines into compact u32 IDs so the O(N*M) LCS DP compares integers
    // rather than scanning full line strings on every cell.
    let mut interner: HashMap<Cow<'_, str>, u32> = HashMap::with_capacity(n + m);
    let mut next_id = 0_u32;
    let a_ids = intern_lines(&a, ignore_whitespace, &mut interner, &mut next_id);
    let b_ids = intern_lines(&b, ignore_whitespace, &mut interner, &mut next_id);

    // Single contiguous flattened DP table
    let cols = m + 1;
    let mut dp = vec![0_u32; (n + 1) * cols];
    for i in (0..n).rev() {
        let row = i * cols;
        let next_row = (i + 1) * cols;
        let a_id = a_ids[i];
        for j in (0..m).rev() {
            if a_id == b_ids[j] {
                dp[row + j] = dp[next_row + j + 1] + 1;
            } else {
                dp[row + j] = dp[next_row + j].max(dp[row + j + 1]);
            }
        }
    }

    let mut lines = Vec::with_capacity(n.max(m));
    let mut i = 0;
    let mut j = 0;
    let mut added_lines = 0;
    let mut removed_lines = 0;
    let mut equal_lines = 0;

    while i < n && j < m {
        if a_ids[i] == b_ids[j] {
            equal_lines += 1;
            lines.push(DiffLine {
                op: DiffOp::Equal,
                left_line: Some(i + 1),
                right_line: Some(j + 1),
                text: b[j].to_string(),
            });
            i += 1;
            j += 1;
        } else if dp[(i + 1) * cols + j] >= dp[i * cols + j + 1] {
            removed_lines += 1;
            lines.push(DiffLine {
                op: DiffOp::Removed,
                left_line: Some(i + 1),
                right_line: None,
                text: a[i].to_string(),
            });
            i += 1;
        } else {
            added_lines += 1;
            lines.push(DiffLine {
                op: DiffOp::Added,
                left_line: None,
                right_line: Some(j + 1),
                text: b[j].to_string(),
            });
            j += 1;
        }
    }
    while i < n {
        removed_lines += 1;
        lines.push(DiffLine {
            op: DiffOp::Removed,
            left_line: Some(i + 1),
            right_line: None,
            text: a[i].to_string(),
        });
        i += 1;
    }
    while j < m {
        added_lines += 1;
        lines.push(DiffLine {
            op: DiffOp::Added,
            left_line: None,
            right_line: Some(j + 1),
            text: b[j].to_string(),
        });
        j += 1;
    }

    DiffResult {
        added_lines,
        removed_lines,
        equal_lines,
        left_bytes: left.len(),
        right_bytes: right.len(),
        truncated,
        lines,
    }
}

fn intern_lines<'a>(
    lines: &[&'a str],
    ignore_whitespace: bool,
    interner: &mut HashMap<Cow<'a, str>, u32>,
    next_id: &mut u32,
) -> Vec<u32> {
    lines
        .iter()
        .map(|&s| {
            let key: Cow<'a, str> = if ignore_whitespace {
                Cow::Owned(s.split_whitespace().collect::<Vec<_>>().join(" "))
            } else {
                Cow::Borrowed(s)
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

#[cfg(test)]
mod tests {
    use super::*;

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

        // Many long lines with shared prefix must intern cleanly without O(N*M*L) blowup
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
}
