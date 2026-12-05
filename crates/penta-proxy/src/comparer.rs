//! Visual Comparer / Diff engine (Burp Comparer / Caido Diff parity).
//!
//! Computes LCS line diffs with optional whitespace normalization plus byte/line/word delta stats.

use serde::{Deserialize, Serialize};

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
    pub lines: Vec<DiffLine>,
}

/// Compute a clean LCS line diff between `left` and `right` (bounded at 2000 lines per side).
#[must_use]
pub fn compute_text_diff(left: &str, right: &str, ignore_whitespace: bool) -> DiffResult {
    let a: Vec<&str> = left.lines().take(2000).collect();
    let b: Vec<&str> = right.lines().take(2000).collect();
    let n = a.len();
    let m = b.len();

    let norm = |s: &str| -> String {
        if ignore_whitespace {
            s.split_whitespace().collect::<Vec<_>>().join(" ")
        } else {
            s.to_string()
        }
    };
    let a_norm: Vec<String> = a.iter().map(|s| norm(s)).collect();
    let b_norm: Vec<String> = b.iter().map(|s| norm(s)).collect();

    // Standard DP LCS table (fast for HTTP exchanges)
    let mut dp = vec![vec![0_u32; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            if a_norm[i] == b_norm[j] {
                dp[i][j] = dp[i + 1][j + 1] + 1;
            } else {
                dp[i][j] = dp[i + 1][j].max(dp[i][j + 1]);
            }
        }
    }

    let mut lines = Vec::new();
    let mut i = 0;
    let mut j = 0;
    let mut added_lines = 0;
    let mut removed_lines = 0;
    let mut equal_lines = 0;

    while i < n && j < m {
        if a_norm[i] == b_norm[j] {
            equal_lines += 1;
            lines.push(DiffLine {
                op: DiffOp::Equal,
                left_line: Some(i + 1),
                right_line: Some(j + 1),
                text: b[j].to_string(),
            });
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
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
        lines,
    }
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

        let ws = compute_text_diff("a   b\n", "a b\n", true);
        assert_eq!(ws.equal_lines, 1);
        assert_eq!(ws.added_lines, 0);
    }
}
