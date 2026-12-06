//! Burp Sequencer-inspired Token Entropy & Statistical Randomness Analyzer.
//!
//! Evaluates session IDs, CSRF tokens, password-reset tokens, and API keys for Shannon
//! entropy, per-position dynamic variance, effective bit strength, charset cardinality,
//! monobit balance, and sequential predictability.

use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EntropyReport {
    pub sample_count: usize,
    pub unique_count: usize,
    pub min_length: usize,
    pub max_length: usize,
    pub avg_length: f64,
    pub charset_size: usize,
    pub shannon_bits_per_char: f64,
    pub effective_bits: f64,
    pub monobit_ones_ratio: f64,
    pub grade: String,
    pub findings: Vec<String>,
}

/// Analyze a slice of captured token samples for entropy and predictability signals.
#[must_use]
pub fn analyze_token_samples(samples: &[String]) -> EntropyReport {
    let clean: Vec<&str> = samples
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if clean.is_empty() {
        return EntropyReport {
            sample_count: 0,
            unique_count: 0,
            min_length: 0,
            max_length: 0,
            avg_length: 0.0,
            charset_size: 0,
            shannon_bits_per_char: 0.0,
            effective_bits: 0.0,
            monobit_ones_ratio: 0.0,
            grade: "Insufficient Data".to_string(),
            findings: vec!["Provide at least 2 token samples to compute entropy.".to_string()],
        };
    }

    let unique: HashSet<&str> = clean.iter().copied().collect();
    let mut freq: BTreeMap<char, usize> = BTreeMap::new();
    let mut total_chars = 0_usize;
    let mut total_bits = 0_usize;
    let mut ones_bits = 0_usize;
    let mut min_len = usize::MAX;
    let mut max_len = 0_usize;

    for s in &clean {
        let char_len = s.chars().count();
        min_len = min_len.min(char_len);
        max_len = max_len.max(char_len);
        total_chars += char_len;
        for ch in s.chars() {
            *freq.entry(ch).or_insert(0) += 1;
        }
        for &b in s.as_bytes() {
            total_bits += 8;
            ones_bits += usize::try_from(b.count_ones()).unwrap_or(0);
        }
    }

    let avg_length = total_chars as f64 / clean.len() as f64;
    let shannon = shannon_entropy_from_counts(&freq, total_chars);
    let pooled_effective_bits = shannon * avg_length;
    let monobit_ratio = if total_bits > 0 {
        ones_bits as f64 / total_bits as f64
    } else {
        0.0
    };

    if clean.len() < 2 {
        return EntropyReport {
            sample_count: clean.len(),
            unique_count: unique.len(),
            min_length: min_len,
            max_length: max_len,
            avg_length,
            charset_size: freq.len(),
            shannon_bits_per_char: (shannon * 100.0).round() / 100.0,
            effective_bits: (pooled_effective_bits * 10.0).round() / 10.0,
            monobit_ones_ratio: (monobit_ratio * 1000.0).round() / 1000.0,
            grade: "Insufficient Data".to_string(),
            findings: vec![
                "Provide at least 2 token samples to evaluate randomness and predictability."
                    .to_string(),
            ],
        };
    }

    let positional = analyze_positional_variance(&clean, max_len);
    let effective_bits = pooled_effective_bits.min(positional.dynamic_effective_bits);

    let mut findings = Vec::new();
    if unique.len() < clean.len() {
        findings.push(format!(
            "Duplicate tokens detected ({} unique out of {} samples).",
            unique.len(),
            clean.len()
        ));
    }
    if is_sequential_numeric(&clean) {
        findings.push(
            "Tokens appear to be sequentially incrementing integers (predictable).".to_string(),
        );
    }
    if positional.static_positions > 0 && positional.dynamic_effective_bits < 64.0 {
        findings.push(format!(
            "Constant prefix/static positions detected ({}/{} positions vary; dynamic entropy ~{:.1} bits).",
            positional.varying_positions, max_len, positional.dynamic_effective_bits
        ));
    } else if clean.len() >= 8 && positional.sum_position_entropy < 64.0 {
        findings.push(format!(
            "Low per-position entropy across samples ({:.1} bits summed across positions).",
            positional.sum_position_entropy
        ));
    }
    if effective_bits < 64.0 {
        findings.push(format!(
            "Low estimated effective entropy ({effective_bits:.1} bits; recommend >= 128 bits for session/reset tokens)."
        ));
    } else if effective_bits < 112.0 {
        findings.push(format!(
            "Moderate effective entropy ({effective_bits:.1} bits; consider 128+ bits CSPRNG tokens)."
        ));
    }
    if freq.len() <= 16 && min_len < 32 {
        findings.push(format!(
            "Narrow character set ({} distinct chars) paired with short length ({min_len}).",
            freq.len()
        ));
    }

    let grade = if findings.iter().any(|f| {
        f.contains("sequentially")
            || f.contains("Duplicate")
            || f.contains("Constant prefix")
            || f.contains("Low per-position")
    }) || effective_bits < 64.0
    {
        "Weak"
    } else if effective_bits < 112.0 {
        "Moderate"
    } else {
        "Strong"
    }
    .to_string();

    if findings.is_empty() {
        findings.push(
            "Token samples exhibit high Shannon entropy and distinct randomness.".to_string(),
        );
    }

    EntropyReport {
        sample_count: clean.len(),
        unique_count: unique.len(),
        min_length: min_len,
        max_length: max_len,
        avg_length,
        charset_size: freq.len(),
        shannon_bits_per_char: (shannon * 100.0).round() / 100.0,
        effective_bits: (effective_bits * 10.0).round() / 10.0,
        monobit_ones_ratio: (monobit_ratio * 1000.0).round() / 1000.0,
        grade,
        findings,
    }
}

struct PositionalVariance {
    varying_positions: usize,
    static_positions: usize,
    dynamic_effective_bits: f64,
    sum_position_entropy: f64,
}

fn analyze_positional_variance(samples: &[&str], max_len: usize) -> PositionalVariance {
    let char_rows: Vec<Vec<char>> = samples.iter().map(|s| s.chars().collect()).collect();
    let sample_count = char_rows.len() as f64;
    let mut varying_positions = 0_usize;
    let mut static_positions = 0_usize;
    let mut varying_freq: BTreeMap<char, usize> = BTreeMap::new();
    let mut varying_total_chars = 0_usize;
    let mut sum_position_entropy = 0.0_f64;

    for pos in 0..max_len {
        let mut pos_counts: BTreeMap<Option<char>, usize> = BTreeMap::new();
        for row in &char_rows {
            *pos_counts.entry(row.get(pos).copied()).or_insert(0) += 1;
        }
        if pos_counts.len() <= 1 {
            static_positions += 1;
        } else {
            varying_positions += 1;
            for (&sym, &cnt) in &pos_counts {
                let p = cnt as f64 / sample_count;
                if p > 0.0 {
                    sum_position_entropy -= p * p.log2();
                }
                if let Some(ch) = sym {
                    *varying_freq.entry(ch).or_insert(0) += cnt;
                    varying_total_chars += cnt;
                }
            }
        }
    }

    let varying_shannon = shannon_entropy_from_counts(&varying_freq, varying_total_chars);
    let dynamic_effective_bits = varying_shannon * varying_positions as f64;

    PositionalVariance {
        varying_positions,
        static_positions,
        dynamic_effective_bits,
        sum_position_entropy,
    }
}

fn shannon_entropy_from_counts(freq: &BTreeMap<char, usize>, total_chars: usize) -> f64 {
    if total_chars == 0 {
        return 0.0;
    }
    let denom = total_chars as f64;
    let mut shannon = 0.0_f64;
    for &count in freq.values() {
        let p = count as f64 / denom;
        if p > 0.0 {
            shannon -= p * p.log2();
        }
    }
    shannon
}

fn is_sequential_numeric(samples: &[&str]) -> bool {
    let nums: Vec<i64> = samples
        .iter()
        .filter_map(|s| s.parse::<i64>().ok())
        .collect();
    if nums.len() != samples.len() || nums.len() < 2 {
        return false;
    }
    let Some(delta) = nums[1].checked_sub(nums[0]) else {
        return false;
    };
    let abs_delta = delta.unsigned_abs();
    (1..=10).contains(&abs_delta)
        && nums
            .windows(2)
            .all(|w| w[1].checked_sub(w[0]) == Some(delta))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequencer_distinguishes_weak_sequential_and_strong_tokens() {
        let weak =
            analyze_token_samples(&["1001".into(), "1002".into(), "1003".into(), "1004".into()]);
        assert_eq!(weak.grade, "Weak");
        assert!(weak.findings.iter().any(|f| f.contains("sequentially")));

        let strong = analyze_token_samples(&[
            "9f8e7d6c5b4a3210fedcba9876543210a1b2c3d4e5f60718293a4b5c6d7e8f90".into(),
            "3a1f9c0e7b2d5a846109e2f4c6b8d0a1e3f5b7c9d1e3f5a7b9c1d3e5f7a9b1c3".into(),
            "c4d2e0f8a6b492807163544231201f0e9d8c7b6a594837261504f3e2d1c0b9a8".into(),
        ]);
        assert_eq!(strong.grade, "Strong");
        assert!(strong.effective_bits >= 112.0);
    }

    #[test]
    fn handles_i64_min_without_panic_and_flags_constant_duplicates_not_sequential() {
        let extreme = analyze_token_samples(&["0".into(), i64::MIN.to_string()]);
        assert!(!extreme.findings.iter().any(|f| f.contains("sequentially")));

        let overflow_pair = analyze_token_samples(&[i64::MAX.to_string(), i64::MIN.to_string()]);
        assert!(
            !overflow_pair
                .findings
                .iter()
                .any(|f| f.contains("sequentially"))
        );

        let constant = analyze_token_samples(&["1001".into(), "1001".into(), "1001".into()]);
        assert_eq!(constant.grade, "Weak");
        assert!(constant.findings.iter().any(|f| f.contains("Duplicate")));
        assert!(!constant.findings.iter().any(|f| f.contains("sequentially")));
    }

    #[test]
    fn single_sample_never_grades_strong() {
        let single = analyze_token_samples(&[
            "9f8e7d6c5b4a3210fedcba9876543210a1b2c3d4e5f60718293a4b5c6d7e8f90".into(),
        ]);
        assert_eq!(single.sample_count, 1);
        assert_eq!(single.grade, "Insufficient Data");
        assert_ne!(single.grade, "Strong");
    }

    #[test]
    fn constant_high_entropy_prefix_with_small_counter_grades_weak() {
        let prefix = "9f8e7d6c5b4a3210fedcba9876543210a1b2c3d4e5f60718293a4b5c6d7e";
        let report = analyze_token_samples(&[
            format!("{prefix}_1"),
            format!("{prefix}_2"),
            format!("{prefix}_3"),
        ]);
        assert_eq!(report.grade, "Weak");
        assert!(report.effective_bits < 64.0);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.contains("Constant prefix"))
        );
    }
}
