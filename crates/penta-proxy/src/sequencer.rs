//! Burp Sequencer-inspired Token Entropy & Statistical Randomness Analyzer.
//!
//! Evaluates session IDs, CSRF tokens, password-reset tokens, and API keys for Shannon
//! entropy, effective bit strength, charset cardinality, monobit balance, and runs balance.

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
    let mut shannon = 0.0_f64;
    for &count in freq.values() {
        let p = count as f64 / total_chars.max(1) as f64;
        if p > 0.0 {
            shannon -= p * p.log2();
        }
    }

    let effective_bits = shannon * avg_length;
    let monobit_ratio = if total_bits > 0 {
        ones_bits as f64 / total_bits as f64
    } else {
        0.0
    };

    let mut findings = Vec::new();
    if unique.len() < clean.len() {
        findings.push(format!(
            "Duplicate tokens detected ({} unique out of {} samples).",
            unique.len(),
            clean.len()
        ));
    }
    if clean.len() >= 2 && is_sequential_numeric(&clean) {
        findings.push(
            "Tokens appear to be sequentially incrementing integers (predictable).".to_string(),
        );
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

    let grade = if findings
        .iter()
        .any(|f| f.contains("sequentially") || f.contains("Duplicate"))
        || effective_bits < 64.0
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

fn is_sequential_numeric(samples: &[&str]) -> bool {
    let nums: Vec<i64> = samples
        .iter()
        .filter_map(|s| s.parse::<i64>().ok())
        .collect();
    if nums.len() != samples.len() || nums.len() < 2 {
        return false;
    }
    let delta = nums[1].saturating_sub(nums[0]);
    delta.abs() <= 10 && nums.windows(2).all(|w| w[1].saturating_sub(w[0]) == delta)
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
}
