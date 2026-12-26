//! Token randomness analysis for session IDs, CSRF tokens, reset tokens and API keys.
//!
//! Reports Shannon entropy, per-position character statistics, per-bit statistics, the four
//! FIPS 140-2 statistical tests (monobit, poker, runs, long run) over the tokens' symbol bits,
//! an overall effective-entropy estimate, and a plain-language verdict. Also extracts tokens
//! from live responses (Set-Cookie, header, or body regex) for capture.

use std::collections::{BTreeMap, HashSet};

use domain::HeaderList;

use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

/// Samples analysed per run; extra samples are ignored and reported.
pub const MAX_SEQUENCER_SAMPLES: usize = 20_000;
/// Character positions reported in the per-position tables.
const MAX_REPORTED_POSITIONS: usize = 256;
/// FIPS 140-2's bounds are for one 20,000-bit block.
const FIPS_BLOCK_BITS: usize = 20_000;
/// Fewest tokens that must have a bit position before it is tested.
const MIN_TEST_SAMPLES: usize = 100;
/// A share of ones this many standard deviations from half is no chance result.
const CERTAIN_BIAS_Z: f64 = 6.0;
/// Two-sided z for p ≈ 0.001 when flagging a biased bit.
const BIT_BIAS_Z: f64 = 3.29;
/// Fewest observations before a bit can be called biased.
const MIN_BIT_OBSERVATIONS: usize = 20;
const MAX_TOKEN_REGEX_LEN: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FipsStatus {
    Pass,
    Fail,
    InsufficientData,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FipsTestResult {
    /// `monobit`, `poker`, `runs`, or `long_run`.
    pub test: String,
    pub status: FipsStatus,
    /// Test statistic (ones count, poker X, worst runs deviation, or longest run).
    pub statistic: f64,
    /// Accepted range, written for people.
    pub bounds: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CharPositionStat {
    pub position: usize,
    /// Samples long enough to have a character here.
    pub present: usize,
    pub distinct: usize,
    pub entropy_bits: f64,
    /// Highest entropy this position could show given the alphabet and sample count.
    pub max_bits: f64,
    pub top_char: String,
    pub top_ratio: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BitPositionStat {
    /// Bit index within the token, counting `bits_per_symbol` bits per character position.
    pub bit: usize,
    pub char_position: usize,
    pub observations: usize,
    pub ones_ratio: f64,
    /// Ratio a uniformly random token over the alphabet would show.
    pub expected_ratio: f64,
    pub entropy_bits: f64,
    pub biased: bool,
}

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
    /// Share of one bits in the symbol bit stream the FIPS tests use.
    pub monobit_ones_ratio: f64,
    pub grade: String,
    pub verdict: String,
    pub findings: Vec<String>,
    /// Alphabet the tokens were read in, e.g. `hex (16 symbols)`.
    pub alphabet: String,
    pub bits_per_symbol: usize,
    pub bit_stream_len: usize,
    pub fips: Vec<FipsTestResult>,
    /// The spectral, correlation and compression tests over the same bit stream.
    pub stream_tests: Vec<FipsTestResult>,
    pub char_positions: Vec<CharPositionStat>,
    pub bit_positions: Vec<BitPositionStat>,
}

/// How samples are prepared before they are analysed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisOptions {
    /// Read each sample as Base64 (or Base64URL) and analyse its bytes, written as hex. A sample
    /// that is not Base64 is analysed as it is.
    #[serde(default)]
    pub base64_decode: bool,
    /// Leave out samples whose length differs from the most common length by more than this.
    #[serde(default)]
    pub ignore_length_deviation: Option<usize>,
    /// Pad samples shorter than the longest with this character, so positions line up.
    #[serde(default)]
    pub pad: Option<Padding>,
}

/// Where and with what [`AnalysisOptions::pad`] fills short samples.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Padding {
    pub at_start: bool,
    pub with: char,
}

/// Analyze captured token samples for entropy and predictability signals.
#[must_use]
pub fn analyze_token_samples(samples: &[String]) -> EntropyReport {
    analyze_token_samples_with(samples, &AnalysisOptions::default())
}

/// The samples as the analysis sees them, and what preparing them changed, for the findings.
fn prepare_samples(samples: &[String], options: &AnalysisOptions) -> (Vec<String>, Vec<String>) {
    use base64::Engine as _;
    let lenient = base64::engine::GeneralPurposeConfig::new()
        .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true);
    let b64 = base64::engine::GeneralPurpose::new(&base64::alphabet::STANDARD, lenient);
    let mut notes = Vec::new();
    let mut undecoded = 0_usize;
    let mut out: Vec<String> = samples
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| {
            if !options.base64_decode {
                return s.to_string();
            }
            let standard = s.replace('-', "+").replace('_', "/");
            match b64.decode(standard) {
                Ok(bytes) if !bytes.is_empty() => hex::encode(bytes),
                _ => {
                    undecoded += 1;
                    s.to_string()
                }
            }
        })
        .collect();
    if undecoded > 0 {
        notes.push(format!(
            "{undecoded} samples were not Base64 and were analyzed as they are."
        ));
    }
    if let Some(deviation) = options.ignore_length_deviation {
        let mut lengths: BTreeMap<usize, usize> = BTreeMap::new();
        for s in &out {
            *lengths.entry(s.chars().count()).or_insert(0) += 1;
        }
        // The most common length; on a tie the longer one.
        if let Some((&usual, _)) = lengths.iter().max_by_key(|&(len, n)| (*n, *len)) {
            let before = out.len();
            out.retain(|s| s.chars().count().abs_diff(usual) <= deviation);
            let left_out = before - out.len();
            if left_out > 0 {
                notes.push(format!(
                    "{left_out} samples were left out: their length is more than {deviation} from the usual {usual}."
                ));
            }
        }
    }
    if let Some(pad) = options.pad {
        let longest = out.iter().map(|s| s.chars().count()).max().unwrap_or(0);
        let mut padded = 0_usize;
        for s in &mut out {
            let short = longest - s.chars().count();
            if short > 0 {
                padded += 1;
                let fill: String = std::iter::repeat_n(pad.with, short).collect();
                *s = if pad.at_start {
                    format!("{fill}{s}")
                } else {
                    format!("{s}{fill}")
                };
            }
        }
        if padded > 0 {
            notes.push(format!(
                "{padded} short samples were padded to {longest} characters."
            ));
        }
    }
    (out, notes)
}

/// [`analyze_token_samples`] after preparing the samples as `options` asks.
#[must_use]
pub fn analyze_token_samples_with(samples: &[String], options: &AnalysisOptions) -> EntropyReport {
    let (prepared, notes) = prepare_samples(samples, options);
    let mut clean: Vec<&str> = prepared.iter().map(String::as_str).collect();
    let dropped = clean.len().saturating_sub(MAX_SEQUENCER_SAMPLES);
    clean.truncate(MAX_SEQUENCER_SAMPLES);

    let unique: HashSet<&str> = clean.iter().copied().collect();
    let mut freq: BTreeMap<char, usize> = BTreeMap::new();
    let mut total_chars = 0_usize;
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
    }
    if clean.is_empty() {
        min_len = 0;
    }
    let avg_length = if clean.is_empty() {
        0.0
    } else {
        total_chars as f64 / clean.len() as f64
    };
    let shannon = shannon_entropy_from_counts(&freq, total_chars);
    let alphabet = Alphabet::detect(&freq);
    let rows: Vec<Vec<Option<usize>>> = clean
        .iter()
        .map(|s| s.chars().map(|c| alphabet.index(c)).collect())
        .collect();
    let stream = symbol_bit_stream(&rows, &alphabet);
    let ones = stream.iter().filter(|&&b| b == 1).count();
    let monobit_ratio = if stream.is_empty() {
        0.0
    } else {
        ones as f64 / stream.len() as f64
    };
    let char_positions = char_position_stats(&clean, max_len, alphabet.len());
    let bit_positions = bit_position_stats(&rows, max_len, &alphabet);
    let columns = bit_columns(&rows, max_len, &alphabet);
    let fips = test_bit_positions(&columns, fips_tests);
    let stream_tests = test_bit_positions(&columns, stream_tests);

    let mut report = EntropyReport {
        sample_count: clean.len(),
        unique_count: unique.len(),
        min_length: min_len,
        max_length: max_len,
        avg_length,
        charset_size: freq.len(),
        shannon_bits_per_char: round_to(shannon, 100.0),
        effective_bits: round_to(shannon * avg_length, 10.0),
        monobit_ones_ratio: round_to(monobit_ratio, 1000.0),
        grade: "Insufficient Data".to_string(),
        verdict: String::new(),
        findings: Vec::new(),
        alphabet: alphabet.describe(),
        bits_per_symbol: alphabet.stream_bits(),
        bit_stream_len: stream.len(),
        fips,
        stream_tests,
        char_positions,
        bit_positions,
    };
    report.findings.extend(notes);
    if dropped > 0 {
        report.findings.push(format!(
            "Only the first {MAX_SEQUENCER_SAMPLES} samples were analyzed ({dropped} ignored)."
        ));
    }
    if clean.len() < 2 {
        report.findings.push(
            "Provide at least 2 token samples to evaluate randomness and predictability.".into(),
        );
        report.verdict =
            "Not enough samples to judge. Collect at least 100 tokens and analyze again.".into();
        return report;
    }

    let positional = analyze_positional_variance(&clean, max_len);
    let bit_level_bits = bit_level_effective_bits(&report.bit_positions, &alphabet);
    let effective_bits = (shannon * avg_length)
        .min(positional.dynamic_effective_bits)
        .min(bit_level_bits);
    report.effective_bits = round_to(effective_bits, 10.0);

    let findings = &mut report.findings;
    let mut weak = false;
    if unique.len() < clean.len() {
        weak = true;
        findings.push(format!(
            "Duplicate tokens detected ({} unique out of {} samples).",
            unique.len(),
            clean.len()
        ));
    }
    if is_sequential_numeric(&clean) {
        weak = true;
        findings.push(
            "Tokens appear to be sequentially incrementing integers (predictable).".to_string(),
        );
    }
    if positional.static_positions > 0 && positional.dynamic_effective_bits < 64.0 {
        weak = true;
        findings.push(format!(
            "Constant prefix/static positions detected ({}/{} positions vary; dynamic entropy ~{:.1} bits).",
            positional.varying_positions, max_len, positional.dynamic_effective_bits
        ));
    } else if clean.len() >= 8 && positional.sum_position_entropy < 64.0 {
        weak = true;
        findings.push(format!(
            "Low per-position entropy across samples ({:.1} bits summed across positions).",
            positional.sum_position_entropy
        ));
    }
    let failed: Vec<&str> = report
        .fips
        .iter()
        .filter(|t| t.status == FipsStatus::Fail)
        .map(|t| t.test.as_str())
        .collect();
    if !failed.is_empty() {
        weak = true;
        findings.push(format!(
            "FIPS 140-2 statistical tests failed: {}.",
            failed.join(", ")
        ));
    }
    let failed_more: Vec<&str> = report
        .stream_tests
        .iter()
        .filter(|t| t.status == FipsStatus::Fail)
        .map(|t| t.test.as_str())
        .collect();
    if !failed_more.is_empty() {
        weak = true;
        findings.push(format!(
            "Bit stream tests failed: {}.",
            failed_more.join(", ")
        ));
    }
    let biased = report.bit_positions.iter().filter(|b| b.biased).count();
    if biased > 0 {
        findings.push(format!(
            "{biased} of {} bit positions are significantly biased away from a uniform alphabet.",
            report.bit_positions.len()
        ));
    }
    if effective_bits < 64.0 {
        weak = true;
        findings.push(format!(
            "Low estimated effective entropy ({effective_bits:.1} bits; use at least 128 bits for session or reset tokens)."
        ));
    } else if effective_bits < 112.0 {
        findings.push(format!(
            "Moderate effective entropy ({effective_bits:.1} bits; consider 128+ bits CSPRNG tokens)."
        ));
    }
    if freq.len() <= 16 && min_len < 32 {
        findings.push(format!(
            "Narrow character set ({} distinct character{}) paired with short length ({min_len}).",
            freq.len(),
            if freq.len() == 1 { "" } else { "s" }
        ));
    }

    let grade = if weak {
        "Weak"
    } else if effective_bits < 112.0 {
        "Moderate"
    } else {
        "Strong"
    };
    if findings.is_empty() {
        findings.push(
            "Token samples exhibit high Shannon entropy and distinct randomness.".to_string(),
        );
    }
    report.grade = grade.to_string();
    report.verdict = verdict(grade, effective_bits, clean.len(), &report.fips);
    report
}

fn verdict(grade: &str, effective_bits: f64, samples: usize, fips: &[FipsTestResult]) -> String {
    let mut text = match grade {
        "Weak" => format!(
            "Predictable. About {effective_bits:.0} bits of effective entropy; an attacker could guess or derive these tokens. Do not rely on them for sessions, CSRF or password resets."
        ),
        "Moderate" => format!(
            "Borderline. About {effective_bits:.0} bits of effective entropy; guessing is hard but below the 128 bits recommended for session tokens."
        ),
        _ => format!(
            "Looks random. About {effective_bits:.0} bits of effective entropy and no statistical test failed."
        ),
    };
    if fips
        .iter()
        .all(|t| t.status == FipsStatus::InsufficientData)
    {
        text.push_str(" The FIPS tests need more data: collect more or longer tokens.");
    }
    if samples < 100 {
        text.push_str(&format!(
            " Based on only {samples} samples; collect at least 100 for a reliable result."
        ));
    }
    text
}

fn round_to(value: f64, scale: f64) -> f64 {
    (value * scale).round() / scale
}

/// Alphabet a token set is drawn from. Known encodings use their full alphabet so a small
/// sample that misses some symbols is still read at the right width.
struct Alphabet {
    name: &'static str,
    symbols: Vec<char>,
}

impl Alphabet {
    fn detect(freq: &BTreeMap<char, usize>) -> Self {
        const DIGITS: &str = "0123456789";
        const HEX_LOWER: &str = "0123456789abcdef";
        const HEX_UPPER: &str = "0123456789ABCDEF";
        const LOWER_ALNUM: &str = "0123456789abcdefghijklmnopqrstuvwxyz";
        const ALNUM: &str = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
        const BASE64: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        const BASE64_URL: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        // Base64 padding carries no information; it is skipped rather than defining the alphabet.
        let used: Vec<char> = freq.keys().copied().filter(|&c| c != '=').collect();
        let within = |set: &str| used.iter().all(|&c| set.contains(c));
        let known = [
            ("decimal", DIGITS),
            ("hex", HEX_LOWER),
            ("hex", HEX_UPPER),
            ("lowercase alphanumeric", LOWER_ALNUM),
            ("alphanumeric", ALNUM),
            ("Base64", BASE64),
            ("Base64URL", BASE64_URL),
        ];
        for (name, set) in known {
            if !used.is_empty() && within(set) {
                return Self {
                    name,
                    symbols: set.chars().collect(),
                };
            }
        }
        Self {
            name: "observed characters",
            symbols: freq.keys().copied().collect(),
        }
    }

    fn len(&self) -> usize {
        self.symbols.len()
    }

    fn index(&self, c: char) -> Option<usize> {
        self.symbols.iter().position(|&s| s == c)
    }

    fn describe(&self) -> String {
        format!("{} ({} symbols)", self.name, self.symbols.len())
    }

    /// Bits per symbol in the FIPS stream: symbols at or above `2^k` are skipped (rejection
    /// sampling), which keeps a uniform source uniform for any alphabet size.
    fn stream_bits(&self) -> usize {
        floor_log2(self.len())
    }

    /// Bits needed to write any symbol index, used for the per-bit table.
    fn width_bits(&self) -> usize {
        let n = self.len();
        if n <= 1 { 0 } else { floor_log2(n - 1) + 1 }
    }
}

fn floor_log2(n: usize) -> usize {
    if n == 0 {
        0
    } else {
        (usize::BITS - 1 - n.leading_zeros()) as usize
    }
}

fn symbol_bit_stream(rows: &[Vec<Option<usize>>], alphabet: &Alphabet) -> Vec<u8> {
    let k = alphabet.stream_bits();
    let mut bits = Vec::new();
    if k == 0 {
        return bits;
    }
    for row in rows {
        for &idx in row.iter().flatten() {
            if idx >> k != 0 {
                continue;
            }
            for shift in (0..k).rev() {
                bits.push(((idx >> shift) & 1) as u8);
            }
        }
    }
    bits
}

/// Each bit of each character position as its own sequence over the samples, in token order.
fn bit_columns(rows: &[Vec<Option<usize>>], max_len: usize, alphabet: &Alphabet) -> Vec<Vec<u8>> {
    let k = alphabet.stream_bits();
    let mut columns = Vec::new();
    for pos in 0..max_len.min(MAX_REPORTED_POSITIONS) {
        // Symbols past the largest power of two are left out, so chance gives one half.
        let symbols: Vec<usize> = rows
            .iter()
            .filter_map(|row| row.get(pos).copied().flatten())
            .filter(|&idx| idx >> k == 0)
            .collect();
        for shift in (0..k).rev() {
            columns.push(
                symbols
                    .iter()
                    .map(|&idx| ((idx >> shift) & 1) as u8)
                    .collect(),
            );
        }
    }
    columns
}

/// How many of `tested` random bit positions may fail a test before that is more than chance:
/// the smallest count passed with a probability under 0.001 when each fails at 0.002.
fn chance_failures(tested: usize) -> usize {
    const RATE: f64 = 0.002;
    let n = tested as f64;
    let mut term = (1.0 - RATE).powf(n);
    let mut below = term;
    let mut allowed = 0;
    while 1.0 - below >= 0.001 && allowed < tested {
        term *= (n - allowed as f64) / (allowed as f64 + 1.0) * RATE / (1.0 - RATE);
        allowed += 1;
        below += term;
    }
    allowed
}

/// Run `tests` on every bit position across the sample, as Burp Sequencer does, and give one
/// result per test: it fails when more positions fail it than chance would, or when a
/// position's bit is all but fixed.
fn test_bit_positions(
    columns: &[Vec<u8>],
    tests: fn(&[u8]) -> Vec<FipsTestResult>,
) -> Vec<FipsTestResult> {
    let names = tests(&[]);
    let tested: Vec<(usize, &Vec<u8>)> = columns
        .iter()
        .enumerate()
        .filter(|(_, bits)| bits.len() >= MIN_TEST_SAMPLES)
        .collect();
    if tested.is_empty() {
        let most = columns.iter().map(Vec::len).max().unwrap_or(0);
        return names
            .into_iter()
            .map(|mut t| {
                t.detail = format!(
                    "Needs at least {MIN_TEST_SAMPLES} tokens (have {most}); FIPS 140-2 is stated for 20,000."
                );
                t
            })
            .collect();
    }
    let allowed = chance_failures(tested.len());
    let mut failed: Vec<Vec<usize>> = vec![Vec::new(); names.len()];
    let mut fixed = None;
    for &(position, bits) in &tested {
        let ones = bits.iter().filter(|&&b| b == 1).count() as f64;
        let n = bits.len() as f64;
        if (ones - n / 2.0).abs() > CERTAIN_BIAS_Z * n.sqrt() / 2.0 {
            fixed.get_or_insert(position);
        }
        for (result, failures) in tests(bits).iter().zip(&mut failed) {
            if result.status == FipsStatus::Fail {
                failures.push(position);
            }
        }
    }
    let samples = tested.iter().map(|(_, bits)| bits.len()).min().unwrap_or(0);
    names
        .into_iter()
        .zip(failed)
        .map(|(named, failures)| {
            let biased = fixed.filter(|_| named.test == "monobit");
            let fails = failures.len() > allowed || biased.is_some();
            let listed = failures
                .iter()
                .take(8)
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            let mut detail = format!(
                "{} of {} bit positions fail, each tested across {samples} or more tokens.",
                failures.len(),
                tested.len()
            );
            if !listed.is_empty() {
                detail.push_str(&format!(" First failing: {listed}."));
            }
            if let Some(position) = biased {
                detail.push_str(&format!(" Bit position {position} is all but fixed."));
            }
            FipsTestResult {
                test: named.test,
                status: if fails {
                    FipsStatus::Fail
                } else {
                    FipsStatus::Pass
                },
                statistic: failures.len() as f64,
                bounds: format!("at most {allowed} failing bit positions"),
                detail,
            }
        })
        .collect()
}

fn fips_tests(bits: &[u8]) -> Vec<FipsTestResult> {
    let n = bits.len();
    if n < MIN_TEST_SAMPLES {
        return ["monobit", "poker", "runs", "long_run"]
            .into_iter()
            .map(|test| FipsTestResult {
                test: test.to_string(),
                status: FipsStatus::InsufficientData,
                statistic: 0.0,
                bounds: String::new(),
                detail: String::new(),
            })
            .collect();
    }
    // Bounds are FIPS 140-2's for a 20,000-bit block; shorter streams keep the same z-score
    // by scaling centers with n and half-widths with sqrt(n).
    let r = n as f64 / FIPS_BLOCK_BITS as f64;
    let scaled = n < FIPS_BLOCK_BITS;
    let scale_note = if scaled {
        format!(" Bounds scaled to {n} bits.")
    } else {
        String::new()
    };
    let band =
        |center: f64, half: f64| (center * r - half * r.sqrt(), center * r + half * r.sqrt());
    let status = |pass: bool| {
        if pass {
            FipsStatus::Pass
        } else {
            FipsStatus::Fail
        }
    };

    let ones = bits.iter().filter(|&&b| b == 1).count() as f64;
    let (lo, hi) = band(10_000.0, 275.0);
    let monobit = FipsTestResult {
        test: "monobit".into(),
        status: status(ones > lo && ones < hi),
        statistic: ones,
        bounds: format!("{lo:.0} < ones < {hi:.0}"),
        detail: format!("{ones:.0} one bits in {n}.{scale_note}"),
    };

    let segments = n / 4;
    let mut counts = [0_usize; 16];
    for chunk in bits.as_chunks::<4>().0 {
        let v = chunk
            .iter()
            .fold(0_usize, |acc, &b| (acc << 1) | usize::from(b));
        counts[v] += 1;
    }
    let sum_sq: f64 = counts.iter().map(|&c| (c * c) as f64).sum();
    let x = 16.0 / segments as f64 * sum_sq - segments as f64;
    let poker = FipsTestResult {
        test: "poker".into(),
        status: status(x > 2.16 && x < 46.17),
        statistic: round_to(x, 100.0),
        bounds: "2.16 < X < 46.17".into(),
        detail: format!("Distribution of {segments} 4-bit patterns."),
    };

    // runs[bit][len-1] with lengths 6+ pooled; FIPS intervals as (center, half-width).
    const RUN_BANDS: [(f64, f64); 6] = [
        (2500.0, 185.0),
        (1250.0, 136.0),
        (625.0, 98.0),
        (312.0, 72.0),
        (156.0, 53.0),
        (156.0, 53.0),
    ];
    let mut runs = [[0_usize; 6]; 2];
    let mut longest = 0_usize;
    let mut run_len = 0_usize;
    for (i, &b) in bits.iter().enumerate() {
        run_len += 1;
        if bits.get(i + 1) != Some(&b) {
            runs[usize::from(b)][run_len.min(6) - 1] += 1;
            longest = longest.max(run_len);
            run_len = 0;
        }
    }
    let mut runs_pass = true;
    let mut worst = 0.0_f64;
    let mut worst_desc = String::new();
    for (bit, per_len) in runs.iter().enumerate() {
        for (len_idx, &count) in per_len.iter().enumerate() {
            let (center, half) = RUN_BANDS[len_idx];
            let (lo, hi) = band(center, half);
            let c = count as f64;
            if c < lo || c > hi {
                runs_pass = false;
            }
            let deviation = (c - center * r).abs() / (half * r.sqrt());
            if deviation > worst {
                worst = deviation;
                let len_label = if len_idx == 5 {
                    "6+".to_string()
                } else {
                    (len_idx + 1).to_string()
                };
                worst_desc = format!(
                    "Runs of {bit}s with length {len_label}: {count} (accepted {lo:.0}-{hi:.0})."
                );
            }
        }
    }
    let runs_result = FipsTestResult {
        test: "runs".into(),
        status: status(runs_pass),
        statistic: round_to(worst, 100.0),
        bounds: "every run-length count inside its FIPS interval".into(),
        detail: format!("{worst_desc}{scale_note}"),
    };
    let long_run = FipsTestResult {
        test: "long_run".into(),
        status: status(longest < 26),
        statistic: longest as f64,
        bounds: "longest run < 26".into(),
        detail: format!("Longest run of identical bits: {longest}."),
    };
    vec![monobit, poker, runs_result, long_run]
}

/// The spectral (discrete Fourier transform), lag-1 serial correlation and compression tests
/// over the symbol bit stream. Each passes at p ≥ 0.001, as the bit table does.
fn stream_tests(bits: &[u8]) -> Vec<FipsTestResult> {
    let n = bits.len();
    if n < MIN_TEST_SAMPLES {
        return ["spectral", "correlation", "compression"]
            .into_iter()
            .map(|test| FipsTestResult {
                test: test.to_string(),
                status: FipsStatus::InsufficientData,
                statistic: 0.0,
                bounds: String::new(),
                detail: String::new(),
            })
            .collect();
    }
    let status = |pass: bool| {
        if pass {
            FipsStatus::Pass
        } else {
            FipsStatus::Fail
        }
    };

    // NIST SP 800-22 2.6: peaks of the transform of ±1 values under the 95% threshold.
    let m = 1_usize << floor_log2(n);
    let (under, half) = spectral_peaks_under(&bits[..m]);
    let expected = 0.95 * half as f64;
    let d = (under as f64 - expected) / (m as f64 * 0.95 * 0.05 / 4.0).sqrt();
    let p_spectral = erfc(d.abs() / std::f64::consts::SQRT_2);
    let spectral = FipsTestResult {
        test: "spectral".into(),
        status: status(p_spectral >= 0.001),
        statistic: round_to(p_spectral, 10_000.0),
        bounds: "p-value ≥ 0.001".into(),
        detail: format!(
            "{under} of {half} frequency peaks under the threshold (expected {expected:.0}); {m} bits."
        ),
    };

    // Lag-1 serial correlation; under independence it is about normal with sd 1/sqrt(n).
    let ones = bits.iter().filter(|&&b| b == 1).count() as f64;
    let pairs = bits
        .iter()
        .zip(bits.iter().cycle().skip(1))
        .filter(|&(&a, &b)| a == 1 && b == 1)
        .count() as f64;
    let nf = n as f64;
    let den = nf * ones - ones * ones;
    let r = if den == 0.0 {
        1.0
    } else {
        (nf * pairs - ones * ones) / den
    };
    let limit = BIT_BIAS_Z / nf.sqrt();
    let correlation = FipsTestResult {
        test: "correlation".into(),
        status: status(r.abs() < limit),
        statistic: round_to(r, 10_000.0),
        bounds: format!("|r| < {limit:.4}"),
        detail: "Correlation of each bit with the next; near 0 means no linear dependence.".into(),
    };

    // Random bits do not compress: deflate the packed stream.
    let packed: Vec<u8> = bits
        .chunks(8)
        .map(|c| c.iter().fold(0_u8, |acc, &b| (acc << 1) | b))
        .collect();
    let compressed = {
        use std::io::Write as _;
        let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
        enc.write_all(&packed)
            .and_then(|()| enc.finish())
            .map_or(packed.len(), |v| v.len())
    };
    let ratio = compressed as f64 / packed.len().max(1) as f64;
    let compression = FipsTestResult {
        test: "compression".into(),
        status: status(ratio >= 0.95),
        statistic: round_to(ratio, 1000.0),
        bounds: "compressed / original ≥ 0.95".into(),
        detail: format!(
            "{} bytes of token bits deflate to {compressed} bytes.",
            packed.len()
        ),
    };
    vec![spectral, correlation, compression]
}

/// How many of the first `bits.len() / 2` peaks of the transform of `bits` (as ±1, length a
/// power of two) are under `sqrt(ln(1/0.05) n)`, and how many peaks were looked at.
fn spectral_peaks_under(bits: &[u8]) -> (usize, usize) {
    let n = bits.len();
    let mut re: Vec<f64> = bits
        .iter()
        .map(|&b| if b == 1 { 1.0 } else { -1.0 })
        .collect();
    let mut im = vec![0.0_f64; n];
    let mut j = 0;
    for i in 1..n {
        let mut bit = n >> 1;
        while j & bit != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if i < j {
            re.swap(i, j);
        }
    }
    let mut len = 2;
    while len <= n {
        let angle = -2.0 * std::f64::consts::PI / len as f64;
        let (wr, wi) = (angle.cos(), angle.sin());
        for start in (0..n).step_by(len) {
            let (mut cr, mut ci) = (1.0, 0.0);
            for k in 0..len / 2 {
                let (u, v) = (start + k, start + k + len / 2);
                let xr = re[v] * cr - im[v] * ci;
                let xi = re[v] * ci + im[v] * cr;
                re[v] = re[u] - xr;
                im[v] = im[u] - xi;
                re[u] += xr;
                im[u] += xi;
                let next = cr * wr - ci * wi;
                ci = cr * wi + ci * wr;
                cr = next;
            }
        }
        len <<= 1;
    }
    let threshold = ((1.0_f64 / 0.05).ln() * n as f64).sqrt();
    let half = n / 2;
    let under = (0..half)
        .filter(|&k| re[k].hypot(im[k]) < threshold)
        .count();
    (under, half)
}

/// Complementary error function (Numerical Recipes `erfcc`, relative error < 1.2e-7).
fn erfc(x: f64) -> f64 {
    let z = x.abs();
    let t = 1.0 / (1.0 + 0.5 * z);
    let poly = -z * z - 1.265_512_23
        + t * (1.000_023_68
            + t * (0.374_091_96
                + t * (0.096_784_18
                    + t * (-0.186_288_06
                        + t * (0.278_868_07
                            + t * (-1.135_203_98
                                + t * (1.488_515_87 + t * (-0.822_152_23 + t * 0.170_872_77))))))));
    let r = t * poly.exp();
    if x >= 0.0 { r } else { 2.0 - r }
}

fn char_position_stats(
    samples: &[&str],
    max_len: usize,
    alphabet_len: usize,
) -> Vec<CharPositionStat> {
    let rows: Vec<Vec<char>> = samples.iter().map(|s| s.chars().collect()).collect();
    (0..max_len.min(MAX_REPORTED_POSITIONS))
        .map(|pos| {
            let mut counts: BTreeMap<char, usize> = BTreeMap::new();
            for row in &rows {
                if let Some(&c) = row.get(pos) {
                    *counts.entry(c).or_insert(0) += 1;
                }
            }
            let present: usize = counts.values().sum();
            let (top_char, top_count) = counts
                .iter()
                .max_by_key(|&(_, &c)| c)
                .map_or((String::new(), 0), |(ch, &c)| (ch.to_string(), c));
            let reachable = alphabet_len.max(counts.len()).min(present).max(1);
            CharPositionStat {
                position: pos,
                present,
                distinct: counts.len(),
                entropy_bits: round_to(shannon_entropy_from_counts(&counts, present), 1000.0),
                max_bits: round_to((reachable as f64).log2(), 1000.0),
                top_char,
                top_ratio: if present == 0 {
                    0.0
                } else {
                    round_to(top_count as f64 / present as f64, 1000.0)
                },
            }
        })
        .collect()
}

fn bit_position_stats(
    rows: &[Vec<Option<usize>>],
    max_len: usize,
    alphabet: &Alphabet,
) -> Vec<BitPositionStat> {
    let width = alphabet.width_bits();
    let n = alphabet.len();
    let mut out = Vec::new();
    for pos in 0..max_len.min(MAX_REPORTED_POSITIONS) {
        for j in 0..width {
            let shift = width - 1 - j;
            let expected = (0..n).filter(|v| (v >> shift) & 1 == 1).count() as f64 / n as f64;
            if expected <= 0.0 || expected >= 1.0 {
                continue;
            }
            let mut observations = 0_usize;
            let mut ones = 0_usize;
            for row in rows {
                if let Some(Some(idx)) = row.get(pos) {
                    observations += 1;
                    ones += (idx >> shift) & 1;
                }
            }
            if observations == 0 {
                continue;
            }
            let ratio = ones as f64 / observations as f64;
            let sigma = (expected * (1.0 - expected) / observations as f64).sqrt();
            out.push(BitPositionStat {
                bit: pos * width + j,
                char_position: pos,
                observations,
                ones_ratio: round_to(ratio, 1000.0),
                expected_ratio: round_to(expected, 1000.0),
                entropy_bits: round_to(binary_entropy(ratio), 1000.0),
                biased: observations >= MIN_BIT_OBSERVATIONS
                    && (ratio - expected).abs() > BIT_BIAS_Z * sigma,
            });
        }
    }
    out
}

/// Sum of per-bit entropy, capped per character position at the alphabet's symbol entropy so
/// correlated bits of non-power-of-two alphabets are not double counted.
fn bit_level_effective_bits(bits: &[BitPositionStat], alphabet: &Alphabet) -> f64 {
    let cap = (alphabet.len().max(1) as f64).log2();
    let mut per_position: BTreeMap<usize, f64> = BTreeMap::new();
    for b in bits {
        *per_position.entry(b.char_position).or_insert(0.0) += b.entropy_bits;
    }
    per_position.values().map(|&v| v.min(cap)).sum()
}

fn binary_entropy(p: f64) -> f64 {
    if p <= 0.0 || p >= 1.0 {
        0.0
    } else {
        -(p * p.log2() + (1.0 - p) * (1.0 - p).log2())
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
    PositionalVariance {
        varying_positions,
        static_positions,
        dynamic_effective_bits: varying_shannon * varying_positions as f64,
        sum_position_entropy,
    }
}

fn shannon_entropy_from_counts<K>(freq: &BTreeMap<K, usize>, total: usize) -> f64 {
    if total == 0 {
        return 0.0;
    }
    let denom = total as f64;
    // One symbol only sums to -0.0 (`-1.0 * 0.0`); adding 0.0 makes it the 0.0 a reader expects.
    freq.values()
        .map(|&count| count as f64 / denom)
        .filter(|&p| p > 0.0)
        .map(|p| -p * p.log2())
        .sum::<f64>()
        + 0.0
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

/// Where a live-capture response carries the token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TokenLocation {
    /// Value of the named cookie in a `Set-Cookie` response header.
    Cookie { name: String },
    /// First value of the named response header.
    Header { name: String },
    /// First capture group of a regex matched against the response body.
    BodyRegex { pattern: String },
}

/// Compiled [`TokenLocation`].
#[derive(Debug, Clone)]
pub struct CompiledTokenLocation {
    location: TokenLocation,
    regex: Option<Regex>,
}

impl CompiledTokenLocation {
    /// Validate the location; body regexes must compile and have a capture group.
    pub fn new(location: TokenLocation) -> Result<Self, String> {
        let regex = match &location {
            TokenLocation::Cookie { name } | TokenLocation::Header { name } => {
                if name.trim().is_empty() {
                    return Err("Enter the cookie or header name that carries the token.".into());
                }
                None
            }
            TokenLocation::BodyRegex { pattern } => {
                if pattern.len() > MAX_TOKEN_REGEX_LEN {
                    return Err(format!(
                        "Token regex is longer than {MAX_TOKEN_REGEX_LEN} characters."
                    ));
                }
                let re = RegexBuilder::new(pattern)
                    .size_limit(1 << 20)
                    .build()
                    .map_err(|e| format!("Token regex is invalid: {e}"))?;
                if re.captures_len() < 2 {
                    return Err("Token regex needs a capture group around the token, e.g. csrf=\"([^\"]+)\".".into());
                }
                Some(re)
            }
        };
        Ok(Self { location, regex })
    }

    /// Pull the token from one response.
    #[must_use]
    pub fn extract(&self, headers: &HeaderList, body: &str) -> Option<String> {
        let token = match (&self.location, &self.regex) {
            (TokenLocation::Cookie { name }, _) => headers.get_all("set-cookie").find_map(|line| {
                let pair = line.split(';').next()?;
                let (k, v) = pair.split_once('=')?;
                (k.trim() == name.trim()).then(|| v.trim().trim_matches('"').to_string())
            }),
            (TokenLocation::Header { name }, _) => {
                headers.get(name.trim()).map(|v| v.trim().to_string())
            }
            (TokenLocation::BodyRegex { .. }, Some(re)) => {
                re.captures(body)?.get(1).map(|m| m.as_str().to_string())
            }
            (TokenLocation::BodyRegex { .. }, None) => None,
        }?;
        (!token.is_empty()).then_some(token)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic xorshift64* so tests do not depend on an RNG crate.
    struct TestRng(u64);
    impl TestRng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        fn hex_token(&mut self, len: usize) -> String {
            (0..len)
                .map(|_| char::from(b"0123456789abcdef"[(self.next() >> 60) as usize]))
                .collect()
        }
    }

    fn status(report: &EntropyReport, test: &str) -> Option<FipsStatus> {
        report
            .fips
            .iter()
            .find(|t| t.test == test)
            .map(|t| t.status)
    }

    #[test]
    fn fips_tests_pass_random_tokens() {
        let mut rng = TestRng(0x9E37_79B9_7F4A_7C15);
        let samples: Vec<String> = (0..200).map(|_| rng.hex_token(32)).collect();
        let report = analyze_token_samples(&samples);
        assert_eq!(report.bit_stream_len, 200 * 32 * 4);
        assert_eq!(report.alphabet, "hex (16 symbols)");
        for test in ["monobit", "poker", "runs", "long_run"] {
            assert_eq!(
                status(&report, test),
                Some(FipsStatus::Pass),
                "{test}: {report:?}"
            );
        }
        assert_eq!(report.grade, "Strong", "{report:?}");
        assert!(report.effective_bits >= 112.0);
        // At p = 0.001 per bit, a couple of chance flags across 128 bits are expected.
        assert!(report.bit_positions.iter().filter(|b| b.biased).count() <= 2);
        assert_eq!(report.char_positions.len(), 32);
    }

    #[test]
    fn a_weak_bit_position_past_the_first_twenty_thousand_bits_is_found() {
        let mut rng = TestRng(7);
        // 1,000 tokens of 32 hex characters are 128,000 bits. The last character is random in
        // the first 200 tokens, which fill the first block, and fixed after them.
        let samples: Vec<String> = (0..1_000)
            .map(|i| {
                let token = rng.hex_token(32);
                if i < 200 {
                    token
                } else {
                    format!("{}a", &token[..31])
                }
            })
            .collect();
        let report = analyze_token_samples(&samples);
        assert_eq!(
            status(&report, "monobit"),
            Some(FipsStatus::Fail),
            "{report:?}"
        );
        assert_eq!(report.grade, "Weak");
    }

    #[test]
    fn fips_tests_flag_constant_and_biased_tokens() {
        let constant: Vec<String> = (0..200).map(|_| "a".repeat(32)).collect();
        let report = analyze_token_samples(&constant);
        assert_eq!(status(&report, "poker"), Some(FipsStatus::Fail));
        assert_eq!(status(&report, "runs"), Some(FipsStatus::Fail));
        assert_eq!(report.grade, "Weak");

        // Half of all characters are '0': far too many zero bits.
        let mut rng = TestRng(42);
        let biased: Vec<String> = (0..200)
            .map(|_| {
                rng.hex_token(32)
                    .chars()
                    .map(|c| if rng.next() & 1 == 0 { '0' } else { c })
                    .collect()
            })
            .collect();
        let report = analyze_token_samples(&biased);
        assert_eq!(status(&report, "monobit"), Some(FipsStatus::Fail));
        assert_eq!(report.grade, "Weak");
        assert!(report.bit_positions.iter().any(|b| b.biased));
        assert!(report.verdict.starts_with("Predictable"));
    }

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
        assert_eq!(strong.grade, "Strong", "{strong:?}");
        assert!(strong.effective_bits >= 112.0);
        assert!(
            strong
                .fips
                .iter()
                .all(|t| t.status == FipsStatus::InsufficientData)
        );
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
        assert!(analyze_token_samples(&[]).verdict.starts_with("Not enough"));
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

    #[test]
    fn extracts_tokens_from_cookie_header_and_body() -> Result<(), String> {
        let headers: HeaderList = [
            ("set-cookie", "theme=dark; Path=/"),
            ("set-cookie", "SESSIONID=abc123; HttpOnly"),
            ("X-Request-Token", "tok-9"),
        ]
        .into_iter()
        .collect();
        let body = r#"<input name="csrf" value="zz81">"#;
        let cookie = CompiledTokenLocation::new(TokenLocation::Cookie {
            name: "SESSIONID".into(),
        })?;
        assert_eq!(cookie.extract(&headers, body).as_deref(), Some("abc123"));
        let header = CompiledTokenLocation::new(TokenLocation::Header {
            name: "x-request-token".into(),
        })?;
        assert_eq!(header.extract(&headers, body).as_deref(), Some("tok-9"));
        let regex = CompiledTokenLocation::new(TokenLocation::BodyRegex {
            pattern: r#"name="csrf" value="([^"]+)""#.into(),
        })?;
        assert_eq!(regex.extract(&headers, body).as_deref(), Some("zz81"));
        assert!(
            CompiledTokenLocation::new(TokenLocation::BodyRegex {
                pattern: "no-group".into()
            })
            .is_err()
        );
        Ok(())
    }

    fn stream_status(report: &EntropyReport, test: &str) -> Option<FipsStatus> {
        report
            .stream_tests
            .iter()
            .find(|t| t.test == test)
            .map(|t| t.status)
    }

    #[test]
    fn spectral_correlation_and_compression_pass_random_tokens() {
        let mut rng = TestRng(0x0123_4567_89AB_CDEF);
        let samples: Vec<String> = (0..200).map(|_| rng.hex_token(32)).collect();
        let report = analyze_token_samples(&samples);
        for test in ["spectral", "correlation", "compression"] {
            assert_eq!(
                stream_status(&report, test),
                Some(FipsStatus::Pass),
                "{test}: {:?}",
                report.stream_tests
            );
        }
    }

    #[test]
    fn stream_tests_flag_periodic_and_sticky_bits() {
        let mut rng = TestRng(0xDEAD_BEEF_CAFE_F00D);
        // One random byte repeated: a strong period of 8 bits, and very compressible.
        let byte: Vec<u8> = (0..8).map(|_| (rng.next() >> 63) as u8).collect();
        let periodic: Vec<u8> = byte.iter().copied().cycle().take(FIPS_BLOCK_BITS).collect();
        let tests = stream_tests(&periodic);
        assert_eq!(tests[0].status, FipsStatus::Fail, "{tests:?}");
        assert_eq!(tests[2].status, FipsStatus::Fail, "{tests:?}");
        // Each bit repeats the one before three times in four: strongly correlated.
        let mut bit = 0_u8;
        let sticky: Vec<u8> = (0..FIPS_BLOCK_BITS)
            .map(|_| {
                if rng.next() >> 62 == 0 {
                    bit ^= 1;
                }
                bit
            })
            .collect();
        let tests = stream_tests(&sticky);
        assert_eq!(tests[1].test, "correlation");
        assert_eq!(tests[1].status, FipsStatus::Fail, "{tests:?}");
        assert!(tests[1].statistic > 0.3);
        // A biased token set fails them through the report too and is graded weak.
        let biased: Vec<String> = (0..200)
            .map(|i| format!("{:08x}{}", i, "0".repeat(24)))
            .collect();
        let report = analyze_token_samples(&biased);
        assert_eq!(
            stream_status(&report, "compression"),
            Some(FipsStatus::Fail)
        );
        assert_eq!(report.grade, "Weak");
        assert!(
            stream_tests(&[1, 0, 1])
                .iter()
                .all(|t| t.status == FipsStatus::InsufficientData)
        );
    }

    #[test]
    fn options_decode_base64_drop_odd_lengths_and_pad_short_tokens() {
        use base64::Engine as _;
        let mut rng = TestRng(0x5555_AAAA_1234_9876);
        let raw: Vec<Vec<u8>> = (0..150)
            .map(|_| (0..16).map(|_| (rng.next() >> 56) as u8).collect())
            .collect();
        let encoded: Vec<String> = raw
            .iter()
            .map(|b| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b))
            .collect();
        let decoded = analyze_token_samples_with(
            &encoded,
            &AnalysisOptions {
                base64_decode: true,
                ..AnalysisOptions::default()
            },
        );
        assert_eq!(decoded.alphabet, "hex (16 symbols)");
        assert_eq!(decoded.max_length, 32);
        assert_eq!(decoded.grade, "Strong", "{:?}", decoded.findings);

        let mut mixed: Vec<String> = (0..20).map(|_| rng.hex_token(32)).collect();
        mixed.push("abc".into());
        mixed.push(rng.hex_token(30));
        let trimmed = analyze_token_samples_with(
            &mixed,
            &AnalysisOptions {
                ignore_length_deviation: Some(2),
                ..AnalysisOptions::default()
            },
        );
        assert_eq!(trimmed.sample_count, 21);
        assert_eq!(trimmed.min_length, 30);
        assert!(
            trimmed
                .findings
                .iter()
                .any(|f| f.contains("1 samples were left out"))
        );

        let padded = analyze_token_samples_with(
            &["ab".to_string(), "ab".to_string(), "abcd".to_string()],
            &AnalysisOptions {
                pad: Some(Padding {
                    at_start: true,
                    with: '0',
                }),
                ..AnalysisOptions::default()
            },
        );
        assert_eq!(padded.min_length, 4);
        assert_eq!(padded.char_positions[0].top_char, "0");
    }
}
