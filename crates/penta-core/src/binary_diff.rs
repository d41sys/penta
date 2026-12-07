//! Static binary diffing and cross-sample corpus pivoting engine.
//!
//! Inspired by `stvemillertime/staticbench`'s **Diff / Pivots / Common** workflow, this module
//! compares [`StaticTriageReport`] outputs deterministically, indexes binary indicator sets into a
//! bounded in-memory [`CorpusPivotIndex`], computes exact cross-sample indicator intersections
//! with goodware chaff filtering, and generates family-level YARA-X rules by delegating to
//! [`crate::static_re::generate_yara_x_rule`].

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::static_re::{
    BinaryFormat, BinaryMitigations, ChaffCorpus, Endianness, SectionSummary, StaticReError,
    StaticTriageReport, YaraCartItem, generate_yara_x_rule,
};

/// Maximum number of samples held by a single [`CorpusPivotIndex`].
pub const MAX_CORPUS_SAMPLES: usize = 4_096;
/// Maximum number of distinct indicators retained per indexed sample.
pub const MAX_INDICATORS_PER_SAMPLE: usize = 4_096;
/// Maximum number of string or import entries emitted in each diff bucket.
pub const MAX_DIFF_ITEMS: usize = 4_096;
/// Maximum number of section diff rows emitted in a single [`BinaryDiffReport`].
pub const MAX_DIFF_SECTIONS: usize = 512;
/// Maximum number of rare common indicators embedded into a generated family YARA-X rule.
pub const MAX_FAMILY_YARA_INDICATORS: usize = 16;

const ENTROPY_EPSILON: f64 = 1e-6;

/// Change classification for a section or structural item across two binaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffStatus {
    Added,
    Removed,
    Modified,
    Unchanged,
}

impl DiffStatus {
    /// Stable lowercase identifier for serialization, tables, and logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Modified => "modified",
            Self::Unchanged => "unchanged",
        }
    }
}

impl fmt::Display for DiffStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Per-section comparison between a left (baseline) and right (target) binary.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SectionDiff {
    pub name: String,
    pub left_size: Option<u64>,
    pub right_size: Option<u64>,
    pub left_entropy: Option<f64>,
    pub right_entropy: Option<f64>,
    pub entropy_delta: f64,
    pub status: DiffStatus,
}

/// Difference in an exploit-mitigation flag between two binaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MitigationDelta {
    pub mitigation: String,
    pub left: Option<bool>,
    pub right: Option<bool>,
}

/// Deterministic structural and indicator diff between two [`StaticTriageReport`]s.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BinaryDiffReport {
    pub left_sha256: String,
    pub right_sha256: String,
    pub format_changed: bool,
    pub size_delta: i64,
    pub entropy_delta: f64,
    pub section_diffs: Vec<SectionDiff>,
    pub added_strings: Vec<String>,
    pub removed_strings: Vec<String>,
    pub common_strings: Vec<String>,
    pub added_imports: Vec<String>,
    pub removed_imports: Vec<String>,
    pub common_imports: Vec<String>,
    pub mitigation_deltas: Vec<MitigationDelta>,
    pub jaccard_similarity: f64,
}

/// Compute a deterministic, bounded structural and indicator diff between two triage reports.
#[must_use]
pub fn diff_binary_reports(
    left: &StaticTriageReport,
    right: &StaticTriageReport,
) -> BinaryDiffReport {
    let format_changed = left.format != right.format;
    let size_delta = saturated_u64_diff(left.size_bytes, right.size_bytes);
    let entropy_delta = finite_delta(left.overall_entropy, right.overall_entropy);

    let section_diffs = diff_sections(&left.sections, &right.sections);

    let left_strings: BTreeSet<&str> = left
        .strings
        .iter()
        .map(|s| s.value.as_str())
        .filter(|s| !s.is_empty())
        .collect();
    let right_strings: BTreeSet<&str> = right
        .strings
        .iter()
        .map(|s| s.value.as_str())
        .filter(|s| !s.is_empty())
        .collect();

    let added_strings: Vec<String> = right_strings
        .difference(&left_strings)
        .take(MAX_DIFF_ITEMS)
        .map(|s| (*s).to_string())
        .collect();
    let removed_strings: Vec<String> = left_strings
        .difference(&right_strings)
        .take(MAX_DIFF_ITEMS)
        .map(|s| (*s).to_string())
        .collect();
    let common_strings: Vec<String> = left_strings
        .intersection(&right_strings)
        .take(MAX_DIFF_ITEMS)
        .map(|s| (*s).to_string())
        .collect();

    let left_imports: BTreeSet<&str> = left
        .imports
        .iter()
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .collect();
    let right_imports: BTreeSet<&str> = right
        .imports
        .iter()
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .collect();

    let added_imports: Vec<String> = right_imports
        .difference(&left_imports)
        .take(MAX_DIFF_ITEMS)
        .map(|s| (*s).to_string())
        .collect();
    let removed_imports: Vec<String> = left_imports
        .difference(&right_imports)
        .take(MAX_DIFF_ITEMS)
        .map(|s| (*s).to_string())
        .collect();
    let common_imports: Vec<String> = left_imports
        .intersection(&right_imports)
        .take(MAX_DIFF_ITEMS)
        .map(|s| (*s).to_string())
        .collect();

    let mitigation_deltas = diff_mitigations(&left.mitigations, &right.mitigations);

    let jaccard_similarity = compute_report_jaccard(
        &left_strings,
        &right_strings,
        &left_imports,
        &right_imports,
        &left.sections,
        &right.sections,
        left.sha256 == right.sha256,
    );

    BinaryDiffReport {
        left_sha256: left.sha256.clone(),
        right_sha256: right.sha256.clone(),
        format_changed,
        size_delta,
        entropy_delta,
        section_diffs,
        added_strings,
        removed_strings,
        common_strings,
        added_imports,
        removed_imports,
        common_imports,
        mitigation_deltas,
        jaccard_similarity,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct IndexedSample {
    format: BinaryFormat,
    blake3: String,
    indicators: BTreeSet<String>,
}

/// Bounded in-memory binary corpus index supporting indicator pivoting, exact multi-sample
/// intersection, chaff filtering, and family YARA-X rule generation.
#[derive(Debug, Clone, Default)]
pub struct CorpusPivotIndex {
    samples: BTreeMap<String, IndexedSample>,
    inverted: BTreeMap<String, BTreeSet<String>>,
    chaff: Option<ChaffCorpus>,
}

impl CorpusPivotIndex {
    /// Create an empty corpus pivot index without a goodware chaff corpus.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Create an empty corpus pivot index backed by a [`ChaffCorpus`] for goodware dimming.
    #[must_use]
    pub fn with_chaff_corpus(chaff: ChaffCorpus) -> Self {
        Self {
            samples: BTreeMap::new(),
            inverted: BTreeMap::new(),
            chaff: Some(chaff),
        }
    }

    /// Attach or replace the optional [`ChaffCorpus`] used to filter goodware chaff.
    pub fn set_chaff_corpus(&mut self, chaff: Option<ChaffCorpus>) {
        self.chaff = chaff;
    }

    /// Borrow the configured [`ChaffCorpus`], if any.
    #[must_use]
    pub fn chaff_corpus(&self) -> Option<&ChaffCorpus> {
        self.chaff.as_ref()
    }

    /// Number of indexed binary samples.
    #[must_use]
    pub fn len(&self) -> usize {
        self.samples.len()
    }

    /// Returns `true` when no samples have been indexed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    /// Returns `true` if `sha256` is already indexed.
    #[must_use]
    pub fn contains(&self, sha256: &str) -> bool {
        self.samples.contains_key(sha256)
    }

    /// Return the indexed indicator set for a sample, if present.
    #[must_use]
    pub fn sample_indicators(&self, sha256: &str) -> Option<&BTreeSet<String>> {
        self.samples.get(sha256).map(|entry| &entry.indicators)
    }

    /// Index a [`StaticTriageReport`]'s non-chaff strings, imports, and section names.
    ///
    /// Re-inserting an existing `sha256` replaces its previous indicator set atomically without
    /// consuming an additional slot against [`MAX_CORPUS_SAMPLES`].
    pub fn insert_report(&mut self, report: &StaticTriageReport) -> Result<(), String> {
        if report.sha256.trim().is_empty() {
            return Err("cannot index triage report with an empty sha256".to_string());
        }

        let already_present = self.samples.contains_key(&report.sha256);
        if !already_present && self.samples.len() >= MAX_CORPUS_SAMPLES {
            return Err(format!(
                "corpus pivot index capacity exceeded: maximum {MAX_CORPUS_SAMPLES} samples"
            ));
        }

        if let Some(previous) = self.samples.remove(&report.sha256) {
            for indicator in previous.indicators {
                if let Some(postings) = self.inverted.get_mut(&indicator) {
                    postings.remove(&report.sha256);
                    if postings.is_empty() {
                        self.inverted.remove(&indicator);
                    }
                }
            }
        }

        let mut indicators = BTreeSet::new();
        for s in &report.strings {
            if indicators.len() >= MAX_INDICATORS_PER_SAMPLE {
                break;
            }
            if !s.is_chaff && !s.value.is_empty() && !self.is_chaff(&s.value) {
                indicators.insert(s.value.clone());
            }
        }
        for imp in &report.imports {
            if indicators.len() >= MAX_INDICATORS_PER_SAMPLE {
                break;
            }
            if !imp.is_empty() && !self.is_chaff(imp) {
                indicators.insert(imp.clone());
            }
        }
        for sec in &report.sections {
            if indicators.len() >= MAX_INDICATORS_PER_SAMPLE {
                break;
            }
            if !sec.name.is_empty() && !self.is_chaff(&sec.name) {
                indicators.insert(sec.name.clone());
            }
        }

        for indicator in &indicators {
            self.inverted
                .entry(indicator.clone())
                .or_default()
                .insert(report.sha256.clone());
        }

        self.samples.insert(
            report.sha256.clone(),
            IndexedSample {
                format: report.format,
                blake3: report.blake3.clone(),
                indicators,
            },
        );
        Ok(())
    }

    /// Return the deterministically sorted list of indexed sample SHA-256 digests containing
    /// `indicator`.
    #[must_use]
    pub fn pivot_by_indicator(&self, indicator: &str) -> Vec<String> {
        self.inverted
            .get(indicator)
            .map(|set| set.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Compute the exact sorted intersection of indicators shared across all requested `sha256s`,
    /// filtering out any indicator classified as goodware chaff by the attached [`ChaffCorpus`].
    #[must_use]
    pub fn common_indicators(&self, sha256s: &[&str]) -> Vec<String> {
        if sha256s.is_empty() {
            return Vec::new();
        }

        let mut sets = Vec::with_capacity(sha256s.len());
        for &sha in sha256s {
            let Some(sample) = self.samples.get(sha) else {
                return Vec::new();
            };
            sets.push(&sample.indicators);
        }

        // Start from the smallest set for minimal intersection work.
        let mut smallest_idx = 0usize;
        for (idx, set) in sets.iter().enumerate().skip(1) {
            if set.len() < sets[smallest_idx].len() {
                smallest_idx = idx;
            }
        }

        let base = sets[smallest_idx];
        let mut result = Vec::new();
        for candidate in base {
            if self.is_chaff(candidate) {
                continue;
            }
            let present_in_all = sets
                .iter()
                .enumerate()
                .all(|(idx, set)| idx == smallest_idx || set.contains(candidate));
            if present_in_all {
                result.push(candidate.clone());
            }
        }
        result
    }

    /// Generate a family-level YARA-X rule from up to [`MAX_FAMILY_YARA_INDICATORS`] rare
    /// common indicators shared by `sha256s`, delegating rule validation and rendering to
    /// [`generate_yara_x_rule`].
    pub fn generate_family_yara_x_rule(
        &self,
        rule_name: &str,
        sha256s: &[&str],
    ) -> Result<String, StaticReError> {
        let mut common = self.common_indicators(sha256s);

        // Rank indicators by rarity: fewest samples in the full corpus first, then lowest goodware
        // prevalence, then longer/more specific tokens, then deterministic lexicographic order.
        common.sort_by(|a, b| {
            let key_a = self.rarity_sort_key(a);
            let key_b = self.rarity_sort_key(b);
            key_a.cmp(&key_b).then_with(|| a.cmp(b))
        });
        common.truncate(MAX_FAMILY_YARA_INDICATORS);

        let items: Vec<YaraCartItem> = common
            .into_iter()
            .map(|value| YaraCartItem::TextString {
                value,
                ascii: true,
                wide: false,
                nocase: false,
            })
            .collect();

        let representative = self.representative_report_stub(sha256s);
        generate_yara_x_rule(rule_name, &representative, &items)
    }

    fn is_chaff(&self, token: &str) -> bool {
        self.chaff.as_ref().is_some_and(|c| c.is_chaff(token))
    }

    fn rarity_sort_key(&self, indicator: &str) -> (usize, u32, Reverse<u32>, Reverse<usize>) {
        let doc_freq = self
            .inverted
            .get(indicator)
            .map_or(usize::MAX, BTreeSet::len);
        let (goodware, malware) = self
            .chaff
            .as_ref()
            .map(|c| {
                let p = c.lookup(indicator);
                (p.goodware, p.malware)
            })
            .unwrap_or((0, 0));
        (
            doc_freq,
            goodware,
            Reverse(malware),
            Reverse(indicator.len()),
        )
    }

    fn representative_report_stub(&self, sha256s: &[&str]) -> StaticTriageReport {
        let first_indexed = sha256s
            .iter()
            .find_map(|sha| self.samples.get(*sha).map(|entry| (*sha, entry)));
        let (format, sha256, blake3) = match first_indexed {
            Some((sha, entry)) => (entry.format, sha.to_string(), entry.blake3.clone()),
            None => (BinaryFormat::Unknown, String::new(), String::new()),
        };

        StaticTriageReport {
            format,
            architecture: "unknown".to_string(),
            bits: None,
            endianness: Endianness::Unknown,
            size_bytes: 0,
            sha256,
            blake3,
            overall_entropy: 0.0,
            mitigations: BinaryMitigations::default(),
            sections: Vec::new(),
            overlay_size: 0,
            imports: Vec::new(),
            exports: Vec::new(),
            fat_arches: Vec::new(),
            wasm: None,
            dex: None,
            anomalies: Vec::new(),
            strings: Vec::new(),
            xor_hits: Vec::new(),
            evidence: Vec::new(),
            has_llm_injection: false,
        }
    }
}

fn saturated_u64_diff(left: u64, right: u64) -> i64 {
    let diff = i128::from(right) - i128::from(left);
    diff.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

fn finite_delta(left: f64, right: f64) -> f64 {
    if left.is_finite() && right.is_finite() {
        right - left
    } else {
        0.0
    }
}

fn index_sections(sections: &[SectionSummary]) -> BTreeMap<String, &SectionSummary> {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut indexed = BTreeMap::new();
    for sec in sections {
        let entry = counts.entry(sec.name.as_str()).or_insert(0);
        *entry += 1;
        let key = if *entry == 1 {
            sec.name.clone()
        } else {
            format!("{}#{}", sec.name, *entry)
        };
        indexed.insert(key, sec);
    }
    indexed
}

fn diff_sections(left: &[SectionSummary], right: &[SectionSummary]) -> Vec<SectionDiff> {
    let left_map = index_sections(left);
    let right_map = index_sections(right);

    let mut all_names: BTreeSet<&str> = BTreeSet::new();
    for key in left_map.keys() {
        all_names.insert(key.as_str());
    }
    for key in right_map.keys() {
        all_names.insert(key.as_str());
    }

    let mut diffs = Vec::new();
    for name in all_names.into_iter().take(MAX_DIFF_SECTIONS) {
        match (left_map.get(name), right_map.get(name)) {
            (Some(l), Some(r)) => {
                let entropy_delta = finite_delta(l.entropy, r.entropy);
                let modified = l.file_size != r.file_size
                    || l.virtual_size != r.virtual_size
                    || l.readable != r.readable
                    || l.writable != r.writable
                    || l.executable != r.executable
                    || entropy_delta.abs() > ENTROPY_EPSILON;
                diffs.push(SectionDiff {
                    name: name.to_string(),
                    left_size: Some(l.file_size),
                    right_size: Some(r.file_size),
                    left_entropy: Some(l.entropy),
                    right_entropy: Some(r.entropy),
                    entropy_delta,
                    status: if modified {
                        DiffStatus::Modified
                    } else {
                        DiffStatus::Unchanged
                    },
                });
            }
            (None, Some(r)) => {
                diffs.push(SectionDiff {
                    name: name.to_string(),
                    left_size: None,
                    right_size: Some(r.file_size),
                    left_entropy: None,
                    right_entropy: Some(r.entropy),
                    entropy_delta: finite_delta(0.0, r.entropy),
                    status: DiffStatus::Added,
                });
            }
            (Some(l), None) => {
                diffs.push(SectionDiff {
                    name: name.to_string(),
                    left_size: Some(l.file_size),
                    right_size: None,
                    left_entropy: Some(l.entropy),
                    right_entropy: None,
                    entropy_delta: finite_delta(l.entropy, 0.0),
                    status: DiffStatus::Removed,
                });
            }
            (None, None) => {}
        }
    }
    diffs
}

fn diff_mitigations(left: &BinaryMitigations, right: &BinaryMitigations) -> Vec<MitigationDelta> {
    let pairs: [(&str, Option<bool>, Option<bool>); 7] = [
        ("pie", left.pie, right.pie),
        ("nx", left.nx, right.nx),
        ("relro", left.relro, right.relro),
        ("aslr", left.aslr, right.aslr),
        ("dep", left.dep, right.dep),
        ("cfg", left.cfg, right.cfg),
        (
            "high_entropy_va",
            left.high_entropy_va,
            right.high_entropy_va,
        ),
    ];

    let mut deltas = Vec::new();
    for (name, l, r) in pairs {
        if l != r {
            deltas.push(MitigationDelta {
                mitigation: name.to_string(),
                left: l,
                right: r,
            });
        }
    }
    deltas
}

fn compute_report_jaccard(
    left_strings: &BTreeSet<&str>,
    right_strings: &BTreeSet<&str>,
    left_imports: &BTreeSet<&str>,
    right_imports: &BTreeSet<&str>,
    left_sections: &[SectionSummary],
    right_sections: &[SectionSummary],
    same_sha256: bool,
) -> f64 {
    let left_sec_names: BTreeSet<&str> = left_sections
        .iter()
        .map(|s| s.name.as_str())
        .filter(|s| !s.is_empty())
        .collect();
    let right_sec_names: BTreeSet<&str> = right_sections
        .iter()
        .map(|s| s.name.as_str())
        .filter(|s| !s.is_empty())
        .collect();

    let inter_strings = left_strings.intersection(right_strings).count();
    let union_strings = left_strings.union(right_strings).count();

    let inter_imports = left_imports.intersection(right_imports).count();
    let union_imports = left_imports.union(right_imports).count();

    let inter_sections = left_sec_names.intersection(&right_sec_names).count();
    let union_sections = left_sec_names.union(&right_sec_names).count();

    let intersection = inter_strings
        .saturating_add(inter_imports)
        .saturating_add(inter_sections);
    let union = union_strings
        .saturating_add(union_imports)
        .saturating_add(union_sections);

    if union == 0 {
        return if same_sha256 { 1.0 } else { 0.0 };
    }
    ((intersection as f64) / (union as f64)).clamp(0.0, 1.0)
}
