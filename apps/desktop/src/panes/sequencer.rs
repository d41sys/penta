//! Sequencer pane: live scoped/paced token capture streaming progress over `Proxy<App>`,
//! manual token loading, and Shannon + FIPS 140-2 + character/bit-level entropy analysis.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use domain::HeaderList;
use proxy::replay::{ReplayOptions, replay_with_options};
use proxy::sequencer::{AnalysisOptions, Padding, analyze_token_samples_with};
use proxy::{
    CompiledTokenLocation, EntropyReport, FipsStatus, FipsTestResult, LoginUse, ReplayError,
    ReplayRequest, Slot, TokenLocation, ToolSource,
};
use weft::kit::{ProgressBar, Tone};
use weft::{Act, Align, Builtin, Cx, El, Strings, col, el, row};

use crate::App;
use crate::panes::Pane;
use crate::panes::message::Message;
use ui::chart::{self, Group};
use ui::{self, FadeScroll, Size, Tokens, grid, space};

const MAX_CAPTURE_REQUESTS: usize = 5_000;
const MAX_CAPTURE_DELAY_MS: u64 = 10_000;
const MAX_CONSECUTIVE_CAPTURE_ERRORS: usize = 5;
const MAX_RENDERED_POSITIONS: usize = 128;

const METHODS: [&str; 7] = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
const LOCATION_KEYS: [&str; 3] = [
    "sequencer.location.cookie",
    "sequencer.location.header",
    "sequencer.location.body_regex",
];

static NEXT_CAPTURE_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceMode {
    LiveCapture,
    ManualLoad,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocationKind {
    Cookie,
    Header,
    BodyRegex,
}

/// What the character chart counts: how many different characters each position has seen, or
/// how often each character appears overall.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FreqView {
    PerPosition,
    Overall,
}

/// A per-position result as a chart of its columns or as the full table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChartView {
    Chart,
    Table,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Open {
    Method,
    Location,
    /// The analysis options popover.
    Options,
}

const OPTIONS_KEY: &str = "sequencer-options";
const OPTIONS_W: f32 = 320.0;

#[derive(Debug, Clone)]
pub struct CaptureProgress {
    pub total: usize,
    pub sent: usize,
    pub tokens: usize,
    pub errors: usize,
    pub last_error: Option<CaptureError>,
    pub done: bool,
    pub stopped: bool,
}

/// What went wrong with the capture's last request, said in the window's language when shown.
#[derive(Debug, Clone)]
pub enum CaptureError {
    /// A response that held no token where one was looked for.
    NoToken { traffic_id: i64, status: u16 },
    /// Another crate's words.
    Other(String),
}

impl CaptureError {
    fn say(&self, words: &Strings) -> String {
        match self {
            Self::NoToken { traffic_id, status } => words.format(
                "sequencer.capture.no_token",
                &[("id", traffic_id), ("status", status)],
            ),
            Self::Other(why) => why.clone(),
        }
    }
}

/// Why a capture cannot start.
#[derive(Debug, Clone)]
pub enum Refusal {
    HeaderFormat(usize),
    HeaderName(usize, String),
    Url,
    NoLocation(LocationKind),
    /// The token location's own refusal, another crate's words.
    Location(String),
}

impl Refusal {
    fn say(&self, app: &App) -> String {
        match self {
            Self::HeaderFormat(line) => {
                app.format("sequencer.refuse.header_format", &[("line", line)])
            }
            Self::HeaderName(line, name) => app.format(
                "sequencer.refuse.header_name",
                &[("line", line), ("name", name)],
            ),
            Self::Url => app.text("sequencer.refuse.url"),
            Self::NoLocation(kind) => app.text(match kind {
                LocationKind::Cookie => "sequencer.refuse.cookie",
                LocationKind::Header => "sequencer.refuse.header",
                LocationKind::BodyRegex => "sequencer.refuse.regex",
            }),
            Self::Location(why) => why.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FipsRowData {
    pub label: &'static str,
    pub status_label: String,
    pub tone: Tone,
    pub statistic: String,
    pub bounds: String,
    /// What the result means for the tester, in plain words.
    pub meaning: String,
    /// How the test is computed.
    pub method: String,
}

/// An analysis and what the charts count on the tokens it was made from.
pub struct Analysis {
    pub report: EntropyReport,
    /// Each character of the tokens as captured and how many times it appears, in order.
    pub frequency: Vec<(char, usize)>,
}

pub struct State {
    source: SourceMode,
    open: Option<Open>,
    // Live capture config
    method_idx: usize,
    url: String,
    headers_text: String,
    body_text: String,
    location_kind: LocationKind,
    location_value: String,
    count_text: String,
    delay_text: String,
    // Running capture state
    active_capture_id: Option<u64>,
    progress: Option<CaptureProgress>,
    // Token samples & analysis report
    samples: String,
    analysis: Option<Analysis>,
    /// The samples changed after `analysis` was made.
    report_stale: bool,
    freq_view: FreqView,
    chars_view: ChartView,
    bits_view: ChartView,
    /// The source part's share of the body, beside the analysis (over it when narrow).
    split: ui::SplitState,
    // Analysis options
    base64_decode: bool,
    ignore_length: bool,
    /// How far a sample's length may be from the most common one, when `ignore_length`.
    length_deviation: String,
    pad: bool,
    pad_at_start: bool,
    pad_with: String,
}

impl Default for State {
    fn default() -> Self {
        Self {
            source: SourceMode::ManualLoad,
            open: None,
            method_idx: 0,
            url: String::new(),
            headers_text: String::new(),
            body_text: String::new(),
            location_kind: LocationKind::Cookie,
            location_value: String::new(),
            count_text: "200".to_string(),
            delay_text: "0".to_string(),
            active_capture_id: None,
            progress: None,
            samples: String::new(),
            analysis: None,
            report_stale: false,
            freq_view: FreqView::PerPosition,
            chars_view: ChartView::Chart,
            bits_view: ChartView::Chart,
            split: ui::SplitState::default(),
            base64_decode: false,
            ignore_length: false,
            length_deviation: "0".to_string(),
            pad: false,
            pad_at_start: false,
            pad_with: "0".to_string(),
        }
    }
}

impl State {
    /// The options the analysis runs with; an unreadable deviation counts as 0, and an empty
    /// padding character as `0`.
    pub fn analysis_options(&self) -> AnalysisOptions {
        AnalysisOptions {
            base64_decode: self.base64_decode,
            ignore_length_deviation: self
                .ignore_length
                .then(|| self.length_deviation.trim().parse().unwrap_or(0)),
            pad: self.pad.then(|| Padding {
                at_start: self.pad_at_start,
                with: self.pad_with.chars().next().unwrap_or('0'),
            }),
        }
    }

    fn options_changed(&self) -> bool {
        self.analysis_options() != AnalysisOptions::default()
    }
}

pub fn opened(_app: &mut App, _act: &mut Act) {}

// ---- Pure parsing & formatting helpers ----------------------------------------------------

pub fn parse_samples(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect()
}

pub fn parse_headers(text: &str) -> Result<HeaderList, Refusal> {
    let mut headers = HeaderList::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(Refusal::HeaderFormat(idx + 1));
        };
        let name = name.trim();
        if name.is_empty() || name.contains(char::is_whitespace) {
            return Err(Refusal::HeaderName(idx + 1, name.to_string()));
        }
        if [
            "content-length",
            "transfer-encoding",
            "connection",
            "proxy-connection",
        ]
        .iter()
        .any(|h| name.eq_ignore_ascii_case(h))
        {
            continue;
        }
        headers.push(name, value.trim());
    }
    Ok(headers)
}

pub fn build_capture_request(
    method: &str,
    url: &str,
    headers_text: &str,
    body_text: &str,
) -> Result<ReplayRequest, Refusal> {
    let url = url.trim();
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err(Refusal::Url);
    }
    let headers = parse_headers(headers_text)?;
    Ok(ReplayRequest {
        method: method.to_string(),
        url: url.to_string(),
        headers,
        body: body_text.as_bytes().to_vec(),
    })
}

pub fn build_token_location(
    kind: LocationKind,
    raw: &str,
) -> Result<CompiledTokenLocation, Refusal> {
    let value = raw.trim();
    if value.is_empty() {
        return Err(Refusal::NoLocation(kind));
    }
    let loc = match kind {
        LocationKind::Cookie => TokenLocation::Cookie {
            name: value.to_string(),
        },
        LocationKind::Header => TokenLocation::Header {
            name: value.to_string(),
        },
        LocationKind::BodyRegex => TokenLocation::BodyRegex {
            pattern: value.to_string(),
        },
    };
    CompiledTokenLocation::new(loc).map_err(Refusal::Location)
}

/// The grade the analysis gave, as the window says it; another grade is left as it is.
fn grade_words<'a>(words: &'a Strings, grade: &'a str) -> &'a str {
    match grade {
        "Strong" => words.get("sequencer.grade.strong"),
        "Moderate" => words.get("sequencer.grade.moderate"),
        "Weak" => words.get("sequencer.grade.weak"),
        other => other,
    }
}

pub fn grade_tone(grade: &str) -> Tone {
    match grade {
        "Strong" => Tone::Success,
        "Moderate" => Tone::Warning,
        "Weak" => Tone::Danger,
        _ => Tone::Neutral,
    }
}

pub fn fips_label(test: &str) -> &'static str {
    match test {
        "monobit" => "Monobit",
        "poker" => "Poker",
        "runs" => "Runs",
        "long_run" => "Long run",
        "spectral" => "Spectral",
        "correlation" => "Correlation",
        "compression" => "Compression",
        _ => "Unknown",
    }
}

/// The key of how a test is computed, as the analysis does it; none for an unknown test.
pub fn test_method(test: &str) -> &'static str {
    match test {
        "monobit" => "sequencer.method.monobit",
        "poker" => "sequencer.method.poker",
        "runs" => "sequencer.method.runs",
        "long_run" => "sequencer.method.long_run",
        "spectral" => "sequencer.method.spectral",
        "correlation" => "sequencer.method.correlation",
        "compression" => "sequencer.method.compression",
        _ => "",
    }
}

/// The key of what a test's result means for the tester; none for an unknown test.
pub fn test_meaning(test: &str, status: FipsStatus) -> &'static str {
    match (test, status) {
        (_, FipsStatus::InsufficientData) => "sequencer.meaning.not_run",
        ("monobit", FipsStatus::Pass) => "sequencer.meaning.monobit_pass",
        ("monobit", FipsStatus::Fail) => "sequencer.meaning.monobit_fail",
        ("poker", FipsStatus::Pass) => "sequencer.meaning.poker_pass",
        ("poker", FipsStatus::Fail) => "sequencer.meaning.poker_fail",
        ("runs", FipsStatus::Pass) => "sequencer.meaning.runs_pass",
        ("runs", FipsStatus::Fail) => "sequencer.meaning.runs_fail",
        ("long_run", FipsStatus::Pass) => "sequencer.meaning.long_run_pass",
        ("long_run", FipsStatus::Fail) => "sequencer.meaning.long_run_fail",
        ("spectral", FipsStatus::Pass) => "sequencer.meaning.spectral_pass",
        ("spectral", FipsStatus::Fail) => "sequencer.meaning.spectral_fail",
        ("correlation", FipsStatus::Pass) => "sequencer.meaning.correlation_pass",
        ("correlation", FipsStatus::Fail) => "sequencer.meaning.correlation_fail",
        ("compression", FipsStatus::Pass) => "sequencer.meaning.compression_pass",
        ("compression", FipsStatus::Fail) => "sequencer.meaning.compression_fail",
        _ => "",
    }
}

pub fn fips_table_rows(words: &Strings, tests: &[FipsTestResult]) -> Vec<FipsRowData> {
    let say = |key: &'static str| {
        if key.is_empty() {
            String::new()
        } else {
            words.get(key).to_string()
        }
    };
    tests
        .iter()
        .map(|t| {
            let (status_label, tone) = match t.status {
                FipsStatus::Pass => ("sequencer.result.pass", Tone::Success),
                FipsStatus::Fail => ("sequencer.result.fail", Tone::Danger),
                FipsStatus::InsufficientData => ("sequencer.result.insufficient", Tone::Neutral),
            };
            let statistic = if t.status == FipsStatus::InsufficientData {
                "—".to_string()
            } else {
                format!("{:.2}", t.statistic)
            };
            let method = if t.detail.is_empty() || t.status == FipsStatus::InsufficientData {
                say(test_method(&t.test))
            } else {
                format!("{} {}", say(test_method(&t.test)), t.detail)
            };
            FipsRowData {
                label: fips_label(&t.test),
                status_label: say(status_label),
                tone,
                statistic,
                bounds: t.bounds.clone(),
                meaning: say(test_meaning(&t.test, t.status)),
                method,
            }
        })
        .collect()
}

/// What each character of `tokens` counts, in character order.
pub fn char_frequency(tokens: &[String]) -> Vec<(char, usize)> {
    let mut counts: std::collections::BTreeMap<char, usize> = std::collections::BTreeMap::new();
    for ch in tokens.iter().flat_map(|t| t.chars()) {
        *counts.entry(ch).or_insert(0) += 1;
    }
    counts.into_iter().collect()
}

/// A summary figure and what it means for the tester.
#[derive(Debug, Clone, PartialEq)]
pub struct Card {
    pub key: &'static str,
    /// The key of the figure's name.
    pub label: &'static str,
    pub figure: String,
    pub tone: Tone,
    pub meaning: String,
    /// The key of how the figure is computed.
    pub method: &'static str,
}

/// A bit stream's ones count is "balanced" within this many standard deviations of half, the
/// analysis's own limit for a biased bit.
const BALANCE_Z: f64 = 3.29;

/// The six summary figures of a report, each with its plain verdict.
pub fn summary_cards(words: &Strings, report: &EntropyReport) -> Vec<Card> {
    let say = |key: &str| words.get(key).to_string();
    let (bits_tone, bits_words) = if report.effective_bits < 64.0 {
        (Tone::Danger, say("sequencer.card.bits_few"))
    } else if report.effective_bits < 112.0 {
        (Tone::Warning, say("sequencer.card.bits_below"))
    } else {
        (Tone::Success, say("sequencer.card.bits_enough"))
    };

    let max_bits = (report.charset_size as f64).log2();
    let max = format!("{max_bits:.2}");
    let (char_tone, char_words) = if max_bits <= 0.0 {
        (Tone::Danger, say("sequencer.card.chars_one"))
    } else if report.shannon_bits_per_char >= 0.9 * max_bits {
        (
            Tone::Success,
            words.format("sequencer.card.chars_close", &[("max", &max)]),
        )
    } else {
        (
            Tone::Warning,
            words.format("sequencer.card.chars_under", &[("max", &max)]),
        )
    };

    let repeated = report.sample_count.saturating_sub(report.unique_count);
    let (unique_tone, unique_words) = if repeated == 0 {
        (Tone::Success, say("sequencer.card.unique_all"))
    } else {
        (
            Tone::Danger,
            words.format("sequencer.card.unique_repeated", &[("n", &repeated)]),
        )
    };

    let same_length = report.min_length == report.max_length;

    let n = report.bit_stream_len;
    let (balance_tone, balance_words) = if n == 0 {
        (Tone::Neutral, say("sequencer.card.ones_none"))
    } else {
        let z = (report.monobit_ones_ratio - 0.5).abs() / (0.5 / (n as f64).sqrt());
        if z < BALANCE_Z {
            (Tone::Success, say("sequencer.card.ones_balanced"))
        } else if report.monobit_ones_ratio > 0.5 {
            (Tone::Warning, say("sequencer.card.ones_high"))
        } else {
            (Tone::Warning, say("sequencer.card.ones_low"))
        }
    };

    let tests: Vec<&FipsTestResult> = report.fips.iter().chain(&report.stream_tests).collect();
    let ran = tests
        .iter()
        .filter(|t| t.status != FipsStatus::InsufficientData)
        .count();
    let failed: Vec<&str> = tests
        .iter()
        .filter(|t| t.status == FipsStatus::Fail)
        .map(|t| fips_label(&t.test))
        .collect();
    let (tests_figure, tests_tone, tests_words) = if ran == 0 {
        (
            say("sequencer.card.not_run"),
            Tone::Neutral,
            say("sequencer.card.tests_need"),
        )
    } else if failed.is_empty() {
        (
            words.format("sequencer.card.passed", &[("n", &ran), ("of", &ran)]),
            Tone::Success,
            say("sequencer.card.tests_passed"),
        )
    } else {
        (
            words.format(
                "sequencer.card.passed",
                &[("n", &(ran - failed.len())), ("of", &ran)],
            ),
            Tone::Danger,
            words.format(
                "sequencer.card.tests_failed",
                &[("tests", &failed.join(", "))],
            ),
        )
    };

    vec![
        Card {
            key: "bits",
            label: "sequencer.card.bits",
            figure: format!("{:.1}", report.effective_bits),
            tone: bits_tone,
            meaning: bits_words,
            method: "sequencer.card.bits_method",
        },
        Card {
            key: "shannon",
            label: "sequencer.card.per_char",
            figure: format!("{:.2}", report.shannon_bits_per_char),
            tone: char_tone,
            meaning: char_words,
            method: "sequencer.card.per_char_method",
        },
        Card {
            key: "unique",
            label: "sequencer.card.unique",
            figure: words.format(
                "sequencer.card.of",
                &[("n", &report.unique_count), ("of", &report.sample_count)],
            ),
            tone: unique_tone,
            meaning: unique_words,
            method: "sequencer.card.unique_method",
        },
        Card {
            key: "length",
            label: "sequencer.card.length",
            figure: if same_length {
                report.min_length.to_string()
            } else {
                words.format(
                    "sequencer.card.range",
                    &[("min", &report.min_length), ("max", &report.max_length)],
                )
            },
            tone: Tone::Neutral,
            meaning: if same_length {
                say("sequencer.card.length_same")
            } else {
                say("sequencer.card.length_differ")
            },
            method: "sequencer.card.length_method",
        },
        Card {
            key: "ones",
            label: "sequencer.card.ones",
            figure: words.format(
                "sequencer.card.ones_of",
                &[
                    (
                        "percent",
                        &format!("{:.1}", report.monobit_ones_ratio * 100.0),
                    ),
                    ("n", &n),
                ],
            ),
            tone: balance_tone,
            meaning: balance_words,
            method: "sequencer.card.ones_method",
        },
        Card {
            key: "tests",
            label: "sequencer.bit_tests",
            figure: tests_figure,
            tone: tests_tone,
            meaning: tests_words,
            method: "sequencer.card.tests_method",
        },
    ]
}

/// One character position as the table says it, and as its chart column's tooltip does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PositionRow {
    pub position: usize,
    pub distinct: String,
    pub entropy: String,
    pub top: String,
    /// Percent of what the position's characters could give; none for a position seen in one
    /// token, which has no spread to measure.
    pub randomness: Option<u64>,
}

impl PositionRow {
    pub fn randomness_words(&self, words: &Strings) -> String {
        self.randomness.map_or_else(
            || words.get("sequencer.position.one_sample").to_string(),
            |p| format!("{p} %"),
        )
    }

    /// What a chart column's tooltip adds to its value.
    fn note(&self, words: &Strings) -> String {
        words.format(
            "sequencer.position.note",
            &[
                ("distinct", &self.distinct),
                ("entropy", &self.entropy),
                ("top", &self.top),
            ],
        )
    }
}

/// The first positions' rows: Position, Distinct, Entropy, Top character, Randomness.
pub fn position_rows(words: &Strings, report: &EntropyReport) -> Vec<PositionRow> {
    report
        .char_positions
        .iter()
        .take(MAX_RENDERED_POSITIONS)
        .map(|p| PositionRow {
            position: p.position,
            distinct: p.distinct.to_string(),
            entropy: words.format(
                "sequencer.position.entropy",
                &[
                    ("entropy", &format!("{:.2}", p.entropy_bits)),
                    ("max", &format!("{:.2}", p.max_bits)),
                ],
            ),
            top: format!(
                "'{}' {} %",
                p.top_char,
                (p.top_ratio * 100.0).round() as u32
            ),
            randomness: (p.present > 1).then(|| {
                if p.max_bits > 0.0 {
                    ((p.entropy_bits / p.max_bits).clamp(0.0, 1.0) * 100.0).round() as u64
                } else {
                    0
                }
            }),
        })
        .collect()
}

/// One bit's row: Bit, Ones, Expected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitRow {
    pub bit: usize,
    pub ones: String,
    pub expected: String,
    pub biased: bool,
}

pub fn bit_rows(report: &EntropyReport) -> Vec<BitRow> {
    report
        .bit_positions
        .iter()
        .take(MAX_RENDERED_POSITIONS)
        .map(|b| BitRow {
            bit: b.bit + 1,
            ones: format!("{:.1} %", b.ones_ratio * 100.0),
            expected: format!("{:.1} %", b.expected_ratio * 100.0),
            biased: b.biased,
        })
        .collect()
}

/// The positions that give nothing away: one character every time.
pub fn constant_positions(report: &EntropyReport) -> usize {
    report
        .char_positions
        .iter()
        .filter(|p| p.present > 1 && p.distinct == 1)
        .count()
}

fn pace_host(url: &str) -> Option<String> {
    let authority = url
        .split_once("://")
        .map(|(_, rest)| rest.split('/').next().unwrap_or(rest))?;
    let host = if let Some(rest) = authority.strip_prefix('[') {
        rest.split_once(']')
            .map(|(ipv6, _)| format!("[{ipv6}]"))
            .unwrap_or_else(|| authority.to_string())
    } else {
        authority.split(':').next().unwrap_or(authority).to_string()
    };
    (!host.is_empty()).then_some(host)
}

// ---- Actions ------------------------------------------------------------------------------

fn analyze(app: &mut App) {
    let list = parse_samples(&app.sequencer.samples);
    if list.len() < 2 {
        app.toast(Tone::Danger, app.text("sequencer.toast.too_few"));
        return;
    }
    set_analysis(&mut app.sequencer, &list);
    let Some(report) = app.sequencer.analysis.as_ref().map(|a| &a.report) else {
        return;
    };
    let grade = match report.grade.as_str() {
        "Strong" => app.text("sequencer.grade.strong"),
        "Moderate" => app.text("sequencer.grade.moderate"),
        "Weak" => app.text("sequencer.grade.weak"),
        other => other.to_string(),
    };
    let summary = app.format(
        "sequencer.toast.entropy",
        &[
            ("grade", &grade),
            ("bits", &format!("{:.1}", report.effective_bits)),
            ("n", &report.sample_count),
        ],
    );
    app.toast(grade_tone(&report.grade), summary);
}

/// Analyse `list` with the chosen options and keep the result.
fn set_analysis(sq: &mut State, list: &[String]) {
    let report = analyze_token_samples_with(list, &sq.analysis_options());
    sq.analysis = Some(Analysis {
        report,
        frequency: char_frequency(list),
    });
    sq.report_stale = false;
}

fn start_capture(app: &mut App) {
    if app.sequencer.active_capture_id.is_some() {
        return;
    }
    let (Some(host), Some(ui)) = (app.host.clone(), app.ui.clone()) else {
        app.toast(Tone::Danger, app.text("sequencer.toast.no_workspace"));
        return;
    };
    let method = METHODS
        .get(app.sequencer.method_idx)
        .copied()
        .unwrap_or("GET");
    let request = match build_capture_request(
        method,
        &app.sequencer.url,
        &app.sequencer.headers_text,
        &app.sequencer.body_text,
    ) {
        Ok(req) => req,
        Err(err) => {
            app.toast(Tone::Danger, err.say(app));
            return;
        }
    };
    let extractor =
        match build_token_location(app.sequencer.location_kind, &app.sequencer.location_value) {
            Ok(ext) => ext,
            Err(err) => {
                app.toast(Tone::Danger, err.say(app));
                return;
            }
        };
    // The slot the token is sampled from gets no session of the workspace's login.
    let sampled = app.sequencer.location_value.trim().to_string();
    let tested = match app.sequencer.location_kind {
        LocationKind::Cookie => vec![Slot::Cookie(sampled)],
        LocationKind::Header => vec![Slot::Header(sampled)],
        LocationKind::BodyRegex => Vec::new(),
    };
    let count: usize = match app.sequencer.count_text.trim().parse::<usize>() {
        Ok(n) if (1..=MAX_CAPTURE_REQUESTS).contains(&n) => n,
        _ => {
            app.toast(
                Tone::Danger,
                app.format(
                    "sequencer.toast.count_range",
                    &[("max", &MAX_CAPTURE_REQUESTS)],
                ),
            );
            return;
        }
    };
    let delay_ms: u64 = match app.sequencer.delay_text.trim().parse::<u64>() {
        Ok(ms) if ms <= MAX_CAPTURE_DELAY_MS => ms,
        _ => {
            app.toast(
                Tone::Danger,
                app.format(
                    "sequencer.toast.delay_range",
                    &[("max", &MAX_CAPTURE_DELAY_MS)],
                ),
            );
            return;
        }
    };

    let capture_id = NEXT_CAPTURE_ID.fetch_add(1, Ordering::Relaxed);
    let stop = Arc::new(AtomicBool::new(false));
    if let Ok(mut stops) = host.sequencer_stops.lock() {
        stops.insert(capture_id, Arc::clone(&stop));
    } else {
        app.toast(Tone::Danger, app.text("sequencer.toast.lock"));
        return;
    }

    app.sequencer.active_capture_id = Some(capture_id);
    app.sequencer.analysis = None;
    app.sequencer.progress = Some(CaptureProgress {
        total: count,
        sent: 0,
        tokens: 0,
        errors: 0,
        last_error: None,
        done: false,
        stopped: false,
    });

    let headless = app.headless();
    let delay = Duration::from_millis(delay_ms);
    let task_host = Arc::clone(&host);
    let work = policy::stop::begin(policy::stop::WorkKind::Replay);
    work.sets(Arc::clone(&stop));
    let task = async move {
        let _work = work;
        let host = task_host;
        let target_host = pace_host(&request.url);
        let mut sent = 0usize;
        let mut tokens = 0usize;
        let mut errors = 0usize;
        let mut consecutive_errors = 0usize;
        let mut stopped = false;

        while sent < count {
            if stop.load(Ordering::Relaxed) {
                stopped = true;
                break;
            }
            if sent > 0 && !delay.is_zero() {
                tokio::time::sleep(delay).await;
                if stop.load(Ordering::Relaxed) {
                    stopped = true;
                    break;
                }
            }
            let policy = host.scope.lock().await.for_operator();
            let pacer = host.pacer.lock().await.clone();
            let _slot = match &target_host {
                Some(h) => Some(pacer.acquire(h).await),
                None => None,
            };
            if stop.load(Ordering::Relaxed) {
                stopped = true;
                break;
            }
            let outcome = replay_with_options(
                &request,
                &policy,
                &host.store,
                ReplayOptions {
                    blobs: Some(&host.blobs),
                    bus: Some(&host.bus),
                    tool_source: ToolSource::Sequencer,
                    // The headers box is the operator's, `Host` included.
                    foreign_host: proxy::ForeignHost::Typed,
                    sessions: Some(&host.sessions),
                    login: LoginUse::Rules,
                    tested: &tested,
                    ..ReplayOptions::default()
                },
            )
            .await;

            sent += 1;
            let mut extracted: Option<String> = None;
            let mut err_msg: Option<CaptureError> = None;
            let mut fatal = false;

            match outcome {
                Ok(resp) => {
                    if let Some(h) = &target_host {
                        pacer.record_status(h, resp.status_code, resp.headers.get("retry-after"));
                    }
                    consecutive_errors = 0;
                    extracted = extractor.extract(&resp.headers, &resp.body_utf8);
                    if extracted.is_some() {
                        tokens += 1;
                    } else {
                        errors += 1;
                        err_msg = Some(CaptureError::NoToken {
                            traffic_id: resp.traffic_id,
                            status: resp.status_code,
                        });
                    }
                }
                Err(err) => {
                    consecutive_errors += 1;
                    errors += 1;
                    fatal = matches!(
                        err,
                        ReplayError::InvalidUrl(..)
                            | ReplayError::PolicyDenied(_)
                            | ReplayError::Unrecorded { .. }
                            | ReplayError::Vault(_)
                            // Another try counts towards locking the account.
                            | ReplayError::SignIn { .. }
                    ) || consecutive_errors >= MAX_CONSECUTIVE_CAPTURE_ERRORS;
                    err_msg = Some(CaptureError::Other(err.to_string()));
                }
            }

            let progress = CaptureProgress {
                total: count,
                sent,
                tokens,
                errors,
                last_error: err_msg,
                done: false,
                stopped: fatal,
            };
            ui.send(move |app: &mut App, _| {
                if app.sequencer.active_capture_id != Some(capture_id) {
                    return;
                }
                if let Some(tok) = extracted {
                    if !app.sequencer.samples.is_empty() && !app.sequencer.samples.ends_with('\n') {
                        app.sequencer.samples.push('\n');
                    }
                    app.sequencer.samples.push_str(&tok);
                }
                app.sequencer.progress = Some(progress);
            });

            if fatal {
                stopped = true;
                break;
            }
        }

        if let Ok(mut stops) = host.sequencer_stops.lock() {
            stops.remove(&capture_id);
        }

        let final_progress = CaptureProgress {
            total: count,
            sent,
            tokens,
            errors,
            last_error: None,
            done: true,
            stopped,
        };
        ui.send(move |app: &mut App, _| {
            if app.sequencer.active_capture_id == Some(capture_id) {
                app.sequencer.active_capture_id = None;
            }
            let last_err = app
                .sequencer
                .progress
                .as_ref()
                .and_then(|p| p.last_error.clone());
            app.sequencer.progress = Some(CaptureProgress {
                last_error: last_err,
                ..final_progress
            });
            let list = parse_samples(&app.sequencer.samples);
            if list.len() >= 2 {
                set_analysis(&mut app.sequencer, &list);
            }
        });
    };
    // A headless run finishes the whole capture before the handler returns, as `App::spawn`
    // does: a script's clock is simulated, so a capture that ends in real time would be sampled
    // at whatever moment it happened to reach.
    if headless {
        host.runtime().block_on(task);
    } else {
        host.runtime().spawn(task);
    }
}

fn stop_capture(app: &mut App) {
    let (Some(host), Some(capture_id)) = (app.host.clone(), app.sequencer.active_capture_id) else {
        return;
    };
    let stopped = host
        .sequencer_stops
        .lock()
        .ok()
        .and_then(|stops| stops.get(&capture_id).cloned())
        .is_some_and(|flag| {
            flag.store(true, Ordering::Relaxed);
            true
        });
    if stopped {
        app.toast(Tone::Neutral, app.text("sequencer.toast.stopping"));
    }
}

fn clear_samples(app: &mut App) {
    app.sequencer.samples.clear();
    app.sequencer.analysis = None;
    app.sequencer.progress = None;
}

// ---- Receiving a message ------------------------------------------------------------------

type Capture = (usize, String, String, Option<String>);

/// What a received request gives the live capture: the method's index, the header lines (Host
/// and framing headers left out: the URL and the engine set them), the body, and the name of
/// the first cookie the response sets, when it sets one. The request is
/// [`super::intruder::editable_request`]'s: a decoded body loses its `Content-Encoding`, and a
/// body text cannot hold is refused with the reason.
fn capture_from_message(msg: &Message) -> Result<Capture, super::intruder::BinaryBody> {
    let request = super::intruder::editable_request(msg)?;
    let method = METHODS
        .iter()
        .position(|m| m.eq_ignore_ascii_case(&msg.method))
        .unwrap_or(0);
    let (head, body) = request
        .split_once("\r\n\r\n")
        .or_else(|| request.split_once("\n\n"))
        .unwrap_or((request.as_str(), ""));
    let headers: Vec<&str> = head
        .lines()
        .skip(1)
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| {
            l.split_once(':').is_some_and(|(name, _)| {
                ![
                    "host",
                    "content-length",
                    "transfer-encoding",
                    "connection",
                    "proxy-connection",
                ]
                .iter()
                .any(|h| name.trim().eq_ignore_ascii_case(h))
            })
        })
        .collect();
    let cookie = msg.response.as_deref().and_then(|r| {
        r.lines()
            .take_while(|l| !l.trim().is_empty())
            .find_map(|l| {
                let (name, value) = l.split_once(':')?;
                name.trim().eq_ignore_ascii_case("set-cookie").then(|| {
                    value
                        .trim()
                        .split_once('=')
                        .map(|(n, _)| n.trim().to_string())
                })?
            })
            .filter(|n| !n.is_empty())
    });
    Ok((method, headers.join("\n"), body.to_string(), cookie))
}

/// Load `msg` into this tool and show it (`panes::message::send`): the request becomes the
/// live capture's request (its token source), the first cookie its response sets the token's
/// location when none is set yet.
pub fn receive(app: &mut App, act: &mut Act, msg: &Message) {
    let (method, headers, body, cookie) = match capture_from_message(msg) {
        Ok(c) => c,
        Err(why) => {
            let why = why.say(app);
            app.toast(
                Tone::Warning,
                app.format("sequencer.toast.not_sent", &[("why", &why)]),
            );
            return;
        }
    };
    let sq = &mut app.sequencer;
    if sq.active_capture_id.is_none() {
        sq.source = SourceMode::LiveCapture;
        sq.open = None;
        sq.method_idx = method;
        sq.url = msg.url.clone();
        sq.headers_text = headers;
        sq.body_text = body;
        if let Some(name) = cookie.filter(|_| sq.location_value.trim().is_empty()) {
            sq.location_kind = LocationKind::Cookie;
            sq.location_value = name;
        }
    } else {
        app.toast(Tone::Warning, app.text("sequencer.toast.busy"));
    }
    app.open_pane(act, Pane::Sequencer);
}

// ---- Sizing helpers -----------------------------------------------------------------------

/// A number field's width.
const NUMBER_W: f32 = 96.0;
/// The least width a summary card keeps.
const CARD_MIN_W: f32 = 200.0;

fn button_w(tk: &Tokens, label: &str, icon: bool) -> f32 {
    let glyph = if icon { tk.icon + space::SM } else { 0.0 };
    ui::text_w(tk.text.body.size, label) + 2.0 * space::MD + glyph
}

fn opener(which: Open) -> impl Fn(&mut App, bool) + 'static {
    move |s: &mut App, open: bool| s.sequencer.open = open.then_some(which)
}

// ---- View ---------------------------------------------------------------------------------

/// The island header's tools: analysis options, Clear, and Analyze or Start capture, the one
/// that is the next step as the primary.
pub fn header_actions(app: &App, cx: &Cx) -> ui::HeaderTools<App> {
    let tk = Tokens::of(cx.theme());
    let sq = &app.sequencer;
    let running = sq.active_capture_id.is_some();
    let live = sq.source == SourceMode::LiveCapture;
    let count = parse_samples(&sq.samples).len();
    let options_open = sq.open == Some(Open::Options);
    let options = ui::chrome_button(OPTIONS_KEY, cx.text("sequencer.options"), Builtin::Settings)
        .selected(options_open || sq.options_changed())
        .expanded(options_open)
        .on_press(move |s: &mut App, _| {
            s.sequencer.open = (!options_open).then_some(Open::Options);
        })
        .build(cx)
        .tooltip(cx.text("sequencer.options.tip"))
        .children(options_open.then(|| options_panel(app, cx)));
    let mut bar = ui::header_tools("sequencer-toolbar")
        .control(options, tk.control_h)
        .tool(
            "sequencer-clear",
            cx.text("sequencer.clear_samples"),
            Builtin::Trash,
            running || sq.samples.is_empty(),
            |s: &mut App, _| clear_samples(s),
        );
    let analyze_off = running || count < 2;
    // One primary: Start capture while capturing is the job, Analyze otherwise.
    if !live || !(running || count < 2) {
        if live {
            bar = bar.tool(
                "sequencer-start",
                cx.text("sequencer.start"),
                Builtin::Play,
                app.host.is_none(),
                |s: &mut App, _| start_capture(s),
            );
        }
        return bar.primary(
            "sequencer-analyze",
            cx.text("sequencer.analyze"),
            Some(Builtin::TrendingUp),
            analyze_off,
            |s: &mut App, _| analyze(s),
        );
    }
    bar = bar.tool(
        "sequencer-analyze",
        cx.text("sequencer.analyze.tip"),
        Builtin::TrendingUp,
        analyze_off,
        |s: &mut App, _| analyze(s),
    );
    if running {
        bar.primary(
            "sequencer-stop",
            cx.text("sequencer.stop"),
            Some(Builtin::CircleX),
            false,
            |s: &mut App, _| stop_capture(s),
        )
    } else {
        bar.primary(
            "sequencer-start",
            cx.text("sequencer.start"),
            Some(Builtin::Play),
            app.host.is_none(),
            |s: &mut App, _| start_capture(s),
        )
    }
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let split = ui::split(
        "sequencer-split",
        cx.text("sequencer.resize"),
        &app.sequencer.split,
        app.body_box(cx, Pane::Sequencer),
    )
    .list_detail(360.0, 360.0)
    // A capture's form needs the room while there is nothing to show beside it.
    .initial(
        if app.sequencer.source == SourceMode::LiveCapture && app.sequencer.analysis.is_none() {
            0.6
        } else {
            0.45
        },
    );
    let layout = split.layout();

    col().key("sequencer-pane").w_full().h_full().child(
        split
            .build(
                cx,
                source_part(app, Size::of(layout.first.0), cx),
                analysis_part(app, layout.second.0, cx),
                |s| &mut s.sequencer.split,
            )
            .w_full()
            .grow(1.0)
            .h(0.0),
    )
}

/// The samples text changed by hand (not while a capture fills it).
fn set_samples(app: &mut App, value: String) {
    let sq = &mut app.sequencer;
    if sq.active_capture_id.is_none() && sq.samples != value {
        sq.samples = value;
        // The analysis describes the samples as they were; it stays (removing it under the
        // caret would move the page) until Analyze runs again.
        sq.report_stale = sq.analysis.is_some();
    }
}

/// The source part: where the tokens come from (a live capture's request and token location,
/// or pasted tokens), and how many samples there are now.
fn source_part(app: &App, size: Size, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let sq = &app.sequencer;
    let live = sq.source == SourceMode::LiveCapture;
    let count = parse_samples(&sq.samples).len();
    let strip = ui::part::title_strip(
        t,
        "sequencer-source-strip",
        Some(cx.text(if live {
            "sequencer.capture"
        } else {
            "sequencer.samples"
        })),
        Some(&cx.plural("sequencer.sample_count", count as f64, &[("n", &count)])),
        None,
        [],
    );
    if !live {
        return ui::part("sequencer-source")
            .bar(strip)
            .well(
                ui::text_area(
                    "sequencer-samples-input",
                    cx.text("sequencer.samples.name"),
                    &sq.samples,
                )
                .placeholder(cx.text("sequencer.samples.placeholder"))
                .mono()
                .fill()
                .on_change(|s: &mut App, _, v: String| set_samples(s, v))
                .build(cx),
            )
            .build(t);
    }
    let mut sections = live_capture_sections(app, size, cx);
    sections.push(samples_section(app, cx));
    ui::part("sequencer-source")
        .bar(strip)
        .body([col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .fade_scroll_y(cx, "sequencer-scroll", ui::Surface::Island)
            .child(
                col()
                    .w_full()
                    .shrink(0.0)
                    .pad_xy(tk.inset, tk.block)
                    .child(ui::form::sections("sequencer-sections", sections)),
            )])
        .build(t)
}

/// The analysis part: nothing yet, capturing, failed, or the summary cards, charts and tests.
fn analysis_part(app: &App, width: f32, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let sq = &app.sequencer;
    let stale = sq
        .report_stale
        .then(|| (cx.text("sequencer.stale").to_string(), Tone::Warning));
    let strip = ui::part::title_strip(
        t,
        "sequencer-analysis-strip",
        Some(cx.text("sequencer.analysis")),
        None,
        stale,
        [],
    );
    let progress = sq.progress.as_ref();
    let body = if let Some(a) = &sq.analysis {
        results(a, sq, width, cx)
    } else if let Some(p) = progress.filter(|_| sq.active_capture_id.is_some()) {
        ui::empty_state(
            cx,
            "sequencer-capturing",
            cx.text("sequencer.capturing"),
            Some(&progress_words(cx.strings(), p)),
            None,
        )
    } else if let Some(err) = progress
        .filter(|_| sq.source == SourceMode::LiveCapture)
        .and_then(|p| p.last_error.as_ref())
    {
        ui::error_state(
            cx,
            "sequencer-error",
            &err.say(cx.strings()),
            |s: &mut App, _| start_capture(s),
        )
    } else {
        ui::empty_state(
            cx,
            "sequencer-empty",
            cx.text("sequencer.empty"),
            Some(cx.text(if sq.source == SourceMode::LiveCapture {
                "sequencer.empty.live"
            } else {
                "sequencer.empty.manual"
            })),
            None,
        )
    };
    ui::part("sequencer-analysis")
        .bar(strip)
        .body([body])
        .build(t)
}

/// The cards in lines of as many as fit `width`, each the same width.
fn cards_grid(cx: &Cx, cards: Vec<Card>, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let room = width - 2.0 * tk.inset;
    let per_line = (((room + tk.gap) / (CARD_MIN_W + tk.gap)) as usize).clamp(1, 3);
    let mut out = col().key("sequencer-cards").w_full().gap(tk.gap);
    let mut cards = cards.into_iter().peekable();
    while cards.peek().is_some() {
        let mut line = row().w_full().gap(tk.gap).align(Align::Stretch);
        for _ in 0..per_line {
            line = line.child(match cards.next() {
                Some(c) => card(cx, c).w(0.0).grow(1.0),
                None => el().w(0.0).grow(1.0),
            });
        }
        out = out.child(line);
    }
    out
}

/// One summary figure: its name, the number, and what it means.
fn card(cx: &Cx, c: Card) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    ui::part::well(
        t,
        &format!("sequencer-card-{}", c.key),
        [col()
            .w_full()
            .pad(tk.inset)
            .gap(space::XS)
            .tooltip(cx.text(c.method))
            .child(ui::text::label(t, cx.text(c.label)).color(t.colors.text_muted))
            .child(
                ui::text::title(t, c.figure.clone())
                    .key(format!("sequencer-card-{}-figure", c.key))
                    .max_lines(1),
            )
            .child(
                ui::text::body(t, c.meaning.clone())
                    .color(ui::tool::tone_ink(t, c.tone))
                    .max_lines(u32::MAX),
            )],
    )
    .grow(0.0)
}

/// The finished analysis: the verdict, the cards, the findings, the charts, the tests.
fn results(a: &Analysis, sq: &State, width: f32, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let report = &a.report;
    let tone = grade_tone(&report.grade);

    let verdict = row()
        .key("sequencer-verdict")
        .w_full()
        .gap(tk.gap)
        .child(
            ui::tag(
                cx,
                grade_words(cx.strings(), &report.grade).to_string(),
                tone,
            )
            .key("sequencer-grade")
            .label(cx.format(
                "sequencer.rating",
                &[("grade", &grade_words(cx.strings(), &report.grade))],
            )),
        )
        .child(
            ui::text::body(t, report.verdict.clone())
                .w(0.0)
                .grow(1.0)
                .min_w(0.0),
        );
    let alphabet = ui::text::label(
        t,
        cx.format("sequencer.alphabet", &[("alphabet", &report.alphabet)]),
    )
    .key("sequencer-alphabet")
    .color(t.colors.text_muted);

    let mut sections = Vec::new();
    if !report.findings.is_empty() {
        let rows: Vec<El<App>> = report
            .findings
            .iter()
            .enumerate()
            .map(|(i, msg)| {
                row()
                    .key(format!("sequencer-finding-{i}"))
                    .w_full()
                    .pad_xy(0.0, space::SM)
                    .child(ui::text::body(t, msg.clone()).max_lines(u32::MAX))
            })
            .collect();
        sections.push(ui::form::section(
            cx,
            "sequencer-findings",
            cx.text("sequencer.findings"),
            None,
            rows,
        ));
    }
    sections.push(characters_section(a, sq, width, cx));
    sections.push(bits_section(report, sq, width, cx));
    sections.push(tests_section(report, width, cx));

    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "sequencer-results-scroll", ui::Surface::Island)
        .child(
            col()
                .key("sequencer-results")
                .w_full()
                .shrink(0.0)
                .pad_xy(tk.inset, tk.block)
                .gap(tk.block)
                .child(verdict)
                .child(alphabet)
                .child(cards_grid(cx, summary_cards(cx.strings(), report), width))
                .child(ui::form::sections("sequencer-result-sections", sections)),
        )
}

/// A chart under the sentence that says what it shows for these tokens.
fn chart_row(
    cx: &Cx,
    key: &str,
    label: &str,
    help: &str,
    plot: El<App>,
    verdict: (Tone, String),
) -> El<App> {
    let t = cx.theme();
    ui::form::stacked(
        cx,
        key,
        label,
        help,
        col().w_full().gap(space::SM).child(plot).child(
            ui::text::body(t, verdict.1)
                .key(format!("{key}-verdict"))
                .color(ui::tool::tone_ink(t, verdict.0))
                .max_lines(u32::MAX),
        ),
    )
}

/// Character frequency: per position (how random each is) or overall (how often each appears).
fn characters_section(a: &Analysis, sq: &State, width: f32, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let c = &t.colors;
    let report = &a.report;
    let overall = sq.freq_view == FreqView::Overall;
    let view = ui::segmented(
        "sequencer-freq-view",
        cx.text("sequencer.freq.name"),
        [
            cx.text("sequencer.freq.per_position"),
            cx.text("sequencer.freq.overall"),
        ],
    )
    .selected(Some(usize::from(overall)))
    .on_select(|s: &mut App, _, i| {
        s.sequencer.freq_view = if i == 1 {
            FreqView::Overall
        } else {
            FreqView::PerPosition
        };
    })
    .build(cx);
    let (plot, help, verdict) = if overall {
        let groups: Vec<Group> = a
            .frequency
            .iter()
            .take(MAX_RENDERED_POSITIONS)
            .map(|&(ch, n)| Group::one(ch.to_string(), n as u64, c.accent))
            .collect();
        let most = a.frequency.iter().map(|&(_, n)| n).max().unwrap_or(0);
        let least = a.frequency.iter().map(|&(_, n)| n).min().unwrap_or(0);
        let verdict = if a.frequency.len() > 1 && most > 3 * least.max(1) {
            (Tone::Warning, cx.text("sequencer.freq.skewed").to_string())
        } else {
            (Tone::Success, cx.text("sequencer.freq.even").to_string())
        };
        (
            chart::columns(
                cx,
                "sequencer-chart-overall",
                &groups,
                120.0,
                cx.text("sequencer.freq.none"),
            ),
            cx.text("sequencer.freq.overall_help"),
            verdict,
        )
    } else {
        let rows = position_rows(cx.strings(), report);
        let groups: Vec<Group> = rows
            .iter()
            .map(|r| {
                let (pct, ink) = match r.randomness {
                    Some(p) if p >= 85 => (p, c.success),
                    Some(p) if p >= 50 => (p, c.warning),
                    Some(p) => (p, c.danger),
                    None => (0, c.text_muted),
                };
                let g = Group::one(
                    cx.format("sequencer.position.name", &[("n", &r.position)]),
                    pct,
                    ink,
                )
                .unit("%");
                match r.randomness {
                    Some(_) => g.note(r.note(cx.strings())),
                    None => g.note(cx.text("sequencer.position.nothing")),
                }
            })
            .collect();
        let fixed = constant_positions(report);
        let verdict = if fixed == 0 {
            (
                Tone::Success,
                cx.text("sequencer.position.none_fixed").to_string(),
            )
        } else {
            (
                Tone::Danger,
                cx.plural("sequencer.position.fixed", fixed as f64, &[("n", &fixed)]),
            )
        };
        (
            if sq.chars_view == ChartView::Table {
                positions_table(&rows, width, cx)
            } else {
                chart::columns(
                    cx,
                    "sequencer-chart-positions",
                    &groups,
                    120.0,
                    cx.text("sequencer.position.empty"),
                )
            },
            cx.text("sequencer.position.help"),
            verdict,
        )
    };
    let frequency_row = ui::form::inline(
        cx,
        "sequencer-freq-view-row",
        cx.text("sequencer.show"),
        cx.text("sequencer.freq.show_help"),
        view,
    );
    let switch_row = (!overall).then(|| {
        ui::form::inline(
            cx,
            "sequencer-chars-view-row",
            cx.text("sequencer.view"),
            cx.text("sequencer.view_help"),
            chart_table_switch(cx, "sequencer-chars-chart-view", sq.chars_view, |s, v| {
                s.sequencer.chars_view = v
            }),
        )
    });
    ui::form::section(
        cx,
        "sequencer-characters",
        cx.text("sequencer.characters"),
        None,
        [
            Some(frequency_row),
            switch_row,
            Some(chart_row(
                cx,
                "sequencer-chars-row",
                cx.text("sequencer.char_frequency"),
                help,
                plot,
                verdict,
            )),
        ]
        .into_iter()
        .flatten(),
    )
}

/// The Chart | Table choice of a per-position result.
fn chart_table_switch(cx: &Cx, key: &str, now: ChartView, set: fn(&mut App, ChartView)) -> El<App> {
    ui::segmented(
        key,
        cx.text("sequencer.chart_or_table"),
        [cx.text("sequencer.chart"), cx.text("sequencer.table")],
    )
    .selected(Some(usize::from(now == ChartView::Table)))
    .on_select(move |s: &mut App, _, i| {
        set(
            s,
            if i == 1 {
                ChartView::Table
            } else {
                ChartView::Chart
            },
        );
    })
    .build(cx)
}

/// The room a table has in a section's group: the part's width less the insets round it.
fn table_w(cx: &Cx, width: f32) -> f32 {
    (width - 6.0 * Tokens::of(cx.theme()).inset).max(0.0)
}

/// Every position's Distinct, Entropy, Top character and Randomness.
fn positions_table(rows: &[PositionRow], width: f32, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let cols = [
        grid::Col::num(cx.text("sequencer.col.position"), 72.0),
        grid::Col::num(cx.text("sequencer.col.distinct"), 72.0).drops(2),
        grid::Col::text(cx.text("sequencer.col.entropy"), 168.0).drops(1),
        grid::Col::text(cx.text("sequencer.col.top"), 128.0).drops(3),
        grid::Col::fill(cx.text("sequencer.col.randomness"), 96.0),
    ];
    let lines = rows
        .iter()
        .map(|r| {
            grid::Line::new(
                format!("sequencer-char-row-{}", r.position),
                vec![
                    ui::text::figure(t, r.position.to_string()),
                    ui::text::figure(t, r.distinct.clone()),
                    ui::text::data_muted(t, r.entropy.clone()),
                    ui::text::data_muted(t, r.top.clone()),
                    ui::text::data_muted(t, r.randomness_words(cx.strings())),
                ],
            )
        })
        .collect();
    grid::Table::new(&ink, &cols)
        .fit(table_w(cx, width))
        .block("sequencer-chars-table", lines)
}

/// Every bit's share of ones and the share a uniform alphabet gives.
fn bits_table(rows: &[BitRow], width: f32, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let cols = [
        grid::Col::num(cx.text("sequencer.col.bit"), 72.0),
        grid::Col::text(cx.text("sequencer.col.ones"), 96.0),
        grid::Col::text(cx.text("sequencer.col.expected"), 96.0),
        grid::Col::fill(cx.text("sequencer.col.verdict"), 96.0),
    ];
    let lines = rows
        .iter()
        .map(|r| {
            grid::Line::new(
                format!("sequencer-bit-row-{}", r.bit),
                vec![
                    ui::text::figure(t, r.bit.to_string()),
                    ui::text::data_muted(t, r.ones.clone()),
                    ui::text::data_muted(t, r.expected.clone()),
                    ui::text::data_muted(
                        t,
                        cx.text(if r.biased {
                            "sequencer.biased"
                        } else {
                            "sequencer.fair"
                        })
                        .to_string(),
                    ),
                ],
            )
        })
        .collect();
    grid::Table::new(&ink, &cols)
        .fit(table_w(cx, width))
        .block("sequencer-bits-table", lines)
}

/// Bit level: the share of ones at each bit position of the token bit stream.
fn bits_section(report: &EntropyReport, sq: &State, width: f32, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let rows = bit_rows(report);
    let groups: Vec<Group> = report
        .bit_positions
        .iter()
        .take(MAX_RENDERED_POSITIONS)
        .zip(&rows)
        .map(|(b, r)| {
            let ink = if b.biased {
                t.colors.danger
            } else {
                t.colors.success
            };
            Group::one(
                cx.format("sequencer.bit.name", &[("n", &r.bit)]),
                (b.ones_ratio * 100.0).round() as u64,
                ink,
            )
            .unit("%")
            .note(cx.format("sequencer.bit.expected", &[("value", &r.expected)]))
        })
        .collect();
    let biased = report.bit_positions.iter().filter(|b| b.biased).count();
    let verdict = if biased == 0 {
        (
            Tone::Success,
            cx.text("sequencer.bit.none_lean").to_string(),
        )
    } else {
        (
            Tone::Warning,
            cx.format(
                "sequencer.bit.lean",
                &[("n", &biased), ("of", &report.bit_positions.len())],
            ),
        )
    };
    ui::form::section(
        cx,
        "sequencer-bits",
        cx.text("sequencer.bits"),
        None,
        [
            ui::form::inline(
                cx,
                "sequencer-bits-view-row",
                cx.text("sequencer.show"),
                cx.text("sequencer.bit.show_help"),
                chart_table_switch(cx, "sequencer-bits-chart-view", sq.bits_view, |s, v| {
                    s.sequencer.bits_view = v
                }),
            ),
            chart_row(
                cx,
                "sequencer-bits-row",
                cx.text("sequencer.bit.share"),
                cx.text("sequencer.bit.share_help"),
                if sq.bits_view == ChartView::Table {
                    bits_table(&rows, width, cx)
                } else {
                    chart::columns(
                        cx,
                        "sequencer-chart-bits",
                        &groups,
                        120.0,
                        cx.text("sequencer.bit.empty"),
                    )
                },
                verdict,
            ),
        ],
    )
}

/// The FIPS 140-2 tests, then the spectral, correlation and compression tests, each with what
/// its result means and (in its tooltip) how it is computed.
fn tests_section(report: &EntropyReport, width: f32, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let mut rows = fips_table_rows(cx.strings(), &report.fips);
    rows.extend(fips_table_rows(cx.strings(), &report.stream_tests));
    let cols = [
        grid::Col::text(cx.text("sequencer.col.test"), 88.0),
        grid::Col::text(cx.text("sequencer.col.result"), 128.0),
        grid::Col::num(cx.text("sequencer.col.statistic"), 80.0).drops(2),
        grid::Col::text(cx.text("sequencer.col.accepted"), 140.0).drops(1),
        grid::Col::fill(cx.text("sequencer.col.means"), 160.0),
    ];
    let table = grid::Table::new(&ink, &cols).fit(table_w(cx, width));
    let lines = rows
        .into_iter()
        .enumerate()
        .map(|(i, r)| {
            grid::Line::new(
                format!("sequencer-fips-row-{i}"),
                vec![
                    ui::text::body(t, r.label)
                        .max_lines(1)
                        .tooltip(r.method.clone()),
                    row().child(ui::tag(cx, r.status_label, r.tone)),
                    ui::text::figure(t, r.statistic),
                    ui::text::data_muted(t, r.bounds.clone()).tooltip(r.bounds),
                    ui::text::label(t, r.meaning)
                        .tooltip(r.method)
                        .max_lines(u32::MAX),
                ],
            )
        })
        .collect();
    ui::form::section(
        cx,
        "sequencer-tests",
        cx.text("sequencer.bit_tests"),
        Some(cx.text("sequencer.bit_tests.help")),
        [table.block("sequencer-fips-table", lines)],
    )
}

/// The header's sub-tabs (`panes::subtabs`).
pub fn subtabs(app: &App) -> Vec<ui::SubTab> {
    super::sections(
        "sequencer-mode",
        [
            app.text("sequencer.tab.live").as_str(),
            app.text("sequencer.tab.manual").as_str(),
        ],
        usize::from(app.sequencer.source == SourceMode::ManualLoad),
    )
}

/// The header's sub-tab at `index` was chosen.
pub fn select_section(app: &mut App, index: usize) {
    app.sequencer.source = if index == 0 {
        SourceMode::LiveCapture
    } else {
        SourceMode::ManualLoad
    };
    app.sequencer.open = None;
}

/// `120 of 200 sent, 118 tokens, 2 errors`, and whether it is still running.
fn progress_words(words: &Strings, p: &CaptureProgress) -> String {
    let key = if !p.done {
        "sequencer.progress.running"
    } else if p.stopped {
        "sequencer.progress.stopped"
    } else {
        "sequencer.progress.finished"
    };
    let tokens = words.plural(
        "sequencer.progress.tokens",
        p.tokens as f64,
        &[("n", &p.tokens)],
    );
    let errors = words.plural(
        "sequencer.progress.errors",
        p.errors as f64,
        &[("n", &p.errors)],
    );
    words.format(
        key,
        &[
            ("sent", &p.sent),
            ("total", &p.total),
            ("tokens", &tokens),
            ("errors", &errors),
        ],
    )
}

/// The analysis options: how samples are read before they are analysed. A change marks the
/// shown analysis stale, as an edit of the samples does.
fn options_panel(app: &App, cx: &Cx) -> El<App> {
    let sq = &app.sequencer;
    let tk = Tokens::of(cx.theme());
    let small = |key: &str, label: &str, value: &str, set: fn(&mut State, String), on: bool| {
        ui::field(cx, key, label, value.to_string())
            .on_change(move |s: &mut App, _, v| {
                set(&mut s.sequencer, v);
                mark_stale(s);
            })
            .disabled(!on)
            .build(cx)
            .w(button_w(&tk, "00000", false))
    };
    let check = |key: &str, label: &str, on: bool, flip: fn(&mut State)| {
        ui::checkbox(key.to_string(), label)
            .state(on)
            .on_change(move |s: &mut App, _, _| {
                flip(&mut s.sequencer);
                mark_stale(s);
            })
            .build(cx)
    };
    ui::popover_panel(
        "sequencer-options-panel",
        OPTIONS_KEY,
        cx.text("sequencer.options"),
    )
    .width(OPTIONS_W)
    .child(
        check(
            "sequencer-opt-base64",
            cx.text("sequencer.opt.base64"),
            sq.base64_decode,
            |s| s.base64_decode = !s.base64_decode,
        )
        .tooltip(cx.text("sequencer.opt.base64_tip")),
    )
    .child(check(
        "sequencer-opt-ignore-length",
        cx.text("sequencer.opt.ignore_length"),
        sq.ignore_length,
        |s| s.ignore_length = !s.ignore_length,
    ))
    .child(ui::form::field(
        cx,
        "sequencer-opt-deviation-field",
        cx.text("sequencer.opt.deviation_help"),
        small(
            "sequencer-opt-deviation",
            cx.text("sequencer.opt.deviation"),
            &sq.length_deviation,
            |s, v| s.length_deviation = v,
            sq.ignore_length,
        ),
    ))
    .child(check(
        "sequencer-opt-pad",
        cx.text("sequencer.opt.pad"),
        sq.pad,
        |s| s.pad = !s.pad,
    ))
    .child(
        ui::checkbox(
            "sequencer-opt-pad-start",
            cx.text("sequencer.opt.pad_start"),
        )
        .state(sq.pad_at_start)
        .disabled(!sq.pad)
        .on_change(|s: &mut App, _, _| {
            s.sequencer.pad_at_start = !s.sequencer.pad_at_start;
            mark_stale(s);
        })
        .build(cx),
    )
    .child(ui::form::field(
        cx,
        "sequencer-opt-pad-with-field",
        cx.text("sequencer.opt.pad_with"),
        small(
            "sequencer-opt-pad-with",
            cx.text("sequencer.opt.pad_with"),
            &sq.pad_with,
            |s, v| s.pad_with = v.chars().take(1).collect(),
            sq.pad,
        ),
    ))
    .on_reset(sq.options_changed(), |s: &mut App, _| {
        let d = State::default();
        let sq = &mut s.sequencer;
        sq.base64_decode = d.base64_decode;
        sq.ignore_length = d.ignore_length;
        sq.length_deviation = d.length_deviation;
        sq.pad = d.pad;
        sq.pad_at_start = d.pad_at_start;
        sq.pad_with = d.pad_with;
        mark_stale(s);
    })
    .on_close(|s: &mut App, _| s.sequencer.open = None)
    .build(cx)
}

fn mark_stale(app: &mut App) {
    if app.sequencer.analysis.is_some() {
        app.sequencer.report_stale = true;
    }
}

/// The live capture's form: the request, where its token is, and how many to collect.
fn live_capture_sections(app: &App, size: Size, cx: &Cx) -> Vec<El<App>> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let sq = &app.sequencer;
    let loc_idx = match sq.location_kind {
        LocationKind::Cookie => 0,
        LocationKind::Header => 1,
        LocationKind::BodyRegex => 2,
    };
    let loc_placeholder = match sq.location_kind {
        LocationKind::Cookie => "SESSIONID",
        LocationKind::Header => "X-CSRF-Token",
        LocationKind::BodyRegex => r#"name="csrf" value="([^"]+)""#,
    };

    let method_select = ui::select("sequencer-method", cx.text("ui.method"))
        .options(METHODS)
        .selected(Some(sq.method_idx))
        .open(sq.open == Some(Open::Method))
        .on_open(opener(Open::Method))
        .on_choose(|s: &mut App, i| s.sequencer.method_idx = i.min(METHODS.len() - 1))
        .build(cx);
    let url_field = ui::field(
        cx,
        "sequencer-url",
        cx.text("sequencer.url"),
        sq.url.clone(),
    )
    .placeholder("https://app.example/login")
    .on_change(|s: &mut App, _, v| s.sequencer.url = v)
    .build(cx)
    .w(0.0)
    .grow(1.0);
    let target = row()
        .w_full()
        .gap(tk.gap)
        .child(method_select.shrink(0.0))
        .child(url_field);

    let request = ui::form::section(
        cx,
        "sequencer-request",
        cx.text("sequencer.request"),
        Some(cx.text("sequencer.request.help")),
        [
            ui::form::stacked(
                cx,
                "sequencer-target-row",
                cx.text("sequencer.target"),
                "",
                target,
            ),
            ui::form::stacked(
                cx,
                "sequencer-headers-row",
                "Headers",
                cx.text("sequencer.headers.help"),
                ui::text_area(
                    "sequencer-headers",
                    cx.text("sequencer.headers.name"),
                    &sq.headers_text,
                )
                .placeholder("Cookie: sid=demo\nAccept: application/json")
                .mono()
                .height(tk.control_h * 3.0)
                .on_change(|s: &mut App, _, v: String| s.sequencer.headers_text = v)
                .build(cx),
            ),
            ui::form::stacked(
                cx,
                "sequencer-body-row",
                "Body",
                cx.text("sequencer.body.help"),
                ui::text_area(
                    "sequencer-body",
                    cx.text("sequencer.body.name"),
                    &sq.body_text,
                )
                .placeholder("user=demo&password=demo")
                .mono()
                .height(tk.control_h * 3.0)
                .on_change(|s: &mut App, _, v: String| s.sequencer.body_text = v)
                .build(cx),
            ),
        ],
    );

    let loc_select = ui::select("sequencer-loc-kind", cx.text("sequencer.location"))
        .options(LOCATION_KEYS.map(|k| cx.text(k)))
        .selected(Some(loc_idx))
        .open(sq.open == Some(Open::Location))
        .on_open(opener(Open::Location))
        .on_choose(|s: &mut App, i| {
            s.sequencer.location_kind = match i {
                1 => LocationKind::Header,
                2 => LocationKind::BodyRegex,
                _ => LocationKind::Cookie,
            };
        })
        .build(cx);
    let loc_input = ui::field(
        cx,
        "sequencer-loc-value",
        cx.text("sequencer.location.value"),
        sq.location_value.clone(),
    )
    .placeholder(loc_placeholder)
    .on_change(|s: &mut App, _, v| s.sequencer.location_value = v)
    .build(cx)
    .w_full();
    let location = ui::form::section(
        cx,
        "sequencer-location",
        "Token",
        None,
        [
            ui::form::stacked(
                cx,
                "sequencer-loc-kind-row",
                cx.text("sequencer.location.found_in"),
                cx.text("sequencer.location.found_help"),
                loc_select,
            ),
            ui::form::stacked(
                cx,
                "sequencer-loc-value-row",
                match sq.location_kind {
                    LocationKind::BodyRegex => "Regex",
                    _ => cx.text("ui.name"),
                },
                cx.text(match sq.location_kind {
                    LocationKind::Cookie => "sequencer.location.cookie_help",
                    LocationKind::Header => "sequencer.location.header_help",
                    LocationKind::BodyRegex => "sequencer.location.regex_help",
                }),
                loc_input,
            ),
        ],
    );

    let mut capture_rows = vec![
        ui::form::row(
            cx,
            "sequencer-count-row",
            size,
            cx.text("sequencer.count"),
            cx.format("sequencer.count.help", &[("max", &MAX_CAPTURE_REQUESTS)]),
            ui::field(
                cx,
                "sequencer-count",
                cx.text("sequencer.count"),
                sq.count_text.clone(),
            )
            .on_change(|s: &mut App, _, v| s.sequencer.count_text = v)
            .build(cx)
            .w(NUMBER_W),
        ),
        ui::form::row(
            cx,
            "sequencer-delay-row",
            size,
            cx.text("sequencer.delay"),
            cx.format("sequencer.delay.help", &[("max", &MAX_CAPTURE_DELAY_MS)]),
            ui::field(
                cx,
                "sequencer-delay",
                cx.text("sequencer.delay.name"),
                sq.delay_text.clone(),
            )
            .on_change(|s: &mut App, _, v| s.sequencer.delay_text = v)
            .build(cx)
            .w(NUMBER_W),
        ),
    ];
    if let Some(p) = &sq.progress {
        let ratio = if p.total > 0 {
            (p.sent as f32 / p.total as f32).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let mut progress = col()
            .key("sequencer-progress")
            .w_full()
            .pad_xy(0.0, tk.block)
            .gap(tk.gap)
            .child(
                ProgressBar::new("sequencer-progress-bar", cx.text("sequencer.progress.name"))
                    .value(Some(f64::from(ratio)))
                    .build(cx),
            )
            .child(
                ui::text::label(t, progress_words(cx.strings(), p)).key("sequencer-progress-words"),
            );
        if let Some(err) = &p.last_error {
            progress = progress.child(
                ui::form::error(
                    t,
                    "sequencer-capture-err",
                    &cx.format(
                        "sequencer.capture.last",
                        &[("error", &err.say(cx.strings()))],
                    ),
                )
                .w_full(),
            );
        }
        capture_rows.push(progress);
    }
    let capture = ui::form::section(
        cx,
        "sequencer-capture",
        cx.text("sequencer.capture"),
        None,
        capture_rows,
    );
    vec![request, location, capture]
}

fn samples_section(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let sq = &app.sequencer;
    let help = cx.text(if sq.source == SourceMode::LiveCapture {
        "sequencer.samples.help_live"
    } else {
        "sequencer.samples.help_manual"
    });
    ui::form::section(
        cx,
        "sequencer-samples-section",
        cx.text("sequencer.samples.section"),
        None,
        [ui::form::stacked(
            cx,
            "sequencer-samples-row",
            cx.text("sequencer.samples.tokens"),
            help,
            ui::text_area(
                "sequencer-samples-input",
                cx.text("sequencer.samples.name"),
                &sq.samples,
            )
            .placeholder(cx.text("sequencer.samples.one_per_line"))
            .mono()
            .height(tk.control_h * 5.0)
            .on_change(|s: &mut App, _, v: String| set_samples(s, v))
            .build(cx),
        )],
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use proxy::analyze_token_samples;

    #[test]
    fn options_read_from_the_popover_fields() {
        let mut sq = State::default();
        assert_eq!(sq.analysis_options(), AnalysisOptions::default());
        assert!(!sq.options_changed());
        sq.base64_decode = true;
        sq.ignore_length = true;
        sq.length_deviation = " 2 ".into();
        sq.pad = true;
        sq.pad_at_start = true;
        sq.pad_with = String::new();
        assert_eq!(
            sq.analysis_options(),
            AnalysisOptions {
                base64_decode: true,
                ignore_length_deviation: Some(2),
                pad: Some(Padding {
                    at_start: true,
                    with: '0'
                }),
            }
        );
        sq.length_deviation = "many".into();
        assert_eq!(sq.analysis_options().ignore_length_deviation, Some(0));
        assert!(sq.options_changed());
    }

    #[test]
    fn the_bit_tests_table_lists_the_stream_tests_after_fips() {
        let samples: Vec<String> = (0..200_u32)
            .map(|i| format!("{:08x}", i.wrapping_mul(2_654_435_761)))
            .collect();
        let report = analyze_token_samples(&samples);
        let names: Vec<&str> = fips_table_rows(&words(), &report.stream_tests)
            .iter()
            .map(|r| r.label)
            .collect();
        assert_eq!(names, ["Spectral", "Correlation", "Compression"]);
    }

    #[test]
    fn reports_show_no_nan_or_negative_figures_on_edge_samples() {
        let cases: [&[&str]; 4] = [
            &["a", "b"],
            &["aaaa", "aaaa"],
            &["x", "longer-token-1", "mid42"],
            &["é日", "é日x", "ü"],
        ];
        for case in cases {
            let samples: Vec<String> = case.iter().map(|s| s.to_string()).collect();
            let r = analyze_token_samples(&samples);
            let mut figures = vec![
                ("avg_length", r.avg_length),
                ("shannon", r.shannon_bits_per_char),
                ("effective_bits", r.effective_bits),
                ("monobit", r.monobit_ones_ratio),
            ];
            figures.extend(r.char_positions.iter().flat_map(|p| {
                [
                    ("char entropy", p.entropy_bits),
                    ("char max", p.max_bits),
                    ("char top", p.top_ratio),
                ]
            }));
            figures.extend(r.bit_positions.iter().flat_map(|b| {
                [
                    ("bit ones", b.ones_ratio),
                    ("bit expected", b.expected_ratio),
                ]
            }));
            figures.extend(r.fips.iter().map(|f| ("fips", f.statistic)));
            // A negative zero would be drawn as "-0.0 bits".
            for (name, v) in figures {
                assert!(
                    v.is_finite() && v >= 0.0 && v.is_sign_positive(),
                    "{case:?}: {name} = {v}"
                );
            }
        }
    }

    #[test]
    fn a_received_request_becomes_the_live_capture_request() {
        let temp = tempfile::tempdir().unwrap();
        let dir =
            crate::backend::workspace_catalog::create_workspace_dir(&temp.path().join("w"), "W")
                .unwrap();
        let mut app = App::new(&dir, true);
        let msg = Message {
            method: "POST".into(),
            url: "https://app.test/login".into(),
            host: "app.test".into(),
            request: "POST /login HTTP/1.1\r\nHost: app.test\r\nContent-Length: 9\r\nAccept: */*\r\nCookie: a=b\r\n\r\nuser=demo"
                .into(),
            response: Some(
                "HTTP/1.1 302 Found\r\nSet-Cookie: SESSIONID=x1; Path=/\r\n\r\nSet-Cookie: no=1".into(),
            ),
            ..Message::default()
        };
        crate::panes::message::send(
            &mut app,
            &mut Act::default(),
            Pane::Sequencer,
            &msg,
            crate::panes::message::Part::Response,
        );
        let sq = &app.sequencer;
        assert_eq!(sq.source, SourceMode::LiveCapture);
        assert_eq!(METHODS[sq.method_idx], "POST");
        assert_eq!(sq.url, "https://app.test/login");
        assert_eq!(sq.headers_text, "Accept: */*\nCookie: a=b");
        assert_eq!(sq.body_text, "user=demo");
        assert_eq!(sq.location_kind, LocationKind::Cookie);
        assert_eq!(sq.location_value, "SESSIONID");
        assert_eq!(
            app.shell.tabs[app.shell.active].focus,
            Pane::Sequencer.into()
        );

        // A location already chosen stays.
        app.sequencer.location_kind = LocationKind::Header;
        app.sequencer.location_value = "X-Token".into();
        receive(&mut app, &mut Act::default(), &msg);
        assert_eq!(app.sequencer.location_value, "X-Token");
        assert_eq!(app.sequencer.location_kind, LocationKind::Header);
    }

    #[test]
    fn a_decoded_body_loses_its_encoding_and_a_binary_one_is_refused() {
        let gzip = Message {
            method: "POST".into(),
            url: "https://app.test/login".into(),
            request: "POST /login HTTP/1.1\nContent-Encoding: gzip\nAccept: */*\n\nuser=demo"
                .into(),
            request_body: Some(vec![0x1f, 0x8b, 0x08, 0x00, 0xff]),
            ..Message::default()
        };
        let (_, headers, body, _) = capture_from_message(&gzip).unwrap();
        assert_eq!(headers, "Accept: */*");
        assert_eq!(body, "user=demo");

        let binary = Message {
            request: "POST /up HTTP/1.1\nAccept: */*\n\n[Binary body, 3 bytes]".into(),
            request_body: Some(vec![0x00, 0xff, 0xfe]),
            ..gzip
        };
        assert!(capture_from_message(&binary).is_err());
    }

    #[test]
    fn parse_samples_trims_and_skips_blank_lines() {
        let parsed = parse_samples("  tok1 \n\n  tok2\r\n   \ntok3 ");
        assert_eq!(parsed, vec!["tok1", "tok2", "tok3"]);
    }

    /// 200 fixed pseudo-random 32-character hex tokens (xorshift64*).
    fn random_tokens() -> Vec<String> {
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = || {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            state.wrapping_mul(0x2545_f491_4f6c_dd1d)
        };
        (0..200)
            .map(|_| format!("{:016x}{:016x}", next(), next()))
            .collect()
    }

    fn words() -> Strings {
        crate::i18n::catalogs().unwrap().strings_for::<&str>(&[])
    }

    fn card<'a>(cards: &'a [Card], key: &str) -> &'a Card {
        cards.iter().find(|c| c.key == key).unwrap()
    }

    #[test]
    fn a_clearly_random_token_set_reads_strong_in_every_card() {
        let tokens = random_tokens();
        let report = analyze_token_samples(&tokens);
        assert_eq!((report.sample_count, report.unique_count), (200, 200));
        assert_eq!(report.grade, "Strong");
        let cards = summary_cards(&words(), &report);
        let keys: Vec<&str> = cards.iter().map(|c| c.key).collect();
        assert_eq!(
            keys,
            ["bits", "shannon", "unique", "length", "ones", "tests"]
        );
        assert_eq!(card(&cards, "unique").figure, "200 of 200");
        assert_eq!(card(&cards, "unique").meaning, "No token repeats.");
        assert_eq!(card(&cards, "length").figure, "32");
        assert_eq!(card(&cards, "bits").tone, Tone::Success);
        assert_eq!(card(&cards, "ones").meaning, "Ones and zeros are balanced.");
        assert_eq!(card(&cards, "tests").figure, "7 of 7 passed");
        assert_eq!(card(&cards, "tests").meaning, "No statistical test failed.");
        assert_eq!(constant_positions(&report), 0);
        assert!(
            position_rows(&words(), &report)
                .iter()
                .all(|r| r.randomness.is_some_and(|p| p >= 50))
        );
        // 200 x 32 hex characters: every one of the 16 appears.
        let freq = char_frequency(&tokens);
        assert_eq!(freq.len(), 16);
        assert_eq!(freq.iter().map(|&(_, n)| n).sum::<usize>(), 200 * 32);
    }

    #[test]
    fn a_predictable_token_set_reads_weak_and_names_what_gives_it_away() {
        // A fixed prefix, then a counter; two tokens repeat.
        let mut tokens: Vec<String> = (0..100).map(|n| format!("sess-2024-{n:06}")).collect();
        tokens.push("sess-2024-000007".into());
        tokens.push("sess-2024-000008".into());
        let report = analyze_token_samples(&tokens);
        assert_eq!((report.sample_count, report.unique_count), (102, 100));
        assert_eq!(report.grade, "Weak");
        let cards = summary_cards(&words(), &report);
        assert_eq!(card(&cards, "bits").tone, Tone::Danger);
        assert_eq!(card(&cards, "unique").figure, "100 of 102");
        assert_eq!(card(&cards, "unique").tone, Tone::Danger);
        assert!(card(&cards, "unique").meaning.starts_with("2 repeated"));
        // "sess-2024-" never changes.
        assert!(constant_positions(&report) >= 10);
        assert!(
            position_rows(&words(), &report)[..10]
                .iter()
                .all(|r| r.randomness == Some(0))
        );
    }

    #[test]
    fn the_tables_carry_the_reports_values_for_the_fixed_token_sets() {
        for report in [
            analyze_token_samples(&random_tokens()),
            analyze_token_samples(
                &(0..100)
                    .map(|n| format!("sess-2024-{n:06}"))
                    .collect::<Vec<_>>(),
            ),
        ] {
            let rows = position_rows(&words(), &report);
            assert_eq!(rows.len(), report.char_positions.len());
            for (row, p) in rows.iter().zip(&report.char_positions) {
                assert_eq!(row.position, p.position);
                assert_eq!(row.distinct, p.distinct.to_string());
                assert_eq!(
                    row.entropy,
                    format!("{:.2} of {:.2} bits", p.entropy_bits, p.max_bits)
                );
                assert_eq!(
                    row.top,
                    format!(
                        "'{}' {} %",
                        p.top_char,
                        (p.top_ratio * 100.0).round() as u32
                    )
                );
                assert!(row.randomness.is_some_and(|r| r <= 100));
            }
            let bits = bit_rows(&report);
            assert_eq!(bits.len(), report.bit_positions.len());
            for (row, b) in bits.iter().zip(&report.bit_positions) {
                assert_eq!(row.bit, b.bit + 1);
                assert_eq!(row.ones, format!("{:.1} %", b.ones_ratio * 100.0));
                assert_eq!(row.expected, format!("{:.1} %", b.expected_ratio * 100.0));
                assert_eq!(row.biased, b.biased);
            }
        }
        // The counter set's fixed prefix: 10 positions, one character, 0 % random.
        let report = analyze_token_samples(
            &(0..100)
                .map(|n| format!("sess-2024-{n:06}"))
                .collect::<Vec<_>>(),
        );
        let rows = position_rows(&words(), &report);
        assert_eq!(rows[0].distinct, "1");
        assert_eq!(rows[0].top, "'s' 100 %");
        assert_eq!(rows[0].randomness_words(&words()), "0 %");
    }

    #[test]
    fn a_position_seen_in_one_token_says_so_and_stays_out_of_the_verdicts() {
        let report = analyze_token_samples(&["abc".to_string(), "abcdef".to_string()]);
        let rows = position_rows(&words(), &report);
        assert_eq!(rows.len(), 6);
        for r in &rows[..3] {
            assert_eq!(r.randomness, Some(0));
        }
        for r in &rows[3..] {
            assert_eq!(r.randomness, None);
            assert_eq!(r.randomness_words(&words()), "1 sample");
        }
        // Only the three positions two tokens share can be called fixed.
        assert_eq!(constant_positions(&report), 3);
    }

    #[test]
    fn characters_are_counted_over_the_tokens_as_captured() {
        let tokens: Vec<String> = ["ab", "ba", "aa"].map(String::from).to_vec();
        assert_eq!(char_frequency(&tokens), [('a', 4), ('b', 2)]);
        assert!(char_frequency(&[]).is_empty());
    }

    #[test]
    fn every_test_says_how_it_is_computed_and_what_each_result_means() {
        for test in [
            "monobit",
            "poker",
            "runs",
            "long_run",
            "spectral",
            "correlation",
            "compression",
        ] {
            assert!(!test_method(test).is_empty(), "{test}");
            for status in [
                FipsStatus::Pass,
                FipsStatus::Fail,
                FipsStatus::InsufficientData,
            ] {
                assert!(!test_meaning(test, status).is_empty(), "{test} {status:?}");
            }
        }
    }

    #[test]
    fn too_few_bits_say_the_tests_did_not_run() {
        let report = analyze_token_samples(&["ab12".to_string(), "cd34".to_string()]);
        let cards = summary_cards(&words(), &report);
        assert_eq!(card(&cards, "tests").figure, "Not run");
        assert_eq!(card(&cards, "tests").tone, Tone::Neutral);
    }

    #[test]
    fn weak_sequential_tokens_analyze_as_weak() {
        let samples: Vec<String> = (1000..1050).map(|n| n.to_string()).collect();
        let report = analyze_token_samples(&samples);
        assert_eq!(report.sample_count, 50);
        assert_eq!(report.grade, "Weak");
        assert_eq!(grade_tone(&report.grade), Tone::Danger);
        assert!(!report.findings.is_empty());
    }

    #[test]
    fn high_entropy_hex_tokens_produce_fips_table_rows() {
        // Deterministic pseudo-random 32-char hex tokens (LCG/xorshift64*) with plenty of bits.
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next_u64 = || {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            state.wrapping_mul(0x2545_f491_4f6c_dd1d)
        };
        let mut samples = Vec::with_capacity(200);
        for _ in 0..200 {
            let a = next_u64();
            let b = next_u64();
            samples.push(format!("{a:016x}{b:016x}"));
        }
        let report = analyze_token_samples(&samples);
        assert_eq!(report.sample_count, 200);
        assert_eq!(report.unique_count, 200);
        assert!(report.effective_bits > 100.0);
        assert!(!report.char_positions.is_empty());
        assert!(!report.bit_positions.is_empty());

        let rows = fips_table_rows(&words(), &report.fips);
        let labels: Vec<&str> = rows.iter().map(|r| r.label).collect();
        assert_eq!(labels, vec!["Monobit", "Poker", "Runs", "Long run"]);
        assert!(
            rows.iter()
                .all(|r| r.status_label == "Pass" && r.tone == Tone::Success)
        );
    }

    #[test]
    fn capture_request_and_token_location_validation() {
        let req = build_capture_request(
            "POST",
            "https://lab.example/token",
            "X-Test: 1\nContent-Length: 999\nAccept: application/json",
            "{\"grant\":\"demo\"}",
        )
        .unwrap();
        assert_eq!(req.method, "POST");
        assert_eq!(req.headers.get("x-test"), Some("1"));
        assert_eq!(req.headers.get("content-length"), None);
        assert_eq!(req.body, b"{\"grant\":\"demo\"}");

        assert!(build_capture_request("GET", "not-a-url", "", "").is_err());
        assert!(build_token_location(LocationKind::Cookie, "SESSIONID").is_ok());
        assert!(build_token_location(LocationKind::BodyRegex, "csrf=([a-z0-9]+)").is_ok());
        assert!(build_token_location(LocationKind::BodyRegex, "no-group").is_err());
    }
}
