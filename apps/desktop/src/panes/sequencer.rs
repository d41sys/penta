//! Sequencer pane: live scoped/paced token capture streaming progress over `Proxy<App>`,
//! manual token loading, and Shannon + FIPS 140-2 + character/bit-level entropy analysis.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use penta_core::HeaderList;
use penta_proxy::replay::{ReplayOptions, replay_with_options};
use penta_proxy::sequencer::{AnalysisOptions, Padding, analyze_token_samples_with};
use penta_proxy::{
    CompiledTokenLocation, EntropyReport, FipsStatus, FipsTestResult, ReplayError, ReplayRequest,
    TokenLocation, ToolSource,
};
use weft::kit::{Banner, Checkbox, MenuOption, Tone};
use weft::{Act, Align, Builtin, Cx, El, col, el, row};

use crate::App;
use crate::panes::Pane;
use crate::panes::message::Message;
use crate::ui::{self, FadeScroll, Item, Kind, Size, Tokens, space};

const MAX_CAPTURE_REQUESTS: usize = 5_000;
const MAX_CAPTURE_DELAY_MS: u64 = 10_000;
const MAX_CONSECUTIVE_CAPTURE_ERRORS: usize = 5;
const MAX_RENDERED_POSITIONS: usize = 128;

const METHODS: [&str; 7] = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
const LOCATION_LABELS: [&str; 3] = [
    "Set-Cookie value",
    "Response header",
    "Body regex (capture group 1)",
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportTab {
    Summary,
    Fips,
    Chars,
    Bits,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Open {
    Method,
    Location,
    ReportTab,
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
    pub last_error: Option<String>,
    pub done: bool,
    pub stopped: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FipsRowData {
    pub label: &'static str,
    pub status_label: &'static str,
    pub tone: Tone,
    pub statistic: String,
    pub bounds: String,
    pub detail: String,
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
    report: Option<EntropyReport>,
    /// The samples changed after `report` was made.
    report_stale: bool,
    report_tab: ReportTab,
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
            report: None,
            report_stale: false,
            report_tab: ReportTab::Summary,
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

pub fn parse_headers(text: &str) -> Result<HeaderList, String> {
    let mut headers = HeaderList::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(format!(
                "Header line {}: use 'Name: Value' format.",
                idx + 1
            ));
        };
        let name = name.trim();
        if name.is_empty() || name.contains(char::is_whitespace) {
            return Err(format!(
                "Header line {}: '{name}' is not a valid header name.",
                idx + 1
            ));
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
) -> Result<ReplayRequest, String> {
    let url = url.trim();
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err(
            "Enter a target URL starting with http:// or https://, e.g. https://app.example/login."
                .to_string(),
        );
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
) -> Result<CompiledTokenLocation, String> {
    let value = raw.trim();
    if value.is_empty() {
        return Err(match kind {
            LocationKind::Cookie => "Enter the Set-Cookie name carrying the token.".to_string(),
            LocationKind::Header => {
                "Enter the response header name carrying the token.".to_string()
            }
            LocationKind::BodyRegex => {
                "Enter a regex with one capture group around the token.".to_string()
            }
        });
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
    CompiledTokenLocation::new(loc)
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

pub fn fips_table_rows(tests: &[FipsTestResult]) -> Vec<FipsRowData> {
    tests
        .iter()
        .map(|t| {
            let (status_label, tone) = match t.status {
                FipsStatus::Pass => ("Pass", Tone::Success),
                FipsStatus::Fail => ("Fail", Tone::Danger),
                FipsStatus::InsufficientData => ("Insufficient data", Tone::Neutral),
            };
            let statistic = if t.status == FipsStatus::InsufficientData {
                "—".to_string()
            } else {
                format!("{:.2}", t.statistic)
            };
            FipsRowData {
                label: fips_label(&t.test),
                status_label,
                tone,
                statistic,
                bounds: t.bounds.clone(),
                detail: t.detail.clone(),
            }
        })
        .collect()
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
        app.toast(Tone::Danger, "Add at least 2 tokens, one per line.");
        return;
    }
    let report = analyze_token_samples_with(&list, &app.sequencer.analysis_options());
    let tone = grade_tone(&report.grade);
    let summary = format!(
        "Entropy: {} ({:.1} effective bits from {} tokens).",
        report.grade, report.effective_bits, report.sample_count
    );
    app.sequencer.report = Some(report);
    app.sequencer.report_stale = false;
    app.toast(tone, summary);
}

fn start_capture(app: &mut App) {
    if app.sequencer.active_capture_id.is_some() {
        return;
    }
    let (Some(host), Some(ui)) = (app.host.clone(), app.ui.clone()) else {
        app.toast(Tone::Danger, "No workspace is open.");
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
            app.toast(Tone::Danger, err);
            return;
        }
    };
    let extractor =
        match build_token_location(app.sequencer.location_kind, &app.sequencer.location_value) {
            Ok(ext) => ext,
            Err(err) => {
                app.toast(Tone::Danger, err);
                return;
            }
        };
    let count: usize = match app.sequencer.count_text.trim().parse::<usize>() {
        Ok(n) if (1..=MAX_CAPTURE_REQUESTS).contains(&n) => n,
        _ => {
            app.toast(
                Tone::Danger,
                format!("Request count must be between 1 and {MAX_CAPTURE_REQUESTS}."),
            );
            return;
        }
    };
    let delay_ms: u64 = match app.sequencer.delay_text.trim().parse::<u64>() {
        Ok(ms) if ms <= MAX_CAPTURE_DELAY_MS => ms,
        _ => {
            app.toast(
                Tone::Danger,
                format!("Delay ms must be between 0 and {MAX_CAPTURE_DELAY_MS}."),
            );
            return;
        }
    };

    let capture_id = NEXT_CAPTURE_ID.fetch_add(1, Ordering::Relaxed);
    let stop = Arc::new(AtomicBool::new(false));
    if let Ok(mut stops) = host.sequencer_stops.lock() {
        stops.insert(capture_id, Arc::clone(&stop));
    } else {
        app.toast(Tone::Danger, "Sequencer state lock is unavailable.");
        return;
    }

    app.sequencer.active_capture_id = Some(capture_id);
    app.sequencer.report = None;
    app.sequencer.progress = Some(CaptureProgress {
        total: count,
        sent: 0,
        tokens: 0,
        errors: 0,
        last_error: None,
        done: false,
        stopped: false,
    });

    let delay = Duration::from_millis(delay_ms);
    let task_host = Arc::clone(&host);
    host.runtime().spawn(async move {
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
            if let Some(h) = &target_host {
                pacer.acquire(h).await;
            }
            let outcome = replay_with_options(
                &request,
                &policy,
                &host.store,
                ReplayOptions {
                    blobs: Some(&host.blobs),
                    bus: Some(&host.bus),
                    tool_source: ToolSource::Sequencer,
                    ..ReplayOptions::default()
                },
            )
            .await;

            sent += 1;
            let mut extracted: Option<String> = None;
            let mut err_msg: Option<String> = None;
            let mut fatal = false;

            match outcome {
                Ok(resp) => {
                    if let Some(h) = &target_host {
                        pacer.record_status(h, resp.status_code);
                    }
                    consecutive_errors = 0;
                    extracted = extractor.extract(&resp.headers, &resp.body_utf8);
                    if extracted.is_some() {
                        tokens += 1;
                    } else {
                        errors += 1;
                        err_msg = Some(format!(
                            "Response #{} (HTTP {}) had no token at the chosen location.",
                            resp.traffic_id, resp.status_code
                        ));
                    }
                }
                Err(err) => {
                    consecutive_errors += 1;
                    errors += 1;
                    fatal = matches!(
                        err,
                        ReplayError::InvalidUrl(..) | ReplayError::PolicyDenied(_)
                    ) || consecutive_errors >= MAX_CONSECUTIVE_CAPTURE_ERRORS;
                    err_msg = Some(err.to_string());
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
                let options = app.sequencer.analysis_options();
                app.sequencer.report = Some(analyze_token_samples_with(&list, &options));
                app.sequencer.report_stale = false;
            }
        });
    });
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
        app.toast(Tone::Neutral, "Stopping Sequencer capture…");
    }
}

fn clear_samples(app: &mut App) {
    app.sequencer.samples.clear();
    app.sequencer.report = None;
    app.sequencer.progress = None;
}

// ---- Receiving a message ------------------------------------------------------------------

type Capture = (usize, String, String, Option<String>);

/// What a received request gives the live capture: the method's index, the header lines (Host
/// and framing headers left out: the URL and the engine set them), the body, and the name of
/// the first cookie the response sets, when it sets one. The request is
/// [`super::intruder::editable_request`]'s: a decoded body loses its `Content-Encoding`, and a
/// body text cannot hold is refused with the reason.
fn capture_from_message(msg: &Message) -> Result<Capture, String> {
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
            app.toast(Tone::Warning, format!("Not sent to Sequencer: {why}"));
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
        app.toast(
            Tone::Warning,
            "Sequencer is capturing: stop the capture before loading another request.",
        );
    }
    app.open_pane(act, Pane::Sequencer);
}

// ---- Sizing helpers -----------------------------------------------------------------------

/// A number field's width.
const NUMBER_W: f32 = 96.0;
/// The figures column of the overall result.
const METRIC_W: f32 = 160.0;

fn button_w(tk: &Tokens, label: &str, icon: bool) -> f32 {
    let glyph = if icon { tk.icon + space::SM } else { 0.0 };
    ui::text_w(tk.text.body.size, label) + 2.0 * space::MD + glyph
}

fn opener(which: Open) -> impl Fn(&mut App, bool) + 'static {
    move |s: &mut App, open: bool| s.sequencer.open = open.then_some(which)
}

// ---- View ---------------------------------------------------------------------------------

/// The island header's actions (`panes::header_actions`): none; the pane's actions are at the
/// end of its one toolbar.
pub fn header_actions(_app: &App, _cx: &Cx) -> Vec<El<App>> {
    Vec::new()
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let width = app.pane_width(cx, Pane::Sequencer);
    let size = Size::of(width);
    let sq = &app.sequencer;

    let mut sections = Vec::new();
    if sq.source == SourceMode::LiveCapture {
        sections.extend(live_capture_sections(app, size, cx));
    }
    sections.push(samples_section(app, cx));

    let mut scroll = col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "sequencer-scroll", ui::Surface::Island)
        .child(
            col()
                .w_full()
                .shrink(0.0)
                .pad_xy(tk.inset, space::LG)
                .child(ui::form::sections("sequencer-sections", sections)),
        );
    if let Some(report) = &sq.report {
        scroll = scroll.child(results_section(app, report, size, cx));
    }

    col()
        .key("sequencer-pane")
        .w_full()
        .h_full()
        .child(toolbar(app, width, cx))
        .child(ui::divider(t))
        .child(scroll)
}

/// The header's sub-tabs (`panes::subtabs`).
pub fn subtabs(app: &App) -> Vec<super::SubTab> {
    super::sections(
        "sequencer-mode",
        ["Live capture", "Manual load"],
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
fn progress_words(p: &CaptureProgress) -> String {
    let state = if !p.done {
        ""
    } else if p.stopped {
        ", stopped"
    } else {
        ", finished"
    };
    format!(
        "{} of {} sent, {} token{}, {} error{}{state}",
        p.sent,
        p.total,
        p.tokens,
        if p.tokens == 1 { "" } else { "s" },
        p.errors,
        if p.errors == 1 { "" } else { "s" },
    )
}

fn toolbar(app: &App, width: f32, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let sq = &app.sequencer;
    let running = sq.active_capture_id.is_some();
    let live = sq.source == SourceMode::LiveCapture;
    let count = parse_samples(&sq.samples).len();
    let words = match (&sq.progress, live) {
        (Some(p), true) => progress_words(p),
        _ => format!("{count} sample{}", if count == 1 { "" } else { "s" }),
    };
    let words_w = ui::text_w(tk.text.label.size, &words);

    let mut tb = ui::toolbar("sequencer-toolbar", width).start(
        Item::new(
            ui::text::label(t, words.clone())
                .key("sequencer-status")
                .label(words.clone()),
            words_w,
        )
        .fold(1, MenuOption::new(words).disabled(true)),
    );

    let clear_btn = ui::button(cx, "sequencer-clear", "Clear", Kind::Ghost)
        .icon(Builtin::Trash)
        .disabled(running || sq.samples.is_empty())
        .on_press(|s: &mut App, _| clear_samples(s))
        .build(cx)
        .tooltip("Empty the samples and the analysis");
    tb = tb.end(
        Item::new(clear_btn, button_w(&tk, "Clear", true)).fold(
            2,
            MenuOption::new("Clear samples")
                .disabled(running || sq.samples.is_empty())
                .on_press(|s: &mut App, _| clear_samples(s)),
        ),
    );

    // One primary: Start capture while capturing is the job, Analyze otherwise.
    let analyze_kind = if live && (running || count < 2) {
        Kind::Quiet
    } else {
        Kind::Primary
    };
    let options_open = sq.open == Some(Open::Options);
    let options_btn = ui::icon_button(cx, OPTIONS_KEY, "Analysis options", Builtin::Settings)
        .selected(options_open || sq.options_changed())
        .expanded(options_open)
        .on_press(move |s: &mut App, _| {
            s.sequencer.open = (!options_open).then_some(Open::Options);
        })
        .build(cx)
        .tooltip("Base64 decoding, length deviation and padding before the analysis")
        .children(options_open.then(|| options_panel(app, cx)));
    tb = tb.end(
        Item::new(options_btn, tk.control_h).fold(
            2,
            MenuOption::new("Analysis options")
                .on_press(|s: &mut App, _| s.sequencer.open = Some(Open::Options)),
        ),
    );
    let analyze_btn = ui::button(cx, "sequencer-analyze", "Analyze", analyze_kind)
        .icon(Builtin::TrendingUp)
        .disabled(running || count < 2)
        .on_press(|s: &mut App, _| analyze(s))
        .build(cx)
        .tooltip("At least 2 samples; 100 or more for the FIPS 140-2 tests");
    tb = tb.end(Item::new(analyze_btn, button_w(&tk, "Analyze", true)));

    if live {
        if running {
            let stop_btn = ui::button(cx, "sequencer-stop", "Stop capture", Kind::Danger)
                .icon(Builtin::CircleX)
                .on_press(|s: &mut App, _| stop_capture(s))
                .build(cx);
            tb = tb.end(Item::new(stop_btn, button_w(&tk, "Stop capture", true)));
        } else {
            let kind = if analyze_kind == Kind::Primary {
                Kind::Quiet
            } else {
                Kind::Primary
            };
            let start_btn = ui::button(cx, "sequencer-start", "Start capture", kind)
                .icon(Builtin::Play)
                .disabled(app.host.is_none())
                .on_press(|s: &mut App, _| start_capture(s))
                .build(cx);
            tb = tb.end(Item::new(start_btn, button_w(&tk, "Start capture", true)));
        }
    }
    tb.build(app, cx)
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
        Checkbox::new(key.to_string(), label)
            .state(on)
            .on_change(move |s: &mut App, _, _| {
                flip(&mut s.sequencer);
                mark_stale(s);
            })
            .build(cx)
    };
    ui::popover_panel("sequencer-options-panel", OPTIONS_KEY, "Analysis options")
        .width(OPTIONS_W)
        .child(
            check(
                "sequencer-opt-base64",
                "Base64-decode before analysing",
                sq.base64_decode,
                |s| s.base64_decode = !s.base64_decode,
            )
            .tooltip("Analyse the bytes each Base64 or Base64URL token holds, not its characters"),
        )
        .child(check(
            "sequencer-opt-ignore-length",
            "Leave out tokens of unusual length",
            sq.ignore_length,
            |s| s.ignore_length = !s.ignore_length,
        ))
        .child(ui::form::field(
            cx,
            "sequencer-opt-deviation-field",
            "Most characters from the usual length",
            small(
                "sequencer-opt-deviation",
                "Length deviation",
                &sq.length_deviation,
                |s, v| s.length_deviation = v,
                sq.ignore_length,
            ),
        ))
        .child(check(
            "sequencer-opt-pad",
            "Pad short tokens",
            sq.pad,
            |s| s.pad = !s.pad,
        ))
        .child(
            Checkbox::new("sequencer-opt-pad-start", "Pad at the start")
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
            "Padding character",
            small(
                "sequencer-opt-pad-with",
                "Padding character",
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
    if app.sequencer.report.is_some() {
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

    let method_select = ui::select("sequencer-method", "Method")
        .options(METHODS)
        .selected(Some(sq.method_idx))
        .open(sq.open == Some(Open::Method))
        .on_open(opener(Open::Method))
        .on_choose(|s: &mut App, i| s.sequencer.method_idx = i.min(METHODS.len() - 1))
        .build(cx);
    let url_field = ui::field(cx, "sequencer-url", "Target URL", sq.url.clone())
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
        "Request",
        Some(
            "Every request passes the workspace scope and egress pacing, and is logged in History.",
        ),
        [
            ui::form::stacked(cx, "sequencer-target-row", "Target", "", target),
            ui::form::stacked(
                cx,
                "sequencer-headers-row",
                "Headers",
                "Name: Value, one per line.",
                ui::text_area(
                    "sequencer-headers",
                    "Capture request headers",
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
                "Optional.",
                ui::text_area("sequencer-body", "Capture request body", &sq.body_text)
                    .placeholder("user=demo&password=demo")
                    .mono()
                    .height(tk.control_h * 3.0)
                    .on_change(|s: &mut App, _, v: String| s.sequencer.body_text = v)
                    .build(cx),
            ),
        ],
    );

    let loc_select = ui::select("sequencer-loc-kind", "Token location")
        .options(LOCATION_LABELS)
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
        "Token name or regex",
        sq.location_value.clone(),
    )
    .placeholder(loc_placeholder)
    .on_change(|s: &mut App, _, v| s.sequencer.location_value = v)
    .build(cx)
    .w(METRIC_W * 1.5);
    let location = ui::form::section(
        cx,
        "sequencer-location",
        "Token",
        None,
        [
            ui::form::row(
                cx,
                "sequencer-loc-kind-row",
                size,
                "Found in",
                "Where each response carries the token.",
                loc_select,
            ),
            ui::form::row(
                cx,
                "sequencer-loc-value-row",
                size,
                match sq.location_kind {
                    LocationKind::BodyRegex => "Regex",
                    _ => "Name",
                },
                match sq.location_kind {
                    LocationKind::Cookie => "The cookie's name.",
                    LocationKind::Header => "The header's name.",
                    LocationKind::BodyRegex => "Capture group 1 is the token.",
                },
                loc_input,
            ),
        ],
    );

    let mut capture_rows = vec![
        ui::form::row(
            cx,
            "sequencer-count-row",
            size,
            "Requests",
            format!("How many to send, 1 to {MAX_CAPTURE_REQUESTS}."),
            ui::field(cx, "sequencer-count", "Requests", sq.count_text.clone())
                .on_change(|s: &mut App, _, v| s.sequencer.count_text = v)
                .build(cx)
                .w(NUMBER_W),
        ),
        ui::form::row(
            cx,
            "sequencer-delay-row",
            size,
            "Delay",
            format!("Milliseconds between requests, at most {MAX_CAPTURE_DELAY_MS}."),
            ui::field(cx, "sequencer-delay", "Delay ms", sq.delay_text.clone())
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
            .child(meter_bar(ratio, t.colors.accent, cx))
            .child(ui::text::label(t, progress_words(p)).key("sequencer-progress-words"));
        if let Some(err) = &p.last_error {
            progress = progress.child(
                Banner::callout("sequencer-capture-err", Tone::Warning, err.clone())
                    .title("Last capture warning")
                    .build(cx),
            );
        }
        capture_rows.push(progress);
    }
    let capture = ui::form::section(cx, "sequencer-capture", "Capture", None, capture_rows);
    vec![request, location, capture]
}

fn samples_section(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let sq = &app.sequencer;
    let count = parse_samples(&sq.samples).len();
    let help = if sq.source == SourceMode::LiveCapture {
        "Captured tokens land here. You can also paste more."
    } else {
        "Paste session IDs, CSRF or reset tokens, one per line: at least 2, 100 or more for the FIPS 140-2 tests."
    };
    ui::form::section(
        cx,
        "sequencer-samples-section",
        "Token samples",
        None,
        [ui::form::stacked(
            cx,
            "sequencer-samples-row",
            &format!("{count} sample{}", if count == 1 { "" } else { "s" }),
            help,
            ui::text_area(
                "sequencer-samples-input",
                "Sequencer token samples",
                &sq.samples,
            )
            .placeholder("One token per line")
            .mono()
            .height(tk.control_h * 5.0)
            .on_change(|s: &mut App, _, v: String| {
                let sq = &mut s.sequencer;
                if sq.active_capture_id.is_none() && sq.samples != v {
                    sq.samples = v;
                    // The report describes the samples as they were; it stays (removing it
                    // under the caret would move the page) until Analyze runs again.
                    sq.report_stale = sq.report.is_some();
                }
            })
            .build(cx),
        )],
    )
}

/// A label and its figure, one line of the overall result.
fn metric(t: &weft::Theme, key: &str, label: &str, figure: String) -> El<App> {
    row()
        .key(key.to_string())
        .w_full()
        .gap(space::LG)
        .child(ui::text::label(t, label).w(0.0).grow(1.0).min_w(0.0))
        .child(
            ui::text::figure(t, figure.clone())
                .tooltip(figure)
                .w(0.0)
                .grow(1.0)
                .min_w(0.0),
        )
}

fn results_section(app: &App, report: &EntropyReport, size: Size, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let sq = &app.sequencer;
    let tone = grade_tone(&report.grade);

    const TABS: [&str; 4] = ["Findings", "Bit tests", "Characters", "Bits"];
    let tab_idx = match sq.report_tab {
        ReportTab::Summary => 0,
        ReportTab::Fips => 1,
        ReportTab::Chars => 2,
        ReportTab::Bits => 3,
    };
    let tabs = ui::segmented("sequencer-report-tab", "Report view", TABS)
        .selected(Some(tab_idx))
        .on_select(|s: &mut App, _, i| {
            s.sequencer.report_tab = match i {
                1 => ReportTab::Fips,
                2 => ReportTab::Chars,
                3 => ReportTab::Bits,
                _ => ReportTab::Summary,
            };
            s.sequencer.open = None;
        })
        .fold(
            size,
            sq.open == Some(Open::ReportTab),
            opener(Open::ReportTab),
        )
        .build(cx);

    let verdict = row()
        .key("sequencer-verdict")
        .w_full()
        .gap(tk.gap)
        .child(
            ui::tag(cx, report.grade.clone(), tone)
                .key("sequencer-grade")
                .label(format!("Entropy rating: {}", report.grade)),
        )
        .child(
            ui::text::body(t, report.verdict.clone())
                .w(0.0)
                .grow(1.0)
                .min_w(0.0),
        );
    let metrics = col()
        .key("sequencer-metrics")
        .w_full()
        .max_w(METRIC_W * 3.5)
        .gap(space::XS)
        .child(metric(
            t,
            "sequencer-metric-bits",
            "Effective bits",
            format!("{:.1}", report.effective_bits),
        ))
        .child(metric(
            t,
            "sequencer-metric-shannon",
            "Shannon bits per character",
            format!("{:.2}", report.shannon_bits_per_char),
        ))
        .child(metric(
            t,
            "sequencer-metric-unique",
            "Unique tokens",
            format!("{} of {}", report.unique_count, report.sample_count),
        ))
        .child(metric(
            t,
            "sequencer-metric-length",
            "Length",
            if report.min_length == report.max_length {
                report.min_length.to_string()
            } else {
                format!("{} to {}", report.min_length, report.max_length)
            },
        ))
        .child(metric(
            t,
            "sequencer-metric-alphabet",
            "Alphabet",
            report.alphabet.clone(),
        ))
        .child(metric(
            t,
            "sequencer-metric-ones",
            "Ones in the bit stream",
            format!(
                "{:.1}% of {}",
                report.monobit_ones_ratio * 100.0,
                report.bit_stream_len
            ),
        ));

    let detail = match sq.report_tab {
        ReportTab::Summary => summary_findings_view(report, cx),
        ReportTab::Fips => fips_table_view(&report.fips, &report.stream_tests, cx),
        ReportTab::Chars => char_positions_view(report, cx),
        ReportTab::Bits => bit_positions_view(report, cx),
    };

    col()
        .key("sequencer-results")
        .w_full()
        .shrink(0.0)
        .child(ui::divider(t))
        .child(ui::section_header(
            cx,
            "sequencer-results-head",
            "Analysis",
            sq.report_stale.then(|| {
                ui::text::label(t, "Samples changed: press Analyze to update")
                    .key("sequencer-report-stale")
                    .color(t.colors.warning)
            }),
        ))
        .child(
            col()
                .key("sequencer-overall")
                .w_full()
                .pad_xy(tk.inset, tk.block)
                .gap(tk.block)
                .child(verdict)
                .child(metrics),
        )
        .child(ui::section_header(
            cx,
            "sequencer-detail-head",
            "Tests",
            [tabs],
        ))
        .child(detail)
}

fn summary_findings_view(report: &EntropyReport, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let mut out = col()
        .key("sequencer-summary-findings")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.block)
        .gap(tk.gap);
    if report.findings.is_empty() {
        return out
            .child(ui::text::body(t, "No entropy anomalies flagged.").color(t.colors.text_muted));
    }
    for (i, msg) in report.findings.iter().enumerate() {
        out = out.child(ui::text::body(t, msg.clone()).key(format!("sequencer-finding-{i}")));
    }
    out
}

/// A table head of `(title, width, numeric)`; a width of 0 grows.
fn table_head(t: &weft::Theme, cols: &[(&str, f32, bool)]) -> El<App> {
    let tk = Tokens::of(t);
    let mut head = row()
        .w_full()
        .h(tk.row_h)
        .pad_xy(tk.inset, 0.0)
        .gap(tk.gap)
        .align(Align::Center);
    for &(title, w, numeric) in cols {
        let mut cell = ui::text::label(t, title);
        if numeric {
            cell = cell.text_align(weft::TextAlign::End);
        }
        head = head.child(if w > 0.0 {
            cell.w(w).shrink(0.0)
        } else {
            cell.w(0.0).grow(1.0).min_w(0.0)
        });
    }
    col().w_full().child(head).child(ui::divider(t))
}

/// A table row on the inset, a hairline under it.
fn table_row(t: &weft::Theme, key: String) -> El<App> {
    let tk = Tokens::of(t);
    row()
        .key(key)
        .w_full()
        .h(tk.row_h)
        .pad_xy(tk.inset, 0.0)
        .gap(tk.gap)
        .align(Align::Center)
}

/// The FIPS 140-2 tests, then the spectral, correlation and compression tests.
fn fips_table_view(fips: &[FipsTestResult], stream: &[FipsTestResult], cx: &Cx) -> El<App> {
    let t = cx.theme();
    let mut rows = fips_table_rows(fips);
    rows.extend(fips_table_rows(stream));
    const W: [f32; 4] = [88.0, 128.0, 80.0, 140.0];
    let mut out = col()
        .key("sequencer-fips-table")
        .w_full()
        .shrink(0.0)
        .child(table_head(
            t,
            &[
                ("Test", W[0], false),
                ("Result", W[1], false),
                ("Statistic", W[2], true),
                ("Accepted", W[3], false),
                ("Detail", 0.0, false),
            ],
        ));
    for (i, r) in rows.iter().enumerate() {
        out = out
            .child(
                table_row(t, format!("sequencer-fips-row-{i}"))
                    .child(ui::text::body(t, r.label).max_lines(1).w(W[0]).shrink(0.0))
                    .child(
                        row()
                            .w(W[1])
                            .shrink(0.0)
                            .child(ui::tag(cx, r.status_label, r.tone)),
                    )
                    .child(ui::text::figure(t, r.statistic.clone()).w(W[2]).shrink(0.0))
                    .child(
                        ui::text::data_muted(t, r.bounds.clone())
                            .tooltip(r.bounds.clone())
                            .w(W[3])
                            .shrink(0.0),
                    )
                    .child(
                        ui::text::label(t, r.detail.clone())
                            .tooltip(r.detail.clone())
                            .w(0.0)
                            .grow(1.0)
                            .min_w(0.0),
                    ),
            )
            .child(ui::divider(t));
    }
    out
}

fn char_positions_view(report: &EntropyReport, cx: &Cx) -> El<App> {
    let t = cx.theme();
    const W: [f32; 4] = [56.0, 64.0, 112.0, 96.0];
    let mut out = col()
        .key("sequencer-chars-table")
        .w_full()
        .shrink(0.0)
        .child(table_head(
            t,
            &[
                ("Position", W[0], true),
                ("Distinct", W[1], true),
                ("Entropy", W[2], true),
                ("Top character", W[3], false),
                ("Randomness", 0.0, false),
            ],
        ));
    for (i, p) in report
        .char_positions
        .iter()
        .take(MAX_RENDERED_POSITIONS)
        .enumerate()
    {
        let ratio = if p.max_bits > 0.0 {
            (p.entropy_bits / p.max_bits).clamp(0.0, 1.0) as f32
        } else {
            0.0
        };
        let bar_color = if ratio >= 0.85 {
            t.colors.success
        } else if ratio >= 0.50 {
            t.colors.warning
        } else {
            t.colors.danger
        };
        let top_text = format!("'{}' {}%", p.top_char, (p.top_ratio * 100.0).round() as u32);
        out = out
            .child(
                table_row(t, format!("sequencer-char-row-{i}"))
                    .child(
                        ui::text::figure(t, p.position.to_string())
                            .w(W[0])
                            .shrink(0.0),
                    )
                    .child(
                        ui::text::figure(t, p.distinct.to_string())
                            .w(W[1])
                            .shrink(0.0),
                    )
                    .child(
                        ui::text::figure(t, format!("{:.2} of {:.2}", p.entropy_bits, p.max_bits))
                            .w(W[2])
                            .shrink(0.0),
                    )
                    .child(
                        ui::text::data_muted(t, top_text.clone())
                            .tooltip(top_text)
                            .w(W[3])
                            .shrink(0.0),
                    )
                    .child(meter_bar(ratio, bar_color, cx).w(0.0).grow(1.0)),
            )
            .child(ui::divider(t));
    }
    out
}

fn bit_positions_view(report: &EntropyReport, cx: &Cx) -> El<App> {
    let t = cx.theme();
    const W: [f32; 5] = [44.0, 64.0, 60.0, 72.0, 64.0];
    let mut out = col()
        .key("sequencer-bits-table")
        .w_full()
        .shrink(0.0)
        .child(table_head(
            t,
            &[
                ("Bit", W[0], true),
                ("Character", W[1], true),
                ("Ones", W[2], true),
                ("Expected", W[3], true),
                ("Bias", 0.0, false),
                ("Status", W[4], false),
            ],
        ));
    for (i, b) in report
        .bit_positions
        .iter()
        .take(MAX_RENDERED_POSITIONS)
        .enumerate()
    {
        let ratio = (b.ones_ratio as f32).clamp(0.0, 1.0);
        let bar_color = if b.biased {
            t.colors.danger
        } else {
            t.colors.success
        };
        out = out
            .child(
                table_row(t, format!("sequencer-bit-row-{i}"))
                    .child(ui::text::figure(t, b.bit.to_string()).w(W[0]).shrink(0.0))
                    .child(
                        ui::text::figure(t, b.char_position.to_string())
                            .w(W[1])
                            .shrink(0.0),
                    )
                    .child(
                        ui::text::figure(t, format!("{:.2}", b.ones_ratio))
                            .w(W[2])
                            .shrink(0.0),
                    )
                    .child(
                        ui::text::figure(t, format!("{:.2}", b.expected_ratio))
                            .color(t.colors.text_muted)
                            .w(W[3])
                            .shrink(0.0),
                    )
                    .child(meter_bar(ratio, bar_color, cx).w(0.0).grow(1.0))
                    .child(row().w(W[4]).shrink(0.0).child(if b.biased {
                        ui::tag(cx, "biased", Tone::Danger)
                    } else {
                        ui::text::data_muted(t, "ok")
                    })),
            )
            .child(ui::divider(t));
    }
    out
}

/// Horizontal progress/bias bar built purely from Weft elements on the design scale.
fn meter_bar(ratio: f32, color: weft::Color, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let r = ratio.clamp(0.0, 1.0);
    let mut track = row()
        .w_full()
        .h(space::SM)
        .radius(tk.radius.tag)
        .fill(ui::color::well(t))
        .clip();
    if r > 0.0 {
        track = track.child(el().h_full().w(0.0).grow(r).fill(color));
    }
    if r < 1.0 {
        track = track.child(el().h_full().w(0.0).grow(1.0 - r));
    }
    track
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use penta_proxy::analyze_token_samples;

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
        let names: Vec<&str> = fips_table_rows(&report.stream_tests)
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
        assert_eq!(app.shell.tabs[app.shell.active].focus, Pane::Sequencer);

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

        let rows = fips_table_rows(&report.fips);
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
