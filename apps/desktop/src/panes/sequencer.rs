//! Sequencer pane: live scoped/paced token capture streaming progress over `Proxy<App>`,
//! manual token loading, and Shannon + FIPS 140-2 + character/bit-level entropy analysis.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use penta_core::HeaderList;
use penta_proxy::replay::{ReplayOptions, replay_with_options};
use penta_proxy::{
    CompiledTokenLocation, EntropyReport, FipsStatus, FipsTestResult, ReplayError, ReplayRequest,
    TokenLocation, ToolSource, analyze_token_samples,
};
use weft::kit::{Banner, MenuOption, Tone};
use weft::{Act, Align, Builtin, Cx, El, Family, col, el, row, text_area, wrap_row};

use crate::App;
use crate::panes::Pane;
use crate::ui::{self, Item, Kind, Size, Tokens, space};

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
    Source,
    Method,
    Location,
    ReportTab,
}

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
    report_tab: ReportTab,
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
            report_tab: ReportTab::Summary,
        }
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
        "long_run" => "Long Run",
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
    let report = analyze_token_samples(&list);
    let tone = grade_tone(&report.grade);
    let summary = format!(
        "Entropy: {} ({:.1} effective bits from {} tokens).",
        report.grade, report.effective_bits, report.sample_count
    );
    app.sequencer.report = Some(report);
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
                app.sequencer.report = Some(analyze_token_samples(&list));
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

// ---- Sizing helpers -----------------------------------------------------------------------

fn button_w(tk: &Tokens, label: &str, icon: bool) -> f32 {
    let glyph = if icon { tk.icon + space::SM } else { 0.0 };
    ui::text_w(tk.text.body.size, label) + 2.0 * space::MD + glyph
}

fn segments_w(tk: &Tokens, labels: &[&str]) -> f32 {
    labels.iter().map(|l| button_w(tk, l, false)).sum::<f32>()
}

fn opener(which: Open) -> impl Fn(&mut App, bool) + 'static {
    move |s: &mut App, open: bool| s.sequencer.open = open.then_some(which)
}

// ---- View ---------------------------------------------------------------------------------

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let width = app.pane_width(cx, Pane::Sequencer);
    let size = Size::of(width);
    let sq = &app.sequencer;

    let mut scroll = col()
        .key("sequencer-scroll")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y();

    if sq.source == SourceMode::LiveCapture {
        scroll = scroll
            .child(live_capture_section(app, size, cx))
            .child(ui::divider(t));
    }

    scroll = scroll.child(samples_section(app, cx));

    if let Some(report) = &sq.report {
        scroll = scroll
            .child(ui::divider(t))
            .child(results_section(app, report, size, cx));
    } else if sq.source == SourceMode::ManualLoad && sq.samples.trim().is_empty() {
        scroll = scroll.child(
            col().w_full().shrink(0.0).pad_xy(tk.inset, tk.block).child(
                ui::text::body(
                    t,
                    "Paste at least 2 tokens above (100+ recommended for full FIPS 140-2 statistical testing) and click Analyze.",
                )
                .color(t.colors.text_muted),
            ),
        );
    }

    col()
        .key("sequencer-pane")
        .w_full()
        .h_full()
        .child(toolbar(app, width, size, cx))
        .child(ui::divider(t))
        .child(scroll)
}

fn toolbar(app: &App, width: f32, size: Size, cx: &Cx) -> El<App> {
    let tk = Tokens::of(cx.theme());
    let sq = &app.sequencer;
    let running = sq.active_capture_id.is_some();

    const MODES: [&str; 2] = ["Live Capture", "Manual Load"];
    let mode_idx = usize::from(sq.source == SourceMode::ManualLoad);
    let mode_seg = ui::segmented("sequencer-mode", "Sequencer mode", MODES)
        .selected(Some(mode_idx))
        .on_select(|s: &mut App, _, i| {
            s.sequencer.source = if i == 0 {
                SourceMode::LiveCapture
            } else {
                SourceMode::ManualLoad
            };
            s.sequencer.open = None;
        })
        .fold(size, sq.open == Some(Open::Source), opener(Open::Source))
        .build(cx);
    let mode_w = if size == Size::Compact {
        button_w(&tk, MODES[mode_idx], true)
    } else {
        segments_w(&tk, &MODES)
    };

    let mut tb = ui::toolbar("sequencer-toolbar", width).start(Item::new(mode_seg, mode_w));

    if sq.source == SourceMode::LiveCapture {
        if running {
            let stop_btn = ui::button(cx, "sequencer-stop", "Stop capture", Kind::Danger)
                .icon(Builtin::CircleX)
                .on_press(|s: &mut App, _| stop_capture(s))
                .build(cx);
            tb = tb.end(Item::new(stop_btn, button_w(&tk, "Stop capture", true)));
        } else {
            let start_btn = ui::button(cx, "sequencer-start", "Start capture", Kind::Quiet)
                .icon(Builtin::Play)
                .disabled(app.host.is_none())
                .on_press(|s: &mut App, _| start_capture(s))
                .build(cx);
            tb = tb.end(
                Item::new(start_btn, button_w(&tk, "Start capture", true)).fold(
                    2,
                    MenuOption::new("Start capture")
                        .disabled(app.host.is_none())
                        .on_press(|s: &mut App, _| start_capture(s)),
                ),
            );
        }
    }

    let clear_btn = ui::button(cx, "sequencer-clear", "Clear", Kind::Ghost)
        .icon(Builtin::Trash)
        .disabled(running || sq.samples.is_empty())
        .on_press(|s: &mut App, _| clear_samples(s))
        .build(cx);
    tb = tb.end(
        Item::new(clear_btn, button_w(&tk, "Clear", true)).fold(
            1,
            MenuOption::new("Clear samples")
                .disabled(running || sq.samples.is_empty())
                .on_press(|s: &mut App, _| clear_samples(s)),
        ),
    );

    let analyze_btn = ui::button(cx, "sequencer-analyze", "Analyze", Kind::Primary)
        .icon(Builtin::Play)
        .disabled(running)
        .on_press(|s: &mut App, _| analyze(s))
        .build(cx);
    tb = tb.end(Item::new(analyze_btn, button_w(&tk, "Analyze", true)));

    tb.build(app, cx)
}

fn live_capture_section(app: &App, size: Size, cx: &Cx) -> El<App> {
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
        .max_w(120.0)
        .build(cx);

    let url_field = ui::field(cx, "sequencer-url", "Target URL", sq.url.clone())
        .placeholder("https://app.example/login")
        .on_change(|s: &mut App, _, v| s.sequencer.url = v)
        .build(cx)
        .w(0.0)
        .grow(1.0);

    let target_row = row()
        .w_full()
        .gap(tk.gap)
        .align(Align::Center)
        .child(method_select)
        .child(url_field);

    let headers_col = col()
        .w_full()
        .gap(space::XS)
        .child(
            ui::text::label(t, "Headers (Name: Value, one per line)")
                .tooltip("Headers (Name: Value, one per line)"),
        )
        .child(
            text_area("sequencer-headers")
                .label("Capture request headers")
                .value(&sq.headers_text)
                .placeholder("Cookie: sid=demo\nAccept: application/json")
                .family(Family::Mono)
                .font_size(ui::text::data_size(t))
                .color(t.colors.text_body)
                .spellcheck(false)
                .on_change(|s: &mut App, _, v: &str| s.sequencer.headers_text = v.to_string())
                .w_full()
                .h(80.0)
                .pad_xy(space::MD, space::SM)
                .fill(ui::color::well(t))
                .radius(tk.radius.control),
        );

    let body_col = col()
        .w_full()
        .gap(space::XS)
        .child(ui::text::label(t, "Request body (optional)"))
        .child(
            text_area("sequencer-body")
                .label("Capture request body")
                .value(&sq.body_text)
                .placeholder("Optional request payload")
                .family(Family::Mono)
                .font_size(ui::text::data_size(t))
                .color(t.colors.text_body)
                .spellcheck(false)
                .on_change(|s: &mut App, _, v: &str| s.sequencer.body_text = v.to_string())
                .w_full()
                .h(80.0)
                .pad_xy(space::MD, space::SM)
                .fill(ui::color::well(t))
                .radius(tk.radius.control),
        );

    let hb_pair = if size == Size::Compact {
        col()
            .w_full()
            .gap(tk.block)
            .child(headers_col)
            .child(body_col)
    } else {
        row()
            .w_full()
            .gap(tk.block)
            .child(headers_col.w(0.0).grow(1.0))
            .child(body_col.w(0.0).grow(1.0))
    };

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
        .max_w(240.0)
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
    .w_full();

    let count_field = ui::labeled_field(
        cx,
        "Count",
        ui::field(
            cx,
            "sequencer-count",
            "Requests (1–5000)",
            sq.count_text.clone(),
        )
        .on_change(|s: &mut App, _, v| s.sequencer.count_text = v)
        .build(cx)
        .w(76.0),
    );

    let delay_field = ui::labeled_field(
        cx,
        "Delay ms",
        ui::field(cx, "sequencer-delay", "Delay ms", sq.delay_text.clone())
            .on_change(|s: &mut App, _, v| s.sequencer.delay_text = v)
            .build(cx)
            .w(76.0),
    );

    let options_row = if size == Size::Compact {
        col()
            .w_full()
            .gap(tk.gap)
            .align(Align::Start)
            .child(loc_select)
            .child(loc_input)
            .child(
                row()
                    .gap(tk.gap)
                    .align(Align::Center)
                    .child(count_field)
                    .child(delay_field),
            )
    } else {
        wrap_row()
            .w_full()
            .gap(tk.gap)
            .align(Align::Center)
            .child(loc_select)
            .child(loc_input.w(180.0).min_w(160.0).grow(1.0))
            .child(count_field.shrink(0.0))
            .child(delay_field.shrink(0.0))
    };

    let mut body = col()
        .key("sequencer-live-body")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block)
        .child(target_row)
        .child(hb_pair)
        .child(options_row)
        .child(
            ui::text::body(
                t,
                "Every request passes through workspace scope policy and egress pacing and is logged in History.",
            )
            .color(t.colors.text_muted),
        );

    if let Some(p) = &sq.progress {
        let ratio = if p.total > 0 {
            (p.sent as f32 / p.total as f32).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let status_tag = if !p.done {
            ui::tag(cx, "capturing", Tone::Accent)
        } else if p.stopped {
            ui::tag(cx, "stopped", Tone::Warning)
        } else {
            ui::tag(cx, "finished", Tone::Success)
        };
        body = body.child(
            col()
                .key("sequencer-progress")
                .w_full()
                .gap(space::SM)
                .child(meter_bar(ratio, t.colors.accent, cx))
                .child(
                    wrap_row()
                        .w_full()
                        .gap(tk.gap)
                        .align(Align::Center)
                        .child(ui::tag(
                            cx,
                            format!("{}/{} sent", p.sent, p.total),
                            Tone::Neutral,
                        ))
                        .child(ui::tag(cx, format!("{} tokens", p.tokens), Tone::Success))
                        .child(ui::tag(
                            cx,
                            format!("{} errors", p.errors),
                            if p.errors > 0 {
                                Tone::Warning
                            } else {
                                Tone::Neutral
                            },
                        ))
                        .child(status_tag),
                ),
        );
        if let Some(err) = &p.last_error {
            body = body.child(
                Banner::callout("sequencer-capture-err", Tone::Warning, err.clone())
                    .title("Last capture warning")
                    .build(cx),
            );
        }
    }

    col()
        .key("sequencer-live-section")
        .w_full()
        .shrink(0.0)
        .child(ui::section_header(
            cx,
            "sequencer-live-head",
            "Live token capture",
            [],
        ))
        .child(body)
}

fn samples_section(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let sq = &app.sequencer;
    let count = parse_samples(&sq.samples).len();

    col()
        .key("sequencer-samples-section")
        .w_full()
        .shrink(0.0)
        .child(ui::section_header(
            cx,
            "sequencer-samples-head",
            "Token samples (one per line)",
            [ui::tag(cx, format!("{count} samples"), Tone::Neutral)],
        ))
        .child(
            text_area("sequencer-samples-input")
                .label("Sequencer token samples")
                .value(&sq.samples)
                .placeholder("Paste session IDs, CSRF tokens, or reset tokens here (one per line)…")
                .family(Family::Mono)
                .font_size(ui::text::data_size(t))
                .color(t.colors.text_body)
                .spellcheck(false)
                .on_change(|s: &mut App, _, v: &str| {
                    let sq = &mut s.sequencer;
                    if sq.active_capture_id.is_none() && sq.samples != v {
                        sq.samples = v.to_string();
                        // The report described the samples as they were.
                        sq.report = None;
                    }
                })
                .w_full()
                .h(140.0)
                .pad_xy(tk.inset, tk.block)
                .fill(ui::color::well(t)),
        )
}

fn results_section(app: &App, report: &EntropyReport, size: Size, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let sq = &app.sequencer;
    let tone = grade_tone(&report.grade);

    const TABS: [&str; 4] = ["Summary", "FIPS 140-2", "Characters", "Bits"];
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

    let metrics_strip = wrap_row()
        .key("sequencer-metrics")
        .w_full()
        .shrink(0.0)
        .gap(tk.gap)
        .align(Align::Center)
        .child(ui::tag(cx, format!("Grade: {}", report.grade), tone))
        .child(ui::tag(
            cx,
            format!("{:.1} effective bits", report.effective_bits),
            Tone::Accent,
        ))
        .child(ui::tag(
            cx,
            format!("{:.2} Shannon bits/char", report.shannon_bits_per_char),
            Tone::Neutral,
        ))
        .child(ui::tag(
            cx,
            format!("{}/{} unique", report.unique_count, report.sample_count),
            Tone::Neutral,
        ))
        .child(ui::tag(
            cx,
            format!("len {}–{}", report.min_length, report.max_length),
            Tone::Neutral,
        ))
        .child(ui::tag(cx, report.alphabet.clone(), Tone::Neutral))
        .child(ui::tag(
            cx,
            format!(
                "{} bits · {:.1}% ones",
                report.bit_stream_len,
                report.monobit_ones_ratio * 100.0
            ),
            Tone::Neutral,
        ));

    let overview = col()
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block)
        .child(
            Banner::callout("sequencer-verdict", tone, report.verdict.clone())
                .title(format!("Entropy rating: {}", report.grade))
                .build(cx),
        )
        .child(metrics_strip);

    let detail = match sq.report_tab {
        ReportTab::Summary => summary_findings_view(report, cx),
        ReportTab::Fips => fips_table_view(&report.fips, cx),
        ReportTab::Chars => char_positions_view(report, cx),
        ReportTab::Bits => bit_positions_view(report, cx),
    };

    col()
        .key("sequencer-results")
        .w_full()
        .shrink(0.0)
        .child(ui::section_header(
            cx,
            "sequencer-results-head",
            "Entropy analysis",
            [tabs],
        ))
        .child(overview)
        .child(ui::divider(t))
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
        .gap(space::SM);
    if report.findings.is_empty() {
        return out.child(ui::text::body(t, "No entropy anomalies flagged."));
    }
    let tone = if report.grade == "Strong" {
        Tone::Success
    } else {
        Tone::Warning
    };
    for (i, msg) in report.findings.iter().enumerate() {
        out = out
            .child(Banner::callout(format!("sequencer-finding-{i}"), tone, msg.clone()).build(cx));
    }
    out
}

fn fips_table_view(tests: &[FipsTestResult], cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let rows = fips_table_rows(tests);

    let mut out = col()
        .key("sequencer-fips-table")
        .w_full()
        .shrink(0.0)
        .child(
            row()
                .w_full()
                .h(tk.row_h)
                .pad_xy(tk.inset, 0.0)
                .gap(tk.gap)
                .align(Align::Center)
                .child(ui::text::label(t, "Test").w(96.0).shrink(0.0))
                .child(ui::text::label(t, "Result").w(116.0).shrink(0.0))
                .child(ui::text::label(t, "Statistic").w(80.0).shrink(0.0))
                .child(ui::text::label(t, "Accepted").w(140.0).shrink(0.0))
                .child(ui::text::label(t, "Detail").w(0.0).grow(1.0).min_w(0.0)),
        )
        .child(ui::divider(t));

    for (i, r) in rows.iter().enumerate() {
        let bg = match r.tone {
            Tone::Danger => t.colors.danger.with_alpha(0.08),
            Tone::Success => t.colors.success.with_alpha(0.06),
            _ => weft::Color::TRANSPARENT,
        };
        out = out
            .child(
                row()
                    .key(format!("sequencer-fips-row-{i}"))
                    .w_full()
                    .pad_xy(tk.inset, space::SM)
                    .gap(tk.gap)
                    .align(Align::Center)
                    .fill(bg)
                    .child(ui::text::body_strong(t, r.label).w(96.0).shrink(0.0))
                    .child(
                        row()
                            .w(116.0)
                            .shrink(0.0)
                            .align(Align::Center)
                            .child(ui::tag(cx, r.status_label, r.tone)),
                    )
                    .child(ui::text::figure(t, r.statistic.clone()).w(80.0).shrink(0.0))
                    .child(
                        ui::text::data_muted(t, r.bounds.clone())
                            .tooltip(r.bounds.clone())
                            .w(140.0)
                            .shrink(0.0)
                            .min_w(0.0),
                    )
                    .child(
                        ui::text::body(t, r.detail.clone())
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
    let tk = Tokens::of(t);
    let mut out = col()
        .key("sequencer-chars-table")
        .w_full()
        .shrink(0.0)
        .child(
            row()
                .w_full()
                .h(tk.row_h)
                .pad_xy(tk.inset, 0.0)
                .gap(tk.gap)
                .align(Align::Center)
                .child(ui::text::label(t, "Pos").w(44.0).shrink(0.0))
                .child(ui::text::label(t, "Distinct").w(64.0).shrink(0.0))
                .child(ui::text::label(t, "Entropy").w(88.0).shrink(0.0))
                .child(ui::text::label(t, "Top char").w(92.0).shrink(0.0))
                .child(ui::text::label(t, "Randomness").w(0.0).grow(1.0).min_w(0.0)),
        )
        .child(ui::divider(t));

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
                row()
                    .key(format!("sequencer-char-row-{i}"))
                    .w_full()
                    .h(tk.row_h)
                    .pad_xy(tk.inset, 0.0)
                    .gap(tk.gap)
                    .align(Align::Center)
                    .child(
                        ui::text::figure(t, p.position.to_string())
                            .w(44.0)
                            .shrink(0.0),
                    )
                    .child(
                        ui::text::figure(t, p.distinct.to_string())
                            .w(64.0)
                            .shrink(0.0),
                    )
                    .child(
                        ui::text::figure(t, format!("{:.2}/{:.2}", p.entropy_bits, p.max_bits))
                            .w(88.0)
                            .shrink(0.0),
                    )
                    .child(
                        ui::text::data_muted(t, top_text.clone())
                            .tooltip(top_text)
                            .w(92.0)
                            .shrink(0.0)
                            .min_w(0.0),
                    )
                    .child(meter_bar(ratio, bar_color, cx).w(0.0).grow(1.0)),
            )
            .child(ui::divider(t));
    }
    out
}

fn bit_positions_view(report: &EntropyReport, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let mut out = col()
        .key("sequencer-bits-table")
        .w_full()
        .shrink(0.0)
        .child(
            row()
                .w_full()
                .h(tk.row_h)
                .pad_xy(tk.inset, 0.0)
                .gap(tk.gap)
                .align(Align::Center)
                .child(ui::text::label(t, "Bit").w(44.0).shrink(0.0))
                .child(ui::text::label(t, "Char").w(44.0).shrink(0.0))
                .child(ui::text::label(t, "Ones").w(60.0).shrink(0.0))
                .child(ui::text::label(t, "Exp").w(60.0).shrink(0.0))
                .child(ui::text::label(t, "Bias bar").w(0.0).grow(1.0).min_w(0.0))
                .child(ui::text::label(t, "Status").w(68.0).shrink(0.0)),
        )
        .child(ui::divider(t));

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
        let row_bg = if b.biased {
            t.colors.danger.with_alpha(0.09)
        } else {
            weft::Color::TRANSPARENT
        };
        out = out
            .child(
                row()
                    .key(format!("sequencer-bit-row-{i}"))
                    .w_full()
                    .h(tk.row_h)
                    .pad_xy(tk.inset, 0.0)
                    .gap(tk.gap)
                    .align(Align::Center)
                    .fill(row_bg)
                    .child(ui::text::figure(t, b.bit.to_string()).w(44.0).shrink(0.0))
                    .child(
                        ui::text::figure(t, b.char_position.to_string())
                            .w(44.0)
                            .shrink(0.0),
                    )
                    .child(
                        ui::text::figure(t, format!("{:.2}", b.ones_ratio))
                            .w(60.0)
                            .shrink(0.0),
                    )
                    .child(
                        ui::text::figure(t, format!("{:.2}", b.expected_ratio))
                            .color(t.colors.text_muted)
                            .w(60.0)
                            .shrink(0.0),
                    )
                    .child(meter_bar(ratio, bar_color, cx).w(0.0).grow(1.0))
                    .child(
                        row()
                            .w(68.0)
                            .shrink(0.0)
                            .align(Align::Center)
                            .child(if b.biased {
                                ui::tag(cx, "biased", Tone::Danger)
                            } else {
                                ui::text::data_muted(t, "ok")
                            }),
                    ),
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
        assert_eq!(labels, vec!["Monobit", "Poker", "Runs", "Long Run"]);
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
