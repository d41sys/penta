//! Intruder pane: Target & Positions, Payloads & Grep, and live Results & Execution wired
//! directly to `penta_proxy::preview_intruder_attack`, `penta_proxy::builtin_intruder_presets`,
//! and `penta_proxy::run_intruder_attack` under workspace `ScopePolicy` and `EgressPacer`.

mod host;
mod payloads;
mod positions;
mod results;

use std::sync::Arc;

use penta_core::HeaderList;
use penta_proxy::payloads::{DEFAULT_URL_ENCODE_CHARS, PayloadSet, PayloadSource};
use penta_proxy::{
    AttackControl, GrepSettings, IntruderAttack, IntruderConfig, IntruderMode, IntruderPreview,
    IntruderRow, MAX_INTRUDER_CONCURRENCY, MAX_INTRUDER_REQUESTS, ResourcePool,
    builtin_intruder_presets, preview_intruder_attack,
};
use weft::kit::{MenuOption, Tone};
use weft::{Act, Align, Cx, El, Family, Theme, col, row};

use crate::App;
use crate::host::Detail;
use crate::http_text::parse_request;
use crate::panes::Pane;
use crate::ui::{self, Item, Kind, Size, Tokens, grid, space, text_w};

use host::ControlAction;

pub const MODES: &[(IntruderMode, &str)] = &[
    (IntruderMode::Sniper, "Sniper"),
    (IntruderMode::BatteringRam, "Battering ram"),
    (IntruderMode::Pitchfork, "Pitchfork"),
    (IntruderMode::ClusterBomb, "Cluster bomb"),
];

pub fn mode_desc(mode: IntruderMode) -> &'static str {
    match mode {
        IntruderMode::Sniper => "Tests one payload set against each §position§ in turn.",
        IntruderMode::BatteringRam => "Places the same payload into every §position§ at once.",
        IntruderMode::Pitchfork => "Iterates each payload set in parallel, one set per §position§.",
        IntruderMode::ClusterBomb => "Tests every Cartesian combination across all payload sets.",
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Tab {
    #[default]
    Positions,
    Payloads,
    Results,
}

impl Tab {
    const ALL: [Tab; 3] = [Tab::Positions, Tab::Payloads, Tab::Results];

    fn id(self) -> &'static str {
        match self {
            Tab::Positions => "positions",
            Tab::Payloads => "payloads",
            Tab::Results => "results",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Tab::Positions => "Target & Positions",
            Tab::Payloads => "Payloads",
            Tab::Results => "Results",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttackStatus {
    Running,
    Paused,
    Stopped,
    Finished,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ResultSortKey {
    #[default]
    Index,
    Payload,
    Status,
    Length,
    Duration,
}

#[derive(Clone, Debug)]
pub struct EditablePayloadSet {
    pub items_text: String,
    pub url_encode_chars: String,
}

impl EditablePayloadSet {
    pub fn new(items: &[&str]) -> Self {
        Self {
            items_text: items.join("\n"),
            url_encode_chars: DEFAULT_URL_ENCODE_CHARS.to_string(),
        }
    }

    pub fn parsed_items(&self) -> Vec<String> {
        self.items_text
            .lines()
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect()
    }
}

pub struct State {
    pub tab: Tab,
    pub tabs_open: bool,
    pub target: String,
    pub raw: String,
    pub mode: IntruderMode,
    pub mode_open: bool,
    pub payload_sets: Vec<EditablePayloadSet>,
    pub active_set: usize,
    pub set_menu_open: bool,
    pub presets: Vec<(String, Vec<String>)>,
    pub selected_preset: usize,
    pub preset_open: bool,
    pub grep: GrepSettings,
    pub grep_terms_text: String,
    pub pool: ResourcePool,
    pub max_requests: usize,
    pub send_baseline: bool,
    pub concurrency_text: String,
    pub delay_text: String,
    pub jitter_text: String,
    pub max_requests_text: String,
    pub retries_text: String,
    pub throttle_text: String,
    pub preview: Option<IntruderPreview>,
    pub build_error: Option<String>,
    // Execution & results
    pub next_attack_id: u64,
    pub active_attack_id: Option<u64>,
    pub active_control: Option<Arc<AttackControl>>,
    pub status: Option<AttackStatus>,
    pub planned_for_run: usize,
    /// Positions in the template, from [`template_positions`].
    positions: usize,
    pub result_grep: GrepSettings,
    pub rows: Vec<IntruderRow>,
    pub filter_text: String,
    pub flagged_only: bool,
    pub sort_key: ResultSortKey,
    pub sort_desc: bool,
    pub sort_open: bool,
    pub selected_row: Option<usize>,
    pub selected_detail: Option<Detail>,
    pub detail_error: Option<String>,
}

impl Default for State {
    fn default() -> Self {
        let presets: Vec<(String, Vec<String>)> = builtin_intruder_presets().into_iter().collect();
        let mut s = Self {
            tab: Tab::Positions,
            tabs_open: false,
            target: "http://127.0.0.1:3000".to_string(),
            raw: "GET /api/invoices/§101§ HTTP/1.1\nHost: 127.0.0.1:3000\n\n".to_string(),
            mode: IntruderMode::Sniper,
            mode_open: false,
            payload_sets: vec![EditablePayloadSet::new(&[
                "101", "102", "103", "104", "105",
            ])],
            active_set: 0,
            set_menu_open: false,
            presets,
            selected_preset: 0,
            preset_open: false,
            grep: GrepSettings::default(),
            grep_terms_text: String::new(),
            pool: ResourcePool {
                concurrency: 1,
                delay_ms: 0,
                jitter_ms: 0,
                retries: 0,
                throttle_statuses: vec![429, 503],
            },
            max_requests: 500,
            send_baseline: true,
            concurrency_text: "1".to_string(),
            delay_text: "0".to_string(),
            jitter_text: "0".to_string(),
            max_requests_text: "500".to_string(),
            retries_text: "0".to_string(),
            throttle_text: "429, 503".to_string(),
            preview: None,
            build_error: None,
            next_attack_id: 0,
            active_attack_id: None,
            active_control: None,
            status: None,
            planned_for_run: 0,
            positions: 0,
            result_grep: GrepSettings::default(),
            rows: Vec::new(),
            filter_text: String::new(),
            flagged_only: false,
            sort_key: ResultSortKey::Index,
            sort_desc: false,
            sort_open: false,
            selected_row: None,
            selected_detail: None,
            detail_error: None,
        };
        s.refresh_preview();
        s
    }
}

impl State {
    pub fn is_running(&self) -> bool {
        matches!(
            self.status,
            Some(AttackStatus::Running | AttackStatus::Paused)
        )
    }

    /// Positions the engine finds in the template, also while Target URL does not parse.
    pub fn position_count(&self) -> usize {
        self.positions
    }

    /// Payload sets the current mode needs for the template's positions.
    pub fn set_count(&self) -> usize {
        set_count_for(self.mode, self.position_count())
    }

    fn ensure_payload_sets(&mut self, needed: usize) {
        while self.payload_sets.len() < needed {
            self.payload_sets.push(EditablePayloadSet::new(&[]));
        }
        if self.active_set >= needed {
            self.active_set = needed.saturating_sub(1);
        }
    }

    pub fn refresh_preview(&mut self) {
        self.positions = template_positions(self);
        self.ensure_payload_sets(self.set_count());
        match build_attack(self) {
            Ok(attack) => {
                self.build_error = None;
                self.preview = Some(preview_intruder_attack(&attack));
            }
            Err(err) => {
                self.build_error = Some(err);
                self.preview = None;
            }
        }
    }
}

pub fn recompute_preview(app: &mut App) {
    app.intruder.refresh_preview();
}

pub fn opened(app: &mut App, _act: &mut Act) {
    app.intruder.refresh_preview();
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let width = app.pane_width(cx, Pane::Intruder);
    let size = Size::of(width);
    let s = &app.intruder;

    let tab_idx = Tab::ALL.iter().position(|&x| x == s.tab).unwrap_or(0);
    let labels = Tab::ALL.map(|tab| match tab {
        Tab::Results if !s.rows.is_empty() => format!("{} ({})", tab.label(), s.rows.len()),
        _ => tab.label().to_string(),
    });
    let full_tabs_w: f32 = labels
        .iter()
        .map(|l| text_w(tk.text.label.size, l) + 2.0 * space::MD + space::XXS)
        .sum::<f32>()
        + space::SM;

    let running = s.is_running();
    let action_w = if running {
        control_w(t, "Resume", false) + control_w(t, "Cancel", false) + tk.gap
    } else {
        control_w(t, "Start attack", false)
    };
    let positions = s.position_count();
    let planned = s.preview.as_ref().map_or(0, |p| p.planned_requests);
    let badge_text = format!("{positions} § · {planned} req");
    let badge_w = text_w(tk.text.label.size, &badge_text) + space::LG;

    let room = width - 2.0 * tk.inset - action_w - 2.0 * tk.gap - tk.control_h;
    let tabs_size = if full_tabs_w > room {
        Size::Compact
    } else {
        size
    };
    let tabs_w = if tabs_size == Size::Compact {
        160.0
    } else {
        full_tabs_w
    };

    let tabs = ui::segmented("intruder-tabs", "Intruder view", labels)
        .selected(Some(tab_idx))
        .on_select(|app: &mut App, _, i| {
            app.intruder.tabs_open = false;
            if let Some(&tab) = Tab::ALL.get(i) {
                app.intruder.tab = tab;
            }
        })
        .fold(tabs_size, s.tabs_open, |app: &mut App, open| {
            app.intruder.tabs_open = open;
        })
        .build(cx);

    let can_start = s.build_error.is_none()
        && s.preview
            .as_ref()
            .is_some_and(|p| p.error.is_none() && p.planned_requests > 0);

    let mut tb = ui::toolbar("intruder-toolbar", width)
        .start(Item::new(tabs, tabs_w))
        .end(
            Item::new(
                ui::tag(cx, badge_text.clone(), Tone::Neutral).key("intruder-summary-tag"),
                badge_w,
            )
            .fold(1, MenuOption::new(badge_text).disabled(true)),
        );

    if running {
        if s.status == Some(AttackStatus::Paused) {
            let resume_btn = ui::button(cx, "intruder-resume", "Resume", Kind::Primary)
                .on_press(|app: &mut App, _| results::control_attack(app, ControlAction::Resume))
                .build(cx);
            tb = tb.end(Item::new(resume_btn, control_w(t, "Resume", false)));
        } else {
            let pause_btn = ui::button(cx, "intruder-pause", "Pause", Kind::Quiet)
                .on_press(|app: &mut App, _| results::control_attack(app, ControlAction::Pause))
                .build(cx);
            tb = tb.end(Item::new(pause_btn, control_w(t, "Pause", false)));
        }
        let cancel_btn = ui::button(cx, "intruder-cancel", "Cancel", Kind::Danger)
            .on_press(|app: &mut App, _| results::control_attack(app, ControlAction::Cancel))
            .build(cx);
        tb = tb.end(Item::new(cancel_btn, control_w(t, "Cancel", false)));
    } else {
        let start_btn = ui::button(cx, "intruder-start", "Start attack", Kind::Primary)
            .disabled(!can_start)
            .on_press(|app: &mut App, _| results::start_attack(app))
            .build(cx);
        tb = tb.end(Item::new(start_btn, control_w(t, "Start attack", false)));
    }

    let body = match s.tab {
        Tab::Positions => positions::view(app, cx, size),
        Tab::Payloads => payloads::view(app, cx, size),
        Tab::Results => results::view(app, cx, size, width),
    };

    col()
        .key("intruder-pane")
        .w_full()
        .h_full()
        .child(tb.build(app, cx))
        .child(ui::divider(t))
        .child(
            col()
                .key(format!("intruder-body-{}", s.tab.id()))
                .w_full()
                .grow(1.0)
                .h(0.0)
                .child(body),
        )
}

// ---- Pure Intruder domain helpers --------------------------------------------------------

/// Number of payload sets required by `mode` for `positions` marked positions.
pub fn set_count_for(mode: IntruderMode, positions: usize) -> usize {
    match mode {
        IntruderMode::Sniper | IntruderMode::BatteringRam => 1,
        IntruderMode::Pitchfork | IntruderMode::ClusterBomb => positions.max(1),
    }
}

/// Strip every `§` marker from `text`.
pub fn clear_markers(text: &str) -> String {
    text.replace('§', "")
}

/// Wrap byte range `start..end` (clamped to char boundaries) in `§...§`.
pub fn add_marker(text: &str, start: usize, end: usize) -> String {
    let mut from = start.min(end).min(text.len());
    let mut to = start.max(end).min(text.len());
    while from > 0 && !text.is_char_boundary(from) {
        from -= 1;
    }
    while to < text.len() && !text.is_char_boundary(to) {
        to += 1;
    }
    format!("{}§{}§{}", &text[..from], &text[from..to], &text[to..])
}

/// Insert a new `§...§` position into an HTTP request template: wraps the last unmarked path
/// segment on the request line when possible, otherwise appends `§§` to the request target.
pub fn insert_marker_in_template(raw: &str) -> String {
    let first_nl = raw.find('\n').unwrap_or(raw.len());
    let line = raw[..first_nl].trim_end_matches('\r');
    let mut parts = line.splitn(3, ' ');
    let (Some(method), Some(target), Some(rest)) = (parts.next(), parts.next(), parts.next())
    else {
        return format!("{raw}§§");
    };
    let new_target = if let Some(eq) = target.rfind('=')
        && !target[eq + 1..].contains('§')
    {
        add_marker(target, eq + 1, target.len())
    } else if let Some(slash) = target.rfind('/')
        && slash + 1 < target.len()
        && !target[slash + 1..].contains('§')
    {
        add_marker(target, slash + 1, target.len())
    } else {
        add_marker(target, target.len(), target.len())
    };
    let eol = if raw[..first_nl].ends_with('\r') {
        "\r"
    } else {
        ""
    };
    format!("{method} {new_target} {rest}{eol}{}", &raw[first_nl..])
}

/// Mark query values, Cookie values, and top-level form or JSON body values with `§...§`.
pub fn auto_markers(raw: &str) -> String {
    let clean = clear_markers(raw);
    let (head, sep, body) = if let Some(pos) = clean.find("\r\n\r\n") {
        (&clean[..pos], "\r\n\r\n", &clean[pos + 4..])
    } else if let Some(pos) = clean.find("\n\n") {
        (&clean[..pos], "\n\n", &clean[pos + 2..])
    } else {
        (clean.as_str(), "", "")
    };
    let eol = if head.contains("\r\n") { "\r\n" } else { "\n" };

    let mut lines: Vec<String> = head
        .split('\n')
        .map(|l| l.trim_end_matches('\r').to_string())
        .collect();
    if let Some(first) = lines.first_mut() {
        let mut parts = first.splitn(3, ' ');
        if let (Some(method), Some(target), Some(ver)) = (parts.next(), parts.next(), parts.next())
            && let Some((path, query)) = target.split_once('?')
        {
            let marked_q: Vec<String> = query
                .split('&')
                .map(|pair| match pair.split_once('=') {
                    Some((k, v)) => format!("{k}=§{v}§"),
                    None => pair.to_string(),
                })
                .collect();
            *first = format!("{method} {path}?{} {ver}", marked_q.join("&"));
        }
    }
    for line in lines.iter_mut().skip(1) {
        if let Some((name, val)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("cookie")
        {
            let marked: Vec<String> = val
                .split(';')
                .map(|pair| {
                    let trimmed = pair.trim();
                    match trimmed.split_once('=') {
                        Some((k, v)) => format!("{k}=§{v}§"),
                        None => trimmed.to_string(),
                    }
                })
                .collect();
            *line = format!("{name}: {}", marked.join("; "));
        }
    }

    let trimmed_body = body.trim();
    let marked_body = if trimmed_body.starts_with('{') {
        auto_mark_json_body(body)
    } else if !trimmed_body.is_empty()
        && trimmed_body.contains('=')
        && !trimmed_body.contains('\n')
        && !trimmed_body.contains(' ')
    {
        body.split('&')
            .map(|pair| match pair.split_once('=') {
                Some((k, v)) => format!("{k}=§{v}§"),
                None => pair.to_string(),
            })
            .collect::<Vec<_>>()
            .join("&")
    } else {
        body.to_string()
    };

    format!("{}{sep}{marked_body}", lines.join(eol))
}

/// Mark the string, number and boolean values of a top-level JSON object where they stand, so
/// the body keeps its key order, spacing and nested values.
fn auto_mark_json_body(body: &str) -> String {
    if !matches!(
        serde_json::from_str::<serde_json::Value>(body),
        Ok(serde_json::Value::Object(_))
    ) {
        return body.to_string();
    }
    let b = body.as_bytes();
    let skip_ws = |mut i: usize| {
        while b.get(i).is_some_and(u8::is_ascii_whitespace) {
            i += 1;
        }
        i
    };
    // The index just past the string that opens at `i`.
    let string_end = |mut i: usize| {
        i += 1;
        while let Some(&c) = b.get(i) {
            i += match c {
                b'\\' => 2,
                b'"' => return i + 1,
                _ => 1,
            };
        }
        i
    };
    let mut out = String::with_capacity(body.len() + 16);
    let mut last = 0;
    let mut i = skip_ws(0) + 1;
    loop {
        i = skip_ws(i);
        if b.get(i) != Some(&b'"') {
            break;
        }
        i = skip_ws(string_end(i));
        i = skip_ws(i + 1);
        let start = i;
        let (end, quoted) = match b.get(i) {
            Some(b'"') => (string_end(i), true),
            Some(b'{' | b'[') => {
                let mut depth = 0usize;
                loop {
                    match b.get(i) {
                        Some(b'"') => {
                            i = string_end(i);
                            continue;
                        }
                        Some(b'{' | b'[') => depth += 1,
                        Some(b'}' | b']') => {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        None => break,
                        Some(_) => {}
                    }
                    i += 1;
                }
                i += 1;
                i = skip_ws(i);
                i += usize::from(b.get(i) == Some(&b','));
                continue;
            }
            _ => {
                while b
                    .get(i)
                    .is_some_and(|c| !matches!(c, b',' | b'}') && !c.is_ascii_whitespace())
                {
                    i += 1;
                }
                (i, false)
            }
        };
        let value = &body[start..end];
        if quoted {
            out.push_str(&body[last..=start]);
            out.push('§');
            out.push_str(&body[start + 1..end - 1]);
            out.push_str("§\"");
            last = end;
        } else if value != "null" {
            out.push_str(&body[last..start]);
            out.push('§');
            out.push_str(value);
            out.push('§');
            last = end;
        }
        i = skip_ws(end);
        i += usize::from(b.get(i) == Some(&b','));
    }
    out.push_str(&body[last..]);
    out
}

fn parse_target_origin(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let rest = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .ok_or_else(|| "Enter the target as http(s)://host[:port].".to_string())?;
    let host_part = rest.split('/').next().unwrap_or("");
    if host_part.is_empty() || host_part.contains(char::is_whitespace) {
        return Err("Enter the target as http(s)://host[:port].".to_string());
    }
    let scheme_len = trimmed.find("://").map_or(0, |i| i + 3);
    Ok(format!("{}{host_part}", &trimmed[..scheme_len]))
}

pub fn parse_throttle_list(raw: &str) -> Vec<u16> {
    raw.split(|c: char| c == ',' || c.is_whitespace())
        .filter_map(|tok| tok.trim().parse::<u16>().ok())
        .filter(|&code| (100..=599).contains(&code))
        .collect()
}

/// Stands in for Target URL while it does not parse, so positions can still be counted. Never
/// sent: an attack is only built from a target that parses.
const PLACEHOLDER_ORIGIN: &str = "http://target.invalid";

/// Positions in the template as the engine reads them (per field, Host dropped), whatever
/// state Target URL is in. With a target that parses this is the attack's own count.
fn template_positions(state: &State) -> usize {
    let origin = parse_target_origin(&state.target).ok();
    let origin = origin.as_deref().unwrap_or(PLACEHOLDER_ORIGIN);
    request_config(state, origin, true).map_or(0, |request| engine_positions(&request))
}

/// Positions the engine finds in `request`: per field, so a `§` left open in one header or a
/// marker in a dropped header (Host) is not counted.
fn engine_positions(request: &IntruderConfig) -> usize {
    preview_intruder_attack(&IntruderAttack {
        request: request.clone(),
        payload_sets: Vec::new(),
        grep: GrepSettings::default(),
        pool: ResourcePool::default(),
        send_baseline: false,
    })
    .positions
    .len()
}

/// The attack's request from the raw template, sent to `origin`. An absolute-form request line
/// is refused unless `allow_absolute`, which reads its URL as the URL template (for counting).
fn request_config(
    state: &State,
    origin: &str,
    allow_absolute: bool,
) -> Result<IntruderConfig, String> {
    let parsed = parse_request(&state.raw)?;
    let absolute = parsed.target.starts_with("http://") || parsed.target.starts_with("https://");
    if absolute && !allow_absolute {
        return Err(
            "Use an origin-form path (GET /path HTTP/1.1); set the host in Target URL.".to_string(),
        );
    }
    let mut headers = HeaderList::new();
    for (name, val) in parsed.headers.iter() {
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host" | "content-length" | "transfer-encoding" | "connection"
        ) {
            continue;
        }
        headers.push(name, val);
    }
    let url_template = if absolute {
        parsed.target
    } else if parsed.target.starts_with('/') {
        format!("{origin}{}", parsed.target)
    } else {
        format!("{origin}/{}", parsed.target)
    };
    Ok(IntruderConfig {
        method: parsed.method,
        url_template,
        headers,
        body_template: parsed.body,
        mode: state.mode,
        payload_lists: Vec::new(),
        max_requests: state.max_requests.clamp(1, MAX_INTRUDER_REQUESTS),
    })
}

/// Build a `penta_proxy::IntruderAttack` from the current pane state.
pub fn build_attack(state: &State) -> Result<IntruderAttack, String> {
    let origin = parse_target_origin(&state.target)?;
    let request = request_config(state, &origin, false)?;
    let needed = set_count_for(state.mode, engine_positions(&request));
    let payload_sets: Vec<PayloadSet> = (0..needed)
        .map(|i| {
            let editable = state.payload_sets.get(i);
            let items = editable.map_or_else(Vec::new, EditablePayloadSet::parsed_items);
            let url_encode_chars = editable.map(|e| e.url_encode_chars.clone());
            PayloadSet {
                source: PayloadSource::List { items },
                processing: Vec::new(),
                url_encode_chars,
            }
        })
        .collect();

    let mut grep = state.grep.clone();
    grep.match_terms.retain(|t| !t.is_empty());
    grep.extract.retain(|e| !e.pattern.is_empty());

    let mut pool = state.pool.clone();
    pool.concurrency = pool.concurrency.clamp(1, MAX_INTRUDER_CONCURRENCY);

    Ok(IntruderAttack {
        request,
        payload_sets,
        grep,
        pool,
        send_baseline: state.send_baseline,
    })
}

pub fn row_flagged(row: &IntruderRow) -> bool {
    row.anomaly || row.error.is_some() || row.reflected || row.matches.iter().any(|&m| m)
}

pub fn filter_and_sort_rows<'a>(
    rows: &'a [IntruderRow],
    filter_text: &str,
    flagged_only: bool,
    sort_key: ResultSortKey,
    descending: bool,
) -> Vec<&'a IntruderRow> {
    let needle = filter_text.trim().to_ascii_lowercase();
    let mut out: Vec<&IntruderRow> = rows
        .iter()
        .filter(|row| {
            if flagged_only && !row_flagged(row) {
                return false;
            }
            if needle.is_empty() {
                return true;
            }
            let status = row
                .status_code
                .map_or_else(|| "err".to_string(), |c| c.to_string());
            status.contains(&needle)
                || row.url.to_ascii_lowercase().contains(&needle)
                || row
                    .error
                    .as_deref()
                    .is_some_and(|e| e.to_ascii_lowercase().contains(&needle))
                || row
                    .payloads
                    .iter()
                    .any(|p| p.to_ascii_lowercase().contains(&needle))
                || row
                    .extracts
                    .iter()
                    .any(|x| x.to_ascii_lowercase().contains(&needle))
        })
        .collect();

    out.sort_by(|a, b| {
        let ord = match sort_key {
            ResultSortKey::Index => a.index.cmp(&b.index),
            ResultSortKey::Payload => a.payloads.cmp(&b.payloads),
            ResultSortKey::Status => a.status_code.cmp(&b.status_code),
            ResultSortKey::Length => a.response_bytes.cmp(&b.response_bytes),
            ResultSortKey::Duration => a.duration_ms.cmp(&b.duration_ms),
        }
        .then_with(|| a.index.cmp(&b.index));
        if descending { ord.reverse() } else { ord }
    });
    out
}

// ---- Shared grid helpers -----------------------------------------------------------------

pub(super) fn control_w(t: &Theme, label: &str, icon: bool) -> f32 {
    let tk = Tokens::of(t);
    let glyph = if icon { tk.icon + space::SM } else { 0.0 };
    text_w(tk.text.body.size, label) + 2.0 * space::MD + glyph
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum W {
    Px(f32),
    Share(f32),
}

pub(super) fn fit(ink: &grid::Ink, column: usize, widest: &str) -> W {
    let before = if column == 0 { ink.inset } else { ink.pad };
    W::Px(ui::data_w(ink.size, widest) + before + ink.pad + space::XS)
}

fn sized(el: El<App>, w: W) -> El<App> {
    match w {
        W::Px(px) => el.w(px).shrink(0.0),
        W::Share(share) => el.w(0.0).grow(share).min_w(0.0),
    }
}

fn px(w: W) -> f32 {
    match w {
        W::Px(px) => px,
        W::Share(_) => 0.0,
    }
}

pub(super) fn table_head(key: &str, cx: &Cx, ink: &grid::Ink, cols: &[(&str, W)]) -> El<App> {
    col()
        .key(key.to_string())
        .w_full()
        .shrink(0.0)
        .child(
            row().w_full().h(ink.row_h).align(Align::Center).children(
                cols.iter().enumerate().map(|(i, (label, w))| {
                    sized(grid::header_cell(ink, i, px(*w), label, false), *w)
                }),
            ),
        )
        .child(ui::divider(cx.theme()))
}

pub(super) fn cell(ink: &grid::Ink, column: usize, w: W, inner: El<App>) -> El<App> {
    sized(grid::cell(ink, column, px(w), Some(inner)), w)
}

pub(super) fn table_row(
    key: impl Into<String>,
    ink: &grid::Ink,
    selected: bool,
    cells: impl IntoIterator<Item = El<App>>,
) -> El<App> {
    grid::row_of(ink, selected, None, 0.0, cells).key(key.into())
}

pub(super) fn words(ink: &grid::Ink, s: impl Into<String>, color: weft::Color) -> El<App> {
    let s = s.into();
    grid::data(ink, s.clone(), color)
        .family(Family::Text)
        .tooltip(s)
}

pub(super) fn data(ink: &grid::Ink, s: impl Into<String>, color: weft::Color) -> El<App> {
    let s = s.into();
    grid::data(ink, s.clone(), color).tooltip(s)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn marker_count(text: &str) -> usize {
        text.matches('§').count() / 2
    }

    fn state_with(raw: &str, mode: IntruderMode) -> State {
        let mut s = State {
            raw: raw.to_string(),
            mode,
            ..State::default()
        };
        s.refresh_preview();
        s
    }

    #[test]
    fn positions_are_counted_per_field_as_the_engine_reads_them() {
        // A `§` left open in the path and one in a header pair up across lines in the text, but
        // the engine reads each field alone: one position, so Pitchfork needs one set.
        let s = state_with(
            "GET /a/§1§/§b HTTP/1.1\nHost: 127.0.0.1:3000\nX-T: c§\n\n",
            IntruderMode::Pitchfork,
        );
        assert_eq!(s.position_count(), 1);
        assert_eq!(s.set_count(), 1);

        // A marker in Host, which the attack drops, is no position either.
        let s = state_with("GET /a HTTP/1.1\nHost: §h§\n\n", IntruderMode::ClusterBomb);
        assert_eq!(s.position_count(), 0);

        // Multi-byte text around and inside markers.
        let s = state_with(
            "POST /é/§ünï§ HTTP/1.1\nHost: x\n\n{\"n\":\"§日本§\"}",
            IntruderMode::ClusterBomb,
        );
        assert_eq!(s.preview.as_ref().unwrap().positions, vec!["ünï", "日本"]);
        assert_eq!(s.set_count(), 2);
        assert_eq!(s.payload_sets.len(), 2);
    }

    #[test]
    fn positions_and_sets_hold_while_the_target_does_not_parse() {
        let raw = "GET /a/§1§?b=§2§ HTTP/1.1\nHost: x\n\n";
        for target in ["", "127.0.0.1:3000", "http://"] {
            let mut s = State {
                raw: raw.to_string(),
                target: target.to_string(),
                mode: IntruderMode::Pitchfork,
                ..State::default()
            };
            s.refresh_preview();
            assert!(s.build_error.is_some(), "{target:?} should not build");
            assert_eq!(s.position_count(), 2, "target {target:?}");
            assert_eq!(s.set_count(), 2);
            assert_eq!(s.payload_sets.len(), 2);
        }
        // An absolute-form request line is refused for the attack but still counted.
        let s = state_with(
            "GET http://h.test/§a§ HTTP/1.1\nHost: x\n\n",
            IntruderMode::ClusterBomb,
        );
        assert!(s.build_error.is_some());
        assert_eq!(s.position_count(), 1);
        // Once it builds, the badge and the attack agree.
        let s = state_with(raw, IntruderMode::Pitchfork);
        let attack = build_attack(&s).unwrap();
        assert_eq!(attack.payload_sets.len(), s.set_count());
        assert_eq!(
            s.preview.as_ref().unwrap().positions.len(),
            s.position_count()
        );
    }

    #[test]
    fn auto_markers_keep_crlf_and_json_layout() {
        assert_eq!(
            auto_markers("GET /s?a=1&b HTTP/1.1\r\nHost: x\r\nCookie: k=v\r\n\r\n"),
            "GET /s?a=§1§&b HTTP/1.1\r\nHost: x\r\nCookie: k=§v§\r\n\r\n"
        );
        let body = "{\n  \"zeta\": \"a\\\"b\",\n  \"alpha\": 7,\n  \"nested\": {\"x\": [1, \"]\"]},\n  \"ok\": true,\n  \"none\": null\n}";
        let marked = auto_markers(&format!("POST /j HTTP/1.1\nHost: x\n\n{body}"));
        assert_eq!(
            marked.split_once("\n\n").unwrap().1,
            "{\n  \"zeta\": \"§a\\\"b§\",\n  \"alpha\": §7§,\n  \"nested\": {\"x\": [1, \"]\"]},\n  \"ok\": §true§,\n  \"none\": null\n}"
        );
    }

    #[test]
    fn progress_counts_against_the_run_not_a_later_edit() {
        let mut s = state_with(
            "GET /api/§1§ HTTP/1.1\nHost: 127.0.0.1:3000\n\n",
            IntruderMode::Sniper,
        );
        s.status = Some(AttackStatus::Finished);
        s.planned_for_run = 5;
        s.payload_sets[0] = EditablePayloadSet::new(&["1"; 20]);
        s.refresh_preview();
        assert_eq!(s.preview.as_ref().unwrap().planned_requests, 20);
        let (sent, planned, _) = results::run_progress(&s);
        assert_eq!((sent, planned), (0, 5));
    }

    #[test]
    fn marker_counting_insertion_clearing_and_auto_marking() {
        assert_eq!(
            clear_markers("GET /items/§1§ HTTP/1.1"),
            "GET /items/1 HTTP/1.1"
        );
        assert_eq!(
            add_marker("GET /id/42 HTTP/1.1", 8, 10),
            "GET /id/§42§ HTTP/1.1"
        );

        let inserted = insert_marker_in_template("GET /api/users/42 HTTP/1.1\nHost: a\n\n");
        assert_eq!(marker_count(&inserted), 1);
        assert!(inserted.contains("/api/users/§42§"));

        let auto_q =
            auto_markers("GET /search?q=hello&page=2 HTTP/1.1\nCookie: sid=abc; role=user\n\n");
        assert_eq!(marker_count(&auto_q), 4);
        assert!(auto_q.contains("q=§hello§"));
        assert!(auto_q.contains("role=§user§"));

        let auto_json =
            auto_markers("POST /login HTTP/1.1\nHost: a\n\n{\"user\":\"alice\",\"id\":7}");
        assert_eq!(marker_count(&auto_json), 2);
        assert!(auto_json.contains("\"§alice§\""));
        assert!(auto_json.contains("§7§"));
    }

    #[test]
    fn builtin_presets_load_into_default_state() {
        let presets = builtin_intruder_presets();
        assert!(presets.contains_key("numeric_1_20"));
        assert!(presets.contains_key("http_methods"));
        assert_eq!(presets["numeric_1_20"].len(), 20);

        let state = State::default();
        assert!(!state.presets.is_empty());
        assert!(state.preview.is_some());
        assert_eq!(state.preview.as_ref().unwrap().planned_requests, 5);
    }

    #[test]
    fn preview_intruder_attack_matches_all_modes() {
        let mut state = State {
            raw: "POST /api/§a§ HTTP/1.1\nHost: 127.0.0.1:3000\n\n{\"id\":§b§}".to_string(),
            payload_sets: vec![
                EditablePayloadSet::new(&["u1", "u2", "u3"]),
                EditablePayloadSet::new(&["10", "20"]),
            ],
            ..State::default()
        };

        // Sniper: 2 positions * 3 payloads in set 0 = 6
        state.mode = IntruderMode::Sniper;
        let sniper = preview_intruder_attack(&build_attack(&state).unwrap());
        assert_eq!(sniper.positions, vec!["a", "b"]);
        assert_eq!(sniper.planned_requests, 6);

        // BatteringRam: 3 payloads in set 0 = 3
        state.mode = IntruderMode::BatteringRam;
        let ram = preview_intruder_attack(&build_attack(&state).unwrap());
        assert_eq!(ram.planned_requests, 3);

        // Pitchfork: min(3, 2) = 2
        state.mode = IntruderMode::Pitchfork;
        let pitch = preview_intruder_attack(&build_attack(&state).unwrap());
        assert_eq!(pitch.planned_requests, 2);

        // ClusterBomb: 3 * 2 = 6
        state.mode = IntruderMode::ClusterBomb;
        let cluster = preview_intruder_attack(&build_attack(&state).unwrap());
        assert_eq!(cluster.planned_requests, 6);

        // Invalid target URL fails build cleanly
        state.target = "not-a-url".to_string();
        assert!(build_attack(&state).is_err());
    }

    #[test]
    fn result_filtering_and_sorting_works() {
        let rows = vec![
            IntruderRow {
                index: 1,
                payloads: vec!["admin".into()],
                url: "http://127.0.0.1/admin".into(),
                status_code: Some(200),
                response_bytes: 512,
                duration_ms: 40,
                traffic_id: Some(1),
                anomaly: true,
                error: None,
                matches: vec![true],
                extracts: vec!["ok".into()],
                reflected: false,
            },
            IntruderRow {
                index: 2,
                payloads: vec!["guest".into()],
                url: "http://127.0.0.1/guest".into(),
                status_code: Some(404),
                response_bytes: 128,
                duration_ms: 15,
                traffic_id: Some(2),
                anomaly: false,
                error: None,
                matches: vec![false],
                extracts: vec![String::new()],
                reflected: false,
            },
        ];

        let flagged = filter_and_sort_rows(&rows, "", true, ResultSortKey::Index, false);
        assert_eq!(flagged.len(), 1);
        assert_eq!(flagged[0].index, 1);

        let by_duration = filter_and_sort_rows(&rows, "", false, ResultSortKey::Duration, false);
        assert_eq!(by_duration[0].index, 2);
        assert_eq!(by_duration[1].index, 1);
    }
}
