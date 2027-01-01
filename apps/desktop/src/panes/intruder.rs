//! Intruder pane: Positions (the request template beside the tree of positions and their
//! payloads), Results and Settings (request engine and grep), wired
//! directly to `proxy::preview_intruder_attack`, `proxy::builtin_intruder_presets`,
//! and `proxy::run_intruder_attack` under workspace `ScopePolicy` and `EgressPacer`.

mod host;
mod payloads;
mod positions;
mod results;
mod sets;

use std::cell::RefCell;
use std::fmt::Display;
use std::ops::Deref;
use std::rc::Rc;
use std::sync::Arc;

use domain::HeaderList;
use proxy::active::{ValueSpans, body_value_spans, cookie_value_spans, target_value_spans};
use proxy::payloads::PayloadSet;
use proxy::replay::RedirectMode;
use proxy::tags::{Piece, Place, TagError, expand};
use proxy::{
    AttackControl, GrepSettings, IntruderAttack, IntruderConfig, IntruderMode, IntruderPreview,
    IntruderRow, MAX_INTRUDER_CONCURRENCY, MAX_INTRUDER_REQUESTS, ResourcePool,
    builtin_intruder_presets, preview_intruder_attack,
};
use weft::kit::{ContextMenuModel, Tone};
use weft::{Act, Cx, El, col};

use crate::App;
use crate::http_text::{ParseError, head_and_body, parse_request, parse_tagged_request};
use crate::panes::Pane;
use crate::panes::editor::{pair, tags};
use crate::panes::history::HistoryDetail;
use crate::panes::message::Message;
use ui::{self, Size};

pub use sets::EditablePayloadSet;

pub const MODES: &[(IntruderMode, &str)] = &[
    (IntruderMode::Sniper, "Sniper"),
    (IntruderMode::BatteringRam, "Battering ram"),
    (IntruderMode::Pitchfork, "Pitchfork"),
    (IntruderMode::ClusterBomb, "Cluster bomb"),
];

/// The key of what `mode` does.
pub fn mode_desc(mode: IntruderMode) -> &'static str {
    match mode {
        IntruderMode::Sniper => "intruder.mode.sniper",
        IntruderMode::BatteringRam => "intruder.mode.battering_ram",
        IntruderMode::Pitchfork => "intruder.mode.pitchfork",
        IntruderMode::ClusterBomb => "intruder.mode.cluster_bomb",
    }
}

/// Why the pane's state does not make an attack, said in the window's language when shown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BuildError {
    Target,
    OriginForm,
    /// A custom block size of payload set `set` (1-based).
    BlockSize {
        set: usize,
    },
    /// Processing rule `rule` of set `set` (both 1-based), whose `field` is not a number.
    NotWhole {
        set: usize,
        rule: usize,
        field: RangeField,
    },
    /// The request in the editor does not parse.
    Parse(ParseError),
    /// A conversion tag of the template is not written right.
    Tag(TagError),
    /// Words from the engine.
    Other(String),
}

/// The end of a substring rule's range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RangeField {
    From,
    To,
}

impl BuildError {
    /// The sentence, from a window's or a handler's `format`.
    pub fn say(&self, format: impl Fn(&str, &[(&str, &dyn Display)]) -> String) -> String {
        match self {
            Self::Target => format("intruder.error.target", &[]),
            Self::OriginForm => format("intruder.error.origin_form", &[]),
            Self::BlockSize { set } => format("intruder.error.block_size", &[("set", set)]),
            Self::NotWhole { set, rule, field } => {
                let field = format(
                    match field {
                        RangeField::From => "intruder.error.from",
                        RangeField::To => "intruder.error.to",
                    },
                    &[],
                );
                format(
                    "intruder.error.not_whole",
                    &[("set", set), ("rule", rule), ("field", &field)],
                )
            }
            Self::Parse(error) => error.say(format),
            Self::Tag(error) => tags::say(error),
            Self::Other(why) => why.clone(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Tab {
    #[default]
    Positions,
    Results,
    Settings,
}

impl Tab {
    const ALL: [Tab; 3] = [Tab::Positions, Tab::Results, Tab::Settings];

    fn id(self) -> &'static str {
        match self {
            Tab::Positions => "positions",
            Tab::Results => "results",
            Tab::Settings => "settings",
        }
    }

    fn title_key(self) -> &'static str {
        match self {
            Tab::Positions => "intruder.tab.positions",
            Tab::Results => "intruder.tab.results",
            Tab::Settings => "intruder.tab.settings",
        }
    }
}

/// The Results toolbar's open panel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Panel {
    #[default]
    None,
    Filter,
    Columns,
}

/// The Results table's columns that can be hidden, in the table's order.
pub const OPTIONAL_COLUMNS: [(&str, &str); 5] = [
    ("odd", "intruder.col.odd"),
    ("length", "intruder.col.length"),
    ("duration", "intruder.col.duration"),
    ("grep", "intruder.col.grep"),
    ("error", "intruder.col.error"),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttackStatus {
    Running,
    Paused,
    Stopped,
    Finished,
}

/// The attack's results and the order the table shows them in. The order is worked out when
/// asked for and kept until the rows, the filter or the sort change, so a view run that changes
/// none of them (a hover, a chosen row, a key typed in another field) neither filters nor sorts
/// the whole attack.
#[derive(Default)]
pub struct Results {
    rows: Vec<IntruderRow>,
    /// Bumped by every change of `rows`.
    rev: u64,
    /// Rows that stand for a request sent (index above 0).
    sent: usize,
    /// A row came in with an index below an earlier one's.
    unordered: bool,
    /// The attack has ended and its answers have their scores.
    ranked: bool,
    shown: RefCell<Option<(ShownKey, Shown)>>,
}

/// What the order of the table was worked out from.
#[derive(Clone, PartialEq, Eq)]
struct ShownKey {
    rev: u64,
    needle: String,
    flagged_only: bool,
    sort_key: ResultSortKey,
    descending: bool,
}

/// The rows the table shows, in order: (the row's index, its position in the results).
pub type Shown = Rc<[(usize, usize)]>;

impl Deref for Results {
    type Target = [IntruderRow];

    fn deref(&self) -> &[IntruderRow] {
        &self.rows
    }
}

impl Results {
    /// The results of a finished attack, replacing what streamed in.
    pub fn replace(&mut self, rows: Vec<IntruderRow>) {
        self.sent = rows.iter().filter(|r| r.index > 0).count();
        self.unordered = rows.windows(2).any(|w| w[1].index <= w[0].index);
        self.ranked = rows.iter().any(|r| r.odd.is_some());
        self.rows = rows;
        self.rev += 1;
    }

    pub fn clear(&mut self) {
        self.replace(Vec::new());
    }

    /// A result as it streams in; one for an index already held is ignored. Results arrive in
    /// index order but for the ones a concurrent attack finishes early.
    pub fn push(&mut self, row: IntruderRow) {
        match self.rows.last() {
            Some(last) if last.index >= row.index => {
                if self.rows.iter().any(|r| r.index == row.index) {
                    return;
                }
                self.unordered = true;
            }
            _ => {}
        }
        self.sent += usize::from(row.index > 0);
        self.rows.push(row);
        self.rev += 1;
    }

    /// Whether the answers have their scores: they come when the attack ends.
    pub fn ranked(&self) -> bool {
        self.ranked
    }

    /// Requests sent so far.
    pub fn sent(&self) -> usize {
        self.sent
    }

    /// The row of result `index`.
    pub fn row(&self, index: usize) -> Option<&IntruderRow> {
        if !self.unordered {
            let at = self.rows.partition_point(|r| r.index < index);
            return self.rows.get(at).filter(|r| r.index == index);
        }
        self.rows.iter().find(|r| r.index == index)
    }

    /// The rows `filter_and_sort_rows` keeps, in its order, as they were last worked out.
    pub fn shown(
        &self,
        filter_text: &str,
        flagged_only: bool,
        sort_key: ResultSortKey,
        descending: bool,
    ) -> Shown {
        let key = ShownKey {
            rev: self.rev,
            needle: filter_text.trim().to_ascii_lowercase(),
            flagged_only,
            sort_key,
            descending,
        };
        if let Some((was, shown)) = &*self.shown.borrow()
            && *was == key
        {
            return Rc::clone(shown);
        }
        let plain = key.needle.is_empty()
            && !flagged_only
            && sort_key == ResultSortKey::Index
            && !self.unordered;
        let shown: Shown = if plain {
            let rows = self.rows.iter().enumerate();
            if descending {
                rows.rev().map(|(at, r)| (r.index, at)).collect()
            } else {
                rows.map(|(at, r)| (r.index, at)).collect()
            }
        } else {
            filter_and_sort_rows(&self.rows, filter_text, flagged_only, sort_key, descending)
                .into_iter()
                .map(|at| (self.rows[at].index, at))
                .collect()
        };
        *self.shown.borrow_mut() = Some((key, Rc::clone(&shown)));
        shown
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ResultSortKey {
    #[default]
    Index,
    Payload,
    Status,
    Odd,
    Length,
    Duration,
}

pub struct State {
    pub tab: Tab,
    pub target: String,
    pub raw: String,
    /// The conversion tags of the template run on each request, after its payloads are put in.
    /// Off until a person turns it on: a captured request may hold text that only looks like one.
    pub tags: bool,
    pub mode: IntruderMode,
    pub mode_open: bool,
    pub payload_sets: Vec<EditablePayloadSet>,
    pub active_set: usize,
    /// Which part of the chosen set shows under the positions tree.
    pub node: payloads::Node,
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
    pub build_error: Option<BuildError>,
    // Execution & results
    pub next_attack_id: u64,
    pub active_attack_id: Option<u64>,
    pub active_control: Option<Arc<AttackControl>>,
    pub status: Option<AttackStatus>,
    pub planned_for_run: usize,
    /// What the run's attack asked for; more than it planned when Max requests cut it.
    pub asked_for_run: proxy::RequestTotal,
    /// The authority of the last target that read as one; a `Host` header naming it follows
    /// the Target URL.
    target_origin: String,
    /// Positions in the template, from [`template_positions`].
    positions: usize,
    pub result_grep: GrepSettings,
    pub rows: Results,
    pub filter_text: String,
    pub flagged_only: bool,
    /// The order the user chose, and whether it is descending; see [`State::order`].
    pub sort: Option<(ResultSortKey, bool)>,
    pub panel: Panel,
    /// The result row whose message menu is open, and the menu.
    pub menu_row: Option<usize>,
    pub row_menu: ContextMenuModel,
    /// Whether each of [`OPTIONAL_COLUMNS`] is shown.
    pub shown_columns: [bool; OPTIONAL_COLUMNS.len()],
    /// The table's share of the Results body over the selected result.
    pub results_split: ui::SplitState,
    /// The payload sets' share of the Payloads page beside the chosen set's settings.
    pub sets_split: ui::SplitState,
    /// What Auto § did last, as words in the plan.
    pub marker_note: Option<String>,
    /// What the plan says of the template's tags.
    pub tag_note: Option<String>,
    /// The first payloads of each set as the attack would send them, or why it cannot say.
    pub samples: Result<Vec<Vec<String>>, BuildError>,
    /// The payload the Add field holds.
    pub add_payload: String,
    /// Which of the payload type, Copy from and processing rule (by index) selects is open.
    pub type_open: bool,
    pub copy_open: bool,
    pub rule_open: Option<usize>,
    pub redirect_open: bool,
    /// The workspace file the payload list loads from, and whether it is being read.
    pub file_path: String,
    pub loading_file: bool,
    pub selected_row: Option<usize>,
    /// The chosen result's exchange as History reads it, laid out for the shared pair.
    pub detail: Option<HistoryDetail>,
    pub detail_rev: u64,
    pub detail_error: Option<String>,
    pub pair: pair::State,
}

impl Default for State {
    fn default() -> Self {
        let presets: Vec<(String, Vec<String>)> = builtin_intruder_presets().into_iter().collect();
        let mut s = Self {
            tab: Tab::Positions,
            target: "http://127.0.0.1:3000".to_string(),
            raw: "GET /api/invoices/§101§ HTTP/1.1\nHost: 127.0.0.1:3000\n\n".to_string(),
            tags: false,
            mode: IntruderMode::Sniper,
            mode_open: false,
            payload_sets: vec![EditablePayloadSet::new(&[
                "101", "102", "103", "104", "105",
            ])],
            active_set: 0,
            node: payloads::Node::default(),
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
                redirects: RedirectMode::Never,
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
            asked_for_run: proxy::RequestTotal::default(),
            target_origin: "http://127.0.0.1:3000".to_string(),
            positions: 0,
            result_grep: GrepSettings::default(),
            rows: Results::default(),
            filter_text: String::new(),
            flagged_only: false,
            sort: None,
            panel: Panel::None,
            menu_row: None,
            row_menu: ContextMenuModel::default(),
            shown_columns: [true; OPTIONAL_COLUMNS.len()],
            results_split: ui::SplitState::new(0.5),
            sets_split: ui::SplitState::default(),
            marker_note: None,
            tag_note: None,
            samples: Ok(Vec::new()),
            add_payload: String::new(),
            type_open: false,
            copy_open: false,
            rule_open: None,
            redirect_open: false,
            file_path: String::new(),
            loading_file: false,
            selected_row: None,
            detail: None,
            detail_rev: 0,
            detail_error: None,
            pair: pair::State::default(),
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

    /// The results' order and whether it is descending: the one the user chose, else the oddest
    /// answers first once they have their scores.
    pub fn order(&self) -> (ResultSortKey, bool) {
        self.sort.unwrap_or(if self.rows.ranked() {
            (ResultSortKey::Odd, true)
        } else {
            (ResultSortKey::Index, false)
        })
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
        self.tag_note = if self.tags {
            // With the positions' defaults, as the baseline is sent.
            match run_tags(&clear_markers(&self.raw), false) {
                Ok((count, _)) => tags::on_note(count),
                Err(why) => Some(tags::say(&why)),
            }
        } else {
            tags::off_note(&self.raw)
        };
        match build_attack(self) {
            Ok(attack) => {
                self.build_error = None;
                let preview = preview_intruder_attack(&attack);
                self.samples = proxy::payloads::build_payload_lists(
                    &attack.payload_sets,
                    &preview.positions,
                    SAMPLE_PAYLOADS,
                )
                .map_err(|e| BuildError::Other(e.to_string()));
                self.preview = Some(preview);
            }
            Err(err) => {
                self.samples = Err(err.clone());
                self.build_error = Some(err);
                self.preview = None;
            }
        }
    }
}

/// How many payloads of a set the Payloads page previews.
pub const SAMPLE_PAYLOADS: usize = 8;

pub fn recompute_preview(app: &mut App) {
    app.intruder.refresh_preview();
}

pub fn opened(app: &mut App, _act: &mut Act) {
    app.intruder.refresh_preview();
    pair::load_wrap(app, |s| &mut s.intruder.pair);
}

/// The header's sub-tabs (`panes::subtabs`); Results counts its rows.
pub fn subtabs(app: &App) -> Vec<ui::SubTab> {
    let at = Tab::ALL
        .iter()
        .position(|&x| x == app.intruder.tab)
        .unwrap_or(0);
    let labels = Tab::ALL.map(|tab| app.text(tab.title_key()));
    let mut tabs = super::sections("intruder-tabs", labels.iter().map(String::as_str), at);
    for (tab, kind) in tabs.iter_mut().zip(Tab::ALL) {
        if kind == Tab::Results && !app.intruder.rows.is_empty() {
            tab.count = Some(app.intruder.rows.len());
        }
    }
    tabs
}

/// The header's sub-tab at `index` was chosen.
pub fn select_section(app: &mut App, index: usize) {
    if let Some(&tab) = Tab::ALL.get(index) {
        app.intruder.tab = tab;
    }
}

/// The island header's tools: the results' search, count, filter and table settings, the
/// running attack's Pause, and Start attack or Stop.
pub fn header_tools(app: &App, cx: &Cx) -> ui::HeaderTools<App> {
    results::header_tools(app, cx)
}

/// `msg`'s request as a text template these tools can edit and send, or why it cannot be one.
///
/// `msg.request` is display text: a body the recorder decoded (gzip, br) shows decoded under
/// its `Content-Encoding` header, and a binary body shows as a placeholder. The decoded text is
/// what an attack edits, so the header that no longer describes it goes; a body the text
/// cannot hold (not UTF-8, not a decoding of the bytes) is refused.
pub(crate) fn editable_request(msg: &Message) -> Result<String, BinaryBody> {
    let Some(bytes) = msg.request_body.as_deref().filter(|b| !b.is_empty()) else {
        return Ok(msg.request.clone());
    };
    let (head, sep, text) = match msg.request.find("\r\n\r\n") {
        Some(at) => (&msg.request[..at], "\r\n\r\n", &msg.request[at + 4..]),
        None => match msg.request.find("\n\n") {
            Some(at) => (&msg.request[..at], "\n\n", &msg.request[at + 2..]),
            None => (msg.request.as_str(), "\n\n", ""),
        },
    };
    if text.as_bytes() == bytes {
        return Ok(msg.request.clone());
    }
    let is_encoding = |line: &str| {
        line.split_once(':')
            .is_some_and(|(name, _)| name.trim().eq_ignore_ascii_case("content-encoding"))
    };
    let encoded = head.lines().any(is_encoding);
    // What the recorder shows for a body it could not turn into text.
    let placeholder = text == format!("[Binary body, {} bytes]", bytes.len());
    if encoded && !placeholder && !text.is_empty() {
        let nl = if sep == "\r\n\r\n" { "\r\n" } else { "\n" };
        let kept: Vec<&str> = head
            .lines()
            .map(|l| l.trim_end_matches('\r'))
            .filter(|l| !is_encoding(l))
            .collect();
        return Ok(format!("{}{sep}{text}", kept.join(nl)));
    }
    if !encoded && let Ok(body) = std::str::from_utf8(bytes) {
        return Ok(format!("{head}{sep}{body}"));
    }
    Err(BinaryBody(bytes.len()))
}

/// A request body, of this many bytes, that a text template cannot hold.
#[derive(Debug)]
pub(crate) struct BinaryBody(usize);

impl BinaryBody {
    pub(crate) fn say(&self, app: &App) -> String {
        app.format("intruder.error.binary_body", &[("n", &self.0)])
    }
}

/// Load `msg` into this tool and show it (`panes::message::send`): its origin becomes the
/// target and its request the template, with positions auto-marked (query, cookie and body
/// values) as Auto § does, which also says what it left unmarked. A body the template cannot hold as
/// text is refused with a toast.
pub fn receive(app: &mut App, act: &mut Act, msg: &Message) {
    let request = match editable_request(msg) {
        Ok(r) => r,
        Err(why) => {
            app.toast(
                Tone::Warning,
                app.format("intruder.toast.not_sent", &[("why", &why.say(app))]),
            );
            return;
        }
    };
    let s = &mut app.intruder;
    if let Ok(origin) = parse_target_origin(&msg.url) {
        s.target = origin;
    } else if !msg.host.is_empty() {
        s.target = format!("http://{}", msg.host);
    }
    if let Ok(origin) = parse_target_origin(&s.target) {
        s.target_origin = origin;
    }
    let (marked, left_out, coded) = auto_markers(&request);
    s.raw = marked;
    s.tags = false;
    s.tab = Tab::Positions;
    s.refresh_preview();
    app.open_pane(act, Pane::Intruder);
    positions::say_unmarked(app, left_out, coded);
}

/// The least width of the request template beside the positions tree.
const TEMPLATE_MIN_W: f32 = 460.0;

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let width = app.pane_width(cx, Pane::Intruder);
    let height = app.body_box(cx, Pane::Intruder).1;
    let size = Size::of(width);
    let s = &app.intruder;
    let body = match s.tab {
        Tab::Settings => payloads::settings_view(app, cx, size),
        // A narrow pane gives Results the whole of it; the tree is one tab away.
        Tab::Results if size == Size::Compact => results::view(app, cx, (width, height)),
        tab => {
            // Beside the tree the template keeps room for its title and marker buttons.
            let stacked = width - payloads::TREE_W < TEMPLATE_MIN_W;
            let split = ui::split(
                "intruder-split",
                cx.text("intruder.resize"),
                &s.sets_split,
                (width, height),
            )
            .stack(stacked)
            .bounds(0.2, 0.8);
            let split = if stacked {
                split.initial(0.45)
            } else {
                split.initial_px((width - payloads::TREE_W).max(payloads::TREE_W * 0.7))
            };
            let at = split.layout();
            let main = if tab == Tab::Results {
                results::view(app, cx, at.first)
            } else {
                positions::view(app, cx)
            };
            let column = payloads::column(app, cx, at.second.0);
            split
                .build(cx, main, column, |s| &mut s.intruder.sets_split)
                .w_full()
                .h_full()
        }
    };
    col().key("intruder-pane").w_full().h_full().child(
        col()
            .key(format!("intruder-body-{}", s.tab.id()))
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(body),
    )
}

/// The chosen result's request or response as find reads it, built when called; `None` while
/// no result is shown.
pub(crate) fn find_text(app: &App, request: bool) -> Option<impl Fn() -> String + '_> {
    let s = &app.intruder;
    let d = s.detail.as_ref().filter(|d| {
        s.rows
            .row(s.selected_row.unwrap_or(usize::MAX))
            .is_some_and(|r| r.traffic_id == Some(d.detail.record.id))
    })?;
    let (which, side) = if request {
        (pair::Which::Request, &d.view.request)
    } else {
        (pair::Which::Response, &d.view.response)
    };
    (!side.empty).then_some(move || s.pair.find_text(which, &d.view))
}

/// Whether the attack as configured can start.
fn can_start(s: &State) -> bool {
    s.build_error.is_none()
        && s.position_count() > 0
        && s.preview
            .as_ref()
            .is_some_and(|p| p.error.is_none() && p.planned_requests > 0)
}

/// `500 of 1000 requests` when Max requests cuts an attack that asks for `asked` down to
/// `planned`; `None` when nothing is cut.
fn cut_requests(app: &App, planned: usize, asked: proxy::RequestTotal) -> Option<String> {
    let key = if asked.at_least {
        "intruder.requests_of_more"
    } else if asked.count > planned {
        "intruder.requests_of"
    } else {
        return None;
    };
    Some(app.format(key, &[("planned", &planned), ("total", &asked.count)]))
}

/// `2 positions, 10 requests`: what the attack as configured would do.
pub(super) fn plan_summary(app: &App) -> String {
    let s = &app.intruder;
    let positions = s.position_count();
    let planned = s.preview.as_ref().map_or(0, |p| p.planned_requests);
    let count = |key: &str, n: usize| app.plural(key, n as f64, &[("n", &n)]);
    let asked = s.preview.as_ref().map(|p| p.asked).unwrap_or_default();
    let requests =
        cut_requests(app, planned, asked).unwrap_or_else(|| count("intruder.requests", planned));
    app.format(
        "intruder.plan",
        &[
            ("positions", &count("intruder.positions", positions)),
            ("requests", &requests),
        ],
    )
}

/// Number of payload sets required by `mode` for `positions` marked positions.
pub fn set_count_for(mode: IntruderMode, positions: usize) -> usize {
    match mode {
        IntruderMode::Sniper | IntruderMode::BatteringRam => 1,
        IntruderMode::Pitchfork | IntruderMode::ClusterBomb => positions.max(1),
    }
}

/// Run the tags of the template `raw`: how many there are, and whether one makes another value
/// each time. Its positions hold their defaults or, with `filled`, a payload.
fn run_tags(raw: &str, filled: bool) -> Result<(usize, bool), TagError> {
    let (head, body) = head_and_body(raw);
    let above = raw[..raw.len() - body.len()].matches('\n').count();
    let run = |text: &str, place| {
        let pieces: Vec<Piece> = text
            .split('§')
            .enumerate()
            .map(|(i, part)| match i % 2 == 1 && filled {
                true => Piece::Data(""),
                false => Piece::Text(part),
            })
            .collect();
        expand(&pieces, place).map(|made| (made.tags, made.varies))
    };
    let in_body = run(body, Place::Body).map_err(|e| TagError {
        line: e.line + above,
        ..e
    });
    let (in_head, varies) = run(head, Place::Head)?;
    let (in_body, body_varies) = in_body?;
    Ok((in_head + in_body, varies || body_varies))
}

/// The tag of the template `raw` no payload mends, as it is not written right.
fn tag_written_wrong(raw: &str) -> Option<TagError> {
    run_tags(raw, true).err().filter(TagError::is_written_wrong)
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

/// `text` with each of `spans`, which are in order and apart, between `§`.
fn marked_at(text: &str, spans: &[std::ops::Range<usize>]) -> String {
    let mut out = String::with_capacity(text.len() + spans.len() * 4);
    let mut from = 0;
    for span in spans {
        out.push_str(&text[from..span.start]);
        out.push('§');
        out.push_str(&text[span.clone()]);
        out.push('§');
        from = span.end;
    }
    out.push_str(&text[from..]);
    out
}

/// Mark between `§` every value the active audit tests: path segments, query, `Cookie` and body
/// values (form, JSON at any depth, XML, multipart). Returns the template and how many values
/// past the limit of one request are left unmarked, and whether the body is in a coding, where
/// nothing is marked.
pub fn auto_markers(raw: &str) -> (String, usize, bool) {
    let clean = clear_markers(raw);
    // The head ends at the first empty line; a body may use other line endings than it.
    let body_at = [("\n\n", 2), ("\n\r\n", 3)]
        .into_iter()
        .filter_map(|(blank, length)| clean.find(blank).map(|at| at + length))
        .min()
        .unwrap_or(clean.len());
    let (head, body) = clean.split_at(body_at);
    let mut left_out = 0;
    let mut mark = |text: &str, found: ValueSpans| {
        left_out += found.left_out;
        marked_at(text, &found.spans)
    };
    let mut content_type = "";
    let mut encoded = false;
    let mut out = String::with_capacity(clean.len());
    for (number, line) in head.split_inclusive('\n').enumerate() {
        let text = line.trim_end_matches(['\r', '\n']);
        let eol = &line[text.len()..];
        let header = text.split_once(':');
        if number == 0 {
            let mut parts = text.splitn(3, ' ');
            match (parts.next(), parts.next(), parts.next()) {
                (Some(method), Some(target), Some(version)) => {
                    let target = mark(target, target_value_spans(target));
                    out.push_str(&format!("{method} {target} {version}"));
                }
                _ => out.push_str(text),
            }
        } else if let Some((name, value)) = header
            && name.trim().eq_ignore_ascii_case("cookie")
        {
            out.push_str(name);
            out.push(':');
            out.push_str(&mark(value, cookie_value_spans(value)));
        } else {
            if let Some((name, value)) = header
                && name.trim().eq_ignore_ascii_case("content-type")
            {
                content_type = value.trim();
            }
            if let Some((name, value)) = header
                && name.trim().eq_ignore_ascii_case("content-encoding")
            {
                encoded |= proxy::active::is_encoded(Some(value));
            }
            out.push_str(text);
        }
        out.push_str(eol);
    }
    // A position in the bytes of a coding would only break them.
    let coded = encoded && !body.is_empty();
    if coded {
        out.push_str(body);
    } else if !body.is_empty() {
        out.push_str(&mark(body, body_value_spans(content_type, body)));
    }
    (out, left_out, coded)
}

fn parse_target_origin(raw: &str) -> Result<String, BuildError> {
    let trimmed = raw.trim().trim_end_matches('/');
    let rest = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .ok_or(BuildError::Target)?;
    let host_part = rest.split('/').next().unwrap_or("");
    if host_part.is_empty() || host_part.contains(char::is_whitespace) {
        return Err(BuildError::Target);
    }
    let scheme_len = trimmed.find("://").map_or(0, |i| i + 3);
    Ok(format!("{}{host_part}", &trimmed[..scheme_len]))
}

/// Set the Target URL. A `Host` header that named the old target names the new one; any other
/// is the operator's and stays.
fn set_target(s: &mut State, target: String) {
    s.target = target;
    let Ok(origin) = parse_target_origin(&s.target) else {
        return;
    };
    let old = std::mem::replace(&mut s.target_origin, origin);
    let mut at = 0;
    let mut followed = None;
    for line in s.raw.split_inclusive('\n') {
        let text = line.trim_end_matches(['\r', '\n']);
        if text.is_empty() {
            break;
        }
        if let Some((name, value)) = text.split_once(':')
            && name.eq_ignore_ascii_case("host")
            && let Some(host) = proxy::retargeted_host(value, &old, &s.target_origin)
        {
            let start = at + text.len() - value.trim_start().len();
            followed = Some((start..start + value.trim().len(), host));
            break;
        }
        at += line.len();
    }
    if let Some((range, host)) = followed {
        s.raw.replace_range(range, &host);
    }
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
) -> Result<IntruderConfig, BuildError> {
    let parsed = if state.tags {
        parse_tagged_request(&state.raw)
    } else {
        parse_request(&state.raw)
    }
    .map_err(BuildError::Parse)?;
    let absolute = parsed.target.starts_with("http://") || parsed.target.starts_with("https://");
    if absolute && !allow_absolute {
        return Err(BuildError::OriginForm);
    }
    let mut headers = HeaderList::new();
    for (name, val) in parsed.headers.iter() {
        // Content-Length is worked out from each request's body, unless the operator marked it.
        if name.eq_ignore_ascii_case("content-length") && !val.contains('§') {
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
        tags: state.tags,
    })
}

/// Build a `proxy::IntruderAttack` from the current pane state.
pub fn build_attack(state: &State) -> Result<IntruderAttack, BuildError> {
    let origin = parse_target_origin(&state.target)?;
    if state.tags
        && let Some(error) = tag_written_wrong(&state.raw)
    {
        return Err(BuildError::Tag(error));
    }
    let request = request_config(state, &origin, false)?;
    let needed = set_count_for(state.mode, engine_positions(&request));
    let payload_sets: Vec<PayloadSet> = (0..needed)
        .map(|i| match state.payload_sets.get(i) {
            Some(set) => set.to_set(i),
            None => EditablePayloadSet::new(&[]).to_set(i),
        })
        .collect::<Result<_, _>>()?;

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

/// Whether `text` holds `lower` (already lower case), whatever case `text` is in, without
/// copying `text`: the filter asks it of every field of every result at every key.
fn contains_ignoring_case(text: &str, lower: &str) -> bool {
    let (text, lower) = (text.as_bytes(), lower.as_bytes());
    text.len() >= lower.len()
        && text
            .windows(lower.len())
            .any(|w| w.eq_ignore_ascii_case(lower))
}

/// The positions in `rows` of the results the filter keeps, in the order asked for.
pub fn filter_and_sort_rows(
    rows: &[IntruderRow],
    filter_text: &str,
    flagged_only: bool,
    sort_key: ResultSortKey,
    descending: bool,
) -> Vec<usize> {
    let needle = filter_text.trim().to_ascii_lowercase();
    let mut out: Vec<usize> = (0..rows.len())
        .filter(|&at| {
            let row = &rows[at];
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
                || contains_ignoring_case(&row.url, &needle)
                || row
                    .error
                    .iter()
                    .chain(&row.chain_stop)
                    .any(|e| contains_ignoring_case(e, &needle))
                || row
                    .payloads
                    .iter()
                    .any(|p| contains_ignoring_case(p, &needle))
                || row
                    .extracts
                    .iter()
                    .any(|x| contains_ignoring_case(x, &needle))
        })
        .collect();

    out.sort_by(|&a, &b| {
        let (a, b) = (&rows[a], &rows[b]);
        let (at_a, at_b) = (a.index, b.index);
        let ord = match sort_key {
            ResultSortKey::Index => a.index.cmp(&b.index),
            ResultSortKey::Payload => a.payloads.cmp(&b.payloads),
            ResultSortKey::Status => a.status_code.cmp(&b.status_code),
            // Many answers score the same: those stay in the order they were sent, both ways.
            ResultSortKey::Odd => {
                let score = |row: &IntruderRow| row.odd.as_ref().map(|odd| odd.score);
                let (a, b) = (score(a), score(b));
                let ord = if descending { b.cmp(&a) } else { a.cmp(&b) };
                return ord.then_with(|| at_a.cmp(&at_b));
            }
            ResultSortKey::Length => a.response_bytes.cmp(&b.response_bytes),
            ResultSortKey::Duration => a.duration_ms.cmp(&b.duration_ms),
        }
        .then_with(|| a.index.cmp(&b.index));
        if descending { ord.reverse() } else { ord }
    });
    out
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
    fn framing_and_host_headers_of_the_template_reach_the_attack() {
        let state = state_with(
            "POST / HTTP/1.1\nHost: §a.example§\nTransfer-Encoding: chunked\nConnection: close\nContent-Length: 9\n\n§x§",
            IntruderMode::Sniper,
        );
        let request = build_attack(&state).unwrap().request;
        assert_eq!(request.headers.get("host"), Some("§a.example§"));
        assert_eq!(request.headers.get("transfer-encoding"), Some("chunked"));
        assert_eq!(request.headers.get("connection"), Some("close"));
        assert!(!request.headers.contains("content-length"));
        assert_eq!(state.preview.unwrap().positions.len(), 2);
    }

    #[test]
    fn the_tags_of_the_template_are_checked_while_it_is_written() {
        let mut s = state_with(
            "POST /<@url_encode>a b</@url_encode> HTTP/1.1\nHost: a\n\nv=<@base64_encode>§x§</@base64_encode>",
            IntruderMode::Sniper,
        );
        // Off, they are text.
        assert!(s.build_error.is_some(), "the request line has a space");
        s.tags = true;
        s.refresh_preview();
        assert_eq!(s.build_error, None);
        assert_eq!(s.position_count(), 1);
        assert_eq!(s.tag_note.as_deref(), Some("2 tags run when sent"));
        let request = proxy::first_request(&build_attack(&s).unwrap()).unwrap();
        assert!(request.url.ends_with("/a%20b"), "{}", request.url);
        assert_eq!(request.body, b"v=MTAx");

        s.raw.push_str("\n<@md5>");
        s.refresh_preview();
        let why = s.build_error.clone().unwrap().say(crate::i18n::format);
        assert_eq!(why, "Tag md5 on line 5: it is never closed");
    }

    #[test]
    fn a_position_never_cuts_through_a_tag() {
        let mut app = App::new(&tempfile::tempdir().unwrap().keep(), true);
        let raw = "GET /<@md5>a</@md5> HTTP/1.1\nHost: a\n\n";
        app.intruder.raw = raw.to_string();
        app.intruder.tags = true;
        positions::add_marker(&mut app);
        assert_eq!(app.intruder.raw, raw);
    }

    #[test]
    fn a_host_naming_the_target_follows_it_and_another_stays() {
        let mut s = state_with(
            "GET / HTTP/1.1\nHost: 127.0.0.1:3000\n\n",
            IntruderMode::Sniper,
        );
        for typed in [
            "http://a",
            "http://a.example",
            "http://",
            "https://b.example:8443",
        ] {
            set_target(&mut s, typed.to_string());
        }
        assert_eq!(s.raw, "GET / HTTP/1.1\nHost: b.example:8443\n\n");
        s.raw = "GET / HTTP/1.1\nHost: evil.example\n\n".to_string();
        set_target(&mut s, "http://c.example".to_string());
        assert_eq!(s.raw, "GET / HTTP/1.1\nHost: evil.example\n\n");
    }

    #[test]
    fn a_plan_cut_by_max_requests_says_how_many_of_how_many() {
        let mut app = App::new(&tempfile::tempdir().unwrap().keep(), true);
        let items: Vec<String> = (0..1000).map(|i| i.to_string()).collect();
        let items: Vec<&str> = items.iter().map(String::as_str).collect();
        app.intruder.payload_sets = vec![EditablePayloadSet::new(&items)];
        app.intruder.refresh_preview();
        assert_eq!(plan_summary(&app), "1 position, 500 of 1000 requests");
    }

    #[test]
    fn recursive_grep_runs_one_at_a_time_and_cluster_bomb_needs_it_last() {
        use super::sets::PayloadKind;
        let mut s = state_with(
            "GET /a/§1§/§2§ HTTP/1.1\nHost: 127.0.0.1:3000\n\n",
            IntruderMode::ClusterBomb,
        );
        let mut chained = EditablePayloadSet::new(&[]);
        chained.kind = PayloadKind::RecursiveGrep;
        chained.grep.initial = "t".into();
        chained.grep.start_after = "next=".into();
        s.payload_sets = vec![chained.clone(), EditablePayloadSet::new(&["x", "y"])];
        s.refresh_preview();
        let preview = s.preview.clone().unwrap();
        assert!(preview.one_at_a_time);
        assert!(
            preview
                .error
                .as_deref()
                .is_some_and(|e| e.contains("must be the last payload set")),
            "{preview:?}"
        );
        assert!(!can_start(&s));

        s.payload_sets = vec![EditablePayloadSet::new(&["x", "y"]), chained];
        s.refresh_preview();
        let preview = s.preview.clone().unwrap();
        assert_eq!(preview.error, None);
        assert!(preview.one_at_a_time);
        assert_eq!(preview.planned_requests, s.max_requests);
        assert!(can_start(&s));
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

        // A marker in Host is a position: the header is sent.
        let s = state_with("GET /a HTTP/1.1\nHost: §h§\n\n", IntruderMode::ClusterBomb);
        assert_eq!(s.position_count(), 1);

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
            auto_markers("GET /s?a=1&b HTTP/1.1\r\nHost: x\r\nCookie: k=v\r\n\r\n").0,
            "GET /§s§?a=§1§&b HTTP/1.1\r\nHost: x\r\nCookie: k=§v§\r\n\r\n"
        );
        let body = "{\n  \"zeta\": \"a\\\"b\",\n  \"alpha\": 7,\n  \"nested\": {\"x\": [1, \"]\"]},\n  \"ok\": true\n}";
        let marked = auto_markers(&format!("POST / HTTP/1.1\nHost: x\n\n{body}")).0;
        assert_eq!(
            marked.split_once("\n\n").unwrap().1,
            "{\n  \"zeta\": \"§a\\\"b§\",\n  \"alpha\": §7§,\n  \"nested\": {\"x\": [§1§, \"§]§\"]},\n  \"ok\": §true§\n}"
        );
    }

    #[test]
    fn auto_marks_xml_multipart_and_nested_json_as_the_audit_tests_them() {
        let after = |template: &str| {
            let (marked, left_out, _) = auto_markers(template);
            assert_eq!(left_out, 0, "{template}");
            marked
        };
        assert_eq!(
            after("POST / HTTP/1.1\nContent-Type: text/xml\n\n<a id=\"1\"><b>two</b></a>"),
            "POST / HTTP/1.1\nContent-Type: text/xml\n\n<a id=\"§1§\"><b>§two§</b></a>"
        );
        let head = "POST / HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=B\r\n\r\n";
        let part = |name: &str, value: &str| {
            format!("--B\r\nContent-Disposition: form-data; {name}\r\n\r\n{value}\r\n")
        };
        assert_eq!(
            after(&format!(
                "{head}{}{}--B--\r\n",
                part("name=\"t\"", "hi"),
                part("name=\"f\"; filename=\"a.txt\"", "data")
            )),
            format!(
                "{head}{}{}--B--\r\n",
                part("name=\"t\"", "§hi§"),
                part("name=\"f\"; filename=\"§a.txt§\"", "§data§")
            )
        );
        assert_eq!(
            after("POST / HTTP/1.1\n\nq=%7B%22id%22%3A5%7D"),
            "POST / HTTP/1.1\n\nq=%7B%22id%22%3A§5§%7D"
        );
        let many = format!("POST / HTTP/1.1\n\n[{}]", ["1"; 12].join(","));
        assert_eq!(auto_markers(&many).1, 4, "items past the array limit");
        let coded = "POST / HTTP/1.1\nContent-Encoding: gzip\n\na=1";
        assert_eq!(
            auto_markers(coded),
            (coded.to_string(), 0, true),
            "a coded body"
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
            auto_markers("GET /search?q=hello&page=2 HTTP/1.1\nCookie: sid=abc; role=user\n\n").0;
        assert_eq!(marker_count(&auto_q), 5);
        assert!(auto_q.contains("q=§hello§"));
        assert!(auto_q.contains("role=§user§"));

        let auto_json = auto_markers("POST / HTTP/1.1\nHost: a\n\n{\"user\":\"alice\",\"id\":7}").0;
        assert_eq!(marker_count(&auto_json), 2);
        assert!(auto_json.contains("\"§alice§\""));
        assert!(auto_json.contains("§7§"));
    }

    #[test]
    fn a_received_message_becomes_the_target_and_an_auto_marked_template() {
        let temp = tempfile::tempdir().unwrap();
        let dir =
            crate::backend::workspace_catalog::create_workspace_dir(&temp.path().join("w"), "W")
                .unwrap();
        let mut app = App::new(&dir, true);
        app.intruder.tab = Tab::Results;
        let msg = Message {
            method: "GET".into(),
            url: "https://shop.test:8443/search?q=shoes".into(),
            host: "shop.test:8443".into(),
            request: "GET /search?q=§old§shoes HTTP/1.1\nHost: shop.test:8443\n\n".into(),
            ..Message::default()
        };
        crate::panes::message::send(
            &mut app,
            &mut Act::default(),
            Pane::Intruder,
            &msg,
            crate::panes::message::Part::Request,
        );
        let s = &app.intruder;
        assert_eq!(s.target, "https://shop.test:8443");
        assert_eq!(
            s.raw,
            "GET /§search§?q=§oldshoes§ HTTP/1.1\nHost: shop.test:8443\n\n"
        );
        assert_eq!(s.tab, Tab::Positions);
        assert_eq!(s.position_count(), 2);
        assert!(s.build_error.is_none());
        assert_eq!(
            app.shell.tabs[app.shell.active].focus,
            Pane::Intruder.into()
        );

        // A binary body is refused: the template stays as it was.
        let binary = Message {
            request: "POST /up HTTP/1.1\nHost: shop.test:8443\n\n[Binary body, 3 bytes]".into(),
            request_body: Some(vec![0x00, 0xff, 0xfe]),
            ..msg
        };
        receive(&mut app, &mut Act::default(), &binary);
        assert_eq!(
            app.intruder.raw,
            "GET /§search§?q=§oldshoes§ HTTP/1.1\nHost: shop.test:8443\n\n"
        );
    }

    #[test]
    fn an_editable_request_matches_the_bytes_it_will_send() {
        let base = Message {
            request: "POST /a HTTP/1.1\r\nHost: a.test\r\nContent-Encoding: gzip\r\nAccept: */*\r\n\r\nq=1"
                .into(),
            request_body: Some(vec![0x1f, 0x8b, 0x08, 0x00]),
            ..Message::default()
        };
        // Decoded for display: the text is what is sent, so the encoding header goes.
        assert_eq!(
            editable_request(&base).unwrap(),
            "POST /a HTTP/1.1\r\nHost: a.test\r\nAccept: */*\r\n\r\nq=1"
        );
        // The text is the body: unchanged.
        let plain = Message {
            request: "POST /a HTTP/1.1\nHost: a.test\n\nq=1".into(),
            request_body: Some(b"q=1".to_vec()),
            ..Message::default()
        };
        assert_eq!(editable_request(&plain).unwrap(), plain.request);
        // Bytes the text cannot hold, encoded or not, are refused.
        for request in [
            "POST /a HTTP/1.1\nHost: a.test\n\n[Binary body, 3 bytes]",
            "POST /a HTTP/1.1\nHost: a.test\nContent-Encoding: br\n\n[Binary body, 3 bytes]",
        ] {
            let msg = Message {
                request: request.into(),
                request_body: Some(vec![0x00, 0xff, 0xfe]),
                ..Message::default()
            };
            assert!(editable_request(&msg).is_err(), "{request}");
        }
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
                odd: None,
                error: None,
                matches: vec![true],
                extracts: vec!["ok".into()],
                reflected: false,
                chain_stop: None,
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
                odd: None,
                error: None,
                matches: vec![false],
                extracts: vec![String::new()],
                reflected: false,
                chain_stop: Some("Chain stopped: the request limit (2) is reached.".into()),
            },
        ];

        let flagged = filter_and_sort_rows(&rows, "", true, ResultSortKey::Index, false);
        assert_eq!(flagged.len(), 1);
        assert_eq!(rows[flagged[0]].index, 1);

        let stopped = filter_and_sort_rows(&rows, "limit", false, ResultSortKey::Index, false);
        assert_eq!(stopped.len(), 1);
        assert_eq!(rows[stopped[0]].index, 2);

        let by_duration = filter_and_sort_rows(&rows, "", false, ResultSortKey::Duration, false);
        assert_eq!(rows[by_duration[0]].index, 2);
        assert_eq!(rows[by_duration[1]].index, 1);
    }

    pub(super) fn row_at(index: usize) -> IntruderRow {
        IntruderRow {
            index,
            payloads: vec![format!("p{index}")],
            url: format!("http://127.0.0.1/{index}"),
            status_code: Some(200),
            response_bytes: 100,
            duration_ms: index as u64,
            traffic_id: None,
            anomaly: false,
            odd: None,
            error: None,
            matches: Vec::new(),
            extracts: Vec::new(),
            reflected: false,
            chain_stop: None,
        }
    }

    #[test]
    fn the_filter_ignores_case_in_every_field_it_reads() {
        let mut row = row_at(1);
        row.url = "http://127.0.0.1/Admin/Panel".into();
        row.payloads = vec!["Secret-TOKEN".into()];
        let rows = vec![row];
        for (needle, kept) in [
            ("admin", 1),
            ("  ADMIN ", 1),
            ("token", 1),
            ("nope", 0),
            ("200", 1),
        ] {
            let at = filter_and_sort_rows(&rows, needle, false, ResultSortKey::Index, false);
            assert_eq!(at.len(), kept, "{needle}");
        }
    }

    #[test]
    fn results_keep_their_order_as_rows_stream_in_and_ignore_repeats() {
        let mut results = Results::default();
        for index in [1, 2, 4, 4, 3, 1] {
            results.push(row_at(index));
        }
        let held: Vec<usize> = results.iter().map(|r| r.index).collect();
        assert_eq!(
            held,
            [1, 2, 4, 3],
            "an index already held is not held twice"
        );
        assert_eq!(results.sent(), 4);
        // 3 came in after 4: the table puts it back.
        let shown = results.shown("", false, ResultSortKey::Index, false);
        let order: Vec<usize> = shown.iter().map(|&(index, _)| index).collect();
        assert_eq!(order, [1, 2, 3, 4]);
        assert_eq!(results.row(3).map(|r| r.index), Some(3));
        assert!(results.row(9).is_none());
        let newest_first = results.shown("", false, ResultSortKey::Index, true);
        let order: Vec<usize> = newest_first.iter().map(|&(index, _)| index).collect();
        assert_eq!(order, [4, 3, 2, 1]);
    }

    #[test]
    fn the_oddest_come_first_once_scored_unless_the_user_chose_an_order() {
        let shown = |s: &State| -> Vec<usize> {
            let (key, descending) = s.order();
            let shown = s.rows.shown("", false, key, descending);
            shown.iter().map(|&(index, _)| index).collect()
        };
        let mut s = State::default();
        for index in 0..5 {
            s.rows.push(row_at(index));
        }
        assert_eq!(shown(&s), [0, 1, 2, 3, 4], "as sent while it runs");
        let scored = |index: usize| {
            let score = [None, Some(0), Some(20), Some(700), Some(20)][index];
            let mut row = row_at(index);
            row.odd = score.map(|score| proxy::Oddity {
                score,
                reasons: Vec::new(),
            });
            row
        };
        s.rows.replace((0..5).map(scored).collect());
        assert_eq!(shown(&s), [3, 2, 4, 1, 0], "the baseline has no score");
        s.sort = Some((ResultSortKey::Index, false));
        assert_eq!(shown(&s), [0, 1, 2, 3, 4]);
        s.sort = Some((ResultSortKey::Odd, false));
        assert_eq!(shown(&s), [0, 1, 2, 4, 3]);
        s.sort = None;
        s.rows.clear();
        assert_eq!(s.order(), (ResultSortKey::Index, false));
    }

    #[test]
    fn results_work_the_order_out_again_only_when_something_changed() {
        let mut results = Results::default();
        results.replace((1..=5).map(row_at).collect());
        let a = results.shown("", false, ResultSortKey::Index, false);
        assert!(Rc::ptr_eq(
            &a,
            &results.shown("  ", false, ResultSortKey::Index, false)
        ));
        let filtered = results.shown("p3", false, ResultSortKey::Index, false);
        assert_eq!(filtered.iter().map(|&(i, _)| i).collect::<Vec<_>>(), [3]);
        let b = results.shown("", false, ResultSortKey::Index, false);
        assert!(!Rc::ptr_eq(&a, &b), "the filter had replaced the order");
        results.push(row_at(6));
        let c = results.shown("", false, ResultSortKey::Index, false);
        assert_eq!(c.len(), 6);
        results.clear();
        assert_eq!(
            results.shown("", false, ResultSortKey::Index, false).len(),
            0
        );
        assert_eq!(results.sent(), 0);
    }

    fn app_in(temp: &tempfile::TempDir) -> App {
        let dir =
            crate::backend::workspace_catalog::create_workspace_dir(&temp.path().join("w"), "W")
                .unwrap();
        App::new(&dir, true)
    }

    #[test]
    fn auto_marks_every_query_cookie_and_body_value_through_the_pane() {
        let temp = tempfile::tempdir().unwrap();
        let mut app = app_in(&temp);
        // The form body ends in a line break, as a request copied from History does.
        app.intruder.raw = "POST /login?next=home&lang=en HTTP/1.1\nHost: 127.0.0.1:3000\nCookie: sid=abc; theme=dark\nContent-Type: application/x-www-form-urlencoded\n\nuser=alice&pass=pw\n".to_string();
        app.intruder.refresh_preview();
        assert_eq!(app.intruder.position_count(), 0);

        positions::auto_mark(&mut app);

        let s = &app.intruder;
        assert_eq!(
            s.raw,
            "POST /§login§?next=§home§&lang=§en§ HTTP/1.1\nHost: 127.0.0.1:3000\nCookie: sid=§abc§; theme=§dark§\nContent-Type: application/x-www-form-urlencoded\n\nuser=§alice§&pass=§pw§\n"
        );
        assert_eq!(s.position_count(), 7);
        assert_eq!(s.preview.as_ref().unwrap().positions.len(), 7);
        assert_eq!(s.marker_note.as_deref(), Some("7 values marked"));
    }

    #[test]
    fn a_request_sent_here_says_what_is_left_unmarked() {
        let temp = tempfile::tempdir().unwrap();
        let mut app = app_in(&temp);
        let said = |app: &App, words: &str| {
            let logs = &app.shell.app_logs;
            logs.query(domain::AppLogLevel::Info, words, 10).len()
        };
        let send = |app: &mut App, head: &str, body: &str| {
            let msg = Message {
                url: "http://shop.test/a".into(),
                host: "shop.test".into(),
                request: format!("POST /a HTTP/1.1\nHost: shop.test\n{head}\n\n{body}"),
                ..Message::default()
            };
            receive(app, &mut Act::default(), &msg);
        };
        let coded = app.text("intruder.toast.coded_body");
        send(&mut app, "Content-Type: text/plain", "x");
        assert_eq!(said(&app, &coded), 0);
        send(&mut app, "Content-Encoding: zstd", "x=1");
        assert_eq!(said(&app, &coded), 1);

        let many: Vec<String> = (0..20_000).map(|i| format!("p{i}=1")).collect();
        let form = "Content-Type: application/x-www-form-urlencoded";
        send(&mut app, form, &many.join("&"));
        let left = auto_markers(&app.intruder.raw).1;
        assert!(left > 0, "more than one request's limit");
        let words = app.format("intruder.toast.left_out", &[("n", &left)]);
        assert_eq!(said(&app, &words), 1, "{words}");
    }

    #[test]
    fn auto_leaves_a_request_with_nothing_to_mark_as_it_is() {
        let temp = tempfile::tempdir().unwrap();
        let mut app = app_in(&temp);
        app.intruder.raw = "GET / HTTP/1.1\nHost: §a§\n\n".to_string();
        app.intruder.refresh_preview();
        let before = app.intruder.raw.clone();
        assert_eq!(
            app.intruder.position_count(),
            1,
            "the template's own § stays"
        );

        positions::auto_mark(&mut app);

        assert_eq!(app.intruder.raw, before);
        assert_eq!(app.intruder.position_count(), 1);
        let said = app.shell.app_logs.query(
            domain::AppLogLevel::Info,
            "No path, query, cookie or body values",
            1,
        );
        assert_eq!(said.len(), 1, "the toast says why nothing was marked");
    }

    #[test]
    fn the_first_payloads_of_a_set_follow_its_processing() {
        let mut s = state_with(
            "GET /a/§1§ HTTP/1.1\nHost: 127.0.0.1:3000\n\n",
            IntruderMode::Sniper,
        );
        s.payload_sets = vec![EditablePayloadSet::new(&["a", "bc"])];
        s.payload_sets[0]
            .rules
            .push(sets::EditableRule::new(sets::RuleKind::Case(
                proxy::payloads::CaseRule::Upper,
            )));
        s.refresh_preview();
        assert_eq!(s.samples, Ok(vec![vec!["A".to_string(), "BC".to_string()]]));
    }
}
