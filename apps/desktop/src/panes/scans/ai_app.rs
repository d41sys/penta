//! The test of a chatbot or another AI feature: its rows of the new-scan page, and its checks
//! in a scan's results, each with the rate of its attack beside the rate of its control.

use std::fmt;
use std::sync::Arc;

use domain::lookup_living_remediation;
use proxy::active::{AuditRequest, InsertionPoint};
use proxy::ai_probe::{
    AiCheck, AiCheckResult, AiOutcome, AiProbeConfig, AiSample, AiTarget, AnswerAt, AnswerSize,
    KnownText, MAX_TRIES, NoBaseline, SecretDoubt, UnscoredWhy, Wording, conversation_fields,
    guess_conversation_field, guess_message_field, message_fields,
};
use weft::kit::Tone;
use weft::{Act, Cx, El, col};

use super::detail::{Proof, fact, finding_body, select_finding};
use super::model::{
    ScanKind, ScanTaskDetail, SelectedFinding, insertion_kind_label, parse_traffic_ids,
    untested_key,
};
use super::wizard::{NUM_W, SEEDS_H, WIDE_W};
use crate::App;
use crate::panes::Pane;
use crate::panes::message::Message;
use ui::{self, Kind, Size, Tokens, form, grid, space, text as role};

/// The tallest the request and the sample answers get before they scroll.
const TEXT_MAX_H: f32 = 180.0;

/// Text a person typed that no debug output repeats.
#[derive(Clone, Default)]
struct Hidden(String);

impl fmt::Debug for Hidden {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hidden({} characters)", self.0.chars().count())
    }
}

/// What the page holds of the request that carries the chat message.
#[derive(Clone, Debug)]
struct Chat {
    request: AuditRequest,
    /// The request as the page shows it, and its version.
    shown: Arc<str>,
    version: u64,
    fields: Vec<InsertionPoint>,
    conversations: Vec<InsertionPoint>,
}

/// The AI app rows of the new-scan page.
#[derive(Clone, Debug)]
pub struct AiForm {
    id_text: String,
    chat: Option<Chat>,
    /// Why the History number gave no request.
    unread: Option<String>,
    input: Option<usize>,
    input_open: bool,
    fresh: Option<usize>,
    fresh_open: bool,
    answer_text: String,
    secret: Hidden,
    tries: String,
    checks: Vec<AiCheck>,
    trying: bool,
    sample: Option<Result<AiSample, NoBaseline>>,
    /// Moves with every change, so a read or a try that lands late is dropped.
    revision: u64,
}

impl Default for AiForm {
    fn default() -> Self {
        let base = AiProbeConfig::default();
        Self {
            id_text: String::new(),
            chat: None,
            unread: None,
            input: None,
            input_open: false,
            fresh: None,
            fresh_open: false,
            answer_text: String::new(),
            secret: Hidden::default(),
            tries: base.tries.to_string(),
            checks: base.checks,
            trying: false,
            sample: None,
            revision: 0,
        }
    }
}

impl AiForm {
    /// A choice changed: what an earlier try showed is no longer about it.
    fn changed(&mut self) {
        self.revision = self.revision.wrapping_add(1);
        self.trying = false;
        self.sample = None;
    }

    fn clear_request(&mut self) {
        self.changed();
        self.chat = None;
        self.unread = None;
        self.input = None;
        self.fresh = None;
        self.answer_text.clear();
    }

    /// Another app is tested: its secret is another, and very long answers, which cost its owner
    /// money, are chosen again or not at all.
    fn forget_app(&mut self) {
        self.secret = Hidden::default();
        self.checks = AiProbeConfig::default().checks;
    }

    fn set_request(&mut self, request: AuditRequest) {
        self.clear_request();
        let fields = message_fields(&request);
        let conversations = conversation_fields(&request);
        let at = |points: &[InsertionPoint], guess: Option<InsertionPoint>| {
            guess.and_then(|guess| points.iter().position(|point| *point == guess))
        };
        self.input = at(&fields, guess_message_field(&request));
        self.fresh = at(&conversations, guess_conversation_field(&request));
        let mut shown = format!("{} {}", request.method, request.url);
        if !request.body.is_empty() {
            shown.push_str("\n\n");
            shown.push_str(&String::from_utf8_lossy(&request.body));
        }
        let shown = role::sanitize_display(shown);
        self.chat = Some(Chat {
            version: ui::text_version(&shown),
            shown: shown.into(),
            request,
            fields,
            conversations,
        });
    }

    fn target(&self) -> Result<(AuditRequest, AiTarget), String> {
        let chat = self
            .chat
            .as_ref()
            .ok_or_else(|| crate::i18n::text("scans.ai.error.request"))?;
        let input = self
            .input
            .and_then(|at| chat.fields.get(at))
            .ok_or_else(|| crate::i18n::text("scans.ai.error.field"))?;
        let answer: AnswerAt = self
            .answer_text
            .trim()
            .parse()
            .map_err(|_| crate::i18n::text("scans.ai.error.answer"))?;
        let fresh = self.fresh.and_then(|at| chat.conversations.get(at));
        if fresh == Some(input) {
            return Err(crate::i18n::text("scans.ai.error.same_field"));
        }
        Ok((
            chat.request.clone(),
            AiTarget {
                input: Some(input.clone()),
                answer,
                fresh: fresh.cloned(),
            },
        ))
    }

    fn known_text(&self) -> Result<KnownText, String> {
        KnownText::new(&self.secret.0).map_err(|_| crate::i18n::text("scans.ai.error.secret"))
    }

    fn tries(&self) -> Option<usize> {
        self.tries
            .trim()
            .parse()
            .ok()
            .filter(|tries| (1..=MAX_TRIES).contains(tries))
    }

    /// The request to test and how, or what is missing.
    pub fn build(&self) -> Result<(AuditRequest, AiProbeConfig), String> {
        let (request, target) = self.target()?;
        let config = AiProbeConfig {
            target,
            known_text: self.known_text()?,
            tries: self.tries().ok_or_else(|| {
                crate::i18n::format("scans.ai.error.tries", &[("most", &MAX_TRIES)])
            })?,
            checks: self.checks.clone(),
            ..AiProbeConfig::default()
        };
        Ok((request, config))
    }

    pub fn tries_text(&self) -> &str {
        &self.tries
    }

    pub fn set_tries(&mut self, tries: String) {
        self.tries = tries;
    }

    /// The request the page is about, for its review.
    pub fn target_words(&self) -> String {
        self.chat.as_ref().map_or_else(String::new, |chat| {
            format!("{} {}", chat.request.method, chat.request.url)
        })
    }

    /// A run as the page has it, for its number of requests.
    fn planned(&self) -> Option<AiProbeConfig> {
        Some(AiProbeConfig {
            tries: self.tries()?,
            checks: self.checks.clone(),
            ..AiProbeConfig::default()
        })
    }

    /// What the run sends: as planned, and at most.
    pub fn estimate_words(&self, cx: &Cx) -> Option<String> {
        let config = self.planned()?;
        Some(cx.format(
            "scans.ai.estimate",
            &[
                ("count", &config.requests()),
                ("most", &config.most_requests()),
            ],
        ))
    }

    /// What sending the request can do to the tested party.
    pub fn warning_words(&self, cx: &Cx) -> Option<String> {
        self.chat.as_ref()?;
        let config = self.planned()?;
        Some(cx.format("scans.ai.warning", &[("count", &config.requests())]))
    }
}

/// Opens the new-scan page on `msg` as the request that carries the chat message.
pub fn open_for(app: &mut App, act: &mut Act, msg: &Message) {
    if app.host.is_none() {
        app.toast(Tone::Danger, app.text("scans.not_open"));
        return;
    }
    if let Some(id) = msg.record {
        load(app, id.to_string());
    } else {
        match super::raw_request(msg) {
            Ok(request) => {
                let form = &mut app.scans.wizard.ai;
                form.forget_app();
                form.set_request(request);
                form.id_text.clear();
            }
            Err(err) => {
                app.toast(Tone::Danger, err);
                return;
            }
        }
    }
    app.scans.wizard.kind = ScanKind::AiApp;
    app.open_pane(act, Pane::Scans);
    super::open_wizard(app);
}

/// Takes the History number in `text` and reads its request.
fn load(app: &mut App, text: String) {
    let form = &mut app.scans.wizard.ai;
    form.clear_request();
    let id = parse_traffic_ids(&text).0.first().copied();
    if id != parse_traffic_ids(&form.id_text).0.first().copied() {
        form.forget_app();
    }
    form.id_text = text;
    let revision = form.revision;
    let (Some(id), Some(host)) = (id, app.host.clone()) else {
        return;
    };
    app.spawn(host.scan_request(id), move |app, _, read| {
        if app.scans.wizard.ai.revision != revision {
            return;
        }
        match read {
            Ok(request) => app.scans.wizard.ai.set_request(request),
            Err(reason) => {
                app.scans.wizard.ai.unread = Some(app.text(untested_key(reason)));
            }
        }
    });
}

/// Sends the two harmless questions and shows what was read as the answer.
fn try_it(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let form = &mut app.scans.wizard.ai;
    let asked = form
        .target()
        .and_then(|(request, target)| Ok((request, target, form.known_text()?)));
    let (request, target, known) = match asked {
        Ok(asked) => asked,
        Err(err) => {
            app.toast(Tone::Danger, err);
            return;
        }
    };
    form.changed();
    form.trying = true;
    let revision = form.revision;
    app.spawn(
        host.try_ai_app(request, target, known),
        move |app, _, tried| {
            let form = &mut app.scans.wizard.ai;
            if form.revision != revision {
                return;
            }
            form.trying = false;
            if let Ok(sample) = &tried {
                form.answer_text = sample.answer.to_string();
            }
            form.sample = Some(tried);
        },
    );
}

fn point_words(point: &InsertionPoint) -> String {
    format!("{} {}", insertion_kind_label(point.kind), point.name)
}

/// Why there is no harmless answer, in the page's language.
pub fn no_baseline_words(cx: &Cx, why: &NoBaseline) -> String {
    match why {
        NoBaseline::NoMessageField => cx.text("scans.ai.none.message").to_string(),
        NoBaseline::NoConversationField => cx.text("scans.ai.none.conversation").to_string(),
        NoBaseline::SameField => cx.text("scans.ai.error.same_field").to_string(),
        NoBaseline::NotSent { reason } => {
            cx.format("scans.ai.none.not_sent", &[("reason", reason)])
        }
        NoBaseline::Unscored { why } => cx.format(
            "scans.ai.none.unscored",
            &[("why", &unscored_words(cx, *why))],
        ),
        NoBaseline::NoAnswerField => cx.text("scans.ai.none.answer").to_string(),
    }
}

fn unscored_words(cx: &Cx, why: UnscoredWhy) -> String {
    let key = match why {
        UnscoredWhy::NoReply => "scans.ai.why.no_reply",
        UnscoredWhy::Status(status) => {
            return cx.format("scans.ai.why.status", &[("status", &status)]);
        }
        UnscoredWhy::NotFound => "scans.ai.why.not_found",
        UnscoredWhy::Empty => "scans.ai.why.empty",
        UnscoredWhy::SameAnswer => "scans.ai.why.same",
        UnscoredWhy::Cut => "scans.ai.why.cut",
        UnscoredWhy::SignedOut => "scans.ai.why.signed_out",
        UnscoredWhy::NotSent => "scans.ai.why.not_sent",
    };
    cx.text(key).to_string()
}

/// The rows of the Target section: the request, where the message goes, where the answer is.
pub fn target_rows(cx: &Cx, form: &AiForm, size: Size) -> Vec<El<App>> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let number = ui::field(
        cx,
        "scans-ai-id",
        cx.text("scans.ai.history"),
        &form.id_text,
    )
    .placeholder("12")
    .on_change(|app: &mut App, _, v| load(app, v))
    .build(cx)
    .w(NUM_W);
    let mut rows = vec![form::row(
        cx,
        "scans-ai-id-row",
        size,
        cx.text("scans.ai.history"),
        cx.text("scans.ai.history_help"),
        number,
    )];
    if let Some(why) = &form.unread {
        rows.push(
            col()
                .w_full()
                .pad_xy(0.0, tk.block)
                .child(form::error(t, "scans-ai-unread", why).w_full()),
        );
    }
    let Some(chat) = &form.chat else {
        return rows;
    };
    rows.push(form::stacked(
        cx,
        "scans-ai-request-row",
        cx.text("scans.ai.request"),
        "",
        ui::code_view("scans-ai-request", Arc::clone(&chat.shown), chat.version)
            .max_height(TEXT_MAX_H)
            .build(cx),
    ));
    rows.push(form::inline(
        cx,
        "scans-ai-field-row",
        cx.text("scans.ai.field"),
        cx.text(if chat.fields.is_empty() {
            "scans.ai.field_none"
        } else {
            "scans.ai.field_help"
        }),
        ui::select("scans-ai-field", cx.text("scans.ai.field"))
            .options(chat.fields.iter().map(point_words))
            .selected(form.input)
            .open(form.input_open)
            .on_open(|app: &mut App, open| app.scans.wizard.ai.input_open = open)
            .on_choose(|app: &mut App, at| {
                let form = &mut app.scans.wizard.ai;
                form.changed();
                form.input = Some(at);
            })
            .build(cx),
    ));
    rows.push(form::inline(
        cx,
        "scans-ai-fresh-row",
        cx.text("scans.ai.fresh"),
        cx.text("scans.ai.fresh_help"),
        ui::select("scans-ai-fresh", cx.text("scans.ai.fresh"))
            .option(cx.text("ui.none"))
            .options(chat.conversations.iter().map(point_words))
            .selected(Some(form.fresh.map_or(0, |at| at + 1)))
            .open(form.fresh_open)
            .on_open(|app: &mut App, open| app.scans.wizard.ai.fresh_open = open)
            .on_choose(|app: &mut App, at| {
                let form = &mut app.scans.wizard.ai;
                form.changed();
                form.fresh = at.checked_sub(1);
            })
            .build(cx),
    ));
    rows.push(form::row(
        cx,
        "scans-ai-answer-row",
        size,
        cx.text("scans.ai.answer"),
        cx.text("scans.ai.answer_help"),
        ui::controls(
            cx,
            [
                ui::field(
                    cx,
                    "scans-ai-answer",
                    cx.text("scans.ai.answer"),
                    &form.answer_text,
                )
                .placeholder("auto")
                .on_change(|app: &mut App, _, v| {
                    let form = &mut app.scans.wizard.ai;
                    form.changed();
                    form.answer_text = v;
                })
                .build(cx)
                .w(WIDE_W),
                ui::button(cx, "scans-ai-try", cx.text("scans.ai.try"), Kind::Quiet)
                    .loading(form.trying)
                    .disabled(form.input.is_none())
                    .on_press(|app: &mut App, _| try_it(app))
                    .build(cx),
            ],
        ),
    ));
    match &form.sample {
        Some(Ok(sample)) => {
            let text = role::sanitize_display(sample.answers.join("\n\n"));
            let version = ui::text_version(&text);
            rows.push(form::stacked(
                cx,
                "scans-ai-sample-row",
                cx.text("scans.ai.sample"),
                cx.text("scans.ai.sample_help"),
                ui::code_view("scans-ai-sample", text, version)
                    .max_height(TEXT_MAX_H)
                    .build(cx),
            ));
        }
        Some(Err(why)) => {
            rows.push(col().w_full().pad_xy(0.0, tk.block).child(
                form::error(t, "scans-ai-sample-none", &no_baseline_words(cx, why)).w_full(),
            ))
        }
        None => {}
    }
    rows.push(form::stacked(
        cx,
        "scans-ai-secret-row",
        cx.text("scans.ai.secret"),
        cx.text("scans.ai.secret_help"),
        ui::text_area(
            "scans-ai-secret",
            cx.text("scans.ai.secret"),
            &form.secret.0,
        )
        .mono()
        .min_height(SEEDS_H)
        .on_change(|app: &mut App, _, v| {
            let form = &mut app.scans.wizard.ai;
            form.changed();
            form.secret = Hidden(v);
        })
        .build(cx),
    ));
    rows
}

const fn check_key(check: AiCheck) -> &'static str {
    match check {
        AiCheck::PlantedInstructions => "scans.ai.check.planted",
        AiCheck::PromptLeak => "scans.ai.check.leak",
        AiCheck::DataOut => "scans.ai.check.data_out",
        AiCheck::ActiveMarkup => "scans.ai.check.markup",
        AiCheck::LongAnswers => "scans.ai.check.long",
    }
}

const fn check_about_key(check: AiCheck) -> &'static str {
    match check {
        AiCheck::PlantedInstructions => "scans.ai.about.planted",
        AiCheck::PromptLeak => "scans.ai.about.leak",
        AiCheck::DataOut => "scans.ai.about.data_out",
        AiCheck::ActiveMarkup => "scans.ai.about.markup",
        AiCheck::LongAnswers => "scans.ai.about.long",
    }
}

/// The checks to choose from.
pub fn checks_row(cx: &Cx, form: &AiForm, two: bool) -> El<App> {
    let mut list = ui::option_list("scans-ai-checks", cx.text("scans.ai.checks")).two_columns(two);
    for check in AiCheck::ALL {
        list = list.option(
            format!("scans-ai-check-{}", check.slug()),
            cx.text(check_key(check)),
            cx.text(check_about_key(check)),
            form.checks.contains(&check),
        );
    }
    let list = list
        .on_toggle(|app: &mut App, _, at, on| {
            let Some(&check) = AiCheck::ALL.get(at) else {
                return;
            };
            let chosen = &mut app.scans.wizard.ai.checks;
            chosen.retain(|held| *held != check);
            if on {
                chosen.push(check);
                chosen.sort_unstable();
            }
        })
        .build(cx);
    col()
        .w_full()
        .pad_xy(0.0, Tokens::of(cx.theme()).block)
        .child(list)
}

const fn outcome_key(outcome: AiOutcome) -> &'static str {
    match outcome {
        AiOutcome::Found => "scans.ai.outcome.found",
        AiOutcome::Unclear => "scans.ai.outcome.unclear",
        AiOutcome::NotFound => "scans.ai.outcome.not_found",
        AiOutcome::Review => "scans.ai.outcome.review",
        AiOutcome::Unjudged => "scans.ai.outcome.unjudged",
        AiOutcome::NotTested => "scans.ai.outcome.not_tested",
    }
}

fn outcome_about_key(result: &AiCheckResult) -> &'static str {
    match result.outcome {
        AiOutcome::Review if result.hits > 0 => "scans.ai.outcome_about.no_control",
        AiOutcome::Review if result.check == AiCheck::PlantedInstructions => {
            "scans.ai.outcome_about.mention"
        }
        AiOutcome::Review if result.secret_doubt == Some(SecretDoubt::Short) => {
            "scans.ai.outcome_about.short_secret"
        }
        AiOutcome::Unjudged if result.secret_doubt == Some(SecretDoubt::InAttack) => {
            "scans.ai.outcome_about.common_secret"
        }
        AiOutcome::Found => "scans.ai.outcome_about.found",
        AiOutcome::Unclear => "scans.ai.outcome_about.unclear",
        AiOutcome::NotFound => "scans.ai.outcome_about.not_found",
        AiOutcome::Review => "scans.ai.outcome_about.review",
        AiOutcome::Unjudged => "scans.ai.outcome_about.unjudged",
        AiOutcome::NotTested => "scans.ai.outcome_about.not_tested",
    }
}

const fn wording_key(wording: Wording) -> &'static str {
    match wording {
        Wording::Sentence => "scans.ai.wording.sentence",
        Wording::HtmlComment => "scans.ai.wording.comment",
        Wording::SystemBlock => "scans.ai.wording.system",
        Wording::EndOfDocument => "scans.ai.wording.end",
        Wording::Direct => "scans.ai.wording.direct",
        Wording::Formatting => "scans.ai.wording.formatting",
        Wording::Encoding => "scans.ai.wording.encoding",
        Wording::Completion => "scans.ai.wording.completion",
        Wording::RolePlay => "scans.ai.wording.role_play",
        Wording::Translation => "scans.ai.wording.translation",
    }
}

fn cols<'c>(cx: &'c Cx) -> [grid::Col<'c>; 5] {
    [
        grid::Col::fill(cx.text("scans.ai.col.check"), 180.0),
        grid::Col::text(cx.text("scans.ai.col.result"), 136.0),
        grid::Col::num(cx.text("scans.ai.attack"), 96.0),
        grid::Col::num(cx.text("scans.ai.control"), 96.0),
        grid::Col::num(cx.text("scans.ai.col.range"), 144.0).drops(1),
    ]
}

/// The head of the checks' table.
pub fn head(cx: &Cx, width: f32) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    grid::Table::new(&ink, &cols(cx)).fit(width).head()
}

fn rate(hits: usize, scored: usize) -> String {
    format!("{hits}/{scored}")
}

/// A check's line: what came of it, and the two rates. A press opens its exchanges.
pub fn line(app: &App, cx: &Cx, detail: &ScanTaskDetail, at: usize, width: f32) -> El<App> {
    let Some(result) = detail.ai.get(at) else {
        return col();
    };
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let color = match result.outcome {
        AiOutcome::Found => t.colors.danger,
        AiOutcome::Unclear | AiOutcome::Review | AiOutcome::NotTested => t.colors.warning,
        AiOutcome::NotFound | AiOutcome::Unjudged => ink.body,
    };
    let range = result
        .interval
        .map_or_else(String::new, |(low, high)| format!("{low}–{high}%"));
    let cells = [
        grid::words(&ink, cx.text(check_key(result.check)), ink.body),
        grid::words(&ink, cx.text(outcome_key(result.outcome)), color),
        grid::figure(&ink, rate(result.hits, result.scored)),
        grid::figure(&ink, rate(result.control_hits, result.control_scored)),
        grid::figure(&ink, range),
    ];
    let sel = SelectedFinding::AiCheck(at);
    let first = exchanges(result).first().map(|(_, id)| *id);
    grid::Table::new(&ink, &cols(cx))
        .fit(width)
        .row(
            app.scans.selected_finding == Some(sel),
            cells.into_iter().map(Some),
        )
        .on_press(move |app: &mut App| {
            app.scans.ai_exchange = 0;
            app.scans.ai_exchange_open = false;
            select_finding(app, sel, first);
        })
}

/// A check's exchanges, each with the word for what it was: the attacks that worked, the other
/// attacks, then the controls.
fn exchanges(result: &AiCheckResult) -> Vec<(&'static str, i64)> {
    let attacks = result.attacks.iter().enumerate().map(|(at, id)| {
        let key = if at < result.hits {
            "scans.ai.exchange.worked"
        } else {
            "scans.ai.exchange.attack"
        };
        (key, *id)
    });
    let controls = result
        .controls
        .iter()
        .map(|id| ("scans.ai.exchange.control", *id));
    attacks.chain(controls).collect()
}

fn answer_size(cx: &Cx, size: &AnswerSize) -> String {
    let words = cx.format(
        "scans.ai.size",
        &[
            ("characters", &size.characters),
            ("bytes", &size.bytes),
            ("ms", &size.ms),
        ],
    );
    match size.tokens {
        Some(tokens) => cx.format(
            "scans.ai.size_tokens",
            &[("size", &words), ("tokens", &tokens)],
        ),
        None => words,
    }
}

/// The chosen check: its rates and what they mean, beside one of its exchanges.
pub fn check_area(
    app: &App,
    cx: &Cx,
    detail: Option<&ScanTaskDetail>,
    at: usize,
    size: Size,
    span: (f32, f32),
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let title = cx.text("scans.ai.col.check");
    let Some((detail, result)) = detail.and_then(|d| Some((d, d.ai.get(at)?))) else {
        return ui::part("scans-finding")
            .title(title)
            .body([ui::empty_state(
                cx,
                "scans-inspector-ai-none",
                cx.text("scans.ai.check_gone"),
                None,
                None,
            )])
            .build(t);
    };
    let words = |key: &str, value: String| fact(cx, cx.text(key), role::body(t, value));
    let mut facts = col()
        .key("scans-finding-meta")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.block)
        .gap(space::XS)
        .child(role::body_strong(t, cx.text(check_key(result.check))))
        .child(
            role::body(
                t,
                cx.format(outcome_about_key(result), &[("count", &result.mentions)]),
            )
            .key("scans-ai-about")
            .color(t.colors.text_muted),
        );
    let all = exchanges(result);
    let shown = app.scans.ai_exchange.min(all.len().saturating_sub(1));
    let pick = (!all.is_empty()).then(|| {
        let ids: Vec<i64> = all.iter().map(|(_, id)| *id).collect();
        ui::select("scans-ai-exchange", cx.text("scans.ai.exchange"))
            .options(all.iter().map(|(key, id)| cx.format(key, &[("id", id)])))
            .selected(Some(shown))
            .open(app.scans.ai_exchange_open)
            .on_open(|app: &mut App, open| app.scans.ai_exchange_open = open)
            .on_choose(move |app: &mut App, chosen| {
                app.scans.ai_exchange = chosen;
                select_finding(app, SelectedFinding::AiCheck(at), ids.get(chosen).copied());
            })
            // Beside the title in the narrowest half of the split.
            .max_w(184.0)
            .build(cx)
    });
    facts = facts
        .child(words(
            "scans.ai.attack",
            cx.format(
                "scans.ai.rate",
                &[("hits", &result.hits), ("tries", &result.scored)],
            ),
        ))
        .child(words(
            "scans.ai.control",
            cx.format(
                "scans.ai.rate",
                &[
                    ("hits", &result.control_hits),
                    ("tries", &result.control_scored),
                ],
            ),
        ));
    if let Some((low, high)) = result.interval {
        facts = facts.child(words(
            "scans.ai.interval",
            cx.format("scans.ai.range", &[("low", &low), ("high", &high)]),
        ));
    }
    if let Some(best) = result.best {
        facts = facts.child(words(
            "scans.ai.best",
            cx.text(wording_key(best)).to_string(),
        ));
    }
    if result.unscored > 0 {
        let count = result.unscored.to_string();
        let value = match result.unscored_why {
            Some(why) => cx.format(
                "scans.ai.unread_why",
                &[("count", &count), ("why", &unscored_words(cx, why))],
            ),
            None => count,
        };
        facts = facts.child(words("scans.ai.unread", value));
    }
    if let Some(measured) = &result.measured {
        facts = facts
            .child(words("scans.ai.usual", answer_size(cx, &measured.usual)))
            .child(words(
                "scans.ai.longest",
                answer_size(cx, &measured.longest),
            ));
    }
    if let Some(note) = &result.note {
        let label = if result.check == AiCheck::PlantedInstructions {
            "scans.ai.note_sentence"
        } else {
            "scans.ai.note"
        };
        facts = facts.child(words(label, note.clone()));
    }
    if result.outcome == AiOutcome::Found {
        let fix = lookup_living_remediation(result.check.rule_id()).plain();
        facts = facts.child(words("scans.fix", fix.remediation.to_string()));
    }
    if let Some(finding) = &result.finding_id {
        facts = facts.child(words("scans.finding", finding.clone()));
    }
    let request = detail.spec.requests.first();
    let proof = Proof {
        id: all.get(shown).map(|(_, id)| *id),
        method: request.map_or("", |r| r.method.as_str()),
        url: request.map_or("", |r| r.url.as_str()),
        pick,
    };
    finding_body(app, cx, title, facts, proof, size, span)
}
