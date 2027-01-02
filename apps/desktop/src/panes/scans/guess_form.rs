//! The form parts of the scans that guess names: the method, the wordlist, the filter over the
//! answers, and the question asked before a request that may change data is sent.

use std::path::PathBuf;

use proxy::calibrate::{AnswerFilter, Conditions, Ranges};
use proxy::discovery::only_reads;
use proxy::wordlists::{STARTER_WORDLIST, WordSource};
use weft::{Act, Cx, El, FileChoice, OpenOptions, col};

use super::model::{ScanKind, parse_lines};
use crate::App;
use ui::{self, Kind, Size, Tokens, form, space, text as role};

/// The methods names are guessed with, those that only read first.
pub const METHODS: [&str; 7] = ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"];

/// The native file panel's tag (`panes::on_file_choice`).
const FILE_TAG: &str = "scans-wordlist-file";

/// The least height of a typed list of names.
const WORDS_H: f32 = 96.0;

// ---- The wordlist -------------------------------------------------------------------------

/// Where the names of a scan type can come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum From {
    /// A list of Penta's, by its id; the empty one is what the engine uses by itself.
    List(&'static str),
    Typed,
    File,
}

const PATH_LISTS: &[(From, &str)] = &[
    (From::List(STARTER_WORDLIST), "scans.words.starter"),
    (From::List("web-paths"), "scans.words.web"),
    (From::List("api-endpoints"), "scans.words.api"),
    (From::List("backup-config"), "scans.words.backup"),
    (From::Typed, "scans.words.own"),
    (From::File, "scans.words.file"),
];
const HOST_LISTS: &[(From, &str)] = &[
    (From::List("subdomains"), "scans.words.hosts"),
    (From::Typed, "scans.words.own"),
    (From::File, "scans.words.file"),
];
/// Typed names are the form's extra names.
const PARAM_LISTS: &[(From, &str)] = &[
    (From::List(""), "scans.words.params"),
    (From::File, "scans.words.file"),
];

fn lists(kind: ScanKind) -> &'static [(From, &'static str)] {
    match kind {
        ScanKind::VirtualHosts => HOST_LISTS,
        ScanKind::ParamDiscovery => PARAM_LISTS,
        _ => PATH_LISTS,
    }
}

/// The wordlist chosen for one scan type.
#[derive(Clone, Debug, Default)]
pub struct Words {
    pub at: usize,
    pub open: bool,
    pub typed: String,
    /// Empty until one is chosen.
    pub file: PathBuf,
}

impl Words {
    fn from(&self, kind: ScanKind) -> From {
        lists(kind).get(self.at).map_or(From::Typed, |list| list.0)
    }

    /// The names to send; `None` leaves it to the engine.
    pub fn source(&self, kind: ScanKind) -> Option<WordSource> {
        match self.from(kind) {
            From::List("") => None,
            From::List(id) => Some(WordSource::Builtin(id.to_string())),
            From::Typed => Some(WordSource::Words(parse_lines(&self.typed))),
            From::File => Some(WordSource::File(self.file.clone())),
        }
    }
}

/// The wordlist's select, and under it what a typed list or a file needs.
pub fn words_rows(cx: &Cx, kind: ScanKind, words: &Words, size: Size) -> Vec<El<App>> {
    let mut rows = vec![form::inline(
        cx,
        "scans-words-row",
        cx.text("scans.wizard.wordlist"),
        cx.text("scans.wizard.wordlist_help"),
        ui::select("scans-words", cx.text("scans.wizard.wordlist"))
            .options(lists(kind).iter().map(|(_, key)| cx.text(key)))
            .selected(Some(words.at))
            .open(words.open)
            .on_open(|app: &mut App, open| app.scans.wizard.words_mut().open = open)
            .on_choose(|app: &mut App, at| app.scans.wizard.words_mut().at = at)
            .build(cx),
    )];
    match words.from(kind) {
        From::List(_) => {}
        From::Typed => rows.push(form::stacked(
            cx,
            "scans-words-typed-row",
            cx.text("scans.words.own"),
            cx.text("scans.words.own_help"),
            ui::text_area(
                "scans-words-typed",
                cx.text("scans.words.own"),
                &words.typed,
            )
            .placeholder(if kind == ScanKind::VirtualHosts {
                "admin\ndev\nstaging"
            } else {
                "admin\n.env\nbackup.zip"
            })
            .mono()
            .min_height(WORDS_H)
            .on_change(|app: &mut App, _, v| app.scans.wizard.words_mut().typed = v)
            .build(cx),
        )),
        From::File => {
            let name = words.file.file_name().map_or_else(
                || cx.text("scans.words.no_file").to_string(),
                |name| name.to_string_lossy().into_owned(),
            );
            rows.push(form::row(
                cx,
                "scans-words-file-row",
                size,
                cx.text("scans.words.file"),
                name,
                ui::button(
                    cx,
                    "scans-words-choose",
                    cx.text("scans.words.choose"),
                    Kind::Quiet,
                )
                .on_press(|app: &mut App, act: &mut Act| {
                    act.open_panel(
                        FILE_TAG,
                        OpenOptions::new().title(app.text("scans.words.choose_title")),
                    );
                })
                .build(cx),
            ));
        }
    }
    rows
}

/// The chosen wordlist; no file (cancelled) changes nothing.
pub fn on_file_choice(app: &mut App, choice: &FileChoice) {
    if choice.tag != FILE_TAG {
        return;
    }
    if let Some(path) = choice.paths.first() {
        app.scans.wizard.words_mut().file.clone_from(path);
    }
}

/// The method's select, with what one that may change data does.
pub fn method_row(cx: &Cx, at: usize, open: bool) -> El<App> {
    let help = if METHODS.get(at).is_some_and(|method| only_reads(method)) {
        "scans.wizard.method_help"
    } else {
        "scans.wizard.method_changes"
    };
    form::inline(
        cx,
        "scans-method-row",
        cx.text("ui.method"),
        cx.text(help),
        ui::select("scans-method", cx.text("ui.method"))
            .options(METHODS)
            .selected(Some(at))
            .open(open)
            .on_open(|app: &mut App, open| app.scans.wizard.method_open = open)
            .on_choose(|app: &mut App, at| app.scans.wizard.method = at)
            .build(cx),
    )
}

// ---- The filter ---------------------------------------------------------------------------

/// The conditions, in the order of [`FilterText`]: a name for keys, the label, an example.
const CONDITIONS: [(&str, &str, &str); 6] = [
    ("status", "ui.status", "200, 5xx"),
    ("length", "scans.filter.length", "<50, >900"),
    ("words", "scans.filter.words", "10-20"),
    ("lines", "scans.filter.lines", ">1"),
    ("time", "scans.filter.time", ">2000"),
    ("regex", "scans.filter.regex", "(?i)not found"),
];
const REGEX: usize = 5;

/// An [`AnswerFilter`] as it is typed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilterText {
    only: [String; 6],
    hide: [String; 6],
}

impl FilterText {
    pub fn of(filter: &AnswerFilter) -> Self {
        let side = |c: &Conditions| {
            let typed = |ranges: &Ranges| String::from(ranges.clone());
            [
                typed(&c.status),
                typed(&c.length),
                typed(&c.words),
                typed(&c.lines),
                typed(&c.time_ms),
                c.regex.clone(),
            ]
        };
        Self {
            only: side(&filter.only),
            hide: side(&filter.hide),
        }
    }

    pub fn parse(&self) -> Result<AnswerFilter, String> {
        let side = |typed: &[String; 6]| -> Result<Conditions, String> {
            let ranges = |at: usize| {
                typed[at].parse::<Ranges>().map_err(|part| {
                    let field = crate::i18n::text(CONDITIONS[at].1);
                    crate::i18n::format(
                        "scans.error.filter_number",
                        &[("field", &field), ("part", &part)],
                    )
                })
            };
            Ok(Conditions {
                status: ranges(0)?,
                length: ranges(1)?,
                words: ranges(2)?,
                lines: ranges(3)?,
                time_ms: ranges(4)?,
                regex: typed[REGEX].trim().to_string(),
            })
        };
        Ok(AnswerFilter {
            only: side(&self.only)?,
            hide: side(&self.hide)?,
        })
    }

    /// How many conditions are set.
    pub fn count(&self) -> usize {
        let typed = self.only.iter().chain(&self.hide);
        typed.filter(|typed| !typed.trim().is_empty()).count()
    }
}

/// The filter's fields, `width` px wide, keyed under `key`; `of` is the text they change.
pub fn filter_fields(
    cx: &Cx,
    key: &str,
    width: f32,
    text: &FilterText,
    of: fn(&mut App) -> &mut FilterText,
) -> El<App> {
    let t = cx.theme();
    let side = |name: &str, label: &str, typed: &[String; 6], hide: bool| {
        let cells = CONDITIONS
            .iter()
            .enumerate()
            .map(|(at, (slug, label, example))| {
                let key = format!("{key}-{name}-{slug}");
                let field = ui::field(cx, &key, cx.text(label), &typed[at])
                    .placeholder(*example)
                    .on_change(move |app: &mut App, _, v| {
                        let text = of(app);
                        let side = if hide { &mut text.hide } else { &mut text.only };
                        side[at] = v;
                    })
                    .build(cx)
                    .w_full();
                let width = if at == REGEX {
                    form::Width::Medium
                } else {
                    form::Width::Short
                };
                (
                    width,
                    form::field(cx, &format!("{key}-field"), cx.text(label), field),
                )
            })
            .collect();
        col()
            .w_full()
            .gap(space::SM)
            .child(role::body_strong(t, label))
            .child(form::grid(cx, width, cells))
    };
    col()
        .w_full()
        .gap(Tokens::of(t).inset)
        .child(side(
            "only",
            cx.text("scans.filter.only"),
            &text.only,
            false,
        ))
        .child(side("hide", cx.text("scans.filter.hide"), &text.hide, true))
}

// ---- Before data may change ---------------------------------------------------------------

/// What waits for a person to agree that data may change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Agree {
    Start,
    Rerun(u64),
    GoOn(u64),
}

/// The question, while one is asked.
pub fn dialogs(app: &App, cx: &Cx) -> Vec<El<App>> {
    let (Some(agree), Some((spec, count))) = (app.scans.agree, &app.scans.agree_about) else {
        return Vec::new();
    };
    let words = if spec.kind == ScanKind::ParamDiscovery {
        cx.plural(
            "scans.agree.params",
            *count as f64,
            &[("count", count), ("limit", &spec.params.max_requests)],
        )
    } else {
        let limit = spec
            .discovery
            .max_requests
            .saturating_mul(spec.seeds.len().max(1));
        let question = if spec.discovery.hosts.is_some() {
            "scans.agree.hosts"
        } else {
            "scans.agree.names"
        };
        cx.format(
            question,
            &[("method", &spec.discovery.method), ("limit", &limit)],
        )
    };
    let go = cx.text(match agree {
        Agree::GoOn(_) => "scans.go_on",
        Agree::Start | Agree::Rerun(_) => "scans.wizard.start",
    });
    ui::dialog("scans-agree", cx.text("scans.agree.title"))
        .field(role::body(cx.theme(), words))
        .primary(go, |app: &mut App, _| super::agreed(app))
        .danger(true)
        .on_dismiss(|app: &mut App, _| app.scans.agree = None)
        .build(cx)
}
