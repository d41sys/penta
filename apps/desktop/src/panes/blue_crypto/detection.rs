//! Detection: write or import rules, test them against the traffic this workspace captured,
//! and keep test cases that say what each rule should and should not match.
//!
//! - **Sigma** is evaluated by `sigma-rust`. Each exchange becomes a log-like event (the field
//!   mapping is on the Fields view), and a rule that matches gives a row that opens the exchange.
//! - **YARA and Falco** run on Penta's own interpreter, a subset: the pane says what it does
//!   not support. They are tested against fixtures you write, not against traffic.
//!
//! Parsing and scanning run off the UI thread. Rule text is bounded (256 KiB, 200 documents,
//! no YAML anchors), a scan reads at most [`MAX_SCAN_EXCHANGES`] exchanges and stops at
//! [`SCAN_BUDGET`], and a result is dropped when a newer run started.

use serde::{Deserialize, Serialize};
use std::rc::Rc;
use weft::kit::{CodeEditor, MenuOption, Tone};
use weft::{Act, Cursor, Cx, El, col, row};
use workflow::traffic_detection::{
    Case, FIELD_MAP, MAX_RULE_BYTES, MAX_SCAN_EXCHANGES, Run, SCAN_BUDGET, event_from_json,
    run_sigma,
};
use workflow::{
    DetectionRuleInput, DetectionRuleKind, DetectionTestCase, DetectionTestReport, MissingCases,
    RuleOutcome, export_detection_rule_pack, run_detection_test_suite,
};

use super::inset;
use super::table::{Grid, grid};
use crate::App;
use crate::panes::Pane;
use crate::panes::protocols::Say;
use ui::grid::{Col, Ink, Table};
use ui::tool::tone_ink;
use ui::{self, FadeScroll, Held, Kind, grid as cells, space};

/// Most test cases kept.
const MAX_CASES: usize = 200;

const SAVED_KEY: &str = "blue_crypto.detection.v1";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Lang {
    #[default]
    Sigma,
    Yara,
    Falco,
}

const LANGS: [(&str, Lang); 3] = [
    ("Sigma", Lang::Sigma),
    ("YARA", Lang::Yara),
    ("Falco", Lang::Falco),
];

impl Lang {
    fn kind(self) -> Option<DetectionRuleKind> {
        match self {
            Self::Sigma => None,
            Self::Yara => Some(DetectionRuleKind::Yara),
            Self::Falco => Some(DetectionRuleKind::Falco),
        }
    }

    fn at(self) -> usize {
        LANGS.iter().position(|l| l.1 == self).unwrap_or(0)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum View {
    #[default]
    Matches,
    Cases,
    Fields,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Subset {
    #[default]
    Rule,
    Cases,
}

#[derive(Default, Serialize, Deserialize)]
struct Saved {
    sigma: String,
    cases: Vec<Case>,
}

#[derive(Default)]
pub(super) struct State {
    pub(super) lang: Lang,
    pub(super) sigma: String,
    /// YARA and Falco rule and fixtures text.
    pub(super) yara: String,
    pub(super) yara_fixtures: String,
    pub(super) falco: String,
    pub(super) falco_fixtures: String,
    pub(super) subset: Subset,
    pub(super) import_path: String,
    pub(super) cases: Vec<Case>,
    pub(super) view: View,
    pub(super) busy: bool,
    pub(super) generation: u64,
    pub(super) error: Option<String>,
    pub(super) run: Option<Rc<Held<Run>>>,
    pub(super) subset_report: Option<DetectionTestReport>,
    // The form that adds a case.
    pub(super) new_rule: usize,
    pub(super) new_rule_open: bool,
    pub(super) new_label: String,
    pub(super) new_exchange: String,
    pub(super) new_event: String,
    pub(super) new_expect: bool,
    pub(super) case_chosen: Option<usize>,
    pub(super) split: ui::SplitState,
    pub(super) loaded: bool,
    /// The saved rules were read, or the editor was touched: do not replace its text.
    pub(super) touched: bool,
    /// The Sigma rules and cases are the demo's: they are not saved over the person's own.
    pub(super) demo: bool,
}

// ---- The job ------------------------------------------------------------------------------

pub(super) fn run(app: &mut App) {
    let st = &mut app.blue_crypto.detection;
    if st.busy {
        return;
    }
    let Some(host) = app.host.clone() else {
        app.blue_crypto.detection.error = Some(app.text("blue_crypto.open_workspace_first"));
        return;
    };
    match st.lang.kind() {
        Some(kind) => run_subset(app, kind),
        None => {
            let st = &mut app.blue_crypto.detection;
            st.busy = true;
            st.error = None;
            st.generation += 1;
            let generation = st.generation;
            let (text, cases) = (st.sigma.clone(), st.cases.clone());
            save(app);
            app.spawn(
                async move {
                    tokio::task::spawn_blocking(move || {
                        run_sigma(
                            &host.store,
                            &host.blobs,
                            &text,
                            &cases,
                            MAX_SCAN_EXCHANGES,
                            SCAN_BUDGET,
                        )
                    })
                    .await
                    .map_err(|e| e.to_string())?
                },
                move |app, _, result| {
                    let st = &mut app.blue_crypto.detection;
                    if st.generation != generation {
                        return;
                    }
                    st.busy = false;
                    match result {
                        Ok(run) => {
                            st.run = Some(Held::new(run));
                            st.new_rule = 0;
                        }
                        Err(e) => {
                            st.run = None;
                            st.error = Some(e);
                        }
                    }
                },
            );
        }
    }
}

fn run_subset(app: &mut App, kind: DetectionRuleKind) {
    let st = &mut app.blue_crypto.detection;
    let (source, fixtures) = match st.lang {
        Lang::Yara => (st.yara.clone(), st.yara_fixtures.clone()),
        _ => (st.falco.clone(), st.falco_fixtures.clone()),
    };
    st.busy = true;
    st.error = None;
    st.generation += 1;
    let generation = st.generation;
    let not_cases = app.text("blue_crypto.det.cases_not_json");
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let cases: Vec<DetectionTestCase> = if fixtures.trim().is_empty() {
                    Vec::new()
                } else {
                    serde_json::from_str(&fixtures)
                        .map_err(|e| not_cases.replace("{error}", &e.to_string()))?
                };
                run_detection_test_suite(&DetectionRuleInput { kind, source }, &cases)
                    .map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        },
        move |app, _, result| {
            let st = &mut app.blue_crypto.detection;
            if st.generation != generation {
                return;
            }
            st.busy = false;
            match result {
                Ok(report) => st.subset_report = Some(report),
                Err(e) => {
                    st.subset_report = None;
                    st.error = Some(e);
                }
            }
        },
    );
}

// ---- Saving and loading -------------------------------------------------------------------

/// Reads the saved Sigma rules and cases, off the UI thread.
pub(super) fn load(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    app.blue_crypto.detection.loaded = true;
    let unreadable = app.text("blue_crypto.det.saved_unreadable");
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || match host.store.get_kv(SAVED_KEY) {
                Ok(None) => Ok(Saved::default()),
                Ok(Some(json)) => serde_json::from_str::<Saved>(&json)
                    .map_err(|e| unreadable.replace("{error}", &e.to_string())),
                Err(e) => Err(e.to_string()),
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, result| {
            let st = &mut app.blue_crypto.detection;
            match result {
                Ok(saved) if !st.touched => {
                    st.sigma = saved.sigma;
                    st.cases = saved.cases;
                }
                Ok(_) => {}
                Err(e) => st.error = Some(e),
            }
        },
    );
}

/// Saves the Sigma rules and cases, unless they are the demo's.
fn save(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let st = &app.blue_crypto.detection;
    if st.demo {
        return;
    }
    let doc = Saved {
        sigma: st.sigma.clone(),
        cases: st.cases.clone(),
    };
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let json = serde_json::to_string(&doc).map_err(|e| e.to_string())?;
                host.store
                    .set_kv(SAVED_KEY, &json, crate::host::now_ms())
                    .map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, result: Result<(), String>| {
            if let Err(e) = result {
                app.toast(
                    Tone::Danger,
                    app.format("blue_crypto.det.save_failed", &[("error", &e)]),
                );
            }
        },
    );
}

// ---- Import, demo, export, cases ----------------------------------------------------------

fn import(app: &mut App) {
    let path = app.blue_crypto.detection.import_path.trim().to_string();
    if path.is_empty() {
        app.blue_crypto.detection.error = Some(app.text("blue_crypto.det.enter_path"));
        return;
    }
    let not_text = app.text("blue_crypto.det.not_utf8");
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let bytes =
                    policy::read_picked_file(std::path::Path::new(&path), MAX_RULE_BYTES as u64)
                        .map_err(|e| e.to_string())?;
                String::from_utf8(bytes).map_err(|_| not_text)
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, result: Result<String, String>| {
            let st = &mut app.blue_crypto.detection;
            match result {
                Ok(text) => {
                    st.touched = true;
                    st.error = None;
                    match st.lang {
                        Lang::Sigma => {
                            st.sigma = text;
                            st.demo = false;
                        }
                        Lang::Yara => st.yara = text,
                        Lang::Falco => st.falco = text,
                    }
                    app.toast(Tone::Success, app.text("blue_crypto.det.imported"));
                }
                Err(e) => st.error = Some(e),
            }
        },
    );
}

const DEMO_SIGMA: &str = "title: Scanner user agent on an admin path
id: 6e1f0b0e-8a3c-4d34-9a57-2f1d0c5b7a11
status: experimental
description: A known scanner's User-Agent on a request under /admin.
logsource:
  category: webserver
detection:
  admin_path:
    cs-uri-stem|startswith: /admin
  scanner:
    cs-user-agent|contains:
      - sqlmap
      - nikto
  condition: admin_path and scanner
level: high
---
title: Destructive method
id: 0b8d3c52-5e0a-4f0e-9d3b-6a1c7e2f4b90
status: experimental
description: A DELETE request.
logsource:
  category: webserver
detection:
  selection:
    cs-method: DELETE
  condition: selection
level: low
";

fn load_demo(app: &mut App) {
    let st = &app.blue_crypto.detection;
    let empty = st.sigma.trim().is_empty() && st.cases.is_empty();
    if st.lang == Lang::Sigma && !st.demo && !empty {
        // What was typed and never run is saved before the demo takes its place on screen.
        save(app);
        app.toast(Tone::Neutral, app.text("blue_crypto.det.demo_shown"));
    }
    let st = &mut app.blue_crypto.detection;
    st.touched = true;
    st.error = None;
    match st.lang {
        Lang::Sigma => {
            st.demo = true;
            st.sigma = DEMO_SIGMA.to_string();
            let title = "Scanner user agent on an admin path".to_string();
            st.cases = vec![
                Case {
                    rule: title.clone(),
                    label: "sqlmap on /admin".to_string(),
                    expect_match: true,
                    exchange: None,
                    event: Some(
                        r#"{"cs-uri-stem":"/admin/login","cs-user-agent":"sqlmap/1.7.2"}"#
                            .to_string(),
                    ),
                },
                Case {
                    rule: title,
                    label: "browser on /admin".to_string(),
                    expect_match: false,
                    exchange: None,
                    event: Some(
                        r#"{"cs-uri-stem":"/admin/login","cs-user-agent":"Mozilla/5.0"}"#
                            .to_string(),
                    ),
                },
            ];
        }
        Lang::Yara | Lang::Falco => {
            let kind = st.lang.kind().unwrap_or(DetectionRuleKind::Yara);
            let (rule, fixtures) = super::samples::sample_detection_bundle(kind);
            if st.lang == Lang::Yara {
                st.yara = rule;
                st.yara_fixtures = fixtures;
            } else {
                st.falco = rule;
                st.falco_fixtures = fixtures;
            }
        }
    }
    run(app);
}

fn copy_export(app: &mut App, act: &mut Act, kql: bool) {
    let source = app.blue_crypto.detection.sigma.clone();
    match export_detection_rule_pack(&DetectionRuleInput {
        kind: DetectionRuleKind::Sigma,
        source,
    }) {
        Ok(pack) => {
            act.copy(if kql { pack.kql_query } else { pack.spl_query });
            let query = if kql { "Sentinel KQL" } else { "Splunk SPL" };
            app.toast(
                Tone::Success,
                app.format(
                    "blue_crypto.det.copied_query",
                    &[("query", &query), ("rule", &pack.rule_name)],
                ),
            );
        }
        Err(e) => app.toast(
            Tone::Danger,
            app.format("blue_crypto.det.export_failed", &[("error", &e)]),
        ),
    }
}

fn add_case(app: &mut App) {
    let st = &mut app.blue_crypto.detection;
    let Some(rule) = st
        .run
        .as_ref()
        .and_then(|r| r.rules.get(st.new_rule))
        .map(|r| r.title.clone())
    else {
        app.blue_crypto.detection.error = Some(app.text("blue_crypto.det.run_first"));
        return;
    };
    if st.cases.len() >= MAX_CASES {
        let words = app.format("blue_crypto.det.too_many", &[("count", &MAX_CASES)]);
        app.blue_crypto.detection.error = Some(words);
        return;
    }
    let exchange = st.new_exchange.trim().trim_start_matches('#');
    let (exchange, event) = if exchange.is_empty() {
        match event_from_json(&st.new_event) {
            Ok(_) => (None, Some(st.new_event.clone())),
            Err(e) => {
                let words = app.format("blue_crypto.det.not_object", &[("error", &e)]);
                app.blue_crypto.detection.error = Some(words);
                return;
            }
        }
    } else {
        match exchange.parse::<i64>() {
            Ok(id) => (Some(id), None),
            Err(_) => {
                app.blue_crypto.detection.error = Some(app.text("blue_crypto.det.exchange_number"));
                return;
            }
        }
    };
    let label = if st.new_label.trim().is_empty() {
        exchange.map_or_else(|| "event".to_string(), |id| format!("exchange #{id}"))
    } else {
        st.new_label.trim().to_string()
    };
    st.cases.push(Case {
        rule,
        label,
        expect_match: st.new_expect,
        exchange,
        event,
    });
    st.error = None;
    st.new_label.clear();
    st.new_exchange.clear();
    st.new_event.clear();
    save(app);
}

fn remove_case(app: &mut App) {
    let st = &mut app.blue_crypto.detection;
    if let Some(at) = st.case_chosen.take()
        && at < st.cases.len()
    {
        st.cases.remove(at);
        save(app);
    }
}

// ---- Views --------------------------------------------------------------------------------

fn lang_switch(cx: &Cx, lang: Lang) -> (El<App>, f32) {
    let t = cx.theme();
    let w: f32 = LANGS
        .iter()
        .map(|l| ui::control_w(t, l.0, false))
        .sum::<f32>()
        + 8.0;
    let seg = ui::segmented(
        "blue-crypto-det-lang",
        cx.text("blue_crypto.det.language"),
        LANGS.iter().map(|l| l.0),
    )
    .chrome()
    .selected(Some(lang.at()))
    .on_select(|app: &mut App, _, i| {
        if let Some(l) = LANGS.get(i) {
            let st = &mut app.blue_crypto.detection;
            if st.lang != l.1 {
                // A report belongs to the rule it ran.
                st.subset_report = None;
            }
            st.lang = l.1;
            st.error = None;
        }
    })
    .build(cx);
    (seg, w)
}

fn match_cols<'a>(cx: &'a Cx) -> [Col<'a>; 6] {
    [
        Col::fill(cx.text("blue_crypto.det.rule"), 110.0),
        Col::text(cx.text("blue_crypto.det.method"), 64.0).drops(3),
        Col::fill("Host", 130.0).drops(2),
        Col::fill(cx.text("blue_crypto.det.path"), 120.0),
        Col::num(cx.text("blue_crypto.det.status"), 56.0).drops(1),
        Col::num(cx.text("blue_crypto.det.exchange"), 80.0),
    ]
}

fn match_row(app: &App, cx: &Cx, width: f32, at: usize) -> El<App> {
    let ink = Ink::of(cx.theme());
    let Some(m) = app
        .blue_crypto
        .detection
        .run
        .as_ref()
        .and_then(|r| r.matches.get(at))
    else {
        return col();
    };
    let id = m.traffic_id;
    Table::new(&ink, &match_cols(cx))
        .inset_end()
        .fit(width)
        .row(
            false,
            [
                Some(cells::words(&ink, m.rule.clone(), ink.strong)),
                Some(cells::words(&ink, m.method.clone(), ink.body)),
                Some(cells::words(&ink, m.host.clone(), ink.body)),
                Some(cells::mono(&ink, m.path.clone(), ink.body)),
                Some(cells::figure(&ink, m.status.to_string())),
                Some(cells::figure(&ink, format!("#{id}"))),
            ],
        )
        .key(format!("blue-crypto-det-match-{at}"))
        .cursor(Cursor::Pointer)
        .on_press_with(move |app: &mut App, act: &mut Act| {
            super::inventory::open_exchange(app, act, id);
        })
}

fn matches_view(cx: &Cx, width: f32, run: &Rc<Held<Run>>) -> El<App> {
    let t = cx.theme();
    let ink = Ink::of(t);
    let mut top = col().w_full().gap(space::SM);
    let read = cx.plural(
        "blue_crypto.inv.exchange_count",
        run.scanned as f64,
        &[("count", &run.scanned)],
    );
    let matched = cx.plural(
        "blue_crypto.det.match_count",
        run.matches.len() as f64,
        &[("count", &run.matches.len())],
    );
    let words = cx.format(
        "blue_crypto.det.scanned",
        &[("exchanges", &read), ("matches", &matched)],
    );
    let mut tags = row().w_full().gap(space::SM).child(ui::tag(
        cx,
        words,
        if run.matches.is_empty() {
            Tone::Neutral
        } else {
            Tone::Warning
        },
    ));
    if run.capped {
        tags = tags.child(ui::tag(cx, cx.text("blue_crypto.det.cut"), Tone::Warning));
    }
    if run.timed_out {
        tags = tags.child(ui::tag(
            cx,
            cx.text("blue_crypto.det.timed_out"),
            Tone::Warning,
        ));
    }
    if run.truncated {
        tags = tags.child(ui::tag(
            cx,
            cx.text("blue_crypto.det.truncated"),
            Tone::Warning,
        ));
    }
    top = top.child(inset(cx, tags));
    if !run.errors.is_empty() {
        let lines = run
            .errors
            .iter()
            .enumerate()
            .map(|(i, e)| {
                cells::Line::new(
                    format!("blue-crypto-det-rule-error-{i}"),
                    vec![
                        cells::figure(&ink, format!("#{}", e.document)),
                        cells::words(&ink, e.message.clone(), tone_ink(t, Tone::Danger)),
                    ],
                )
            })
            .collect();
        top = top.child(
            Table::new(
                &ink,
                &[
                    Col::num(cx.text("blue_crypto.det.document"), 80.0),
                    Col::fill(cx.text("blue_crypto.det.did_not_load"), 200.0),
                ],
            )
            .fit(width)
            .block("blue-crypto-det-rule-errors", lines),
        );
    }
    let count = run.matches.len();
    let head = Rc::new(move |_: &App, cx: &Cx| {
        Table::new(&Ink::of(cx.theme()), &match_cols(cx))
            .inset_end()
            .fit(width)
            .head()
    });
    let body = if count == 0 {
        ui::empty_state(
            cx,
            "blue-crypto-det-no-matches",
            cx.text("blue_crypto.det.no_match"),
            Some(cx.text("blue_crypto.det.no_match_help")),
            None,
        )
    } else {
        grid(
            cx,
            Grid {
                key: "blue-crypto-det-grid",
                row_key: "blue-crypto-det-match-",
                label: cx.text("blue_crypto.det.matches"),
                on: ui::Surface::Island,
                count,
                columns: match_cols(cx).len(),
                head: Some(head),
                row: Rc::new(move |a, c, r| match_row(a, c, width, r)),
                chosen: None,
                choose: None,
            },
        )
    };
    col()
        .w_full()
        .h_full()
        .gap(space::SM)
        .child(top)
        .child(col().w_full().grow(1.0).h(0.0).child(body))
}

fn cases_view(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let ink = Ink::of(t);
    let st = &app.blue_crypto.detection;
    let outcomes = st.run.as_ref().map(|r| &r.cases);
    let lines = st
        .cases
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let ran = outcomes
                .and_then(|o| o.get(i))
                .filter(|(ran, _)| ran == c)
                .map(|(_, out)| out);
            let (words, tone) = match ran {
                None => (
                    cx.text("blue_crypto.det.not_run").to_string(),
                    Tone::Neutral,
                ),
                Some(Ok(matched)) if *matched == c.expect_match => {
                    (cx.text("blue_crypto.audit.pass").to_string(), Tone::Success)
                }
                Some(Ok(matched)) => (
                    cx.text(if *matched {
                        "blue_crypto.det.fail_matched"
                    } else {
                        "blue_crypto.det.fail_silent"
                    })
                    .to_string(),
                    Tone::Danger,
                ),
                Some(Err(e)) => (
                    cx.format("blue_crypto.det.error", &[("error", e)]),
                    Tone::Warning,
                ),
            };
            cells::Line::new(
                format!("blue-crypto-det-case-{i}"),
                vec![
                    cells::words(&ink, c.rule.clone(), ink.muted),
                    cells::words(&ink, c.label.clone(), ink.strong),
                    cells::words(
                        &ink,
                        cx.text(if c.expect_match {
                            "blue_crypto.det.match"
                        } else {
                            "blue_crypto.det.not_match"
                        })
                        .to_string(),
                        ink.body,
                    ),
                    cells::words(&ink, words, tone_ink(t, tone)),
                ],
            )
            .chosen(st.case_chosen == Some(i), move |s: &mut App| {
                s.blue_crypto.detection.case_chosen = Some(i);
            })
        })
        .collect();
    let table = if st.cases.is_empty() {
        ui::tool::note(
            cx,
            "blue-crypto-det-no-cases",
            cx.text("blue_crypto.det.no_cases"),
            None,
        )
    } else {
        let cols = [
            Col::fill(cx.text("blue_crypto.det.rule"), 130.0).drops(2),
            Col::fill(cx.text("blue_crypto.det.case"), 110.0),
            Col::text(cx.text("blue_crypto.det.should"), 90.0),
            Col::fill(cx.text("blue_crypto.tls.result"), 110.0),
        ];
        Table::new(&ink, &cols)
            .fit(width)
            .block("blue-crypto-det-cases", lines)
    };
    let rules: Vec<String> = st
        .run
        .as_ref()
        .map(|r| r.rules.iter().map(|r| r.title.clone()).collect())
        .unwrap_or_default();
    let rule_select = ui::select(
        "blue-crypto-det-new-rule",
        cx.text("blue_crypto.det.case_rule"),
    )
    .options(rules.clone())
    .selected((!rules.is_empty()).then(|| st.new_rule.min(rules.len() - 1)))
    .open(st.new_rule_open)
    .on_open(|s: &mut App, open| s.blue_crypto.detection.new_rule_open = open)
    .on_choose(|s, i| {
        let st = &mut s.blue_crypto.detection;
        st.new_rule = i;
        st.new_rule_open = false;
    })
    .max_w(320.0)
    .build(cx)
    .w_full();
    let expect = ui::segmented(
        "blue-crypto-det-new-expect",
        cx.text("blue_crypto.det.what_should"),
        [
            cx.text("blue_crypto.det.should_match"),
            cx.text("blue_crypto.det.should_not_match"),
        ],
    )
    .selected(Some(usize::from(!st.new_expect)))
    .on_select(|s: &mut App, _, i| s.blue_crypto.detection.new_expect = i == 0)
    .build(cx);
    let form = ui::form::section(
        cx,
        "blue-crypto-det-new",
        cx.text("blue_crypto.det.add_title"),
        Some(cx.text("blue_crypto.det.add_help")),
        [
            // The rules' titles are long: the select takes its own line, up to 320 px.
            ui::form::stacked(
                cx,
                "blue-crypto-det-new-rule-field",
                cx.text("blue_crypto.det.rule"),
                "",
                rule_select,
            ),
            ui::form::row(
                cx,
                "blue-crypto-det-new-label-field",
                ui::Size::of(width),
                cx.text("blue_crypto.det.name"),
                "",
                ui::field(
                    cx,
                    "blue-crypto-det-new-label",
                    cx.text("blue_crypto.det.case_name"),
                    st.new_label.clone(),
                )
                .placeholder(cx.text("blue_crypto.det.case_hint"))
                .on_change(|s: &mut App, _, v| s.blue_crypto.detection.new_label = v)
                .build(cx)
                .w(280.0),
            ),
            ui::form::row(
                cx,
                "blue-crypto-det-new-exchange-field",
                ui::Size::of(width),
                cx.text("blue_crypto.det.exchange_id"),
                "",
                ui::field(
                    cx,
                    "blue-crypto-det-new-exchange",
                    cx.text("blue_crypto.det.exchange_id"),
                    st.new_exchange.clone(),
                )
                .placeholder(cx.text("blue_crypto.det.exchange_hint"))
                .on_change(|s: &mut App, _, v| s.blue_crypto.detection.new_exchange = v)
                .build(cx)
                .w(280.0),
            ),
            ui::form::stacked(
                cx,
                "blue-crypto-det-new-event-field",
                cx.text("blue_crypto.det.event"),
                "",
                ui::text_area(
                    "blue-crypto-det-new-event",
                    cx.text("blue_crypto.det.event_json"),
                    &st.new_event,
                )
                .placeholder(r#"{"cs-uri-stem": "/admin", "cs-user-agent": "sqlmap"}"#)
                .mono()
                .height(84.0)
                .on_change(|s: &mut App, _, v: String| s.blue_crypto.detection.new_event = v)
                .build(cx),
            ),
            ui::form::row(
                cx,
                "blue-crypto-det-new-expect-field",
                ui::Size::of(width),
                cx.text("blue_crypto.det.expect"),
                "",
                expect,
            ),
        ],
    );
    let actions = row()
        .gap(space::SM)
        .child(
            ui::button(
                cx,
                "blue-crypto-det-add-case",
                cx.text("blue_crypto.det.add_case"),
                Kind::Primary,
            )
            .on_press(|s: &mut App, _| add_case(s))
            .build(cx),
        )
        .child(
            ui::button(
                cx,
                "blue-crypto-det-remove-case",
                cx.text("blue_crypto.det.remove_case"),
                Kind::Ghost,
            )
            .disabled(st.case_chosen.is_none())
            .on_press(|s: &mut App, _| remove_case(s))
            .build(cx),
        );
    col()
        .w_full()
        .gap(space::SM)
        .child(table)
        .child(inset(cx, form))
        .child(inset(cx, actions))
}

fn fields_view(cx: &Cx, width: f32) -> El<App> {
    let ink = Ink::of(cx.theme());
    let lines = FIELD_MAP
        .iter()
        .enumerate()
        .map(|(i, (field, what))| {
            cells::Line::new(
                format!("blue-crypto-det-field-{i}"),
                vec![
                    cells::mono(&ink, *field, ink.body),
                    cells::words(&ink, *what, ink.muted),
                ],
            )
        })
        .collect();
    col()
        .w_full()
        .gap(space::SM)
        .child(ui::tool::note(
            cx,
            "blue-crypto-det-fields-note",
            cx.text("blue_crypto.det.fields_note"),
            None,
        ))
        .child(
            Table::new(
                &ink,
                &[
                    Col::fill(cx.text("blue_crypto.det.field"), 130.0),
                    Col::fill(cx.text("blue_crypto.det.holds"), 170.0),
                ],
            )
            .fit(width)
            .block("blue-crypto-det-fields", lines),
        )
}

fn sigma_results(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let st = &app.blue_crypto.detection;
    let labels = [
        cx.text("blue_crypto.det.matches"),
        cx.text("blue_crypto.det.test_cases"),
        cx.text("blue_crypto.det.fields"),
    ];
    let seg = ui::segmented(
        "blue-crypto-det-view",
        cx.text("blue_crypto.det.what_show"),
        labels,
    )
    .selected(Some(match st.view {
        View::Matches => 0,
        View::Cases => 1,
        View::Fields => 2,
    }))
    .on_select(|s: &mut App, _, i| {
        s.blue_crypto.detection.view = [View::Matches, View::Cases, View::Fields][i.min(2)];
    })
    .build(cx);
    let body: El<App> = match (st.view, &st.run) {
        (View::Fields, _) => scroll(cx, fields_view(cx, width)),
        (View::Cases, _) => scroll(cx, cases_view(app, cx, width)),
        (View::Matches, Some(run)) => matches_view(cx, width, run),
        (View::Matches, None) if st.busy => ui::loading_state(
            cx,
            "blue-crypto-det-busy",
            cx.text("blue_crypto.det.running_rules"),
        ),
        (View::Matches, None) => ui::empty_state(
            cx,
            "blue-crypto-det-empty",
            cx.text("blue_crypto.det.nothing_run"),
            Some(cx.text("blue_crypto.det.nothing_run_help")),
            Some(
                ui::button(
                    cx,
                    "blue-crypto-det-demo",
                    cx.text("blue_crypto.load_demo"),
                    Kind::Quiet,
                )
                .on_press(|s: &mut App, _| load_demo(s))
                .build(cx),
            ),
        ),
    };
    let mut inner = col().w_full().h_full().gap(space::SM).child(inset(cx, seg));
    if let Some(e) = &st.error {
        inner = inner.child(ui::error_line(
            cx,
            "blue-crypto-det-error",
            e.clone(),
            |s: &mut App, _| run(s),
        ));
    }
    inner = inner.child(col().w_full().grow(1.0).h(0.0).child(body));
    ui::part("blue-crypto-det-result")
        .title(cx.text("blue_crypto.det.sigma_results"))
        .body([inner])
        .build(t)
}

fn scroll(cx: &Cx, body: El<App>) -> El<App> {
    col()
        .w_full()
        .h_full()
        .fade_scroll_y(cx, "blue-crypto-det-scroll", ui::Surface::Island)
        .child(body)
}

fn subset_notes(lang: Lang) -> &'static str {
    match lang {
        Lang::Yara => "blue_crypto.det.yara_subset",
        _ => "blue_crypto.det.falco_subset",
    }
}

/// What a run showed, and what to add when it showed nothing.
pub(super) fn subset_summary(rep: &DetectionTestReport, say: &Say) -> (Tone, String) {
    let share =
        |s: Option<f64>| s.map_or_else(|| "—".to_string(), |s| format!("{:.0}%", s * 100.0));
    let counts = say(
        "blue_crypto.det.counts",
        &[
            ("rule", &rep.rule_name),
            (
                "correct",
                &rep.case_results.iter().filter(|c| c.correct).count(),
            ),
            ("total", &rep.case_results.len()),
            ("precision", &share(rep.precision)),
            ("recall", &share(rep.recall)),
        ],
    );
    let add = match rep.outcome {
        RuleOutcome::Passed => return (Tone::Success, counts),
        RuleOutcome::Failed => return (Tone::Danger, counts),
        RuleOutcome::NotProven(MissingCases::Match) => "blue_crypto.det.add_match",
        RuleOutcome::NotProven(MissingCases::Benign) => "blue_crypto.det.add_benign",
        RuleOutcome::NotProven(MissingCases::Both) => "blue_crypto.det.add_both",
    };
    (Tone::Warning, say(add, &[("counts", &counts)]))
}

fn subset_results(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let ink = Ink::of(t);
    let st = &app.blue_crypto.detection;
    let mut inner = col()
        .w_full()
        .gap(space::SM)
        .child(ui::tag(
            cx,
            cx.text("blue_crypto.det.subset_tag"),
            Tone::Warning,
        ))
        .child(ui::tool::note(
            cx,
            "blue-crypto-det-subset-note",
            cx.text(subset_notes(st.lang)),
            None,
        ));
    if let Some(e) = &st.error {
        inner = inner.child(ui::error_line(
            cx,
            "blue-crypto-det-error",
            e.clone(),
            |s: &mut App, _| run(s),
        ));
    }
    match &st.subset_report {
        Some(rep) => {
            let lines = rep
                .case_results
                .iter()
                .enumerate()
                .map(|(i, c)| {
                    cells::Line::new(
                        format!("blue-crypto-det-subset-case-{i}"),
                        vec![
                            cells::mono(&ink, c.case_id.clone(), ink.body),
                            cells::words(
                                &ink,
                                cx.text(if c.expected_match {
                                    "blue_crypto.det.match"
                                } else {
                                    "blue_crypto.det.benign"
                                })
                                .to_string(),
                                ink.body,
                            ),
                            cells::words(
                                &ink,
                                cx.text(if c.actual_match {
                                    "blue_crypto.det.matched"
                                } else {
                                    "blue_crypto.det.silent"
                                })
                                .to_string(),
                                ink.body,
                            ),
                            cells::words(
                                &ink,
                                cx.text(if c.correct {
                                    "blue_crypto.audit.pass"
                                } else {
                                    "blue_crypto.audit.fail"
                                })
                                .to_string(),
                                tone_ink(
                                    t,
                                    if c.correct {
                                        Tone::Success
                                    } else {
                                        Tone::Danger
                                    },
                                ),
                            ),
                            cells::mono(&ink, c.matched_indicators.join(", "), ink.body),
                        ],
                    )
                })
                .collect();
            let (tone, words) = subset_summary(rep, &|key, args| cx.format(key, args));
            inner = inner.child(inset(
                cx,
                ui::text::body(t, words)
                    .key("blue-crypto-det-subset-summary")
                    .color(tone_ink(t, tone))
                    .w_full(),
            ));
            if !rep.case_results.is_empty() {
                inner = inner.child(
                    Table::new(
                        &ink,
                        &[
                            Col::fill(cx.text("blue_crypto.det.case"), 96.0),
                            Col::text(cx.text("blue_crypto.det.expected"), 72.0),
                            Col::text(cx.text("blue_crypto.det.actual"), 72.0),
                            Col::text(cx.text("blue_crypto.tls.result"), 72.0),
                            Col::fill(cx.text("blue_crypto.det.indicators"), 140.0).drops(1),
                        ],
                    )
                    .fit(width)
                    .block("blue-crypto-det-subset-cases", lines),
                );
            }
        }
        None if st.error.is_none() => {
            inner = inner.child(ui::empty_state(
                cx,
                "blue-crypto-det-subset-empty",
                cx.text("blue_crypto.det.no_tests"),
                Some(cx.text("blue_crypto.det.no_tests_help")),
                Some(
                    ui::button(
                        cx,
                        "blue-crypto-det-subset-demo",
                        cx.text("blue_crypto.load_demo"),
                        Kind::Quiet,
                    )
                    .on_press(|s: &mut App, _| load_demo(s))
                    .build(cx),
                ),
            ));
        }
        None => {}
    }
    ui::part("blue-crypto-det-result")
        .title(cx.text("blue_crypto.det.test_results"))
        .body([scroll(cx, inner)])
        .build(t)
}

fn editor_part(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let st = &app.blue_crypto.detection;
    let (title, editor): (&str, El<App>) = match st.lang {
        Lang::Sigma => (
            cx.text("blue_crypto.det.sigma_rules"),
            ui::code_editor(
                cx,
                "blue-crypto-det-editor",
                CodeEditor::new(
                    "blue-crypto-det-sigma",
                    cx.text("blue_crypto.det.sigma_field"),
                    st.sigma.as_str(),
                )
                .language("yaml")
                .on_change(|s: &mut App, _, v| {
                    let st = &mut s.blue_crypto.detection;
                    st.sigma = v;
                    st.touched = true;
                    st.demo = false;
                }),
            ),
        ),
        Lang::Yara | Lang::Falco => {
            let yara = st.lang == Lang::Yara;
            let (key, label, value, lang) = match (yara, st.subset) {
                (true, Subset::Rule) => (
                    "blue-crypto-det-yara",
                    cx.text("blue_crypto.det.yara_rule"),
                    st.yara.as_str(),
                    "text",
                ),
                (true, Subset::Cases) => (
                    "blue-crypto-det-yara-cases",
                    cx.text("blue_crypto.det.yara_cases"),
                    st.yara_fixtures.as_str(),
                    "json",
                ),
                (false, Subset::Rule) => (
                    "blue-crypto-det-falco",
                    cx.text("blue_crypto.det.falco_rule"),
                    st.falco.as_str(),
                    "yaml",
                ),
                (false, Subset::Cases) => (
                    "blue-crypto-det-falco-cases",
                    cx.text("blue_crypto.det.falco_cases"),
                    st.falco_fixtures.as_str(),
                    "json",
                ),
            };
            let subset = st.subset;
            (
                cx.text(if yara {
                    "blue_crypto.det.yara_rule"
                } else {
                    "blue_crypto.det.falco_rule"
                }),
                ui::code_editor(
                    cx,
                    "blue-crypto-det-editor",
                    CodeEditor::new(key, label, value).language(lang).on_change(
                        move |s: &mut App, _, v| {
                            let st = &mut s.blue_crypto.detection;
                            match (st.lang, subset) {
                                (Lang::Yara, Subset::Rule) => st.yara = v,
                                (Lang::Yara, Subset::Cases) => st.yara_fixtures = v,
                                (_, Subset::Rule) => st.falco = v,
                                (_, Subset::Cases) => st.falco_fixtures = v,
                            }
                        },
                    ),
                ),
            )
        }
    };
    let import_row = row()
        .w_full()
        .gap(space::SM)
        .child(
            col().grow(1.0).min_w(0.0).child(
                ui::field(
                    cx,
                    "blue-crypto-det-import-path",
                    cx.text("blue_crypto.det.path_field"),
                    st.import_path.clone(),
                )
                .placeholder(match st.lang {
                    Lang::Yara => "/path/to/rules.yar",
                    _ => "/path/to/rules.yml",
                })
                .on_change(|s: &mut App, _, v| s.blue_crypto.detection.import_path = v)
                .on_submit(|s: &mut App, _| import(s))
                .build(cx),
            ),
        )
        .child(
            ui::button(
                cx,
                "blue-crypto-det-import",
                cx.text("ui.import"),
                Kind::Ghost,
            )
            .on_press(|s: &mut App, _| import(s))
            .build(cx)
            .shrink(0.0),
        );
    let mut body = col()
        .w_full()
        .h_full()
        .gap(space::SM)
        .child(inset(cx, import_row));
    if st.lang != Lang::Sigma {
        let seg = ui::segmented(
            "blue-crypto-det-subset",
            cx.text("blue_crypto.det.rule_or_cases"),
            [
                cx.text("blue_crypto.det.rule"),
                cx.text("blue_crypto.det.test_cases"),
            ],
        )
        .selected(Some(usize::from(st.subset == Subset::Cases)))
        .on_select(|s: &mut App, _, i| {
            s.blue_crypto.detection.subset = if i == 1 { Subset::Cases } else { Subset::Rule };
        })
        .build(cx);
        body = body.child(inset(cx, seg));
    }
    body = body.child(editor);
    let strip = ui::part::title_strip(
        t,
        "blue-crypto-det-editor-strip",
        Some(title),
        st.run
            .as_ref()
            .filter(|_| st.lang == Lang::Sigma)
            .map(|r| {
                cx.plural(
                    "blue_crypto.det.rules_loaded",
                    r.rules.len() as f64,
                    &[("count", &r.rules.len())],
                )
            })
            .as_deref(),
        None,
        [],
    );
    ui::part("blue-crypto-det-editor-part")
        .bar(strip)
        .body([body])
        .build(t)
}

/// The rule language, the run, and the demo and export entries.
pub(super) fn header_tools(
    app: &App,
    cx: &Cx,
    tools: ui::HeaderTools<App>,
) -> ui::HeaderTools<App> {
    let st = &app.blue_crypto.detection;
    let (seg, seg_w) = lang_switch(cx, st.lang);
    let run_label = match (st.lang, st.busy) {
        (_, true) => "blue_crypto.det.running",
        (Lang::Sigma, false) => "blue_crypto.det.run_traffic",
        _ => "blue_crypto.det.run_tests",
    };
    let mut tools = tools.control(seg, seg_w).more(
        MenuOption::new(cx.text("blue_crypto.load_demo")).on_press(|s: &mut App, _| load_demo(s)),
    );
    if st.lang == Lang::Sigma {
        tools = tools
            .more(
                MenuOption::new(cx.text("blue_crypto.det.copy_kql"))
                    .on_press(|s: &mut App, a| copy_export(s, a, true)),
            )
            .more(
                MenuOption::new(cx.text("blue_crypto.det.copy_spl"))
                    .on_press(|s: &mut App, a| copy_export(s, a, false)),
            );
    }
    tools.primary(
        "blue-crypto-det-run",
        cx.text(run_label),
        Some(weft::Builtin::Play),
        st.busy,
        |s, _| run(s),
    )
}

pub(super) fn view(app: &App, cx: &Cx) -> El<App> {
    let st = &app.blue_crypto.detection;
    let width = app.pane_width(cx, Pane::BlueCrypto);
    let span = (width, app.body_box(cx, Pane::BlueCrypto).1);
    let split = ui::split(
        "blue-crypto-det-split",
        cx.text("blue_crypto.det.resize"),
        &st.split,
        span,
    )
    .master(ui::Size::of(width));
    let lay = split.layout();
    let results = match st.lang {
        Lang::Sigma => sigma_results(app, cx, lay.second.0),
        _ => subset_results(app, cx, lay.second.0),
    };
    col().key("blue-crypto-det-root").w_full().h_full().child(
        split
            .build(cx, editor_part(app, cx), results, |s| {
                &mut s.blue_crypto.detection.split
            })
            .w_full()
            .grow(1.0)
            .h(0.0),
    )
}
