//! Evidence: what can be linked to the chosen control (findings, scans, History exchanges and
//! workspace files), and the actions that open a link.

use std::rc::Rc;

use domain::grc::posture::{EvidenceLink, EvidenceRef};
use weft::kit::Tone;
use weft::{Act, Align, Builtin, Cx, El, col, el};

use super::PANE;
use super::host::{Candidate, Source};
use super::model::{self, Load, Tab};
use crate::App;
use ui::listing::{self, Grid};
use ui::{self, Kind, Size, Tokens, form, grid, text as role};

const GRID_KEY: &str = "policy-grc-evidence-grid";

const COL_COUNT: usize = 3;

fn cols<'a>(cx: &'a Cx) -> [grid::Col<'a>; COL_COUNT] {
    [
        grid::Col::fill(cx.text("ui.name"), 200.0),
        grid::Col::text(cx.text("policy.evidence.detail"), 200.0).drops(1),
        grid::Col::num(cx.text("policy.evidence.linked"), 76.0).drops(2),
    ]
}

const fn source_key(s: Source) -> &'static str {
    match s {
        Source::Findings => "pane.findings",
        Source::Scans => "pane.scans",
        Source::History => "policy.evidence.history",
        Source::Files => "policy.evidence.files",
    }
}

/// The key of a stored severity, triage state or scan state, as a candidate's detail names it.
fn detail_key(word: &str) -> Option<&'static str> {
    Some(match word {
        "critical" => "policy.word.critical",
        "high" => "policy.word.high",
        "medium" => "policy.word.medium",
        "low" => "policy.word.low",
        "info" => "policy.word.info",
        "new" => "policy.word.new",
        "confirmed" => "policy.word.confirmed",
        "false_positive" => "policy.word.false_positive",
        "fixed" => "policy.word.fixed",
        "duplicate" => "policy.word.duplicate",
        "ignored" => "policy.word.ignored",
        "wont_fix" => "policy.word.wont_fix",
        "crawling" => "policy.word.crawling",
        "discovering" => "policy.word.discovering",
        "auditing" => "policy.word.auditing",
        "paused" => "policy.word.paused",
        "finished" => "policy.word.finished",
        "incomplete" => "policy.word.incomplete",
        "stopped" => "policy.word.stopped",
        "failed" => "policy.word.failed",
        _ => return None,
    })
}

/// A candidate's detail with its stored words in the window's language.
fn detail_words(cx: &Cx, c: &Candidate) -> String {
    let word = |w: &str| detail_key(w).map_or_else(|| w.to_string(), |k| cx.text(k).to_string());
    match c.link {
        EvidenceLink::Finding(_) => c
            .detail
            .split(", ")
            .map(word)
            .collect::<Vec<_>>()
            .join(", "),
        EvidenceLink::Scan { .. } => c.detail.rsplit_once(", ").map_or_else(
            || c.detail.clone(),
            |(target, state)| format!("{target}, {}", word(state)),
        ),
        EvidenceLink::Traffic(_) | EvidenceLink::File(_) => c.detail.clone(),
    }
}

/// Opens the object a link names, in the pane that shows it.
pub fn open_link(app: &mut App, act: &mut Act, link: &EvidenceLink) {
    match link {
        EvidenceLink::Finding(id) => crate::panes::findings::show_finding(app, act, id),
        EvidenceLink::Scan { session, task } => {
            if session.is(super::host::session()) {
                crate::panes::scans::select_task(app, *task);
                app.open_pane(act, crate::panes::Pane::Scans);
            }
        }
        EvidenceLink::Traffic(id) => {
            app.open_pane(act, crate::panes::Pane::History);
            crate::panes::history::apply_expression(app, &format!("id == {id}"));
        }
        // A stored path is text anyone could have edited: it opens only if the workspace root
        // type accepts it (relative, inside, a regular file), the check the links use.
        EvidenceLink::File(path) => {
            let Some(host) = app.host.clone() else {
                return;
            };
            let path = path.clone();
            let dir = host.workspace_dir.clone();
            app.spawn(host.grc_file_exists(path.clone()), move |app, act, ok| {
                if ok {
                    let full = dir.join(&path).display().to_string();
                    crate::panes::files::open_in_tab(app, act, &full);
                } else {
                    app.toast(
                        Tone::Warning,
                        app.format("policy.evidence.not_opened", &[("path", &path)]),
                    );
                }
            });
        }
    }
}

fn choose(app: &mut App, id: String) {
    app.policy_grc.cand_selected = Some(id);
}

fn selected_candidate(app: &App) -> Option<&Candidate> {
    let id = app.policy_grc.cand_selected.as_deref()?;
    app.policy_grc
        .candidates
        .iter()
        .find(|c| c.link.reference() == id)
}

fn link_selected(app: &mut App) {
    let Some(control) = app.policy_grc.selected.clone() else {
        return;
    };
    let Some(c) = selected_candidate(app) else {
        return;
    };
    let evidence = EvidenceRef {
        link: c.link.clone(),
        label: c.label.clone(),
    };
    model::link(app, &control, evidence);
}

fn link_file(app: &mut App) {
    let (Some(control), Some(host)) = (app.policy_grc.selected.clone(), app.host.clone()) else {
        return;
    };
    let path = app.policy_grc.file_path.trim().to_string();
    if path.is_empty() {
        return;
    }
    app.spawn(host.grc_file_exists(path.clone()), move |app, _, exists| {
        if exists {
            app.policy_grc.file_missing = false;
            let evidence = EvidenceRef {
                link: EvidenceLink::File(path.clone()),
                label: path,
            };
            model::link(app, &control, evidence);
        } else {
            app.policy_grc.file_missing = true;
        }
    });
}

/// The header's tools: the evidence source, the search, Open and Link to control.
pub(super) fn header_tools(
    app: &App,
    cx: &Cx,
    tools: ui::HeaderTools<App>,
) -> ui::HeaderTools<App> {
    let t = cx.theme();
    let st = &app.policy_grc;
    if st.open.is_none() {
        return tools;
    }
    let labels = Source::ALL.map(|s| cx.text(source_key(s)));
    let folded = app.pane_width(cx, PANE) < SOURCE_FOLDS_UNDER;
    let source = ui::segmented(
        "policy-grc-source",
        cx.text("policy.evidence.source"),
        labels,
    )
    .chrome()
    .selected(Source::ALL.iter().position(|s| *s == st.source))
    .on_select(|s: &mut App, _, i| {
        if let Some(&src) = Source::ALL.get(i) {
            model::set_source(s, src);
        }
    })
    .fold(
        if folded { Size::Compact } else { Size::Wide },
        st.source_open,
        |s: &mut App, o| s.policy_grc.source_open = o,
    )
    .build(cx);
    let source_w = if folded {
        ui::tool::select_w(t, &labels, 200.0)
    } else {
        crate::panes::intercept::table::segmented_w(t, &labels)
    };
    let files = st.source == Source::Files;
    let link_off = st.selected.is_none()
        || if files {
            st.file_path.trim().is_empty()
        } else {
            st.cand_selected.is_none()
        };
    let mut tools = tools.control(source, source_w);
    if !files {
        tools = tools
            .search(
                "policy-grc-evidence-search",
                cx.text("policy.evidence.search"),
                &st.cand_query,
                |s: &mut App, v| s.policy_grc.cand_query = v,
            )
            .tool(
                "policy-grc-candidate-open",
                cx.text("ui.open"),
                Builtin::ChevronRight,
                st.cand_selected.is_none(),
                |s: &mut App, act: &mut Act| {
                    if let Some(l) = selected_candidate(s).map(|c| c.link.clone()) {
                        open_link(s, act, &l);
                    }
                },
            );
    }
    tools.primary(
        "policy-grc-link",
        cx.text("policy.evidence.link"),
        Some(Builtin::Plus),
        link_off,
        |s: &mut App, _| {
            if s.policy_grc.source == Source::Files {
                link_file(s);
            } else {
                link_selected(s);
            }
        },
    )
}

/// Under this pane width the four sources are a menu.
const SOURCE_FOLDS_UNDER: f32 = 1100.0;

pub(super) fn view(app: &App, cx: &Cx, size: Size, width: f32) -> El<App> {
    let t = cx.theme();
    let st = &app.policy_grc;
    if st.open.is_none() {
        return ui::empty_state(
            cx,
            "policy-grc-evidence-none",
            cx.text("policy.no_framework"),
            Some(cx.text("policy.evidence.none_body")),
            Some(
                ui::button(
                    cx,
                    "policy-grc-evidence-to-controls",
                    cx.text("policy.go_to_controls"),
                    Kind::Quiet,
                )
                .on_press(|s: &mut App, _| model::select_tab(s, Tab::Controls))
                .build(cx),
            ),
        );
    }

    let target = match st.selected_control() {
        Some(c) => cx.format(
            "policy.evidence.linking_to",
            &[("id", &c.id), ("title", &c.title)],
        ),
        None => cx.text("policy.evidence.choose_first").to_string(),
    };
    let strip = ui::strip(cx, "policy-grc-evidence-target").child(
        role::label(t, target)
            .color(t.colors.text_muted)
            .max_lines(1),
    );

    let body = if st.source == Source::Files {
        files_form(app, cx)
    } else {
        match &st.cand_load {
            Load::Idle | Load::Loading => ui::loading_state(
                cx,
                "policy-grc-evidence-loading",
                cx.text("policy.evidence.loading"),
            ),
            Load::Failed(e) => {
                ui::error_state(cx, "policy-grc-evidence-error", e, |s: &mut App, _| {
                    model::load_candidates(s);
                })
            }
            Load::Ready => table_view(app, cx, size, width),
        }
    };
    col().w_full().h_full().child(strip).child(body)
}

fn files_form(app: &App, cx: &Cx) -> El<App> {
    let tk = Tokens::of(cx.theme());
    let st = &app.policy_grc;
    let field = ui::field(
        cx,
        "policy-grc-file-path",
        cx.text("policy.evidence.file_path"),
        st.file_path.clone(),
    )
    .placeholder("reports/pentest-2025.pdf")
    .on_change(|s: &mut App, _, v| {
        s.policy_grc.file_path = v;
        s.policy_grc.file_missing = false;
    })
    .on_submit(|s: &mut App, _| link_file(s))
    .build(cx);
    let width = app.pane_width(cx, PANE).min(form::COLUMN_W) - 4.0 * tk.inset;
    let cell = form::field(
        cx,
        "policy-grc-file-path-field",
        cx.text("policy.evidence.file_path"),
        field,
    );
    let mut body = vec![form::grid(cx, width, vec![(form::Width::Full, cell)])];
    if st.file_missing {
        body.push(form::error(
            cx.theme(),
            "policy-grc-file-error",
            cx.text("policy.evidence.no_such_file"),
        ));
    }
    let help = ui::info(
        cx,
        "policy-grc-files-help",
        cx.text("policy.evidence.file_help"),
    );
    col()
        .key("policy-grc-files")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .align(Align::Center)
        .pad(tk.inset)
        .child(form::group(
            cx,
            "policy-grc-files",
            cx.text("policy.evidence.link_file"),
            Some(help),
            body,
        ))
}

fn table_view(app: &App, cx: &Cx, _size: Size, width: f32) -> El<App> {
    let st = &app.policy_grc;
    let listing = st.evidence_listing();
    let head: listing::HeadFn<App> = Rc::new(move |_: &App, cx: &Cx| {
        grid::Table::new(&grid::Ink::of(cx.theme()), &cols(cx))
            .fit(width)
            .head()
    });
    let body = if listing.is_empty() {
        let (title, words) = if st.candidates.is_empty() {
            match st.source {
                Source::Findings => (
                    cx.text("policy.evidence.no_findings"),
                    cx.text("policy.evidence.no_findings_body"),
                ),
                Source::Scans => (
                    cx.text("policy.evidence.no_scans"),
                    cx.text("policy.evidence.no_scans_body"),
                ),
                Source::History => (
                    cx.text("policy.evidence.no_history"),
                    cx.text("policy.evidence.no_history_body"),
                ),
                Source::Files => ("", ""),
            }
        } else {
            (
                cx.text("policy.evidence.no_match"),
                cx.text("policy.evidence.no_match_body"),
            )
        };
        col()
            .w_full()
            .h_full()
            .child(head(app, cx))
            .child(ui::empty_state(
                cx,
                "policy-grc-evidence-empty",
                title,
                Some(words),
                None,
            ))
    } else {
        let row: listing::RowFn<App> = {
            let listing = Rc::clone(&listing);
            Rc::new(move |app: &App, cx: &Cx, r: usize| {
                let ink = grid::Ink::of(cx.theme());
                let (Some(&at), id) = (listing.rows.get(r), listing.id(r)) else {
                    return el();
                };
                let Some(c) = app.policy_grc.candidates.get(at) else {
                    return el();
                };
                let chosen = id.is_some() && app.policy_grc.cand_selected.as_deref() == id;
                let linked = app
                    .policy_grc
                    .link_counts
                    .get(&c.link)
                    .copied()
                    .unwrap_or(0);
                let cells = vec![
                    Some(grid::words(&ink, c.label.as_str(), ink.body)),
                    Some(grid::words(&ink, detail_words(cx, c), ink.muted)),
                    Some(grid::figure(
                        &ink,
                        if linked == 0 {
                            "-".to_string()
                        } else {
                            linked.to_string()
                        },
                    )),
                ];
                let pick = c.link.reference();
                grid::Table::new(&ink, &cols(cx))
                    .fit(width)
                    .row(chosen, cells)
                    .cursor(weft::Cursor::Pointer)
                    .on_press_with(move |app: &mut App, act: &mut Act| {
                        act.focus(GRID_KEY);
                        choose(app, pick.clone());
                    })
            })
        };
        listing::grid(
            cx,
            Grid {
                key: GRID_KEY,
                row_key: "policy-grc-candidate-",
                label: cx.text("policy.evidence.candidates"),
                listing: Rc::clone(&listing),
                columns: COL_COUNT,
                head,
                row,
                chosen: st.cand_selected.clone(),
                choose,
                space: None,
            },
        )
    };
    ui::part("policy-grc-evidence-list")
        .body([body])
        .build(cx.theme())
        .w_full()
        .grow(1.0)
        .h(0.0)
}
