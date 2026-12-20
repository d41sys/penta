//! Evidence: what can be linked to the chosen control (findings, scans, History exchanges and
//! workspace files), and the actions that open a link.

use std::rc::Rc;

use domain::grc::posture::{EvidenceLink, EvidenceRef};
use weft::kit::{MenuOption, Tone};
use weft::{Act, Builtin, Cx, El, col, el};

use super::host::{Candidate, Source};
use super::model::{self, Load, Tab};
use crate::App;
use ui::listing::{self, Grid};
use ui::{self, Item, Kind, Size, Tokens, form, grid, space, text as role, text_w};

const GRID_KEY: &str = "policy-grc-evidence-grid";

const COLS: [grid::Col<'static>; 3] = [
    grid::Col::fill("Name", 200.0),
    grid::Col::text("Detail", 200.0).drops(1),
    grid::Col::num("Linked", 76.0).drops(2),
];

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
                        format!(
                            "{path} is not a file inside this workspace, so it was not opened."
                        ),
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
            app.policy_grc.file_error = None;
            let evidence = EvidenceRef {
                link: EvidenceLink::File(path.clone()),
                label: path,
            };
            model::link(app, &control, evidence);
        } else {
            app.policy_grc.file_error =
                Some("There is no such file in this workspace folder.".to_string());
        }
    });
}

fn button_w(t: &weft::Theme, label: &str, icon: bool) -> f32 {
    let tk = Tokens::of(t);
    text_w(tk.text.label.size, label)
        + 2.0 * space::MD
        + space::XS
        + if icon { tk.icon + space::XS } else { 0.0 }
}

pub(super) fn view(app: &App, cx: &Cx, size: Size, width: f32) -> El<App> {
    let t = cx.theme();
    let st = &app.policy_grc;
    if st.open.is_none() {
        return ui::empty_state(
            cx,
            "policy-grc-evidence-none",
            "No framework chosen",
            Some("Choose a framework in Controls, then link evidence to its controls here."),
            Some(
                ui::button(
                    cx,
                    "policy-grc-evidence-to-controls",
                    "Go to Controls",
                    Kind::Quiet,
                )
                .on_press(|s: &mut App, _| model::select_tab(s, Tab::Controls))
                .build(cx),
            ),
        );
    }
    let labels = Source::ALL.map(Source::label);
    let source = ui::segmented("policy-grc-source", "Evidence source", labels)
        .selected(Source::ALL.iter().position(|s| *s == st.source))
        .on_select(|s: &mut App, _, i| {
            if let Some(&src) = Source::ALL.get(i) {
                model::set_source(s, src);
            }
        })
        .fold(size, st.source_open, |s: &mut App, o| {
            s.policy_grc.source_open = o
        })
        .build(cx);
    let source_w = if size == Size::Compact {
        labels
            .iter()
            .map(|l| button_w(t, l, true))
            .fold(0.0, f32::max)
    } else {
        crate::panes::intercept::table::segmented_w(t, &labels)
    };
    let mut bar = ui::toolbar("policy-grc-evidence-bar", width).start(Item::new(source, source_w));
    if st.source != Source::Files {
        let search = ui::field(
            cx,
            "policy-grc-evidence-search",
            "Search evidence",
            st.cand_query.clone(),
        )
        .placeholder("Search…")
        .on_change(|s: &mut App, _, v| s.policy_grc.cand_query = v)
        .build(cx);
        bar = bar.start(Item::fill(search, 120.0));
    }
    let can_link = st.selected.is_some();
    let link_off = !can_link || (st.source != Source::Files && st.cand_selected.is_none());
    let open_off = st.source == Source::Files || st.cand_selected.is_none();
    let open_cand = |s: &mut App, act: &mut Act| {
        if let Some(l) = selected_candidate(s).map(|c| c.link.clone()) {
            open_link(s, act, &l);
        }
    };
    let link_cand = |s: &mut App, _: &mut Act| {
        if s.policy_grc.source == Source::Files {
            link_file(s);
        } else {
            link_selected(s);
        }
    };
    let open = ui::button(cx, "policy-grc-candidate-open", "Open", Kind::Quiet)
        .disabled(open_off)
        .on_press(open_cand)
        .build(cx);
    let link = ui::button(cx, "policy-grc-link", "Link to control", Kind::Primary)
        .icon(Builtin::Plus)
        .disabled(link_off)
        .on_press(link_cand)
        .build(cx);
    let bar = bar
        .end(
            Item::new(open, button_w(t, "Open", false)).fold(
                1,
                MenuOption::new("Open")
                    .disabled(open_off)
                    .on_press(open_cand),
            ),
        )
        .end(
            Item::new(link, button_w(t, "Link to control", true)).fold(
                2,
                MenuOption::new("Link to control")
                    .icon(Builtin::Plus)
                    .disabled(link_off)
                    .on_press(link_cand),
            ),
        )
        .build(app, cx);

    let target = match st.selected_control() {
        Some(c) => format!("Linking to {} {}", c.id, c.title),
        None => "Choose a control in Controls or Gaps first: evidence is linked to the control chosen there."
            .to_string(),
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
            Load::Idle | Load::Loading => {
                ui::loading_state(cx, "policy-grc-evidence-loading", "Reading the candidates…")
            }
            Load::Failed(e) => {
                ui::error_state(cx, "policy-grc-evidence-error", e, |s: &mut App, _| {
                    model::load_candidates(s);
                })
            }
            Load::Ready => table_view(app, cx, size, width),
        }
    };
    col().w_full().h_full().child(bar).child(strip).child(body)
}

fn files_form(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let st = &app.policy_grc;
    let field = ui::field(
        cx,
        "policy-grc-file-path",
        "File path",
        st.file_path.clone(),
    )
    .placeholder("reports/pentest-2025.pdf")
    .on_change(|s: &mut App, _, v| {
        s.policy_grc.file_path = v;
        s.policy_grc.file_error = None;
    })
    .on_submit(|s: &mut App, _| link_file(s))
    .build(cx);
    let mut body = col()
        .w_full()
        .gap(space::MD)
        .pad_xy(Tokens::of(t).inset, Tokens::of(t).block)
        .child(
            role::body(
                t,
                "A file is linked by its path inside this workspace's folder. Penta checks that it exists, and shows the link as dangling if it is later removed.",
            )
            .w_full(),
        )
        .child(form::field(cx, "policy-grc-file-path-field", "File path", field));
    if let Some(e) = &st.file_error {
        body = body.child(
            role::body(t, e.clone())
                .key("policy-grc-file-error")
                .color(t.colors.danger),
        );
    }
    ui::part("policy-grc-files")
        .title("Link a file")
        .body([body])
        .build(t)
}

fn table_view(app: &App, cx: &Cx, _size: Size, width: f32) -> El<App> {
    let st = &app.policy_grc;
    let listing = st.evidence_listing();
    let head: listing::HeadFn<App> = Rc::new(move |_: &App, cx: &Cx| {
        grid::Table::new(&grid::Ink::of(cx.theme()), &COLS)
            .fit(width)
            .head()
    });
    let body = if listing.is_empty() {
        let (title, words) = if st.candidates.is_empty() {
            match st.source {
                Source::Findings => (
                    "No findings yet",
                    "Findings come from scans and from the Findings pane. Write or scan first, then link them here.",
                ),
                Source::Scans => (
                    "No scans in this session",
                    "Scans are kept while Penta runs. A link to a scan from an earlier session shows as dangling.",
                ),
                Source::History => (
                    "History is empty",
                    "Proxy some traffic, then link an exchange as evidence here.",
                ),
                Source::Files => ("", ""),
            }
        } else {
            ("Nothing matches", "Clear the search to see everything.")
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
                    Some(grid::words(&ink, c.detail.as_str(), ink.muted)),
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
                grid::Table::new(&ink, &COLS)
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
                label: "Evidence candidates",
                listing: Rc::clone(&listing),
                columns: COLS.len(),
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
