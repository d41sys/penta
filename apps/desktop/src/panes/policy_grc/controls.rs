//! Controls: the open framework's controls beside the chosen one's requirement, status, owner,
//! review date, note and evidence.

use std::rc::Rc;

use domain::grc::catalogue::{self, CatControl, Catalogue};
use domain::grc::posture::{EvidenceLink, ImplStatus, valid_date};
use weft::kit::{MenuOption, Tone};
use weft::{Act, Align, Builtin, Cx, El, col, el, row};

use super::host::Entry;
use super::model::{self, Load};
use super::{PANE, evidence};
use crate::App;
use ui::listing::{self, Grid};
use ui::tool::{select_w, tone_ink};
use ui::{self, FadeScroll, Item, Kind, Size, Tokens, form, grid, space, text as role, text_w};

pub(super) const GRID_KEY: &str = "policy-grc-controls-grid";

pub(super) fn status_tone(s: ImplStatus) -> Tone {
    match s {
        ImplStatus::Implemented => Tone::Success,
        ImplStatus::Partial => Tone::Warning,
        ImplStatus::NotImplemented => Tone::Danger,
        ImplStatus::NotApplicable | ImplStatus::NotAssessed => Tone::Neutral,
    }
}

const COLS: [grid::Col<'static>; 4] = [
    grid::Col::text("ID", 100.0),
    grid::Col::fill("Title", 160.0),
    grid::Col::text("Status", 124.0).drops(2),
    grid::Col::num("Evidence", 84.0).drops(1),
];

fn framework_names(entries: &[Entry]) -> Vec<&str> {
    entries.iter().map(|e| e.name.as_str()).collect()
}

fn toolbar(app: &App, cx: &Cx, width: f32, shown: Option<usize>) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.policy_grc;
    let names = framework_names(&st.entries);
    let chosen = st
        .open
        .as_ref()
        .and_then(|o| st.entries.iter().position(|e| e.id == o.cat.id));
    let framework = ui::select("policy-grc-framework", "Framework")
        .options(names.iter().copied())
        .selected(chosen)
        .open(st.framework_open)
        .on_open(|s: &mut App, open| s.policy_grc.framework_open = open)
        .on_choose(|s: &mut App, i| {
            if let Some(id) = s.policy_grc.entries.get(i).map(|e| e.id.clone()) {
                model::choose_framework(s, &id);
            }
        })
        .max_w(220.0)
        .build(cx);
    let mut bar = ui::toolbar("policy-grc-controls-bar", width)
        .start(Item::new(framework, select_w(t, &names, 220.0).max(150.0)));
    let import = MenuOption::new("Import catalogue…")
        .icon(Builtin::Plus)
        .on_press(|s: &mut App, _| open_import(s));
    let Some(open) = &st.open else {
        return bar.more(import).build(app, cx);
    };
    let family_labels: Vec<&str> = std::iter::once("All families")
        .chain(open.cat.families.iter().map(String::as_str))
        .collect();
    let family = ui::select("policy-grc-family", "Family")
        .options(family_labels.iter().copied())
        .selected(Some(st.family.map_or(0, |f| f + 1)))
        .open(st.family_open)
        .on_open(|s: &mut App, o| s.policy_grc.family_open = o)
        .on_choose(|s: &mut App, i| s.policy_grc.family = i.checked_sub(1))
        .max_w(200.0)
        .build(cx);
    let status_labels: Vec<&str> = std::iter::once("All statuses")
        .chain(ImplStatus::ALL.map(ImplStatus::label))
        .collect();
    let status = ui::select("policy-grc-status-filter", "Status")
        .options(status_labels.iter().copied())
        .selected(Some(st.status.map_or(0, |s| {
            ImplStatus::ALL
                .iter()
                .position(|x| *x == s)
                .map_or(0, |p| p + 1)
        })))
        .open(st.status_open)
        .on_open(|s: &mut App, o| s.policy_grc.status_open = o)
        .on_choose(|s: &mut App, i| {
            s.policy_grc.status = i
                .checked_sub(1)
                .and_then(|p| ImplStatus::ALL.get(p).copied());
        })
        .max_w(160.0)
        .build(cx);
    let two_rows = super::two_rows(width);
    let search_w = (width * 0.2).clamp(140.0, 240.0);
    let search = ui::field(cx, "policy-grc-search", "Search controls", st.query.clone())
        .placeholder("Search id or title…")
        .on_change(|s: &mut App, _, v| s.policy_grc.query = v)
        .build(cx);
    let family = Item::new(family, select_w(t, &family_labels, 200.0));
    let status = Item::new(status, select_w(t, &status_labels, 160.0));
    let count = shown.map(|n| {
        let words = if n == open.cat.controls.len() {
            ui::count_label(n, "control", "controls")
        } else {
            format!("{n} of {}", open.cat.controls.len())
        };
        let w = text_w(tk.text.label.size, &words) + space::XS;
        Item::new(
            role::label(t, words.clone())
                .key("policy-grc-count")
                .tabular_nums(),
            w,
        )
        .fold_info(1, words)
    });
    let baseline =
        MenuOption::new("Save as drift baseline").on_press(|s: &mut App, _| save_baseline(s));
    if two_rows {
        let mut filters = ui::toolbar("policy-grc-filter-bar", width)
            .start(family)
            .start(status);
        if let Some(count) = count {
            filters = filters.end(count);
        }
        let filters = filters.build(app, cx);
        let top = bar
            .start(Item::fill(search, 120.0))
            .more(baseline)
            .more(import)
            .build(app, cx);
        return col().w_full().child(top).child(filters);
    }
    bar = bar
        .start(family)
        .start(status)
        .start(Item::new(search.w(search_w), search_w));
    if let Some(count) = count {
        bar = bar.end(count);
    }
    bar.more(baseline).more(import).build(app, cx)
}

pub(super) fn open_import(app: &mut App) {
    app.policy_grc.import = Some(model::Import::default());
}

/// Saves the open posture as the snapshot Checks' drift compares the next one against.
fn save_baseline(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let Some(open) = &app.policy_grc.open else {
        return;
    };
    let date = model::today();
    let snap = open
        .posture
        .snapshot(&open.cat, &format!("baseline-{date}"), &date);
    let id = open.cat.id.clone();
    app.spawn(host.grc_save_snapshot(id, snap), |app, _, r| match r {
        Ok(()) => app.toast(Tone::Success, "Saved as the drift baseline."),
        Err(e) => app.toast(Tone::Danger, format!("Could not save the baseline: {e}")),
    });
}

pub(super) fn view(app: &App, cx: &Cx, size: Size, width: f32) -> El<App> {
    let st = &app.policy_grc;
    match &st.load {
        Load::Idle | Load::Loading => {
            return ui::loading_state(cx, "policy-grc-loading", "Reading the workspace…");
        }
        Load::Failed(e) => {
            return ui::error_state(cx, "policy-grc-load-error", e, |s: &mut App, _| {
                model::load(s);
            });
        }
        Load::Ready => {}
    }
    let listing = st.controls_listing();
    let bar = toolbar(app, cx, width, listing.as_ref().map(|l| l.len()));
    let body = if st.opening {
        ui::loading_state(cx, "policy-grc-opening", "Opening the framework…")
    } else if let Some(listing) = listing {
        master(app, cx, size, width, listing)
    } else {
        ui::empty_state(
            cx,
            "policy-grc-no-framework",
            "No framework chosen",
            Some(
                "Choose a framework in the toolbar to record what is in place for each control, or import a licensed catalogue.",
            ),
            Some(
                ui::button(
                    cx,
                    "policy-grc-empty-import",
                    "Import catalogue",
                    Kind::Quiet,
                )
                .icon(Builtin::Plus)
                .on_press(|s: &mut App, _| open_import(s))
                .build(cx),
            ),
        )
    };
    let mut root = col().w_full().h_full().child(bar).child(body);
    if st.import.is_some() {
        root = root.children(import_dialog(app, cx));
    }
    root
}

fn master(
    app: &App,
    cx: &Cx,
    size: Size,
    width: f32,
    listing: Rc<ui::Held<listing::Listing<usize>>>,
) -> El<App> {
    let t = cx.theme();
    let st = &app.policy_grc;
    let split = ui::split(
        "policy-grc-controls-split",
        "Resize the list and the detail",
        &st.controls_split,
        (
            width,
            app.below_toolbar(cx, PANE) - super::extra_bar_h(cx, width),
        ),
    )
    .master(size);
    let layout = split.layout();
    let list = ui::part("policy-grc-controls-list")
        .body([list_body(app, cx, layout.first.0, listing)])
        .build(t);
    let detail = detail(app, cx);
    split
        .build(cx, list, detail, |s: &mut App| {
            &mut s.policy_grc.controls_split
        })
        .grow(1.0)
        .h(0.0)
}

fn list_body(
    app: &App,
    cx: &Cx,
    width: f32,
    listing: Rc<ui::Held<listing::Listing<usize>>>,
) -> El<App> {
    let st = &app.policy_grc;
    let head: listing::HeadFn<App> = Rc::new(move |_: &App, cx: &Cx| {
        grid::Table::new(&grid::Ink::of(cx.theme()), &COLS)
            .fit(width)
            .head()
    });
    if listing.is_empty() {
        return col()
            .w_full()
            .h_full()
            .child(head(app, cx))
            .child(ui::empty_state(
                cx,
                "policy-grc-controls-empty",
                "No controls match",
                Some("Clear the search, or set the family and status back to all."),
                None,
            ));
    }
    let row: listing::RowFn<App> = {
        let listing = Rc::clone(&listing);
        Rc::new(move |app: &App, cx: &Cx, r: usize| {
            let t = cx.theme();
            let ink = grid::Ink::of(t);
            let (Some(open), Some(&at)) = (app.policy_grc.open.as_ref(), listing.rows.get(r))
            else {
                return el();
            };
            let Some(c) = open.cat.controls.get(at) else {
                return el();
            };
            let status = open.posture.status_of(&c.id);
            let links = open.posture.get(&c.id).map_or(0, |s| s.evidence.len());
            let chosen = app.policy_grc.selected.as_deref() == Some(c.id.as_str());
            let cells = vec![
                Some(grid::mono(&ink, c.id.as_str(), ink.body)),
                Some(grid::words(&ink, c.title.as_str(), ink.body)),
                Some(grid::words(
                    &ink,
                    status.label(),
                    tone_ink(t, status_tone(status)),
                )),
                Some(grid::figure(
                    &ink,
                    if links == 0 {
                        "-".to_string()
                    } else {
                        links.to_string()
                    },
                )),
            ];
            let id = c.id.clone();
            grid::Table::new(&ink, &COLS)
                .fit(width)
                .row(chosen, cells)
                .cursor(weft::Cursor::Pointer)
                .on_press_with(move |app: &mut App, act: &mut Act| {
                    act.focus(GRID_KEY);
                    model::select_control(app, id.clone());
                })
        })
    };
    listing::grid(
        cx,
        Grid {
            key: GRID_KEY,
            row_key: "policy-grc-control-",
            label: "Controls",
            listing,
            columns: COLS.len(),
            head,
            row,
            chosen: st.selected.clone(),
            choose: model::select_control,
            space: None,
        },
    )
}

fn detail(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.policy_grc;
    let (Some(open), Some(c)) = (st.open.as_ref(), st.selected_control()) else {
        return ui::part("policy-grc-detail")
            .title("Control")
            .body([ui::empty_state(
                cx,
                "policy-grc-detail-empty",
                "Choose a control",
                Some("Its requirement, status, owner, review date, note and evidence show here."),
                None,
            )])
            .build(t);
    };
    let state = st.selected_state().cloned().unwrap_or_default();
    let id = c.id.clone();
    let mut content = col().w_full().shrink(0.0).gap(space::LG);
    let status_pick = ui::select("policy-grc-status", "Status")
        .options(ImplStatus::ALL.map(ImplStatus::label))
        .selected(ImplStatus::ALL.iter().position(|s| *s == state.status))
        .open(st.status_pick_open)
        .on_open(|s: &mut App, o| s.policy_grc.status_pick_open = o)
        .on_choose({
            let id = id.clone();
            move |s: &mut App, i| {
                if let Some(&v) = ImplStatus::ALL.get(i) {
                    model::set_status(s, &id, v);
                }
            }
        })
        .max_w(220.0)
        .build(cx);
    let owner = ui::field(cx, "policy-grc-owner", "Owner", state.owner.clone())
        .placeholder("Who answers for it")
        .on_change({
            let id = id.clone();
            move |s: &mut App, _, v| model::edit(s, &id, false, |c| c.owner = v)
        })
        .build(cx);
    let draft = st
        .date_draft
        .clone()
        .unwrap_or_else(|| state.review_date.clone());
    let bad_date = !draft.is_empty() && !valid_date(&draft);
    let date = ui::field(cx, "policy-grc-review-date", "Next review", draft)
        .placeholder("YYYY-MM-DD")
        .on_change({
            let id = id.clone();
            move |s: &mut App, _, v: String| {
                s.policy_grc.date_draft = Some(v.clone());
                if v.is_empty() || valid_date(&v) {
                    model::edit(s, &id, true, |c| c.review_date = v);
                }
            }
        })
        .build(cx);
    let note = ui::text_area("policy-grc-note", "Note", state.note.clone())
        .placeholder("What is in place, or what is missing")
        .on_change({
            let id = id.clone();
            move |s: &mut App, _, v: String| model::edit(s, &id, false, |c| c.note = v)
        })
        .build(cx);
    content = content
        .child(form::field(
            cx,
            "policy-grc-status-field",
            "Status",
            status_pick,
        ))
        .child(form::field(cx, "policy-grc-owner-field", "Owner", owner))
        .child(form::field(
            cx,
            "policy-grc-review-date-field",
            "Next review",
            date,
        ));
    if bad_date {
        content = content.child(
            role::caption(
                t,
                "Use the form YYYY-MM-DD. The date is not saved until it is valid.",
            )
            .color(t.colors.danger)
            .w_full()
            .max_lines(3)
            .wrap(true),
        );
    }
    content = content.child(form::field(cx, "policy-grc-note-field", "Note", note));
    content = content.child(evidence_list(app, cx, &id, &state));
    content = content.child(requirement(cx, &open.cat, c));
    if let Some(rel) = related(cx, &open.cat, c) {
        content = content.child(rel);
    }
    let scroll = col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "policy-grc-detail-scroll", ui::Surface::Island)
        .child(
            col()
                .w_full()
                .shrink(0.0)
                .pad_xy(tk.inset, tk.block)
                .child(content),
        );
    ui::part("policy-grc-detail")
        .title(format!("{} {}", c.id, c.title))
        .body([scroll])
        .build(t)
}

/// The control's requirement as the catalogue words it, or why there is none.
fn requirement(cx: &Cx, cat: &Catalogue, c: &CatControl) -> El<App> {
    let t = cx.theme();
    let family = cat.family_of(c);
    let words = if c.statement.is_empty() {
        "This catalogue lists identifiers and short labels only. Read the requirement in the framework itself."
            .to_string()
    } else {
        c.statement.clone()
    };
    col()
        .key("policy-grc-requirement")
        .w_full()
        .gap(space::XS)
        .child(role::body_strong(t, "Requirement"))
        .child(role::caption(t, family.to_string()).color(t.colors.text_muted))
        .child(role::body(t, words).w_full())
}

/// What a public mapping relates this control to, when the catalogue bundles one.
fn related(cx: &Cx, cat: &Catalogue, c: &CatControl) -> Option<El<App>> {
    let t = cx.theme();
    let target = cat.maps_to.as_deref()?;
    if c.maps.is_empty() {
        return None;
    }
    let name = catalogue::bundled_info(target).map_or(target, |b| b.name);
    let shown: Vec<&str> = c.maps.iter().take(16).map(String::as_str).collect();
    let more = c.maps.len().saturating_sub(shown.len());
    let mut words = format!("Related in {name}: {}", shown.join(", "));
    if more > 0 {
        words.push_str(&format!(" and {more} more"));
    }
    Some(
        col()
            .key("policy-grc-related")
            .w_full()
            .gap(space::XS)
            .child(role::caption(t, words).color(t.colors.text_muted).w_full())
            .child(
                role::caption(t, cat.maps_note.clone())
                    .color(t.colors.text_muted)
                    .w_full(),
            ),
    )
}

fn evidence_list(
    app: &App,
    cx: &Cx,
    control: &str,
    state: &domain::grc::posture::ControlState,
) -> El<App> {
    let t = cx.theme();
    let st = &app.policy_grc;
    let mut list = col()
        .key("policy-grc-evidence-list")
        .w_full()
        .gap(space::SM)
        .child(role::body_strong(t, "Evidence"));
    if state.evidence.is_empty() {
        return list.child(
            role::caption(
                t,
                "Nothing linked. Open Evidence to link a finding, a scan, a file or a History exchange.",
            )
            .color(t.colors.text_muted)
            .w_full()
            .max_lines(3)
            .wrap(true),
        );
    }
    for (i, e) in state.evidence.iter().enumerate() {
        let dangling = st.dangling.contains(&e.link);
        let link = e.link.clone();
        let name = if e.label.is_empty() {
            e.link.id_text()
        } else {
            e.label.clone()
        };
        let (open_link, unlink) = (link.clone(), link.clone());
        let ctl = control.to_string();
        let mut r = row()
            .key(format!("policy-grc-ev-{i}"))
            .w_full()
            .gap(space::SM)
            .align(Align::Center)
            .child(ui::tag(cx, e.link.kind_label(), Tone::Neutral))
            .child(
                role::body(t, name.clone())
                    .min_w(0.0)
                    .grow(1.0)
                    .max_lines(1)
                    .tooltip(name),
            );
        if dangling {
            r = r.child(
                ui::tag(
                    cx,
                    if matches!(e.link, EvidenceLink::Scan { .. }) {
                        "Scan ended with its session"
                    } else {
                        "Missing"
                    },
                    Tone::Warning,
                )
                .key(format!("policy-grc-ev-{i}-dangling")),
            );
        }
        r = r
            .child(
                ui::button(cx, &format!("policy-grc-ev-open-{i}"), "Open", Kind::Quiet)
                    .disabled(dangling)
                    .on_press(move |s: &mut App, act: &mut Act| {
                        evidence::open_link(s, act, &open_link)
                    })
                    .build(cx),
            )
            .child(
                ui::icon_button(
                    cx,
                    &format!("policy-grc-ev-unlink-{i}"),
                    "Unlink",
                    Builtin::Trash,
                )
                .on_press(move |s: &mut App, _| model::unlink(s, &ctl, &unlink))
                .build(cx),
            );
        list = list.child(r);
    }
    list
}

pub(super) fn import_dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    let t = cx.theme();
    let Some(draft) = app.policy_grc.import.as_ref() else {
        return Vec::new();
    };
    let path = ui::field(
        cx,
        "policy-grc-import-path",
        "Catalogue file",
        draft.path.clone(),
    )
    .placeholder("/Users/you/catalogue.json")
    .on_change(|s: &mut App, _, v| {
        if let Some(d) = s.policy_grc.import.as_mut() {
            d.path = v;
        }
    })
    .on_submit(|s: &mut App, _| model::import(s))
    .build(cx);
    let mut dialog = ui::dialog("policy-grc-import-dialog", "Import a catalogue")
        .width(480.0)
        .field(
            role::body(
                t,
                "Choose, or type the absolute path of, an OSCAL catalog (JSON) or a CSV file with id, title and family columns. This is how a licensed catalogue such as SCF or CIS comes in: Penta bundles none of them.",
            )
            .w_full(),
        )
        .field(
            weft::row().child(
                ui::button(cx, "policy-grc-import-pick", "Choose a file…", Kind::Quiet)
                    .on_press(|_: &mut App, act: &mut Act| {
                        act.open_panel(
                            super::FILE_TAG,
                            weft::OpenOptions::new().title("Import catalogue"),
                        );
                    })
                    .build(cx),
            ),
        )
        .field(form::field(cx, "policy-grc-import-path-field", "Or type its path", path))
        .focus("policy-grc-import-path:input");
    if let Some(e) = &draft.error {
        dialog = dialog.field(
            role::body(t, e.clone())
                .key("policy-grc-import-error")
                .color(t.colors.danger)
                .w_full(),
        );
    }
    dialog
        .primary(
            if draft.busy { "Importing…" } else { "Import" },
            |s: &mut App, _| model::import(s),
        )
        .on_dismiss(|s: &mut App, _| s.policy_grc.import = None)
        .build(cx)
}
