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
use ui::tool::tone_ink;
use ui::{self, FadeScroll, Kind, Size, Tokens, form, space, text as role};

pub(super) const GRID_KEY: &str = "policy-grc-controls-grid";

pub(super) fn status_tone(s: ImplStatus) -> Tone {
    match s {
        ImplStatus::Implemented => Tone::Success,
        ImplStatus::Partial => Tone::Warning,
        ImplStatus::NotImplemented => Tone::Danger,
        ImplStatus::NotApplicable | ImplStatus::NotAssessed => Tone::Neutral,
    }
}

pub(super) const fn status_key(s: ImplStatus) -> &'static str {
    match s {
        ImplStatus::NotAssessed => "policy.status.not_assessed",
        ImplStatus::Implemented => "policy.status.implemented",
        ImplStatus::Partial => "policy.status.partial",
        ImplStatus::NotImplemented => "policy.status.not_implemented",
        ImplStatus::NotApplicable => "policy.status.not_applicable",
    }
}

const fn link_kind_key(link: &EvidenceLink) -> &'static str {
    match link {
        EvidenceLink::Finding(_) => "policy.link.finding",
        EvidenceLink::Scan { .. } => "policy.link.scan",
        EvidenceLink::Traffic(_) => "pane.history",
        EvidenceLink::File(_) => "policy.link.file",
    }
}

fn framework_names(entries: &[Entry]) -> Vec<&str> {
    entries.iter().map(|e| e.name.as_str()).collect()
}

/// The header's tools: the framework, the family and status filter, the search, the count and
/// Import.
pub(super) fn header_tools(
    app: &App,
    cx: &Cx,
    tools: ui::HeaderTools<App>,
) -> ui::HeaderTools<App> {
    let st = &app.policy_grc;
    let names = framework_names(&st.entries);
    let chosen = st
        .open
        .as_ref()
        .and_then(|o| st.entries.iter().position(|e| e.id == o.cat.id));
    let framework = ui::select("policy-grc-framework", cx.text("policy.framework"))
        .options(names.iter().copied())
        .selected(chosen)
        .open(st.framework_open)
        .on_open(|s: &mut App, open| s.policy_grc.framework_open = open)
        .on_choose(|s: &mut App, i| {
            if let Some(id) = s.policy_grc.entries.get(i).map(|e| e.id.clone()) {
                model::choose_framework(s, &id);
            }
        });
    let w = ui::tool::select_w(cx.theme(), &names, 220.0);
    let framework = framework.max_w(w).chrome().build(cx);
    let mut tools = tools.control(framework, w).tool(
        "policy-grc-import",
        cx.text("policy.import_catalogue"),
        Builtin::Plus,
        false,
        |s: &mut App, _| open_import(s),
    );
    let Some(open) = &st.open else {
        return tools;
    };
    if let Some(listing) = st.controls_listing() {
        let n = listing.len();
        tools = tools.count(if n == open.cat.controls.len() {
            cx.plural("policy.controls.count", n as f64, &[("count", &n)])
        } else {
            cx.format(
                "policy.controls.shown_of",
                &[("shown", &n), ("total", &open.cat.controls.len())],
            )
        });
    }
    tools
        .search(
            "policy-grc-search",
            cx.text("policy.controls.search"),
            &st.query,
            |s: &mut App, v| s.policy_grc.query = v,
        )
        .filter(
            "policy-grc-filter",
            usize::from(st.family.is_some()) + usize::from(st.status.is_some()),
            set_filters_open,
            st.filters_open.then(|| filter_panel(app, cx)),
        )
        .more(
            MenuOption::new(cx.text("policy.controls.save_baseline"))
                .on_press(|s: &mut App, _| save_baseline(s)),
        )
}

fn set_filters_open(app: &mut App, on: bool) {
    let st = &mut app.policy_grc;
    st.filters_open = on;
    st.family_open = false;
    st.status_open = false;
}

/// The family and status the list is limited to.
fn filter_panel(app: &App, cx: &Cx) -> El<App> {
    let st = &app.policy_grc;
    let families = st.open.as_ref().map(|o| o.cat.families.as_slice());
    let family_labels: Vec<&str> = std::iter::once(cx.text("policy.all_families"))
        .chain(families.unwrap_or_default().iter().map(String::as_str))
        .collect();
    let family = ui::select("policy-grc-family", cx.text("policy.family"))
        .options(family_labels.iter().copied())
        .selected(Some(st.family.map_or(0, |f| f + 1)))
        .open(st.family_open)
        .on_open(|s: &mut App, o| s.policy_grc.family_open = o)
        .on_choose(|s: &mut App, i| s.policy_grc.family = i.checked_sub(1))
        .build(cx);
    let status_labels: Vec<&str> = std::iter::once(cx.text("policy.controls.all_statuses"))
        .chain(ImplStatus::ALL.map(|s| cx.text(status_key(s))))
        .collect();
    let status = ui::select("policy-grc-status-filter", cx.text("ui.status"))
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
        .build(cx);
    ui::popover_panel(
        "policy-grc-filter-panel",
        "policy-grc-filter",
        cx.text("ui.filter"),
    )
    .width(320.0)
    .child(form::field(
        cx,
        "policy-grc-family-field",
        cx.text("policy.family"),
        family.w_full(),
    ))
    .child(form::field(
        cx,
        "policy-grc-status-field",
        cx.text("ui.status"),
        status.w_full(),
    ))
    .on_reset(
        st.family.is_some() || st.status.is_some(),
        |s: &mut App, _| {
            s.policy_grc.family = None;
            s.policy_grc.status = None;
        },
    )
    .on_close(|s: &mut App, _| set_filters_open(s, false))
    .build(cx)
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
        Ok(()) => app.toast(Tone::Success, app.text("policy.controls.baseline_saved")),
        Err(e) => app.toast(
            Tone::Danger,
            app.format("policy.controls.baseline_failed", &[("e", &e)]),
        ),
    });
}

pub(super) fn view(app: &App, cx: &Cx, size: Size, width: f32) -> El<App> {
    let st = &app.policy_grc;
    match &st.load {
        Load::Idle | Load::Loading => {
            return ui::loading_state(cx, "policy-grc-loading", cx.text("policy.loading"));
        }
        Load::Failed(e) => {
            return ui::error_state(cx, "policy-grc-load-error", e, |s: &mut App, _| {
                model::load(s);
            });
        }
        Load::Ready => {}
    }
    let listing = st.controls_listing();
    let body = if st.opening {
        ui::loading_state(cx, "policy-grc-opening", cx.text("policy.opening"))
    } else if let Some(listing) = listing {
        master(app, cx, size, width, listing)
    } else {
        ui::empty_state(
            cx,
            "policy-grc-no-framework",
            cx.text("policy.no_framework"),
            Some(cx.text("policy.controls.no_framework_body")),
            Some(
                ui::button(
                    cx,
                    "policy-grc-empty-import",
                    cx.text("policy.import_catalogue"),
                    Kind::Quiet,
                )
                .icon(Builtin::Plus)
                .on_press(|s: &mut App, _| open_import(s))
                .build(cx),
            ),
        )
    };
    let mut root = col().w_full().h_full().child(body);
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
    let st = &app.policy_grc;
    let split = ui::master_detail(
        "policy-grc-controls-split",
        cx.text("policy.controls.resize"),
        &st.controls_split,
        (width, app.body_box(cx, PANE).1),
    );
    let _ = size;
    split.build(
        cx,
        list_body(app, cx, listing),
        detail(app, cx).w_full().h_full(),
        |s: &mut App| &mut s.policy_grc.controls_split,
    )
}

/// A control's two lines with their room.
const CONTROL_ROW_H: f32 = 42.0;

fn list_body(app: &App, cx: &Cx, listing: Rc<ui::Held<listing::Listing<usize>>>) -> El<App> {
    let st = &app.policy_grc;
    let head: listing::HeadFn<App> = Rc::new(|app: &App, cx: &Cx| {
        let name = app
            .policy_grc
            .open
            .as_ref()
            .map_or_else(|| cx.text("policy.tab.controls"), |o| o.cat.name.as_str());
        ui::rail_head(cx, "policy-grc-controls-head", name, std::iter::empty())
    });
    if listing.is_empty() {
        return col()
            .w_full()
            .h_full()
            .child(head(app, cx))
            .child(ui::empty_state(
                cx,
                "policy-grc-controls-empty",
                cx.text("policy.controls.no_match"),
                Some(cx.text("policy.controls.no_match_body")),
                None,
            ));
    }
    let row: listing::RowFn<App> = {
        let listing = Rc::clone(&listing);
        Rc::new(move |app: &App, cx: &Cx, r: usize| {
            let t = cx.theme();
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
            let id = c.id.clone();
            let mut item = ui::rail_row(
                format!("policy-grc-control-{}", c.id),
                format!("{} {}", c.id, c.title),
            )
            .detail(cx.text(status_key(status)))
            .lead(
                el().size(8.0, 8.0)
                    .shrink(0.0)
                    .radius(4.0)
                    .fill(tone_ink(t, status_tone(status))),
            )
            .selected(chosen)
            .on_press(move |app: &mut App, act: &mut Act| {
                act.focus(GRID_KEY);
                model::select_control(app, id.clone());
            });
            if links > 0 {
                item = item.trail(role::label(
                    t,
                    cx.plural("policy.controls.links", links as f64, &[("count", &links)]),
                ));
            }
            item.edge_to_edge().build(cx)
        })
    };
    listing::grid_on(
        cx,
        Grid {
            key: GRID_KEY,
            row_key: "policy-grc-control-",
            label: cx.text("policy.tab.controls"),
            listing,
            columns: 1,
            head,
            row,
            chosen: st.selected.clone(),
            choose: model::select_control,
            space: None,
        },
        ui::Surface::Rail,
        CONTROL_ROW_H,
    )
}

fn detail(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.policy_grc;
    let (Some(open), Some(c)) = (st.open.as_ref(), st.selected_control()) else {
        return ui::part("policy-grc-detail")
            .title(cx.text("policy.controls.control"))
            .body([ui::empty_state(
                cx,
                "policy-grc-detail-empty",
                cx.text("policy.controls.choose"),
                Some(cx.text("policy.controls.choose_body")),
                None,
            )])
            .build(t);
    };
    let state = st.selected_state().cloned().unwrap_or_default();
    let id = c.id.clone();
    let mut content = col().w_full().shrink(0.0).gap(space::LG);
    let status_pick = ui::select("policy-grc-status", cx.text("ui.status"))
        .options(ImplStatus::ALL.map(|s| cx.text(status_key(s))))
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
    let owner = ui::field(
        cx,
        "policy-grc-owner",
        cx.text("policy.controls.owner"),
        state.owner.clone(),
    )
    .placeholder(cx.text("policy.controls.owner_placeholder"))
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
    let date = ui::field(
        cx,
        "policy-grc-review-date",
        cx.text("policy.controls.next_review"),
        draft,
    )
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
    let note = ui::text_area("policy-grc-note", cx.text("ui.note"), state.note.clone())
        .placeholder(cx.text("policy.controls.note_placeholder"))
        .on_change({
            let id = id.clone();
            move |s: &mut App, _, v: String| model::edit(s, &id, false, |c| c.note = v)
        })
        .build(cx);
    content = content
        .child(form::field(
            cx,
            "policy-grc-status-field",
            cx.text("ui.status"),
            status_pick,
        ))
        .child(form::field(
            cx,
            "policy-grc-owner-field",
            cx.text("policy.controls.owner"),
            owner,
        ))
        .child(form::field(
            cx,
            "policy-grc-review-date-field",
            cx.text("policy.controls.next_review"),
            date,
        ));
    if bad_date {
        content = content.child(
            role::caption(t, cx.text("policy.controls.bad_date"))
                .color(t.colors.danger)
                .w_full()
                .max_lines(3)
                .wrap(true),
        );
    }
    content = content.child(form::field(
        cx,
        "policy-grc-note-field",
        cx.text("ui.note"),
        note,
    ));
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
        cx.text("policy.controls.labels_only").to_string()
    } else {
        c.statement.clone()
    };
    col()
        .key("policy-grc-requirement")
        .w_full()
        .gap(space::XS)
        .child(role::body_strong(t, cx.text("policy.controls.requirement")))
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
    let ids = shown.join(", ");
    let words = if more > 0 {
        cx.format(
            "policy.controls.related_more",
            &[("name", &name), ("ids", &ids), ("more", &more)],
        )
    } else {
        cx.format("policy.controls.related", &[("name", &name), ("ids", &ids)])
    };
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
        .child(role::body_strong(t, cx.text("policy.tab.evidence")));
    if state.evidence.is_empty() {
        return list.child(
            role::caption(t, cx.text("policy.controls.nothing_linked"))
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
            .child(ui::tag(cx, cx.text(link_kind_key(&e.link)), Tone::Neutral))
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
                    cx.text(if matches!(e.link, EvidenceLink::Scan { .. }) {
                        "policy.controls.scan_ended"
                    } else {
                        "policy.controls.missing"
                    }),
                    Tone::Warning,
                )
                .key(format!("policy-grc-ev-{i}-dangling")),
            );
        }
        r = r
            .child(
                ui::button(
                    cx,
                    &format!("policy-grc-ev-open-{i}"),
                    cx.text("ui.open"),
                    Kind::Quiet,
                )
                .disabled(dangling)
                .on_press(move |s: &mut App, act: &mut Act| evidence::open_link(s, act, &open_link))
                .build(cx),
            )
            .child(
                ui::icon_button(
                    cx,
                    &format!("policy-grc-ev-unlink-{i}"),
                    cx.text("policy.controls.unlink"),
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
        cx.text("policy.controls.catalogue_file"),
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
    let panel_title = cx.text("policy.import_catalogue").to_string();
    let mut dialog = ui::dialog(
        "policy-grc-import-dialog",
        cx.text("policy.controls.import_title"),
    )
    .width(480.0)
    .field(role::body(t, cx.text("policy.controls.import_body")).w_full())
    .field(
        weft::row().child(
            ui::button(
                cx,
                "policy-grc-import-pick",
                cx.text("policy.controls.choose_file"),
                Kind::Quiet,
            )
            .on_press(move |_: &mut App, act: &mut Act| {
                act.open_panel(
                    super::FILE_TAG,
                    weft::OpenOptions::new().title(panel_title.clone()),
                );
            })
            .build(cx),
        ),
    )
    .field(form::field(
        cx,
        "policy-grc-import-path-field",
        cx.text("policy.controls.type_path"),
        path,
    ))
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
            cx.text(if draft.busy {
                "policy.controls.importing"
            } else {
                "ui.import"
            }),
            |s: &mut App, _| model::import(s),
        )
        .on_dismiss(|s: &mut App, _| s.policy_grc.import = None)
        .build(cx)
}
