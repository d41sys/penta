//! Gaps: the applicable controls that fall short, and how (not assessed, not implemented,
//! partial, no evidence that still exists, review overdue).

use std::rc::Rc;

use domain::grc::posture::{Counts, GapKind, ImplStatus};
use weft::kit::Tone;
use weft::{Act, Builtin, Cx, El, col, el};

use super::controls::status_tone;
use super::model::{self, Tab};
use crate::App;
use ui::listing::{self, Grid};
use ui::tool::tone_ink;
use ui::{self, Kind, form, grid, text as role};

const GRID_KEY: &str = "policy-grc-gaps-grid";

const COLS: [grid::Col<'static>; 4] = [
    grid::Col::text("ID", 100.0),
    grid::Col::fill("Title", 160.0),
    grid::Col::text("Gap", 220.0).drops(1),
    grid::Col::text("Status", 124.0).drops(2),
];

fn counts_words(c: &Counts) -> String {
    let parts: Vec<String> = ImplStatus::ALL
        .iter()
        .map(|s| format!("{} {}", c.of_status(*s), s.label().to_lowercase()))
        .collect();
    format!("{} controls: {}", c.total, parts.join(", "))
}

/// The header's tools: the gap filter, the search, the count and Open in Controls.
pub(super) fn header_tools(
    app: &App,
    cx: &Cx,
    tools: ui::HeaderTools<App>,
) -> ui::HeaderTools<App> {
    let st = &app.policy_grc;
    let Some(listing) = st.gaps_listing() else {
        return tools;
    };
    // Open in Controls acts on the chosen row, so it must be listed.
    let listed = st
        .open
        .as_ref()
        .zip(st.selected.as_ref())
        .is_some_and(|(open, id)| {
            listing
                .rows
                .iter()
                .any(|g| open.cat.controls[g.index].id == *id)
        });
    tools
        .count(ui::count_label(listing.len(), "gap", "gaps"))
        .search(
            "policy-grc-gap-search",
            "Search gaps",
            &st.gap_query,
            |s: &mut App, v| s.policy_grc.gap_query = v,
        )
        .filter(
            "policy-grc-gap-filter",
            usize::from(st.gap_family.is_some()) + usize::from(st.gap_kind.is_some()),
            set_filters_open,
            st.filters_open.then(|| filter_panel(app, cx)),
        )
        .tool(
            "policy-grc-gap-open",
            "Open in Controls",
            Builtin::ChevronRight,
            !listed,
            |s: &mut App, _| model::select_tab(s, Tab::Controls),
        )
}

fn set_filters_open(app: &mut App, on: bool) {
    let st = &mut app.policy_grc;
    st.filters_open = on;
    st.gap_family_open = false;
    st.gap_kind_open = false;
}

fn filter_panel(app: &App, cx: &Cx) -> El<App> {
    let st = &app.policy_grc;
    let mut family_labels = vec!["All families"];
    if let Some(open) = &st.open {
        family_labels.extend(open.cat.families.iter().map(String::as_str));
    }
    let family = ui::select("policy-grc-gap-family", "Family")
        .options(family_labels.iter().copied())
        .selected(Some(st.gap_family.map_or(0, |f| f + 1)))
        .open(st.gap_family_open)
        .on_open(|s: &mut App, o| s.policy_grc.gap_family_open = o)
        .on_choose(|s: &mut App, i| s.policy_grc.gap_family = i.checked_sub(1))
        .build(cx);
    let mut kind_labels = vec!["All gaps"];
    kind_labels.extend(GapKind::ALL.map(GapKind::label));
    let kind = ui::select("policy-grc-gap-kind", "Gap")
        .options(kind_labels.iter().copied())
        .selected(Some(
            st.gap_kind
                .and_then(|k| GapKind::ALL.iter().position(|x| *x == k))
                .map_or(0, |p| p + 1),
        ))
        .open(st.gap_kind_open)
        .on_open(|s: &mut App, o| s.policy_grc.gap_kind_open = o)
        .on_choose(|s: &mut App, i| {
            s.policy_grc.gap_kind = i.checked_sub(1).and_then(|p| GapKind::ALL.get(p).copied());
        })
        .build(cx);
    ui::popover_panel(
        "policy-grc-gap-filter-panel",
        "policy-grc-gap-filter",
        "Filter",
    )
    .width(320.0)
    .child(form::field(
        cx,
        "policy-grc-gap-family-field",
        "Family",
        family.w_full(),
    ))
    .child(form::field(
        cx,
        "policy-grc-gap-kind-field",
        "Gap",
        kind.w_full(),
    ))
    .on_reset(
        st.gap_family.is_some() || st.gap_kind.is_some(),
        |s: &mut App, _| {
            s.policy_grc.gap_family = None;
            s.policy_grc.gap_kind = None;
        },
    )
    .on_close(|s: &mut App, _| set_filters_open(s, false))
    .build(cx)
}

pub(super) fn view(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let st = &app.policy_grc;
    let (Some(open), Some(listing)) = (st.open.as_ref(), st.gaps_listing()) else {
        return ui::empty_state(
            cx,
            "policy-grc-gaps-none",
            "No framework chosen",
            Some(
                "Choose a framework in Controls and record what is in place. What falls short lists here.",
            ),
            Some(
                ui::button(
                    cx,
                    "policy-grc-gaps-to-controls",
                    "Go to Controls",
                    Kind::Quiet,
                )
                .on_press(|s: &mut App, _| model::select_tab(s, Tab::Controls))
                .build(cx),
            ),
        );
    };
    let counts = counts_words(&Counts::of(&open.cat, &open.posture));
    let summary = ui::strip(cx, "policy-grc-gaps-summary").child(
        role::label(t, counts.clone())
            .color(t.colors.text_muted)
            .max_lines(1)
            .tooltip(counts),
    );

    let head: listing::HeadFn<App> = Rc::new(move |_: &App, cx: &Cx| {
        grid::Table::new(&grid::Ink::of(cx.theme()), &COLS)
            .fit(width)
            .head()
    });
    let body = if listing.is_empty() {
        let (title, words) = if st.gap_family.is_some()
            || st.gap_kind.is_some()
            || !st.gap_query.is_empty()
        {
            (
                "No gaps match",
                "Clear the search, or set the family and gap back to all.",
            )
        } else {
            (
                "No gaps",
                "Every applicable control is implemented, with evidence that still exists and a review not overdue.",
            )
        };
        col()
            .w_full()
            .h_full()
            .child(head(app, cx))
            .child(ui::empty_state(
                cx,
                "policy-grc-gaps-empty",
                title,
                Some(words),
                None,
            ))
    } else {
        let row: listing::RowFn<App> = {
            let listing = Rc::clone(&listing);
            Rc::new(move |app: &App, cx: &Cx, r: usize| {
                let t = cx.theme();
                let ink = grid::Ink::of(t);
                let (Some(open), Some(gap)) = (app.policy_grc.open.as_ref(), listing.rows.get(r))
                else {
                    return el();
                };
                let at = gap.index;
                let Some(c) = open.cat.controls.get(at) else {
                    return el();
                };
                let status = open.posture.status_of(&c.id);
                let kinds = gap
                    .kinds
                    .iter()
                    .map(|g| g.label())
                    .collect::<Vec<_>>()
                    .join(", ");
                let chosen = app.policy_grc.selected.as_deref() == Some(c.id.as_str());
                let cells = vec![
                    Some(grid::mono(&ink, c.id.as_str(), ink.body)),
                    Some(grid::words(&ink, c.title.as_str(), ink.body)),
                    Some(grid::words(&ink, kinds, tone_ink(t, Tone::Warning))),
                    Some(grid::words(
                        &ink,
                        status.label(),
                        tone_ink(t, status_tone(status)),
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
                row_key: "policy-grc-gap-",
                label: "Gaps",
                listing: Rc::clone(&listing),
                columns: COLS.len(),
                head,
                row,
                chosen: st.selected.clone(),
                choose: model::select_control,
                space: None,
            },
        )
    };
    col().w_full().h_full().child(summary).child(
        ui::part("policy-grc-gaps-list")
            .body([body])
            .build(t)
            .w_full()
            .grow(1.0)
            .h(0.0),
    )
}
