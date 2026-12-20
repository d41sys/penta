//! Gaps: the applicable controls that fall short, and how (not assessed, not implemented,
//! partial, no evidence that still exists, review overdue).

use std::rc::Rc;

use domain::grc::posture::{Counts, GapKind, ImplStatus};
use weft::kit::{MenuOption, Tone};
use weft::{Act, Cx, El, col, el};

use super::controls::status_tone;
use super::model::{self, Tab};
use crate::App;
use ui::listing::{self, Grid};
use ui::tool::{select_w, tone_ink};
use ui::{self, Item, Kind, Tokens, grid, space, text as role, text_w};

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

pub(super) fn view(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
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
    let mut family_labels = vec!["All families"];
    family_labels.extend(open.cat.families.iter().map(String::as_str));
    let family = ui::select("policy-grc-gap-family", "Family")
        .options(family_labels.iter().copied())
        .selected(Some(st.gap_family.map_or(0, |f| f + 1)))
        .open(st.gap_family_open)
        .on_open(|s: &mut App, o| s.policy_grc.gap_family_open = o)
        .on_choose(|s: &mut App, i| s.policy_grc.gap_family = i.checked_sub(1))
        .max_w(240.0)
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
        .max_w(200.0)
        .build(cx);
    let search = ui::field(
        cx,
        "policy-grc-gap-search",
        "Search gaps",
        st.gap_query.clone(),
    )
    .placeholder("Search id or title…")
    .on_change(|s: &mut App, _, v| s.policy_grc.gap_query = v)
    .build(cx);
    let count = ui::count_label(listing.len(), "gap", "gaps");
    let count_w = text_w(tk.text.label.size, &count) + space::XS;
    let go = ui::button(cx, "policy-grc-gap-open", "Open in Controls", Kind::Quiet)
        .disabled(st.selected.is_none())
        .on_press(|s: &mut App, _| model::select_tab(s, Tab::Controls))
        .build(cx);
    let go_w = text_w(tk.text.label.size, "Open in Controls") + 2.0 * space::MD + space::XS;
    let family = Item::new(family, select_w(t, &family_labels, 240.0));
    let kind = Item::new(kind, select_w(t, &kind_labels, 200.0));
    let count = Item::new(
        role::label(t, count.clone())
            .key("policy-grc-gap-count")
            .tabular_nums(),
        count_w,
    )
    .fold_info(1, count);
    let go = Item::new(go, go_w).fold(
        2,
        MenuOption::new("Open in Controls")
            .disabled(st.selected.is_none())
            .on_press(|s: &mut App, _| model::select_tab(s, Tab::Controls)),
    );
    let bar = if super::two_rows(width) {
        let filters = ui::toolbar("policy-grc-gaps-filter-bar", width)
            .start(family)
            .start(kind)
            .end(count)
            .build(app, cx);
        let find = ui::toolbar("policy-grc-gaps-bar", width)
            .start(Item::fill(search, 120.0))
            .end(go)
            .build(app, cx);
        col().w_full().child(filters).child(find)
    } else {
        ui::toolbar("policy-grc-gaps-bar", width)
            .start(family)
            .start(kind)
            .start(Item::fill(search, 160.0))
            .end(count)
            .end(go)
            .build(app, cx)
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
    col().w_full().h_full().child(bar).child(summary).child(
        ui::part("policy-grc-gaps-list")
            .body([body])
            .build(t)
            .w_full()
            .grow(1.0)
            .h(0.0),
    )
}
