//! The left part of the Review section: the file tree with the number of findings in each file
//! and folder, or the flat list of findings. Both are virtual lists over rows the state built
//! once for what they list; a frame that only moves the pointer builds neither.

use std::sync::Arc;

use weft::{Act, Align, Cursor, Justify, Role, ScrollState, col, el, list, row};

use super::state::{Counts, LeftList, StateFilter, Status, TreeRow};
use super::viewer::{level_key, level_tone};
use super::*;

const TREE_KEY: &str = "code-review-tree";
const FINDINGS_KEY: &str = "code-review-finding-list";
const INDENT: f32 = 14.0;

fn tree_cols<'a>(cx: &'a Cx) -> [grid::Col<'a>; 2] {
    [
        grid::Col::fill(cx.text("ui.name"), 120.0),
        grid::Col::num(cx.text("code.col.findings"), 76.0),
    ]
}

fn finding_cols<'a>(cx: &'a Cx) -> [grid::Col<'a>; 3] {
    [
        grid::Col::text(cx.text("code.col.severity"), 104.0),
        grid::Col::fill(cx.text("code.col.location"), 120.0),
        grid::Col::text(cx.text("code.col.rule"), 130.0),
    ]
}

/// The part: its strip (the choice of list), the filters, and the list.
pub(super) fn view(app: &App, cx: &Cx) -> El<App> {
    let r = &app.code_review.review;
    let which = ui::segmented(
        "code-review-left-view",
        cx.text("code.list.label"),
        [cx.text("code.list.files"), cx.text("code.col.findings")],
    )
    .selected(Some(match r.left {
        LeftList::Files => 0,
        LeftList::Findings => 1,
    }))
    .on_select(|s: &mut App, _, i| {
        s.code_review.review.left = if i == 1 {
            LeftList::Findings
        } else {
            LeftList::Files
        };
    })
    .build(cx);
    let count = match r.left {
        LeftList::Files => cx.plural(
            "code.count.entries",
            r.tree.len() as f64,
            &[("count", &r.tree.len())],
        ),
        LeftList::Findings => cx.plural(
            "code.count.findings",
            r.list.len() as f64,
            &[("count", &r.list.len())],
        ),
    };
    let body = col()
        .key("code-review-left-body")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(super::page::source_form(app, cx))
        .child(filters(app, cx))
        .child(list_body(app, cx));
    ui::region(cx, "code-review-files-pane", &count, vec![which], body)
}

fn filters(app: &App, cx: &Cx) -> El<App> {
    let tk = Tokens::of(cx.theme());
    let r = &app.code_review.review;
    let filter = ui::field(
        cx,
        "code-review-file-filter",
        cx.text("code.filter.field"),
        r.filter.clone(),
    )
    .placeholder(cx.text("ui.filter"))
    .leading_icon(Builtin::Search)
    .on_change(|s: &mut App, _, v| {
        s.code_review.review.filter = v;
        scan::refilter(s);
    })
    .build(cx)
    .grow(1.0)
    .min_w(80.0);
    let state = ui::select("code-review-state-filter", cx.text("code.filter.show"))
        .options(StateFilter::ALL.map(|filter| cx.text(filter.key())))
        .selected(StateFilter::ALL.iter().position(|f| *f == r.state_filter))
        .open(r.state_open)
        .on_open(|s: &mut App, open| s.code_review.review.state_open = open)
        .on_choose(|s, i| {
            if let Some(f) = StateFilter::ALL.get(i) {
                s.code_review.review.state_filter = *f;
                scan::refilter(s);
            }
        })
        .build(cx);
    row()
        .key("code-review-filters")
        .w_full()
        .shrink(0.0)
        .gap(tk.gap)
        .pad_xy(tk.inset, tk.gap)
        .align(Align::Center)
        .child(filter)
        .child(state)
}

/// What the list shows: a state in place of it, or the list.
fn list_body(app: &App, cx: &Cx) -> El<App> {
    let r = &app.code_review.review;
    if let Some(job) = r.job {
        return ui::loading_state(cx, "code-review-list-loading", cx.text(job.key()));
    }
    if let Some(err) = &r.error {
        return ui::error_state(cx, "code-review-list-error", err, |s: &mut App, _| {
            scan::load_action(s)
        });
    }
    match r.left {
        LeftList::Files => {
            if r.tree.is_empty() {
                return if r.paths.is_empty() {
                    ui::empty_state(
                        cx,
                        "code-review-tree-empty",
                        cx.text("code.tree.no_files"),
                        Some(cx.text("code.tree.no_files_body")),
                        None,
                    )
                } else {
                    ui::empty_state(
                        cx,
                        "code-review-tree-nomatch",
                        cx.text("code.tree.no_match"),
                        Some(cx.text("code.tree.no_match_body")),
                        None,
                    )
                };
            }
            tree_list(app, cx)
        }
        LeftList::Findings => {
            if r.list.is_empty() {
                return findings_empty(app, cx);
            }
            findings_list(app, cx)
        }
    }
}

fn findings_empty(app: &App, cx: &Cx) -> El<App> {
    let r = &app.code_review.review;
    let (title, words) = if r.items.is_empty() {
        if r.summary.is_some() {
            ("code.list.clean", "code.list.clean_body")
        } else {
            ("code.list.not_scanned", "code.list.not_scanned_body")
        }
    } else {
        ("code.list.none_shown", "code.list.none_shown_body")
    };
    ui::empty_state(
        cx,
        "code-review-findings-empty",
        cx.text(title),
        Some(cx.text(words)),
        None,
    )
}

fn tree_list(app: &App, cx: &Cx) -> El<App> {
    let r = &app.code_review.review;
    let n = r.tree.len();
    virtual_list(
        cx,
        TREE_KEY,
        cx.text("code.list.files"),
        n,
        |cx| grid::Table::new(&grid::Ink::of(cx.theme()), &tree_cols(cx)).head(),
        |i| format!("code-review-tree-{i}"),
        move |app: &App, cx: &Cx, i: usize| {
            let Some(tr) = app.code_review.review.tree.get(i) else {
                return el();
            };
            tree_row(app, cx, i, tr)
        },
    )
}

fn tree_row(app: &App, cx: &Cx, i: usize, tr: &TreeRow) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let v = &app.code_review.review.viewer;
    let selected = !tr.dir && v.file.as_deref() == Some(tr.path.as_str());
    let chevron: El<App> = if tr.dir {
        weft::icon(if tr.open {
            Builtin::ChevronDown
        } else {
            Builtin::ChevronRight
        })
        .size(12.0)
        .color(t.colors.text_muted)
        .el()
    } else {
        el().w(12.0).h(12.0)
    };
    let name = row()
        .margin_start(-4.0)
        .gap(space::XS)
        .align(Align::Center)
        .child(el().w(f32::from(tr.depth) * INDENT).shrink(0.0))
        .child(chevron.shrink(0.0))
        // A folder and a file are told apart by a glyph as well as by the weight of the name.
        .child(
            weft::icon(if tr.dir {
                Builtin::Folder
            } else {
                Builtin::File
            })
            .size(14.0)
            .color(t.colors.text_muted)
            .el()
            .shrink(0.0),
        )
        .child(
            grid::mono(
                &ink,
                ident(&tr.name),
                if tr.dir { ink.strong } else { ink.body },
            )
            .min_w(0.0)
            .shrink(1.0)
            .max_lines(1),
        );
    let counts = counts_cell(cx, &ink, tr.counts);
    let path = tr.path.clone();
    let dir = tr.dir;
    let tip = if tr.dir {
        cx.format("code.tree.folder", &[("path", &ident(&tr.path))])
    } else {
        ident(&tr.path)
    };
    grid::Table::new(&ink, &tree_cols(cx))
        .row(selected, vec![Some(name), counts])
        .key(format!("code-review-tree-{i}"))
        .role(Role::Row)
        .label(tip.clone())
        .tooltip(tip)
        .cursor(Cursor::Pointer)
        .on_press_with(move |s: &mut App, act: &mut Act| {
            if dir {
                scan::toggle_fold(s, &path);
            } else {
                scan::open_file(s, act, path.clone(), None);
            }
        })
}

/// The number of findings, coloured by the worst of them.
fn counts_cell(cx: &Cx, ink: &grid::Ink, c: Counts) -> Option<El<App>> {
    let t = cx.theme();
    let worst = c.worst()?;
    let tone = level_tone(worst);
    let label = cx.format(
        "code.tree.counts",
        &[
            ("errors", &c.error),
            ("warnings", &c.warning),
            ("notes", &c.note),
        ],
    );
    Some(
        row().w_full().justify(Justify::End).child(
            ui::text::data(t, c.total().to_string())
                .color(ui::tool::tone_ink(t, tone).with_alpha(1.0))
                .weight(ink.semibold)
                .tooltip(label.clone())
                .label(label),
        ),
    )
}

fn findings_list(app: &App, cx: &Cx) -> El<App> {
    let r = &app.code_review.review;
    let ids = Arc::clone(&r.list);
    let n = ids.len();
    virtual_list(
        cx,
        FINDINGS_KEY,
        cx.text("code.col.findings"),
        n,
        |cx| grid::Table::new(&grid::Ink::of(cx.theme()), &finding_cols(cx)).head(),
        {
            let ids = Arc::clone(&ids);
            move |i| format!("code-review-find-{}", ids.get(i).copied().unwrap_or(i))
        },
        move |app: &App, cx: &Cx, i: usize| {
            let r = &app.code_review.review;
            let Some(item) = r.list.get(i).and_then(|&idx| r.items.get(idx)) else {
                return el();
            };
            let ink = grid::Ink::of(cx.theme());
            let f = &item.f;
            let status = r.status_of(item);
            let chosen = r.selected.as_deref() == Some(f.fingerprint.as_str());
            let fp = f.fingerprint.clone();
            let idx = r.list[i];
            let rule = ident(f.rule_id.strip_prefix("penta.").unwrap_or(&f.rule_id));
            let tone = if matches!(status, Status::Dismissed | Status::Fixed) {
                Tone::Neutral
            } else {
                level_tone(f.level)
            };
            let word = cx.text(match status {
                Status::Dismissed => "code.status.dismissed",
                Status::Fixed => "code.status.fixed",
                _ => level_key(f.level),
            });
            grid::Table::new(&ink, &finding_cols(cx))
                .row(
                    chosen,
                    vec![
                        Some(ui::tag(cx, word, tone)),
                        Some(grid::mono(
                            &ink,
                            format!("{}:{}", ident(&f.file), f.line),
                            ink.body,
                        )),
                        Some(grid::words(&ink, rule, ink.muted)),
                    ],
                )
                .key(format!("code-review-find-{idx}"))
                .role(Role::Row)
                .cursor(Cursor::Pointer)
                .on_press_with(move |s: &mut App, act: &mut Act| {
                    scan::select_finding(s, act, fp.clone());
                })
        },
    )
}

/// A list of `count` rows under a sticky `head`, built as they come into sight.
fn virtual_list(
    cx: &Cx,
    key: &'static str,
    label: &str,
    count: usize,
    head: impl Fn(&Cx) -> El<App> + 'static,
    row_key: impl Fn(usize) -> String + 'static,
    build: impl Fn(&App, &Cx, usize) -> El<App> + 'static,
) -> El<App> {
    let t = cx.theme();
    let row_h = grid::Ink::of(t).row_h;
    let scroll_key = key.to_string();
    let grid_list = list(
        key,
        count + 1,
        move |i| match i.checked_sub(1) {
            Some(r) => row_key(r),
            None => format!("{key}:head"),
        },
        move |app: &App, cx: &Cx, i| match i.checked_sub(1) {
            Some(r) => build(app, cx, r),
            None => head(cx),
        },
    )
    .role(Role::Grid)
    .label(label.to_string())
    .a11y_grid(count + 1, 2)
    .estimate(move |_| row_h)
    .sticky_header_rows(1, |_| 0)
    .w_full()
    .h_full()
    .scroll()
    .hide_bar_x()
    .hide_bar_y()
    .focusable()
    .focus_ring(t.colors.focus_ring)
    .on_scroll_with(move |_: &mut App, a: &mut Act, st: ScrollState| {
        if !ui::track(&scroll_key, &st) {
            a.view_unchanged();
        }
    });
    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(grid_list)
        .children(ui::fades_over(cx, key, ui::Surface::Island, row_h))
}
