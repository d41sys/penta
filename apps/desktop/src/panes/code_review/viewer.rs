//! The code viewer: the open file's lines coloured, a gutter that marks where findings start
//! and where the chosen finding's trace passes, and each finding shown under its line. Only the
//! rows in sight are built, and a row is built again only when what it shows changes.

use std::ops::Range;
use std::sync::Arc;

use domain::review::{Level, StepRole};
use weft::{Align, Color, Cursor, Justify, Role, col, el, list, memo, rich, row, span, text};

use super::state::{Doc, Load, Mark, Status, VRow};
use super::*;
use ui::theme::{self, Syntax};

/// The viewer's list and its scroller.
pub(super) const LIST_KEY: &str = "code-review-viewer-list";
const SCROLL_KEY: &str = "code-review-viewer-scroll";
/// The width of the line numbers and of the mark beside them.
const NUM_W: f32 = 52.0;
const MARK_W: f32 = 22.0;

const SYNTAX: [Syntax; 10] = [
    Syntax::Key,
    Syntax::Val,
    Syntax::Str,
    Syntax::Num,
    Syntax::Kw,
    Syntax::Cmd,
    Syntax::Flag,
    Syntax::Url,
    Syntax::Punct,
    Syntax::Comment,
];

/// The colours a row needs, copied out of the theme so a memo can own them.
#[derive(Clone, Copy)]
struct Ink {
    syn: [Color; 10],
    body: Color,
    muted: Color,
    strong: Color,
    danger: Color,
    warning: Color,
    accent: Color,
    selection: Color,
    size: f32,
    line_h: f32,
    lead: f32,
    inset: f32,
    row_h: f32,
    dark: bool,
}

impl Ink {
    fn of(t: &weft::Theme) -> Ink {
        let tk = Tokens::of(t);
        Ink {
            syn: SYNTAX.map(|k| theme::syntax_color(t, k)),
            body: t.colors.text_body,
            muted: t.colors.text_muted,
            strong: t.colors.text_strong,
            danger: t.colors.danger,
            warning: t.colors.warning,
            accent: t.colors.accent,
            selection: ui::color::selection(t),
            size: tk.text.label.size,
            line_h: tk.text.label.line,
            lead: ui::space::XXS,
            inset: tk.inset,
            row_h: tk.row_h,
            dark: t.scheme == weft::Scheme::Dark,
        }
    }

    fn of_syntax(&self, s: Syntax) -> Color {
        self.syn[SYNTAX.iter().position(|&k| k == s).unwrap_or(1)]
    }

    fn level(&self, l: Level) -> Color {
        match l {
            Level::Error => self.danger,
            Level::Warning => self.warning,
            Level::Note => self.accent,
        }
    }

    fn mono(&self, e: El<App>) -> El<App> {
        e.family(weft::Family::Mono)
            .font_size(self.size)
            .line_height(self.line_h)
            .max_lines(1)
    }
}

/// The key of line `n` (1-based): the key the find bar scrolls to.
pub(super) fn line_key(n: u32) -> String {
    format!("code-review-file-editor:line:{}", n.saturating_sub(1))
}

/// The viewer as a part of the Review section.
pub(super) fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let r = &app.code_review.review;
    let v = &r.viewer;
    let title = v
        .file
        .as_deref()
        .map_or_else(|| cx.text("code.viewer.title").to_string(), ident);
    let mut actions = Vec::new();
    if let Some(file) = &v.file {
        let excluded = r.is_excluded(file);
        let sensitive = domain::review::is_sensitive_path(file);
        let f = file.clone();
        let label = cx.text(if excluded {
            "code.viewer.allow"
        } else {
            "code.viewer.keep"
        });
        let record = app
            .code_review
            .file_records
            .iter()
            .find(|f| &f.file_path == file)
            .map(|f| f.status)
            .unwrap_or(CodeReviewStatus::Unreviewed);
        let next = next_review_status(record);
        let for_file = file.clone();
        actions.push(
            ui::button(
                cx,
                "code-review-coverage",
                cx.text(status_key(record)),
                Kind::Quiet,
            )
            .on_press(move |s: &mut App, _| cycle_file_coverage_status(s, for_file.clone(), next))
            .build(cx)
            .tooltip(cx.format(
                "code.viewer.coverage",
                &[
                    ("now", &cx.text(status_key(record))),
                    ("next", &cx.text(status_key(next))),
                ],
            )),
        );
        actions.push(
            ui::icon_button(cx, "code-review-exclude", label, Builtin::EyeOff)
                .selected(excluded)
                .disabled(sensitive)
                .on_press(move |s: &mut App, _| scan::toggle_excluded(s, &f))
                .build(cx)
                .tooltip(if sensitive {
                    cx.text("code.viewer.sensitive")
                } else {
                    label
                }),
        );
        let can_ask = v.selection.is_some() && v.load == Load::Ready;
        actions.push(
            ui::icon_button(
                cx,
                "code-review-agent-open",
                cx.text(if can_ask {
                    "code.viewer.ask"
                } else {
                    "code.viewer.ask_first"
                }),
                Builtin::Bot,
            )
            .disabled(!can_ask)
            .on_press(|s: &mut App, _| agent::open(s))
            .build(cx),
        );
        if let Some((a, b)) = v.selection {
            actions.push(
                ui::icon_button(
                    cx,
                    "code-review-selection-clear",
                    cx.text("code.viewer.clear_selection"),
                    Builtin::Close,
                )
                .on_press(|s: &mut App, _| {
                    s.code_review.review.viewer.selection = None;
                    s.code_review.review.rebuild_rows();
                })
                .build(cx),
            );
            actions.insert(
                0,
                ui::text::caption(
                    t,
                    if a == b {
                        cx.format("code.viewer.line_selected", &[("line", &a)])
                    } else {
                        cx.format("code.viewer.lines_selected", &[("from", &a), ("to", &b)])
                    },
                ),
            );
        }
    }
    let body = body(app, cx);
    ui::region(cx, "code-review-viewer-pane", &title, actions, body)
}

/// The open file's lines, or the state that stands in for them.
pub(super) fn body(app: &App, cx: &Cx) -> El<App> {
    let v = &app.code_review.review.viewer;
    match (&v.file, &v.load) {
        (None, _) => ui::empty_state(
            cx,
            "code-review-viewer-empty",
            cx.text("code.viewer.none"),
            Some(cx.text("code.viewer.none_body")),
            None,
        ),
        (Some(_), Load::Loading) => ui::loading_state(
            cx,
            "code-review-file-loading",
            cx.text("code.viewer.reading"),
        ),
        (Some(file), Load::Failed(e)) => {
            let file = file.clone();
            ui::error_state(cx, "code-review-file-err", e, move |s: &mut App, act| {
                let r = &mut s.code_review.review;
                r.viewer.load = Load::Idle;
                r.viewer.file = None;
                scan::open_file(s, act, file.clone(), None);
            })
        }
        (Some(_), _) => match &v.doc {
            Some(doc) => lines(app, cx, Arc::clone(doc)),
            None => ui::loading_state(
                cx,
                "code-review-file-loading",
                cx.text("code.viewer.reading"),
            ),
        },
    }
}

/// The scrolling list of the file's rows.
fn lines(app: &App, cx: &Cx, doc: Arc<Doc>) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let r = &app.code_review.review;
    let v = &r.viewer;
    let ink = Ink::of(t);
    let count = v.rows.len();
    let marks = crate::shell::find::marks(app, Pane::CodeReview, 0).map(std::rc::Rc::new);
    let line_starts: std::rc::Rc<[Range<usize>]> = doc.lines.clone().into();
    let theme = t.clone();
    let widest = doc
        .lines
        .iter()
        .map(|l| l.len())
        .max()
        .unwrap_or(0)
        .min(400);
    let content_w = NUM_W + MARK_W + 2.0 * ink.inset + widest as f32 * ink.size * 0.62;
    let cut = doc.cut.then(|| {
        ui::text::caption(
            t,
            cx.format("code.viewer.cut", &[("max", &scan::MAX_VIEW_LINES)]),
        )
    });
    let body = col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll(cx, SCROLL_KEY, ui::Surface::Island)
        .pad_xy(0.0, tk.gap)
        .child(
            list(
                LIST_KEY,
                count,
                {
                    let rows = Arc::clone(&v.rows);
                    move |i| match rows.get(i) {
                        Some(VRow::Line(n)) => line_key(*n),
                        Some(VRow::Finding(idx)) => format!("code-review-vfinding-{idx}"),
                        None => format!("code-review-vrow-{i}"),
                    }
                },
                move |app: &App, cx: &Cx, i| {
                    // A memoized row keeps its words: a change of language rebuilds it.
                    let spoken = u64::from(cx.language() == "vi") << 16;
                    let r = &app.code_review.review;
                    let v = &r.viewer;
                    let Some(row_kind) = v.rows.get(i).copied() else {
                        return el();
                    };
                    match row_kind {
                        VRow::Line(n) => {
                            let on = marks
                                .as_ref()
                                .and_then(|m| {
                                    line_starts
                                        .get(n as usize - 1)
                                        .map(|range| m.within(range.clone()))
                                })
                                .unwrap_or_default();
                            let mark = v.marks.get(&n).copied().unwrap_or_default();
                            let picked = v.selection.is_some_and(|(a, b)| a <= n && n <= b);
                            let version = v.rev
                                ^ ui::marks_version(&on).rotate_left(7)
                                ^ u64::from(picked) << 1
                                ^ spoken;
                            let (doc, theme) = (Arc::clone(&doc), theme.clone());
                            memo(
                                format!("code-review-vmemo-{i}"),
                                version ^ u64::from(ink.dark) << 2,
                                move || line_row(&theme, ink, &doc, n, mark, picked, &on),
                            )
                        }
                        VRow::Finding(idx) => finding_row(app, ink, &theme, idx, v.rev ^ spoken),
                    }
                },
            )
            .min_w(content_w),
        );
    match cut {
        Some(note) => col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(row().w_full().pad_xy(tk.inset, tk.gap).child(note))
            .child(body),
        None => body,
    }
}

/// Line `n` of `doc`: its number, its mark and its coloured words.
fn line_row(
    t: &weft::Theme,
    ink: Ink,
    doc: &Doc,
    n: u32,
    mark: Mark,
    picked: bool,
    find: &[(Range<usize>, bool)],
) -> El<App> {
    let line = doc.line(n);
    let spans = paint(t, ink, doc, n, line, mark, find);
    let words = if spans.is_empty() {
        ink.mono(text(" ")).color(ink.body)
    } else {
        ink.mono(rich(spans)).key(format!("code-review-vtext-{n}"))
    };
    let num = row().w(NUM_W).shrink(0.0).justify(Justify::End).child(
        ink.mono(text(n.to_string()))
            .color(if picked { ink.strong } else { ink.muted }),
    );
    let num = row()
        .key(format!("code-review-vnum-{n}"))
        .role(Role::Cell)
        .label(crate::i18n::format(
            "code.viewer.select_line",
            &[("line", &n)],
        ))
        .w(NUM_W + 8.0)
        .shrink(0.0)
        .h(ink.line_h + 2.0 * ink.lead)
        .align(Align::Center)
        .cursor(Cursor::Pointer)
        .on_press(move |s: &mut App| pick_line(s, n))
        .child(num);
    let num = num.pad_end(8.0);
    let mut base = row()
        .h(ink.line_h + 2.0 * ink.lead)
        .align(Align::Center)
        .pad_xy(ink.inset, 0.0)
        .child(num)
        .child(mark_cell(ink, mark))
        .child(words);
    // The chosen finding's trace passes through the line, or the reviewer selected it.
    if picked {
        base = base.fill(ink.selection);
    } else if let Some((_, _, current)) = mark.step {
        base = base.fill(ink.accent.with_alpha(if current { 0.20 } else { 0.08 }));
    }
    base
}

/// The gutter beside a number: a dot for a finding that starts here, a role letter for a
/// trace step.
fn mark_cell(ink: Ink, mark: Mark) -> El<App> {
    let cell = row()
        .w(MARK_W)
        .shrink(0.0)
        .align(Align::Center)
        .justify(Justify::Center);
    if let Some((n, role, current)) = mark.step {
        let letter = match role {
            StepRole::Source => "S",
            StepRole::Step => "·",
            StepRole::Sink => "K",
        };
        let label = crate::i18n::format("code.viewer.trace_step", &[("n", &(n + 1))]);
        return cell.child(
            ink.mono(text(letter))
                .color(if current { ink.strong } else { ink.accent })
                .weight(700)
                .label(label),
        );
    }
    match mark.level {
        Some(l) => cell.child(
            el().w(8.0)
                .h(8.0)
                .radius(4.0)
                .fill(ink.level(l))
                .shrink(0.0),
        ),
        None => cell,
    }
}

/// The spans of a line: syntax colours, find's matches over them, the chosen finding's part
/// of the line tinted.
fn paint(
    t: &weft::Theme,
    ink: Ink,
    doc: &Doc,
    n: u32,
    line: &str,
    mark: Mark,
    find: &[(Range<usize>, bool)],
) -> Vec<weft::Span> {
    let runs = n
        .checked_sub(1)
        .and_then(|i| doc.runs.get(i as usize))
        .map_or(&[][..], Vec::as_slice);
    // The marks over the line, as byte ranges with the tint each draws.
    let mut over: Vec<(Range<usize>, Color)> = Vec::new();
    if let Some((from, to)) = mark.span {
        let at = |col: u32| {
            line.char_indices()
                .nth(col.saturating_sub(1) as usize)
                .map_or(line.len(), |(b, _)| b)
        };
        let (a, b) = (at(from), at(to));
        if a < b {
            over.push((
                a..b,
                ink.danger.with_alpha(if ink.dark { 0.38 } else { 0.22 }),
            ));
        }
    }
    let (hit, here) = (ui::color::find_mark(t), ui::color::find_current(t));
    over.extend(
        find.iter()
            .map(|(r, cur)| (r.clone(), if *cur { here } else { hit })),
    );
    let mut out = Vec::new();
    let mut at = 0;
    for (words, syn) in runs {
        let end = at + words.len();
        let ink_c = ink.of_syntax(*syn);
        let mut cut = at;
        while cut < end {
            let inside = over
                .iter()
                .rev()
                .find(|(r, _)| r.start <= cut && cut < r.end);
            let stop = match inside {
                Some((r, _)) => r.end.min(end),
                None => over
                    .iter()
                    .map(|(r, _)| r.start)
                    .filter(|&s| s > cut)
                    .min()
                    .unwrap_or(end)
                    .min(end),
            };
            let piece = words.get(cut - at..stop - at).unwrap_or_default();
            let mut sp = span(piece).color(ink_c);
            if let Some((_, back)) = inside {
                sp = sp.background(*back);
            }
            out.push(sp);
            cut = stop;
        }
        at = end;
    }
    out
}

/// A finding under its line: severity, rule, words and where it stands.
fn finding_row(app: &App, ink: Ink, theme: &weft::Theme, idx: usize, rev: u64) -> El<App> {
    let r = &app.code_review.review;
    let Some(item) = r.items.get(idx) else {
        return el();
    };
    let f = &item.f;
    let status = r.status_of(item);
    let chosen = r.selected.as_deref() == Some(f.fingerprint.as_str());
    let fp = f.fingerprint.clone();
    let words = format!("{} · {}", ident(&f.rule_id), f.message.replace('`', ""));
    let state = match status {
        Status::Open => None,
        Status::Confirmed => Some(("code.status.confirmed", Tone::Success)),
        Status::Dismissed => Some(("code.status.dismissed", Tone::Neutral)),
        Status::Fixed => Some(("code.status.fixed", Tone::Neutral)),
    };
    let steps = (!f.trace.is_empty()).then(|| {
        crate::i18n::plural(
            "code.count.steps",
            f.trace.len() as f64,
            &[("count", &f.trace.len())],
        )
    });
    let version = rev ^ u64::from(chosen) << 5 ^ (status as u64) << 8 ^ u64::from(ink.dark) << 12;
    let theme = theme.clone();
    let (level, words_c) = (f.level, words);
    memo(format!("code-review-vfmemo-{idx}"), version, move || {
        let tk = Tokens::of(&theme);
        let mut line = row()
            .key(format!("code-review-vfinding-{idx}"))
            .role(Role::Row)
            .label(words_c.clone())
            .w_full()
            .h(ink.row_h)
            .align(Align::Center)
            .gap(tk.gap)
            .pad_xy(ink.inset, 0.0)
            .pad_start(ink.inset + NUM_W + MARK_W)
            .cursor(Cursor::Pointer)
            .fill(
                ink.level(level)
                    .with_alpha(if chosen { 0.22 } else { 0.10 }),
            )
            .on_press_with(move |s: &mut App, act| {
                scan::select_finding(s, act, fp.clone());
            })
            .child(
                el().w(3.0)
                    .h(ink.row_h - 12.0)
                    .fill(ink.level(level))
                    .shrink(0.0),
            )
            .child(
                ui::text::caption(&theme, crate::i18n::text(level_key(level)))
                    .color(ink.level(level))
                    .weight(600),
            );
        // The row is as wide as the longest line, which may be wider than the viewer: the
        // counts stand before the words, where they stay in view.
        if let Some(s) = &steps {
            line = line.child(ui::text::caption(&theme, s.clone()).shrink(0.0));
        }
        if let Some((word, tone)) = state {
            line = line.child(
                ui::text::caption(&theme, crate::i18n::text(word))
                    .color(ui::tool::tone_ink(&theme, tone))
                    .shrink(0.0),
            );
        }
        line.child(
            ui::text::label(&theme, words_c.clone())
                .color(ink.body)
                .grow(1.0)
                .min_w(0.0)
                .max_lines(1)
                .tooltip(words_c.clone()),
        )
    })
}

/// A severity as a word.
pub(super) fn level_key(l: Level) -> &'static str {
    match l {
        Level::Error => "code.level.error",
        Level::Warning => "code.level.warning",
        Level::Note => "code.level.note",
    }
}

pub(super) fn level_tone(l: Level) -> Tone {
    match l {
        Level::Error => Tone::Danger,
        Level::Warning => Tone::Warning,
        Level::Note => Tone::Accent,
    }
}

/// A press on the number of line `n`: the first press selects the line, a second on another
/// line makes a range of the two, then the next starts a new selection.
fn pick_line(app: &mut App, n: u32) {
    let r = &mut app.code_review.review;
    r.viewer.selection = match r.viewer.selection {
        Some((a, b)) if a == b && n != a => Some((a.min(n), a.max(n))),
        _ => Some((n, n)),
    };
    r.rebuild_rows();
}
