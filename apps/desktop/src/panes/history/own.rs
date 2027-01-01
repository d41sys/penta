//! Columns of the person's own: a title and a rule that takes a value out of each exchange.
//! They are plain data saved in the workspace. Their values are read off the UI thread, only
//! for the loaded rows, and stay with a row until the row or the columns change.

use std::rc::Rc;

use domain::store::{CompiledRule, Found, VALUE_BODY_LIMIT, ValueKind, ValueRule, ValueSide};
use serde::{Deserialize, Serialize};
use weft::kit::Tone;
use weft::{Align, Builtin, Cx, El, Strings, col, row};

use super::grid::GridRow;
use super::{Log, Open, actions, filter, values};
use crate::App;
use ui::{self, Kind, Tokens, space};

pub const MAX_COLUMNS: usize = 20;
const MAX_TITLE_CHARS: usize = 40;
/// A saved list larger than this is not read.
const MAX_SAVED_BYTES: usize = 64 << 10;
/// Rows whose values are read in one go.
const CHUNK: usize = 250;
/// The most characters a cell shows.
const CELL_CHARS: usize = 512;
/// The editor's width.
const EDITOR_W: f32 = 480.0;

const KINDS: [ValueKind; 5] = [
    ValueKind::Header,
    ValueKind::Cookie,
    ValueKind::Param,
    ValueKind::Json,
    ValueKind::Regex,
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnColumn {
    pub title: String,
    pub rule: ValueRule,
}

/// A rule as its fields hold it.
#[derive(Clone, Debug)]
pub struct Draft {
    pub side: ValueSide,
    pub kind: ValueKind,
    pub name: String,
}

impl Default for Draft {
    fn default() -> Self {
        Self {
            side: ValueSide::Response,
            kind: ValueKind::Header,
            name: String::new(),
        }
    }
}

impl Draft {
    pub fn rule(&self) -> ValueRule {
        ValueRule {
            side: self.side,
            kind: self.kind,
            name: self.name.trim().to_string(),
        }
    }
}

/// The column being added or changed.
pub struct Editor {
    /// Its place among the own columns; `None` for a new one.
    at: Option<usize>,
    title: String,
    draft: Draft,
    error: Option<String>,
}

pub fn key(log: Log, workspace: &str) -> String {
    format!(
        "penta.{}.own_columns.{}",
        log.setting(),
        filter::workspace_part(workspace)
    )
}

/// What a saved list holds that still reads; a workspace from elsewhere brings only data.
pub fn parse(raw: &str) -> Vec<OwnColumn> {
    if raw.len() > MAX_SAVED_BYTES {
        return Vec::new();
    }
    let Ok(serde_json::Value::Array(items)) = serde_json::from_str(raw) else {
        return Vec::new();
    };
    items
        .into_iter()
        .filter_map(|item| {
            let mut column: OwnColumn = serde_json::from_value(item).ok()?;
            column.title = column.title.trim().chars().take(MAX_TITLE_CHARS).collect();
            (!column.title.is_empty() && CompiledRule::new(column.rule.clone()).is_ok())
                .then_some(column)
        })
        .take(MAX_COLUMNS)
        .collect()
}

/// What a cell says of what its rule found, and of what it could not see.
pub fn cell_text(strings: &Strings, found: &Found) -> String {
    let mut text = String::new();
    for (at, value) in found.values.iter().enumerate() {
        if text.len() >= CELL_CHARS {
            text.push('…');
            break;
        }
        if at > 0 {
            text.push_str(", ");
        }
        let value = ui::text::sanitize_display(value.as_str());
        text.extend(value.chars().map(|c| if c.is_control() { ' ' } else { c }));
    }
    let mut note = |words: String| {
        if !text.is_empty() {
            text.push(' ');
        }
        text.push_str(&words);
    };
    for (hit, key) in [
        (found.unread, "history.own.unread"),
        (found.unreadable, "history.own.unreadable"),
        (found.held_cut, "history.own.held_cut"),
        (found.unparsed, "history.own.unparsed"),
        (found.params_cut, "history.own.params_cut"),
    ] {
        if hit {
            note(strings.get(key).to_string());
        }
    }
    if found.body_cut {
        note(strings.format("history.own.cut", &[("size", &(VALUE_BODY_LIMIT >> 20))]));
    }
    if found.more {
        note("…".to_string());
    }
    text
}

/// Reads the values of loaded rows that have none yet, [`CHUNK`] at a time.
pub fn compute(app: &mut App, log: Log) {
    let Some(host) = app.host.clone() else { return };
    let h = log.of_mut(app);
    if h.own.is_empty() || h.own_busy {
        return;
    }
    // Each row with the number of its reading: what is found belongs to that reading.
    let asked: Vec<(i64, u64)> = h
        .rows
        .iter()
        .filter(|r| r.own.is_none())
        .take(CHUNK)
        .map(|r| (r.data.record.id, r.rev))
        .collect();
    let ids: Vec<i64> = asked.iter().map(|&(id, _)| id).collect();
    if ids.is_empty() {
        return;
    }
    let rules: Vec<CompiledRule> = h
        .own
        .iter()
        .filter_map(|c| CompiledRule::new(c.rule.clone()).ok())
        .collect();
    h.own_busy = true;
    let generation = h.own_generation;
    app.spawn(host.exchange_values(ids, rules), move |app, _, result| {
        let h = log.of_mut(app);
        h.own_busy = false;
        if h.own_generation != generation {
            return compute(app, log);
        }
        match result {
            Ok(found) => {
                h.set_cells(&asked, found);
                compute(app, log);
            }
            Err(e) => app.toast(
                Tone::Danger,
                app.format("history.own.failed", &[("error", &e)]),
            ),
        }
    });
}

impl super::State {
    /// Gives each row of `asked` what was found for it. One deleted meanwhile gets none, and
    /// one read again meanwhile is asked about again.
    fn set_cells(&mut self, asked: &[(i64, u64)], found: Vec<(i64, Vec<Found>)>) {
        let mut found: std::collections::HashMap<i64, Vec<Found>> = found.into_iter().collect();
        for at in 0..self.rows.len() {
            let id = self.rows[at].data.record.id;
            if !asked.contains(&(id, self.rows[at].rev)) {
                continue;
            }
            let cells: Rc<[Found]> = found.remove(&id).unwrap_or_default().into();
            self.next_rev += 1;
            let data = self.rows[at].data.clone();
            self.rows[at] = Rc::new(GridRow {
                data,
                rev: self.next_rev,
                own: Some(cells),
            });
        }
    }

    /// The columns changed: every value is read again.
    fn forget_cells(&mut self) {
        self.own_generation += 1;
        for at in 0..self.rows.len() {
            if self.rows[at].own.is_some() {
                self.next_rev += 1;
                let data = self.rows[at].data.clone();
                self.rows[at] = Rc::new(GridRow {
                    data,
                    rev: self.next_rev,
                    own: None,
                });
            }
        }
    }

    /// The rule the rows are sorted by.
    pub(super) fn sorted_rule(&self) -> Option<ValueRule> {
        let column = self.own.get(self.sort_by?)?;
        Some(column.rule.clone())
    }

    /// Takes the saved columns.
    pub(super) fn load_own(&mut self, columns: Vec<OwnColumn>) {
        self.own = columns;
        self.forget_cells();
    }
}

/// Replaces the columns with `columns`, saves them, and keeps the sort on the column it was on.
fn replace(app: &mut App, log: Log, columns: Vec<OwnColumn>) {
    let h = log.of_mut(app);
    let sorted = h.sort_by.and_then(|i| h.own.get(i)).cloned();
    h.load_own(columns);
    let mut resort = false;
    if let Some(sorted) = sorted {
        h.sort_by = h.own.iter().position(|c| c.rule == sorted.rule);
        if h.sort_by.is_none() {
            h.sort = domain::store::TrafficSort::default();
            resort = true;
        }
    }
    let raw = serde_json::to_string(&h.own).unwrap_or_default();
    let key = key(log, &actions::workspace(app));
    actions::save_setting(app, key, raw);
    if resort {
        super::reload(app, log);
    } else {
        compute(app, log);
    }
}

fn open_editor(app: &mut App, act: &mut weft::Act, log: Log, at: Option<usize>) {
    let h = log.of_mut(app);
    h.panel = super::Panel::None;
    let column = at.and_then(|i| h.own.get(i));
    h.column_editor = Some(Editor {
        at: column.and(at),
        title: column.map(|c| c.title.clone()).unwrap_or_default(),
        draft: column.map_or_else(Draft::default, |c| Draft {
            side: c.rule.side,
            kind: c.rule.kind,
            name: c.rule.name.clone(),
        }),
        error: None,
    });
    act.focus(log.key("own-title:input"));
}

fn save(app: &mut App, log: Log) {
    let h = log.of_mut(app);
    let Some(editor) = h.column_editor.as_mut() else {
        return;
    };
    let rule = editor.draft.rule();
    if let Err(e) = CompiledRule::new(rule.clone()) {
        editor.error = Some(e);
        return;
    }
    let title: String = if editor.title.trim().is_empty() {
        rule.name.as_str()
    } else {
        editor.title.trim()
    }
    .chars()
    .take(MAX_TITLE_CHARS)
    .collect();
    let at = editor.at;
    h.column_editor = None;
    let mut columns = h.own.clone();
    let column = OwnColumn { title, rule };
    match at.filter(|&i| i < columns.len()) {
        Some(i) => columns[i] = column,
        None if columns.len() < MAX_COLUMNS => columns.push(column),
        None => return,
    }
    replace(app, log, columns);
}

fn move_column(app: &mut App, log: Log, from: usize, to: usize) {
    let mut columns = log.of(app).own.clone();
    if from < columns.len() && to < columns.len() {
        columns.swap(from, to);
        replace(app, log, columns);
    }
}

fn remove(app: &mut App, log: Log, at: usize) {
    let mut columns = log.of(app).own.clone();
    if at < columns.len() {
        columns.remove(at);
        replace(app, log, columns);
    }
}

fn kind_word(cx: &Cx, kind: ValueKind) -> String {
    cx.text(match kind {
        ValueKind::Header => "history.own.kind_header",
        ValueKind::Cookie => "history.own.kind_cookie",
        ValueKind::Param => "history.own.kind_param",
        ValueKind::Json => "history.own.kind_json",
        ValueKind::Regex => "history.own.kind_regex",
    })
    .to_string()
}

/// The side, the kind and the name of a rule, as the column editor and Values ask for them.
pub fn rule_fields(
    app: &App,
    cx: &Cx,
    log: Log,
    key: &str,
    draft: &Draft,
    change: fn(&mut super::State) -> Option<&mut Draft>,
) -> Vec<El<App>> {
    let tk = Tokens::of(cx.theme());
    let side = ui::segmented(
        &format!("{key}-side"),
        cx.text("history.own.side"),
        [
            cx.text("history.own.request"),
            cx.text("history.own.response"),
        ],
    )
    .selected(Some(usize::from(draft.side == ValueSide::Response)))
    .on_select(move |s: &mut App, _, i| {
        if let Some(d) = change(log.of_mut(s)) {
            d.side = if i == 0 {
                ValueSide::Request
            } else {
                ValueSide::Response
            };
            if d.side == ValueSide::Response && d.kind == ValueKind::Param {
                d.kind = ValueKind::Header;
            }
        }
    })
    .build(cx);
    let kind = ui::select(&format!("{key}-kind"), cx.text("history.own.kind"))
        .options(KINDS.map(|k| kind_word(cx, k)))
        .selected(KINDS.iter().position(|k| *k == draft.kind))
        .open(log.of(app).open == Some(Open::RuleKind))
        .on_open(move |s: &mut App, on| log.of_mut(s).open = on.then_some(Open::RuleKind))
        .on_choose(move |s: &mut App, i| {
            if let (Some(d), Some(kind)) = (change(log.of_mut(s)), KINDS.get(i)) {
                d.kind = *kind;
                if d.kind == ValueKind::Param {
                    d.side = ValueSide::Request;
                }
            }
        })
        .build(cx);
    let (label, example) = match draft.kind {
        ValueKind::Header => ("history.own.name_header", "Server"),
        ValueKind::Cookie => ("history.own.name_cookie", "sid"),
        ValueKind::Param => ("history.own.name_param", "user_id"),
        ValueKind::Json => ("history.own.name_json", "data.items[*].id"),
        ValueKind::Regex => ("history.own.name_regex", r#""user_id":(\d+)"#),
    };
    let label = cx.text(label);
    let name = ui::form::field(
        cx,
        &format!("{key}-name-field"),
        label,
        ui::field(cx, &format!("{key}-name"), label, draft.name.clone())
            .placeholder(example)
            .on_change(move |s: &mut App, _, v| {
                if let Some(d) = change(log.of_mut(s)) {
                    d.name = v;
                }
            })
            .build(cx)
            .w_full(),
    )
    .w_full();
    vec![
        weft::wrap_row()
            .w_full()
            .gap(tk.gap)
            .align(Align::Center)
            .child(side)
            .child(kind),
        name,
    ]
}

fn editor_draft(h: &mut super::State) -> Option<&mut Draft> {
    h.column_editor.as_mut().map(|e| &mut e.draft)
}

/// The dialog that adds or changes a column.
pub fn editor(app: &App, cx: &Cx, log: Log) -> Vec<El<App>> {
    let Some(e) = &log.of(app).column_editor else {
        return Vec::new();
    };
    let t = cx.theme();
    let title_label = cx.text("history.own.title_label");
    let title = ui::form::field(
        cx,
        &log.key("own-title-field"),
        title_label,
        ui::field(cx, &log.key("own-title"), title_label, e.title.clone())
            .placeholder(ui::text::sanitize_display(e.draft.name.as_str()))
            .on_change(move |s: &mut App, _, v| {
                if let Some(e) = log.of_mut(s).column_editor.as_mut() {
                    e.title = v;
                }
            })
            .on_submit(move |s: &mut App, _| save(s, log))
            .build(cx)
            .w_full(),
    )
    .w_full();
    let mut dialog = ui::dialog(
        log.key("own-editor"),
        cx.text(if e.at.is_some() {
            "history.own.edit"
        } else {
            "history.own.add"
        }),
    )
    .width(EDITOR_W)
    .field(title);
    for field in rule_fields(app, cx, log, &log.key("own"), &e.draft, editor_draft) {
        dialog = dialog.field(field);
    }
    // The same values in the filter. A regex of a column reads header lines, which the
    // filter's `matches` does not, so it has no such line.
    if !e.draft.name.trim().is_empty() && e.draft.kind != ValueKind::Regex {
        let words = cx.format(
            "history.own.in_filter",
            &[("field", &e.draft.rule().spec())],
        );
        dialog = dialog.field(
            ui::text::caption(t, words)
                .key(log.key("own-in-filter"))
                .max_lines(3)
                .w_full(),
        );
    }
    if let Some(error) = &e.error {
        dialog = dialog.field(
            ui::text::caption(t, error.clone())
                .key(log.key("own-error"))
                .color(t.colors.danger)
                .max_lines(6)
                .w_full(),
        );
    }
    dialog
        .focus(log.key("own-title:input"))
        .primary(cx.text("ui.save"), move |s: &mut App, _| save(s, log))
        .primary_enabled(!e.draft.name.trim().is_empty())
        .on_dismiss(move |s: &mut App, _| log.of_mut(s).column_editor = None)
        .build(cx)
}

/// The own columns in Table settings: move, change, remove and add.
pub fn manage(app: &App, cx: &Cx, log: Log) -> El<App> {
    let t = cx.theme();
    let h = log.of(app);
    let mut out = col()
        .key(log.key("own-columns"))
        .w_full()
        .gap(space::XS)
        .child(ui::text::label(t, cx.text("history.own.heading")));
    let last = h.own.len().saturating_sub(1);
    for (i, column) in h.own.iter().enumerate() {
        let title = ui::text::sanitize_display(column.title.as_str());
        let button = |what: &str, words: &str, icon: Builtin| {
            ui::icon_button(
                cx,
                &log.key(&format!("own-{what}-{i}")),
                &cx.format(words, &[("title", &title)]),
                icon,
            )
        };
        let draft = Draft {
            side: column.rule.side,
            kind: column.rule.kind,
            name: column.rule.name.clone(),
        };
        out = out.child(
            row()
                .key(log.key(&format!("own-row-{i}")))
                .w_full()
                .align(Align::Center)
                .child(
                    ui::text::body(t, title.clone())
                        .max_lines(1)
                        .tooltip(ui::text::sanitize_display(format!(
                            "{title} · {}",
                            column.rule.spec()
                        )))
                        .w(0.0)
                        .grow(1.0),
                )
                .child(
                    button("values", "history.own.values", Builtin::Search)
                        .on_press(move |s: &mut App, _| values::open_on(s, log, draft.clone()))
                        .build(cx),
                )
                .child(
                    button("up", "history.own.move_up", Builtin::ArrowUp)
                        .disabled(i == 0)
                        .on_press(move |s: &mut App, _| move_column(s, log, i, i.wrapping_sub(1)))
                        .build(cx),
                )
                .child(
                    button("down", "history.own.move_down", Builtin::ArrowDown)
                        .disabled(i == last)
                        .on_press(move |s: &mut App, _| move_column(s, log, i, i + 1))
                        .build(cx),
                )
                .child(
                    button("edit", "history.own.change", Builtin::Pencil)
                        .on_press(move |s: &mut App, a| open_editor(s, a, log, Some(i)))
                        .build(cx),
                )
                .child(
                    button("remove", "history.own.remove", Builtin::Trash)
                        .on_press(move |s: &mut App, _| remove(s, log, i))
                        .build(cx),
                ),
        );
    }
    out.child(
        row().w_full().pad_xy(0.0, space::XS).child(
            ui::button(
                cx,
                &log.key("own-add"),
                cx.text("history.own.add"),
                Kind::Quiet,
            )
            .disabled(h.own.len() >= MAX_COLUMNS)
            .on_press(move |s: &mut App, a| open_editor(s, a, log, None))
            .build(cx),
        ),
    )
}

#[cfg(test)]
pub(super) fn add(app: &mut App, log: Log, title: &str, spec: &str) {
    let Ok(rule) = ValueRule::parse(spec) else {
        return;
    };
    let mut columns = log.of(app).own.clone();
    columns.push(OwnColumn {
        title: title.to_string(),
        rule,
    });
    replace(app, log, columns);
}

#[cfg(test)]
impl super::State {
    pub(super) fn own_columns(&self) -> Vec<String> {
        self.own
            .iter()
            .map(|c| format!("{} {}", c.title, c.rule.spec()))
            .collect()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn rows(state: &mut super::super::State, status: u16) {
        let store = domain::WorkspaceStore::open_in_memory().unwrap();
        store
            .record_traffic(&domain::TrafficRecord {
                status_code: status,
                ..domain::TrafficRecord::default()
            })
            .unwrap();
        let page = domain::store::TrafficPage {
            offset: 0,
            limit: 1,
        };
        let read = store
            .query_traffic(
                &domain::store::TrafficQueryFilter::default(),
                domain::store::TrafficSort::default(),
                page,
            )
            .unwrap();
        state.rows = state.wrap_all(read.rows);
    }

    #[test]
    fn what_was_read_for_a_row_since_replaced_is_dropped() {
        let mut state = super::super::State::new(Log::History);
        rows(&mut state, 0);
        let asked = [(1, state.rows[0].rev)];
        // The answer arrived while the column's values were being read.
        rows(&mut state, 200);
        state.set_cells(&asked, vec![(1, vec![Found::default()])]);
        assert!(state.rows[0].own.is_none(), "it is asked about again");
        let asked = [(1, state.rows[0].rev)];
        state.set_cells(&asked, vec![(1, vec![Found::default()])]);
        assert!(state.rows[0].own.is_some());
    }

    #[test]
    fn a_saved_list_brings_only_the_rules_that_read() {
        let good = r#"{"title":"User","rule":{"side":"response","kind":"json","name":"user.id"}}"#;
        let bad_regex = r#"{"title":"x","rule":{"side":"response","kind":"regex","name":"("}}"#;
        let bad_kind = r#"{"title":"x","rule":{"side":"response","kind":"lua","name":"os"}}"#;
        let columns = parse(&format!("[{good},{bad_regex},{bad_kind},1,null]"));
        assert_eq!(columns.len(), 1);
        assert_eq!(columns[0].title, "User");
        assert!(parse(&format!("[{}]", [good; 40].join(","))).len() == MAX_COLUMNS);
        assert!(parse(&" ".repeat(MAX_SAVED_BYTES + 1)).is_empty());
        assert!(parse("{").is_empty());
    }
}
