//! What History's controls and row menu do: the detail read, annotations, Send to Repeater,
//! scope, copies, Copy Code, HAR, purges, saved filters and the column choice.

use penta_core::store::TrafficAnnotationPatch;
use weft::kit::Tone;
use weft::{Act, ContextEvent};

use super::filter::{self, FilterPreset, SavedExpression};
use super::{NoteEdit, Panel, grid, reload, snippet};
use crate::App;
use crate::host::{Detail, record_url};
use crate::panes::repeater;

/// The detail follows the selection; at most one read is in flight, and when it lands the
/// newest selection is read next, so a run of arrow keys reads the row it stops on.
pub fn load_detail(app: &mut App, id: i64) {
    let Some(host) = app.host.clone() else { return };
    let h = &mut app.history;
    if h.detail_loading.is_some() {
        h.detail_wanted = Some(id);
        return;
    }
    h.detail_loading = Some(id);
    app.spawn(host.history_detail(id), move |app, _, result| {
        let h = &mut app.history;
        h.detail_loading = None;
        let wanted = h.detail_wanted.take();
        let current = h.selected();
        match result {
            Ok(d) if current == Some(id) => super::detail::show(app, d),
            Ok(_) => {}
            Err(e) if current == Some(id) => {
                app.toast(Tone::Danger, format!("Failed to load #{id}: {e}"))
            }
            Err(_) => {}
        }
        // The same id again is a re-read asked for while this one was in flight (the exchange
        // finished meanwhile): what just landed may predate it.
        if let Some(next) = wanted.filter(|&w| app.history.selected() == Some(w)) {
            load_detail(app, next);
        }
    });
}

/// How long a selection moved by keys rests before its detail is read: a held arrow key reads
/// only the row it stops on, and the shown detail stays until that read lands.
const SETTLE_MS: u64 = 90;

/// The selection changed. `now` (a press) reads the detail at once; a key waits for the
/// selection to rest.
pub fn on_selection(app: &mut App, act: &mut Act, now: bool) {
    app.history.menu_row = None;
    if app
        .history
        .note_edit
        .as_ref()
        .is_some_and(|e| Some(e.id) != app.history.selected())
    {
        close_note(app, act, true);
    }
    match app.history.selected() {
        Some(id)
            if app
                .history
                .detail
                .as_ref()
                .is_some_and(|d| d.detail.record.id == id) => {}
        Some(id) if now => load_detail(app, id),
        Some(id) => settle_detail(app, id),
        None => app.history.detail = None,
    }
}

fn settle_detail(app: &mut App, id: i64) {
    let h = &mut app.history;
    h.detail_settle += 1;
    let settle = h.detail_settle;
    app.spawn(
        // Made inside the runtime: a sleep needs its timer.
        async { tokio::time::sleep(std::time::Duration::from_millis(SETTLE_MS)).await },
        move |app, act, ()| {
            if app.history.detail_settle == settle && app.history.selected() == Some(id) {
                load_detail(app, id);
            } else {
                act.view_unchanged();
            }
        },
    );
}

/// The row menu on row `id`: the row is chosen first (keeping a choice it is part of).
pub fn open_menu(app: &mut App, act: &mut Act, id: i64, ev: ContextEvent) {
    if !app.history.grid.contains(id) {
        app.history.grid.select_only(id);
        on_selection(app, act, true);
    }
    app.history.menu_row = Some(id);
    app.history.menu.open_at(ev.at);
}

/// The chevron beside a side's title: the same menu, under the pointer.
pub fn open_message_menu(app: &mut App, act: &mut Act, id: i64) {
    let at = act.pointer().unwrap_or_default();
    open_menu(
        app,
        act,
        id,
        ContextEvent {
            at,
            keyboard: false,
        },
    );
}

pub fn menu_target(app: &App) -> Option<i64> {
    app.history.menu_row.or_else(|| app.history.selected())
}

/// Run `then` with exchange `id` read in full: the shown detail when it is that one.
fn with_detail(
    app: &mut App,
    id: i64,
    then: impl FnOnce(&mut App, &mut Act, &Detail) + Send + 'static,
    act: &mut Act,
) {
    if let Some(d) = app
        .history
        .detail
        .as_ref()
        .filter(|d| d.detail.record.id == id)
        .map(|d| d.detail.clone())
    {
        then(app, act, &d);
        return;
    }
    let Some(host) = app.host.clone() else { return };
    app.spawn(
        host.traffic_detail(id),
        move |app, act, result| match result {
            Ok(d) => then(app, act, &d),
            Err(e) => app.toast(Tone::Danger, e),
        },
    );
}

pub fn send_to_repeater(app: &mut App, act: &mut Act, id: Option<i64>) {
    let Some(id) = id.or_else(|| menu_target(app)) else {
        return;
    };
    with_detail(app, id, repeater::load_from_history, act);
}

fn patch(app: &mut App, ids: Vec<i64>, patch: TrafficAnnotationPatch) {
    let Some(host) = app.host.clone() else { return };
    let what = ids.clone();
    app.spawn(
        host.patch_annotations(ids, patch),
        move |app, _, result| match result {
            Ok(()) => {
                app.history.want_settle.extend(what);
                super::pump(app);
            }
            Err(e) => {
                let ids: Vec<String> = what.iter().map(i64::to_string).collect();
                app.toast(
                    Tone::Danger,
                    format!("Could not save the annotation on #{}: {e}", ids.join(", #")),
                );
            }
        },
    );
}

/// The rows a menu entry acts on: the whole choice when the menu's row is part of it.
fn targets(app: &App) -> Vec<i64> {
    let chosen = app.history.chosen();
    match menu_target(app) {
        Some(id) if chosen.contains(&id) => chosen,
        Some(id) => vec![id],
        None => chosen,
    }
}

pub fn annotate_color(app: &mut App, color: &str) {
    let ids = targets(app);
    patch(
        app,
        ids,
        TrafficAnnotationPatch {
            color: Some(color.to_string()),
            ..TrafficAnnotationPatch::default()
        },
    );
}

pub fn bookmark(app: &mut App, on: bool) {
    let ids = targets(app);
    patch(
        app,
        ids,
        TrafficAnnotationPatch {
            bookmarked: Some(on),
            ..TrafficAnnotationPatch::default()
        },
    );
}

pub fn clear_note(app: &mut App) {
    let Some(id) = menu_target(app) else { return };
    patch(
        app,
        vec![id],
        TrafficAnnotationPatch {
            note: Some(String::new()),
            ..TrafficAnnotationPatch::default()
        },
    );
}

/// Add/Edit note… and tags…: the Note column shows (as React reveals it) and its cell of the
/// row becomes a field.
pub fn begin_note(app: &mut App, act: &mut Act, tags: bool) {
    let Some(id) = menu_target(app) else { return };
    let Some(row) = app.history.row(id) else {
        return;
    };
    let text = if tags {
        row.tags.join(", ")
    } else {
        row.note.clone()
    };
    if !app.history.shown[grid::NOTE] {
        app.history.shown[grid::NOTE] = true;
        save_columns(app);
    }
    app.history.note_edit = Some(NoteEdit { id, tags, text });
    act.focus("history-note-input:input");
}

/// Enter saves the note or tags (when they changed), Escape drops them.
pub fn close_note(app: &mut App, act: &mut Act, save: bool) {
    let Some(edit) = app.history.note_edit.take() else {
        return;
    };
    act.focus("history-grid");
    if !save {
        return;
    }
    let Some(row) = app.history.row(edit.id) else {
        return;
    };
    let p = if edit.tags {
        let tags: Vec<String> = edit
            .text
            .split(',')
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect();
        if tags == row.tags {
            return;
        }
        TrafficAnnotationPatch {
            tags: Some(tags),
            ..TrafficAnnotationPatch::default()
        }
    } else {
        if edit.text.trim() == row.note {
            return;
        }
        TrafficAnnotationPatch {
            note: Some(edit.text),
            ..TrafficAnnotationPatch::default()
        }
    };
    patch(app, vec![edit.id], p);
}

/// Add host to scope / Remove host from scope: React's `changeScope` on the allow list.
pub fn change_scope(app: &mut App, add: bool) {
    let Some(target) = menu_target(app).and_then(|id| app.history.row(id)) else {
        return;
    };
    let Some(host) = app.host.clone() else { return };
    let name = target.record.host.clone();
    app.spawn(host.scope_snapshot(), move |app, _, scope| {
        let mut allow = scope.allow_hosts().to_vec();
        let present = allow.iter().any(|h| h.eq_ignore_ascii_case(&name));
        let notice = if add {
            format!("{name} is in the allow list")
        } else {
            format!("{name} is not in the allow list")
        };
        if present == add {
            app.toast(Tone::Neutral, notice);
            return;
        }
        if add {
            allow.push(name.clone());
        } else {
            allow.retain(|h| !h.eq_ignore_ascii_case(&name));
        }
        let Some(host) = app.host.clone() else { return };
        let save = host.update_scope(
            allow,
            scope.deny_hosts().to_vec(),
            scope.allow_loopback_lab(),
        );
        app.spawn(save, move |app, _, result| match result {
            Ok(()) => app.toast(Tone::Success, notice),
            Err(e) => app.toast(Tone::Danger, format!("Scope not saved: {e}")),
        });
    });
}

pub fn copy_url(app: &mut App, act: &mut Act) {
    let Some(row) = menu_target(app).and_then(|id| app.history.row(id)) else {
        return;
    };
    act.copy(record_url(&row.record));
    app.toast(Tone::Neutral, "URL copied");
}

pub fn copy_curl(app: &mut App, act: &mut Act) {
    let Some(id) = menu_target(app) else { return };
    with_detail(
        app,
        id,
        |app, act, d| {
            act.copy(snippet::curl(d));
            app.toast(Tone::Neutral, "cURL copied");
        },
        act,
    );
}

/// Copy Code: the selected request in the chosen format.
pub fn copy_code(app: &mut App, act: &mut Act) {
    let Some(id) = app.history.selected() else {
        return;
    };
    let (lang, label) = snippet::LANGS[app.history.snippet_lang.min(snippet::LANGS.len() - 1)];
    with_detail(
        app,
        id,
        move |app, act, d| {
            act.copy(snippet::code(d, lang));
            if lang == penta_proxy::SnippetLang::Curl {
                app.toast(Tone::Neutral, "cURL copied");
            } else {
                app.toast(
                    Tone::Neutral,
                    format!("Copied {label} snippet (auth headers redacted)."),
                );
            }
        },
        act,
    );
}

/// HAR: the chosen rows when more than one is chosen, else the newest 500 (React's export).
pub fn export_har(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let chosen = app.history.chosen();
    let ids = (chosen.len() > 1).then_some(chosen);
    app.spawn(host.export_har(ids), |app, act, result| match result {
        Ok(har) => {
            let bytes = har.len();
            act.copy(har);
            app.toast(
                Tone::Neutral,
                format!("Copied HAR 1.2 ({bytes} bytes) to clipboard."),
            );
        }
        Err(e) => app.toast(Tone::Danger, format!("HAR export failed: {e}")),
    });
}

/// Purge Host (a host) or Purge All (`None`).
pub fn purge(app: &mut App, host_name: Option<String>) {
    let Some(host) = app.host.clone() else { return };
    let total = app.history.total;
    app.spawn(
        host.purge_traffic(host_name.clone()),
        move |app, _, result| {
            match (result, host_name) {
                (Ok(n), Some(h)) => {
                    app.toast(
                        Tone::Neutral,
                        format!("Purged {n} traffic exchange(s) for host \"{h}\"."),
                    );
                    app.history.purge_host.clear();
                }
                (Ok(n), None) => {
                    let n = if n == 0 { total as usize } else { n };
                    app.toast(Tone::Neutral, format!("Purged {n} traffic exchange(s)."));
                }
                (Err(e), Some(h)) => {
                    app.toast(
                        Tone::Danger,
                        format!("Failed to purge traffic for \"{h}\": {e}"),
                    );
                    return;
                }
                (Err(e), None) => {
                    app.toast(Tone::Danger, format!("Failed to purge traffic: {e}"));
                    return;
                }
            }
            app.history.detail = None;
            app.history.grid.clear();
            reload(app);
        },
    );
}

fn save_setting(app: &mut App, key: String, value: String) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(host.save_history_setting(key, value), |app, _, result| {
        if let Err(e) = result {
            app.toast(Tone::Danger, format!("History settings not saved: {e}"));
        }
    });
}

fn workspace(app: &App) -> String {
    app.host
        .as_ref()
        .map(|h| h.name().to_string())
        .unwrap_or_default()
}

/// The saved filters and the column choice, read once.
pub fn load_settings(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.history.settings_loaded = true;
    let ws = workspace(app);
    let columns = host.history_setting(filter::COLUMNS_KEY.to_string());
    let presets = host.history_setting(filter::presets_key(&ws));
    let expressions = host.history_setting(filter::expressions_key(&ws));
    app.spawn(
        async move { (columns.await, presets.await, expressions.await) },
        |app, _, (columns, presets, expressions)| {
            let h = &mut app.history;
            if let Ok(Some(raw)) = columns {
                let ids: Vec<String> = serde_json::from_str(&raw).unwrap_or_default();
                if ids.iter().any(|id| grid::COLS.iter().any(|c| c.id == id)) {
                    grid::apply_columns(&mut h.shown, &ids);
                }
            }
            if let Ok(Some(raw)) = presets {
                h.presets = filter::parse_presets(&raw);
            }
            if let Ok(Some(raw)) = expressions {
                h.expressions = filter::parse_expressions(&raw);
            }
        },
    );
}

pub fn toggle_column(app: &mut App, col: usize) {
    let shown = &mut app.history.shown;
    shown[col] = !shown[col];
    // The grid keeps one column at least.
    if !shown.iter().any(|on| *on) {
        shown[col] = true;
        return;
    }
    save_columns(app);
}

fn save_columns(app: &mut App) {
    let ids = grid::shown_columns(&app.history.shown);
    let raw = serde_json::to_string(&ids).unwrap_or_default();
    save_setting(app, filter::COLUMNS_KEY.to_string(), raw);
}

/// Apply an HTTPQL expression (Enter, a saved one, the clear button). One that does not parse
/// stays in the field with the reason under it; the filter in force (and the rows, the
/// summary and the live updates it drives) keeps the last good one.
pub fn apply_expression(app: &mut App, expression: &str) {
    let trimmed = expression.trim().to_string();
    let h = &mut app.history;
    h.httpql_draft.clone_from(&trimmed);
    h.httpql_error = filter::expression_error(&trimmed);
    if h.httpql_error.is_none() && trimmed != h.filter.expression {
        h.filter.expression = trimmed;
        reload(app);
    }
}

pub fn save_expression(app: &mut App) {
    let h = &mut app.history;
    let name = h.expression_name.trim().to_string();
    let expression = h.httpql_draft.trim().to_string();
    if name.is_empty() || expression.is_empty() {
        return;
    }
    filter::upsert(
        &mut h.expressions,
        SavedExpression {
            name,
            expression: expression.clone(),
        },
        |e| &e.name,
    );
    let raw = serde_json::to_string(&h.expressions).unwrap_or_default();
    let key = filter::expressions_key(&workspace(app));
    save_setting(app, key, raw);
    apply_expression(app, &expression);
}

pub fn delete_expression(app: &mut App) {
    let h = &mut app.history;
    let name = h.expression_name.trim().to_string();
    h.expressions.retain(|e| e.name != name);
    h.expression_name.clear();
    let raw = serde_json::to_string(&h.expressions).unwrap_or_default();
    let key = filter::expressions_key(&workspace(app));
    save_setting(app, key, raw);
}

pub fn choose_expression(app: &mut App, at: usize) {
    let Some(entry) = app.history.expressions.get(at).cloned() else {
        return;
    };
    app.history.expression_name = entry.name;
    apply_expression(app, &entry.expression);
}

pub fn save_preset(app: &mut App) {
    let h = &mut app.history;
    let name = h.preset_name.trim().to_string();
    if name.is_empty() {
        return;
    }
    filter::upsert(
        &mut h.presets,
        FilterPreset {
            name: name.clone(),
            filter: h.filter.clone(),
        },
        |p| &p.name,
    );
    let raw = serde_json::to_string(&h.presets).unwrap_or_default();
    let key = filter::presets_key(&workspace(app));
    save_setting(app, key, raw);
    app.toast(Tone::Neutral, format!("Saved filter \"{name}\"."));
}

pub fn delete_preset(app: &mut App) {
    let h = &mut app.history;
    let name = h.preset_name.trim().to_string();
    h.presets.retain(|p| p.name != name);
    h.preset_name.clear();
    let raw = serde_json::to_string(&h.presets).unwrap_or_default();
    let key = filter::presets_key(&workspace(app));
    save_setting(app, key, raw);
}

pub fn choose_preset(app: &mut App, at: usize) {
    let Some(preset) = app.history.presets.get(at).cloned() else {
        return;
    };
    let h = &mut app.history;
    h.preset_name = preset.name;
    h.httpql_draft.clone_from(&preset.filter.expression);
    h.filter = preset.filter;
    reload(app);
}

/// Change the filter and query again.
pub fn set_filter(app: &mut App, change: impl FnOnce(&mut filter::HistoryFilter)) {
    change(&mut app.history.filter);
    reload(app);
}

pub fn reset_filter(app: &mut App) {
    app.history.filter = filter::HistoryFilter::default();
    app.history.httpql_draft.clear();
    reload(app);
}

pub fn toggle_panel(app: &mut App, panel: Panel) {
    let h = &mut app.history;
    h.panel = if h.panel == panel { Panel::None } else { panel };
}
