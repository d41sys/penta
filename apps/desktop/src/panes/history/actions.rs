//! What History's controls and row menu do: the detail read, annotations, Send to Repeater,
//! scope, copies, Copy Code, HAR, purges, saved filters and the column choice.

use penta_core::store::{DeletedTraffic, TrafficAnnotationPatch};
use weft::kit::{MenuOption, Tone};
use weft::{Act, ContextEvent, Cx};

use super::filter::{self, FilterPreset, SavedExpression};
use super::{NoteEdit, grid, reload};
use crate::App;
use crate::panes::Pane;
use crate::panes::message::{self, MenuKind, Message, Part};

/// The tool History's messages come from, as Organizer names it.
const SOURCE: &str = "Proxy";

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

pub fn menu_target(app: &App) -> Option<i64> {
    app.history.menu_row.or_else(|| app.history.selected())
}

pub fn send_to_repeater(app: &mut App, act: &mut Act, id: Option<i64>) {
    let Some(id) = id.or_else(|| menu_target(app)) else {
        return;
    };
    send_to(app, act, Pane::Repeater, id);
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

/// Exchange `id` as a message: read in full when the detail shows it, else its row's summary
/// (the menu reads the rest when an item needs it).
fn message_of(app: &App, id: i64) -> Option<Message> {
    let h = &app.history;
    if let Some(d) = h.detail.as_ref().filter(|d| d.detail.record.id == id) {
        return Some(Message::from_detail(&d.detail, SOURCE));
    }
    h.row(id).map(|r| Message::from_record(&r.record, SOURCE))
}

/// Send exchange `id` to `to` (the grid's ⌘R, ⌘I, ⌘O, Enter and double-click).
pub fn send_to(app: &mut App, act: &mut Act, to: Pane, id: i64) {
    if let Some(msg) = message_of(app, id) {
        message::send_read(app, act, to, &msg, Part::Request);
    }
}

/// The shared message menu on exchange `id` (a row, or the detail's request and response),
/// with what History adds: notes, tags, the bookmark and Highlight. The purges are in More.
pub fn menu(app: &App, cx: &Cx, id: i64) -> Vec<MenuOption<App>> {
    let Some(msg) = message_of(app, id) else {
        return Vec::new();
    };
    let row = app.history.row(id);
    let has_note = row.is_some_and(|r| !r.note.is_empty());
    let has_tags = row.is_some_and(|r| !r.tags.is_empty());
    let bookmarked = row.is_some_and(|r| r.bookmarked);
    let current = row.map(|r| r.color.as_str()).unwrap_or_default();
    let mut annotations = vec![
        MenuOption::new(if has_tags {
            "Edit tags…"
        } else {
            "Add tags…"
        })
        .on_press(|s: &mut App, a| begin_note(s, a, true)),
    ];
    if has_note {
        annotations.push(MenuOption::new("Clear note").on_press(|s: &mut App, _| clear_note(s)));
    }
    annotations.push(
        MenuOption::new(if bookmarked {
            "Remove bookmark"
        } else {
            "Bookmark"
        })
        .on_press(move |s: &mut App, _| bookmark(s, !bookmarked)),
    );
    let kind = MenuKind::default()
        .note(
            if has_note {
                "Edit note…"
            } else {
                "Add note…"
            },
            |s: &mut App, a| begin_note(s, a, false),
        )
        .highlight(targets(app), current)
        .annotate(annotations);
    let ids = targets(app);
    let many = ids.len() > 1;
    let mut extra = Vec::new();
    if row.is_some_and(|r| r.record.status_code > 0) {
        extra.push(
            MenuOption::new("Copy links in response")
                .on_press(move |s: &mut App, _| copy_links(s, id)),
        );
    }
    extra.push(
        MenuOption::new(if many {
            "Save selected items"
        } else {
            "Save item"
        })
        .on_press(|s: &mut App, _| {
            let ids = targets(s);
            save_items(s, ids);
        }),
    );
    let kind = kind.extra(extra).delete(
        &if many {
            format!("Delete {} items", ids.len())
        } else {
            "Delete item".to_string()
        },
        |s: &mut App, _| {
            let ids = targets(s);
            ask_delete(s, ids);
        },
    );
    message::menu(app, cx, &msg, kind)
}

/// Every link a response body names, as Open Suite's "Copy links in response" finds them: the
/// `href`, `src` and `action` attribute values (without a fragment), each once, in order.
pub fn links_in(body: &str) -> Vec<String> {
    static LINK: std::sync::LazyLock<Option<regex::Regex>> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r#"(?i)(?:href|src|action)\s*=\s*["']([^"'#]+)"#).ok()
    });
    let mut out: Vec<String> = Vec::new();
    let Some(re) = LINK.as_ref() else { return out };
    for cap in re.captures_iter(body) {
        let link = cap[1].trim().to_string();
        if !link.is_empty() && !out.contains(&link) {
            out.push(link);
        }
    }
    out
}

/// Copy the links of exchange `id`'s response, one a line.
pub fn copy_links(app: &mut App, id: i64) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(
        host.traffic_detail(id),
        move |app, act, result| match result {
            Ok(d) => {
                let body = d
                    .response_text
                    .split_once("\r\n\r\n")
                    .or_else(|| d.response_text.split_once("\n\n"))
                    .map_or("", |(_, b)| b);
                let links = links_in(body);
                if links.is_empty() {
                    app.toast(
                        Tone::Neutral,
                        format!("The response of #{id} has no links."),
                    );
                    return;
                }
                let n = links.len();
                act.copy(links.join("\n"));
                app.toast(
                    Tone::Neutral,
                    format!("Copied {n} link{}.", if n == 1 { "" } else { "s" }),
                );
            }
            Err(e) => app.toast(Tone::Danger, format!("Could not read #{id}: {e}")),
        },
    );
}

/// Save exchanges `ids` as raw request and response files in the workspace.
pub fn save_items(app: &mut App, ids: Vec<i64>) {
    let Some(host) = app.host.clone() else { return };
    if ids.is_empty() {
        return;
    }
    app.spawn(
        host.save_traffic_items(ids),
        |app, _, result| match result {
            Ok(path) => app.toast(
                Tone::Neutral,
                format!("Saved to {path}, with secrets redacted."),
            ),
            Err(e) => app.toast(Tone::Danger, format!("Could not save: {e}")),
        },
    );
}

/// Delete one exchange at once; more than one waits on the confirmation.
pub fn ask_delete(app: &mut App, ids: Vec<i64>) {
    match ids.len() {
        0 => {}
        1 => delete(app, ids),
        _ => app.history.confirm_delete = ids,
    }
}

/// Delete exchanges `ids` from the workspace. The grid reloads whatever happened: rows may be
/// gone even when something failed.
pub fn delete(app: &mut App, ids: Vec<i64>) {
    let Some(host) = app.host.clone() else { return };
    app.history.confirm_delete.clear();
    app.spawn(host.delete_traffic(ids), |app, _, result| {
        match result {
            Ok(gone) => report_deletion(app, &gone, "exchange", "exchanges"),
            Err(e) => app.toast(Tone::Danger, format!("Could not delete: {e}")),
        }
        app.history.detail = None;
        app.history.grid.clear();
        reload(app);
    });
}

/// Toast what a deletion did: how many rows went and which stayed, then (apart, as a danger)
/// any body that could not be removed. History, Logger, WebSockets and the Site map share it.
pub(crate) fn report_deletion(app: &mut App, gone: &DeletedTraffic, one: &str, many: &str) {
    let (tone, text) = deletion_message(gone, one, many);
    app.toast(tone, text);
    if let Some(failure) = blob_failure_message(gone) {
        app.toast(Tone::Danger, failure);
    }
}

/// "Deleted 2 exchanges. 1 kept: evidence for a finding." (a warning when any stayed).
pub(crate) fn deletion_message(gone: &DeletedTraffic, one: &str, many: &str) -> (Tone, String) {
    let noun = if gone.deleted == 1 { one } else { many };
    let mut text = format!("Deleted {} {noun}.", gone.deleted);
    let tone = match gone.kept_summary() {
        Some(kept) => {
            text.push_str(&format!(" {kept}."));
            Tone::Warning
        }
        None => Tone::Neutral,
    };
    match gone.kept_fresh {
        0 => {}
        1 => text.push_str(" 1 body stays on disk until the next storage clean-up."),
        n => text.push_str(&format!(
            " {n} bodies stay on disk until the next storage clean-up."
        )),
    }
    (tone, text)
}

/// Why some bodies stayed on disk after their rows went, or `None`.
pub(crate) fn blob_failure_message(gone: &DeletedTraffic) -> Option<String> {
    let first = gone.blob_failures.first()?;
    let n = gone.blob_failures.len();
    Some(if n == 1 {
        format!("1 stored body could not be removed and stays on disk: {first}")
    } else {
        format!("{n} stored bodies could not be removed and stay on disk: {first}")
    })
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

/// Purge Host (a host) or Purge All (`None`): a Delete of those exchanges, reported the same
/// way (evidence stays). The grid reloads whatever happened.
pub fn purge(app: &mut App, host_name: Option<String>) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(
        host.purge_traffic(host_name.clone()),
        move |app, _, result| {
            match (result, host_name) {
                (Ok(gone), host_name) => {
                    report_deletion(app, &gone, "exchange", "exchanges");
                    if host_name.is_some() {
                        app.history.purge_host.clear();
                    }
                }
                (Err(e), Some(h)) => app.toast(
                    Tone::Danger,
                    format!("Failed to purge traffic for \"{h}\": {e}"),
                ),
                (Err(e), None) => app.toast(Tone::Danger, format!("Failed to purge traffic: {e}")),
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
    crate::panes::editor::pair::load_wrap(app, |s| &mut s.history.pair);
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

/// Revert changes: the filter as it was when the Filter panel opened.
pub fn revert_filter(app: &mut App) {
    let Some(opened) = app.history.filter_opened.clone() else {
        return;
    };
    app.history.httpql_draft.clone_from(&opened.expression);
    app.history.filter = opened;
    reload(app);
}

#[cfg(test)]
mod tests {
    use penta_core::store::{DeletedTraffic, KeptReason, KeptTraffic};
    use weft::kit::Tone;

    use super::{blob_failure_message, deletion_message};

    #[test]
    fn a_deletion_says_what_stayed_and_which_bodies_could_not_go() {
        let gone = DeletedTraffic {
            deleted: 1,
            kept: vec![
                KeptTraffic {
                    id: 4,
                    reason: KeptReason::FindingEvidence,
                },
                KeptTraffic {
                    id: 5,
                    reason: KeptReason::FindingEvidence,
                },
            ],
            orphaned: vec!["ab".to_string(), "cd".to_string()],
            blob_failures: vec!["ab: permission denied".to_string()],
            kept_fresh: 1,
        };
        assert_eq!(
            deletion_message(&gone, "exchange", "exchanges"),
            (
                Tone::Warning,
                "Deleted 1 exchange. 2 kept: evidence for a finding. \
                 1 body stays on disk until the next storage clean-up."
                    .to_string()
            )
        );
        assert_eq!(
            blob_failure_message(&gone).as_deref(),
            Some("1 stored body could not be removed and stays on disk: ab: permission denied")
        );
        let clean = DeletedTraffic {
            deleted: 3,
            ..DeletedTraffic::default()
        };
        assert_eq!(
            deletion_message(&clean, "frame", "frames"),
            (Tone::Neutral, "Deleted 3 frames.".to_string())
        );
        assert_eq!(blob_failure_message(&clean), None);
    }
}
