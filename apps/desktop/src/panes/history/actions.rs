//! What History's controls and row menu do: the detail read, annotations, Send to Repeater,
//! scope, copies, Copy Code, HAR, purges, saved filters and the column choice.

use domain::store::{DeletedTraffic, TrafficAnnotationPatch};
use weft::kit::{MenuOption, Tone};
use weft::{Act, ContextEvent, Cx};

use super::filter::{self, FilterPreset, SavedExpression};
use super::{HarRows, Log, NoteEdit, grid, own, reload};
use crate::App;
use crate::panes::Pane;
use crate::panes::message::{self, MenuKind, Message, Part};

/// The detail follows the selection; at most one read is in flight, and when it lands the
/// newest selection is read next, so a run of arrow keys reads the row it stops on.
pub fn load_detail(app: &mut App, log: Log, id: i64) {
    let Some(host) = app.host.clone() else { return };
    let h = log.of_mut(app);
    if h.detail_loading.is_some() {
        h.detail_wanted = Some(id);
        return;
    }
    h.detail_loading = Some(id);
    app.spawn(host.history_detail(id), move |app, _, result| {
        let h = log.of_mut(app);
        h.detail_loading = None;
        let wanted = h.detail_wanted.take();
        let current = h.selected();
        match result {
            Ok(d) if current == Some(id) => super::detail::show(app, log, d),
            Ok(_) => {}
            Err(e) if current == Some(id) => app.toast(
                Tone::Danger,
                app.format("history.load_failed", &[("id", &id), ("error", &e)]),
            ),
            Err(_) => {}
        }
        // The same id again is a re-read asked for while this one was in flight (the exchange
        // finished meanwhile): what just landed may predate it.
        if let Some(next) = wanted.filter(|&w| log.of_mut(app).selected() == Some(w)) {
            load_detail(app, log, next);
        }
    });
}

/// How long a selection moved by keys rests before its detail is read: a held arrow key reads
/// only the row it stops on, and the shown detail stays until that read lands.
const SETTLE_MS: u64 = 90;

/// The selection changed. `now` (a press) reads the detail at once; a key waits for the
/// selection to rest.
pub fn on_selection(app: &mut App, act: &mut Act, log: Log, now: bool) {
    log.of_mut(app).menu_row = None;
    let h = log.of(app);
    if h.note_edit
        .as_ref()
        .is_some_and(|e| Some(e.id) != h.selected())
    {
        close_note(app, act, log, true);
    }
    match log.of_mut(app).selected() {
        Some(id)
            if log
                .of_mut(app)
                .detail
                .as_ref()
                .is_some_and(|d| d.detail.record.id == id) => {}
        Some(id) if now => load_detail(app, log, id),
        Some(id) => settle_detail(app, log, id),
        None => log.of_mut(app).detail = None,
    }
}

fn settle_detail(app: &mut App, log: Log, id: i64) {
    let h = log.of_mut(app);
    h.detail_settle += 1;
    let settle = h.detail_settle;
    app.spawn(
        // Made inside the runtime: a sleep needs its timer.
        async { tokio::time::sleep(std::time::Duration::from_millis(SETTLE_MS)).await },
        move |app, act, ()| {
            if log.of_mut(app).detail_settle == settle && log.of_mut(app).selected() == Some(id) {
                load_detail(app, log, id);
            } else {
                act.view_unchanged();
            }
        },
    );
}

/// The row menu on row `id`: the row is chosen first (keeping a choice it is part of).
pub fn open_menu(app: &mut App, act: &mut Act, log: Log, id: i64, ev: ContextEvent) {
    if !log.of_mut(app).grid.contains(id) {
        log.of_mut(app).grid.select_only(id);
        on_selection(app, act, log, true);
    }
    log.of_mut(app).menu_row = Some(id);
    log.of_mut(app).menu.open_at(ev.at);
}

pub fn menu_target(app: &App, log: Log) -> Option<i64> {
    log.of(app).menu_row.or_else(|| log.of(app).selected())
}

pub fn send_to_repeater(app: &mut App, act: &mut Act, log: Log, id: Option<i64>) {
    let Some(id) = id.or_else(|| menu_target(app, log)) else {
        return;
    };
    send_to(app, act, log, Pane::Repeater, id);
}

fn patch(app: &mut App, log: Log, ids: Vec<i64>, patch: TrafficAnnotationPatch) {
    let Some(host) = app.host.clone() else { return };
    let what = ids.clone();
    app.spawn(
        host.patch_annotations(ids, patch),
        move |app, _, result| match result {
            Ok(()) => {
                log.of_mut(app).want_settle.extend(what);
                super::pump(app, log);
            }
            Err(e) => {
                let ids: Vec<String> = what.iter().map(i64::to_string).collect();
                app.toast(
                    Tone::Danger,
                    app.format(
                        "history.annotation_failed",
                        &[("ids", &ids.join(", #")), ("error", &e)],
                    ),
                );
            }
        },
    );
}

/// The rows a menu entry acts on: the whole choice when the menu's row is part of it.
fn targets(app: &App, log: Log) -> Vec<i64> {
    let chosen = log.of(app).chosen();
    match menu_target(app, log) {
        Some(id) if chosen.contains(&id) => chosen,
        Some(id) => vec![id],
        None => chosen,
    }
}

/// Exchange `id` as a message: read in full when the detail shows it, else its row's summary
/// (the menu reads the rest when an item needs it).
fn message_of(app: &App, log: Log, id: i64) -> Option<Message> {
    let h = log.of(app);
    if let Some(d) = h.detail.as_ref().filter(|d| d.detail.record.id == id) {
        return Some(Message::from_detail(&d.detail, log.source()));
    }
    h.row(id)
        .map(|r| Message::from_record(&r.record, log.source()))
}

/// Send exchange `id` to `to` (the grid's ⌘R, ⌘I, ⌘O, Enter and double-click).
pub fn send_to(app: &mut App, act: &mut Act, log: Log, to: Pane, id: i64) {
    if let Some(msg) = message_of(app, log, id) {
        message::send_read(app, act, to, &msg, Part::Request);
    }
}

/// The shared message menu on exchange `id` (a row, or the detail's request and response),
/// with what History adds: notes, tags, the bookmark and Highlight. The purges are in More.
pub fn menu(app: &App, cx: &Cx, log: Log, id: i64) -> Vec<MenuOption<App>> {
    let Some(msg) = message_of(app, log, id) else {
        return Vec::new();
    };
    let row = log.of(app).row(id);
    let has_note = row.is_some_and(|r| !r.note.is_empty());
    let has_tags = row.is_some_and(|r| !r.tags.is_empty());
    let bookmarked = row.is_some_and(|r| r.bookmarked);
    let current = row.map(|r| r.color.as_str()).unwrap_or_default();
    let mut annotations = vec![
        MenuOption::new(cx.text(if has_tags {
            "history.menu.edit_tags"
        } else {
            "history.menu.add_tags"
        }))
        .on_press(move |s: &mut App, a| begin_note(s, a, log, true)),
    ];
    if has_note {
        annotations.push(
            MenuOption::new(cx.text("history.menu.clear_note"))
                .on_press(move |s: &mut App, _| clear_note(s, log)),
        );
    }
    annotations.push(
        MenuOption::new(cx.text(if bookmarked {
            "history.menu.remove_bookmark"
        } else {
            "history.menu.bookmark"
        }))
        .on_press(move |s: &mut App, _| bookmark(s, log, !bookmarked)),
    );
    let kind = MenuKind::default()
        .note(
            cx.text(if has_note {
                "history.menu.edit_note"
            } else {
                "history.menu.add_note"
            }),
            move |s: &mut App, a| begin_note(s, a, log, false),
        )
        .highlight(targets(app, log), current)
        .annotate(annotations);
    let ids = targets(app, log);
    let many = ids.len() > 1;
    let mut extra = Vec::new();
    if row.is_some_and(|r| r.record.status_code > 0) {
        extra.push(
            MenuOption::new(cx.text("history.menu.copy_links"))
                .on_press(move |s: &mut App, _| copy_links(s, id)),
        );
    }
    extra.push(
        MenuOption::new(cx.text(if many {
            "history.menu.save_selected"
        } else {
            "history.menu.save"
        }))
        .on_press(move |s: &mut App, _| {
            let ids = targets(s, log);
            save_items(s, ids);
        }),
    );
    let kind = kind.extra(extra).delete(
        &if many {
            cx.format("history.menu.delete_many", &[("count", &ids.len())])
        } else {
            cx.text("history.menu.delete").to_string()
        },
        move |s: &mut App, _| {
            let ids = targets(s, log);
            ask_delete(s, log, ids);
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
                        app.format("history.no_links", &[("id", &id)]),
                    );
                    return;
                }
                let n = links.len();
                act.copy(links.join("\n"));
                app.toast(
                    Tone::Neutral,
                    app.plural("history.links_copied", n as f64, &[("count", &n)]),
                );
            }
            Err(e) => app.toast(
                Tone::Danger,
                app.format("history.read_failed", &[("id", &id), ("error", &e)]),
            ),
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
        move |app, _, result| match result {
            Ok(path) => app.toast(
                Tone::Neutral,
                app.format("history.saved_redacted", &[("path", &path)]),
            ),
            Err(e) => app.toast(
                Tone::Danger,
                app.format("history.save_failed", &[("error", &e)]),
            ),
        },
    );
}

/// Delete one exchange at once; more than one waits on the confirmation.
pub fn ask_delete(app: &mut App, log: Log, ids: Vec<i64>) {
    match ids.len() {
        0 => {}
        1 => delete(app, log, ids),
        _ => log.of_mut(app).confirm_delete = ids,
    }
}

/// Delete exchanges `ids` from the workspace. The grid reloads whatever happened: rows may be
/// gone even when something failed.
pub fn delete(app: &mut App, log: Log, ids: Vec<i64>) {
    let Some(host) = app.host.clone() else { return };
    log.of_mut(app).confirm_delete.clear();
    // One exchange goes without a confirmation, so the result says what backups keep.
    let unasked = ids.len() == 1;
    app.spawn(host.delete_traffic(ids), move |app, _, result| {
        match result {
            Ok(gone) => {
                report_deletion(app, &gone, Deleted::Exchanges);
                if unasked && gone.deleted > 0 {
                    app.toast(Tone::Neutral, app.text("settings.backups.keep_note"));
                }
            }
            Err(e) => app.toast(
                Tone::Danger,
                app.format("history.delete_failed", &[("error", &e)]),
            ),
        }
        log.of_mut(app).detail = None;
        log.of_mut(app).grid.clear();
        reload(app, log);
    });
}

/// What the rows of a deletion were.
#[derive(Clone, Copy)]
pub(crate) enum Deleted {
    Exchanges,
    Frames,
}

impl Deleted {
    fn key(self) -> &'static str {
        match self {
            Deleted::Exchanges => "history.deleted.exchanges",
            Deleted::Frames => "history.deleted.frames",
        }
    }
}

/// Toast what a deletion did: how many rows went and which stayed, then (apart, as a danger)
/// any body that could not be removed. History, Logger, WebSockets and the Site map share it.
pub(crate) fn report_deletion(app: &mut App, gone: &DeletedTraffic, what: Deleted) {
    let (tone, text) = deletion_message(app, gone, what);
    app.toast(tone, text);
    if let Some(failure) = blob_failure_message(app, gone) {
        app.toast(Tone::Danger, failure);
    }
}

/// "Deleted 2 exchanges. 1 kept: evidence for a finding." (a warning when any stayed).
pub(crate) fn deletion_message(app: &App, gone: &DeletedTraffic, what: Deleted) -> (Tone, String) {
    let mut text = app.plural(what.key(), gone.deleted as f64, &[("count", &gone.deleted)]);
    let tone = match gone.kept_summary() {
        Some(kept) => {
            text.push_str(&format!(" {kept}."));
            Tone::Warning
        }
        None => Tone::Neutral,
    };
    let n = gone.kept_fresh;
    if n > 0 {
        text.push(' ');
        text.push_str(&app.plural("history.deleted.fresh", n as f64, &[("count", &n)]));
    }
    (tone, text)
}

/// Why some bodies stayed on disk after their rows went, or `None`.
pub(crate) fn blob_failure_message(app: &App, gone: &DeletedTraffic) -> Option<String> {
    let first = gone.blob_failures.first()?;
    let n = gone.blob_failures.len();
    Some(app.plural(
        "history.deleted.failed",
        n as f64,
        &[("count", &n), ("first", first)],
    ))
}

pub fn bookmark(app: &mut App, log: Log, on: bool) {
    let ids = targets(app, log);
    patch(
        app,
        log,
        ids,
        TrafficAnnotationPatch {
            bookmarked: Some(on),
            ..TrafficAnnotationPatch::default()
        },
    );
}

pub fn clear_note(app: &mut App, log: Log) {
    let Some(id) = menu_target(app, log) else {
        return;
    };
    patch(
        app,
        log,
        vec![id],
        TrafficAnnotationPatch {
            note: Some(String::new()),
            ..TrafficAnnotationPatch::default()
        },
    );
}

/// Add/Edit note… and tags…: the Note column shows (as React reveals it) and its cell of the
/// row becomes a field.
pub fn begin_note(app: &mut App, act: &mut Act, log: Log, tags: bool) {
    let Some(id) = menu_target(app, log) else {
        return;
    };
    let Some(row) = log.of_mut(app).row(id) else {
        return;
    };
    let text = if tags {
        row.tags.join(", ")
    } else {
        row.note.clone()
    };
    if !log.of_mut(app).shown[grid::NOTE] {
        log.of_mut(app).shown[grid::NOTE] = true;
        save_columns(app, log);
    }
    log.of_mut(app).note_edit = Some(NoteEdit { id, tags, text });
    act.focus(log.key("note-input:input"));
}

/// Enter saves the note or tags (when they changed), Escape drops them.
pub fn close_note(app: &mut App, act: &mut Act, log: Log, save: bool) {
    let Some(edit) = log.of_mut(app).note_edit.take() else {
        return;
    };
    act.focus(log.key("grid"));
    if !save {
        return;
    }
    let Some(row) = log.of_mut(app).row(edit.id) else {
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
    patch(app, log, vec![edit.id], p);
}

/// HAR: the chosen rows when more than one is chosen, else every one the filter matches.
pub fn export_har(app: &mut App, log: Log) {
    let Some(host) = app.host.clone() else { return };
    let h = log.of_mut(app);
    let chosen = h.chosen();
    let rows = if chosen.len() > 1 {
        HarRows::Chosen(chosen)
    } else {
        HarRows::Matching {
            filter: Box::new(h.query()),
            in_scope_only: h.filter.in_scope_only,
            sort: h.sort,
        }
    };
    app.spawn(host.export_har(rows), |app, _, result| match result {
        Ok(saved) => {
            let mut words = app.format(
                "history.har.saved",
                &[("count", &saved.entries), ("path", &saved.path)],
            );
            let mut tone = Tone::Success;
            for (key, count) in [
                ("history.har.unreadable", saved.unreadable_bodies as u64),
                ("history.har.missing", saved.missing as u64),
                ("history.har.unread", saved.unread),
            ] {
                if count > 0 {
                    tone = Tone::Warning;
                    words.push(' ');
                    words.push_str(&app.format(key, &[("count", &count)]));
                }
            }
            app.toast(tone, words);
        }
        Err(e) => app.toast(
            Tone::Danger,
            app.format("history.har.failed", &[("error", &e)]),
        ),
    });
}

/// Purge Host (a host) or Purge All (`None`): a Delete of those exchanges, reported the same
/// way (evidence stays). The grid reloads whatever happened.
pub fn purge(app: &mut App, log: Log, host_name: Option<String>) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(
        host.purge_traffic(host_name.clone()),
        move |app, _, result| {
            match (result, host_name) {
                (Ok(gone), host_name) => {
                    report_deletion(app, &gone, Deleted::Exchanges);
                    if host_name.is_some() {
                        log.of_mut(app).purge_host.clear();
                    }
                }
                (Err(e), Some(h)) => app.toast(
                    Tone::Danger,
                    app.format("history.purge.failed_host", &[("host", &h), ("error", &e)]),
                ),
                (Err(e), None) => app.toast(
                    Tone::Danger,
                    app.format("history.purge.failed", &[("error", &e)]),
                ),
            }
            log.of_mut(app).detail = None;
            log.of_mut(app).grid.clear();
            reload(app, log);
        },
    );
}

pub(super) fn save_setting(app: &mut App, key: String, value: String) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(
        host.save_history_setting(key, value),
        move |app, _, result| {
            if let Err(e) = result {
                app.toast(
                    Tone::Danger,
                    app.format("history.settings_not_saved", &[("error", &e)]),
                );
            }
        },
    );
}

pub(super) fn workspace(app: &App) -> String {
    app.host
        .as_ref()
        .map(|h| h.name().to_string())
        .unwrap_or_default()
}

/// The saved filters and the column choice, read once.
pub fn load_settings(app: &mut App, log: Log) {
    let Some(host) = app.host.clone() else { return };
    log.of_mut(app).settings_loaded = true;
    crate::panes::editor::pair::load_wrap(app, log.pair_get());
    let ws = workspace(app);
    let columns = host.history_setting(filter::columns_key(log));
    let presets = host.history_setting(filter::presets_key(log, &ws));
    let expressions = host.history_setting(filter::expressions_key(log, &ws));
    let own_columns = host.history_setting(own::key(log, &ws));
    // Every account and device recorded, not only those in the loaded page.
    app.spawn(host.history_senders(), move |app, _, senders| {
        if let Ok((accounts, devices)) = senders {
            let h = log.of_mut(app);
            h.accounts.extend(accounts);
            h.devices.extend(devices);
        }
    });
    app.spawn(
        async move {
            (
                columns.await,
                presets.await,
                expressions.await,
                own_columns.await,
            )
        },
        move |app, _, (columns, presets, expressions, own_columns)| {
            let h = log.of_mut(app);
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
            if let Ok(Some(raw)) = own_columns {
                h.load_own(own::parse(&raw));
                own::compute(app, log);
            }
        },
    );
}

pub fn toggle_column(app: &mut App, log: Log, col: usize) {
    let shown = &mut log.of_mut(app).shown;
    shown[col] = !shown[col];
    // The grid keeps one column at least.
    if !shown.iter().any(|on| *on) {
        shown[col] = true;
        return;
    }
    save_columns(app, log);
}

fn save_columns(app: &mut App, log: Log) {
    let ids = grid::shown_columns(&log.of(app).shown);
    let raw = serde_json::to_string(&ids).unwrap_or_default();
    save_setting(app, filter::columns_key(log), raw);
}

/// Apply an HTTPQL expression (Enter, a saved one, the clear button). One that does not parse
/// stays in the field with the reason under it; the filter in force (and the rows, the
/// summary and the live updates it drives) keeps the last good one.
pub fn apply_expression(app: &mut App, log: Log, expression: &str) {
    let trimmed = expression.trim().to_string();
    let h = log.of_mut(app);
    h.httpql_draft.clone_from(&trimmed);
    h.httpql_error = filter::expression_error(&trimmed);
    if h.httpql_error.is_none() && trimmed != h.filter.expression {
        h.filter.expression = trimmed;
        reload(app, log);
    }
}

pub fn save_expression(app: &mut App, log: Log) {
    let h = log.of_mut(app);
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
    let key = filter::expressions_key(log, &workspace(app));
    save_setting(app, key, raw);
    apply_expression(app, log, &expression);
}

pub fn delete_expression(app: &mut App, log: Log) {
    let h = log.of_mut(app);
    let name = h.expression_name.trim().to_string();
    h.expressions.retain(|e| e.name != name);
    h.expression_name.clear();
    let raw = serde_json::to_string(&h.expressions).unwrap_or_default();
    let key = filter::expressions_key(log, &workspace(app));
    save_setting(app, key, raw);
}

pub fn choose_expression(app: &mut App, log: Log, at: usize) {
    let Some(entry) = log.of_mut(app).expressions.get(at).cloned() else {
        return;
    };
    log.of_mut(app).expression_name = entry.name;
    apply_expression(app, log, &entry.expression);
}

pub fn save_preset(app: &mut App, log: Log) {
    let h = log.of_mut(app);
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
    let key = filter::presets_key(log, &workspace(app));
    save_setting(app, key, raw);
    app.toast(
        Tone::Neutral,
        app.format("history.filter_saved", &[("name", &name)]),
    );
}

pub fn delete_preset(app: &mut App, log: Log) {
    let h = log.of_mut(app);
    let name = h.preset_name.trim().to_string();
    h.presets.retain(|p| p.name != name);
    h.preset_name.clear();
    let raw = serde_json::to_string(&h.presets).unwrap_or_default();
    let key = filter::presets_key(log, &workspace(app));
    save_setting(app, key, raw);
}

pub fn choose_preset(app: &mut App, log: Log, at: usize) {
    let Some(preset) = log.of_mut(app).presets.get(at).cloned() else {
        return;
    };
    let h = log.of_mut(app);
    h.preset_name = preset.name;
    h.httpql_draft.clone_from(&preset.filter.expression);
    h.filter = preset.filter;
    h.picked = None;
    reload(app, log);
}

/// Change the filter and query again.
pub fn set_filter(app: &mut App, log: Log, change: impl FnOnce(&mut filter::HistoryFilter)) {
    change(&mut log.of_mut(app).filter);
    reload(app, log);
}

pub fn reset_filter(app: &mut App, log: Log) {
    log.of_mut(app).picked = None;
    log.of_mut(app).filter = filter::HistoryFilter::default();
    log.of_mut(app).httpql_draft.clear();
    reload(app, log);
}

/// Revert changes: the filter as it was when the Filter panel opened.
pub fn revert_filter(app: &mut App, log: Log) {
    let Some(opened) = log.of_mut(app).filter_opened.clone() else {
        return;
    };
    log.of_mut(app).httpql_draft.clone_from(&opened.expression);
    log.of_mut(app).filter = opened;
    reload(app, log);
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use domain::store::{DeletedTraffic, KeptReason, KeptTraffic};
    use weft::kit::Tone;

    use super::{Deleted, blob_failure_message, deletion_message};
    use crate::App;
    use crate::backend::workspace_catalog::create_workspace_dir;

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
        let temp = tempfile::tempdir().unwrap();
        let dir = create_workspace_dir(&temp.path().join("w"), "W").unwrap();
        let app = App::new(&dir, true);
        assert_eq!(
            deletion_message(&app, &gone, Deleted::Exchanges),
            (
                Tone::Warning,
                "Deleted 1 exchange. 2 kept: evidence for a finding. \
                 1 body stays on disk until the next storage clean-up."
                    .to_string()
            )
        );
        assert_eq!(
            blob_failure_message(&app, &gone).as_deref(),
            Some("1 stored body could not be removed and stays on disk: ab: permission denied")
        );
        let clean = DeletedTraffic {
            deleted: 3,
            ..DeletedTraffic::default()
        };
        assert_eq!(
            deletion_message(&app, &clean, Deleted::Frames),
            (Tone::Neutral, "Deleted 3 frames.".to_string())
        );
        assert_eq!(blob_failure_message(&app, &clean), None);
    }

    #[test]
    fn links_are_the_href_src_and_action_values_once_each_without_fragments() {
        let body = r##"<a href="/a#top">x</a><img SRC='/b.png'><form action = "/c">
            <a href="/a">again</a><a href="#only">no</a>"##;
        assert_eq!(super::links_in(body), ["/a", "/b.png", "/c"]);
    }
}
