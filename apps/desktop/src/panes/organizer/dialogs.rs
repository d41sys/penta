//! The collection dialogs on the shared small dialog: New collection (a name, Create) and
//! Collection (rename in place; clearing and deleting set apart below it, each asking again).

use weft::{Cx, El};

use super::{
    ConfirmAction, Panel, State, clear_collection, create_collection, delete_collection,
    save_rename,
};
use crate::App;
use domain::store::ORGANIZER_DEFAULT_COLLECTION_ID;
use ui::{self, Kind, form, space};

fn items(n: impl TryInto<usize>) -> String {
    ui::count_label(n.try_into().unwrap_or(usize::MAX), "item", "items")
}

/// New collection: its name and Create.
pub(super) fn new_collection(o: &State, cx: &Cx) -> Vec<El<App>> {
    ui::dialog("organizer-new-dialog", "New collection")
        .field(form::field(
            cx,
            "organizer-new-collection-field",
            "Name",
            ui::field(
                cx,
                "organizer-new-collection",
                "New collection name",
                o.new_collection_name.clone(),
            )
            .placeholder("IDOR triage")
            .on_change(|app: &mut App, _, v| app.organizer.new_collection_name = v)
            .on_submit(|app: &mut App, _| create_collection(app))
            .build(cx)
            .w_full(),
        ))
        .focus("organizer-new-collection:input")
        .primary("Create", |app: &mut App, _| create_collection(app))
        .primary_enabled(!o.new_collection_name.trim().is_empty())
        .on_dismiss(|app: &mut App, _| app.organizer.panel = None)
        .build(cx)
}

/// Collection: the shown collection's name to change, then what clears or deletes it.
pub(super) fn collection(o: &State, cx: &Cx) -> Vec<El<App>> {
    let t = cx.theme();
    let Some(cur) = o.current_collection() else {
        return Vec::new();
    };
    let close = |app: &mut App, _: &mut weft::Act| {
        app.organizer.panel = None;
        app.organizer.renaming = None;
        app.organizer.confirming = None;
    };

    if let Some(action) = o.confirming {
        let (title, words, label): (_, String, _) = match action {
            ConfirmAction::Clear => (
                "Clear collection",
                format!(
                    "This removes all {} from {}. They cannot be brought back.",
                    items(cur.item_count),
                    cur.name
                ),
                "Clear collection",
            ),
            ConfirmAction::Delete => (
                "Delete collection",
                format!(
                    "This deletes {}. Its {} move to Default.",
                    cur.name,
                    items(cur.item_count)
                ),
                "Delete collection",
            ),
        };
        return ui::dialog("organizer-collection-dialog", title)
            .field(
                ui::text::body(t, words)
                    .key("organizer-confirm-words")
                    .wrap(true),
            )
            .primary(label, move |app: &mut App, _| match action {
                ConfirmAction::Clear => clear_collection(app),
                ConfirmAction::Delete => delete_collection(app),
            })
            .danger(true)
            .on_dismiss(close)
            .build(cx);
    }

    let draft = o.renaming.clone().unwrap_or_else(|| cur.name.clone());
    let mut danger = vec![
        ui::button(cx, "organizer-clear-col", "Clear collection…", Kind::Danger)
            .disabled(cur.item_count == 0)
            .on_press(|app: &mut App, _| app.organizer.confirming = Some(ConfirmAction::Clear))
            .build(cx),
    ];
    let deletable = o.collection_id != ORGANIZER_DEFAULT_COLLECTION_ID;
    if deletable {
        danger.push(
            ui::button(
                cx,
                "organizer-delete-col",
                "Delete collection…",
                Kind::Danger,
            )
            .on_press(|app: &mut App, _| {
                app.organizer.confirming = Some(ConfirmAction::Delete);
            })
            .build(cx),
        );
    }
    let words = if deletable {
        "Clearing removes the items. Deleting moves them to Default."
    } else {
        "Clearing removes the items. Default cannot be deleted."
    };
    let apart = weft::col()
        .key("organizer-danger")
        .w_full()
        .gap(space::SM)
        .child(ui::divider(t))
        .child(
            ui::text::label(t, words)
                .color(t.colors.text_muted)
                .wrap(true),
        )
        .child(ui::controls(cx, danger));
    ui::dialog("organizer-collection-dialog", "Collection")
        .field(form::field(
            cx,
            "organizer-rename-field",
            "Name",
            ui::field(
                cx,
                "organizer-rename-input",
                "Collection name",
                draft.clone(),
            )
            .placeholder("Name")
            .on_change(|app: &mut App, _, v| app.organizer.renaming = Some(v))
            .on_submit(|app: &mut App, _| save_rename(app))
            .build(cx)
            .w_full(),
        ))
        .field(apart)
        .focus("organizer-rename-input:input")
        .primary("Rename", |app: &mut App, _| save_rename(app))
        .primary_enabled(!draft.trim().is_empty() && draft.trim() != cur.name)
        .on_dismiss(close)
        .build(cx)
}

/// The dialog of the open panel, if it is one.
pub(super) fn open(o: &State, cx: &Cx) -> Vec<El<App>> {
    match o.panel {
        Some(Panel::NewCollection) => new_collection(o, cx),
        Some(Panel::EditCollection) => collection(o, cx),
        _ => Vec::new(),
    }
}
