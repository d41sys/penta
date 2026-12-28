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

/// What `key` says about `n` items of the collection `name`.
fn about_items(cx: &Cx, key: &str, n: impl TryInto<usize>, name: &str) -> String {
    let n = n.try_into().unwrap_or(usize::MAX);
    cx.plural(key, n as f64, &[("n", &n), ("name", &name)])
}

/// New collection: its name and Create.
pub(super) fn new_collection(o: &State, cx: &Cx) -> Vec<El<App>> {
    ui::dialog("organizer-new-dialog", cx.text("organizer.new_collection"))
        .field(form::field(
            cx,
            "organizer-new-collection-field",
            cx.text("ui.name"),
            ui::field(
                cx,
                "organizer-new-collection",
                cx.text("organizer.dialog.new_name"),
                o.new_collection_name.clone(),
            )
            .placeholder(cx.text("organizer.dialog.name_example"))
            .on_change(|app: &mut App, _, v| app.organizer.new_collection_name = v)
            .on_submit(|app: &mut App, _| create_collection(app))
            .build(cx)
            .w_full(),
        ))
        .focus("organizer-new-collection:input")
        .primary(cx.text("organizer.dialog.create"), |app: &mut App, _| {
            create_collection(app)
        })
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
        let (title, words) = match action {
            ConfirmAction::Clear => (
                cx.text("organizer.dialog.clear"),
                about_items(
                    cx,
                    "organizer.dialog.clear_words",
                    cur.item_count,
                    &cur.name,
                ),
            ),
            ConfirmAction::Delete => (
                cx.text("organizer.dialog.delete"),
                about_items(
                    cx,
                    "organizer.dialog.delete_words",
                    cur.item_count,
                    &cur.name,
                ),
            ),
        };
        return ui::dialog("organizer-collection-dialog", title)
            .field(
                ui::text::body(t, words)
                    .key("organizer-confirm-words")
                    .wrap(true),
            )
            .primary(title, move |app: &mut App, _| match action {
                ConfirmAction::Clear => clear_collection(app),
                ConfirmAction::Delete => delete_collection(app),
            })
            .danger(true)
            .on_dismiss(close)
            .build(cx);
    }

    let draft = o.renaming.clone().unwrap_or_else(|| cur.name.clone());
    let mut danger = vec![
        ui::button(
            cx,
            "organizer-clear-col",
            cx.text("organizer.dialog.clear_more"),
            Kind::Danger,
        )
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
                cx.text("organizer.dialog.delete_more"),
                Kind::Danger,
            )
            .on_press(|app: &mut App, _| {
                app.organizer.confirming = Some(ConfirmAction::Delete);
            })
            .build(cx),
        );
    }
    let words = cx.text(if deletable {
        "organizer.dialog.apart"
    } else {
        "organizer.dialog.apart_default"
    });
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
    ui::dialog(
        "organizer-collection-dialog",
        cx.text("organizer.collection"),
    )
    .field(form::field(
        cx,
        "organizer-rename-field",
        cx.text("ui.name"),
        ui::field(
            cx,
            "organizer-rename-input",
            cx.text("organizer.dialog.name"),
            draft.clone(),
        )
        .placeholder(cx.text("ui.name"))
        .on_change(|app: &mut App, _, v| app.organizer.renaming = Some(v))
        .on_submit(|app: &mut App, _| save_rename(app))
        .build(cx)
        .w_full(),
    ))
    .field(apart)
    .focus("organizer-rename-input:input")
    .primary(cx.text("organizer.dialog.rename"), |app: &mut App, _| {
        save_rename(app)
    })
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
