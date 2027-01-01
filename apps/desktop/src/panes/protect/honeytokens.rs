use super::*;

pub(super) const HONEYTOKEN_KINDS: [(&str, HoneytokenKind); 4] = [
    ("protect.ht.kind.oast", HoneytokenKind::OastCallbackUrl),
    ("protect.ht.kind.generic", HoneytokenKind::GenericCanary),
    ("protect.ht.kind.bearer", HoneytokenKind::BearerToken),
    ("protect.ht.kind.aws", HoneytokenKind::AwsStyleKey),
];

/// The saved honeytokens, and when and where each was seen.
type Saved = (Vec<HoneytokenRow>, Vec<CanarySightings>);

fn saved(store: &domain::WorkspaceStore) -> Result<Saved, domain::StoreError> {
    Ok((
        store.list_honeytoken_rows()?,
        protect::canary_sightings(store)?,
    ))
}

fn show_saved(app: &mut App, (rows, seen): Saved) {
    app.protect.ht_rows = rows;
    app.protect.ht_seen = seen;
}

pub(super) fn load_honeytokens(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let store = host.store.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || saved(&store))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())
        },
        |app, _, res| match res {
            Ok(rows) => show_saved(app, rows),
            Err(e) => {
                app.toast(
                    Tone::Danger,
                    app.format("protect.ht.load_failed", &[("error", &e)]),
                );
                app.read_failed();
            }
        },
    );
}

pub(super) fn mint_and_persist_honeytoken(app: &mut App) {
    if app.protect.ht_busy {
        return;
    }
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, app.text("protect.ht.no_db"));
        return;
    };
    let label = {
        let trimmed = app.protect.ht_label.trim();
        if trimmed.is_empty() {
            "canary".to_string()
        } else {
            trimmed.to_string()
        }
    };
    let kind = HONEYTOKEN_KINDS
        .get(app.protect.ht_kind_idx)
        .map_or(HoneytokenKind::OastCallbackUrl, |(_, k)| *k);
    let placement = {
        let trimmed = app.protect.ht_placement.trim();
        if trimmed.is_empty() {
            "workspace/.env".to_string()
        } else {
            trimmed.to_string()
        }
    };
    let oast = (kind == HoneytokenKind::OastCallbackUrl).then(|| app.protect.ht_oast_url.clone());

    app.protect.ht_busy = true;
    let store = host.store.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let mut reg = HoneytokenRegistry::new();
                let minted = reg.mint(label, kind, placement, oast.as_deref());
                store
                    .upsert_honeytoken_row(&minted.into())
                    .and_then(|()| saved(&store))
                    .map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| {
            app.protect.ht_busy = false;
            match res {
                Ok(rows) => {
                    show_saved(app, rows);
                    app.toast(Tone::Success, app.text("protect.canary_created"));
                }
                Err(e) => app.toast(
                    Tone::Danger,
                    app.format("protect.ht.mint_failed", &[("error", &e)]),
                ),
            }
        },
    );
}

fn delete_honeytoken(app: &mut App, id: String) {
    let Some(host) = app.host.clone() else { return };
    let store = host.store.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                store
                    .delete_honeytoken_row(&id)
                    .and_then(|()| saved(&store))
                    .map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok(rows) => {
                show_saved(app, rows);
                app.toast(Tone::Neutral, app.text("protect.ht.deleted"));
            }
            Err(e) => app.toast(
                Tone::Danger,
                app.format("protect.ht.delete_failed", &[("error", &e)]),
            ),
        },
    );
}

/// A decoy value as the table shows it until it is revealed.
pub(super) fn masked(value: &str) -> String {
    "•".repeat(value.chars().count().clamp(8, 16))
}

/// A stored honeytoken kind (`oast_callback_url`) in words.
pub(super) fn honeytoken_kind_label(app: &App, stored: &str) -> String {
    HONEYTOKEN_KINDS
        .iter()
        .find(|(_, k)| k.as_str() == stored)
        .map_or_else(|| stored.replace('_', " "), |(key, _)| app.text(key))
}

pub(super) fn view_honeytokens(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.protect;
    let ink = grid::Ink::under_strip(t, ui::Surface::Island);
    let act_w = 3.0 * tk.control_h + 4.0 * tk.gap;
    let cols = [
        Col::fill(cx.text("protect.ht.col.label"), 120.0),
        Col::text(cx.text("ui.kind"), 140.0).drops(2),
        Col::text(cx.text("protect.ht.col.placement"), 160.0).drops(1),
        Col::num(cx.text("protect.ht.col.triggers"), 80.0),
        Col::text(cx.text("protect.ht.col.seen"), 136.0).drops(3),
        Col::text(cx.text("ui.value"), 140.0),
        Col::text("", act_w),
    ];
    let table = grid::Table::new(&ink, &cols).fit(app.pane_width(cx, Pane::Protect));
    let rows: Vec<El<App>> = st
        .ht_rows
        .iter()
        .map(|ht| {
            let shown = st.ht_revealed.contains(&ht.id);
            let (id_reveal, val_copy) = (ht.id.clone(), ht.decoy_value.clone());
            let id_delete = ht.id.clone();
            let seen = st.ht_seen.iter().find(|s| s.id == ht.id);
            let last = seen.and_then(|s| s.last_ms).map(ui::utc_stamp);
            let places = seen
                .map(|s| s.seen_at.iter().map(String::as_str).collect::<Vec<_>>())
                .filter(|places| !places.is_empty())
                .map(|places| ui::text::sanitize_display(places.join("\n")));
            let hits = grid::figure(&ink, ht.trigger_count.to_string());
            let actions = row()
                .gap(tk.gap)
                .child(
                    ui::icon_button(
                        cx,
                        &format!("protect-ht-reveal-{}", ht.id),
                        cx.text(if shown {
                            "protect.value.hide"
                        } else {
                            "protect.value.show"
                        }),
                        if shown { Builtin::EyeOff } else { Builtin::Eye },
                    )
                    .on_press(move |s: &mut App, _| {
                        if !s.protect.ht_revealed.remove(&id_reveal) {
                            s.protect.ht_revealed.insert(id_reveal.clone());
                        }
                    })
                    .build(cx),
                )
                .child(
                    ui::icon_button(
                        cx,
                        &format!("protect-ht-copy-{}", ht.id),
                        cx.text("protect.value.copy"),
                        Builtin::Copy,
                    )
                    .on_press(move |s: &mut App, act: &mut Act| {
                        act.copy(val_copy.clone());
                        s.toast(Tone::Success, s.text("protect.ht.copied"));
                    })
                    .build(cx),
                )
                .child(
                    ui::icon_button(
                        cx,
                        &format!("protect-ht-delete-{}", ht.id),
                        cx.text("protect.ht.delete"),
                        Builtin::Trash,
                    )
                    .on_press(move |s: &mut App, _| s.protect.ht_delete = Some(id_delete.clone()))
                    .build(cx)
                    .tooltip(cx.text("protect.ht.delete")),
                );
            table
                .row(
                    false,
                    [
                        Some(
                            grid::words(&ink, ht.label.as_str(), ink.strong).tooltip(format!(
                                "{}\n{}",
                                ht.id,
                                cx.format("protect.ht.placed_in", &[("place", &ht.placement)])
                            )),
                        ),
                        Some(grid::words(
                            &ink,
                            honeytoken_kind_label(app, &ht.kind),
                            ink.body,
                        )),
                        Some(grid::mono(&ink, ht.placement.as_str(), ink.body)),
                        Some(match &places {
                            Some(places) => hits.tooltip(places.clone()),
                            None => hits,
                        }),
                        Some(grid::words(&ink, last.unwrap_or_default(), ink.body)),
                        Some(grid::data(
                            &ink,
                            if shown {
                                ht.decoy_value.clone()
                            } else {
                                masked(&ht.decoy_value)
                            },
                            if shown { ink.body } else { ink.muted },
                        )),
                        Some(actions),
                    ],
                )
                .key(format!("protect-ht-row-{}", ht.id))
        })
        .collect();
    if rows.is_empty() {
        return ui::empty_state(
            cx,
            "protect-ht-empty",
            cx.text("protect.ht.empty.title"),
            Some(cx.text("protect.ht.empty.body")),
            Some(
                ui::button(
                    cx,
                    "protect-ht-new-empty",
                    cx.text("protect.ht.new"),
                    Kind::Quiet,
                )
                .icon(Builtin::Plus)
                .on_press(|s: &mut App, _| s.protect.ht_new = true)
                .build(cx),
            ),
        )
        .grow(1.0)
        .h(0.0);
    }
    let list = table.body(
        cx,
        "protect-ht-table",
        "protect-ht-scroll",
        rows,
        Some(cx.plural(
            "protect.count.canary",
            st.ht_rows.len() as f64,
            &[("count", &st.ht_rows.len())],
        )),
    );
    ui::part("protect-ht-list")
        .bar(table.strip(t, "protect-ht-list-strip"))
        .body([list])
        .build(t)
        .w_full()
        .grow(1.0)
        .h(0.0)
}

/// The confirmation before a canary is deleted.
pub(super) fn honeytoken_delete_dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    let st = &app.protect;
    let row = st
        .ht_delete
        .as_ref()
        .filter(|_| st.tab == ProtectTab::Honeytokens)
        .and_then(|id| st.ht_rows.iter().find(|r| &r.id == id));
    let Some(row) = row else {
        return Vec::new();
    };
    let id = row.id.clone();
    ui::dialog(
        "protect-ht-delete-dialog",
        cx.text("protect.ht.delete.title"),
    )
    .field(
        ui::text::body(
            cx.theme(),
            cx.format("protect.ht.delete.body", &[("label", &row.label)]),
        )
        .w_full(),
    )
    .danger(true)
    .primary(cx.text("ui.delete"), move |s: &mut App, _| {
        s.protect.ht_delete = None;
        delete_honeytoken(s, id.clone());
    })
    .on_dismiss(|s: &mut App, _| s.protect.ht_delete = None)
    .build(cx)
}

/// The New canary dialog: what the decoy is called, its shape and where it goes.
pub(super) fn honeytoken_dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    let st = &app.protect;
    if !st.ht_new || st.tab != ProtectTab::Honeytokens {
        return Vec::new();
    }
    let is_oast = HONEYTOKEN_KINDS
        .get(st.ht_kind_idx)
        .is_some_and(|(_, k)| *k == HoneytokenKind::OastCallbackUrl);
    let dialog = ui::dialog("protect-ht-new", cx.text("protect.ht.new"))
        .field(form::field(
            cx,
            "protect-ht-label-row",
            cx.text("protect.ht.col.label"),
            ui::field(
                cx,
                "protect-ht-label",
                cx.text("protect.ht.label_hint"),
                st.ht_label.clone(),
            )
            .on_change(|s: &mut App, _, v| s.protect.ht_label = v)
            .build(cx)
            .w_full(),
        ))
        .field(form::field(
            cx,
            "protect-ht-kind-row",
            cx.text("ui.kind"),
            ui::select("protect-ht-kind", cx.text("protect.ht.kind_hint"))
                .options(HONEYTOKEN_KINDS.iter().map(|(key, _)| cx.text(key)))
                .selected(Some(st.ht_kind_idx))
                .open(st.open == Some(OpenMenu::HoneytokenKind))
                .on_open(|s: &mut App, o| s.protect.open = o.then_some(OpenMenu::HoneytokenKind))
                .on_choose(|s, idx| {
                    s.protect.ht_kind_idx = idx;
                    s.protect.open = None;
                })
                .build(cx)
                .w_full(),
        ))
        .field(form::field(
            cx,
            "protect-ht-placement-row",
            cx.text("protect.ht.placement_field"),
            ui::field(
                cx,
                "protect-ht-placement",
                cx.text("protect.ht.col.placement"),
                st.ht_placement.clone(),
            )
            .placeholder("staging/.env")
            .on_change(|s: &mut App, _, v| s.protect.ht_placement = v)
            .build(cx)
            .w_full(),
        ));
    let dialog = if is_oast {
        dialog.field(form::field(
            cx,
            "protect-ht-oast-row",
            cx.text("protect.ht.oast_url"),
            ui::field(
                cx,
                "protect-ht-oast",
                cx.text("protect.ht.oast_base"),
                st.ht_oast_url.clone(),
            )
            .on_change(|s: &mut App, _, v| s.protect.ht_oast_url = v)
            .build(cx)
            .w_full(),
        ))
    } else {
        dialog
    };
    dialog
        .primary_enabled(!st.ht_busy)
        .primary(cx.text("protect.ht.mint"), |s: &mut App, _| {
            s.protect.ht_new = false;
            mint_and_persist_honeytoken(s);
        })
        .on_dismiss(|s: &mut App, _| {
            s.protect.ht_new = false;
            s.protect.open = None;
        })
        .build(cx)
}
