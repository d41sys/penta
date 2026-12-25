use super::*;

pub(super) const HONEYTOKEN_KINDS: [(&str, HoneytokenKind); 4] = [
    ("OAST callback", HoneytokenKind::OastCallbackUrl),
    ("Generic token", HoneytokenKind::GenericCanary),
    ("Bearer token", HoneytokenKind::BearerToken),
    ("AWS-shaped key", HoneytokenKind::AwsStyleKey),
];

pub(super) fn load_honeytokens(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let store = host.store.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || store.list_honeytoken_rows())
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())
        },
        |app, _, res| match res {
            Ok(rows) => {
                app.protect.ht_rows = rows;
                app.refresh_ended(crate::panes::Pane::Protect, true);
            }
            Err(e) => {
                app.toast(Tone::Danger, format!("Failed to load honeytokens: {e}"));
                app.refresh_ended(crate::panes::Pane::Protect, false);
            }
        },
    );
}

pub(super) fn mint_and_persist_honeytoken(app: &mut App) {
    if app.protect.ht_busy {
        return;
    }
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, "Workspace database unavailable.");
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
                let row = HoneytokenRow {
                    id: minted.id.clone(),
                    label: minted.label.clone(),
                    kind: honeytoken_kind_str(minted.kind).to_string(),
                    decoy_value: minted.decoy_value.clone(),
                    placement: minted.placement.clone(),
                    created_at_ms: i64::try_from(minted.created_at_ms).unwrap_or_else(|_| now_ms()),
                    trigger_count: i64::try_from(minted.trigger_count).unwrap_or(0),
                };
                store
                    .upsert_honeytoken_row(&row)
                    .map_err(|e| e.to_string())?;
                store.list_honeytoken_rows().map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| {
            app.protect.ht_busy = false;
            match res {
                Ok(rows) => {
                    app.protect.ht_rows = rows;
                    app.toast(Tone::Success, "Minted and persisted honeytoken canary.");
                }
                Err(e) => app.toast(Tone::Danger, format!("Failed to mint honeytoken: {e}")),
            }
        },
    );
}

pub(super) fn honeytoken_kind_str(kind: HoneytokenKind) -> &'static str {
    match kind {
        HoneytokenKind::GenericCanary => "generic_canary",
        HoneytokenKind::BearerToken => "bearer_token",
        HoneytokenKind::AwsStyleKey => "aws_style_key",
        HoneytokenKind::OastCallbackUrl => "oast_callback_url",
    }
}

/// A decoy value as the table shows it until it is revealed.
pub(super) fn masked(value: &str) -> String {
    "•".repeat(value.chars().count().clamp(8, 16))
}

/// A stored honeytoken kind (`oast_callback_url`) in words.
pub(super) fn honeytoken_kind_label(stored: &str) -> String {
    HONEYTOKEN_KINDS
        .iter()
        .find(|(_, k)| honeytoken_kind_str(*k) == stored)
        .map_or_else(|| stored.replace('_', " "), |(l, _)| (*l).to_string())
}

pub(super) fn view_honeytokens(app: &App, cx: &Cx, size: Size, _pane_w: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.protect;
    let ink = grid::Ink::under_strip(t, ui::Surface::Island);
    let is_oast = HONEYTOKEN_KINDS
        .get(st.ht_kind_idx)
        .is_some_and(|(_, k)| *k == HoneytokenKind::OastCallbackUrl);

    let split = ui::split(
        "protect-ht-split",
        "Drag to resize",
        &st.splits.get("protect-ht-split"),
        crate::shell::pane_body_size(app, cx, Pane::Protect).unwrap_or((0.0, 0.0)),
    )
    .axis(ui::Axis::Vertical)
    .initial(0.3);
    let table_w = split.layout().first.0;

    let act_w = 2.0 * tk.control_h + 3.0 * tk.gap;
    let cols = [
        Col::fill("Label", 120.0),
        Col::text("Kind", 140.0).drops(2),
        Col::text("Placement", 160.0).drops(1),
        Col::num("Triggers", 80.0),
        Col::text("Value", 160.0),
        Col::text("", act_w),
    ];
    let table = grid::Table::new(&ink, &cols).fit(table_w);
    let rows: Vec<El<App>> = st
        .ht_rows
        .iter()
        .map(|ht| {
            let shown = st.ht_revealed.contains(&ht.id);
            let (id_reveal, val_copy) = (ht.id.clone(), ht.decoy_value.clone());
            let actions = row()
                .gap(tk.gap)
                .child(
                    ui::icon_button(
                        cx,
                        &format!("protect-ht-reveal-{}", ht.id),
                        if shown { "Hide value" } else { "Show value" },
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
                        "Copy value",
                        Builtin::Copy,
                    )
                    .on_press(move |s: &mut App, act: &mut Act| {
                        act.copy(val_copy.clone());
                        s.toast(Tone::Success, "Copied the honeytoken value.");
                    })
                    .build(cx),
                );
            table
                .row(
                    false,
                    [
                        Some(
                            grid::words(&ink, ht.label.as_str(), ink.strong)
                                .tooltip(format!("{}\nPlaced in {}", ht.id, ht.placement)),
                        ),
                        Some(grid::words(&ink, honeytoken_kind_label(&ht.kind), ink.body)),
                        Some(grid::mono(&ink, ht.placement.as_str(), ink.body)),
                        Some(grid::figure(&ink, ht.trigger_count.to_string())),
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
    let list = if rows.is_empty() {
        ui::empty_state(
            cx,
            "protect-ht-empty",
            "No honeytokens yet",
            Some("Mint a canary below, plant it, and any use of it proves a leak."),
            None,
        )
    } else {
        table.body(
            cx,
            "protect-ht-table",
            "protect-ht-scroll",
            rows,
            Some(ui::count_label(st.ht_rows.len(), "canary", "canaries")),
        )
    };
    let list_part = ui::part("protect-ht-list")
        .bar(table.strip(t, "protect-ht-list-strip"))
        .body([list])
        .build(t);

    let mut form_rows = vec![
        form::row(
            cx,
            "protect-ht-label-row",
            size,
            "Label",
            "How you will recognise it.",
            ui::field(cx, "protect-ht-label", "Canary label", st.ht_label.clone())
                .on_change(|s: &mut App, _, v| s.protect.ht_label = v)
                .build(cx)
                .w(240.0),
        ),
        form::row(
            cx,
            "protect-ht-kind-row",
            size,
            "Kind",
            "The shape of the decoy value.",
            ui::select("protect-ht-kind", "Honeytoken kind")
                .options(HONEYTOKEN_KINDS.iter().map(|(l, _)| *l))
                .selected(Some(st.ht_kind_idx))
                .open(st.open == Some(OpenMenu::HoneytokenKind))
                .on_open(|s: &mut App, o| s.protect.open = o.then_some(OpenMenu::HoneytokenKind))
                .on_choose(|s, idx| {
                    s.protect.ht_kind_idx = idx;
                    s.protect.open = None;
                })
                .build(cx),
        ),
        form::row(
            cx,
            "protect-ht-placement-row",
            size,
            "Placement",
            "Where you plant it, for your records.",
            ui::field(
                cx,
                "protect-ht-placement",
                "Placement",
                st.ht_placement.clone(),
            )
            .placeholder("staging/.env")
            .on_change(|s: &mut App, _, v| s.protect.ht_placement = v)
            .build(cx)
            .w(240.0),
        ),
    ];
    if is_oast {
        form_rows.push(form::row(
            cx,
            "protect-ht-oast-row",
            size,
            "Callback URL",
            "The local OAST catcher the decoy calls.",
            ui::field(
                cx,
                "protect-ht-oast",
                "Local OAST catcher base URL",
                st.ht_oast_url.clone(),
            )
            .on_change(|s: &mut App, _, v| s.protect.ht_oast_url = v)
            .build(cx)
            .w(240.0),
        ));
    }
    let mint = row()
        .key("protect-ht-mint-row")
        .w_full()
        .pad_xy(0.0, tk.block)
        .child(el().grow(1.0))
        .child(
            ui::button(
                cx,
                "protect-ht-mint-btn",
                if st.ht_busy {
                    "Minting…"
                } else {
                    "Mint canary"
                },
                Kind::Primary,
            )
            .disabled(st.ht_busy)
            .on_press(|s: &mut App, _| mint_and_persist_honeytoken(s))
            .build(cx),
        );
    let editor = col()
        .key("protect-ht-editor")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "protect-ht-editor-scroll", ui::Surface::Island)
        .child(
            col()
                .w_full()
                .pad_xy(tk.inset, tk.block)
                .child(
                    ui::text::body(
                        t,
                        "Values are masked in the table; show one only to plant it.",
                    )
                    .color(t.colors.text_muted)
                    .w_full(),
                )
                .child(form::rows(cx, "protect-ht-new", form_rows))
                .child(mint),
        );
    let new_part = ui::part("protect-ht-new-part")
        .title("New canary")
        .body([editor])
        .build(t);

    split
        .build(cx, list_part, new_part, |s| {
            s.protect.splits.at("protect-ht-split")
        })
        .w_full()
        .grow(1.0)
        .h(0.0)
}
