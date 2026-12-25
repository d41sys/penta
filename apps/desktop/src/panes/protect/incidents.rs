use super::*;

pub(super) const BLUE_INCIDENTS_KV: &str = "blue_incidents_v1";

pub(super) const MAX_BLUE_INCIDENT_BYTES: u64 = 2 * 1024 * 1024;

pub(super) const SEVERITY_LABELS: [&str; 4] = ["Critical", "High", "Medium", "Low"];

pub(super) const INCIDENT_STATUS_LABELS: [&str; 4] =
    ["Open", "Investigating", "Contained", "Resolved"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentTimelineEntry {
    pub timestamp_ms: i64,
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlueIncident {
    pub id: String,
    pub title: String,
    pub severity: String,
    pub status: String,
    pub iocs: String,
    pub containment_notes: String,
    pub created_at_ms: i64,
    #[serde(default)]
    pub timeline: Vec<IncidentTimelineEntry>,
}

/// Parse an AutoBot Blue monitor `/incidents` JSON response into `BlueIncident` entries.
pub fn parse_blue_incidents_json(raw: &str) -> Result<Vec<BlueIncident>, String> {
    if raw.len() as u64 > MAX_BLUE_INCIDENT_BYTES {
        return Err("The incident file exceeds 2 MiB.".to_string());
    }
    let val: serde_json::Value = serde_json::from_str(raw)
        .map_err(|_| "The incident file is not valid JSON.".to_string())?;
    let list = val
        .get("incidents")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "Expected a JSON object with an 'incidents' array.".to_string())?;
    if list.len() > 100 {
        return Err("A Blue monitor response can contain at most 100 incidents.".to_string());
    }
    let ts = now_ms();
    let mut out = Vec::with_capacity(list.len());
    for (idx, row) in list.iter().enumerate() {
        let obj = row
            .as_object()
            .ok_or_else(|| format!("Invalid incident at row {}.", idx + 1))?;
        let id = obj
            .get("id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("inc-import-{ts}-{}", idx + 1));
        let rule = obj
            .get("rule_id")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown-rule")
            .to_string();
        let sev_raw = obj
            .get("severity")
            .and_then(|v| v.as_str())
            .unwrap_or("medium");
        let severity = normalize_severity(sev_raw).to_string();
        let event_seq = obj.get("event_seq").and_then(|v| v.as_i64()).unwrap_or(0);
        let analysis = obj
            .get("analysis_state")
            .and_then(|v| v.as_str())
            .unwrap_or("pending");
        out.push(BlueIncident {
            id,
            title: format!("{rule} (event #{event_seq})"),
            severity,
            status: "Open".to_string(),
            iocs: format!("rule:{rule}, event_seq:{event_seq}"),
            containment_notes: format!(
                "Imported from AutoBot Blue monitor (analysis: {analysis})."
            ),
            created_at_ms: ts,
            timeline: vec![IncidentTimelineEntry {
                timestamp_ms: ts,
                note: format!("Imported metadata-only incident ({rule}, analysis={analysis})."),
            }],
        });
    }
    Ok(out)
}

pub(super) fn normalize_severity(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "critical" | "crit" => "Critical",
        "high" => "High",
        "low" | "info" => "Low",
        _ => "Medium",
    }
}

pub(super) fn load_blue_incidents(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let store = host.store.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || store.get_kv(BLUE_INCIDENTS_KV))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())
        },
        |app, _, res| {
            if let Err(e) = app.protect.take_loaded_incidents(res) {
                app.toast(Tone::Danger, format!("Failed to load incidents: {e}"));
            }
        },
    );
}

pub(super) fn persist_blue_incidents(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    if let Some(err) = app.protect.incidents_save_blocked() {
        let msg = format!("Incidents not saved: the saved list could not be read ({err}).");
        app.toast(Tone::Danger, msg);
        return;
    }
    let raw = match serde_json::to_string(&app.protect.incidents) {
        Ok(raw) => raw,
        Err(e) => {
            app.toast(Tone::Danger, format!("Failed to save incidents: {e}"));
            return;
        }
    };
    app.protect.incidents_seq += 1;
    let seq = app.protect.incidents_seq;
    let written = Arc::clone(&app.protect.incidents_written);
    let store = host.store.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                write_if_newer(&written, seq, || {
                    store
                        .set_kv(BLUE_INCIDENTS_KV, &raw, now_ms())
                        .map_err(|e| e.to_string())
                })
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| {
            if let Err(e) = res {
                app.toast(Tone::Danger, format!("Failed to save incidents: {e}"));
            }
        },
    );
}

/// Runs `write` for edit number `seq` unless a later edit has already been written, so
/// saves that finish out of order never leave an older list in the store.
pub(super) fn write_if_newer(
    written: &Mutex<u64>,
    seq: u64,
    write: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    let mut last = written
        .lock()
        .map_err(|_| "an earlier save failed midway".to_string())?;
    if *last > seq {
        return Ok(());
    }
    write()?;
    *last = seq;
    Ok(())
}

/// "8 shown", or "120 of 300 shown" when a list stops at `cap`.
pub(super) fn shown_count(total: usize, cap: usize) -> String {
    if total > cap {
        format!("{cap} of {total} shown")
    } else {
        format!("{total} shown")
    }
}

pub(super) fn status_tone(status: &str) -> Tone {
    match status.trim().to_ascii_lowercase().as_str() {
        "resolved" => Tone::Success,
        "contained" => Tone::Accent,
        "investigating" => Tone::Warning,
        _ => Tone::Danger,
    }
}

pub(super) fn open_incidents_panel(act: &mut Act) {
    act.open_panel(
        "protect-blue-incidents",
        OpenOptions::new()
            .title("Import AutoBot Blue /incidents JSON")
            .extensions(["json"]),
    );
}

/// Adds the incident the new-incident form holds and shows it.
pub(super) fn create_incident(s: &mut App) {
    let title = s.protect.new_inc_title.trim().to_string();
    if title.is_empty() {
        return;
    }
    let ts = now_ms();
    let id = format!("inc-{ts}");
    let severity = SEVERITY_LABELS
        .get(s.protect.new_inc_sev_idx)
        .copied()
        .unwrap_or("High")
        .to_string();
    let status = INCIDENT_STATUS_LABELS
        .get(s.protect.new_inc_status_idx)
        .copied()
        .unwrap_or("Open")
        .to_string();
    let inc = BlueIncident {
        id: id.clone(),
        title,
        severity,
        status: status.clone(),
        iocs: s.protect.new_inc_iocs.trim().to_string(),
        containment_notes: s.protect.new_inc_notes.trim().to_string(),
        created_at_ms: ts,
        timeline: vec![IncidentTimelineEntry {
            timestamp_ms: ts,
            note: format!("Incident created (status: {status})."),
        }],
    };
    s.protect.incidents.insert(0, inc);
    s.protect.selected_incident_id = Some(id);
    s.protect.inc_creating = false;
    s.protect.new_inc_title.clear();
    s.protect.new_inc_iocs.clear();
    s.protect.new_inc_notes.clear();
    persist_blue_incidents(s);
    s.toast(Tone::Success, "Incident added to the triage queue.");
}

pub(super) fn view_blue_incidents(app: &App, cx: &Cx, size: Size, pane_w: f32) -> El<App> {
    let t = cx.theme();
    let st = &app.protect;
    let ink = grid::Ink::under_strip(t, ui::Surface::Island);

    let search_w = if size == Size::Compact { 150.0 } else { 220.0 };
    let mut bar = ui::toolbar("protect-blue-toolbar", pane_w).start(Item::new(
        ui::field(
            cx,
            "protect-blue-search",
            "Search incidents or IOCs",
            st.incident_search.clone(),
        )
        .placeholder(if size == Size::Compact {
            "Search incidents"
        } else {
            "Search incidents or IOCs"
        })
        .on_change(|s: &mut App, _, v| s.protect.incident_search = v)
        .build(cx)
        .w(search_w),
        search_w,
    ));
    let sev_chip = |key: String, words: &'static str, sev: Option<&'static str>, priority: u8| {
        let on = match sev {
            None => st.incident_filter_sev.is_none(),
            Some(v) => st
                .incident_filter_sev
                .as_deref()
                .is_some_and(|x| x.eq_ignore_ascii_case(v)),
        };
        let set = move |s: &mut App| s.protect.incident_filter_sev = sev.map(str::to_string);
        let item = Item::new(
            filter_chip(cx, &key, words, on, set),
            filter_chip_w(cx, words),
        );
        if on || sev.is_none() {
            item
        } else {
            item.fold(
                priority,
                MenuOption::new(words).on_press(move |s: &mut App, _| set(s)),
            )
        }
    };
    bar = bar.start(sev_chip("protect-blue-sev-all".to_string(), "All", None, 0));
    for (at, sev) in SEVERITY_LABELS.into_iter().enumerate() {
        let priority = u8::try_from(SEVERITY_LABELS.len() - at).unwrap_or(1);
        bar = bar.start(sev_chip(
            format!("protect-blue-sev-{sev}"),
            sev,
            Some(sev),
            priority,
        ));
    }
    let bar = bar
        .more(
            MenuOption::new("Import incidents JSON…").on_press(|_s, act| open_incidents_panel(act)),
        )
        .build(app, cx);

    let needle = st.incident_search.trim().to_ascii_lowercase();
    let visible: Vec<&BlueIncident> = st
        .incidents
        .iter()
        .filter(|i| {
            let sev_ok = st
                .incident_filter_sev
                .as_deref()
                .is_none_or(|f| i.severity.eq_ignore_ascii_case(f));
            let text_ok = needle.is_empty()
                || i.title.to_ascii_lowercase().contains(&needle)
                || i.iocs.to_ascii_lowercase().contains(&needle)
                || i.id.to_ascii_lowercase().contains(&needle);
            sev_ok && text_ok
        })
        .collect();
    let selected = st
        .selected_incident_id
        .as_deref()
        .and_then(|id| visible.iter().copied().find(|i| i.id == id))
        .or_else(|| visible.first().copied());

    let split = ui::split(
        "protect-blue-split",
        "Drag to resize",
        &st.splits.get("protect-blue-split"),
        app.body_span(cx, Pane::Protect),
    )
    .master(size);
    let layout = split.layout();
    let list_w = layout.first.0;
    let detail_size = Size::of(layout.second.0);
    let cols = [
        Col::fill("Incident", 120.0),
        Col::text("Severity", 80.0).drops(1),
        Col::text("Status", 104.0),
    ];
    let table = grid::Table::new(&ink, &cols).fit(list_w);
    let rows: Vec<El<App>> = visible
        .iter()
        .map(|inc| {
            let chosen = !st.inc_creating && selected.is_some_and(|s| s.id == inc.id);
            let iid = inc.id.clone();
            table
                .row(
                    chosen,
                    [
                        Some(
                            grid::words(&ink, inc.title.as_str(), ink.strong)
                                .tooltip(inc.id.clone()),
                        ),
                        Some(grid::words(
                            &ink,
                            inc.severity.clone(),
                            ui::tool::tone_ink(t, ui::tool::severity_tone(&inc.severity)),
                        )),
                        Some(grid::words(
                            &ink,
                            inc.status.clone(),
                            ui::tool::tone_ink(t, status_tone(&inc.status)),
                        )),
                    ],
                )
                .key(format!("protect-blue-item-{}", inc.id))
                .label(inc.title.clone())
                .cursor(Cursor::Pointer)
                .on_press(move |s: &mut App| {
                    s.protect.selected_incident_id = Some(iid.clone());
                    s.protect.inc_creating = false;
                })
        })
        .collect();
    let list = if visible.is_empty() {
        ui::empty_state(
            cx,
            "protect-blue-empty",
            if st.incidents.is_empty() {
                "No incidents yet"
            } else {
                "No incidents match"
            },
            Some("New incident adds one; Import reads a saved Blue monitor file."),
            Some(
                ui::button(cx, "protect-blue-new-empty", "New incident", Kind::Quiet)
                    .icon(Builtin::Plus)
                    .on_press(|s: &mut App, _| s.protect.inc_creating = true)
                    .build(cx),
            ),
        )
    } else {
        table.body(
            cx,
            "protect-blue-table",
            "protect-blue-list",
            rows,
            Some(ui::count_label(visible.len(), "incident", "incidents")),
        )
    };
    let master = ui::part("protect-blue-left")
        .bar(table.strip(t, "protect-blue-left-strip"))
        .body([list])
        .build(t);

    let (detail_title, detail_body) = if st.inc_creating {
        ("New incident", view_new_incident(app, cx))
    } else {
        match selected {
            Some(inc) => ("Incident", view_incident_detail(app, cx, detail_size, inc)),
            None => (
                "Incident",
                ui::empty_state(
                    cx,
                    "protect-blue-detail-empty",
                    "No incident chosen",
                    Some("Choose an incident to triage it."),
                    None,
                ),
            ),
        }
    };
    let detail = ui::part("protect-blue-detail-part")
        .title(detail_title)
        .body([detail_body])
        .build(t);

    col()
        .key("protect-blue-body")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(bar)
        .children(
            st.incidents_error
                .as_ref()
                .map(|err| incidents_error_notice(cx, err)),
        )
        .child(
            split
                .build(cx, master, detail, |s| {
                    s.protect.splits.at("protect-blue-split")
                })
                .grow(1.0)
                .h(0.0),
        )
        .children(dialogs(app, cx))
}

/// The confirmations the section has open: giving up the saved list that could not be read,
/// and deleting an incident.
fn dialogs(app: &App, cx: &Cx) -> Vec<El<App>> {
    let st = &app.protect;
    let t = cx.theme();
    if st.incidents_discard_confirm {
        return ui::dialog("protect-blue-discard", "Discard the saved list?")
            .field(
                ui::text::body(
                    t,
                    "The saved incident list is replaced by the list shown here and cannot be recovered.",
                )
                .w_full(),
            )
            .danger(true)
            .primary("Discard", |s: &mut App, _| {
                s.protect.discard_saved_incidents();
                persist_blue_incidents(s);
            })
            .on_dismiss(|s: &mut App, _| s.protect.incidents_discard_confirm = false)
            .build(cx);
    }
    let Some(id) = st.incident_delete.clone() else {
        return Vec::new();
    };
    let title = st
        .incidents
        .iter()
        .find(|i| i.id == id)
        .map_or_else(|| id.clone(), |i| i.title.clone());
    ui::dialog("protect-blue-delete-dialog", "Delete incident?")
        .field(
            ui::text::body(
                t,
                format!("{title} and its timeline are removed. This cannot be undone."),
            )
            .w_full(),
        )
        .danger(true)
        .primary("Delete", move |s: &mut App, _| {
            s.protect.incident_delete = None;
            s.protect.incidents.retain(|x| x.id != id);
            s.protect.selected_incident_id = s.protect.incidents.first().map(|x| x.id.clone());
            persist_blue_incidents(s);
        })
        .on_dismiss(|s: &mut App, _| s.protect.incident_delete = None)
        .build(cx)
}

/// The saved incidents could not be read: say so, and offer to read them again or, once
/// confirmed, to give them up so changes save again.
pub(super) fn incidents_error_notice(cx: &Cx, err: &str) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let words =
        format!("The saved incidents could not be read, so changes here are not saved: {err}");
    let actions = [
        ui::button(cx, "protect-blue-reload", "Reload", Kind::Quiet)
            .on_press(|s: &mut App, _| load_blue_incidents(s))
            .build(cx),
        ui::button(
            cx,
            "protect-blue-discard",
            "Discard saved list…",
            Kind::Quiet,
        )
        .on_press(|s: &mut App, _| s.protect.incidents_discard_confirm = true)
        .build(cx),
    ];
    col().key("protect-blue-load-error").w_full().child(
        row()
            .w_full()
            .pad_xy(tk.inset, tk.gap)
            .gap(tk.gap)
            .align(Align::Center)
            .child(
                ui::text::body(t, words)
                    .color(t.colors.danger)
                    .min_w(0.0)
                    .grow(1.0),
            )
            .children(actions),
    )
}

pub(super) fn view_new_incident(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.protect;
    let rows = [
        form::field(
            cx,
            "protect-blue-new-title-field",
            "Title",
            ui::field(
                cx,
                "protect-blue-new-title",
                "Incident title",
                st.new_inc_title.clone(),
            )
            .placeholder("Credential use from an unknown host")
            .on_change(|s: &mut App, _, v| s.protect.new_inc_title = v)
            .build(cx)
            .w(260.0),
        ),
        form::field(
            cx,
            "protect-blue-new-sev-field",
            "Severity",
            ui::select("protect-blue-new-sev", "Severity")
                .options(SEVERITY_LABELS)
                .selected(Some(st.new_inc_sev_idx))
                .open(st.open == Some(OpenMenu::NewIncidentSeverity))
                .on_open(|s: &mut App, o| {
                    s.protect.open = o.then_some(OpenMenu::NewIncidentSeverity)
                })
                .on_choose(|s, idx| {
                    s.protect.new_inc_sev_idx = idx;
                    s.protect.open = None;
                })
                .build(cx),
        ),
        form::field(
            cx,
            "protect-blue-new-status-field",
            "Status",
            ui::select("protect-blue-new-status", "Status")
                .options(INCIDENT_STATUS_LABELS)
                .selected(Some(st.new_inc_status_idx))
                .open(st.open == Some(OpenMenu::NewIncidentStatus))
                .on_open(|s: &mut App, o| s.protect.open = o.then_some(OpenMenu::NewIncidentStatus))
                .on_choose(|s, idx| {
                    s.protect.new_inc_status_idx = idx;
                    s.protect.open = None;
                })
                .build(cx),
        ),
        form::field(
            cx,
            "protect-blue-new-iocs-field",
            "Indicators",
            ui::field(
                cx,
                "protect-blue-new-iocs",
                "Indicators",
                st.new_inc_iocs.clone(),
            )
            .placeholder("203.0.113.7")
            .on_change(|s: &mut App, _, v| s.protect.new_inc_iocs = v)
            .build(cx)
            .w(260.0),
        ),
        form::field(
            cx,
            "protect-blue-new-notes-field",
            "Containment notes",
            ui::text_area(
                "protect-blue-new-notes",
                "Containment notes",
                st.new_inc_notes.clone(),
            )
            .placeholder("What was done to contain it…")
            .on_change(|s: &mut App, _, v| s.protect.new_inc_notes = v)
            .build(cx),
        ),
        row()
            .key("protect-blue-new-actions")
            .w_full()
            .gap(tk.gap)
            .child(el().grow(1.0))
            .child({
                let off = st.new_inc_title.trim().is_empty();
                ui::button_row("protect-blue-new-group")
                    .button("protect-blue-new-cancel", "Cancel", Kind::Quiet, |b| {
                        b.on_press(|s: &mut App, _| s.protect.inc_creating = false)
                    })
                    .button(
                        "protect-blue-create",
                        "Create incident",
                        Kind::Primary,
                        move |b| {
                            b.disabled(off)
                                .on_press(|s: &mut App, _| create_incident(s))
                        },
                    )
                    .build(cx)
            }),
    ];
    col()
        .key("protect-blue-new-form")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "protect-blue-new-scroll", ui::Surface::Island)
        .pad_xy(tk.inset, tk.inset)
        .gap(tk.gap)
        .child(ui::text::title(t, "New incident"))
        .children(rows)
}

pub(super) fn view_incident_detail(app: &App, cx: &Cx, size: Size, inc: &BlueIncident) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.protect;
    let sev_idx = SEVERITY_LABELS
        .iter()
        .position(|s| s.eq_ignore_ascii_case(&inc.severity))
        .unwrap_or(2);
    let status_idx = INCIDENT_STATUS_LABELS
        .iter()
        .position(|s| s.eq_ignore_ascii_case(&inc.status))
        .unwrap_or(0);
    let (id_sev, id_stat, id_iocs, id_notes, id_tl, id_del) = (
        inc.id.clone(),
        inc.id.clone(),
        inc.id.clone(),
        inc.id.clone(),
        inc.id.clone(),
        inc.id.clone(),
    );

    let head = row()
        .w_full()
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            col()
                .min_w(0.0)
                .grow(1.0)
                .gap(space::XXS)
                .child(ui::text::title(t, inc.title.as_str()).tooltip(inc.title.clone()))
                .child(ui::text::data_muted(t, inc.id.as_str())),
        )
        .child(
            ui::icon_button(cx, "protect-blue-delete", "Delete incident", Builtin::Trash)
                .on_press(move |s: &mut App, _| s.protect.incident_delete = Some(id_del.clone()))
                .build(cx)
                .tooltip("Delete incident"),
        );

    let triage = [
        form::row(
            cx,
            "protect-blue-sev-row",
            size,
            "Severity",
            "",
            ui::select("protect-blue-edit-sev", "Incident severity")
                .options(SEVERITY_LABELS)
                .selected(Some(sev_idx))
                .open(st.open == Some(OpenMenu::EditIncidentSeverity))
                .on_open(|s: &mut App, o| {
                    s.protect.open = o.then_some(OpenMenu::EditIncidentSeverity)
                })
                .on_choose(move |s, idx| {
                    s.protect.open = None;
                    let new_sev = SEVERITY_LABELS.get(idx).copied().unwrap_or("Medium");
                    if let Some(item) = s
                        .protect
                        .incidents
                        .iter_mut()
                        .find(|x| x.id == id_sev && x.severity != new_sev)
                    {
                        item.severity = new_sev.to_string();
                        item.timeline.push(IncidentTimelineEntry {
                            timestamp_ms: now_ms(),
                            note: format!("Severity updated to {new_sev}."),
                        });
                    }
                    persist_blue_incidents(s);
                })
                .build(cx),
        ),
        form::row(
            cx,
            "protect-blue-status-row",
            size,
            "Status",
            "",
            ui::select("protect-blue-edit-status", "Incident status")
                .options(INCIDENT_STATUS_LABELS)
                .selected(Some(status_idx))
                .open(st.open == Some(OpenMenu::EditIncidentStatus))
                .on_open(|s: &mut App, o| {
                    s.protect.open = o.then_some(OpenMenu::EditIncidentStatus)
                })
                .on_choose(move |s, idx| {
                    s.protect.open = None;
                    let new_stat = INCIDENT_STATUS_LABELS.get(idx).copied().unwrap_or("Open");
                    if let Some(item) = s
                        .protect
                        .incidents
                        .iter_mut()
                        .find(|x| x.id == id_stat && x.status != new_stat)
                    {
                        item.status = new_stat.to_string();
                        item.timeline.push(IncidentTimelineEntry {
                            timestamp_ms: now_ms(),
                            note: format!("Status transitioned to {new_stat}."),
                        });
                    }
                    persist_blue_incidents(s);
                })
                .build(cx),
        ),
        form::row(
            cx,
            "protect-blue-iocs-row",
            size,
            "Indicators",
            "IPs, domains, hashes or principals.",
            ui::field(
                cx,
                "protect-blue-iocs-field",
                "Indicators",
                inc.iocs.clone(),
            )
            .on_change(move |s: &mut App, _, v| {
                if let Some(item) = s.protect.incidents.iter_mut().find(|x| x.id == id_iocs) {
                    item.iocs = v;
                }
                persist_blue_incidents(s);
            })
            .build(cx)
            .w(260.0),
        ),
        form::stacked(
            cx,
            "protect-blue-notes-row",
            "Containment notes",
            "",
            ui::text_area(
                "protect-blue-containment",
                "Containment notes",
                inc.containment_notes.clone(),
            )
            .on_change(move |s: &mut App, _, v| {
                if let Some(item) = s.protect.incidents.iter_mut().find(|x| x.id == id_notes) {
                    item.containment_notes = v;
                }
                persist_blue_incidents(s);
            })
            .build(cx),
        ),
    ];

    let mut timeline = vec![
        row()
            .key("protect-blue-tl-add-row")
            .w_full()
            .pad_xy(0.0, tk.block)
            .gap(tk.gap)
            .align(Align::Center)
            .child(
                ui::field(
                    cx,
                    "protect-blue-tl-input",
                    "Timeline entry",
                    st.timeline_draft.clone(),
                )
                .placeholder("What happened")
                .on_change(|s: &mut App, _, v| s.protect.timeline_draft = v)
                .build(cx)
                .w(0.0)
                .min_w(0.0)
                .grow(1.0),
            )
            .child(
                ui::button(cx, "protect-blue-tl-add", "Add", Kind::Quiet)
                    .disabled(st.timeline_draft.trim().is_empty())
                    .on_press(move |s: &mut App, _| {
                        let note = s.protect.timeline_draft.trim().to_string();
                        if note.is_empty() {
                            return;
                        }
                        if let Some(item) = s.protect.incidents.iter_mut().find(|x| x.id == id_tl) {
                            item.timeline.push(IncidentTimelineEntry {
                                timestamp_ms: now_ms(),
                                note,
                            });
                        }
                        s.protect.timeline_draft.clear();
                        persist_blue_incidents(s);
                    })
                    .build(cx),
            ),
    ];
    for (idx, ev) in inc.timeline.iter().rev().enumerate() {
        timeline.push(
            row()
                .key(format!("protect-blue-tl-{idx}"))
                .w_full()
                .pad_xy(0.0, tk.gap)
                .gap(tk.block)
                .child(ui::text::data_muted(t, ui::utc_stamp(ev.timestamp_ms)).shrink(0.0))
                .child(ui::text::body(t, ev.note.as_str()).min_w(0.0).grow(1.0)),
        );
    }

    col()
        .key("protect-blue-detail")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "protect-blue-detail-scroll", ui::Surface::Island)
        .pad_xy(tk.inset, tk.inset)
        .gap(space::XL)
        .child(head)
        .child(form::section(
            cx,
            "protect-blue-triage",
            "Triage",
            None,
            triage,
        ))
        .child(form::section(
            cx,
            "protect-blue-timeline",
            "Timeline",
            Some(&format!(
                "{}, newest first.",
                ui::count_label(inc.timeline.len(), "entry", "entries")
            )),
            timeline,
        ))
}
