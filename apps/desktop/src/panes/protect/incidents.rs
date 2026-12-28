use super::*;

pub(super) const BLUE_INCIDENTS_KV: &str = "blue_incidents_v1";

pub(super) const MAX_BLUE_INCIDENT_BYTES: u64 = 2 * 1024 * 1024;

pub(super) const SEVERITY_LABELS: [&str; 4] = ["Critical", "High", "Medium", "Low"];

pub(super) const INCIDENT_STATUS_LABELS: [&str; 4] =
    ["Open", "Investigating", "Contained", "Resolved"];

/// A stored severity (an incident's or a scan hit's) in the window's words. One the app does not
/// know reads as it is stored, capitalized.
pub(super) fn severity_words(words: &weft::Strings, stored: &str) -> String {
    let key = match stored.trim().to_ascii_lowercase().as_str() {
        "critical" => "protect.sev.critical",
        "high" => "protect.sev.high",
        "medium" => "protect.sev.medium",
        "low" => "protect.sev.low",
        "info" => "protect.sev.info",
        other => return ui::text::capitalize(other),
    };
    words.get(key).to_string()
}

/// A stored incident status in the window's words.
fn status_words(words: &weft::Strings, stored: &str) -> String {
    let key = match stored {
        "Open" => "protect.blue.status.open",
        "Investigating" => "protect.blue.status.investigating",
        "Contained" => "protect.blue.status.contained",
        "Resolved" => "protect.blue.status.resolved",
        other => return other.to_string(),
    };
    words.get(key).to_string()
}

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
pub fn parse_blue_incidents_json(raw: &str) -> Result<Vec<BlueIncident>, FileError> {
    if raw.len() as u64 > MAX_BLUE_INCIDENT_BYTES {
        return Err(FileError::Said("protect.file.too_large_incidents"));
    }
    let val: serde_json::Value =
        serde_json::from_str(raw).map_err(|_| FileError::Said("protect.file.bad_json"))?;
    let list = val
        .get("incidents")
        .and_then(|v| v.as_array())
        .ok_or(FileError::Said("protect.file.no_array"))?;
    if list.len() > 100 {
        return Err(FileError::Said("protect.file.too_many"));
    }
    let ts = now_ms();
    let mut out = Vec::with_capacity(list.len());
    for (idx, row) in list.iter().enumerate() {
        let obj = row.as_object().ok_or(FileError::Row(idx + 1))?;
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

fn load_error_words(app: &App, err: &LoadError) -> String {
    err.say(|why| app.format("protect.blue.bad_saved", &[("error", why)]))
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
            if app.protect.take_loaded_incidents(res).is_err() {
                let words = app.protect.incidents_error.as_ref().map(|e| {
                    app.format(
                        "protect.blue.load_failed",
                        &[("error", &load_error_words(app, e))],
                    )
                });
                if let Some(words) = words {
                    app.toast(Tone::Danger, words);
                }
            }
        },
    );
}

pub(super) fn persist_blue_incidents(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    if let Some(err) = app.protect.incidents_save_blocked() {
        let err = load_error_words(app, err);
        let msg = app.format("protect.blue.not_saved", &[("error", &err)]);
        app.toast(Tone::Danger, msg);
        return;
    }
    let raw = match serde_json::to_string(&app.protect.incidents) {
        Ok(raw) => raw,
        Err(e) => {
            let words = app.format("protect.blue.save_failed", &[("error", &e)]);
            app.toast(Tone::Danger, words);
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
                let words = app.format("protect.blue.save_failed", &[("error", &e)]);
                app.toast(Tone::Danger, words);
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
pub(super) fn shown_count(app: &App, total: usize, cap: usize) -> String {
    if total > cap {
        app.format("protect.shown.of", &[("shown", &cap), ("total", &total)])
    } else {
        app.format("protect.shown.all", &[("total", &total)])
    }
}

pub(super) fn open_incidents_panel(app: &App, act: &mut Act) {
    act.open_panel(
        "protect-blue-incidents",
        OpenOptions::new()
            .title(app.text("protect.blue.import_title"))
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
    s.toast(Tone::Success, s.text("protect.blue.added"));
}

/// The incidents the search and the severity filter let through.
fn visible_incidents(st: &State) -> Vec<&BlueIncident> {
    let needle = st.incident_search.trim().to_ascii_lowercase();
    st.incidents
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
        .collect()
}

/// Search, the severity filter, the count, import, and New incident.
pub(super) fn header_tools(
    app: &App,
    cx: &Cx,
    mut tools: ui::HeaderTools<App>,
) -> ui::HeaderTools<App> {
    let st = &app.protect;
    if !st.incidents.is_empty() {
        let panel = (st.open == Some(OpenMenu::IncidentFilter)).then(|| {
            let tk = Tokens::of(cx.theme());
            let chips = std::iter::once(None)
                .chain(SEVERITY_LABELS.into_iter().map(Some))
                .map(|sev: Option<&'static str>| {
                    let words = sev.map_or_else(
                        || cx.text("ui.all").to_string(),
                        |v| severity_words(cx.strings(), v),
                    );
                    let on = match sev {
                        None => st.incident_filter_sev.is_none(),
                        Some(v) => st
                            .incident_filter_sev
                            .as_deref()
                            .is_some_and(|x| x.eq_ignore_ascii_case(v)),
                    };
                    let key = sev.map_or_else(
                        || "protect-blue-sev-all".to_string(),
                        |v| format!("protect-blue-sev-{v}"),
                    );
                    filter_chip(cx, &key, &words, on, move |s| {
                        s.protect.incident_filter_sev = sev.map(str::to_string);
                    })
                });
            ui::popover_panel(
                "protect-blue-filter-panel",
                "protect-blue-filter",
                cx.text("protect.secrets.col.severity"),
            )
            .width(320.0)
            .child(weft::wrap_row().w_full().gap(tk.gap).children(chips))
            .on_reset(st.incident_filter_sev.is_some(), |s: &mut App, _| {
                s.protect.incident_filter_sev = None
            })
            .on_close(|s: &mut App, _| s.protect.open = None)
            .build(cx)
        });
        tools = tools
            .search(
                "protect-blue-search",
                cx.text("protect.blue.search"),
                &st.incident_search,
                |s: &mut App, v| s.protect.incident_search = v,
            )
            .count({
                let n = visible_incidents(st).len();
                cx.plural("protect.count.incident", n as f64, &[("count", &n)])
            })
            .filter(
                "protect-blue-filter",
                usize::from(st.incident_filter_sev.is_some()),
                |s, open| s.protect.open = open.then_some(OpenMenu::IncidentFilter),
                panel,
            );
    }
    tools
        .tool(
            "protect-blue-import",
            cx.text("protect.blue.import"),
            Builtin::Upload,
            false,
            |s, act| open_incidents_panel(s, act),
        )
        .primary(
            "protect-blue-new",
            cx.text("protect.blue.new"),
            Some(Builtin::Plus),
            false,
            |s, _| s.protect.inc_creating = true,
        )
}

pub(super) fn view_blue_incidents(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let st = &app.protect;
    let notice = st
        .incidents_error
        .as_ref()
        .map(|err| incidents_error_notice(cx, err));
    let page = |body: El<App>| {
        col()
            .key("protect-blue-body")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .children(notice)
            .child(body)
            .children(dialogs(app, cx))
    };

    // With nothing to list: the new form alone, else the one scene.
    if st.incidents.is_empty() {
        return page(if st.inc_creating {
            view_new_incident(app, cx)
        } else {
            ui::empty_state(
                cx,
                "protect-blue-empty",
                cx.text("protect.blue.empty.title"),
                Some(cx.text("protect.blue.empty.body")),
                Some(
                    ui::button(
                        cx,
                        "protect-blue-new-empty",
                        cx.text("protect.blue.new"),
                        Kind::Quiet,
                    )
                    .icon(Builtin::Plus)
                    .on_press(|s: &mut App, _| s.protect.inc_creating = true)
                    .build(cx),
                ),
            )
            .grow(1.0)
            .h(0.0)
        });
    }

    let visible = visible_incidents(st);
    let selected = st
        .selected_incident_id
        .as_deref()
        .and_then(|id| visible.iter().copied().find(|i| i.id == id))
        .or_else(|| visible.first().copied());

    let (width, body_h) = app.body_box(cx, Pane::Protect);
    let split = ui::master_detail(
        "protect-blue-split",
        cx.text("protect.drag_resize"),
        &st.splits.get("protect-blue-split"),
        (width, body_h),
    );
    let detail_size = Size::of(split.layout().second.0);
    let rows = visible.iter().map(|inc| {
        let chosen = !st.inc_creating && selected.is_some_and(|s| s.id == inc.id);
        let iid = inc.id.clone();
        ui::rail_row(format!("protect-blue-item-{}", inc.id), inc.title.clone())
            .detail(status_words(cx.strings(), &inc.status))
            .trail(
                ui::text::label(t, severity_words(cx.strings(), &inc.severity))
                    .color(ui::tool::tone_ink(
                        t,
                        ui::tool::severity_tone(&inc.severity),
                    ))
                    .shrink(0.0),
            )
            .selected(chosen)
            .on_press(move |s: &mut App, _| {
                s.protect.selected_incident_id = Some(iid.clone());
                s.protect.inc_creating = false;
            })
    });
    let list: El<App> = if visible.is_empty() {
        ui::empty_state(
            cx,
            "protect-blue-empty",
            cx.text("protect.blue.no_match.title"),
            Some(cx.text("protect.blue.no_match.body")),
            None,
        )
    } else {
        ui::rail_list(cx, "protect-blue-table", cx.text("protect.blue.list"), rows)
    };
    let master = col().key("protect-blue-left").w_full().h_full().child(list);

    let detail = if st.inc_creating {
        ui::part("protect-blue-detail-part")
            .title(cx.text("protect.blue.new"))
            .body([view_new_incident(app, cx)])
            .build(t)
    } else {
        match selected {
            Some(inc) => ui::part("protect-blue-detail-part")
                .title(cx.text("protect.blue.incident"))
                .body([view_incident_detail(app, cx, detail_size, inc)])
                .build(t),
            None => ui::empty_state(
                cx,
                "protect-blue-detail-empty",
                cx.text("protect.blue.none.title"),
                Some(cx.text("protect.blue.none.body")),
                None,
            ),
        }
    };

    page(
        split
            .build(cx, master, detail.grow(1.0).h(0.0), |s| {
                s.protect.splits.at("protect-blue-split")
            })
            .w_full()
            .grow(1.0)
            .h(0.0),
    )
}

/// The confirmations the section has open: giving up the saved list that could not be read,
/// and deleting an incident.
fn dialogs(app: &App, cx: &Cx) -> Vec<El<App>> {
    let st = &app.protect;
    let t = cx.theme();
    if st.incidents_discard_confirm {
        return ui::dialog(
            "protect-blue-discard",
            cx.text("protect.blue.discard.title"),
        )
        .field(ui::text::body(t, cx.text("protect.blue.discard.body")).w_full())
        .danger(true)
        .primary(cx.text("protect.blue.discard.ok"), |s: &mut App, _| {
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
    ui::dialog(
        "protect-blue-delete-dialog",
        cx.text("protect.blue.delete.title"),
    )
    .field(
        ui::text::body(
            t,
            cx.format("protect.blue.delete.body", &[("title", &title)]),
        )
        .w_full(),
    )
    .danger(true)
    .primary(cx.text("ui.delete"), move |s: &mut App, _| {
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
fn incidents_error_notice(cx: &Cx, err: &LoadError) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let words = cx.format(
        "protect.blue.unreadable",
        &[(
            "error",
            &err.say(|why| cx.format("protect.blue.bad_saved", &[("error", why)])),
        )],
    );
    let actions = [
        ui::button(
            cx,
            "protect-blue-reload",
            cx.text("protect.blue.reload"),
            Kind::Quiet,
        )
        .on_press(|s: &mut App, _| load_blue_incidents(s))
        .build(cx),
        ui::button(
            cx,
            "protect-blue-discard",
            cx.text("protect.blue.discard.button"),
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
    let width = app.body_box(cx, Pane::Protect).0;
    let inner = width.min(form::COLUMN_W) - 4.0 * tk.inset;
    let fields = vec![
        (
            form::Width::Full,
            form::field(
                cx,
                "protect-blue-new-title-field",
                cx.text("protect.blue.title"),
                ui::field(
                    cx,
                    "protect-blue-new-title",
                    cx.text("protect.blue.title_label"),
                    st.new_inc_title.clone(),
                )
                .placeholder(cx.text("protect.blue.title_placeholder"))
                .on_change(|s: &mut App, _, v| s.protect.new_inc_title = v)
                .build(cx)
                .w_full(),
            ),
        ),
        (
            form::Width::Short,
            form::field(
                cx,
                "protect-blue-new-sev-field",
                cx.text("protect.secrets.col.severity"),
                ui::select(
                    "protect-blue-new-sev",
                    cx.text("protect.secrets.col.severity"),
                )
                .options(SEVERITY_LABELS.map(|s| severity_words(cx.strings(), s)))
                .selected(Some(st.new_inc_sev_idx))
                .open(st.open == Some(OpenMenu::NewIncidentSeverity))
                .on_open(|s: &mut App, o| {
                    s.protect.open = o.then_some(OpenMenu::NewIncidentSeverity)
                })
                .on_choose(|s, idx| {
                    s.protect.new_inc_sev_idx = idx;
                    s.protect.open = None;
                })
                .build(cx)
                .w_full(),
            ),
        ),
        (
            form::Width::Short,
            form::field(
                cx,
                "protect-blue-new-status-field",
                cx.text("ui.status"),
                ui::select("protect-blue-new-status", cx.text("ui.status"))
                    .options(INCIDENT_STATUS_LABELS.map(|s| status_words(cx.strings(), s)))
                    .selected(Some(st.new_inc_status_idx))
                    .open(st.open == Some(OpenMenu::NewIncidentStatus))
                    .on_open(|s: &mut App, o| {
                        s.protect.open = o.then_some(OpenMenu::NewIncidentStatus)
                    })
                    .on_choose(|s, idx| {
                        s.protect.new_inc_status_idx = idx;
                        s.protect.open = None;
                    })
                    .build(cx)
                    .w_full(),
            ),
        ),
        (
            form::Width::Medium,
            form::field(
                cx,
                "protect-blue-new-iocs-field",
                cx.text("protect.blue.indicators"),
                ui::field(
                    cx,
                    "protect-blue-new-iocs",
                    cx.text("protect.blue.indicators"),
                    st.new_inc_iocs.clone(),
                )
                .placeholder("203.0.113.7")
                .on_change(|s: &mut App, _, v| s.protect.new_inc_iocs = v)
                .build(cx)
                .w_full(),
            ),
        ),
        (
            form::Width::Full,
            form::field(
                cx,
                "protect-blue-new-notes-field",
                cx.text("protect.blue.notes"),
                ui::text_area(
                    "protect-blue-new-notes",
                    cx.text("protect.blue.notes"),
                    st.new_inc_notes.clone(),
                )
                .placeholder(cx.text("protect.blue.notes_placeholder"))
                .on_change(|s: &mut App, _, v| s.protect.new_inc_notes = v)
                .build(cx)
                .w_full(),
            ),
        ),
    ];
    let buttons = row()
        .key("protect-blue-new-actions")
        .w_full()
        .gap(tk.gap)
        .child(el().grow(1.0))
        .child({
            let off = st.new_inc_title.trim().is_empty();
            ui::button_row("protect-blue-new-group")
                .button(
                    "protect-blue-new-cancel",
                    cx.text("ui.cancel"),
                    Kind::Quiet,
                    |b| b.on_press(|s: &mut App, _| s.protect.inc_creating = false),
                )
                .button(
                    "protect-blue-create",
                    cx.text("protect.blue.create"),
                    Kind::Primary,
                    move |b| {
                        b.disabled(off)
                            .on_press(|s: &mut App, _| create_incident(s))
                    },
                )
                .build(cx)
        });
    col()
        .key("protect-blue-new-form")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "protect-blue-new-scroll", ui::Surface::Island)
        .align(weft::Align::Center)
        .pad_xy(tk.inset, tk.inset)
        .child(form::group(
            cx,
            "protect-blue-new",
            cx.text("protect.blue.incident"),
            None,
            [form::grid(cx, inner, fields), buttons],
        ))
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
                .child(
                    ui::text::title(t, inc.title.as_str())
                        .max_lines(3)
                        .min_w(0.0)
                        .tooltip(inc.title.clone()),
                )
                .child(ui::text::data_muted(t, inc.id.as_str())),
        )
        .child(
            ui::icon_button(
                cx,
                "protect-blue-delete",
                cx.text("protect.blue.delete"),
                Builtin::Trash,
            )
            .on_press(move |s: &mut App, _| s.protect.incident_delete = Some(id_del.clone()))
            .build(cx)
            .tooltip(cx.text("protect.blue.delete")),
        );

    let triage = [
        form::row(
            cx,
            "protect-blue-sev-row",
            size,
            cx.text("protect.secrets.col.severity"),
            "",
            ui::select(
                "protect-blue-edit-sev",
                cx.text("protect.blue.severity_label"),
            )
            .options(SEVERITY_LABELS.map(|s| severity_words(cx.strings(), s)))
            .selected(Some(sev_idx))
            .open(st.open == Some(OpenMenu::EditIncidentSeverity))
            .on_open(|s: &mut App, o| s.protect.open = o.then_some(OpenMenu::EditIncidentSeverity))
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
            cx.text("ui.status"),
            "",
            ui::select(
                "protect-blue-edit-status",
                cx.text("protect.blue.status_label"),
            )
            .options(INCIDENT_STATUS_LABELS.map(|s| status_words(cx.strings(), s)))
            .selected(Some(status_idx))
            .open(st.open == Some(OpenMenu::EditIncidentStatus))
            .on_open(|s: &mut App, o| s.protect.open = o.then_some(OpenMenu::EditIncidentStatus))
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
            cx.text("protect.blue.indicators"),
            cx.text("protect.blue.indicators_help"),
            ui::field(
                cx,
                "protect-blue-iocs-field",
                cx.text("protect.blue.indicators"),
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
            cx.text("protect.blue.notes"),
            "",
            ui::text_area(
                "protect-blue-containment",
                cx.text("protect.blue.notes"),
                inc.containment_notes.clone(),
            )
            .placeholder(cx.text("protect.blue.notes_placeholder"))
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
                    cx.text("protect.blue.tl_entry"),
                    st.timeline_draft.clone(),
                )
                .placeholder(cx.text("protect.blue.tl_placeholder"))
                .on_change(|s: &mut App, _, v| s.protect.timeline_draft = v)
                .build(cx)
                .w(0.0)
                .min_w(0.0)
                .grow(1.0),
            )
            .child(
                ui::button(cx, "protect-blue-tl-add", cx.text("ui.add"), Kind::Quiet)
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
        .align(weft::Align::Center)
        .pad_xy(tk.inset, tk.inset)
        .gap(space::XL)
        .child(head.w_full().max_w(form::COLUMN_W))
        .child(form::group(
            cx,
            "protect-blue-triage",
            cx.text("protect.blue.triage"),
            None,
            [form::rows(cx, "protect-blue-triage-rows", triage)],
        ))
        .child(form::section(
            cx,
            "protect-blue-timeline",
            cx.text("protect.blue.timeline"),
            Some(&cx.plural(
                "protect.count.entry",
                inc.timeline.len() as f64,
                &[("count", &inc.timeline.len())],
            )),
            timeline,
        ))
}
