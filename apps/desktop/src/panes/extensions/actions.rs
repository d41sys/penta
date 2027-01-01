//! What the section buttons do: load the workspace's data, save and run scripts and checks,
//! start a check run, run the bench.

use super::*;

// ---- Lifecycle & async actions -----------------------------------------------------------

pub fn opened(app: &mut App, _act: &mut Act) {
    refresh_workspace_data(app);
}

pub(super) fn refresh_workspace_data(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    plugins::refresh(app);
    let store = host.store.clone();
    let blobs = host.blobs.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                // A store read that fails is reported, not drawn as an empty list.
                let mut errors = Vec::new();
                let scripts = listed_scripts(&store).unwrap_or_else(|e| {
                    errors.push(("extensions.load.scripts", e));
                    (Vec::new(), true)
                });
                let templates = or_report(
                    &mut errors,
                    "extensions.load.templates",
                    store.list_audit_templates().map_err(|e| e.to_string()),
                );
                let mut hosts = or_report(
                    &mut errors,
                    "extensions.load.hosts",
                    store.list_traffic_hosts().map_err(|e| e.to_string()),
                );
                hosts.sort();
                let matches = load_check_matches(&store);
                let history_rows = store
                    .query_traffic(
                        &TrafficQueryFilter::default(),
                        TrafficSort::default(),
                        TrafficPage {
                            offset: 0,
                            limit: HISTORY_PICKER_LIMIT,
                        },
                    )
                    .map(|p| {
                        p.rows
                            .into_iter()
                            .map(|r| history_choice_from_record(&blobs, r.record))
                            .collect::<Vec<_>>()
                    })
                    .map_err(|e| e.to_string());
                let history_rows = or_report(&mut errors, "extensions.load.history", history_rows);
                let (_, store_plugins) = crate::panes::tools::load_registry_plugins(
                    ::plugins::resolve_registry_path().as_deref(),
                );
                let assets = store.load_asset_graph().map_err(|e| e.to_string());
                let assets = or_report(
                    &mut errors,
                    "extensions.load.technologies",
                    assets.map(|assets| assets.export_snapshot().nodes),
                );
                let seen = super::suggest::technologies(&assets);
                let registry: Vec<super::catalog::Available> = store_plugins
                    .into_iter()
                    .map(|plugin| super::catalog::Available::load(plugin, &seen))
                    .collect();
                (
                    scripts,
                    templates,
                    hosts,
                    matches,
                    history_rows,
                    registry,
                    errors,
                )
            })
            .await
            .map_err(|e| e.to_string())
        },
        |app, _, res| match res {
            Ok((scripts, templates, hosts, matches, history_rows, registry, errors)) => {
                if !errors.is_empty() {
                    app.read_failed();
                }
                for (what, error) in errors {
                    let what = app.text(what);
                    let words = app.format(
                        "extensions.load.failed",
                        &[("what", &what), ("error", &error)],
                    );
                    app.toast(Tone::Danger, words);
                }
                app.extensions.catalog.registry = registry;
                (app.extensions.scripts, app.extensions.scripts_allowed) = scripts;
                app.extensions.templates = templates;
                app.extensions.hosts = hosts;
                app.extensions.check_matches = matches;
                app.extensions.history_choices = history_rows;
                if app.extensions.chosen_templates.is_empty() {
                    let passive_ids: Vec<String> = app
                        .extensions
                        .passive_templates()
                        .into_iter()
                        .filter(|t| t.enabled)
                        .map(|t| t.id.clone())
                        .collect();
                    for id in passive_ids {
                        app.extensions.chosen_templates.insert(id);
                    }
                }
                if app.extensions.script_history_idx > app.extensions.history_choices.len() {
                    app.extensions.script_history_idx = 0;
                }
            }
            Err(err) => {
                let words = app.format("extensions.load.all_failed", &[("error", &err)]);
                app.toast(Tone::Danger, words);
            }
        },
    );
}

/// The list a store read returned, or an empty one with the failure recorded in `errors`
/// under the catalog key of what was read.
pub(super) fn or_report<T>(
    errors: &mut Vec<(&'static str, String)>,
    what: &'static str,
    res: Result<Vec<T>, String>,
) -> Vec<T> {
    res.unwrap_or_else(|e| {
        errors.push((what, e));
        Vec::new()
    })
}

// ---- Luau Script actions -----------------------------------------------------------------

pub(super) fn save_script_action(app: &mut App, as_copy: bool) {
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, app.text("extensions.workspace_closed"));
        return;
    };
    let id = if as_copy {
        None
    } else {
        app.extensions.selected_script_id.clone()
    };
    let name = if as_copy {
        format!("{} copy", app.extensions.script_name.trim())
    } else {
        app.extensions.script_name.clone()
    };
    let source = app.extensions.script_source.clone();
    // The editor as it is when the save starts: its result may only replace the editor when
    // nothing has changed since.
    let sent = SentScript {
        selected: app.extensions.selected_script_id.clone(),
        form_name: app.extensions.script_name.clone(),
        source: source.clone(),
    };
    let store = host.store.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let saved = upsert_script(&store, id, &name, source)?;
                let all = load_scripts(&store)?;
                Ok::<(ScriptRecord, Vec<ScriptRecord>), ScriptError>((saved, all))
            })
            .await
            .map_err(|e| ScriptError::Other(e.to_string()))?
        },
        move |app, _, res| match res {
            Ok((saved, all)) => script_saved(app, &sent, saved, all),
            Err(err) => {
                app.toast(Tone::Danger, err.say());
            }
        },
    );
}

/// A script save finished: the list always takes the stored records; the editor takes the
/// saved one only when it still shows what was sent.
fn script_saved(app: &mut App, sent: &SentScript, saved: ScriptRecord, all: Vec<ScriptRecord>) {
    app.extensions.scripts = all;
    if sent.still_open(&app.extensions) {
        app.extensions.select_script(Some(&saved));
    }
    let words = app.format("extensions.script.saved", &[("name", &saved.name)]);
    app.toast(Tone::Success, words);
}

/// The Luau editor at the moment a save was sent.
struct SentScript {
    selected: Option<String>,
    form_name: String,
    source: String,
}

impl SentScript {
    /// Whether the editor still shows what was sent: the same script chosen, the same name and
    /// source typed. Only then may the saved record take its place.
    fn still_open(&self, st: &State) -> bool {
        st.selected_script_id == self.selected
            && st.script_name == self.form_name
            && st.script_source == self.source
    }
}

pub(super) fn delete_script_action(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let Some(id) = app.extensions.selected_script_id.clone() else {
        return;
    };
    let store = host.store.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                delete_script(&store, &id)?;
                listed_scripts(&store)
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok(listed) => {
                (app.extensions.scripts, app.extensions.scripts_allowed) = listed;
                app.extensions.select_script(None);
                app.toast(Tone::Neutral, app.text("extensions.script.deleted"));
            }
            Err(err) => {
                let words = app.format("extensions.script.delete_failed", &[("error", &err)]);
                app.toast(Tone::Danger, words);
            }
        },
    );
}

pub(super) fn run_script_action(app: &mut App) {
    if app.extensions.script_running.is_some() {
        return;
    }
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, app.text("extensions.workspace_closed"));
        return;
    };
    let Some(ui) = app.ui.clone() else {
        return;
    };
    let source = app.extensions.script_source.clone();
    let entry = match app.extensions.script_entry.trim() {
        "" => "run".to_string(),
        entry => entry.to_string(),
    };
    let exchange = app.extensions.selected_exchange();
    let selected = app.extensions.selected_script_id.clone();

    app.extensions.script_runs += 1;
    let run = app.extensions.script_runs;
    let cancel = ScriptCancel::default();
    app.extensions.script_running = Some((run, cancel.clone()));
    app.extensions.script_result = None;
    app.extensions.script_log.clear();

    let (store, blobs, bus) = (host.store.clone(), host.blobs.clone(), host.bus.clone());
    let scope = Arc::clone(&host.scope);
    let traffic = host.traffic();
    let view = workspace_view(&host.workspace_dir);
    let words = crate::i18n::words();
    let epoch = app.workspace_epoch;
    app.spawn(
        async move {
            let (saved, allowed) = listed_scripts(&store)?;
            // Also the same text under another name, so that a copy does not slip past.
            if !allowed
                && saved
                    .iter()
                    .any(|s| Some(&s.id) == selected.as_ref() || s.source == source)
            {
                return Err(words.get("extensions.script.not_allowed").to_string());
            }
            let message = match exchange {
                Some(id) => {
                    let record = store
                        .get_traffic_by_id(id)
                        .map_err(|e| e.to_string())?
                        .ok_or_else(|| words.get("extensions.script.gone").to_string())?;
                    Some(script_message(&record, &blobs))
                }
                None => None,
            };
            let pipeline = traffic.controls().await?;
            let policy = scope.lock().await.for_operator();
            let script_host = ScriptHost {
                store,
                blobs,
                bus,
                policy,
                pipeline,
                view,
            };
            let log = move |line: &str| {
                let line = line.to_string();
                ui.send(move |app: &mut App, _| {
                    let current = app.extensions.script_running.as_ref();
                    if app.workspace_epoch == epoch && current.is_some_and(|(r, _)| *r == run) {
                        app.extensions.script_log.push_str(&line);
                        app.extensions.script_log.push('\n');
                    }
                });
            };
            Ok(run_script(
                script_host,
                source,
                entry,
                message,
                ScriptLimits::default(),
                cancel,
                log,
            )
            .await)
        },
        move |app, _, result: Result<ScriptReport, String>| {
            if app
                .extensions
                .script_running
                .take_if(|(r, _)| *r == run)
                .is_none()
            {
                return;
            }
            if let Ok(report) = &result
                && let Some(value) = &report.value
            {
                let text = match value {
                    Value::String(s) => s.clone(),
                    other => {
                        serde_json::to_string_pretty(other).unwrap_or_else(|_| other.to_string())
                    }
                };
                app.extensions.script_log.push_str(&text);
            }
            app.extensions.script_result = Some(result);
        },
    );
}

/// Ask the running script to end.
pub(super) fn stop_script_action(app: &mut App) {
    if let Some((_, cancel)) = &app.extensions.script_running {
        cancel.cancel();
    }
}

// ---- YAML Template actions ---------------------------------------------------------------

pub(super) fn save_yaml_template_action(app: &mut App) {
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, app.text("extensions.workspace_closed"));
        return;
    };
    let yaml_text = app.extensions.yaml_draft.clone();
    let parsed = match parse_yaml_template(&yaml_text) {
        Ok(tpl) => tpl,
        Err(err) => {
            app.extensions.yaml_validation = Err(err.clone());
            let words = app.format("extensions.check.invalid_yaml", &[("error", &err)]);
            app.toast(Tone::Danger, words);
            return;
        }
    };
    let rec = AuditTemplateRecord {
        id: parsed.id.clone(),
        name: parsed.name.clone(),
        severity: parsed.severity.clone(),
        enabled: app.extensions.yaml_enabled,
        yaml_text,
        updated_at_ms: now_ms(),
    };
    // The editor as it is when the save starts; the result keeps it chosen only if unchanged.
    let sent_selected = app.extensions.selected_template_id.clone();
    let sent_text = rec.yaml_text.clone();
    let store = host.store.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                store
                    .upsert_audit_template(&rec)
                    .map_err(|e| e.to_string())?;
                let list = store.list_audit_templates().map_err(|e| e.to_string())?;
                Ok::<(AuditTemplateRecord, Vec<AuditTemplateRecord>), String>((rec, list))
            })
            .await
            .map_err(|e| e.to_string())?
        },
        move |app, _, res| match res {
            Ok((saved, list)) => template_saved(app, &sent_selected, &sent_text, saved, list),
            Err(err) => {
                let words = app.format("extensions.check.save_failed_template", &[("error", &err)]);
                app.toast(Tone::Danger, words);
            }
        },
    );
}

/// A check save finished: the list always takes the stored records; the editor keeps the
/// saved check chosen only when it still shows the text that was sent.
fn template_saved(
    app: &mut App,
    sent_selected: &Option<String>,
    sent_text: &str,
    saved: AuditTemplateRecord,
    list: Vec<AuditTemplateRecord>,
) {
    app.extensions.templates = list;
    if app.extensions.selected_template_id == *sent_selected
        && app.extensions.yaml_draft == sent_text
    {
        app.extensions.selected_template_id = Some(saved.id.clone());
    }
    if parse_yaml_template(&saved.yaml_text)
        .ok()
        .is_some_and(|t| t.active.is_none())
        && saved.enabled
    {
        app.extensions.chosen_templates.insert(saved.id.clone());
    }
    let words = app.format("extensions.check.saved", &[("name", &saved.name)]);
    app.toast(Tone::Success, words);
}

/// Turns a saved check on or off and stores it; Check runs offers only the ones that are on.
pub(super) fn set_template_enabled_action(app: &mut App, id: &str, enabled: bool) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let Some(mut rec) = app
        .extensions
        .templates
        .iter()
        .find(|t| t.id == id)
        .cloned()
    else {
        return;
    };
    rec.enabled = enabled;
    rec.updated_at_ms = now_ms();
    let store = host.store.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                store
                    .upsert_audit_template(&rec)
                    .map_err(|e| e.to_string())?;
                let list = store.list_audit_templates().map_err(|e| e.to_string())?;
                Ok::<(AuditTemplateRecord, Vec<AuditTemplateRecord>), String>((rec, list))
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok((saved, list)) => {
                app.extensions.templates = list;
                if !saved.enabled {
                    app.extensions.chosen_templates.remove(&saved.id);
                }
                if app.extensions.selected_template_id.as_deref() == Some(saved.id.as_str()) {
                    app.extensions.yaml_enabled = saved.enabled;
                }
            }
            Err(err) => {
                let words = app.format("extensions.check.save_failed", &[("error", &err)]);
                app.toast(Tone::Danger, words);
            }
        },
    );
}

pub(super) fn delete_yaml_template_action(app: &mut App, id: String) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let store = host.store.clone();
    let del_id = id.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                store
                    .delete_audit_template(&id)
                    .map_err(|e| e.to_string())?;
                store.list_audit_templates().map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        },
        move |app, _, res| match res {
            Ok(list) => {
                app.extensions.templates = list;
                app.extensions.chosen_templates.remove(&del_id);
                if app.extensions.selected_template_id.as_deref() == Some(del_id.as_str()) {
                    app.extensions.selected_template_id = None;
                }
                app.toast(Tone::Neutral, app.text("extensions.check.deleted"));
            }
            Err(err) => {
                let words = app.format("extensions.check.delete_failed", &[("error", &err)]);
                app.toast(Tone::Danger, words);
            }
        },
    );
}

// ---- Check Run actions -------------------------------------------------------------------

pub(super) fn start_check_run_action(app: &mut App) {
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, app.text("extensions.workspace_closed"));
        return;
    };
    if app.extensions.check_running {
        return;
    }
    let selected_ids: BTreeSet<String> = app.extensions.chosen_templates.clone();
    if selected_ids.is_empty() {
        app.toast(Tone::Warning, app.text("extensions.runs.select_one"));
        return;
    }
    let mut parsed_passive = Vec::new();
    for tpl_rec in &app.extensions.templates {
        if selected_ids.contains(&tpl_rec.id) {
            match parse_yaml_template(&tpl_rec.yaml_text) {
                Ok(parsed) if parsed.active.is_none() => parsed_passive.push(parsed),
                Ok(_) => {}
                Err(err) => {
                    let words = app.format(
                        "extensions.runs.parse_error",
                        &[("name", &tpl_rec.name), ("error", &err)],
                    );
                    app.toast(Tone::Danger, words);
                    return;
                }
            }
        }
    }
    if parsed_passive.is_empty() {
        app.toast(Tone::Warning, app.text("extensions.runs.only_active"));
        return;
    }

    let limit = app
        .extensions
        .check_limit_text
        .trim()
        .parse::<usize>()
        .unwrap_or(1000)
        .clamp(1, MAX_CHECK_EXCHANGES);
    let hosts: Vec<String> = app.extensions.chosen_hosts.iter().cloned().collect();
    let run_id = u64::try_from(now_ms()).unwrap_or(1);
    let cancel = Arc::new(AtomicBool::new(false));
    app.extensions.check_running = true;
    app.extensions.check_cancel = Some(Arc::clone(&cancel));

    let store = host.store.clone();
    let blobs = host.blobs.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let (new_matches, done, stopped) = evaluate_history_offline(
                    &store,
                    &blobs,
                    &parsed_passive,
                    &hosts,
                    limit,
                    run_id,
                    &cancel,
                )?;
                let matched_count = new_matches.len();
                let all_matches = append_check_matches(&store, &new_matches)?;
                Ok::<(CheckRunOutcome, Vec<CheckMatch>), String>((
                    CheckRunOutcome {
                        done,
                        matched: matched_count,
                        stopped,
                    },
                    all_matches,
                ))
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| {
            app.extensions.check_running = false;
            app.extensions.check_cancel = None;
            match res {
                Ok((outcome, all_matches)) => {
                    let args: [(&str, &dyn std::fmt::Display); 2] =
                        [("done", &outcome.done), ("matched", &outcome.matched)];
                    let msg = if outcome.stopped {
                        app.format("extensions.runs.stopped_toast", &args)
                    } else {
                        app.format("extensions.runs.done_toast", &args)
                    };
                    app.extensions.last_run_outcome = Some(outcome);
                    app.extensions.check_matches = all_matches;
                    app.toast(Tone::Success, msg);
                }
                Err(err) => {
                    let words = app.format("extensions.runs.failed", &[("error", &err)]);
                    app.toast(Tone::Danger, words);
                }
            }
        },
    );
}

pub(super) fn stop_check_run_action(app: &mut App) {
    if let Some(ref cancel) = app.extensions.check_cancel {
        cancel.store(true, Ordering::Relaxed);
    }
}

pub(super) fn clear_check_results_action(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let store = host.store.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || clear_check_matches(&store))
                .await
                .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok(removed) => {
                app.extensions.check_matches.clear();
                app.extensions.last_run_outcome = None;
                let words = app.format("extensions.runs.cleared", &[("count", &removed)]);
                app.toast(Tone::Neutral, words);
            }
            Err(err) => {
                let words = app.format("extensions.runs.clear_failed", &[("error", &err)]);
                app.toast(Tone::Danger, words);
            }
        },
    );
}

// ---- Active Check Bench actions ----------------------------------------------------------

pub(super) fn run_active_bench_action(app: &mut App) {
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, app.text("extensions.workspace_closed"));
        return;
    };
    if app.extensions.bench_busy {
        return;
    }
    let tpl = match parse_yaml_template(&app.extensions.bench_yaml) {
        Ok(t) => t,
        Err(err) => {
            app.extensions.bench_error =
                Some(app.format("extensions.bench.invalid", &[("error", &err)]));
            return;
        }
    };
    if tpl.active.is_none() {
        app.extensions.bench_error = Some(app.text("extensions.bench.no_active"));
        return;
    }
    let audit_req = match build_audit_request(
        &app.extensions.bench_raw_request,
        &app.extensions.bench_origin,
    ) {
        Ok(r) => r,
        Err(err) => {
            app.extensions.bench_error = Some(err);
            return;
        }
    };
    let extra_headers: Vec<String> = app
        .extensions
        .bench_extra_headers
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    app.extensions.bench_busy = true;
    app.extensions.bench_error = None;
    app.extensions.bench_report = None;

    app.spawn(
        async move { run_active_bench_on_host(host, tpl, audit_req, extra_headers).await },
        |app, _, res| {
            app.extensions.bench_busy = false;
            match res {
                Ok(report) => {
                    let msg = app.format(
                        "extensions.bench.finished",
                        &[
                            ("requests", &report.requests_sent),
                            ("issues", &report.issues.len()),
                        ],
                    );
                    app.extensions.bench_report = Some(report);
                    app.toast(Tone::Success, msg);
                }
                Err(err) => {
                    app.extensions.bench_error = Some(err.clone());
                    let words = app.format("extensions.bench.failed", &[("error", &err)]);
                    app.toast(Tone::Danger, words);
                }
            }
        },
    );
}

pub(super) async fn run_active_bench_on_host(
    host: Arc<Host>,
    tpl: AuditTemplate,
    req: AuditRequest,
    extra_headers: Vec<String>,
) -> Result<CustomCheckTestReport, String> {
    let policy = host.scope.lock().await.for_operator();
    let pacer = host.pacer.lock().await.clone();
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store: &host.store,
        blobs: Some(&host.blobs),
        bus: Some(&host.bus),
        sessions: Some(&host.sessions),
    };
    let report =
        test_custom_check(&tpl, &req, &extra_headers, ctx, &AttackControl::default()).await;
    match report.error {
        Some(err) => Err(err),
        None => Ok(report),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn record(id: &str, name: &str, source: &str) -> ScriptRecord {
        ScriptRecord {
            id: id.to_string(),
            name: name.to_string(),
            source: source.to_string(),
            updated_at_ms: 1,
        }
    }

    fn app() -> (tempfile::TempDir, App) {
        let ws = tempfile::tempdir().unwrap();
        let app = App::new(ws.path(), true);
        (ws, app)
    }

    #[test]
    fn a_script_save_does_not_reset_what_was_typed_after_it_was_sent() {
        let (_ws, mut app) = app();
        let st = &mut app.extensions;
        st.selected_script_id = Some("a".into());
        st.script_name = "first".into();
        st.script_source = "return 1".into();
        let sent = SentScript {
            selected: st.selected_script_id.clone(),
            form_name: st.script_name.clone(),
            source: st.script_source.clone(),
        };
        // The operator goes on typing while the save is stored.
        app.extensions.script_source = "return 2".into();
        let saved = record("a", "first", "return 1");
        script_saved(&mut app, &sent, saved.clone(), vec![saved]);
        assert_eq!(app.extensions.script_source, "return 2");
        assert_eq!(app.extensions.scripts.len(), 1);

        // Another script chosen meanwhile stays chosen.
        app.extensions.selected_script_id = Some("b".into());
        app.extensions.script_name = "other".into();
        let saved = record("a", "first", "return 1");
        script_saved(&mut app, &sent, saved.clone(), vec![saved]);
        assert_eq!(app.extensions.selected_script_id.as_deref(), Some("b"));
        assert_eq!(app.extensions.script_name, "other");
    }

    #[test]
    fn a_script_save_that_finds_the_editor_unchanged_shows_the_saved_record() {
        let (_ws, mut app) = app();
        app.extensions.selected_script_id = None;
        app.extensions.script_name = "New script".into();
        app.extensions.script_source = "return 1".into();
        let sent = SentScript {
            selected: None,
            form_name: "New script".into(),
            source: "return 1".into(),
        };
        let saved = record("n1", "New script", "return 1");
        script_saved(&mut app, &sent, saved.clone(), vec![saved]);
        assert_eq!(app.extensions.selected_script_id.as_deref(), Some("n1"));
    }

    #[test]
    fn a_check_save_keeps_the_choice_made_while_it_was_stored() {
        let (_ws, mut app) = app();
        app.extensions.selected_template_id = Some("other".into());
        app.extensions.yaml_draft = "id: x".into();
        let saved = AuditTemplateRecord {
            id: "x".into(),
            name: "x".into(),
            severity: "low".into(),
            enabled: true,
            yaml_text: "id: x".into(),
            updated_at_ms: 1,
        };
        // Sent while `x` was chosen; the operator has since chosen `other`.
        template_saved(
            &mut app,
            &Some("x".into()),
            "id: x",
            saved.clone(),
            vec![saved],
        );
        assert_eq!(
            app.extensions.selected_template_id.as_deref(),
            Some("other")
        );
        assert_eq!(app.extensions.templates.len(), 1);
    }
}
