//! Methodology playbook skills.

use std::collections::BTreeMap;

use agent::{
    ImportedSkillPackage, ScreenedSkill, SkillPackage, admission_records, import_skill_package,
    list_skill_packages, remove_skill_package, screen_playbook_skills, set_skill_package_enabled,
};
use plugins::AdmissionError;

use super::*;

pub(super) fn refresh_playbook_skills(app: &mut App) {
    let ws = app.host.as_ref().map(|h| h.workspace_dir.clone());
    let load = move |ws: Option<PathBuf>| {
        let packages = ws.as_deref().map(list_skill_packages).unwrap_or_default();
        (screen_playbook_skills(ws.as_deref()), packages)
    };
    if app.host.is_some() && app.ui.is_some() {
        app.spawn(
            async move { tokio::task::spawn_blocking(move || load(ws)).await },
            |app, _, res| {
                if let Ok((skills, packages)) = res {
                    app.notes.packages.packages = packages;
                    apply_loaded_skills(app, skills);
                }
            },
        );
    } else {
        let (skills, packages) = load(ws);
        app.notes.packages.packages = packages;
        apply_loaded_skills(app, skills);
    }
}

/// Show every playbook, the blocked ones marked. The editor follows the saved text unless it
/// holds edits, so what is shown is what "Allow" covers.
fn apply_loaded_skills(app: &mut App, screened: Vec<ScreenedSkill>) {
    let st = &mut app.notes;
    let selected = st.selected_skill_id.as_deref();
    let keep = selected.is_some_and(|id| screened.iter().any(|s| s.skill.id == id));
    let unedited = selected
        .and_then(|id| st.skills.iter().find(|s| s.id == id))
        .is_some_and(|s| is_saved(st, s));
    st.blocked.reasons.clear();
    st.skills = screened
        .into_iter()
        .map(|s| {
            if let Some(reason) = s.blocked {
                st.blocked.reasons.insert(s.skill.id.clone(), reason);
            }
            s.skill
        })
        .collect();
    if !keep {
        st.selected_skill_id = st.skills.first().map(|s| s.id.clone());
    }
    if (!keep || unedited)
        && let Some(skill) = st
            .skills
            .iter()
            .find(|s| Some(s.id.as_str()) == st.selected_skill_id.as_deref())
    {
        st.skill_draft = ui::text::sanitize_display(skill.markdown.as_str());
        st.skill_md.set(&st.skill_draft);
    }
}

/// Whether the editor holds `skill` as it is saved.
fn is_saved(st: &State, skill: &PlaybookSkill) -> bool {
    st.skill_draft == ui::text::sanitize_display(skill.markdown.as_str())
}

/// Why screening refused each blocked playbook, and the one awaiting a confirmed override.
#[derive(Default)]
pub(super) struct Blocked {
    reasons: BTreeMap<String, AdmissionError>,
    /// The name and the refusal shown in the dialog: an override covers that exact text.
    confirm: Option<(String, AdmissionError)>,
}

fn findings(reason: &AdmissionError) -> String {
    let AdmissionError::Blocked { findings, .. } = reason;
    findings.join("; ")
}

/// Record the confirmed override of one blocked playbook.
fn run_allow(app: &mut App) {
    let Some((name, reason)) = app.notes.blocked.confirm.take() else {
        return;
    };
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, "Workspace directory unavailable.");
        return;
    };
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                admission_records()
                    .ok_or("no home folder to keep the override in")?
                    .allow_blocked(&host.workspace_dir, &host.store, &reason)
                    .map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        },
        move |app, _, res: Result<_, String>| {
            match res {
                Ok(_) => app.toast(
                    Tone::Warning,
                    format!("Allowed the blocked playbook '{name}'."),
                ),
                Err(e) => app.toast(Tone::Danger, format!("Override not saved: {e}")),
            }
            refresh_playbook_skills(app);
        },
    );
}

/// What screening found in the chosen playbook, and the override.
fn blocked_row(app: &App, cx: &Cx, skill: &PlaybookSkill) -> Option<El<App>> {
    let st = &app.notes;
    let reason = st.blocked.reasons.get(&skill.id)?;
    let t = cx.theme();
    let tk = Tokens::of(t);
    let saved = is_saved(st, skill);
    let words = format!("Blocked: the agent does not load it. {}", findings(reason));
    let confirm = (skill.name.clone(), reason.clone());
    let allow = ui::button(cx, "notes-skill-allow", "Allow playbook", Kind::Quiet)
        .disabled(!saved)
        .on_press(move |s: &mut App, _| s.notes.blocked.confirm = Some(confirm.clone()))
        .build(cx);
    Some(
        row()
            .key("notes-skill-blocked")
            .w_full()
            .pad_xy(tk.inset, tk.gap)
            .gap(tk.gap)
            .align(Align::Center)
            .child(
                ui::text::body(t, words.clone())
                    .color(t.colors.danger)
                    .max_lines(3)
                    .wrap(true)
                    .tooltip(words)
                    .shrink(1.0)
                    .min_w(0.0),
            )
            .child(if saved {
                allow
            } else {
                allow.tooltip("Save first: allowing covers the saved text")
            }),
    )
}

pub(super) fn create_new_playbook_skill(app: &mut App) {
    let clean_id = app.notes.new_skill_id.trim().to_ascii_lowercase();
    if clean_id.is_empty() {
        return;
    }
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, "Workspace directory unavailable.");
        return;
    };
    let template = format!(
        "# {}\n\n## Objective\nDescribe the security verification objective.\n\n## Checklist\n1. Confirm target scope and baseline evidence.\n2. Execute verification steps.\n3. Document findings and remediation.\n",
        clean_id
    );
    let ws = host.workspace_dir.clone();
    let id_clone = clean_id.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || save_playbook_skill(&ws, &id_clone, &template))
                .await
                .map_err(|e| e.to_string())?
        },
        move |app, _, res| match res {
            Ok(saved) => {
                app.notes.new_open = false;
                app.notes.new_skill_id.clear();
                app.notes.selected_skill_id = Some(saved.id.clone());
                app.notes.skill_draft = ui::text::sanitize_display(saved.markdown.as_str());
                app.notes.skill_md.set(&app.notes.skill_draft);
                refresh_playbook_skills(app);
            }
            Err(err) => app.toast(Tone::Danger, format!("Could not create playbook: {err}")),
        },
    );
}

pub(super) fn save_current_playbook_skill(app: &mut App) {
    if app.notes.skill_saving || selected_read_only(&app.notes) {
        return;
    }
    let Some(skill_id) = app.notes.selected_skill_id.clone() else {
        return;
    };
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, "Workspace directory unavailable.");
        return;
    };
    let draft = app.notes.skill_draft.clone();
    let ws = host.workspace_dir.clone();
    app.notes.skill_saving = true;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || save_playbook_skill(&ws, &skill_id, &draft))
                .await
                .map_err(|e| e.to_string())?
        },
        |app, _, res| {
            app.notes.skill_saving = false;
            match res {
                Ok(saved) => {
                    app.toast(
                        Tone::Success,
                        format!("Saved '{}' to skills/{}/SKILL.md.", saved.name, saved.id),
                    );
                    refresh_playbook_skills(app);
                }
                Err(err) => app.toast(Tone::Danger, format!("Failed to save playbook: {err}")),
            }
        },
    );
}

// ---- Playbook packages --------------------------------------------------------------------

/// Playbook packages installed in the workspace and the two dialogs that act on them.
#[derive(Default)]
pub(super) struct Packages {
    pub(super) packages: Vec<SkillPackage>,
    /// The import dialog while it is open.
    import: Option<ImportDialog>,
    /// The package whose Remove awaits confirmation.
    confirm_remove: Option<String>,
}

#[derive(Default)]
struct ImportDialog {
    path: String,
    /// Why the last attempt was refused.
    error: Option<String>,
    busy: bool,
}

fn package_of<'a>(st: &'a State, skill_id: &str) -> Option<&'a SkillPackage> {
    st.packages
        .packages
        .iter()
        .find(|p| p.status.is_active() && p.skills.iter().any(|s| s == skill_id))
}

/// The chosen playbook belongs to a package: it is read, never edited or saved here.
pub(super) fn selected_read_only(st: &State) -> bool {
    st.selected_skill_id
        .as_deref()
        .is_some_and(|id| package_of(st, id).is_some())
}

const PACKAGE_HELP: &str = "A folder, .zip or .tar.gz with a playbook.json (name, version, description, skills) and skills/<id>/SKILL.md. Nothing in it runs on import. A relative path starts at the workspace folder.";

fn open_import(app: &mut App) {
    app.notes.packages.import = Some(ImportDialog::default());
}

fn resolve_source(workspace: &Path, typed: &str) -> PathBuf {
    let p = Path::new(typed.trim());
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        workspace.join(p)
    }
}

fn run_import(app: &mut App) {
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, "Workspace directory unavailable.");
        return;
    };
    let Some(dialog) = app.notes.packages.import.as_mut() else {
        return;
    };
    if dialog.busy || dialog.path.trim().is_empty() {
        return;
    }
    dialog.busy = true;
    let ws = host.workspace_dir.clone();
    let source = resolve_source(&ws, &dialog.path);
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || import_skill_package(&ws, &source))
                .await
                .map_err(|e| e.to_string())?
        },
        |app, _, res| finish_import(app, res),
    );
}

fn finish_import(app: &mut App, res: Result<ImportedSkillPackage, String>) {
    match res {
        Ok(done) => {
            app.notes.packages.import = None;
            let p = &done.package;
            let unused = if done.skipped.is_empty() {
                String::new()
            } else {
                format!(
                    " Only SKILL.md is used; {} other {} ignored.",
                    done.skipped.len(),
                    if done.skipped.len() == 1 {
                        "file"
                    } else {
                        "files"
                    }
                )
            };
            app.toast(
                Tone::Success,
                format!(
                    "{} {} {} ({}).{unused}",
                    if done.replaced { "Updated" } else { "Imported" },
                    p.name,
                    p.version,
                    ui::count_label(p.skills.len(), "skill", "skills"),
                ),
            );
            refresh_playbook_skills(app);
        }
        Err(error) => match app.notes.packages.import.as_mut() {
            Some(d) => {
                d.busy = false;
                d.error = Some(error);
            }
            None => app.toast(Tone::Danger, format!("Could not import: {error}")),
        },
    }
}

/// Import a package folder that is already in the workspace, which records it as installed.
fn import_found(app: &mut App, name: String) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let ws = host.workspace_dir.clone();
    let source = ws.join(agent::skill_packages::PACKAGES_DIR).join(&name);
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || import_skill_package(&ws, &source))
                .await
                .map_err(|e| e.to_string())?
        },
        |app, _, res| finish_import(app, res),
    );
}

fn set_enabled(app: &mut App, name: String, on: bool) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let ws = host.workspace_dir.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || set_skill_package_enabled(&ws, &name, on))
                .await
                .map_err(|e| e.to_string())?
        },
        |app, _, res| {
            if let Err(e) = res {
                app.toast(Tone::Danger, format!("Could not change the package: {e}"));
            }
            refresh_playbook_skills(app);
        },
    );
}

fn run_remove(app: &mut App) {
    let Some(name) = app.notes.packages.confirm_remove.take() else {
        return;
    };
    let Some(host) = app.host.clone() else {
        return;
    };
    let ws = host.workspace_dir.clone();
    let shown = name.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || remove_skill_package(&ws, &name))
                .await
                .map_err(|e| e.to_string())?
        },
        move |app, _, res| {
            match res {
                Ok(()) => app.toast(Tone::Success, format!("Removed package {shown}.")),
                Err(e) => app.toast(Tone::Danger, format!("Could not remove {shown}: {e}")),
            }
            refresh_playbook_skills(app);
        },
    );
}

/// The import, remove and allow dialogs, when one is open.
pub(super) fn overlays(app: &App, cx: &Cx) -> Vec<El<App>> {
    let st = &app.notes;
    if st.tab != NotesTab::PlaybookSkills {
        return Vec::new();
    }
    if let Some(d) = &st.packages.import {
        let mut dialog = ui::dialog("notes-package-import", "Import playbook package")
            .field(ui::form::field(
                cx,
                "notes-package-path-field",
                "Package folder or archive",
                ui::field(cx, "notes-package-path", "Package path", d.path.clone())
                    .placeholder("/path/to/package  or  imports/web-kit.zip")
                    .on_change(|s: &mut App, _, v| {
                        if let Some(d) = s.notes.packages.import.as_mut() {
                            d.path = v;
                            d.error = None;
                        }
                    })
                    .on_submit(|s: &mut App, _| run_import(s))
                    .build(cx)
                    .w_full(),
            ))
            .field(
                ui::text::caption(cx.theme(), PACKAGE_HELP)
                    .key("notes-package-help")
                    .w_full()
                    .wrap(true)
                    .break_words(true)
                    .max_lines(5)
                    .tooltip(PACKAGE_HELP),
            )
            .focus("notes-package-path:input")
            .on_dismiss(|s: &mut App, _| s.notes.packages.import = None);
        if let Some(error) = &d.error {
            dialog = dialog.field(
                ui::form::error(cx.theme(), "notes-package-error", &sentence(error))
                    .wrap(true)
                    .break_words(true)
                    .max_lines(5),
            );
        }
        return dialog
            .primary("Import", |s: &mut App, _| run_import(s))
            .primary_enabled(!d.busy && !d.path.trim().is_empty())
            .build(cx);
    }
    if let Some(name) = &st.packages.confirm_remove {
        let skills = st
            .packages
            .packages
            .iter()
            .find(|p| &p.name == name)
            .map_or(0, |p| p.skills.len());
        return ui::dialog("notes-package-remove", format!("Remove {name}?"))
            .field(
                ui::text::body(
                    cx.theme(),
                    format!(
                        "Its {} and files are deleted from this workspace. Your own playbooks are not touched.",
                        ui::count_label(skills, "skill", "skills")
                    ),
                )
                .key("notes-package-remove-text")
                .wrap(true),
            )
            .danger(true)
            .primary("Remove package", |s: &mut App, _| run_remove(s))
            .on_dismiss(|s: &mut App, _| s.notes.packages.confirm_remove = None)
            .build(cx);
    }
    if let Some((name, reason)) = &st.blocked.confirm {
        return ui::dialog("notes-skill-allow-dialog", format!("Allow {name}?"))
            .field(
                ui::text::body(
                    cx.theme(),
                    format!(
                        "The agent will load this text despite: {}. A change to it is screened again. Your decision goes to the audit trail.",
                        findings(reason)
                    ),
                )
                .key("notes-skill-allow-text")
                .wrap(true),
            )
            .danger(true)
            .primary("Allow playbook", |s: &mut App, _| run_allow(s))
            .on_dismiss(|s: &mut App, _| s.notes.blocked.confirm = None)
            .build(cx);
    }
    if st.new_open {
        return ui::dialog("notes-skill-new", "New playbook")
            .field(ui::form::field(
                cx,
                "notes-skill-new-field",
                &app.text("notes.new_playbook_id"),
                ui::field(
                    cx,
                    "notes-skill-new-id",
                    "New playbook ID",
                    st.new_skill_id.clone(),
                )
                .placeholder("custom-api-check")
                .on_change(|s: &mut App, _, v| s.notes.new_skill_id = v)
                .on_submit(|s: &mut App, _| create_new_playbook_skill(s))
                .build(cx)
                .w_full(),
            ))
            .focus("notes-skill-new-id:input")
            .primary("Create", |s: &mut App, _| create_new_playbook_skill(s))
            .primary_enabled(!st.new_skill_id.trim().is_empty())
            .on_dismiss(|s: &mut App, _| s.notes.new_open = false)
            .build(cx);
    }
    Vec::new()
}

/// An error from a lower layer as a sentence: a capital first and a full stop last.
fn sentence(words: &str) -> String {
    let mut out = ui::text::capitalize(words);
    if !out.ends_with(['.', '?', '!']) {
        out.push('.');
    }
    out
}

// ---- View ---------------------------------------------------------------------------------

pub(super) fn skills_header(app: &App, _cx: &Cx) -> ui::HeaderTools<App> {
    let st = &app.notes;
    let mut tools = ui::header_tools("notes-toolbar")
        .count(ui::count_label(st.skills.len(), "playbook", "playbooks"))
        .tool(
            "notes-package-import-open",
            "Import package",
            Builtin::Upload,
            false,
            |s: &mut App, _| open_import(s),
        )
        .tool(
            "notes-skill-create",
            "New playbook",
            Builtin::Plus,
            false,
            |s: &mut App, _| s.notes.new_open = true,
        );
    if st.selected_skill_id.is_some() && !selected_read_only(st) {
        tools = tools.primary(
            "notes-skill-save",
            "Save SKILL.md",
            None,
            st.skill_saving,
            |s: &mut App, _| save_current_playbook_skill(s),
        );
    }
    tools
}

/// Where a playbook comes from.
fn kind_of<'a>(st: &'a State, skill: &PlaybookSkill) -> &'a str {
    if skill.builtin {
        "Built-in"
    } else if let Some(pkg) = package_of(st, &skill.id) {
        pkg.name.as_str()
    } else {
        "Custom"
    }
}

fn skill_row(app: &App, cx: &Cx, skill: &PlaybookSkill, chosen: bool) -> ui::RailRow<App> {
    let t = cx.theme();
    let sid = skill.id.clone();
    let md_src = skill.markdown.clone();
    let kind = kind_of(&app.notes, skill);
    let mut row = ui::rail_row(format!("notes-skill-item-{}", skill.id), skill.name.clone())
        .detail(if skill.category == kind {
            kind.to_string()
        } else {
            format!("{}, {kind}", skill.category)
        })
        .selected(chosen)
        .on_press(move |s: &mut App, _| {
            s.notes.selected_skill_id = Some(sid.clone());
            s.notes.skill_draft = ui::text::sanitize_display(md_src.as_str());
            s.notes.skill_md.set(&s.notes.skill_draft);
        });
    if app.notes.blocked.reasons.contains_key(&skill.id) {
        row = row.trail(
            ui::text::label(t, "Blocked")
                .key(format!("notes-skill-item-blocked-{}", skill.id))
                .color(t.colors.danger)
                .shrink(0.0),
        );
    }
    row
}

/// A package's row: its switch (or Import), name and version, a line of words and Remove.
fn package_row(app: &App, cx: &Cx, pkg: &SkillPackage) -> ui::RailRow<App> {
    let t = cx.theme();
    let name = pkg.name.clone();
    let title = if pkg.version.is_empty() {
        pkg.name.clone()
    } else {
        format!("{} {}", pkg.name, pkg.version)
    };
    let words = match pkg.status.note() {
        Some(note) => note.to_string(),
        None if !pkg.enabled => app.text("notes.package_off"),
        None => pkg.description.clone(),
    };
    let mut row = ui::rail_row(format!("notes-package-{}", pkg.name), title).detail(words);
    let mut trail = weft::row().gap(space::XS).align(Align::Center).shrink(0.0);
    if pkg.status.can_import() {
        let name = name.clone();
        trail = trail.child(
            ui::button(
                cx,
                &format!("notes-package-import-{}", pkg.name),
                "Import",
                Kind::Quiet,
            )
            .on_press(move |s: &mut App, _| import_found(s, name.clone()))
            .build(cx),
        );
    } else if pkg.status.is_active() {
        let name = name.clone();
        row = row.lead(
            ui::switch(
                format!("notes-package-enable-{}", pkg.name),
                format!("Enable {}", pkg.name),
            )
            .on(pkg.enabled)
            .hide_label()
            .on_change(move |s: &mut App, _, on| set_enabled(s, name.clone(), on))
            .build(cx),
        );
    }
    row.trail(
        trail.child(
            ui::icon_button(
                cx,
                &format!("notes-package-remove-{}", pkg.name),
                &format!("Remove {}", pkg.name),
                Builtin::Trash,
            )
            .on_press(move |s: &mut App, _| s.notes.packages.confirm_remove = Some(name.clone()))
            .build(cx)
            .color(t.colors.text_muted),
        ),
    )
}

fn skill_rows(app: &App, cx: &Cx, active: Option<&str>) -> Vec<ui::RailRow<App>> {
    let st = &app.notes;
    let chosen = |s: &PlaybookSkill| active == Some(s.id.as_str());
    let mut rows: Vec<_> = st
        .skills
        .iter()
        .filter(|s| package_of(st, &s.id).is_none())
        .map(|s| skill_row(app, cx, s, chosen(s)))
        .collect();
    for pkg in &st.packages.packages {
        rows.push(package_row(app, cx, pkg));
        // Skills of a package that is off are not listed: the package's row says why.
        rows.extend(
            pkg.skills
                .iter()
                .filter(|_| pkg.status.is_active())
                .filter_map(|id| st.skills.iter().find(|s| &s.id == id))
                .map(|s| skill_row(app, cx, s, chosen(s)).level(1)),
        );
    }
    rows
}

fn skill_editor_part(cx: &Cx, st: &State, mode: Option<El<App>>) -> El<App> {
    ui::part("notes-skill-editor")
        .title("SKILL.md")
        .actions(mode)
        .well(
            ui::text_area(
                "notes-skill-textarea",
                "Playbook SKILL.md markdown",
                st.skill_draft.clone(),
            )
            .fill()
            .on_change(|s: &mut App, _, v| {
                s.notes.skill_draft = ui::text::strip_bom(v);
                s.notes.skill_md.set(&s.notes.skill_draft);
            })
            .build(cx),
        )
        .build(cx.theme())
        .w_full()
        .grow(1.0)
        .h(0.0)
}

fn skill_preview_part(cx: &Cx, st: &State, note: Option<String>, mode: Option<El<App>>) -> El<App> {
    ui::part("notes-skill-preview")
        .bar(ui::part::title_strip(
            cx.theme(),
            "notes-skill-preview-strip",
            Some("Preview"),
            note.as_deref(),
            None,
            mode,
        ))
        .body([preview_region(cx, "notes-skill-preview-col", &st.skill_md)])
        .build(cx.theme())
        .w_full()
        .grow(1.0)
        .h(0.0)
}

/// The chosen playbook in the box `size`: why it is blocked, then its text.
fn skill_detail(app: &App, cx: &Cx, skill: &PlaybookSkill, size: (f32, f32)) -> El<App> {
    let st = &app.notes;
    let text = match package_of(st, &skill.id) {
        Some(pkg) => {
            let note = app.format(
                "notes.read_only_from",
                &[("name", &pkg.name), ("version", &pkg.version)],
            );
            skill_preview_part(cx, st, Some(note), None)
        }
        None => {
            let mode = Some(mode_segment(app, cx));
            match st.skill_mode {
                EditorMode::Edit => skill_editor_part(cx, st, mode),
                EditorMode::Preview => skill_preview_part(cx, st, None, mode),
                EditorMode::Split => {
                    let key = "notes-skill-split";
                    ui::split(key, "Resize", &st.splits.get(key), size)
                        .initial(0.5)
                        .stack(Size::of(size.0) == Size::Compact)
                        .build(
                            cx,
                            skill_editor_part(cx, st, mode),
                            skill_preview_part(cx, st, None, None),
                            move |s: &mut App| s.notes.splits.at(key),
                        )
                }
            }
        }
    };
    col()
        .w_full()
        .h_full()
        .children(blocked_row(app, cx, skill))
        .child(col().w_full().grow(1.0).h(0.0).child(text))
}

pub(super) fn view_playbook_skills(app: &App, cx: &Cx) -> El<App> {
    let st = &app.notes;
    let active = st
        .selected_skill_id
        .as_deref()
        .and_then(|id| st.skills.iter().find(|s| s.id == id))
        .or_else(|| st.skills.first());
    let Some(skill) = active else {
        return ui::empty_state(
            cx,
            "notes-skills-empty",
            "No playbooks yet",
            Some("Create one or import a package."),
            Some(
                ui::button(
                    cx,
                    "notes-skill-create-first",
                    "New playbook",
                    Kind::Primary,
                )
                .icon(Builtin::Plus)
                .on_press(|s: &mut App, _| s.notes.new_open = true)
                .build(cx),
            ),
        );
    };
    let rows = skill_rows(app, cx, Some(&skill.id));
    columns(
        app,
        cx,
        "notes-skills-split",
        rail(cx, "notes-skills-list", "Playbooks", rows),
        |size| skill_detail(app, cx, skill, size),
        |s| s.notes.splits.at("notes-skills-split"),
    )
}
