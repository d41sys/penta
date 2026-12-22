//! Methodology playbook skills.

use std::collections::BTreeMap;

use agent::{
    ImportedSkillPackage, ScreenedSkill, SkillPackage, admission_records, import_skill_package,
    list_skill_packages, remove_skill_package, screen_playbook_skills, set_skill_package_enabled,
};
use plugins::AdmissionError;
use weft::kit::{Banner, MenuOption};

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
                    .w(0.0)
                    .grow(1.0)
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
                app.notes.new_skill_id.clear();
                app.notes.selected_skill_id = Some(saved.id.clone());
                app.notes.skill_draft = ui::text::sanitize_display(saved.markdown.as_str());
                app.notes.skill_md.set(&app.notes.skill_draft);
                app.toast(
                    Tone::Success,
                    format!("Created playbook 'skills/{}/SKILL.md'.", saved.id),
                );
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
                Banner::callout("notes-package-error", Tone::Danger, error.clone())
                    .title("Cannot import")
                    .build(cx),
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
    Vec::new()
}

// ---- View ---------------------------------------------------------------------------------

pub(super) fn skills_toolbar(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.notes;
    const FIELD_W: f32 = 220.0;
    let field = ui::field(
        cx,
        "notes-skill-new-id",
        "New playbook id",
        st.new_skill_id.clone(),
    )
    .placeholder("custom-api-check")
    .on_change(|s: &mut App, _, v| s.notes.new_skill_id = v)
    .on_submit(|s: &mut App, _| create_new_playbook_skill(s))
    .build(cx)
    .w(FIELD_W);
    let create_label = "New playbook";
    let create = ui::button(cx, "notes-skill-create", create_label, Kind::Quiet)
        .icon(Builtin::Plus)
        .disabled(st.new_skill_id.trim().is_empty())
        .on_press(|s: &mut App, _| create_new_playbook_skill(s))
        .build(cx);
    let create_w = ui::text_w(tk.text.body.size, create_label) + tk.icon + 3.0 * space::MD;
    let import_label = "Import package";
    let import = ui::button(cx, "notes-package-import-open", import_label, Kind::Quiet)
        .icon(Builtin::Upload)
        .on_press(|s: &mut App, _| open_import(s))
        .build(cx);
    let import_w = ui::text_w(tk.text.body.size, import_label) + tk.icon + 3.0 * space::MD;
    let mode = mode_segment(
        app,
        cx,
        "notes-skill-mode",
        "Playbook view",
        st.skill_mode,
        OpenMenu::SkillMode,
        |s| &mut s.skill_mode,
    );
    ui::toolbar("notes-skills-toolbar", width)
        .start(Item::new(field, FIELD_W))
        .start(
            Item::new(create, create_w).fold(
                2,
                MenuOption::new(create_label)
                    .icon(Builtin::Plus)
                    .disabled(st.new_skill_id.trim().is_empty())
                    .on_press(|s: &mut App, _| create_new_playbook_skill(s)),
            ),
        )
        .start(
            Item::new(import, import_w).fold(
                1,
                MenuOption::new(import_label)
                    .icon(Builtin::Upload)
                    .on_press(|s: &mut App, _| open_import(s)),
            ),
        )
        .end(Item::new(mode, mode_segment_w(t)))
        .build(app, cx)
}

fn skill_row(app: &App, cx: &Cx, skill: &PlaybookSkill, chosen: bool) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let sid = skill.id.clone();
    let md_src = skill.markdown.clone();
    let blocked = app.notes.blocked.reasons.contains_key(&skill.id);
    let kind = if skill.builtin {
        "Built in"
    } else if let Some(pkg) = package_of(&app.notes, &skill.id) {
        pkg.name.as_str()
    } else {
        "Custom"
    };
    list_row(
        t,
        format!("notes-skill-item-{}", skill.id),
        skill.name.clone(),
        chosen,
    )
    .pad_xy(tk.inset, space::SM)
    .on_press(move |s: &mut App| {
        s.notes.selected_skill_id = Some(sid.clone());
        s.notes.skill_draft = ui::text::sanitize_display(md_src.as_str());
        s.notes.skill_md.set(&s.notes.skill_draft);
    })
    .child(
        col()
            .grow(1.0)
            .min_w(0.0)
            .gap(space::XXS)
            .child(
                ui::text::body_strong(t, skill.name.as_str())
                    .max_lines(1)
                    .tooltip(skill.name.clone())
                    .min_w(0.0),
            )
            .child(if blocked {
                ui::text::caption(t, format!("Blocked, {kind}"))
                    .key(format!("notes-skill-item-blocked-{}", skill.id))
                    .color(t.colors.danger)
                    .min_w(0.0)
            } else {
                ui::text::caption(t, format!("{}, {kind}", skill.category))
                    .tooltip(skill.summary.clone())
                    .min_w(0.0)
            }),
    )
}

/// A package's group head: name and version, its switch and Remove, and a line of words.
fn package_head(cx: &Cx, pkg: &SkillPackage) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let name = pkg.name.clone();
    let toggle = if pkg.status.can_import() {
        let name = name.clone();
        ui::button(
            cx,
            &format!("notes-package-import-{}", pkg.name),
            "Import",
            Kind::Quiet,
        )
        .on_press(move |s: &mut App, _| import_found(s, name.clone()))
        .build(cx)
    } else if pkg.status.is_active() {
        let name = name.clone();
        ui::switch(
            format!("notes-package-enable-{}", pkg.name),
            format!("Enable {}", pkg.name),
        )
        .on(pkg.enabled)
        .hide_label()
        .on_change(move |s: &mut App, _, on| set_enabled(s, name.clone(), on))
        .build(cx)
    } else {
        col().key(format!("notes-package-inactive-{}", pkg.name))
    };
    let remove = {
        let name = name.clone();
        ui::icon_button(
            cx,
            &format!("notes-package-remove-{}", pkg.name),
            &format!("Remove {}", pkg.name),
            Builtin::Trash,
        )
        .on_press(move |s: &mut App, _| s.notes.packages.confirm_remove = Some(name.clone()))
        .build(cx)
    };
    let title = if pkg.version.is_empty() {
        pkg.name.clone()
    } else {
        format!("{} {}", pkg.name, pkg.version)
    };
    let tip = if pkg.author.is_empty() {
        pkg.description.clone()
    } else {
        format!("{} (by {})", pkg.description, pkg.author)
    };
    let line = match pkg.status.note() {
        Some(note) => ui::text::caption(t, note).key(format!("notes-package-status-{}", pkg.name)),
        None => ui::text::caption(t, pkg.description.clone()),
    };
    col()
        .key(format!("notes-package-{}", pkg.name))
        .w_full()
        .pad_xy(tk.inset, space::SM)
        .gap(space::XXS)
        .child(
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(
                    ui::text::body_strong(t, title.clone())
                        .max_lines(1)
                        .tooltip(title)
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(toggle)
                .child(remove),
        )
        .child(line.max_lines(2).wrap(true).tooltip(tip).min_w(0.0))
}

/// A line of words in the list, held in by the inset.
fn note_line(t: &weft::Theme, key: &str, words: El<App>) -> El<App> {
    let tk = Tokens::of(t);
    row()
        .key(key.to_string())
        .w_full()
        .min_h(tk.row_h)
        .pad_xy(tk.inset, space::XS)
        .align(Align::Center)
        .child(words.w(0.0).grow(1.0).min_w(0.0).max_lines(3).wrap(true))
}

fn skills_list_part(app: &App, cx: &Cx, active: Option<&PlaybookSkill>) -> El<App> {
    let t = cx.theme();
    let st = &app.notes;
    let own: Vec<&PlaybookSkill> = st
        .skills
        .iter()
        .filter(|s| package_of(st, &s.id).is_none())
        .collect();
    let mut list = col().key("notes-skills-rows").w_full();
    if !own.is_empty() {
        list = list.child(note_line(
            t,
            "notes-skills-group-own",
            ui::text::label(t, "Built in and workspace"),
        ));
        for skill in &own {
            list = list.child(skill_row(
                app,
                cx,
                skill,
                active.is_some_and(|a| a.id == skill.id),
            ));
        }
    }
    for pkg in &st.packages.packages {
        list = list.child(ui::divider(t)).child(package_head(cx, pkg));
        if !pkg.enabled && pkg.status.is_active() {
            list = list.child(note_line(
                t,
                &format!("notes-package-off-{}", pkg.name),
                ui::text::caption(t, "Off: the agent does not see these skills."),
            ));
        }
        for id in pkg.skills.iter().filter(|_| pkg.status.is_active()) {
            if let Some(skill) = st.skills.iter().find(|s| &s.id == id) {
                list = list.child(skill_row(
                    app,
                    cx,
                    skill,
                    active.is_some_and(|a| a.id == skill.id),
                ));
            } else if pkg.status.is_active() {
                list = list.child(note_line(
                    t,
                    &format!("notes-package-skill-off-{id}"),
                    ui::text::caption(t, id.clone()),
                ));
            }
        }
    }
    let body = col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "notes-skills-list", ui::Surface::Island)
        .pad_xy(0.0, space::XS)
        .child(list);
    let count = ui::count_label(st.skills.len(), "playbook", "playbooks");
    ui::part("notes-skills-list")
        .bar(ui::part::title_strip(
            t,
            "notes-skills-list-strip",
            Some("Playbooks"),
            Some(&count),
            None,
            [],
        ))
        .body([body])
        .build(t)
}

fn skill_editor_part(cx: &Cx, st: &State) -> El<App> {
    ui::part("notes-skill-editor")
        .title("SKILL.md")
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
}

fn skill_preview_part(cx: &Cx, st: &State, note: Option<String>) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let body = col()
        .key("notes-skill-preview-col")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "notes-skill-preview-col-scroll", ui::Surface::Island)
        .pad_xy(tk.inset, tk.block)
        .child(st.skill_md.view(cx));
    ui::part("notes-skill-preview")
        .bar(ui::part::title_strip(
            t,
            "notes-skill-preview-strip",
            Some("Preview"),
            note.as_deref(),
            None,
            [],
        ))
        .body([body])
        .build(t)
}

pub(super) fn view_playbook_skills(app: &App, cx: &Cx, size: Size) -> El<App> {
    let st = &app.notes;
    let active_skill = st
        .selected_skill_id
        .as_deref()
        .and_then(|id| st.skills.iter().find(|s| s.id == id))
        .or_else(|| st.skills.first());
    let left = skills_list_part(app, cx, active_skill);

    let split = body_split(
        app,
        "notes-skills-split",
        0.3,
        size == Size::Compact,
        body_span(app, cx),
    );
    let right = match active_skill {
        None => ui::part("notes-skill-preview")
            .title("Playbook")
            .body([ui::empty_state(
                cx,
                "notes-skills-empty",
                "No playbooks yet",
                Some("Name one in the field above and create it, or import a package."),
                None,
            )])
            .build(cx.theme()),
        Some(skill) => match package_of(st, &skill.id) {
            Some(pkg) => skill_preview_part(
                cx,
                st,
                Some(format!("read only, from {} {}", pkg.name, pkg.version)),
            ),
            None => match st.skill_mode {
                EditorMode::Edit => skill_editor_part(cx, st),
                EditorMode::Preview => skill_preview_part(cx, st, None),
                EditorMode::Split => {
                    let key = "notes-skill-split";
                    body_split(app, key, 0.5, size == Size::Compact, split.layout().second).build(
                        cx,
                        skill_editor_part(cx, st),
                        skill_preview_part(cx, st, None),
                        move |s| s.notes.splits.at(key),
                    )
                }
            },
        },
    };
    let split = split.build(cx, left, right, |s| s.notes.splits.at("notes-skills-split"));
    col()
        .key("notes-skills-body")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .children(active_skill.and_then(|s| blocked_row(app, cx, s)))
        .child(split)
}
