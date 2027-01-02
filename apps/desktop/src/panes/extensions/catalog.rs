//! Installed and Available: the two lists of extensions, and the detail part of the chosen one.
//!
//! Installed holds what the workspace runs: plugins, saved Luau scripts and saved YAML checks.
//! Available holds the plugins of the registry Penta ships that are not installed yet. A row
//! says its name, kind, version and state; the detail beside it says
//! all of it in words, shows the plugin's guide, and carries install, update and remove with
//! their busy and error states.

use std::cell::RefCell;
use std::rc::Rc;

use ::plugins::{LicenseClass, PluginManifest};
use weft::kit::{SwitchSize, Tone};
use weft::md::Markdown;
use weft::{Builtin, Cx, El, col};

use super::permissions::{self, Permission};
use super::plugins::{self, Failure, Work, license_tone, license_warning};
use super::{ExtensionsTab, State, suggest};
use crate::App;
use crate::i18n;
use crate::panes::Pane;
use crate::panes::tools::LoadedPlugin;
use ui::{self, FadeScroll, Kind, Size, Tokens, form, text as role};

/// What is chosen in the Installed list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Pick {
    Script(String),
    Check(String),
    Plugin(String),
}

/// What the detail of a script or a check shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum InstalledView {
    Details,
    Output,
    Errors,
}

/// A plugin of the registry Penta ships, with its manifest read.
pub(super) struct Available {
    pub plugin: LoadedPlugin,
    pub manifest: Option<PluginManifest>,
    pub permissions: Vec<Permission>,
    /// The technology of this workspace it is for, of those `seen` here.
    pub suggested: Option<suggest::Seen>,
}

impl Available {
    /// Read the manifest of `plugin`'s bundle.
    pub fn load(plugin: LoadedPlugin, seen: &[suggest::Seen]) -> Available {
        let manifest = plugin
            .bundle_dir
            .as_deref()
            .and_then(|dir| PluginManifest::load_from_dir(dir).ok())
            .map(|(m, _)| m);
        let permissions = manifest.as_ref().map(permissions::of).unwrap_or_default();
        Available {
            suggested: suggest::reason(&plugin.suggest_tech, seen),
            plugin,
            manifest,
            permissions,
        }
    }
}

/// The lists' own state: the registry, the queries, the choices and the shown guide.
pub(super) struct Catalog {
    pub registry: Vec<Available>,
    pub installed_query: String,
    pub installed_sel: Option<Pick>,
    pub installed_view: InstalledView,
    pub available_query: String,
    pub available_sel: Option<String>,
    guide: RefCell<Markdown<App>>,
}

impl Default for Catalog {
    fn default() -> Self {
        Self {
            registry: Vec::new(),
            installed_query: String::new(),
            installed_sel: None,
            installed_view: InstalledView::Details,
            available_query: String::new(),
            available_sel: None,
            guide: RefCell::new(crate::panes::notes::new_markdown_doc(
                "extensions-guide-md",
                "",
            )),
        }
    }
}

impl Catalog {
    /// Show the installed plugin `id` in the Installed list.
    pub fn show_installed_plugin(&mut self, id: &str) {
        self.installed_sel = Some(Pick::Plugin(id.to_string()));
        self.installed_view = InstalledView::Details;
        self.installed_query.clear();
    }

    /// Show the registry's plugin `id` in the Available list.
    pub fn show_available(&mut self, id: &str) {
        self.available_sel = Some(id.to_string());
        self.available_query.clear();
    }
}

// ---- Rows ---------------------------------------------------------------------------------

/// The state a row is in, in words, with the tone they are written in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct StateCell {
    pub words: String,
    pub tone: Tone,
    pub tip: String,
}

impl StateCell {
    fn plain(words: String) -> Self {
        Self {
            words,
            tone: Tone::Neutral,
            tip: String::new(),
        }
    }

    fn of(words: String, tone: Tone, tip: impl Into<String>) -> Self {
        Self {
            words,
            tone,
            tip: tip.into(),
        }
    }
}

/// One row of the Installed list.
pub(super) struct Row {
    pub pick: Pick,
    pub name: String,
    pub version: String,
    pub kind: String,
    pub source: String,
    /// What it may do, in a few words.
    pub may: String,
    pub state: StateCell,
    pub enabled: Option<bool>,
    pub error: Option<String>,
    pub updated_at_ms: i64,
    pub size: usize,
    pub severity: Option<String>,
}

/// The kind of plugin a tier and its actions make.
fn plugin_kind(tier: u8, skill_only: bool) -> String {
    i18n::text(match tier {
        0 => "extensions.kind.http_probe",
        1 => "extensions.kind.binary",
        2 => "extensions.kind.container",
        _ if skill_only => "extensions.kind.skill",
        _ => "extensions.kind.host_tool",
    })
}

/// Where a plugin comes from, in a few words: its Git repository, the registry or this folder.
fn source_of(m: &PluginManifest, in_registry: bool) -> String {
    match &m.source {
        Some(s) => {
            let rest = s.git.split_once("://").map_or(s.git.as_str(), |(_, r)| r);
            rest.trim_end_matches('/')
                .trim_end_matches(".git")
                .to_string()
        }
        None if in_registry => i18n::text("extensions.source.registry"),
        None => i18n::text("extensions.source.workspace"),
    }
}

/// Whether version `candidate` is later than `installed`, comparing their numbers part by part.
fn newer(candidate: &str, installed: &str) -> bool {
    let nums = |v: &str| -> Vec<u64> {
        v.split('.')
            .map(|part| {
                part.chars()
                    .take_while(char::is_ascii_digit)
                    .collect::<String>()
                    .parse()
                    .unwrap_or(0)
            })
            .collect()
    };
    let (mut a, mut b) = (nums(candidate), nums(installed));
    let len = a.len().max(b.len());
    a.resize(len, 0);
    b.resize(len, 0);
    a > b
}

/// The registry's plugin that is a later version of the installed `p`.
fn update_for<'a>(cat: &'a Catalog, p: &plugins::Installed) -> Option<&'a Available> {
    cat.registry
        .iter()
        .find(|a| a.plugin.id == p.manifest.id && newer(&a.plugin.version, &p.manifest.version))
}

/// What the workspace has installed, filtered by the query.
pub(super) fn installed_rows(st: &State) -> Vec<Row> {
    let q = st.catalog.installed_query.trim().to_ascii_lowercase();
    let mut rows = Vec::new();
    for s in &st.scripts {
        rows.push(Row {
            pick: Pick::Script(s.id.clone()),
            name: s.name.clone(),
            version: String::new(),
            kind: i18n::text("extensions.kind.luau"),
            source: i18n::text("extensions.source.workspace"),
            may: i18n::text("extensions.may.sandboxed"),
            state: StateCell::plain(i18n::text("extensions.state.ready")),
            enabled: None,
            error: None,
            updated_at_ms: s.updated_at_ms,
            size: s.source.len(),
            severity: None,
        });
    }
    for t in &st.templates {
        let parsed = proxy::parse_yaml_template(&t.yaml_text);
        let active = parsed.as_ref().is_ok_and(|p| p.active.is_some());
        let state = match &parsed {
            Err(e) => StateCell::of(
                i18n::text("extensions.state.invalid"),
                Tone::Danger,
                e.clone(),
            ),
            Ok(_) if t.enabled => StateCell::plain(i18n::text("extensions.state.on")),
            Ok(_) => StateCell::of(
                i18n::text("extensions.state.off"),
                Tone::Neutral,
                i18n::text("extensions.state.off_tip"),
            ),
        };
        rows.push(Row {
            pick: Pick::Check(t.id.clone()),
            name: t.name.clone(),
            version: String::new(),
            kind: i18n::text(if active {
                "extensions.kind.active_check"
            } else {
                "extensions.kind.passive_check"
            }),
            source: i18n::text("extensions.source.workspace"),
            may: i18n::text(if active {
                "extensions.may.probes"
            } else {
                "extensions.may.history"
            }),
            state,
            enabled: Some(t.enabled),
            error: parsed.err(),
            updated_at_ms: t.updated_at_ms,
            size: t.yaml_text.len(),
            severity: Some(t.severity.clone()),
        });
    }
    for p in st.plugins.installed() {
        let m = &p.manifest;
        let id = &m.id;
        let in_registry = st.catalog.registry.iter().any(|a| &a.plugin.id == id);
        let state = if let Some(work) = st.plugins.work.get(id) {
            StateCell::of(i18n::text(work.key()), Tone::Neutral, "")
        } else if let Some(f) = st.plugins.failed.get(id) {
            StateCell::of(
                i18n::text("extensions.state.failed"),
                Tone::Danger,
                f.message.clone(),
            )
        } else if let Some(a) = update_for(&st.catalog, p) {
            let version: [(&str, &dyn std::fmt::Display); 1] = [("version", &a.plugin.version)];
            StateCell::of(
                i18n::format("extensions.state.update_to", &version),
                Tone::Accent,
                i18n::format("extensions.state.available_tip", &version),
            )
        } else {
            StateCell::plain(i18n::text("extensions.state.ready"))
        };
        rows.push(Row {
            pick: Pick::Plugin(id.clone()),
            name: m.name.clone(),
            version: m.version.clone(),
            kind: plugin_kind(
                m.runtime.tier,
                m.actions.is_empty() && m.runtime.skill.is_some(),
            ),
            source: source_of(m, in_registry),
            may: permissions::short(&permissions::of(m)),
            state,
            enabled: None,
            error: None,
            updated_at_ms: 0,
            size: 0,
            severity: None,
        });
    }
    for (dir, err) in &st.plugins.broken {
        let state = match st.plugins.work.get(dir) {
            Some(work) => StateCell::of(i18n::text(work.key()), Tone::Neutral, ""),
            None => StateCell::of(
                i18n::text("extensions.state.invalid"),
                Tone::Danger,
                err.clone(),
            ),
        };
        rows.push(Row {
            pick: Pick::Plugin(dir.clone()),
            name: dir.clone(),
            version: String::new(),
            kind: i18n::text("extensions.kind.plugin"),
            source: i18n::text("extensions.source.workspace"),
            may: String::new(),
            state,
            enabled: None,
            error: Some(err.clone()),
            updated_at_ms: 0,
            size: 0,
            severity: None,
        });
    }
    // Removing left something behind (the plugin folder went, its skill folder did not): the
    // failure stays on a row of its own, and removing again finishes the job.
    for (id, f) in leftovers(st) {
        let state = match st.plugins.work.get(id) {
            Some(work) => StateCell::of(i18n::text(work.key()), Tone::Neutral, ""),
            None => StateCell::of(
                i18n::text("extensions.state.failed"),
                Tone::Danger,
                f.message.clone(),
            ),
        };
        rows.push(Row {
            pick: Pick::Plugin(id.clone()),
            name: id.clone(),
            version: String::new(),
            kind: i18n::text("extensions.kind.plugin"),
            source: i18n::text("extensions.source.workspace"),
            may: String::new(),
            state,
            enabled: None,
            error: None,
            updated_at_ms: 0,
            size: 0,
            severity: None,
        });
    }
    rows.retain(|r| {
        q.is_empty()
            || r.name.to_ascii_lowercase().contains(&q)
            || r.kind.to_ascii_lowercase().contains(&q)
            || r.source.to_ascii_lowercase().contains(&q)
    });
    rows
}

/// Plugins whose removal failed after their folder was already gone, with that failure.
fn leftovers(st: &State) -> impl Iterator<Item = (&String, &Failure)> {
    st.plugins.failed.iter().filter(|(id, f)| {
        f.work == Work::Removing
            && st.plugins.find(id).is_none()
            && !st.plugins.broken.iter().any(|(d, _)| d == *id)
    })
}

/// The registry's plugins that are not installed, filtered by the query.
/// Those for a technology seen here come first.
pub(super) fn available_rows(st: &State) -> Vec<&Available> {
    let q = st.catalog.available_query.trim().to_ascii_lowercase();
    let mut rows: Vec<&Available> = st
        .catalog
        .registry
        .iter()
        .filter(|a| st.plugins.find(&a.plugin.id).is_none())
        .filter(|a| {
            let p = &a.plugin;
            q.is_empty()
                || p.name.to_ascii_lowercase().contains(&q)
                || p.id.to_ascii_lowercase().contains(&q)
                || p.summary.to_ascii_lowercase().contains(&q)
                || p.suite.to_ascii_lowercase().contains(&q)
        })
        .collect();
    rows.sort_by_key(|a| a.suggested.is_none());
    rows
}

// ---- The rail -----------------------------------------------------------------------------

/// What a rail row shows; pressing it chooses it.
struct Entry {
    key: String,
    name: String,
    version: String,
    kind: String,
    may: String,
    state: StateCell,
    dim: bool,
    press: Rc<dyn Fn(&mut App)>,
}

impl Entry {
    fn row(self, cx: &Cx, chosen: bool) -> ui::RailRow<App> {
        // A pinned build reads "0.0.0+<commit>": the row shows the number.
        let version = self.version.split('+').next().unwrap_or_default();
        let mut detail = self.kind;
        if !version.is_empty() {
            detail = format!("{detail} {version}");
        }
        // What it may do, so risk is compared without opening each.
        if !self.may.is_empty() {
            detail = format!("{detail}, {}", self.may);
        }
        let press = self.press;
        let mut row = ui::rail_row(self.key, self.name)
            .detail(detail)
            // What it may do is compared across rows, so it is not cut.
            .wrap_name()
            .selected(chosen)
            .dim(self.dim)
            .on_press(move |app: &mut App, _| press(app));
        if !self.state.words.is_empty() {
            let tag = ui::tag(cx, self.state.words, self.state.tone);
            row = row.trail(if self.state.tip.is_empty() {
                tag
            } else {
                tag.tooltip(self.state.tip)
            });
        }
        row
    }
}

/// The list beside the chosen item's detail, the whole body.
fn list_and_detail(
    app: &App,
    cx: &Cx,
    installed: bool,
    above: Option<El<App>>,
    entries: Vec<Entry>,
    selected: Option<usize>,
    detail: impl FnOnce(f32) -> El<App>,
) -> El<App> {
    let (split_key, list_key, label) = if installed {
        (
            "extensions-installed-split",
            "extensions-installed-table",
            cx.text("extensions.list.installed"),
        )
    } else {
        (
            "extensions-available-split",
            "extensions-available-table",
            cx.text("extensions.list.available"),
        )
    };
    let state = app.extensions.splits.get(split_key);
    let split = ui::master_detail(
        split_key,
        cx.text("extensions.list.resize"),
        &state,
        app.body_box(cx, Pane::Extensions),
    );
    let detail = detail(split.layout().second.0);
    let rows = entries
        .into_iter()
        .enumerate()
        .map(|(i, e)| e.row(cx, selected == Some(i)))
        .collect::<Vec<_>>();
    let rail = col()
        .w_full()
        .h_full()
        .children(above)
        .child(ui::rail_list(cx, list_key, label, rows));
    let body = if installed {
        split.build(cx, rail, detail, |s: &mut App| {
            s.extensions.splits.at("extensions-installed-split")
        })
    } else {
        split.build(cx, rail, detail, |s: &mut App| {
            s.extensions.splits.at("extensions-available-split")
        })
    };
    body.grow(1.0).h(0.0)
}

// ---- Installed ----------------------------------------------------------------------------

/// What the Installed list holds in all.
pub(super) fn installed_total(st: &State) -> usize {
    st.scripts.len()
        + st.templates.len()
        + st.plugins.installed().len()
        + st.plugins.broken.len()
        + leftovers(st).count()
}

pub(super) fn view_installed(app: &App, cx: &Cx) -> El<App> {
    let st = &app.extensions;
    let cat = &st.catalog;
    let rows = installed_rows(st);
    let total = installed_total(st);
    let load_error = match &st.plugins.list {
        plugins::Load::Failed(err) => Some(ui::error_line(
            cx,
            "extensions-installed-plugins-error",
            cx.format("extensions.installed.unreadable", &[("error", err)]),
            |app: &mut App, _| plugins::refresh(app),
        )),
        _ => None,
    };

    let empty = if total == 0 {
        Some(
            if matches!(st.plugins.list, plugins::Load::Loading) && app.host.is_some() {
                ui::loading_state(
                    cx,
                    "extensions-installed-loading",
                    cx.text("extensions.installed.loading"),
                )
            } else {
                ui::empty_state(
                    cx,
                    "extensions-installed-empty",
                    cx.text("extensions.installed.nothing"),
                    Some(cx.text("extensions.installed.nothing_hint")),
                    Some(
                        ui::button(
                            cx,
                            "extensions-installed-open",
                            cx.text("extensions.open_available"),
                            Kind::Primary,
                        )
                        .on_press(|app: &mut App, _| app.extensions.tab = ExtensionsTab::Available)
                        .build(cx),
                    ),
                )
            },
        )
    } else if rows.is_empty() {
        Some(ui::empty_scene(
            cx,
            "extensions-installed-none",
            ui::Art::NoResults,
            cx.text("extensions.installed.no_match"),
            Some(cx.text("extensions.installed.no_match_hint")),
            Some(
                ui::button(
                    cx,
                    "extensions-installed-clear",
                    cx.text("extensions.clear_search"),
                    Kind::Quiet,
                )
                .on_press(|app: &mut App, _| app.extensions.catalog.installed_query.clear())
                .build(cx),
            ),
        ))
    } else {
        None
    };
    let tab = col()
        .key("extensions-installed-tab")
        .grow(1.0)
        .h(0.0)
        .w_full();
    if let Some(empty) = empty {
        return tab.children(load_error).child(empty);
    }

    let selected = cat
        .installed_sel
        .as_ref()
        .and_then(|sel| rows.iter().position(|r| &r.pick == sel))
        .unwrap_or(0);
    let entries = rows
        .iter()
        .map(|r| {
            let key = match &r.pick {
                Pick::Script(id) => format!("script-{id}"),
                Pick::Check(id) => format!("check-{id}"),
                Pick::Plugin(id) => format!("plugin-{id}"),
            };
            let pick = r.pick.clone();
            Entry {
                key: format!("extensions-installed-row-{key}"),
                name: r.name.clone(),
                version: r.version.clone(),
                kind: r.kind.clone(),
                may: r.may.clone(),
                state: r.state.clone(),
                dim: r.enabled == Some(false),
                press: Rc::new(move |app: &mut App| {
                    app.extensions.catalog.installed_sel = Some(pick.clone());
                }),
            }
        })
        .collect();
    tab.child(list_and_detail(
        app,
        cx,
        true,
        load_error,
        entries,
        Some(selected),
        |width| installed_detail(app, cx, Size::of(width), &rows[selected]),
    ))
}

fn installed_detail(app: &App, cx: &Cx, size: Size, r: &Row) -> El<App> {
    let st = &app.extensions;
    if let Pick::Plugin(id) = &r.pick {
        if let Some(p) = st.plugins.find(id) {
            let update = update_for(&st.catalog, p);
            let in_registry = st.catalog.registry.iter().any(|a| &a.plugin.id == id);
            let m = &p.manifest;
            let perms = permissions::of(m);
            return plugin_detail(
                app,
                cx,
                size,
                &Detail {
                    id,
                    name: &m.name,
                    summary: &m.summary,
                    suggested: None,
                    version: &m.version,
                    kind: &r.kind,
                    tier: m.runtime.tier,
                    source: source_of(m, in_registry),
                    license: &m.license,
                    class: m.license_class(),
                    perms: &perms,
                    needs: m
                        .requirements()
                        .ok()
                        .filter(|reqs| !reqs.is_empty())
                        .map(|reqs| {
                            reqs.iter()
                                .map(|q| q.label())
                                .collect::<Vec<_>>()
                                .join(", ")
                        }),
                    skill: m.runtime.skill.as_ref().map(|_| {
                        cx.plural(
                            "extensions.detail.skill_files",
                            p.skill_files as f64,
                            &[("id", id), ("count", &p.skill_files)],
                        )
                    }),
                    on_path: None,
                    capabilities: &m.capabilities,
                    guide: &p.guide,
                    installed: Some(p),
                    update,
                    bundle: None,
                },
            );
        }
        // A folder under plugins/ whose manifest does not load, or what a removal left.
        return broken_detail(app, cx, id, r.error.as_deref());
    }
    script_detail(app, cx, size, r)
}

/// The detail of a plugin folder that cannot be read: why, and the way to remove it.
fn broken_detail(app: &App, cx: &Cx, id: &str, error: Option<&str>) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.extensions.plugins;
    let working = st.work.get(id).copied();
    let remove = {
        let id = id.to_string();
        ui::button(
            cx,
            "extensions-detail-remove",
            cx.text("extensions.remove.button"),
            Kind::Quiet,
        )
        .icon(Builtin::Trash)
        .disabled(working.is_some() || app.host.is_none())
        .on_press(move |app: &mut App, _| plugins::request_remove(app, id.clone()))
        .build(cx)
    };
    let mut body = col().w_full().gap(tk.block);
    body = match error {
        Some(error) => body
            .child(ui::form::error(
                cx.theme(),
                "extensions-detail-invalid",
                &cx.format(
                    "extensions.broken.unreadable",
                    &[("id", &id), ("error", &error)],
                ),
            ))
            .child(role::body(t, cx.text("extensions.broken.fix")).color(t.colors.text_muted)),
        None => body
            .child(role::body(t, cx.text("extensions.broken.leftover")).color(t.colors.text_muted)),
    };
    if let Some(f) = st.failed.get(id) {
        body = body.child(failure_line(cx, id, f));
    }
    detail_part(
        cx,
        id,
        None,
        working.map(|w| (cx.text(w.key()).to_string(), Tone::Neutral)),
        (vec![remove], Vec::new()),
        body,
    )
}

/// The detail of a saved script or check: its facts, the output of its last run and its errors.
fn script_detail(app: &App, cx: &Cx, size: Size, r: &Row) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.extensions;
    let tabs = ui::segmented(
        "extensions-installed-detail-tabs",
        cx.text("extensions.detail.tabs"),
        [
            cx.text("extensions.detail.details"),
            cx.text("extensions.script.output"),
            cx.text("extensions.detail.errors"),
        ],
    )
    .selected(Some(match st.catalog.installed_view {
        InstalledView::Details => 0,
        InstalledView::Output => 1,
        InstalledView::Errors => 2,
    }))
    .on_select(|app: &mut App, _, i| {
        app.extensions.catalog.installed_view = match i {
            1 => InstalledView::Output,
            2 => InstalledView::Errors,
            _ => InstalledView::Details,
        };
    })
    .build(cx);
    let pick = r.pick.clone();
    let edit = ui::button(
        cx,
        "extensions-installed-edit",
        cx.text("ui.edit"),
        Kind::Quiet,
    )
    .icon(Builtin::Pencil)
    .on_press(move |app: &mut App, _| match &pick {
        Pick::Script(id) => {
            let rec = app.extensions.scripts.iter().find(|s| &s.id == id).cloned();
            app.extensions.select_script(rec.as_ref());
            app.extensions.tab = ExtensionsTab::LuauScripts;
        }
        Pick::Check(id) => {
            if let Some(rec) = app
                .extensions
                .templates
                .iter()
                .find(|t| &t.id == id)
                .cloned()
            {
                app.extensions.select_template(&rec);
            }
            app.extensions.tab = ExtensionsTab::YamlTemplates;
        }
        Pick::Plugin(_) => {}
    })
    .build(cx);

    let shown_script = matches!(&r.pick, Pick::Script(id) if st.selected_script_id.as_deref() == Some(id.as_str()));
    let body: El<App> = match st.catalog.installed_view {
        InstalledView::Details => {
            let mut facts = vec![form::row(
                cx,
                "extensions-installed-type",
                size,
                cx.text("extensions.detail.kind"),
                "",
                ui::form::value(t, r.kind.clone()),
            )];
            if let (Pick::Check(id), Some(on)) = (&r.pick, r.enabled) {
                let id = id.clone();
                facts.push(form::inline(
                    cx,
                    "extensions-installed-enabled",
                    cx.text("ui.enabled"),
                    cx.text("extensions.detail.enabled_note"),
                    ui::switch("extensions-installed-enabled-switch", cx.text("ui.enabled"))
                        .on(on)
                        .size(SwitchSize::Small)
                        .hide_label()
                        .on_change(move |app: &mut App, _, v| {
                            super::actions::set_template_enabled_action(app, &id, v);
                        })
                        .build(cx),
                ));
            } else {
                facts.push(form::row(
                    cx,
                    "extensions-installed-loaded",
                    size,
                    cx.text("extensions.detail.runs"),
                    "",
                    ui::form::value(t, cx.text("extensions.detail.runs_scripts")),
                ));
            }
            if let Some(sev) = &r.severity {
                facts.push(form::row(
                    cx,
                    "extensions-installed-sev",
                    size,
                    cx.text("extensions.runs.severity"),
                    "",
                    ui::form::value(t, super::severity_words(sev))
                        .color(ui::tool::tone_ink(t, ui::tool::severity_tone(sev))),
                ));
            }
            facts.push(form::row(
                cx,
                "extensions-installed-size",
                size,
                cx.text("ui.size"),
                "",
                ui::text::figure(t, format!("{} B", r.size)),
            ));
            facts.push(form::row(
                cx,
                "extensions-installed-updated",
                size,
                cx.text("extensions.detail.updated"),
                "",
                ui::text::figure(
                    t,
                    if r.updated_at_ms <= 0 {
                        "—".to_string()
                    } else {
                        ui::utc_stamp(r.updated_at_ms)
                    },
                ),
            ));
            form::group(
                cx,
                "extensions-installed-facts",
                cx.text("extensions.detail.about"),
                None,
                facts,
            )
        }
        InstalledView::Output => match (&r.pick, &st.script_result) {
            (Pick::Script(_), Some(Ok(_))) if shown_script && !st.script_log.is_empty() => {
                let version = ui::text_version(&st.script_log);
                ui::code_view(
                    "extensions-installed-output",
                    st.script_log.clone(),
                    version,
                )
                .max_height(320.0)
                .build(cx)
            }
            (Pick::Check(id), _) => {
                let n = st
                    .check_matches
                    .iter()
                    .filter(|m| &m.template_id == id)
                    .count();
                role::body(
                    t,
                    if n == 0 {
                        cx.text("extensions.detail.no_matches").to_string()
                    } else {
                        cx.format("extensions.detail.matches", &[("count", &n)])
                    },
                )
                .color(t.colors.text_muted)
            }
            _ => role::body(t, cx.text("extensions.detail.no_output")).color(t.colors.text_muted),
        },
        InstalledView::Errors => match (&r.error, &st.script_result) {
            (Some(err), _) => role::body(t, err.as_str()).color(t.colors.danger),
            (None, Some(Err(why))) if shown_script => {
                role::body(t, why.as_str()).color(t.colors.danger)
            }
            (
                None,
                Some(Ok(super::ScriptReport {
                    end: super::ScriptEnd::Failed(why),
                    ..
                })),
            ) if shown_script => role::body(t, why.as_str()).color(t.colors.danger),
            _ => role::body(t, cx.text("extensions.detail.no_errors")).color(t.colors.text_muted),
        },
    };
    let strip = ui::part::title_strip(
        t,
        "extensions-detail-strip",
        Some(&r.name),
        Some(&r.kind),
        None,
        [tabs],
    );
    ui::part("extensions-detail")
        .bar(strip)
        .body([col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .fade_scroll_y(cx, "extensions-detail-scroll", ui::Surface::Island)
            .pad(tk.inset)
            .child(form::column("extensions-detail-column", body))])
        .body([ui::action_bar(cx, "extensions-detail-actions", [], [edit])])
        .build(t)
        .grow(1.0)
        .h(0.0)
}

// ---- Available ----------------------------------------------------------------------------

pub(super) fn view_available(app: &App, cx: &Cx) -> El<App> {
    let st = &app.extensions;
    let cat = &st.catalog;
    let rows = available_rows(st);
    let waiting = available_total(st);
    let empty = if cat.registry.is_empty() {
        Some(ui::empty_state(
            cx,
            "extensions-available-empty",
            cx.text("extensions.available.empty"),
            Some(cx.text("extensions.available.empty_hint")),
            Some(
                ui::button(
                    cx,
                    "extensions-available-reload",
                    cx.text("ui.refresh"),
                    Kind::Quiet,
                )
                .on_press(|app: &mut App, _| super::actions::refresh_workspace_data(app))
                .build(cx),
            ),
        ))
    } else if waiting == 0 {
        Some(ui::empty_state(
            cx,
            "extensions-available-done",
            cx.text("extensions.available.done"),
            Some(cx.text("extensions.available.done_hint")),
            Some(
                ui::button(
                    cx,
                    "extensions-available-open",
                    cx.text("extensions.open_installed"),
                    Kind::Quiet,
                )
                .on_press(|app: &mut App, _| app.extensions.tab = ExtensionsTab::Installed)
                .build(cx),
            ),
        ))
    } else if rows.is_empty() {
        Some(ui::empty_scene(
            cx,
            "extensions-available-none",
            ui::Art::NoResults,
            cx.text("extensions.available.no_match"),
            Some(cx.text("extensions.available.no_match_hint")),
            Some(
                ui::button(
                    cx,
                    "extensions-available-clear",
                    cx.text("extensions.clear_search"),
                    Kind::Quiet,
                )
                .on_press(|app: &mut App, _| app.extensions.catalog.available_query.clear())
                .build(cx),
            ),
        ))
    } else {
        None
    };
    let tab = col()
        .key("extensions-available-tab")
        .grow(1.0)
        .h(0.0)
        .w_full();
    if let Some(empty) = empty {
        return tab.child(empty);
    }

    let selected = cat
        .available_sel
        .as_deref()
        .and_then(|id| rows.iter().position(|a| a.plugin.id == id))
        .unwrap_or(0);
    let entries = rows
        .iter()
        .map(|a| {
            let p = &a.plugin;
            let id = p.id.clone();
            let state = if let Some(work) = st.plugins.work.get(&p.id) {
                StateCell::of(cx.text(work.key()).to_string(), Tone::Neutral, "")
            } else if let Some(f) = st.plugins.failed.get(&p.id) {
                StateCell::of(
                    cx.text("extensions.state.failed").to_string(),
                    Tone::Danger,
                    f.message.clone(),
                )
            } else if a.suggested.is_some() {
                StateCell::plain(cx.text("extensions.state.suggested").to_string())
            } else {
                // Every row of this list is not installed: only what differs gets a tag.
                StateCell::plain(String::new())
            };
            Entry {
                key: format!("extensions-available-row-{}", p.id),
                name: p.name.clone(),
                version: p.version.clone(),
                kind: plugin_kind(
                    p.tier,
                    a.manifest
                        .as_ref()
                        .is_some_and(|m| m.actions.is_empty() && m.runtime.skill.is_some()),
                ),
                may: permissions::short(&a.permissions),
                state,
                dim: false,
                press: Rc::new(move |app: &mut App| {
                    app.extensions.catalog.available_sel = Some(id.clone());
                }),
            }
        })
        .collect();
    tab.child(list_and_detail(
        app,
        cx,
        false,
        None,
        entries,
        Some(selected),
        |width| available_detail(app, cx, Size::of(width), rows[selected]),
    ))
}

/// The registry's plugins that are not installed.
pub(super) fn available_total(st: &State) -> usize {
    st.catalog
        .registry
        .iter()
        .filter(|a| st.plugins.find(&a.plugin.id).is_none())
        .count()
}

fn available_detail(app: &App, cx: &Cx, size: Size, a: &Available) -> El<App> {
    let p = &a.plugin;
    let m = a.manifest.as_ref();
    let kind = plugin_kind(
        p.tier,
        m.is_some_and(|m| m.actions.is_empty() && m.runtime.skill.is_some()),
    );
    plugin_detail(
        app,
        cx,
        size,
        &Detail {
            id: &p.id,
            name: &p.name,
            summary: &p.summary,
            version: &p.version,
            kind: &kind,
            tier: p.tier,
            source: m.map_or_else(
                || cx.text("extensions.source.registry").to_string(),
                |m| source_of(m, true),
            ),
            license: &p.license,
            class: ::plugins::classify_license(&p.license),
            perms: &a.permissions,
            needs: m
                .and_then(|m| m.requirements().ok())
                .filter(|reqs| !reqs.is_empty())
                .map(|reqs| {
                    reqs.iter()
                        .map(|q| q.label())
                        .collect::<Vec<_>>()
                        .join(", ")
                }),
            suggested: a.suggested.as_ref(),
            skill: None,
            on_path: Some(p.installed_on_path),
            capabilities: &p.capabilities,
            guide: &p.guide_markdown,
            installed: None,
            update: None,
            bundle: Some(p.bundle_dir.clone()),
        },
    )
}

// ---- The detail part of a plugin ----------------------------------------------------------

/// What the detail part of a plugin, installed or available, says.
struct Detail<'a> {
    id: &'a str,
    name: &'a str,
    summary: &'a str,
    version: &'a str,
    kind: &'a str,
    /// The tier (0 to 3) of the plugin's runtime, said next to its kind.
    tier: u8,
    source: String,
    license: &'a str,
    class: LicenseClass,
    perms: &'a [Permission],
    needs: Option<String>,
    suggested: Option<&'a suggest::Seen>,
    skill: Option<String>,
    /// Whether its tool is on `PATH`; only the registry knows.
    on_path: Option<bool>,
    capabilities: &'a [String],
    guide: &'a str,
    installed: Option<&'a plugins::Installed>,
    update: Option<&'a Available>,
    /// The bundle to install from (`Some` for an available plugin; the folder may be missing).
    bundle: Option<Option<std::path::PathBuf>>,
}

fn failure_line(cx: &Cx, id: &str, f: &Failure) -> El<App> {
    let (id, work) = (id.to_string(), f.work);
    ui::error_line(
        cx,
        "extensions-detail-error",
        f.message.clone(),
        move |app: &mut App, _| retry(app, &id, work),
    )
}

/// Do again what failed for plugin `id`.
fn retry(app: &mut App, id: &str, work: Work) {
    match work {
        Work::Removing => plugins::request_remove(app, id.to_string()),
        Work::Skill => plugins::finish_skill(app, id.to_string()),
        _ => {
            let dir = app
                .extensions
                .catalog
                .registry
                .iter()
                .find(|a| a.plugin.id == id)
                .and_then(|a| a.plugin.bundle_dir.clone());
            plugins::install_from_store(app, id.to_string(), dir);
        }
    }
}

/// The chosen item: its name, version and state over its content, which scrolls, and its
/// actions at the foot.
fn detail_part(
    cx: &Cx,
    id: &str,
    version: Option<&str>,
    status: Option<(String, Tone)>,
    (start, end): (Vec<El<App>>, Vec<El<App>>),
    body: El<App>,
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let count = version.map(|v| cx.format("extensions.detail.version", &[("version", &v)]));
    let strip = ui::part::title_strip(
        t,
        "extensions-detail-strip",
        Some(id),
        count.as_deref(),
        status,
        [],
    );
    let mut part = ui::part("extensions-detail").bar(strip).body([col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "extensions-detail-scroll", ui::Surface::Island)
        .pad(tk.inset)
        .child(form::column("extensions-detail-column", body))]);
    if !start.is_empty() || !end.is_empty() {
        part = part.body([ui::action_bar(cx, "extensions-detail-actions", start, end)]);
    }
    // It fills the column beside the list, so the bar sits at its foot.
    part.build(t).grow(1.0).h(0.0)
}

fn plugin_detail(app: &App, cx: &Cx, size: Size, d: &Detail) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.extensions;
    let work = st.plugins.work.get(d.id).copied();
    let failed = st.plugins.failed.get(d.id);
    let busy = work.is_some();
    // Its folder is in use until a run stops: neither update nor remove then.
    let running = plugins::is_running(&st.plugins, d.id);

    // Remove at the start of the foot bar; at its end one primary: Update when there is one,
    // else Install.
    let mut group = ui::button_row("extensions-detail-buttons");
    let mut remove = None;
    if let Some(bundle) = &d.bundle {
        let (id, dir) = (d.id.to_string(), bundle.clone());
        let kind = if d.update.is_some() {
            Kind::Quiet
        } else {
            Kind::Primary
        };
        let off =
            busy || app.host.is_none() || bundle.is_none() || permissions::unreadable(d.perms);
        group = group.button(
            "extensions-detail-install",
            cx.text("extensions.detail.install"),
            kind,
            move |b| {
                b.icon(Builtin::Download)
                    .disabled(off)
                    .on_press(move |app: &mut App, _| {
                        plugins::install_from_store(app, id.clone(), dir.clone());
                    })
            },
        );
    }
    if let Some(a) = d.update {
        let (id, dir) = (d.id.to_string(), a.plugin.bundle_dir.clone());
        let off = busy
            || app.host.is_none()
            || dir.is_none()
            || running
            || permissions::unreadable(&a.permissions);
        group = group.button(
            "extensions-detail-update",
            &cx.format(
                "extensions.state.update_to",
                &[("version", &a.plugin.version)],
            ),
            Kind::Primary,
            move |b| {
                b.icon(Builtin::Download)
                    .disabled(off)
                    .on_press(move |app: &mut App, _| {
                        plugins::install_from_store(app, id.clone(), dir.clone());
                    })
            },
        );
    }
    if d.installed.is_some() {
        let id = d.id.to_string();
        let off = busy || app.host.is_none() || running;
        remove = Some(
            ui::button(
                cx,
                "extensions-detail-remove",
                cx.text("extensions.remove.button"),
                Kind::Quiet,
            )
            .icon(Builtin::Trash)
            .disabled(off)
            .on_press(move |app: &mut App, _| plugins::request_remove(app, id.clone()))
            .build(cx),
        );
    }
    let status = match (work, failed) {
        (Some(w), _) => Some((cx.text(w.key()).to_string(), Tone::Neutral)),
        (None, Some(_)) => Some((cx.text("extensions.state.failed").to_string(), Tone::Danger)),
        _ => None,
    };
    let licence_note = license_warning(d.class).unwrap_or_default();

    let suggested = d.suggested.map(|seen| {
        form::row(
            cx,
            "extensions-detail-suggested",
            size,
            cx.text("extensions.detail.suggested"),
            cx.text("extensions.detail.suggested_note"),
            ui::form::value(
                t,
                cx.format(
                    "extensions.detail.seen_on",
                    &[("tech", &seen.tech), ("place", &seen.place)],
                ),
            ),
        )
    });
    let mut about: Vec<El<App>> = suggested.into_iter().collect();
    about.extend([
        form::row(
            cx,
            "extensions-detail-kind",
            size,
            cx.text("extensions.detail.kind"),
            "",
            ui::form::value(
                t,
                cx.format(
                    "extensions.detail.kind_tier",
                    &[("kind", &d.kind), ("tier", &d.tier)],
                ),
            ),
        ),
        form::row(
            cx,
            "extensions-detail-source",
            size,
            cx.text("extensions.detail.source"),
            "",
            ui::form::value(t, d.source.clone()),
        ),
        form::row(
            cx,
            "extensions-detail-license",
            size,
            cx.text("extensions.detail.licence"),
            &licence_note,
            ui::controls(
                cx,
                [ui::tag(
                    cx,
                    if d.license.is_empty() {
                        d.class.label().to_string()
                    } else {
                        format!("{}, {}", d.license, d.class.label())
                    },
                    license_tone(d.class),
                )],
            ),
        ),
    ]);
    if !d.capabilities.is_empty() {
        about.push(form::row(
            cx,
            "extensions-detail-caps",
            size,
            cx.text("extensions.detail.capabilities"),
            "",
            ui::form::value(t, d.capabilities.join(", ")),
        ));
    }
    if let Some(needs) = &d.needs {
        about.push(form::row(
            cx,
            "extensions-detail-needs",
            size,
            cx.text("extensions.detail.needs"),
            cx.text("extensions.detail.needs_note"),
            ui::form::value(t, needs.clone()),
        ));
    }
    if let Some(skill) = &d.skill {
        about.push(form::row(
            cx,
            "extensions-detail-skill",
            size,
            cx.text("extensions.detail.skill"),
            cx.text("extensions.detail.skill_note"),
            ui::form::value(t, skill.clone()),
        ));
    }
    if let Some(on_path) = d.on_path {
        about.push(form::row(
            cx,
            "extensions-detail-path",
            size,
            cx.text("extensions.detail.on_path"),
            if on_path {
                cx.text("extensions.detail.on_path_yes")
            } else {
                cx.text("extensions.detail.on_path_no")
            },
            ui::form::value(t, cx.text(if on_path { "ui.yes" } else { "ui.no" })),
        ));
    }

    let mut sections = vec![
        form::group(
            cx,
            "extensions-detail-about",
            cx.text("extensions.detail.about"),
            None,
            about,
        ),
        form::group(
            cx,
            "extensions-detail-permissions",
            cx.text("extensions.detail.permissions"),
            Some(ui::info(
                cx,
                "extensions-detail-permissions-info",
                cx.text("extensions.detail.permissions_info"),
            )),
            [permissions::list(
                cx,
                "extensions-detail-perm-list",
                d.perms,
                &[],
            )],
        ),
    ];
    if let Some(p) = d.installed {
        for (i, part) in plugins::view_run(app, cx, size, &p.manifest)
            .into_iter()
            .enumerate()
        {
            sections.push(
                col()
                    .key(format!("extensions-detail-run-{i}"))
                    .w_full()
                    .child(part),
            );
        }
    }
    sections.push(guide_section(cx, &st.catalog, d.guide));

    let mut body = col().w_full().gap(tk.inset);
    if !d.summary.is_empty() {
        body = body.child(role::body(t, d.summary).color(t.colors.text_muted));
    }
    if let Some(f) = failed {
        body = body.child(failure_line(cx, d.id, f));
    }
    let body = body.children(sections);
    detail_part(
        cx,
        d.name,
        Some(d.version),
        status,
        (remove.into_iter().collect(), vec![group.build(cx)]),
        body,
    )
}

/// The plugin's `GUIDE.md`, rendered.
fn guide_section(cx: &Cx, cat: &Catalog, guide: &str) -> El<App> {
    let t = cx.theme();
    let clean = ui::text::sanitize_display(guide);
    let content = if clean.trim().is_empty() {
        role::body(t, cx.text("extensions.detail.no_guide")).color(t.colors.text_muted)
    } else {
        let mut doc = cat.guide.borrow_mut();
        if doc.source() != clean {
            doc.set(&clean);
        }
        col()
            .key("extensions-detail-guide-body")
            .w_full()
            .child(doc.view(cx))
    };
    form::group(
        cx,
        "extensions-detail-guide",
        cx.text("extensions.detail.guide"),
        None,
        [content],
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use domain::AuditTemplateRecord;
    use proxy::sample_audit_template_yaml;

    use super::super::data::ScriptRecord;
    use super::*;

    #[test]
    fn installed_lists_scripts_and_checks_and_flags_broken_yaml() {
        let mut st = State {
            scripts: vec![ScriptRecord {
                id: "s1".into(),
                name: "Inspect message".into(),
                source: "function run(m) return m end".into(),
                updated_at_ms: 1,
            }],
            templates: vec![
                AuditTemplateRecord {
                    id: "good".into(),
                    name: "Server banner".into(),
                    severity: "low".into(),
                    enabled: false,
                    yaml_text: sample_audit_template_yaml().to_string(),
                    updated_at_ms: 2,
                },
                AuditTemplateRecord {
                    id: "bad".into(),
                    name: "Broken".into(),
                    severity: "high".into(),
                    enabled: true,
                    yaml_text: "id: [".into(),
                    updated_at_ms: 3,
                },
            ],
            ..State::default()
        };
        let rows = installed_rows(&st);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].enabled, None, "scripts have no on switch");
        assert_eq!(rows[1].enabled, Some(false));
        assert!(rows[1].error.is_none());
        assert_eq!(rows[1].state.words, "Off");
        assert!(
            rows[2].error.is_some(),
            "a check that does not parse reads Invalid"
        );
        assert_eq!(rows[2].state.words, "Invalid");

        st.catalog.installed_query = "passive".into();
        let rows = installed_rows(&st);
        assert!(rows.iter().all(|r| r.kind == "Passive check"));
        assert_eq!(rows.len(), 2);
    }

    #[test]
    fn a_later_version_is_an_update_and_an_equal_or_earlier_one_is_not() {
        assert!(newer("1.2.0", "1.1.9"));
        assert!(newer("2.0", "1.9.9"));
        assert!(newer("7.95.1", "7.95.0"));
        assert!(!newer("7.95.0", "7.95.0"));
        assert!(!newer("1.0.0", "1.0"));
        assert!(!newer("1.0", "1.0.0"));
        assert!(newer("1.0.1", "1.0"));
        assert!(!newer("0.9.0", "1.0.0"));
        assert!(!newer("0.0.0+b76cf16b6b6b", "0.0.0+aaaaaaaaaaaa"));
    }
}
