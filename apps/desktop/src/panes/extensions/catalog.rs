//! Installed and Available: the two lists of extensions, and the detail part of the chosen one.
//!
//! Installed holds what the workspace runs: plugins, saved Luau scripts and saved YAML checks.
//! Available holds the plugins of the registry Penta ships that are not installed yet. A row
//! says its name, version, kind, source, state and what it may do (badges); the detail part says
//! all of it in words, shows the plugin's guide, and carries install, update and remove with
//! their busy and error states.

use std::cell::RefCell;
use std::rc::Rc;

use penta_plugins::{LicenseClass, PluginManifest};
use weft::kit::{Banner, SwitchSize, Tone};
use weft::md::Markdown;
use weft::{Align, Builtin, Cursor, Cx, El, col, row};

use super::permissions::{self, Badge, Permission};
use super::plugins::{self, Failure, Work, license_tone, license_warning};
use super::{ExtensionsTab, State};
use crate::App;
use crate::panes::tools::LoadedPlugin;
use crate::ui::{self, FadeScroll, Item, Kind, Size, Tokens, form, grid, space, text as role};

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
}

impl Available {
    /// Read the manifest of `plugin`'s bundle.
    pub fn load(plugin: LoadedPlugin) -> Available {
        let manifest = plugin
            .bundle_dir
            .as_deref()
            .and_then(|dir| PluginManifest::load_from_dir(dir).ok())
            .map(|(m, _)| m);
        let permissions = manifest.as_ref().map(permissions::of).unwrap_or_default();
        Available {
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
    fn plain(words: &str) -> Self {
        Self {
            words: words.to_string(),
            tone: Tone::Neutral,
            tip: String::new(),
        }
    }

    fn of(words: &str, tone: Tone, tip: impl Into<String>) -> Self {
        Self {
            words: words.to_string(),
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
    pub kind: &'static str,
    pub source: String,
    pub state: StateCell,
    pub badges: Vec<Badge>,
    pub enabled: Option<bool>,
    pub error: Option<String>,
    pub updated_at_ms: i64,
    pub size: usize,
    pub severity: Option<String>,
}

/// The kind of plugin a tier and its actions make.
fn plugin_kind(tier: u8, skill_only: bool) -> &'static str {
    match tier {
        0 => "HTTP probe",
        1 => "Binary",
        2 => "Container",
        _ if skill_only => "Skill",
        _ => "Host tool",
    }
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
        None if in_registry => "Penta registry".to_string(),
        None => "This workspace".to_string(),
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
            kind: "Luau script",
            source: "This workspace".to_string(),
            state: StateCell::plain("Ready"),
            badges: vec![Badge {
                label: "Sandboxed",
                wide: false,
            }],
            enabled: None,
            error: None,
            updated_at_ms: s.updated_at_ms,
            size: s.source.len(),
            severity: None,
        });
    }
    for t in &st.templates {
        let parsed = penta_proxy::parse_yaml_template(&t.yaml_text);
        let active = parsed.as_ref().is_ok_and(|p| p.active.is_some());
        let state = match &parsed {
            Err(e) => StateCell::of("Invalid", Tone::Danger, e.clone()),
            Ok(_) if t.enabled => StateCell::plain("On"),
            Ok(_) => StateCell::of("Off", Tone::Neutral, "Not used in check runs or scans"),
        };
        rows.push(Row {
            pick: Pick::Check(t.id.clone()),
            name: t.name.clone(),
            version: String::new(),
            kind: if active {
                "Active check"
            } else {
                "Passive check"
            },
            source: "This workspace".to_string(),
            state,
            badges: vec![if active {
                Badge {
                    label: "Sends probes",
                    wide: true,
                }
            } else {
                Badge {
                    label: "Reads History",
                    wide: false,
                }
            }],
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
        let perms = permissions::of(m);
        let state = if let Some(work) = st.plugins.work.get(id) {
            StateCell::of(work.words(), Tone::Neutral, "")
        } else if let Some(f) = st.plugins.failed.get(id) {
            StateCell::of("Failed", Tone::Danger, f.message.clone())
        } else if let Some(a) = update_for(&st.catalog, p) {
            StateCell::of(
                &format!("Update to {}", a.plugin.version),
                Tone::Accent,
                format!("{} is available", a.plugin.version),
            )
        } else {
            StateCell::plain("Ready")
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
            state,
            badges: permissions::badges(&perms),
            enabled: None,
            error: None,
            updated_at_ms: 0,
            size: 0,
            severity: None,
        });
    }
    for (dir, err) in &st.plugins.broken {
        let state = match st.plugins.work.get(dir) {
            Some(work) => StateCell::of(work.words(), Tone::Neutral, ""),
            None => StateCell::of("Invalid", Tone::Danger, err.clone()),
        };
        rows.push(Row {
            pick: Pick::Plugin(dir.clone()),
            name: dir.clone(),
            version: String::new(),
            kind: "Plugin",
            source: "This workspace".to_string(),
            state,
            badges: Vec::new(),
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
            Some(work) => StateCell::of(work.words(), Tone::Neutral, ""),
            None => StateCell::of("Failed", Tone::Danger, f.message.clone()),
        };
        rows.push(Row {
            pick: Pick::Plugin(id.clone()),
            name: id.clone(),
            version: String::new(),
            kind: "Plugin",
            source: "This workspace".to_string(),
            state,
            badges: Vec::new(),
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
pub(super) fn available_rows(st: &State) -> Vec<&Available> {
    let q = st.catalog.available_query.trim().to_ascii_lowercase();
    st.catalog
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
        .collect()
}

// ---- The tables ---------------------------------------------------------------------------

const COLS: [grid::Col<'static>; 6] = [
    grid::Col::fill("Name", 160.0),
    grid::Col::num("Version", 80.0).drops(4),
    grid::Col::text("Kind", 120.0).drops(2),
    grid::Col::text("Source", 176.0).drops(3),
    grid::Col::text("State", 128.0),
    grid::Col::text("Permissions", 264.0).drops(1),
];

/// What a table row shows; pressing it chooses it.
struct Entry {
    key: String,
    name: String,
    version: String,
    kind: String,
    source: String,
    state: StateCell,
    badges: Vec<Badge>,
    press: Rc<dyn Fn(&mut App)>,
}

fn badges_cell(cx: &Cx, badges: &[Badge]) -> El<App> {
    if badges.is_empty() {
        return grid::words(
            &grid::Ink::of(cx.theme()),
            "None",
            cx.theme().colors.text_muted,
        );
    }
    row().gap(space::XS).align(Align::Center).children(
        badges
            .iter()
            .map(|b| ui::tag(cx, b.label, b.tone()).shrink(0.0)),
    )
}

fn table(
    cx: &Cx,
    width: f32,
    key: &str,
    scroll: &str,
    entries: Vec<Entry>,
    selected: Option<usize>,
) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let table = grid::Table::new(&ink, &COLS).fit(width);
    let rows = entries
        .into_iter()
        .enumerate()
        .map(|(i, e)| {
            let state_ink = match e.state.tone {
                Tone::Neutral => ink.body,
                Tone::Accent => t.colors.accent,
                tone => ui::tool::tone_ink(t, tone),
            };
            let state = grid::words(&ink, e.state.words.clone(), state_ink);
            let state = if e.state.tip.is_empty() {
                state
            } else {
                state.tooltip(e.state.tip.clone())
            };
            let cells = [
                Some(grid::words(&ink, e.name.clone(), ink.strong)),
                (!e.version.is_empty()).then(|| {
                    // A pinned build reads "0.0.0+<commit>": the row shows the number, the tooltip all.
                    let shown = e.version.split('+').next().unwrap_or_default();
                    grid::figure(&ink, shown).tooltip(e.version.clone())
                }),
                Some(grid::words(&ink, e.kind, ink.body)),
                Some(grid::words(&ink, e.source, ink.muted)),
                Some(state),
                Some(badges_cell(cx, &e.badges)),
            ];
            let press = e.press;
            table
                .row(selected == Some(i), cells)
                .key(e.key)
                .label(e.name)
                .cursor(Cursor::Pointer)
                .on_press(move |app: &mut App| press(app))
        })
        .collect();
    table.list(cx, key, scroll, rows, None)
}

/// A list's part: its title and count in the strip, `body` under it.
fn list_part(cx: &Cx, key: &str, title: &str, count: &str, body: El<App>) -> El<App> {
    let t = cx.theme();
    ui::part(key)
        .bar(ui::part::title_strip(
            t,
            &format!("{key}-strip"),
            Some(title),
            Some(count),
            None,
            [],
        ))
        .body([body])
        .build(t)
}

fn search(cx: &Cx, key: &str, words: &str, query: &str, installed: bool) -> El<App> {
    ui::field(cx, key, words, query)
        .placeholder(words)
        .on_change(move |app: &mut App, _, v| {
            let cat = &mut app.extensions.catalog;
            if installed {
                cat.installed_query = v;
            } else {
                cat.available_query = v;
            }
        })
        .build(cx)
}

fn toolbar(app: &App, cx: &Cx, key: &str, width: f32, size: Size, search: El<App>) -> El<App> {
    let search_w = if size == Size::Compact { 180.0 } else { 260.0 };
    ui::toolbar(key, width)
        .start(Item::new(search.w(search_w), search_w))
        .build(app, cx)
}

// ---- Installed ----------------------------------------------------------------------------

pub(super) fn view_installed(app: &App, cx: &Cx, width: f32, size: Size) -> El<App> {
    let t = cx.theme();
    let st = &app.extensions;
    let cat = &st.catalog;
    let rows = installed_rows(st);
    let total = st.scripts.len()
        + st.templates.len()
        + st.plugins.installed().len()
        + st.plugins.broken.len()
        + leftovers(st).count();
    let count = format!("{} of {total}", rows.len());
    let bar = toolbar(
        app,
        cx,
        "extensions-installed-toolbar",
        width,
        size,
        search(
            cx,
            "extensions-installed-search",
            "Search installed",
            &cat.installed_query,
            true,
        ),
    );

    let selected = cat
        .installed_sel
        .as_ref()
        .and_then(|sel| rows.iter().position(|r| &r.pick == sel))
        .or(if rows.is_empty() { None } else { Some(0) });

    let loading =
        total == 0 && matches!(st.plugins.list, plugins::Load::Loading) && app.host.is_some();
    let body = if loading {
        ui::loading_state(
            cx,
            "extensions-installed-loading",
            "Reading installed extensions…",
        )
    } else if total == 0 {
        ui::empty_state(
            cx,
            "extensions-installed-empty",
            "Nothing installed yet",
            Some("Install a plugin from Available, or write a Luau script or a YAML check."),
            Some(
                ui::button(
                    cx,
                    "extensions-installed-open",
                    "Open Available",
                    Kind::Quiet,
                )
                .icon(Builtin::Plus)
                .on_press(|app: &mut App, _| app.extensions.tab = ExtensionsTab::Available)
                .build(cx),
            ),
        )
    } else if rows.is_empty() {
        ui::empty_state(
            cx,
            "extensions-installed-none",
            "No extension matches",
            Some("Clear the search to list everything installed."),
            Some(
                ui::button(
                    cx,
                    "extensions-installed-clear",
                    "Clear search",
                    Kind::Quiet,
                )
                .on_press(|app: &mut App, _| app.extensions.catalog.installed_query.clear())
                .build(cx),
            ),
        )
    } else {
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
                    kind: r.kind.to_string(),
                    source: r.source.clone(),
                    state: r.state.clone(),
                    badges: r.badges.clone(),
                    press: Rc::new(move |app: &mut App| {
                        app.extensions.catalog.installed_sel = Some(pick.clone());
                    }),
                }
            })
            .collect();
        table(
            cx,
            width,
            "extensions-installed-table",
            "extensions-installed-scroll",
            entries,
            selected,
        )
    };
    let load_error = match &st.plugins.list {
        plugins::Load::Failed(err) => Some(ui::error_line(
            cx,
            "extensions-installed-plugins-error",
            format!("Plugins could not be read: {err}"),
            |app: &mut App, _| plugins::refresh(app),
        )),
        _ => None,
    };
    let list = ui::part("extensions-installed-list")
        .bar(ui::part::title_strip(
            t,
            "extensions-installed-list-strip",
            Some("Installed"),
            Some(&count),
            None,
            [],
        ))
        .body(load_error.into_iter().chain([body]))
        .build(t);
    let detail = selected.map(|i| installed_detail(app, cx, size, &rows[i]));
    col()
        .key("extensions-installed-tab")
        .grow(1.0)
        .h(0.0)
        .w_full()
        .child(bar)
        .child(super::table_over_detail(
            app,
            cx,
            "extensions-installed-split",
            size,
            list,
            detail,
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
                    version: &m.version,
                    kind: r.kind,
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
                        format!(
                            "skills/{id}, {}",
                            ui::count_label(p.skill_files, "file", "files")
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
        ui::button(cx, "extensions-detail-remove", "Remove", Kind::Ghost)
            .icon(Builtin::Trash)
            .disabled(working.is_some() || app.host.is_none())
            .on_press(move |app: &mut App, _| plugins::request_remove(app, id.clone()))
            .build(cx)
    };
    let mut body = col().w_full().gap(tk.block);
    body = match error {
        Some(error) => body
            .child(
                Banner::callout(
                    "extensions-detail-invalid",
                    Tone::Danger,
                    format!("The manifest in plugins/{id} cannot be read: {error}"),
                )
                .build(cx),
            )
            .child(
                role::body(
                    t,
                    "Fix plugin.yaml in that folder and press Refresh, or remove the folder.",
                )
                .color(t.colors.text_muted),
            ),
        None => body.child(
            role::body(
                t,
                "The plugin folder is gone, but a removal did not finish. Remove it again to finish.",
            )
            .color(t.colors.text_muted),
        ),
    };
    if let Some(f) = st.failed.get(id) {
        body = body.child(failure_line(cx, id, f));
    }
    detail_part(
        cx,
        id,
        None,
        working.map(|w| (w.words().to_string(), Tone::Neutral)),
        vec![remove],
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
        "Extension detail",
        ["Details", "Output", "Errors"],
    )
    .selected(Some(match st.catalog.installed_view {
        InstalledView::Details => 0,
        InstalledView::Output => 1,
        InstalledView::Errors => 2,
    }))
    .on_select(|app, _, i| {
        app.extensions.catalog.installed_view = match i {
            1 => InstalledView::Output,
            2 => InstalledView::Errors,
            _ => InstalledView::Details,
        };
    })
    .build(cx);
    let pick = r.pick.clone();
    let edit = ui::button(cx, "extensions-installed-edit", "Edit", Kind::Quiet)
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
                "Type",
                "",
                ui::form::value(t, r.kind),
            )];
            if let (Pick::Check(id), Some(on)) = (&r.pick, r.enabled) {
                let id = id.clone();
                facts.push(form::inline(
                    cx,
                    "extensions-installed-enabled",
                    "Enabled",
                    "On: the check runs in check runs and scans.",
                    ui::switch("extensions-installed-enabled-switch", "Enabled")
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
                    "Runs",
                    "",
                    ui::form::value(t, "When you run it from Scripts"),
                ));
            }
            if let Some(sev) = &r.severity {
                facts.push(form::row(
                    cx,
                    "extensions-installed-sev",
                    size,
                    "Severity",
                    "",
                    ui::form::value(t, ui::text::capitalize(sev))
                        .color(ui::tool::tone_ink(t, ui::tool::severity_tone(sev))),
                ));
            }
            facts.push(form::row(
                cx,
                "extensions-installed-size",
                size,
                "Size",
                "",
                ui::text::figure(t, format!("{} B", r.size)),
            ));
            facts.push(form::row(
                cx,
                "extensions-installed-updated",
                size,
                "Updated",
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
            form::rows(cx, "extensions-installed-facts", facts)
        }
        InstalledView::Output => match (&r.pick, &st.script_output) {
            (Pick::Script(_), Some(out)) if shown_script && !out.failed => {
                let version = ui::text_version(&out.output_pretty);
                ui::code_view(
                    "extensions-installed-output",
                    out.output_pretty.clone(),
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
                        "No matches stored. Run it from Check runs.".to_string()
                    } else {
                        format!("{n} stored matches; Check runs lists them.")
                    },
                )
                .color(t.colors.text_muted)
            }
            _ => role::body(t, "No output yet. Run the script from Scripts.")
                .color(t.colors.text_muted),
        },
        InstalledView::Errors => match (&r.error, &st.script_output) {
            (Some(err), _) => role::body(t, err.as_str()).color(t.colors.danger),
            (None, Some(out)) if shown_script && out.failed => {
                role::body(t, out.output_pretty.as_str()).color(t.colors.danger)
            }
            _ => role::body(t, "No errors.").color(t.colors.text_muted),
        },
    };
    let strip = ui::part::title_strip(
        t,
        "extensions-detail-strip",
        Some(&r.name),
        Some(r.kind),
        None,
        [tabs, edit],
    );
    ui::part("extensions-detail")
        .bar(strip)
        .body([col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .fade_scroll_y(cx, "extensions-detail-scroll", ui::Surface::Island)
            .pad_xy(tk.inset, tk.block)
            .child(body)])
        .build(t)
}

// ---- Available ----------------------------------------------------------------------------

pub(super) fn view_available(app: &App, cx: &Cx, width: f32, size: Size) -> El<App> {
    let st = &app.extensions;
    let cat = &st.catalog;
    let rows = available_rows(st);
    let waiting = cat
        .registry
        .iter()
        .filter(|a| st.plugins.find(&a.plugin.id).is_none())
        .count();
    let count = format!("{} of {waiting}", rows.len());
    let bar = toolbar(
        app,
        cx,
        "extensions-available-toolbar",
        width,
        size,
        search(
            cx,
            "extensions-available-search",
            "Search available",
            &cat.available_query,
            false,
        ),
    );
    let selected = cat
        .available_sel
        .as_deref()
        .and_then(|id| rows.iter().position(|a| a.plugin.id == id))
        .or(if rows.is_empty() { None } else { Some(0) });

    let body = if cat.registry.is_empty() {
        ui::empty_state(
            cx,
            "extensions-available-empty",
            "The registry is empty",
            Some("Penta lists registry/registry.json here; Refresh reads it again."),
            Some(
                ui::button(cx, "extensions-available-reload", "Refresh", Kind::Quiet)
                    .on_press(|app: &mut App, _| super::actions::refresh_workspace_data(app))
                    .build(cx),
            ),
        )
    } else if waiting == 0 {
        ui::empty_state(
            cx,
            "extensions-available-done",
            "Everything in the registry is installed",
            Some("Open Installed to run, update or remove it."),
            Some(
                ui::button(
                    cx,
                    "extensions-available-open",
                    "Open Installed",
                    Kind::Quiet,
                )
                .on_press(|app: &mut App, _| app.extensions.tab = ExtensionsTab::Installed)
                .build(cx),
            ),
        )
    } else if rows.is_empty() {
        ui::empty_state(
            cx,
            "extensions-available-none",
            "Nothing matches",
            Some("Clear the search to list every available plugin."),
            Some(
                ui::button(
                    cx,
                    "extensions-available-clear",
                    "Clear search",
                    Kind::Quiet,
                )
                .on_press(|app: &mut App, _| app.extensions.catalog.available_query.clear())
                .build(cx),
            ),
        )
    } else {
        let entries = rows
            .iter()
            .map(|a| {
                let p = &a.plugin;
                let id = p.id.clone();
                let state = if let Some(work) = st.plugins.work.get(&p.id) {
                    StateCell::of(work.words(), Tone::Neutral, "")
                } else if let Some(f) = st.plugins.failed.get(&p.id) {
                    StateCell::of("Failed", Tone::Danger, f.message.clone())
                } else {
                    StateCell::of("Not installed", Tone::Neutral, "")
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
                    )
                    .to_string(),
                    source: a
                        .manifest
                        .as_ref()
                        .map_or_else(|| "Penta registry".to_string(), |m| source_of(m, true)),
                    state,
                    badges: permissions::badges(&a.permissions),
                    press: Rc::new(move |app: &mut App| {
                        app.extensions.catalog.available_sel = Some(id.clone());
                    }),
                }
            })
            .collect();
        table(
            cx,
            width,
            "extensions-available-table",
            "extensions-available-scroll",
            entries,
            selected,
        )
    };
    let list = list_part(cx, "extensions-available-list", "Available", &count, body);
    let detail = selected.map(|i| available_detail(app, cx, size, rows[i]));
    col()
        .key("extensions-available-tab")
        .grow(1.0)
        .h(0.0)
        .w_full()
        .child(bar)
        .child(super::table_over_detail(
            app,
            cx,
            "extensions-available-split",
            size,
            list,
            detail,
        ))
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
            kind,
            tier: p.tier,
            source: m.map_or_else(|| "Penta registry".to_string(), |m| source_of(m, true)),
            license: &p.license,
            class: penta_plugins::classify_license(&p.license),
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

/// The part of the chosen item: a strip with its name, version and actions, its content under
/// it scrolling.
fn detail_part(
    cx: &Cx,
    id: &str,
    version: Option<&str>,
    status: Option<(String, Tone)>,
    actions: Vec<El<App>>,
    body: El<App>,
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let count = version.map(|v| format!("Version {v}"));
    let strip = ui::part::title_strip(
        t,
        "extensions-detail-strip",
        Some(id),
        count.as_deref(),
        status,
        actions,
    );
    ui::part("extensions-detail")
        .bar(strip)
        .body([col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .fade_scroll_y(cx, "extensions-detail-scroll", ui::Surface::Island)
            .pad_xy(tk.inset, space::LG)
            .child(body)])
        .build(t)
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

    // Install, update and remove, in the part's strip.
    // One primary: Update when there is one, else Install; Remove is plain.
    let mut group = ui::button_row("extensions-detail-actions");
    if let Some(bundle) = &d.bundle {
        let (id, dir) = (d.id.to_string(), bundle.clone());
        let kind = if d.update.is_some() {
            Kind::Quiet
        } else {
            Kind::Primary
        };
        let off =
            busy || app.host.is_none() || bundle.is_none() || permissions::unreadable(d.perms);
        group = group.button("extensions-detail-install", "Install", kind, move |b| {
            b.icon(Builtin::Download)
                .disabled(off)
                .on_press(move |app: &mut App, _| {
                    plugins::install_from_store(app, id.clone(), dir.clone());
                })
        });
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
            &format!("Update to {}", a.plugin.version),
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
        group = group.button(
            "extensions-detail-remove",
            "Remove",
            Kind::Ghost,
            move |b| {
                b.icon(Builtin::Trash)
                    .disabled(off)
                    .on_press(move |app: &mut App, _| plugins::request_remove(app, id.clone()))
            },
        );
    }
    let actions = vec![group.build(cx)];
    let status = match (work, failed) {
        (Some(w), _) => Some((w.words().to_string(), Tone::Neutral)),
        (None, Some(_)) => Some(("Failed".to_string(), Tone::Danger)),
        _ => None,
    };

    let mut about = vec![
        form::row(
            cx,
            "extensions-detail-kind",
            size,
            "Kind",
            "",
            ui::form::value(t, format!("{}, tier {}", d.kind, d.tier)),
        ),
        form::row(
            cx,
            "extensions-detail-source",
            size,
            "Source",
            "",
            ui::form::value(t, d.source.clone()),
        ),
        form::row(
            cx,
            "extensions-detail-license",
            size,
            "Licence",
            license_warning(d.class).unwrap_or(""),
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
    ];
    if !d.capabilities.is_empty() {
        about.push(form::row(
            cx,
            "extensions-detail-caps",
            size,
            "Capabilities",
            "",
            ui::form::value(t, d.capabilities.join(", ")),
        ));
    }
    if let Some(needs) = &d.needs {
        about.push(form::row(
            cx,
            "extensions-detail-needs",
            size,
            "Needs",
            "Probed before the first run.",
            ui::form::value(t, needs.clone()),
        ));
    }
    if let Some(skill) = &d.skill {
        about.push(form::row(
            cx,
            "extensions-detail-skill",
            size,
            "Skill",
            "Playbooks in Notes list it; the agent reads its files on demand.",
            ui::form::value(t, skill.clone()),
        ));
    }
    if let Some(on_path) = d.on_path {
        about.push(form::row(
            cx,
            "extensions-detail-path",
            size,
            "On PATH",
            if on_path {
                "Tools runs it from Terminal."
            } else {
                "Install it with your package manager so it is on PATH, then press Refresh."
            },
            ui::form::value(t, if on_path { "Yes" } else { "No" }),
        ));
    }

    let mut sections = vec![
        form::section(cx, "extensions-detail-about", "About", None, about),
        form::section(
            cx,
            "extensions-detail-permissions",
            "Permissions",
            Some("What it may do on this computer. Every run still needs your approval."),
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

    let mut body = col().w_full().gap(tk.block);
    if !d.summary.is_empty() {
        body = body.child(role::body(t, d.summary).color(t.colors.text_muted));
    }
    if let Some(f) = failed {
        body = body.child(failure_line(cx, d.id, f));
    }
    let body = body.child(form::sections("extensions-detail-sections", sections));
    detail_part(cx, d.name, Some(d.version), status, actions, body)
}

/// The plugin's `GUIDE.md`, rendered.
fn guide_section(cx: &Cx, cat: &Catalog, guide: &str) -> El<App> {
    let t = cx.theme();
    let clean = ui::text::sanitize_display(guide);
    let content = if clean.trim().is_empty() {
        role::body(t, "This plugin ships no guide.").color(t.colors.text_muted)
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
    form::section(cx, "extensions-detail-guide", "Guide", None, [content])
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use penta_core::AuditTemplateRecord;
    use penta_proxy::sample_audit_template_yaml;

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
