//! The Plugins sub-tab: the tools of the registry in a list (search, one filter for the category
//! and what is installed), and for the chosen tool its guide and its run form side by side.
//! The run form is the action's options as settings rows; the run bar under it shows the
//! command they make, which Run in terminal puts at the Terminal prompt (the user presses
//! Return there; nothing starts by itself).

use std::collections::BTreeMap;

use plugins::{DomainSuiteMeta, ParamKind};
use policy::PolicyDecision;
use weft::kit::Tone;
use weft::{Align, Builtin, Cx, El, KeyEvent, col, row};

use super::command;
use super::registry::Tool;
use super::{OpenMenu, State};
use crate::App;
use crate::backend::approval_gate;
use crate::panes::{Pane, terminal};
use ui::{self, FadeScroll, Kind, Size, Tokens, form, grid, space, text as role};

/// The list's keyboard focus target.
const LIST_KEY: &str = "tools-plugin-list";
/// The header search's input, where typing in the list goes.
const SEARCH_INPUT: &str = "tools-plugin-search:input";
/// The rail's rows, and the scroll they sit in.
const ROWS: &str = "tools-plugin-rows";
const ROWS_SCROLL: &str = "tools-plugin-rows-scroll";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum PluginFilter {
    #[default]
    All,
    Installed,
    Tier1,
}

/// What the run form holds for the chosen tool.
#[derive(Default)]
pub(super) struct Run {
    /// The chosen action, an index into the tool's actions.
    pub action: usize,
    /// What was typed for each option, by name.
    pub values: BTreeMap<String, String>,
    /// A command typed over the form's: it is what Run pastes until an option changes.
    pub custom: Option<String>,
    /// What the policy says of the command in the bar.
    pub gate: Option<PolicyDecision>,
}

impl State {
    /// The tools the search and the filter let through.
    pub(super) fn filtered_tools(&self) -> Vec<&Tool> {
        let q = self.plugin_query.trim().to_ascii_lowercase();
        self.catalog
            .iter()
            .filter(|t| match self.plugin_filter {
                PluginFilter::All => true,
                PluginFilter::Installed => t.plugin.installed_on_path,
                PluginFilter::Tier1 => t.plugin.tier == 1,
            })
            .filter(|t| self.category.as_deref().is_none_or(|c| t.plugin.suite == c))
            .filter(|t| {
                let p = &t.plugin;
                q.is_empty()
                    || p.id.to_ascii_lowercase().contains(&q)
                    || p.name.to_ascii_lowercase().contains(&q)
                    || p.summary.to_ascii_lowercase().contains(&q)
                    || t.category(&self.suites).to_ascii_lowercase().contains(&q)
                    || p.capabilities
                        .iter()
                        .any(|c| c.to_ascii_lowercase().contains(&q))
            })
            .collect()
    }

    /// The tool whose guide and form show: the chosen one while the filters list it.
    pub(super) fn shown_tool(&self) -> Option<&Tool> {
        let id = self.selected_plugin_id.as_deref()?;
        self.filtered_tools()
            .into_iter()
            .find(|t| t.plugin.id == id)
    }

    /// How many filters are in force.
    fn filters_on(&self) -> usize {
        usize::from(self.plugin_filter != PluginFilter::All) + usize::from(self.category.is_some())
    }

    /// The tool `id` is chosen: its guide, a fresh form and the command of its first action.
    pub(super) fn choose_tool(&mut self, id: &str, store: Option<&domain::WorkspaceStore>) {
        if !self.catalog.iter().any(|t| t.plugin.id == id) {
            return;
        }
        self.selected_plugin_id = Some(id.to_string());
        self.show_guide(id);
        self.run = Run::default();
        self.judge(store);
    }

    /// The guide document holds the text of tool `id`.
    pub(super) fn show_guide(&mut self, id: &str) {
        if self.guide_md_id.as_deref() == Some(id) {
            return;
        }
        if let Some(tool) = self.catalog.iter().find(|t| t.plugin.id == id) {
            self.guide_md.set(&tool.plugin.guide_markdown);
            self.guide_md_id = Some(id.to_string());
        }
    }

    /// What Run pastes: the command typed over the form, else the action's command, else (for a
    /// tool with no actions) the first command of its guide. `Err` says what is still to fill in.
    pub(super) fn command(&self, tool: &Tool) -> Result<String, String> {
        if let Some(typed) = &self.run.custom {
            return Ok(typed.clone());
        }
        match tool.actions.get(self.run.action) {
            Some(action) => command::render(action, &self.run.values),
            None => Ok(tool.plugin.default_command()),
        }
    }

    /// Asks the policy about the command in the bar.
    fn judge(&mut self, store: Option<&domain::WorkspaceStore>) {
        let cmd = self.shown_or_selected().and_then(|t| self.command(t).ok());
        self.run.gate = store
            .zip(cmd)
            .map(|(s, c)| approval_gate::decide_command(s, &c));
    }

    fn shown_or_selected(&self) -> Option<&Tool> {
        let id = self.selected_plugin_id.as_deref()?;
        self.catalog.iter().find(|t| t.plugin.id == id)
    }
}

/// Something in the form changed: the policy looks at the new command.
fn edited(app: &mut App) {
    let store = app.host.as_ref().map(|h| h.store.clone());
    app.tools.judge(store.as_ref());
}

/// An option of the form was set.
fn set_value(app: &mut App, key: &str, value: String) {
    app.tools.run.values.insert(key.to_string(), value);
    app.tools.run.custom = None;
    edited(app);
}

/// Choose the tool at `at` in the list the filters show.
fn choose_at(app: &mut App, act: &mut weft::Act, at: usize) {
    let Some(id) = app
        .tools
        .filtered_tools()
        .get(at)
        .map(|t| t.plugin.id.clone())
    else {
        return;
    };
    let store = app.host.as_ref().map(|h| h.store.clone());
    app.tools.choose_tool(&id, store.as_ref());
    act.scroll_into_view(format!("tools-plugin-row-{id}"));
}

/// The list's keys: the arrows, Page Up and Down, Home and End move the choice; a letter or a
/// digit goes to the search field and Escape clears it.
fn on_list_key(app: &mut App, act: &mut weft::Act, ev: &KeyEvent) -> bool {
    let m = ev.mods;
    if m.alt {
        act.view_unchanged();
        return false;
    }
    let visible = app.tools.filtered_tools();
    let at = app
        .tools
        .selected_plugin_id
        .as_deref()
        .and_then(|id| visible.iter().position(|t| t.plugin.id == id));
    let page = grid::page_rows(ROWS_SCROLL, 44.0, 44.0);
    if let Some(to) = grid::nav_target(ev, at, visible.len(), page) {
        if Some(to) != at {
            choose_at(app, act, to);
            return true;
        }
        act.view_unchanged();
        return true;
    }
    let mut chars = ev.key.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) if !m.cmd && !m.ctrl && !c.is_control() => {
            app.tools.plugin_query.push(c);
            act.focus(SEARCH_INPUT);
            act.set_caret(SEARCH_INPUT, app.tools.plugin_query.len());
            true
        }
        _ if ev.key == "Escape" && !app.tools.plugin_query.is_empty() => {
            app.tools.plugin_query.clear();
            true
        }
        _ if ev.key == "Backspace" && !m.cmd => {
            app.tools.plugin_query.pop();
            true
        }
        _ => {
            act.view_unchanged();
            false
        }
    }
}

// ---- The view ------------------------------------------------------------------------------

/// The list's part of the header: search, how many show, and the one Filter panel.
pub(super) fn header_tools(
    app: &App,
    cx: &Cx,
    tools: ui::HeaderTools<App>,
) -> ui::HeaderTools<App> {
    let st = &app.tools;
    if st.catalog.is_empty() {
        return tools;
    }
    let visible = st.filtered_tools().len();
    let count = if visible == st.catalog.len() {
        cx.plural(
            "tools.plugins.count",
            visible as f64,
            &[("count", &visible)],
        )
    } else {
        cx.format(
            "tools.plugins.count_of",
            &[("visible", &visible), ("total", &st.catalog.len())],
        )
    };
    tools
        .search(
            "tools-plugin-search",
            cx.text("tools.plugins.search"),
            &st.plugin_query,
            |app, v| app.tools.plugin_query = v,
        )
        .count(count)
        .filter(
            "tools-plugin-filter",
            st.filters_on(),
            |app, open| app.tools.open_menu = open.then_some(OpenMenu::Filter),
            (st.open_menu == Some(OpenMenu::Filter)).then(|| filter_panel(app, cx)),
        )
}

pub(super) fn view(app: &App, cx: &Cx, width: f32) -> El<App> {
    if app.tools.catalog.is_empty() {
        return ui::empty_state(
            cx,
            "tools-plugins-empty",
            cx.text("tools.plugins.none"),
            Some(cx.text("tools.plugins.none_body")),
            Some(
                ui::button(
                    cx,
                    "tools-plugins-reload",
                    cx.text("ui.refresh"),
                    Kind::Quiet,
                )
                .on_press(|app: &mut App, _| super::refresh_all(app))
                .build(cx),
            ),
        )
        .grow(1.0)
        .h(0.0);
    }
    let body_h = crate::shell::pane_body_size(app, cx, Pane::Tools).map_or(0.0, |(_, h)| h);
    let split = ui::master_detail(
        "tools-plugins-split",
        cx.text("tools.resize"),
        &app.tools.splits.get("tools-plugins-split"),
        (width, body_h),
    );
    let layout = split.layout();
    let rail = list_part(app, cx);
    let detail = detail(app, cx, layout.second.0, layout.second.1);
    split
        .build(cx, rail, detail, |s| {
            s.tools.splits.at("tools-plugins-split")
        })
        .w_full()
        .grow(1.0)
        .h(0.0)
}

/// The guide beside the run form (over it in a narrow region); with no tool chosen, the
/// guide's empty state alone.
fn detail(app: &App, cx: &Cx, width: f32, body_h: f32) -> El<App> {
    let Some(tool) = app.tools.shown_tool() else {
        return guide_part(app, cx, width).w_full().grow(1.0).h(0.0);
    };
    let split = ui::split(
        "tools-detail-split",
        cx.text("tools.resize"),
        &app.tools.splits.get("tools-detail-split"),
        (width, body_h),
    )
    .stack(width < 760.0)
    .initial(0.5)
    .bounds(0.3, 0.7);
    let layout = split.layout();
    let guide = guide_part(app, cx, layout.first.0);
    let run = run_part(app, cx, layout.second.0, tool);
    split
        .build(cx, guide, run, |s| s.tools.splits.at("tools-detail-split"))
        .w_full()
        .grow(1.0)
        .h(0.0)
}

// ---- The list --------------------------------------------------------------------------------

/// The tools, two lines each: the name, then its category and whether it is installed.
fn list_part(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.tools;
    let visible = st.filtered_tools();
    let shown_id = st.shown_tool().map(|t| t.plugin.id.as_str());

    // Entries the registry holds that were not trusted, said above the list.
    let notes = (!st.registry_notes.is_empty()).then(|| {
        let all = st.registry_notes.join("\n");
        let first = st.registry_notes[0].clone();
        let more = st.registry_notes.len() - 1;
        let words = if more == 0 {
            first
        } else {
            cx.format(
                "tools.plugins.notes_more",
                &[("first", &first), ("count", &more)],
            )
        };
        role::label(t, words)
            .key("tools-registry-notes")
            .color(t.colors.warning)
            .max_lines(3)
            .tooltip(all)
            .pad_xy(tk.inset, tk.gap)
    });
    let body = if visible.is_empty() {
        ui::empty_state(
            cx,
            "tools-plugins-empty",
            cx.text("tools.plugins.no_match"),
            Some(cx.text("tools.plugins.no_match_body")),
            Some(
                ui::button(
                    cx,
                    "tools-plugins-clear",
                    cx.text("tools.plugins.clear_filters"),
                    Kind::Quiet,
                )
                .on_press(|app: &mut App, _| {
                    app.tools.plugin_query.clear();
                    app.tools.plugin_filter = PluginFilter::All;
                    app.tools.category = None;
                })
                .build(cx),
            ),
        )
    } else {
        let rows = visible.iter().map(|tool| {
            let p = &tool.plugin;
            let id = p.id.clone();
            let installed = p.installed_on_path;
            let state = if installed {
                "tools.plugins.row_installed"
            } else {
                "tools.plugins.row_missing"
            };
            ui::rail_row(format!("tools-plugin-row-{}", p.id), p.name.clone())
                .detail(cx.format(state, &[("category", &tool.category(&st.suites))]))
                .dim(!installed)
                .selected(shown_id == Some(p.id.as_str()))
                .on_press(move |app: &mut App, act| {
                    act.focus(LIST_KEY);
                    let store = app.host.as_ref().map(|h| h.store.clone());
                    app.tools.choose_tool(&id, store.as_ref());
                })
        });
        col()
            .key(LIST_KEY)
            .w_full()
            .grow(1.0)
            .h(0.0)
            .focusable()
            .focus_ring(t.colors.focus_ring)
            .on_key_with(on_list_key)
            .child(ui::rail_list(cx, ROWS, cx.text("tools.plugins.list"), rows))
    };
    col()
        .key("tools-plugins-list")
        .w_full()
        .h_full()
        .children(notes)
        .child(body)
}

/// The one Filter panel: the category, and which tools show.
fn filter_panel(app: &App, cx: &Cx) -> El<App> {
    let tk = Tokens::of(cx.theme());
    let st = &app.tools;
    let chip = |key: String, label: String, on: bool, set: Box<dyn Fn(&mut App)>| {
        ui::chip_toggle(cx, &key, &label, on)
            .on_change(move |app: &mut App, _, _| set(app))
            .build(cx)
    };
    let mut categories = vec![chip(
        "tools-category-all".to_string(),
        cx.text("ui.all").to_string(),
        st.category.is_none(),
        Box::new(|app| app.tools.category = None),
    )];
    for s in &st.suites {
        let id = s.id.clone();
        categories.push(chip(
            format!("tools-category-{}", s.id),
            suite_label(s),
            st.category.as_deref() == Some(s.id.as_str()),
            Box::new(move |app| app.tools.category = Some(id.clone())),
        ));
    }
    let installed = st
        .catalog
        .iter()
        .filter(|t| t.plugin.installed_on_path)
        .count();
    let shows = [
        (
            "tools-filter-all",
            cx.format("tools.plugins.all", &[("count", &st.catalog.len())]),
            PluginFilter::All,
        ),
        (
            "tools-filter-path",
            cx.format("tools.plugins.installed_count", &[("count", &installed)]),
            PluginFilter::Installed,
        ),
        (
            "tools-filter-tier1",
            cx.text("tools.plugins.tier1").to_string(),
            PluginFilter::Tier1,
        ),
    ]
    .into_iter()
    .map(|(key, label, target)| {
        chip(
            key.to_string(),
            label,
            st.plugin_filter == target,
            Box::new(move |app| app.tools.plugin_filter = target),
        )
    });
    let wrap = |chips: Vec<El<App>>| weft::wrap_row().w_full().gap(tk.gap).children(chips);
    ui::popover_panel(
        "tools-plugin-filter-panel",
        "tools-plugin-filter",
        cx.text("ui.filter"),
    )
    .width(360.0)
    .child(form::field(
        cx,
        "tools-plugin-category",
        cx.text("tools.plugins.category"),
        wrap(categories),
    ))
    .child(form::field(
        cx,
        "tools-plugin-filters",
        cx.text("tools.plugins.show"),
        wrap(shows.collect()),
    ))
    .on_reset(st.filters_on() > 0, |app: &mut App, _| {
        app.tools.plugin_filter = PluginFilter::All;
        app.tools.category = None;
    })
    .on_close(|app: &mut App, _| app.tools.open_menu = None)
    .build(cx)
}

fn suite_label(s: &DomainSuiteMeta) -> String {
    s.name.strip_suffix(" Suite").unwrap_or(&s.name).to_string()
}

// ---- The guide ---------------------------------------------------------------------------------

/// The chosen tool's guide: what it is, its facts, then its Markdown.
fn guide_part(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.tools;
    let Some(tool) = st.shown_tool() else {
        return ui::part("tools-guide")
            .title(cx.text("tools.guide.title"))
            .body([ui::empty_state(
                cx,
                "tools-guide-empty",
                cx.text("tools.guide.none"),
                Some(cx.text("tools.guide.none_body")),
                None,
            )])
            .build(t);
    };
    let sel = &tool.plugin;
    let size = Size::of(width);
    let value = |s: String| role::body(t, s).max_lines(2).min_w(0.0);

    let mut facts = vec![
        form::row(
            cx,
            "tools-guide-category",
            size,
            cx.text("tools.plugins.category"),
            "",
            value(tool.category(&st.suites).to_string()),
        ),
        form::row(
            cx,
            "tools-guide-version",
            size,
            cx.text("tools.guide.version"),
            "",
            ui::text::figure(t, sel.version.clone()),
        ),
        form::row(
            cx,
            "tools-guide-tier",
            size,
            cx.text("tools.guide.tier"),
            "",
            ui::text::figure(t, sel.tier.to_string()),
        ),
        form::row(
            cx,
            "tools-guide-risk",
            size,
            cx.text("tools.guide.risk"),
            "",
            value(cx.text(sel.risk_key()).to_string())
                .color(ui::tool::tone_ink(t, sel.risk_tone())),
        ),
    ];
    if sel.is_offline_static() || sel.ephemeral_supported {
        let mut traits = Vec::new();
        if sel.is_offline_static() {
            traits.push(cx.text("tools.guide.offline"));
        }
        if sel.ephemeral_supported {
            traits.push(cx.text("tools.guide.ephemeral"));
        }
        facts.push(form::row(
            cx,
            "tools-guide-traits",
            size,
            cx.text("tools.guide.runs"),
            "",
            value(traits.join(", ")),
        ));
    }
    if !sel.license.is_empty() {
        let class = plugins::classify_license(&sel.license);
        facts.push(form::row(
            cx,
            "tools-guide-license",
            size,
            cx.text("tools.guide.licence"),
            &crate::panes::extensions::license_warning(class).unwrap_or_default(),
            ui::controls(
                cx,
                [ui::tag(
                    cx,
                    format!("{}, {}", sel.license, class.label()),
                    crate::panes::extensions::license_tone(class),
                )],
            ),
        ));
    }
    if !sel.capabilities.is_empty() {
        facts.push(form::row(
            cx,
            "tools-guide-caps",
            size,
            cx.text("tools.guide.capabilities"),
            "",
            value(sel.capabilities.join(", ")),
        ));
    }

    let guide: El<App> = match &tool.guide_error {
        None => col()
            .key("tools-guide-md-section")
            .w_full()
            .child(st.guide_md.view(cx)),
        Some(why) => col()
            .key("tools-guide-missing")
            .w_full()
            .gap(space::SM)
            .child(ui::text::title(t, cx.text("tools.guide.title")))
            .child(
                role::body(t, cx.format("tools.guide.unreadable", &[("why", why)]))
                    .color(t.colors.warning)
                    .min_w(0.0),
            )
            .child(role::label(t, cx.text("tools.guide.reread")).color(t.colors.text_muted))
            .child(
                row().child(
                    ui::button(cx, "tools-guide-reload", cx.text("ui.refresh"), Kind::Quiet)
                        .on_press(|app: &mut App, _| super::refresh_all(app))
                        .build(cx),
                ),
            ),
    };

    let state = if sel.installed_on_path {
        ui::tag(cx, cx.text("tools.plugins.installed"), Tone::Success)
    } else {
        ui::tag(cx, cx.text("tools.plugins.not_installed"), Tone::Neutral)
    };
    let body = col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "tools-guide-body", ui::Surface::Island)
        .pad_xy(tk.inset, tk.inset)
        .gap(space::XL)
        .child(role::body(t, sel.summary.as_str()).color(t.colors.text_muted))
        .child(guide)
        .child(form::section(
            cx,
            "tools-guide-about",
            cx.text("tools.guide.about"),
            None,
            facts,
        ));
    ui::part("tools-guide")
        .title(sel.name.clone())
        .actions([state])
        .body([body])
        .build(t)
}

// ---- The run form --------------------------------------------------------------------------------

/// The help under an option: what the manifest says of it, and whether it has to be in scope.
fn help_of(cx: &Cx, key: &str, spec: &plugins::ActionParam) -> String {
    let mut help = spec.description.clone().unwrap_or_default();
    let mut add = |note: &str| {
        if !help.is_empty() {
            help.push(' ');
        }
        help.push_str(note);
    };
    if spec.required {
        add(cx.text("tools.run.required"));
    }
    if spec.scope_checked {
        add(cx.text("tools.run.in_scope"));
    }
    if help.is_empty() {
        help = cx.format(
            "tools.run.fills",
            &[("placeholder", &format!("{{{{{key}}}}}"))],
        );
    }
    help
}

/// The control of one option.
fn option_row(
    cx: &Cx,
    st: &State,
    size: Size,
    index: usize,
    key: &str,
    spec: &plugins::ActionParam,
) -> El<App> {
    let row_key = format!("tools-opt-{key}-row");
    let field_key = format!("tools-opt-{key}");
    let label = command::label(key);
    let help = help_of(cx, key, spec);
    let current = st.run.values.get(key).map_or("", String::as_str);
    let name = key.to_string();
    match spec.kind() {
        ParamKind::Bool => form::inline(
            cx,
            &row_key,
            &label,
            help,
            ui::switch(&field_key, &label)
                .on(current == "true")
                .hide_label()
                .on_change(move |app: &mut App, _, on| {
                    set_value(app, &name, if on { "true" } else { "false" }.to_string());
                })
                .build(cx),
        ),
        ParamKind::Enum => {
            let values = spec.values.clone();
            let at = values.iter().position(|v| v == current);
            let pick = values.clone();
            form::inline(
                cx,
                &row_key,
                &label,
                help,
                ui::select(&field_key, &label)
                    .options(values)
                    .selected(at)
                    .open(st.open_menu == Some(OpenMenu::Option(index)))
                    .on_open(move |app: &mut App, open| {
                        app.tools.open_menu = open.then_some(OpenMenu::Option(index));
                    })
                    .on_choose(move |app: &mut App, i| {
                        if let Some(v) = pick.get(i) {
                            set_value(app, &name, v.clone());
                        }
                        app.tools.open_menu = None;
                    })
                    .max_w(220.0)
                    .build(cx),
            )
        }
        ParamKind::List => form::stacked(
            cx,
            &row_key,
            &label,
            help,
            ui::text_area(&field_key, &label, current.to_string())
                .placeholder(cx.text("tools.run.one_per_line"))
                .mono()
                .on_change(move |app: &mut App, _, v: String| set_value(app, &name, v))
                .build(cx),
        ),
        _ => {
            let input = ui::field(cx, &field_key, &label, current)
                .on_change(move |app: &mut App, _, v| set_value(app, &name, v))
                .build(cx);
            form::row(
                cx,
                &row_key,
                size,
                &label,
                help,
                if size == Size::Compact {
                    input.w_full()
                } else {
                    input.w(260.0)
                },
            )
        }
    }
}

/// The option rows of the chosen action: the action's choice (when the tool has several), then
/// one row per option.
fn options_section(cx: &Cx, st: &State, size: Size, tool: &Tool) -> El<App> {
    let Some(action) = tool.actions.get(st.run.action) else {
        return form::section(
            cx,
            "tools-options",
            cx.text("tools.run.command"),
            Some(cx.text("tools.run.no_options_body")),
            Vec::<El<App>>::new(),
        );
    };
    let mut rows = Vec::new();
    if tool.actions.len() > 1 {
        let names: Vec<String> = tool
            .actions
            .iter()
            .map(|a| command::label(&a.name))
            .collect();
        rows.push(form::stacked(
            cx,
            "tools-action-row",
            cx.text("tools.run.action"),
            action.description.as_str(),
            ui::select("tools-action", cx.text("tools.run.action"))
                .options(names)
                .selected(Some(st.run.action))
                .open(st.open_menu == Some(OpenMenu::Action))
                .on_open(|app: &mut App, open| {
                    app.tools.open_menu = open.then_some(OpenMenu::Action);
                })
                .on_choose(|app: &mut App, i| {
                    app.tools.run.action = i;
                    app.tools.run.values.clear();
                    app.tools.run.custom = None;
                    app.tools.open_menu = None;
                    edited(app);
                })
                .build(cx),
        ));
    }
    for (index, (key, spec)) in action.params.iter().enumerate() {
        rows.push(option_row(cx, st, size, index, key, spec));
    }
    let description = (tool.actions.len() == 1 && !action.description.is_empty())
        .then_some(action.description.as_str());
    if action.params.is_empty() {
        rows.push(
            row()
                .key("tools-options-none")
                .w_full()
                .pad_xy(0.0, space::SM)
                .child(
                    role::body(cx.theme(), cx.text("tools.run.no_options"))
                        .color(cx.theme().colors.text_muted),
                ),
        );
    }
    form::section(
        cx,
        "tools-options",
        cx.text("tools.run.options"),
        description,
        rows,
    )
}

fn examples_section(cx: &Cx, tool: &Tool) -> Option<El<App>> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let rows: Vec<El<App>> = tool
        .plugin
        .example_commands
        .iter()
        .take(6)
        .enumerate()
        .map(|(idx, ex)| {
            let use_cmd = ex.clone();
            row()
                .key(format!("tools-guide-ex-row-{idx}"))
                .w_full()
                .pad_xy(0.0, tk.gap)
                .gap(tk.gap)
                .align(Align::Center)
                .child(
                    role::data(t, ex.clone())
                        .tooltip(ex.clone())
                        .min_w(0.0)
                        .grow(1.0),
                )
                .child(
                    ui::button(
                        cx,
                        &format!("tools-guide-ex-{idx}"),
                        cx.text("tools.run.use"),
                        Kind::Ghost,
                    )
                    .on_press(move |app: &mut App, _| {
                        app.tools.run.custom = Some(use_cmd.clone());
                        edited(app);
                    })
                    .build(cx),
                )
        })
        .collect();
    (!rows.is_empty()).then(|| {
        form::section(
            cx,
            "tools-guide-examples",
            cx.text("tools.run.examples"),
            None,
            rows,
        )
    })
}

/// The tool is not on PATH: the command that installs it goes to the prompt like any other.
fn install_section(cx: &Cx, size: Size, tool: &Tool) -> El<App> {
    let t = cx.theme();
    let sel = &tool.plugin;
    let cmd = tool.install.clone();
    let mut rows = vec![
        form::row(
            cx,
            "tools-install-row",
            size,
            cx.text("tools.run.install"),
            cx.format(
                if tool.install.starts_with("docker ") {
                    "tools.run.missing_paste"
                } else {
                    "tools.run.missing_manual"
                },
                &[("tool", &sel.id)],
            ),
            ui::button(
                cx,
                "tools-install",
                cx.text("tools.run.paste_install"),
                Kind::Quiet,
            )
            .icon(Builtin::SquareTerminal)
            .on_press(move |app: &mut App, act| terminal::paste_command(app, act, &cmd))
            .build(cx),
        ),
        form::stacked(
            cx,
            "tools-install-command",
            cx.text("tools.run.install_command"),
            "",
            role::data(t, tool.install.clone())
                .max_lines(4)
                .w_full()
                .tooltip(tool.install.clone()),
        ),
    ];
    if sel.tier == 3 {
        let id = sel.id.clone();
        rows.push(form::row(
            cx,
            "tools-guide-run",
            size,
            "Extensions",
            cx.text("tools.run.ext_help"),
            ui::button(
                cx,
                "tools-guide-open-ext",
                cx.text("tools.run.open_ext"),
                Kind::Quiet,
            )
            .icon(Builtin::Play)
            .on_press(move |app: &mut App, act| {
                crate::panes::extensions::show_plugin(app, act, &id);
            })
            .build(cx),
        ));
    }
    form::section(
        cx,
        "tools-install-section",
        cx.text("tools.run.setup"),
        None,
        rows,
    )
}

/// The run form of `tool`: the options, then the run bar with the command they make.
fn run_part(app: &App, cx: &Cx, width: f32, tool: &Tool) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.tools;
    let size = Size::of(width);

    let mut form_col = col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "tools-run-body", ui::Surface::Island)
        .align(weft::Align::Center)
        .pad_xy(tk.inset, tk.inset)
        .gap(space::XL);
    if !tool.plugin.installed_on_path {
        form_col = form_col.child(install_section(cx, size, tool));
    }
    form_col = form_col.child(options_section(cx, st, size, tool));
    if let Some(examples) = examples_section(cx, tool) {
        form_col = form_col.child(examples);
    }

    ui::part("tools-run")
        .title(cx.text("tools.run.title"))
        .body([form_col, run_bar(cx, st, tool)])
        .build(t)
}

/// The run bar: the command as it will be pasted (editable), what the policy says of it, and
/// Copy and Run in terminal.
fn run_bar(cx: &Cx, st: &State, tool: &Tool) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let (cmd, problem) = match st.command(tool) {
        Ok(cmd) => (cmd, None),
        Err(why) => (String::new(), Some(why)),
    };
    // A command with a character nobody can see is shown written out and not offered.
    let refused = command::refusal(&cmd);
    let problem = problem.or_else(|| refused.clone());
    // A tool that is neither on PATH nor a container image has nothing to run; the
    // install row above says so.
    let missing = !tool.plugin.installed_on_path && !tool.install.starts_with("docker ");
    let ready = !cmd.trim().is_empty() && refused.is_none();
    let shown = command::visible(&cmd);
    let gate = st.run.gate.as_ref().filter(|_| ready).map(|d| {
        let (words, color) = super::gate_words(cx, d);
        role::label(t, words)
            .key("tools-cmd-gate")
            .color(color)
            .shrink(0.0)
    });
    let preview = ui::field(
        cx,
        "tools-cmd-preview",
        cx.text("tools.run.preview"),
        shown.as_str(),
    )
    .placeholder(cx.text("tools.run.fill_options"))
    .on_change(|app: &mut App, _, v| {
        app.tools.run.custom = Some(v);
        edited(app);
    })
    .build(cx)
    .w(0.0)
    .grow(1.0)
    .min_w(0.0);
    let (copy_cmd, run_cmd) = (cmd.clone(), cmd);
    let mut bar = col()
        .key("tools-run-bar")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.gap)
        .gap(tk.gap);
    if let Some(why) = problem {
        bar = bar.child(
            role::label(t, why)
                .key("tools-run-problem")
                .color(t.colors.warning)
                .max_lines(2)
                .w_full(),
        );
    }
    bar.child(
        row()
            .w_full()
            .gap(tk.gap)
            .align(Align::Center)
            .child(preview)
            .children(gate),
    )
    .child(
        row()
            .w_full()
            .gap(tk.gap)
            .align(Align::Center)
            .child(weft::el().grow(1.0))
            .child(
                ui::button(cx, "tools-copy", cx.text("ui.copy"), Kind::Ghost)
                    .icon(Builtin::Copy)
                    .disabled(!ready)
                    .on_press(move |app: &mut App, act| {
                        act.copy(copy_cmd.clone());
                        app.toast(Tone::Neutral, app.text("tools.run.copied"));
                    })
                    .build(cx),
            )
            .child(
                ui::button(
                    cx,
                    "tools-run-terminal",
                    cx.text("tools.run.in_terminal"),
                    Kind::Primary,
                )
                .icon(Builtin::SquareTerminal)
                .disabled(!ready || missing)
                .on_press(move |app: &mut App, act| run_in_terminal(app, act, &run_cmd))
                .build(cx),
            ),
    )
}

/// Put `cmd` at the Terminal prompt, after the gate has looked at it. The user reads it and
/// presses Return there. The gate reads the store, so it asks off the UI thread.
fn run_in_terminal(app: &mut App, act: &mut weft::Act, cmd: &str) {
    if let Some(why) = command::refusal(cmd) {
        app.toast(Tone::Danger, why);
        return;
    }
    let Some(host) = &app.host else {
        terminal::paste_command(app, act, cmd);
        return;
    };
    let store = host.store.clone();
    let cmd = cmd.to_string();
    app.spawn(
        async move {
            let asked = cmd.clone();
            tokio::task::spawn_blocking(move || {
                approval_gate::gate_command(&store, &asked, "operator")
            })
            .await
            .map(|decision| (cmd, decision))
            .map_err(|e| e.to_string())
        },
        |app, act, res| match res {
            Ok((cmd, decision)) => {
                app.tools.run.gate = Some(decision.clone());
                if let PolicyDecision::Deny { reason } = decision {
                    let words = app.format("tools.run.gate_blocked", &[("reason", &reason)]);
                    app.toast(Tone::Danger, words);
                    return;
                }
                terminal::paste_command(app, act, &cmd);
            }
            Err(err) => {
                let words = app.format("tools.run.gate_silent", &[("error", &err)]);
                app.toast(Tone::Danger, words);
            }
        },
    );
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::panes::tools::registry::load_tools;
    use crate::panes::tools::resolve_registry_path;

    fn state() -> State {
        let loaded = load_tools(resolve_registry_path().as_deref(), &crate::i18n::words());
        assert!(!loaded.tools.is_empty(), "the repo's registry loads");
        State {
            suites: loaded.suites,
            catalog: loaded.tools,
            ..State::default()
        }
    }

    fn ids(st: &State) -> Vec<&str> {
        st.filtered_tools()
            .iter()
            .map(|t| t.plugin.id.as_str())
            .collect()
    }

    #[test]
    fn search_and_category_narrow_the_list() {
        let mut st = state();
        let all = ids(&st).len();
        st.plugin_query = "FFUF".to_string();
        assert_eq!(ids(&st), ["ffuf"], "the search folds case");
        st.plugin_query = "zz-no-such-tool".to_string();
        assert!(ids(&st).is_empty());
        st.plugin_query.clear();
        st.category = Some("dfir-purple".to_string());
        let dfir: Vec<String> = ids(&st).into_iter().map(String::from).collect();
        assert!(!dfir.is_empty() && dfir.len() < all);
        assert!(
            st.filtered_tools()
                .iter()
                .all(|t| t.plugin.suite == "dfir-purple")
        );
        // The category's name is searched too.
        st.category = None;
        st.plugin_query = "purple".to_string();
        assert_eq!(
            ids(&st),
            dfir.iter().map(String::as_str).collect::<Vec<_>>()
        );
        // Installed narrows what the category and the search let through.
        st.plugin_query.clear();
        for t in &mut st.catalog {
            t.plugin.installed_on_path = t.plugin.id == "ffuf";
        }
        st.plugin_filter = PluginFilter::Installed;
        assert_eq!(ids(&st), ["ffuf"]);
        st.category = Some("dfir-purple".to_string());
        assert!(ids(&st).is_empty());
    }

    #[test]
    fn choosing_a_tool_shows_its_guide_and_a_fresh_form() {
        let mut st = state();
        st.choose_tool("ffuf", None);
        assert_eq!(st.shown_tool().map(|t| t.plugin.id.as_str()), Some("ffuf"));
        assert_eq!(st.guide_md_id.as_deref(), Some("ffuf"));
        st.run.values.insert("target_url".into(), "http://h".into());
        st.run.custom = Some("ffuf -h".into());
        st.choose_tool("httpx", None);
        assert_eq!(st.guide_md_id.as_deref(), Some("httpx"));
        assert!(st.run.values.is_empty() && st.run.custom.is_none());
        // A tool the filter hides has no guide or form beside the list.
        st.plugin_query = "ffuf".to_string();
        assert!(st.shown_tool().is_none());
    }

    #[test]
    fn an_option_changes_the_command_the_run_bar_shows() {
        let mut st = state();
        st.choose_tool("httpx", None);
        let command = |st: &State| st.command(st.shown_tool().unwrap());
        assert_eq!(command(&st), Err("Fill in target url.".to_string()));
        st.run
            .values
            .insert("target_url".into(), "http://127.0.0.1:3000".into());
        assert_eq!(
            command(&st),
            Ok(
                "httpx -silent -json -title -tech-detect -status-code -disable-update-check -no-fallback-scheme -u http://127.0.0.1:3000"
                    .to_string()
            )
        );
        st.run
            .values
            .insert("target_url".into(), "http://127.0.0.1:3000/?a=1&b=2".into());
        assert_eq!(
            command(&st),
            Ok("httpx -silent -json -title -tech-detect -status-code -disable-update-check -no-fallback-scheme -u 'http://127.0.0.1:3000/?a=1&b=2'"
                .to_string())
        );
        // A command typed over the form is what Run pastes.
        st.run.custom = Some("httpx -version".into());
        assert_eq!(command(&st), Ok("httpx -version".to_string()));
    }
}
