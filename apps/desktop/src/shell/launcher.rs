//! The tools the + menu and the palette's Panes list offer: one entry for each tool, the merged
//! ones (Proxy, Target) once with their sub-tabs travelling together, sorted into categories.
//! The + menu lays them out as a grid of categories with a filter field; each tool opens in a
//! new tab, and shows split right and split down while the pointer is over it.

use std::collections::HashMap;

use settings::profile::WorkspaceProfile;
use weft::kit::DropdownModel;
use weft::{Act, Align, Builtin, Cx, El, Justify, Role, col, el, icon, row};

use super::{Axis, icons};
use crate::App;
use crate::panes::{Group, Pane};
use ui::{self, FadeScroll, Tokens, space, text};

/// A cell is never narrower than this, whatever the names.
const CELL_MIN_W: f32 = 160.0;
/// The gap between the grid's columns.
const COLUMN_GAP: f32 = space::SM;
/// A cell's and a category heading's heights.
const CELL_H: f32 = 28.0;
const HEAD_H: f32 = 28.0;
/// The grid's columns by window width: four from here, three from [`THREE_FROM`], else two.
const FOUR_FROM: f32 = 1180.0;
const THREE_FROM: f32 = 820.0;
/// What the window keeps for its top bar, status bar and the menu's own margin.
const WINDOW_KEEP: f32 = 160.0;
/// The room the window keeps on its sides.
const SIDE_KEEP: f32 = 48.0;

/// A tool: a pane of its own, or a group of panes the app shows under one title.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tool {
    Group(Group),
    Pane(Pane),
}

/// What a tool is for; the + menu's and the palette's headings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Category {
    Traffic,
    Testing,
    Review,
    Analysis,
    Workbench,
}

impl Category {
    pub const ALL: [Category; 5] = [
        Category::Traffic,
        Category::Testing,
        Category::Review,
        Category::Analysis,
        Category::Workbench,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Category::Traffic => "shell.launcher.category_traffic",
            Category::Testing => "shell.launcher.category_testing",
            Category::Review => "shell.launcher.category_review",
            Category::Analysis => "shell.launcher.category_analysis",
            Category::Workbench => "shell.launcher.category_workbench",
        }
    }

    pub fn id(self) -> &'static str {
        match self {
            Category::Traffic => "traffic",
            Category::Testing => "testing",
            Category::Review => "review",
            Category::Analysis => "analysis",
            Category::Workbench => "workbench",
        }
    }
}

/// The category of `pane`; a member of a group takes its group's.
fn pane_category(pane: Pane) -> Category {
    match pane {
        Pane::History
        | Pane::Intercept
        | Pane::WebSockets
        | Pane::MatchReplace
        | Pane::Repeater
        | Pane::Intruder
        | Pane::Organizer => Category::Traffic,
        Pane::SiteMap
        | Pane::Scope
        | Pane::Issues
        | Pane::Decoder
        | Pane::Comparer
        | Pane::Sequencer
        | Pane::Sessions
        | Pane::Authz
        | Pane::Collaborator
        | Pane::Poc
        | Pane::Scans => Category::Testing,
        Pane::Dashboard | Pane::Findings | Pane::Graph | Pane::Workflows => Category::Review,
        Pane::Protect
        | Pane::CodeReview
        | Pane::Bench
        | Pane::DynamicRe
        | Pane::BlueCrypto
        | Pane::Privacy
        | Pane::PolicyGrc
        | Pane::Reverse => Category::Analysis,
        Pane::Agent
        | Pane::Tools
        | Pane::Extensions
        | Pane::Notes
        | Pane::Terminal
        | Pane::File
        | Pane::Note => Category::Workbench,
    }
}

/// The member a group opens with until one has been used.
fn home(group: Group) -> Pane {
    match group {
        Group::Proxy => Pane::History,
        Group::Target => Pane::SiteMap,
    }
}

impl Tool {
    pub fn id(self) -> &'static str {
        match self {
            Tool::Group(g) => g.id(),
            Tool::Pane(p) => p.id(),
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Tool::Group(g) => g.title(),
            Tool::Pane(p) => p.title(),
        }
    }

    /// The key of the name `title` says in English.
    pub fn title_key(self) -> &'static str {
        match self {
            Tool::Group(g) => g.title_key(),
            Tool::Pane(p) => p.title_key(),
        }
    }

    pub fn icon(self) -> weft::Icon {
        match self {
            Tool::Group(g) => g.icon(),
            Tool::Pane(p) => p.icon(),
        }
    }

    pub fn category(self) -> Category {
        match self {
            Tool::Group(g) => pane_category(home(g)),
            Tool::Pane(p) => pane_category(p),
        }
    }

    /// Whether `profile` lists it: a pane's own, a group's any member.
    pub fn listed(self, profile: WorkspaceProfile) -> bool {
        match self {
            Tool::Pane(p) => p.in_profile(profile),
            Tool::Group(g) => g.members().iter().any(|p| p.in_profile(profile)),
        }
    }

    /// The pane it opens: a pane's own; a group's last used member, else its home, else its
    /// first member, whichever of those `profile` lists first.
    pub fn pane(self, last: &HashMap<Group, Pane>, profile: WorkspaceProfile) -> Pane {
        match self {
            Tool::Pane(p) => p,
            Tool::Group(g) => {
                let last = last.get(&g).copied().filter(|p| p.group() == Some(g));
                last.into_iter()
                    .chain([home(g)])
                    .chain(g.members().iter().copied())
                    .find(|p| p.in_profile(profile))
                    .unwrap_or_else(|| last.unwrap_or_else(|| home(g)))
            }
        }
    }

    /// The words that find it besides its title: those of its panes.
    pub fn keywords(self) -> Vec<&'static str> {
        match self {
            Tool::Pane(p) => super::palette::pane_keywords(p).to_vec(),
            Tool::Group(g) => g
                .members()
                .iter()
                .flat_map(|p| {
                    super::palette::pane_keywords(*p)
                        .iter()
                        .copied()
                        .chain([p.title()])
                })
                .collect(),
        }
    }

    /// Whether `needle` (lowercase, not empty) names it.
    pub fn matches(self, needle: &str) -> bool {
        self.title().to_lowercase().contains(needle)
            || self.category().id().contains(needle)
            || self
                .keywords()
                .iter()
                .any(|k| k.to_lowercase().contains(needle))
    }
}

/// The member of a group `tool` that the typed `needle` (lowercase, not empty) asks for: one
/// it names, in English or in the window's words, else one its words find. `None` for a
/// pane's own tool, and when the needle names the group itself.
fn asked(cx: &Cx, tool: Tool, needle: &str) -> Option<Pane> {
    let Tool::Group(group) = tool else {
        return None;
    };
    let named = |title: &str, key: &str| {
        title.to_lowercase().contains(needle) || cx.text(key).to_lowercase().contains(needle)
    };
    if needle.is_empty() || named(group.title(), group.title_key()) {
        return None;
    }
    let members = || group.members().iter().copied();
    members()
        .find(|p| named(p.title(), p.title_key()))
        .or_else(|| {
            members().find(|p| {
                super::palette::pane_keywords(*p)
                    .iter()
                    .any(|k| k.contains(needle))
            })
        })
}

/// The pane `tool` opens from the + menu under `needle`: the member it asks for, else the
/// tool's own choice.
fn opens(app: &App, cx: &Cx, tool: Tool, needle: &str) -> Pane {
    asked(cx, tool, needle)
        .unwrap_or_else(|| tool.pane(&app.shell.chrome.last_member, app.shell.profile))
}

/// Every tool once, by category in the menu's order, each category's in the app's pane order.
pub fn catalog() -> Vec<(Category, Vec<Tool>)> {
    let mut tools: Vec<Tool> = Vec::new();
    for pane in Pane::ALL {
        // The File and Note panes open from the files panel and the note actions.
        if matches!(pane, Pane::File | Pane::Note) {
            continue;
        }
        let tool = pane.group().map_or(Tool::Pane(pane), Tool::Group);
        if !tools.contains(&tool) {
            tools.push(tool);
        }
    }
    Category::ALL
        .into_iter()
        .map(|c| {
            (
                c,
                tools
                    .iter()
                    .copied()
                    .filter(|t| t.category() == c)
                    .collect(),
            )
        })
        .collect()
}

/// A command the + menu lists beside the tools of its category: it opens something that is
/// no pane of its own.
struct Action {
    id: &'static str,
    title: &'static str,
    words: &'static [&'static str],
    run: fn(&mut App, &mut Act),
}

impl Action {
    fn matches(&self, needle: &str) -> bool {
        self.id.replace('-', " ").contains(needle) || self.words.iter().any(|w| w.contains(needle))
    }
}

/// The actions of the Workbench category.
const ACTIONS: [Action; 2] = [
    Action {
        id: "new-note",
        title: "shell.launcher.new_note",
        words: &["note", "notes", "write", "markdown"],
        run: crate::panes::note::new_note,
    },
    Action {
        id: "workspace-note",
        title: "shell.launcher.workspace_note",
        words: &["note", "notes", "scratch"],
        run: crate::panes::note::open_workspace_note,
    },
];

/// The actions `category` lists that match `filter` (all, when it is empty).
fn actions(category: Category, filter: &str) -> Vec<&'static Action> {
    if category != Category::Workbench {
        return Vec::new();
    }
    ACTIONS
        .iter()
        .filter(|a| filter.is_empty() || a.matches(filter))
        .collect()
}

/// How many columns the grid has in a window `w` wide, columns `cell` wide: the most the
/// width asks for that fit, at least one.
fn columns(w: f32, cell: f32) -> usize {
    let wanted = if w >= FOUR_FROM {
        4
    } else if w >= THREE_FROM {
        3
    } else {
        2
    };
    let fits = ((w - SIDE_KEEP + COLUMN_GAP) / (cell + COLUMN_GAP))
        .floor()
        .max(1.0) as usize;
    wanted.min(fits)
}

/// The room a tool's cell needs for its whole name: the open button's padding, icon, gap and
/// name, and the two split buttons.
fn cell_w(cx: &Cx) -> f32 {
    let tk = Tokens::of(cx.theme());
    let longest = catalog()
        .into_iter()
        .flat_map(|(_, tools)| tools)
        .map(|tool| ui::text_w(tk.text.body.size, cx.text(tool.title_key())))
        .fold(0.0_f32, f32::max);
    let open = 2.0 * space::SM + tk.icon + space::SM + longest.ceil();
    (open + 2.0 * tk.chrome_h + space::XXS).max(CELL_MIN_W)
}

/// The categories dealt to `n` columns in order, each to the column with the fewest rows.
fn deal<T>(parts: Vec<(usize, T)>, n: usize) -> Vec<Vec<T>> {
    let mut cols: Vec<(usize, Vec<T>)> = (0..n).map(|_| (0, Vec::new())).collect();
    for (rows, part) in parts {
        if let Some(least) = cols.iter_mut().min_by_key(|(r, _)| *r) {
            least.0 += rows;
            least.1.push(part);
        }
    }
    cols.into_iter().map(|(_, parts)| parts).collect()
}

/// The + button's dropdown: the tool grid under `trigger`.
pub(super) fn add(app: &App, cx: &Cx, trigger: El<App>) -> El<App> {
    ui::dropdown(
        cx,
        "shell-add",
        cx.text("shell.launcher.open_tab_or_split"),
        trigger,
        app.shell.add_menu.is_open(),
    )
    .panel(grid(app, cx))
    .on_open(|s: &mut App, open| set_open(s, open))
    .build(cx)
}

fn set_open(app: &mut App, open: bool) {
    let menu: &mut DropdownModel = &mut app.shell.add_menu;
    menu.set_open(open);
    app.shell.chrome.add_filter.clear();
}

/// The grid: the filter, the categories in columns, and a line on the splits.
fn grid(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let (w, h) = cx.size();
    let filter = app.shell.chrome.add_filter.trim().to_lowercase();
    let profile = app.shell.profile;
    let shown: Vec<(Category, Vec<Tool>, Vec<&'static Action>)> = catalog()
        .into_iter()
        .map(|(c, tools)| {
            let tools = tools
                .into_iter()
                .filter(|tool| {
                    // The grid lists the profile's tools; a typed name finds any.
                    if filter.is_empty() {
                        tool.listed(profile)
                    } else {
                        tool.matches(&filter)
                            || cx.text(tool.title_key()).to_lowercase().contains(&filter)
                            || asked(cx, *tool, &filter).is_some()
                    }
                })
                .collect::<Vec<_>>();
            (c, tools, actions(c, &filter))
        })
        .filter(|(_, tools, acts)| !tools.is_empty() || !acts.is_empty())
        .collect();
    let first = shown
        .first()
        .and_then(|(_, tools, _)| tools.first())
        .map(|&tool| opens(app, cx, tool, &filter));
    let search = ui::field(
        cx,
        "shell-add-filter",
        cx.text("shell.launcher.filter_tools"),
        app.shell.chrome.add_filter.clone(),
    )
    // A profile leaves panes out of the grid: the empty field says they can still be found.
    .placeholder(cx.text(if profile == WorkspaceProfile::All {
        "shell.launcher.filter_tools"
    } else {
        "shell.launcher.search_finds_more"
    }))
    .on_change(|s: &mut App, _, v| s.shell.chrome.add_filter = v)
    .on_submit(move |s: &mut App, a| {
        if let Some(pane) = first {
            set_open(s, false);
            s.open_in_new_tab(a, pane);
        }
    })
    .build(cx)
    .w_full();

    let cell = cell_w(cx);
    let n = columns(w, cell);
    let parts: Vec<(usize, El<App>)> = shown
        .iter()
        .map(|(c, tools, acts)| {
            (
                tools.len() + acts.len() + 1,
                category(app, cx, *c, &filter, tools, acts),
            )
        })
        .collect();
    // The grid is as wide as its columns whatever the filter leaves, so the menu keeps its
    // width and place while the person types.
    let grid_w = n as f32 * cell + (n - 1) as f32 * COLUMN_GAP;
    let mut body = row()
        .key("shell-add-body")
        .w(grid_w)
        .align(Align::Start)
        .gap(COLUMN_GAP);
    if parts.is_empty() {
        body = body.child(
            row()
                .key("shell-add-empty")
                .grow(1.0)
                .justify(Justify::Center)
                .pad_xy(0.0, space::XL)
                .child(
                    text::body(t, cx.text("shell.launcher.no_tool_matches"))
                        .color(t.colors.text_muted),
                ),
        );
    }
    for column in deal(parts, n).into_iter().filter(|c| !c.is_empty()) {
        body = body.child(col().w(cell).shrink(0.0).gap(space::SM).children(column));
    }
    let scroller = col()
        .max_h((h - WINDOW_KEEP).max(CELL_H * 4.0))
        .fade_scroll_y(cx, "shell-add-menu", ui::Surface::Raised)
        .child(body);
    col()
        .key("shell-add-grid")
        .gap(space::SM)
        .child(search)
        .child(scroller)
        .child(
            text::caption(t, cx.text("shell.launcher.hover_tool_to_split_it"))
                .color(t.colors.text_muted)
                .pad_xy(0.0, tk.gap),
        )
}

/// One category: its heading over its tools.
fn category(
    app: &App,
    cx: &Cx,
    category: Category,
    filter: &str,
    tools: &[Tool],
    acts: &[&'static Action],
) -> El<App> {
    let t = cx.theme();
    col()
        .key(format!("shell-add-group-{}", category.id()))
        .w_full()
        .gap(space::XXS)
        .child(
            row()
                .w_full()
                .h(HEAD_H)
                .align(Align::End)
                .pad_xy(space::SM, space::XS)
                .child(text::caption(t, cx.text(category.label()))),
        )
        .children(
            tools
                .iter()
                .map(|tool| cell(app, cx, *tool, filter))
                .collect::<Vec<_>>(),
        )
        .children(
            acts.iter()
                .map(|action| action_cell(cx, action))
                .collect::<Vec<_>>(),
        )
}

/// One action: its icon and title; no split buttons.
fn action_cell(cx: &Cx, action: &'static Action) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let run = action.run;
    row()
        .key(format!("shell-add-cell-{}", action.id))
        .w_full()
        .h(CELL_H)
        .shrink(0.0)
        .radius(tk.radius.control)
        .hover_fill(ui::color::hover(t))
        .child(
            row()
                .key(format!("shell-add:open-{}", action.id))
                .role(Role::MenuItem)
                .label(cx.text(action.title))
                .focusable()
                .focus_ring(t.colors.focus_ring)
                .grow(1.0)
                .min_w(0.0)
                .h_full()
                .pad_xy(space::SM, 0.0)
                .gap(space::SM)
                .align(Align::Center)
                .on_press_with(move |s: &mut App, a| {
                    set_open(s, false);
                    run(s, a);
                })
                .child(
                    icon(Builtin::PenLine.icon())
                        .size(tk.icon)
                        .color(t.colors.text_muted)
                        .el(),
                )
                .child(
                    text::body(t, cx.text(action.title))
                        .key(format!("shell-add:name-{}", action.id))
                        .color(t.colors.text_strong)
                        .max_lines(1)
                        .grow(1.0)
                        .min_w(0.0),
                ),
        )
}

/// One tool: its icon and name open it in a new tab; split right and down show on hover.
fn cell(app: &App, cx: &Cx, tool: Tool, filter: &str) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let pane = opens(app, cx, tool, filter);
    let id = tool.id();
    let main = row()
        .key(format!("shell-add:open-{id}"))
        .role(Role::MenuItem)
        .label(cx.format(
            "shell.launcher.open_in_new_tab",
            &[("title", &cx.text(tool.title_key()))],
        ))
        .focusable()
        .focus_ring(t.colors.focus_ring)
        .grow(1.0)
        .min_w(0.0)
        .h_full()
        .pad_xy(space::SM, 0.0)
        .gap(space::SM)
        .align(Align::Center)
        .on_press_with(move |s: &mut App, a| {
            set_open(s, false);
            s.open_with_placement(a, pane);
        })
        .child(
            icon(tool.icon())
                .size(tk.icon)
                .color(t.colors.text_muted)
                .el(),
        )
        .child(
            text::body(t, cx.text(tool.title_key()))
                .key(format!("shell-add:name-{id}"))
                .color(t.colors.text_strong)
                .max_lines(1)
                .grow(1.0)
                .min_w(0.0)
                .tooltip(cx.text(tool.title_key())),
        );
    let split = |axis: Axis, glyph: weft::Icon| {
        ui::chrome_button(
            &format!("shell-add:{}-{id}", axis.label()),
            &cx.format(
                "shell.launcher.split",
                &[
                    ("title", &cx.text(tool.title_key())),
                    ("label", &cx.text(super::side_key(axis.label()))),
                ],
            ),
            glyph,
        )
        .on_press(move |s: &mut App, a| {
            set_open(s, false);
            s.split(a, axis, pane);
        })
        .build(cx)
        .show_on_hover()
    };
    row()
        .key(format!("shell-add-cell-{id}"))
        .w_full()
        .h(CELL_H)
        .shrink(0.0)
        .radius(tk.radius.control)
        .align(Align::Center)
        .hover_fill(ui::color::hover(t))
        .child(main)
        .child(split(Axis::Right, icons::columns_2()))
        .child(split(Axis::Down, icons::rows_2()))
        .child(el().w(space::XXS).shrink(0.0))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use settings::profile::WorkspaceProfile;
    use weft::Runtime;

    use crate::backend::workspace_catalog::create_workspace_dir;

    fn menu_open(size: (f32, f32)) -> (tempfile::TempDir, Runtime<App>) {
        let temp = tempfile::tempdir().expect("a temp folder");
        let dir = create_workspace_dir(&temp.path().join("w"), "W").expect("a workspace");
        let mut app = App::new(&dir, true);
        // The menu with every tool in it.
        app.shell.profile = WorkspaceProfile::All;
        let mut rt = Runtime::new(app, crate::view, size, 1.0, false);
        crate::setup(&mut rt, true);
        for _ in 0..10 {
            rt.advance(0.1);
        }
        assert!(rt.press_key("shell-add"));
        for _ in 0..20 {
            rt.advance(0.1);
        }
        (temp, rt)
    }

    /// The pane in focus after `typed` is written in the + menu of a new workspace and its
    /// first answer taken, by Enter or by a press on `cell`, and the sub-tabs over it.
    fn taken(typed: &str, cell: Option<&str>) -> (Pane, Vec<String>) {
        let temp = tempfile::tempdir().expect("a temp folder");
        let dir = create_workspace_dir(&temp.path().join("w"), "W").expect("a workspace");
        let mut rt = Runtime::new(
            App::new(&dir, true),
            crate::view,
            (1280.0, 800.0),
            1.0,
            false,
        );
        crate::setup(&mut rt, true);
        assert_eq!(rt.state().shell.profile, WorkspaceProfile::WebApi);
        let take = cell.map_or("key Enter".to_string(), |tool| {
            format!("press shell-add:open-{tool}")
        });
        let typing = if typed.is_empty() {
            String::new()
        } else {
            format!("type {typed}\ntick 100\nsettle\n")
        };
        let mut opts = weft::script::Options::new("add-menu", temp.path());
        opts.pictures = false;
        let script = format!(
            "settle\npress shell-add\ntick 200\nsettle\n\
             focus shell-add-filter:input\n{typing}{take}\ntick 200\nsettle"
        );
        weft::script::run(&mut rt, &script, &opts).expect("the script runs");
        let app = rt.state();
        let open = app.shell.active_tab().expect("a tab").focus;
        let tabs = crate::panes::subtabs(app, open)
            .into_iter()
            .map(|t| t.label)
            .collect();
        (open.kind, tabs)
    }

    #[test]
    fn a_typed_name_opens_the_hidden_member_of_a_group() {
        for (typed, cell, pane) in [
            ("websockets", "proxy", Pane::WebSockets),
            ("Site Map", "target", Pane::SiteMap),
            ("issues", "target", Pane::Issues),
            // A word that finds the pane, not its name.
            ("frames", "proxy", Pane::WebSockets),
        ] {
            for cell in [None, Some(cell)] {
                let (open, tabs) = taken(typed, cell);
                assert_eq!(open, pane, "{typed} by {cell:?}");
                assert!(
                    tabs.iter().any(|t| t == pane.title()),
                    "{typed}: no {} tab in {tabs:?}",
                    pane.title()
                );
            }
        }
    }

    #[test]
    fn a_typed_name_opens_a_member_the_profile_lists_and_a_group_name_opens_the_group() {
        for (typed, pane) in [
            ("intercept", Pane::Intercept),
            ("match and", Pane::MatchReplace),
            ("proxy", Pane::History),
        ] {
            assert_eq!(taken(typed, None).0, pane, "{typed}");
            assert_eq!(taken(typed, Some("proxy")).0, pane, "{typed} by its cell");
        }
    }

    #[test]
    fn an_empty_search_opens_what_the_profile_lists() {
        assert_eq!(taken("", Some("proxy")).0, Pane::History);
        assert_eq!(taken("", Some("target")).0, Pane::Scope);
    }

    /// No tool name is cut, in a wide window and a narrow one, and the wide window's menu fits
    /// without scrolling.
    #[test]
    fn a_tool_name_is_never_cut_and_the_wide_menu_does_not_scroll() {
        let size = Tokens::of(&weft::Theme::light()).text.body.size;
        for window in [(1280.0, 800.0), (900.0, 600.0)] {
            let (_dir, mut rt) = menu_open(window);
            for tool in catalog().into_iter().flat_map(|(_, tools)| tools) {
                let key = format!("shell-add:name-{}", tool.id());
                let r = rt.rect_of(&key).expect("the name is in the menu");
                let need = ui::text_w(size, tool.title());
                assert!(
                    r.w + 0.5 >= need,
                    "{} is cut at {window:?}: {} of {need}",
                    tool.title(),
                    r.w
                );
            }
            if window.0 == 1280.0 {
                let body = rt.rect_of("shell-add-body").expect("the grid");
                let view = rt.rect_of("shell-add-menu").expect("the scroll view");
                assert!(
                    body.h <= view.h + 0.5,
                    "the menu scrolls: {body:?} in {view:?}"
                );
            }
        }
    }

    #[test]
    fn every_pane_is_reached_by_exactly_one_tool() {
        let tools: Vec<Tool> = catalog().into_iter().flat_map(|(_, t)| t).collect();
        for pane in Pane::ALL
            .into_iter()
            .filter(|p| !matches!(p, Pane::File | Pane::Note))
        {
            let owners = tools
                .iter()
                .filter(|t| match t {
                    Tool::Pane(p) => *p == pane,
                    Tool::Group(g) => pane.group() == Some(*g),
                })
                .count();
            assert_eq!(owners, 1, "{pane:?}");
        }
        let mut ids: Vec<&str> = tools.iter().map(|t| t.id()).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), tools.len(), "a tool's id is its own");
        assert!(tools.contains(&Tool::Group(Group::Proxy)));
        assert!(!tools.contains(&Tool::Pane(Pane::History)));
        assert!(!tools.contains(&Tool::Pane(Pane::Intercept)));
    }

    #[test]
    fn a_group_opens_with_its_last_member() {
        let proxy = Tool::Group(Group::Proxy);
        let mut last = HashMap::new();
        assert_eq!(proxy.pane(&last, WorkspaceProfile::All), Pane::History);
        last.insert(Group::Proxy, Pane::Intercept);
        assert_eq!(proxy.pane(&last, WorkspaceProfile::All), Pane::Intercept);
        last.insert(Group::Proxy, Pane::SiteMap);
        assert_eq!(
            proxy.pane(&last, WorkspaceProfile::All),
            Pane::History,
            "another group's pane is not a member"
        );
    }

    #[test]
    fn categories_are_dealt_to_the_shortest_column() {
        let cols = deal(vec![(6, 'a'), (10, 'b'), (5, 'c'), (9, 'd'), (6, 'e')], 4);
        assert_eq!(cols, vec![vec!['a'], vec!['b'], vec!['c', 'e'], vec!['d']]);
    }

    #[test]
    fn the_note_actions_are_listed_for_workbench_and_for_a_note_filter() {
        assert_eq!(actions(Category::Workbench, "").len(), 2);
        assert!(actions(Category::Traffic, "").is_empty());
        assert_eq!(actions(Category::Workbench, "note").len(), 2);
        assert_eq!(actions(Category::Workbench, "scratch").len(), 1);
        assert!(actions(Category::Workbench, "zzz").is_empty());
        assert!(Tool::Pane(Pane::Notes).matches("kb"));
        assert!(Tool::Pane(Pane::Notes).matches("playbooks"));
        assert!(Tool::Pane(Pane::Agent).matches("btw"));
    }

    #[test]
    fn logger_and_logs_find_analytics_and_logs() {
        let dashboard = Tool::Pane(Pane::Dashboard);
        for word in ["logger", "logs", "dashboard"] {
            assert!(dashboard.matches(word), "{word} finds Analytics & Logs");
        }
    }

    #[test]
    fn a_filter_matches_titles_categories_and_keywords() {
        assert!(Tool::Group(Group::Proxy).matches("intercept"));
        assert!(Tool::Group(Group::Proxy).matches("traffic"));
        assert!(Tool::Pane(Pane::Decoder).matches("jwt"));
        assert!(!Tool::Pane(Pane::Decoder).matches("zzz"));
    }
}
