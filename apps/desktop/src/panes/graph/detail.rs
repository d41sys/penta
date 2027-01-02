//! The side part of a canvas tab: the chosen node (what it is, its metadata, what it connects
//! to) with a close button, or, while the node list is open and no node is chosen, the list.

use std::collections::BTreeMap;
use std::hash::{Hash, Hasher};

use domain::GraphEdgeView;
use weft::kit::Tone;
use weft::{Align, Builtin, Cursor, Cx, Edges, El, col, memo, row, wrap_row};

use super::actions::{self, PathEnd, send_to_repeater};
use super::model::{
    ASSET_GROUPS, EXPLORATION_GROUPS, GraphTab, asset_group, asset_kind_key, exploration_group,
    exploration_status_key,
};
use super::{asset_message, drawn_count, marker};
use crate::App;
use ui::{self, FadeScroll, Kind, Parts, Surface, Tokens, grid, space, text as role};
use workflow::{Doubt, PathHop};

/// How many connections the part lists before it says how many more there are.
const CONNECTIONS_MAX: usize = 24;
/// The room the metadata block has for a line, and for the block's own padding.
const META_LINE_H: f32 = 20.0;
const META_PAD: f32 = 28.0;
/// The metadata block is at least this high and at most this high; longer text scrolls.
const META_MIN_H: f32 = 88.0;
const META_MAX_H: f32 = 240.0;

/// The height of a block of `meta`'s lines.
fn metadata_h(meta: &str) -> f32 {
    (meta.lines().count() as f32 * META_LINE_H + META_PAD).clamp(META_MIN_H, META_MAX_H)
}
/// How many nodes the list holds; the rest are a search or a filter away.
const NODE_LIST_MAX: usize = 400;

/// The side part: the chosen node's, or the node list.
pub fn side(app: &App, cx: &Cx) -> El<App> {
    match app.graph.selected() {
        Some(id) => node(app, cx, id),
        None => list(app, cx),
    }
}

fn close_button(cx: &Cx) -> El<App> {
    ui::icon_button(
        cx,
        "graph-detail-close",
        cx.text("ui.close"),
        Builtin::Close,
    )
    .on_press(|app: &mut App, act| {
        actions::close_side(app, act);
    })
    .build(cx)
    .tooltip(cx.text("graph.detail.close_tip"))
}

/// A page of the part: a column that scrolls. The head sits on the inset; its sections are
/// strips that run edge to edge.
fn page(cx: &Cx, key: &str, head: El<App>, sections: Vec<El<App>>) -> El<App> {
    let tk = Tokens::of(cx.theme());
    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, key, Surface::Island)
        .child(
            col()
                .w_full()
                .pad_xy(tk.inset, tk.block)
                .gap(space::MD)
                .child(head),
        )
        .children(sections)
}

/// A section of a part's page: the kit's title strip, then `content` under it. `content` sits
/// on the inset, or is a well that holds itself (see [`held`]).
pub fn section(cx: &Cx, key: &str, title: &str, count: Option<&str>, content: El<App>) -> El<App> {
    col()
        .key(key)
        .w_full()
        .shrink(0.0)
        .child(ui::part::title_strip(
            cx.theme(),
            &format!("{key}-strip"),
            Some(title),
            count,
            None,
            [],
        ))
        .child(content)
}

/// Rows or fields of a section on the inset, with room under the strip and at the foot.
pub fn on_inset(cx: &Cx, key: &str, content: Vec<El<App>>) -> El<App> {
    let tk = Tokens::of(cx.theme());
    col()
        .key(key)
        .w_full()
        .pad_xy(tk.inset, tk.block)
        .gap(space::XS)
        .children(content)
}

/// A well in a section: flush under the strip in Lines, a radiused tile held in by the inset
/// in Surfaces (what [`ui::part::well`] draws either way).
fn held(cx: &Cx, key: &str, height: f32, content: El<App>) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let well = col()
        .w_full()
        .h(height)
        .shrink(0.0)
        .child(ui::part::well(t, key, [content]));
    match tk.parts {
        Parts::Lines => well,
        Parts::Surfaces => col()
            .w_full()
            .shrink(0.0)
            .pad_edges(Edges {
                top: tk.gap,
                right: tk.inset,
                bottom: tk.inset,
                left: tk.inset,
            })
            .child(well),
    }
}

/// The chosen node's part: its strip holds Send to Repeater (a node with a request) and Close.
fn node(app: &App, cx: &Cx, id: &str) -> El<App> {
    let t = cx.theme();
    let g = &app.graph;
    let (head, sections, actions) = match g.tab {
        GraphTab::AssetGraph => asset(app, cx, id),
        _ => exploration(app, cx, id),
    }
    .unwrap_or_else(|| {
        (
            role::body(t, cx.text("graph.detail.gone")).color(t.colors.text_muted),
            Vec::new(),
            Vec::new(),
        )
    });
    let mut strip_actions = actions;
    strip_actions.push(close_button(cx));
    ui::part("graph-detail")
        .title(cx.text("graph.detail.node"))
        .actions(strip_actions)
        .body([page(cx, "graph-detail-scroll", head, sections)])
        .build(t)
}

/// What a node's page is made of: its head, its sections, and the strip's own actions.
type NodePage = (El<App>, Vec<El<App>>, Vec<El<App>>);

fn asset(app: &App, cx: &Cx, id: &str) -> Option<NodePage> {
    let t = cx.theme();
    let g = &app.graph;
    let node = g.asset.nodes.iter().find(|n| n.id == id)?;
    let group = ASSET_GROUPS[asset_group(node.kind)];
    let head = col()
        .key("graph-detail-head")
        .w_full()
        .gap(space::SM)
        .child(title_row(cx, marker(t, &group), &node.label))
        .child(
            row()
                .w_full()
                .gap(space::SM)
                .align(Align::Center)
                .child(role::label(t, cx.text(asset_kind_key(node.kind))).shrink(0.0))
                .children({
                    // The id's own kind prefix says nothing the label beside it does not.
                    let id = node.id.strip_prefix("origin:").unwrap_or(&node.id);
                    (id != node.label).then(|| {
                        role::data_muted(t, id.to_string())
                            .tooltip(node.id.clone())
                            .min_w(0.0)
                    })
                }),
        );
    let actions = asset_message(app, &node.id)
        .map(|m| {
            ui::icon_button(
                cx,
                "graph-send-repeater",
                cx.text("graph.send_repeater"),
                Builtin::Send,
            )
            .on_press(move |app: &mut App, act| send_to_repeater(app, act, &m))
            .build(cx)
        })
        .into_iter()
        .collect();
    let meta = serde_json::to_string_pretty(&node.metadata).unwrap_or_else(|_| "{}".to_string());
    let metadata = section(
        cx,
        "graph-asset-metadata",
        cx.text("graph.detail.metadata"),
        None,
        held(
            cx,
            "graph-asset-meta-well",
            metadata_h(&meta),
            ui::code_view("graph-asset-meta", meta.clone(), ui::text_version(&meta)).build(cx),
        ),
    );
    let connections = connections(cx, "graph-asset-connections", id, &g.asset.edges, |other| {
        g.asset
            .nodes
            .iter()
            .find(|n| n.id == other)
            .map(|n| n.label.clone())
    });
    Some((
        head,
        workflow::is_identity(node)
            .then(|| path_section(app, cx, id))
            .into_iter()
            .chain([metadata, connections])
            .collect(),
        actions,
    ))
}

/// The attack path: this node as its start or its goal, and the steps between the two, each
/// with the right that leads to it. Pressing a step chooses its node.
fn path_section(app: &App, cx: &Cx, id: &str) -> El<App> {
    let t = cx.theme();
    let g = &app.graph;
    let route = &g.route;
    let end = |key: &str, words: &str, end: PathEnd, held: &Option<String>| {
        let id = id.to_string();
        ui::button(cx, key, cx.text(words), Kind::Quiet)
            .disabled(held.as_deref() == Some(id.as_str()))
            .on_press(move |app: &mut App, _| actions::set_path_end(app, end, id.clone()))
            .build(cx)
    };
    let mut choices = wrap_row()
        .w_full()
        .gap(space::SM)
        .child(end(
            "graph-path-start",
            "graph.path.start_here",
            PathEnd::Start,
            &route.start,
        ))
        .child(end(
            "graph-path-goal",
            "graph.path.goal_here",
            PathEnd::Goal,
            &route.goal,
        ));
    if route.start.is_some() || route.goal.is_some() {
        choices = choices.child(
            ui::button(
                cx,
                "graph-path-clear",
                cx.text("graph.path.clear"),
                Kind::Quiet,
            )
            .on_press(|app: &mut App, _| actions::clear_path(app))
            .build(cx),
        );
    }
    let mut lines = Vec::new();
    let name = |id: &str| {
        g.asset
            .nodes
            .iter()
            .find(|n| n.id == id)
            .map_or_else(|| id.to_string(), |n| n.label.clone())
    };
    // With a path its first and last steps say the two ends.
    if route.hops().is_none() {
        for (label, held) in [
            ("graph.path.start", &route.start),
            ("graph.path.goal", &route.goal),
        ] {
            if let Some(held) = held {
                lines.push(ui::form::fact(t, cx.text(label), name(held)));
            }
        }
    }
    if let Some(found) = route.found.as_ref().filter(|f| f.hops.is_none()) {
        lines.push(role::body(t, cx.text("graph.path.none")).w_full());
        for missing in actions::missing_words(&found.missing) {
            lines.push(role::body(t, missing).w_full());
        }
    }
    let mut choices = vec![choices];
    if !lines.is_empty() {
        choices.push(col().w_full().gap(space::XS).children(lines));
    }
    let mut content = col()
        .w_full()
        .child(on_inset(cx, "graph-path-choices", choices).gap(space::MD));
    let mut count = None;
    if let Some(hops) = route.hops() {
        let steps = hops.len().saturating_sub(1);
        count = Some(cx.plural("graph.path.steps", steps as f64, &[("count", &steps)]));
        let only = route.only;
        content = content
            .children(hops.iter().enumerate().map(|(i, hop)| {
                link_row(
                    cx,
                    format!("graph-path-step-{i}"),
                    &(i + 1).to_string(),
                    hop.label.clone(),
                    hop.relation
                        .as_deref()
                        .map_or_else(String::new, super::scene::relation_label),
                    hop.id.clone(),
                )
            }))
            .child(
                on_inset(
                    cx,
                    "graph-path-show",
                    vec![
                        depends_on(cx, hops),
                        row().w_full().child(
                            ui::button(
                                cx,
                                "graph-path-only",
                                cx.text(if only {
                                    "graph.path.show_all"
                                } else {
                                    "graph.path.show_only"
                                }),
                                Kind::Quiet,
                            )
                            .on_press(move |app: &mut App, _| actions::show_path_only(app, !only))
                            .build(cx),
                        ),
                    ],
                )
                .gap(space::MD),
            );
    }
    section(
        cx,
        "graph-path",
        cx.text("graph.path.title"),
        count.as_deref(),
        content,
    )
}

/// What the steps of a possible path depend on, each with the steps it holds for.
fn depends_on(cx: &Cx, hops: &[PathHop]) -> El<App> {
    let t = cx.theme();
    let mut steps: BTreeMap<Doubt, Vec<String>> = BTreeMap::new();
    for (i, hop) in hops.iter().enumerate() {
        for doubt in &hop.doubts {
            steps.entry(*doubt).or_default().push((i + 1).to_string());
        }
    }
    if steps.is_empty() {
        return role::body(t, cx.text("graph.path.certain"))
            .key("graph-path-doubts")
            .w_full();
    }
    col()
        .key("graph-path-doubts")
        .w_full()
        .gap(space::XS)
        .child(role::body_strong(t, cx.text("graph.path.possible")))
        .children(steps.into_iter().map(|(doubt, at)| {
            let why = cx.text(match doubt {
                Doubt::Condition => "graph.path.doubt.condition",
                Doubt::Trust => "graph.path.doubt.trust",
                Doubt::PassRole => "graph.path.doubt.pass_role",
                Doubt::Setup => "graph.path.doubt.setup",
                Doubt::Pod => "graph.path.doubt.pod",
                Doubt::Certificates => "graph.path.doubt.certificates",
                Doubt::Crack => "graph.path.doubt.crack",
                Doubt::Boundary => "graph.path.doubt.boundary",
                Doubt::Disabled => "graph.path.doubt.disabled",
                Doubt::OtherPolicies => "graph.path.doubt.other_policies",
            });
            let line = cx.format(
                "graph.path.doubt_at",
                &[("steps", &at.join(", ")), ("why", &why)],
            );
            role::body(t, line).w_full()
        }))
}

/// A row that names a node, with `lead` before it and how it is linked after it; pressing it
/// chooses the node.
fn link_row(
    cx: &Cx,
    key: String,
    lead: &str,
    name: String,
    relation: String,
    pick: String,
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    row()
        .key(key)
        .w_full()
        .h(tk.row_h)
        .pad_xy(tk.inset, 0.0)
        .gap(space::SM)
        .align(Align::Center)
        .cursor(Cursor::Pointer)
        .hover_fill(ui::color::hover(t))
        .on_press(move |app: &mut App| actions::choose_node(app, pick.clone()))
        .child(role::label(t, lead).w(40.0).shrink(0.0))
        .child(
            role::data(t, name.clone())
                .tooltip(name)
                .min_w(0.0)
                .grow(1.0),
        )
        .child(
            role::label(t, relation)
                .color(t.colors.text_muted)
                .shrink(0.0),
        )
}

fn exploration(app: &App, cx: &Cx, id: &str) -> Option<NodePage> {
    let t = cx.theme();
    let g = &app.graph;
    let node = g.exploration.nodes.iter().find(|n| n.id == id)?;
    let group = EXPLORATION_GROUPS[exploration_group(node.kind)];
    let head = col()
        .key("graph-detail-head")
        .w_full()
        .gap(space::SM)
        .child(title_row(cx, marker(t, &group), &node.title))
        .child(
            row()
                .gap(space::SM)
                .align(Align::Center)
                .child(role::label(t, cx.text(group.key)))
                .child(ui::tag(
                    cx,
                    cx.text(exploration_status_key(node.status)),
                    Tone::Neutral,
                )),
        );
    let facts = section(
        cx,
        "graph-exp-facts",
        cx.text("graph.detail.details"),
        None,
        on_inset(
            cx,
            "graph-exp-facts-rows",
            vec![
                ui::form::fact(t, cx.text("graph.detail.node_id"), node.id.clone()),
                ui::form::fact(
                    t,
                    cx.text("graph.detail.asset"),
                    node.asset_anchor
                        .clone()
                        .unwrap_or_else(|| cx.text("ui.none").to_string()),
                ),
            ],
        ),
    );
    let connections = connections(
        cx,
        "graph-exp-connections",
        id,
        &g.exploration.edges,
        |other| {
            g.exploration
                .nodes
                .iter()
                .find(|n| n.id == other)
                .map(|n| n.title.clone())
        },
    );
    Some((head, vec![facts, connections], Vec::new()))
}

fn title_row(cx: &Cx, mark: El<App>, title: &str) -> El<App> {
    row()
        .w_full()
        .gap(space::SM)
        .align(Align::Center)
        .child(mark)
        .child(
            role::title(cx.theme(), title.to_string())
                .tooltip(title.to_string())
                .min_w(0.0),
        )
}

/// What the chosen node leads to and comes from; pressing one chooses the other end.
fn connections(
    cx: &Cx,
    key: &str,
    id: &str,
    edges: &[GraphEdgeView],
    name_of: impl Fn(&str) -> Option<String>,
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let mut rows: Vec<El<App>> = Vec::new();
    let mut total = 0;
    for e in edges {
        let out = if e.source == id {
            true
        } else if e.target == id {
            false
        } else {
            continue;
        };
        total += 1;
        if rows.len() == CONNECTIONS_MAX {
            continue;
        }
        let other = if out { &e.target } else { &e.source };
        let name = name_of(other).unwrap_or_else(|| other.clone());
        rows.push(link_row(
            cx,
            format!("graph-link-{}", e.id),
            cx.text(if out {
                "graph.link.to"
            } else {
                "graph.link.from"
            }),
            name,
            if e.relation.trim().is_empty() {
                cx.text("graph.link.linked").to_string()
            } else {
                super::scene::relation_label(&e.relation)
            },
            other.clone(),
        ));
    }
    let inset = |el: El<App>| el.pad_xy(tk.inset, space::SM);
    if rows.is_empty() {
        rows.push(inset(
            role::label(t, cx.text("graph.link.none")).color(t.colors.text_muted),
        ));
    } else if total > rows.len() {
        rows.push(inset(
            role::caption(
                t,
                cx.format("graph.link.more", &[("count", &(total - rows.len()))]),
            )
            .color(t.colors.text_muted),
        ));
    }
    let count = (total > 0).then(|| {
        cx.plural(
            "graph.count.connections",
            total as f64,
            &[("count", &total)],
        )
    });
    section(
        cx,
        key,
        cx.text("graph.link.title"),
        count.as_deref(),
        col().w_full().pad_xy(0.0, space::XS).children(rows),
    )
}

/// The node list: a row for each node on the canvas, pressing one chooses it and brings it to
/// the middle of the canvas.
fn list(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let Some(scene) = app.graph.scene() else {
        return ui::part("graph-detail")
            .title(cx.text("graph.list.title"))
            .build(t);
    };
    let groups: &'static [super::model::Group] = if app.graph.tab == GraphTab::AssetGraph {
        &ASSET_GROUPS
    } else {
        &EXPLORATION_GROUPS
    };
    let shown = scene.layout.nodes.len().min(NODE_LIST_MAX);
    let ink = grid::Ink::under_strip(t, ui::Surface::Island);
    let cols = [
        grid::Col::text(cx.text("ui.kind"), 124.0),
        grid::Col::fill(cx.text("ui.name"), 160.0),
    ];
    let table = grid::Table::new(&ink, &cols);
    let mut h = std::hash::DefaultHasher::new();
    (scene.id, cx.is_dark(), cx.language()).hash(&mut h);
    let theme = t.clone();
    let rows = {
        let scene = std::rc::Rc::clone(&scene);
        let kind_head = cx.text("ui.kind").to_string();
        let name_head = cx.text("ui.name").to_string();
        let group_names: Vec<String> = groups.iter().map(|g| cx.text(g.key).to_string()).collect();
        memo("graph-node-rows", h.finish(), move || {
            let ink = grid::Ink::of(&theme);
            let cols = [
                grid::Col::text(&kind_head, 124.0),
                grid::Col::fill(&name_head, 160.0),
            ];
            let table = grid::Table::new(&ink, &cols);
            col().w_full().children(
                scene
                    .layout
                    .nodes
                    .iter()
                    .take(NODE_LIST_MAX)
                    .enumerate()
                    .map(|(i, n)| {
                        let at = n.group.min(groups.len() - 1);
                        let group = groups[at];
                        let id = n.id.clone();
                        let kind = row()
                            .w(0.0)
                            .grow(1.0)
                            .gap(space::SM)
                            .align(Align::Center)
                            .child(marker(&theme, &group))
                            .child(grid::words(&ink, group_names[at].clone(), ink.muted));
                        table
                            .row(
                                false,
                                [
                                    Some(kind),
                                    Some(grid::mono(&ink, n.label.clone(), ink.body)),
                                ],
                            )
                            .key(format!("graph-node-list-{i}"))
                            .cursor(Cursor::Pointer)
                            .on_press(move |app: &mut App| {
                                actions::choose_node(app, id.clone());
                            })
                    }),
            )
        })
    };
    let total = scene.layout.nodes.len();
    let note = (total > shown)
        .then(|| cx.format("graph.list.cut", &[("shown", &shown), ("total", &total)]));
    let count = drawn_count(cx.strings(), total, total, "graph.count.nodes");
    let bar = ui::part::title_strip(
        t,
        "graph-detail-strip",
        Some(cx.text("graph.list.title")),
        Some(&count),
        None,
        [close_button(cx)],
    );
    ui::part("graph-detail")
        .bar(bar)
        .body([table.list(
            cx,
            "graph-node-list",
            "graph-node-list-scroll",
            vec![rows],
            note,
        )])
        .build(t)
}
