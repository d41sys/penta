//! What a canvas draws of a graph, worked out once for a graph and its filters and kept while
//! the person pans and zooms: the layout, the kinds of node and edge on it, where each edge's
//! box is (so a frame builds only the edges in sight) and the paths of the whole graph that the
//! overview draws, whatever its size, as a handful of elements.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use weft::{Path, Point};

use super::model::{LaidEdge, LaidNode, NODE_H, NODE_W, VisualGraphLayout};

/// The most distinct kinds of edge the canvas tells apart: the rest are drawn as the last.
pub const EDGE_STYLES: usize = 5;

/// One kind of edge on the canvas: how it reads in the legend and which line style it has.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EdgeKind {
    pub label: String,
    /// Index into the canvas's line styles (`< EDGE_STYLES`).
    pub style: usize,
    /// The kind that holds the relations past the styles.
    pub other: bool,
}

/// What [`relation_label`] makes of an edge that names no relation.
pub const LINKED: &str = "Linked";

/// An edge's box in content px: `(left, top, right, bottom)`.
pub type Bounds = (f32, f32, f32, f32);

pub struct Scene {
    /// Another number for each scene made: what a memo of its rows is keyed by.
    pub id: u64,
    pub layout: VisualGraphLayout,
    /// How many nodes the filters let through: more than the layout holds when it stops short.
    pub shown: usize,
    /// The kinds of edge on the canvas, in legend order.
    pub kinds: Vec<EdgeKind>,
    /// Per edge of the layout: its index in `kinds`.
    pub edge_kind: Vec<usize>,
    pub edge_bounds: Vec<Bounds>,
    /// A node's index in the layout, by id.
    pub index: HashMap<String, usize>,
    /// Per kind: every edge of it, for the overview.
    pub overview_edges: Vec<Arc<Path>>,
    /// Per group on the canvas, `(group, a mark for each node of it)`, for the overview.
    pub overview_nodes: Vec<(usize, Arc<Path>)>,
}

/// "depends_on" as a legend says it: "Depends on".
pub fn relation_label(relation: &str) -> String {
    let words = relation.trim().replace(['_', '-'], " ");
    let mut chars = words.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => LINKED.to_string(),
    }
}

/// The edges' kinds: a kind for each relation (in alphabetical order), the ones past
/// [`EDGE_STYLES`] one kind, "Other relations". Per edge, its kind.
fn kinds_of(edges: &[LaidEdge]) -> (Vec<EdgeKind>, Vec<usize>) {
    let relations: BTreeSet<String> = edges.iter().map(|e| relation_label(&e.relation)).collect();
    let mut kinds: Vec<EdgeKind> = Vec::new();
    let mut slot: HashMap<&str, usize> = HashMap::new();
    let many = relations.len() > EDGE_STYLES;
    for (i, label) in relations.iter().enumerate() {
        if many && i >= EDGE_STYLES - 1 {
            if kinds.len() < EDGE_STYLES {
                kinds.push(EdgeKind {
                    label: "Other relations".to_string(),
                    style: EDGE_STYLES - 1,
                    other: true,
                });
            }
            slot.insert(label, kinds.len() - 1);
        } else {
            slot.insert(label, kinds.len());
            kinds.push(EdgeKind {
                label: label.clone(),
                style: i,
                other: false,
            });
        }
    }
    let per_edge = edges
        .iter()
        .map(|e| slot[relation_label(&e.relation).as_str()])
        .collect();
    (kinds, per_edge)
}

/// `p` with the wire of `edge` added: straight along a level run, a curve with horizontal
/// tangents where it changes slot.
pub fn wire(p: &mut Path, edge: &LaidEdge) {
    let Some(&(x0, y0)) = edge.points.first() else {
        return;
    };
    p.move_to(Point::new(x0, y0));
    for pair in edge.points.windows(2) {
        let ((ax, ay), (bx, by)) = (pair[0], pair[1]);
        if (ay - by).abs() < 0.5 {
            p.line_to(Point::new(bx, by));
        } else {
            let dx = (bx - ax) * 0.5;
            p.cubic_to(
                Point::new(ax + dx, ay),
                Point::new(bx - dx, by),
                Point::new(bx, by),
            );
        }
    }
}

/// `p` with a mark for `node` added: its box.
pub fn mark(p: &mut Path, node: &LaidNode) {
    let (l, t, r, b) = (node.x, node.y, node.x + NODE_W, node.y + NODE_H);
    p.move_to(Point::new(l, t));
    p.line_to(Point::new(r, t));
    p.line_to(Point::new(r, b));
    p.line_to(Point::new(l, b));
    p.close();
}

fn bounds_of(edge: &LaidEdge) -> Bounds {
    edge.points.iter().fold(
        (f32::MAX, f32::MAX, f32::MIN, f32::MIN),
        |(l, t, r, b), &(x, y)| (l.min(x), t.min(y), r.max(x), b.max(y)),
    )
}

impl Scene {
    /// The scene of `layout`, of `shown` nodes the filters let through.
    pub fn new(layout: VisualGraphLayout, shown: usize, id: u64) -> Scene {
        let groups: Vec<usize> = layout
            .nodes
            .iter()
            .map(|n| n.group)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let (kinds, edge_kind) = kinds_of(&layout.edges);
        let mut overview_edges = vec![Path::new(); kinds.len()];
        for (e, &k) in layout.edges.iter().zip(&edge_kind) {
            wire(&mut overview_edges[k], e);
        }
        let overview_nodes = groups
            .iter()
            .map(|&g| {
                let mut p = Path::new();
                for n in layout.nodes.iter().filter(|n| n.group == g) {
                    mark(&mut p, n);
                }
                (g, Arc::new(p))
            })
            .collect();
        Scene {
            id,
            shown,
            kinds,
            edge_kind,
            edge_bounds: layout.edges.iter().map(bounds_of).collect(),
            index: layout
                .nodes
                .iter()
                .enumerate()
                .map(|(i, n)| (n.id.clone(), i))
                .collect(),
            overview_edges: overview_edges.into_iter().map(Arc::new).collect(),
            overview_nodes,
            layout,
        }
    }

    pub fn content(&self) -> (f32, f32) {
        (self.layout.width.max(1.0), self.layout.height.max(1.0))
    }

    /// The node whose box holds the content point `p`, the one drawn last when boxes meet.
    pub fn node_at(&self, p: (f32, f32)) -> Option<&LaidNode> {
        self.layout
            .nodes
            .iter()
            .rev()
            .find(|n| p.0 >= n.x && p.0 <= n.x + NODE_W && p.1 >= n.y && p.1 <= n.y + NODE_H)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn edge(relation: &str) -> LaidEdge {
        LaidEdge {
            source: "a".into(),
            target: "b".into(),
            relation: relation.into(),
            points: vec![(0.0, 0.0), (10.0, 5.0)],
        }
    }

    #[test]
    fn a_kind_for_each_relation_present_in_alphabetical_order() {
        let (kinds, per_edge) = kinds_of(&[edge("exposes"), edge("depends_on"), edge("exposes")]);
        let labels: Vec<_> = kinds.iter().map(|k| k.label.as_str()).collect();
        assert_eq!(labels, ["Depends on", "Exposes"]);
        assert_eq!(per_edge, [1, 0, 1]);
        assert_eq!(kinds_of(&[]).0, Vec::<EdgeKind>::new());
    }

    #[test]
    fn more_relations_than_line_styles_share_the_last_as_other() {
        let rels = ["a", "b", "c", "d", "e", "f", "g"];
        let edges: Vec<LaidEdge> = rels.iter().map(|r| edge(r)).collect();
        let (kinds, per_edge) = kinds_of(&edges);
        assert_eq!(kinds.len(), EDGE_STYLES);
        assert_eq!(kinds[EDGE_STYLES - 1].label, "Other relations");
        assert_eq!(
            kinds.iter().map(|k| k.style).collect::<Vec<_>>(),
            [0, 1, 2, 3, 4]
        );
        assert_eq!(&per_edge[..4], [0, 1, 2, 3]);
        assert!(per_edge[4..].iter().all(|&k| k == EDGE_STYLES - 1));
    }
}
