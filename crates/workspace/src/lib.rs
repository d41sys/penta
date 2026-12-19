//! A tab's layout as a tree of splits, for any pane id `P`: where a pane sits, how it is
//! split, moved, docked and closed, and how the room is shared between the sides. Beside
//! the tree: what a pane id is when a kind of pane can be open more than once ([`BlockId`]),
//! the docks on the window's edges ([`Docks`]) and the corner a floating pane sits in.
//!
//! The shell that draws these, and the tabs that hold a tree each, still live with the
//! desktop app.

mod block;
mod dock;

pub use block::{BlockId, Kind};
pub use dock::{DOCK_MIN, DOCK_SHARE, Dock, Docks, Edge};

/// Which way a split lays out its two sides: React's `horizontal` (side by side, "split
/// right") and `vertical` (one above the other, "split down").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Axis {
    Right,
    Down,
}

impl Axis {
    pub fn label(self) -> &'static str {
        match self {
            Axis::Right => "right",
            Axis::Down => "down",
        }
    }
}

/// The smallest and largest share a split gives its first side (React's `updateRatio`).
pub const RATIO_RANGE: (f32, f32) = (0.2, 0.8);

/// Where a pane dropped on an island lands: beside it on one of its edges, or in its place
/// (the two swap).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Zone {
    Left,
    Right,
    Top,
    Bottom,
    Centre,
}

impl Zone {
    pub const ALL: [Zone; 5] = [
        Zone::Left,
        Zone::Right,
        Zone::Top,
        Zone::Bottom,
        Zone::Centre,
    ];

    /// The last part of its drop target's key.
    pub fn id(self) -> &'static str {
        match self {
            Zone::Left => "left",
            Zone::Right => "right",
            Zone::Top => "top",
            Zone::Bottom => "bottom",
            Zone::Centre => "centre",
        }
    }

    /// The split an edge makes, and whether the moved pane is its first side.
    pub fn split(self) -> Option<(Axis, bool)> {
        match self {
            Zone::Left => Some((Axis::Right, true)),
            Zone::Right => Some((Axis::Right, false)),
            Zone::Top => Some((Axis::Down, true)),
            Zone::Bottom => Some((Axis::Down, false)),
            Zone::Centre => None,
        }
    }
}

/// A way the keyboard moves the focused pane.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dir {
    Left,
    Right,
    Up,
    Down,
}

impl Dir {
    pub const ALL: [Dir; 4] = [Dir::Left, Dir::Right, Dir::Up, Dir::Down];

    pub fn label(self) -> &'static str {
        match self {
            Dir::Left => "left",
            Dir::Right => "right",
            Dir::Up => "up",
            Dir::Down => "down",
        }
    }

    /// The edge of the whole tab a pane with no neighbour this way goes to.
    pub fn zone(self) -> Zone {
        match self {
            Dir::Left => Zone::Left,
            Dir::Right => Zone::Right,
            Dir::Up => Zone::Top,
            Dir::Down => Zone::Bottom,
        }
    }
}

/// A pane's share of its tab: x, y, width, height out of 1.
pub type Share = [f32; 4];

#[derive(Clone, Debug, PartialEq)]
pub enum Node<P> {
    Leaf(P),
    Split(Box<SplitNode<P>>),
}

#[derive(Clone, Debug, PartialEq)]
pub struct SplitNode<P> {
    pub id: u32,
    pub axis: Axis,
    /// The first side's share of the room, in [`RATIO_RANGE`].
    pub ratio: f32,
    pub first: Node<P>,
    pub second: Node<P>,
}

impl<P: Copy + PartialEq> Node<P> {
    /// The panes from left to right, top to bottom.
    pub fn panes(&self, out: &mut Vec<P>) {
        match self {
            Node::Leaf(p) => out.push(*p),
            Node::Split(s) => {
                s.first.panes(out);
                s.second.panes(out);
            }
        }
    }

    pub fn first_pane(&self) -> P {
        match self {
            Node::Leaf(p) => *p,
            Node::Split(s) => s.first.first_pane(),
        }
    }

    pub fn contains(&self, pane: P) -> bool {
        match self {
            Node::Leaf(p) => *p == pane,
            Node::Split(s) => s.first.contains(pane) || s.second.contains(pane),
        }
    }

    /// Every leaf `a` becomes `b` and every `b` becomes `a`.
    pub fn swap(&mut self, a: P, b: P) {
        match self {
            Node::Leaf(p) if *p == a => *p = b,
            Node::Leaf(p) if *p == b => *p = a,
            Node::Leaf(_) => {}
            Node::Split(s) => {
                s.first.swap(a, b);
                s.second.swap(a, b);
            }
        }
    }

    /// `side` and `new` split in two along `axis`, `new` first when `new_first`.
    pub fn paired(side: Node<P>, new: P, axis: Axis, new_first: bool, id: u32) -> Node<P> {
        let new = Node::Leaf(new);
        let (first, second) = if new_first { (new, side) } else { (side, new) };
        Node::Split(Box::new(SplitNode {
            id,
            axis,
            ratio: 0.5,
            first,
            second,
        }))
    }

    /// The leaf `at` split with `new` along `axis`; `false` when `at` is not here.
    pub fn dock(&mut self, at: P, new: P, axis: Axis, new_first: bool, id: u32) -> bool {
        match self {
            Node::Leaf(p) if *p == at => {
                *self = Node::paired(Node::Leaf(at), new, axis, new_first, id);
                true
            }
            Node::Leaf(_) => false,
            Node::Split(s) => {
                s.first.dock(at, new, axis, new_first, id)
                    || s.second.dock(at, new, axis, new_first, id)
            }
        }
    }

    /// The tree with `pane` dropped on `target`'s `zone` (`id` names a split it makes), or
    /// `None` when that moves nothing: the pane is the target, either is not here, or it
    /// would land where it is.
    pub fn moved(&self, pane: P, target: P, zone: Zone, id: u32) -> Option<Node<P>> {
        if pane == target || !self.contains(pane) || !self.contains(target) {
            return None;
        }
        let next = match zone.split() {
            None => {
                let mut next = self.clone();
                next.swap(pane, target);
                next
            }
            Some((axis, new_first)) => {
                let mut rest = self.clone().without(pane)?;
                rest.dock(target, pane, axis, new_first, id);
                rest
            }
        };
        (!next.same_shape(self)).then_some(next)
    }

    /// The tree with `pane` on the `zone` edge of the whole of it, or `None` when it is
    /// already there or alone.
    pub fn moved_to_edge(&self, pane: P, zone: Zone, id: u32) -> Option<Node<P>> {
        let (axis, new_first) = zone.split()?;
        let rest = self.clone().without(pane)?;
        let next = Node::paired(rest, pane, axis, new_first, id);
        (!next.same_shape(self)).then_some(next)
    }

    /// The same panes in the same splits, whatever the ids and ratios.
    pub fn same_shape(&self, other: &Node<P>) -> bool {
        match (self, other) {
            (Node::Leaf(a), Node::Leaf(b)) => a == b,
            (Node::Split(a), Node::Split(b)) => {
                a.axis == b.axis && a.first.same_shape(&b.first) && a.second.same_shape(&b.second)
            }
            _ => false,
        }
    }

    /// Each pane's share of the tab, gutters left out.
    pub fn shares(&self, at: Share, out: &mut Vec<(P, Share)>) {
        match self {
            Node::Leaf(p) => out.push((*p, at)),
            Node::Split(s) => {
                let [x, y, w, h] = at;
                let (a, b) = match s.axis {
                    Axis::Right => (
                        [x, y, w * s.ratio, h],
                        [x + w * s.ratio, y, w * (1.0 - s.ratio), h],
                    ),
                    Axis::Down => (
                        [x, y, w, h * s.ratio],
                        [x, y + h * s.ratio, w, h * (1.0 - s.ratio)],
                    ),
                };
                s.first.shares(a, out);
                s.second.shares(b, out);
            }
        }
    }

    /// The pane beside `pane` on its `dir` side that shares the most of that edge with it.
    pub fn neighbour(&self, pane: P, dir: Dir) -> Option<P> {
        const EPS: f32 = 1e-4;
        let mut shares = Vec::new();
        self.shares([0.0, 0.0, 1.0, 1.0], &mut shares);
        let [x, y, w, h] = shares.iter().find(|(p, _)| *p == pane)?.1;
        let overlap = |a0: f32, a1: f32, b0: f32, b1: f32| (a1.min(b1) - a0.max(b0)).max(0.0);
        shares
            .iter()
            .filter(|(p, _)| *p != pane)
            .filter_map(|&(p, [px, py, pw, ph])| {
                let touches = match dir {
                    Dir::Left => (px + pw - x).abs() < EPS,
                    Dir::Right => (px - (x + w)).abs() < EPS,
                    Dir::Up => (py + ph - y).abs() < EPS,
                    Dir::Down => (py - (y + h)).abs() < EPS,
                };
                let shared = match dir {
                    Dir::Left | Dir::Right => overlap(y, y + h, py, py + ph),
                    Dir::Up | Dir::Down => overlap(x, x + w, px, px + pw),
                };
                (touches && shared > EPS).then_some((p, shared))
            })
            .max_by(|a, b| a.1.total_cmp(&b.1))
            .map(|(p, _)| p)
    }

    /// Put `new` beside `at`, after it (React's `splitLeaf`): `false` when `at` is not here.
    pub fn split(&mut self, at: P, axis: Axis, new: P, id: u32) -> bool {
        match self {
            Node::Leaf(p) if *p == at => {
                *self = Node::Split(Box::new(SplitNode {
                    id,
                    axis,
                    ratio: 0.5,
                    first: Node::Leaf(at),
                    second: Node::Leaf(new),
                }));
                true
            }
            Node::Leaf(_) => false,
            Node::Split(s) => s.first.split(at, axis, new, id) || s.second.split(at, axis, new, id),
        }
    }

    /// The tree without `pane`; a split left with one side becomes that side (`closeLeaf`).
    pub fn without(self, pane: P) -> Option<Node<P>> {
        match self {
            Node::Leaf(p) => (p != pane).then_some(Node::Leaf(p)),
            Node::Split(s) => {
                let SplitNode {
                    id,
                    axis,
                    ratio,
                    first,
                    second,
                } = *s;
                match (first.without(pane), second.without(pane)) {
                    (Some(first), Some(second)) => Some(Node::Split(Box::new(SplitNode {
                        id,
                        axis,
                        ratio,
                        first,
                        second,
                    }))),
                    (Some(side), None) | (None, Some(side)) => Some(side),
                    (None, None) => None,
                }
            }
        }
    }

    pub fn contains_split(&self, id: u32) -> bool {
        match self {
            Node::Leaf(_) => false,
            Node::Split(s) => {
                s.id == id || s.first.contains_split(id) || s.second.contains_split(id)
            }
        }
    }

    pub fn ratio_mut(&mut self, id: u32) -> Option<&mut f32> {
        match self {
            Node::Leaf(_) => None,
            Node::Split(s) => {
                if s.id == id {
                    return Some(&mut s.ratio);
                }
                if s.first.contains_split(id) {
                    s.first.ratio_mut(id)
                } else {
                    s.second.ratio_mut(id)
                }
            }
        }
    }
}

pub fn set_parent_split_ratio<P: Copy + PartialEq>(
    node: &mut Node<P>,
    target: P,
    ratio: f32,
) -> bool {
    let Node::Split(split) = node else {
        return false;
    };
    if matches!(&split.first, Node::Leaf(p) if *p == target) {
        split.ratio = ratio;
        return true;
    }
    if matches!(&split.second, Node::Leaf(p) if *p == target) {
        split.ratio = 1.0 - ratio;
        return true;
    }
    set_parent_split_ratio(&mut split.first, target, ratio)
        || set_parent_split_ratio(&mut split.second, target, ratio)
}

/// The leaf `at` of `node` split with the tree `with` along `axis`, `with` first when `first`;
/// `false` when `at` is not in `node`.
pub fn graft<P: Copy + PartialEq>(
    node: &mut Node<P>,
    at: P,
    with: Node<P>,
    axis: Axis,
    first: bool,
    id: u32,
) -> bool {
    match node {
        Node::Leaf(p) if *p == at => {
            let side = Node::Leaf(at);
            let (a, b) = if first { (with, side) } else { (side, with) };
            *node = Node::Split(Box::new(SplitNode {
                id,
                axis,
                ratio: 0.5,
                first: a,
                second: b,
            }));
            true
        }
        Node::Leaf(_) => false,
        Node::Split(s) => {
            if s.first.contains(at) {
                graft(&mut s.first, at, with, axis, first, id)
            } else {
                graft(&mut s.second, at, with, axis, first, id)
            }
        }
    }
}

/// Recursively equalize split ratios in a pane tree to `0.5`, returning whether any ratio changed.
pub fn equalize_node_ratios<P: Copy + PartialEq>(node: &mut Node<P>) -> bool {
    match node {
        Node::Leaf(_) => false,
        Node::Split(s) => {
            let mut changed = (s.ratio - 0.5).abs() > 0.001;
            s.ratio = 0.5;
            changed |= equalize_node_ratios(&mut s.first);
            changed |= equalize_node_ratios(&mut s.second);
            changed
        }
    }
}

/// The corner of the stage a floating pane sits in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Corner {
    #[default]
    BottomRight,
    BottomLeft,
    TopLeft,
    TopRight,
}

impl Corner {
    /// The next corner, clockwise.
    pub fn next(self) -> Corner {
        match self {
            Corner::BottomRight => Corner::BottomLeft,
            Corner::BottomLeft => Corner::TopLeft,
            Corner::TopLeft => Corner::TopRight,
            Corner::TopRight => Corner::BottomRight,
        }
    }

    /// Whether it is on the left edge, and whether on the top one.
    pub fn sides(self) -> (bool, bool) {
        match self {
            Corner::BottomRight => (false, false),
            Corner::BottomLeft => (true, false),
            Corner::TopLeft => (true, true),
            Corner::TopRight => (false, true),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn split(id: u32, axis: Axis, ratio: f32, first: Node<u8>, second: Node<u8>) -> Node<u8> {
        Node::Split(Box::new(SplitNode {
            id,
            axis,
            ratio,
            first,
            second,
        }))
    }

    #[test]
    fn equalize_splits_resets_nested_ratios() {
        let mut tree = split(
            1,
            Axis::Right,
            0.72,
            Node::Leaf(1),
            split(2, Axis::Down, 0.3, Node::Leaf(2), Node::Leaf(3)),
        );
        assert!(equalize_node_ratios(&mut tree));
        assert!(!equalize_node_ratios(&mut tree));
    }

    #[test]
    fn the_corners_go_round_and_come_back() {
        let mut c = Corner::default();
        let mut seen = vec![c];
        for _ in 0..3 {
            c = c.next();
            assert!(!seen.contains(&c));
            seen.push(c);
        }
        assert_eq!(c.next(), Corner::default());
    }

    #[test]
    fn a_graft_that_misses_changes_nothing() {
        let mut tree = Node::Leaf(1u8);
        assert!(!graft(&mut tree, 4, Node::Leaf(2), Axis::Right, true, 99));
        assert_eq!(tree, Node::Leaf(1));
    }

    #[test]
    fn a_graft_splits_the_leaf_it_names_and_keeps_every_pane() {
        let mut tree = split(1, Axis::Right, 0.5, Node::Leaf(1), Node::Leaf(2));
        assert!(graft(&mut tree, 2, Node::Leaf(3), Axis::Down, true, 7));
        let mut panes = Vec::new();
        tree.panes(&mut panes);
        assert_eq!(panes, vec![1, 3, 2], "the grafted tree comes first");
        assert!(tree.contains_split(7));
    }
}
