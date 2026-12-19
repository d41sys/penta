//! The docks: a place on the left, right and bottom edge of the window that holds one pane
//! each, beside the tabs and whichever tab is shown.

/// An edge of the window a pane docks on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Edge {
    Left,
    Right,
    Bottom,
}

impl Edge {
    pub const ALL: [Edge; 3] = [Edge::Left, Edge::Right, Edge::Bottom];

    pub fn id(self) -> &'static str {
        match self {
            Edge::Left => "left",
            Edge::Right => "right",
            Edge::Bottom => "bottom",
        }
    }

    pub fn from_id(id: &str) -> Option<Edge> {
        Edge::ALL.into_iter().find(|e| e.id() == id)
    }

    /// Whether the dock takes its room from the width (the side docks) or the height.
    pub fn is_side(self) -> bool {
        !matches!(self, Edge::Bottom)
    }

    /// The size a dock on this edge opens at, in px.
    pub fn default_size(self) -> f32 {
        if self.is_side() { 360.0 } else { 260.0 }
    }
}

/// The smallest a dock gets, in px, and the most of the window's room the docks along one
/// direction take together: the tabs always keep the rest.
pub const DOCK_MIN: f32 = 180.0;
pub const DOCK_SHARE: f32 = 0.6;

/// A docked pane and the size the person gave its dock: a width on a side, a height at the
/// bottom.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Dock<P> {
    pub pane: P,
    pub size: f32,
}

/// What each edge holds.
#[derive(Clone, Debug, PartialEq)]
pub struct Docks<P> {
    left: Option<Dock<P>>,
    right: Option<Dock<P>>,
    bottom: Option<Dock<P>>,
}

impl<P> Default for Docks<P> {
    fn default() -> Self {
        Docks {
            left: None,
            right: None,
            bottom: None,
        }
    }
}

impl<P: Copy + PartialEq> Docks<P> {
    fn slot(&mut self, edge: Edge) -> &mut Option<Dock<P>> {
        match edge {
            Edge::Left => &mut self.left,
            Edge::Right => &mut self.right,
            Edge::Bottom => &mut self.bottom,
        }
    }

    pub fn get(&self, edge: Edge) -> Option<&Dock<P>> {
        match edge {
            Edge::Left => self.left.as_ref(),
            Edge::Right => self.right.as_ref(),
            Edge::Bottom => self.bottom.as_ref(),
        }
    }

    pub fn is_empty(&self) -> bool {
        Edge::ALL.into_iter().all(|e| self.get(e).is_none())
    }

    /// The docked panes, left, right, then bottom.
    pub fn panes(&self) -> Vec<P> {
        Edge::ALL
            .into_iter()
            .filter_map(|e| self.get(e).map(|d| d.pane))
            .collect()
    }

    pub fn edge_of(&self, pane: P) -> Option<Edge> {
        Edge::ALL
            .into_iter()
            .find(|e| self.get(*e).is_some_and(|d| d.pane == pane))
    }

    /// Docks `pane` on `edge`, at the size the edge's dock had (its default the first time).
    /// A pane docked on another edge leaves it. Returns the pane that was on `edge`, which
    /// is docked nowhere now.
    pub fn put(&mut self, edge: Edge, pane: P) -> Option<P> {
        if self.edge_of(pane) == Some(edge) {
            return None;
        }
        self.remove(pane);
        let old = self.slot(edge).take();
        let size = old.map_or(edge.default_size(), |d| d.size);
        *self.slot(edge) = Some(Dock { pane, size });
        old.map(|d| d.pane)
    }

    /// Puts `pane` where `at` is docked, at its size; `false` when `at` is not docked.
    pub fn replace(&mut self, at: P, pane: P) -> bool {
        let Some(edge) = self.edge_of(at) else {
            return false;
        };
        if at == pane {
            return true;
        }
        self.remove(pane);
        if let Some(dock) = self.slot(edge) {
            dock.pane = pane;
        }
        true
    }

    /// Empties `edge`; the pane that was on it.
    pub fn take(&mut self, edge: Edge) -> Option<P> {
        self.slot(edge).take().map(|d| d.pane)
    }

    /// Takes `pane` off whichever edge holds it.
    pub fn remove(&mut self, pane: P) -> bool {
        match self.edge_of(pane) {
            Some(edge) => {
                *self.slot(edge) = None;
                true
            }
            None => false,
        }
    }

    /// Sets the size of `edge`'s dock, as the person dragged it or as it was saved; a size
    /// that is not a number is left out.
    pub fn resize(&mut self, edge: Edge, size: f32) {
        if let Some(dock) = self.slot(edge)
            && size.is_finite()
        {
            dock.size = size.max(DOCK_MIN);
        }
    }

    /// The room each dock takes this frame of a window whose stage is `room` (width,
    /// height): the size it was given, less when the window is small, so the tabs keep at
    /// least `1 - DOCK_SHARE` of each direction. Left, right, bottom; 0 for an empty edge.
    pub fn sizes(&self, room: (f32, f32)) -> (f32, f32, f32) {
        let want = |edge| self.get(edge).map_or(0.0, |d| d.size.max(0.0));
        let (left, right) = (want(Edge::Left), want(Edge::Right));
        let most = (room.0 * DOCK_SHARE).max(0.0);
        let scale = if left + right > most && left + right > 0.0 {
            most / (left + right)
        } else {
            1.0
        };
        let bottom = want(Edge::Bottom).min((room.1 * DOCK_SHARE).max(0.0));
        (left * scale, right * scale, bottom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_edge_holds_one_pane_and_a_pane_is_on_one_edge() {
        let mut d: Docks<u8> = Docks::default();
        assert!(d.is_empty());
        assert_eq!(d.put(Edge::Left, 1), None);
        assert_eq!(d.put(Edge::Left, 1), None, "already there");
        assert_eq!(d.edge_of(1), Some(Edge::Left));
        // Another pane on the same edge sends the first back.
        assert_eq!(d.put(Edge::Left, 2), Some(1));
        assert_eq!(d.edge_of(1), None);
        // Docked on another edge, it leaves the first.
        assert_eq!(d.put(Edge::Bottom, 2), None);
        assert_eq!(d.panes(), vec![2]);
        assert_eq!(d.put(Edge::Right, 3), None);
        assert_eq!(d.panes(), vec![3, 2]);
        assert_eq!(d.take(Edge::Right), Some(3));
        assert!(d.remove(2));
        assert!(!d.remove(2));
        assert!(d.is_empty());
    }

    #[test]
    fn a_dock_keeps_the_size_it_was_given_for_the_next_pane() {
        let mut d: Docks<u8> = Docks::default();
        d.put(Edge::Right, 1);
        assert_eq!(d.get(Edge::Right).map(|x| x.size), Some(360.0));
        d.resize(Edge::Right, 500.0);
        d.put(Edge::Right, 2);
        assert_eq!(
            d.get(Edge::Right),
            Some(&Dock {
                pane: 2,
                size: 500.0
            })
        );
        assert!(d.replace(2, 3));
        assert_eq!(
            d.get(Edge::Right),
            Some(&Dock {
                pane: 3,
                size: 500.0
            })
        );
        assert!(!d.replace(9, 4));
        assert!(d.replace(3, 3));
        assert_eq!(
            d.edge_of(3),
            Some(Edge::Right),
            "itself in its own place stays"
        );
        // Never under the smallest, and not a number is not a size.
        d.resize(Edge::Right, 5.0);
        assert_eq!(d.get(Edge::Right).map(|x| x.size), Some(DOCK_MIN));
        d.resize(Edge::Right, f32::NAN);
        assert_eq!(d.get(Edge::Right).map(|x| x.size), Some(DOCK_MIN));
        d.resize(Edge::Left, 400.0);
        assert_eq!(d.get(Edge::Left), None, "an empty edge has no size");
    }

    #[test]
    fn the_docks_leave_the_tabs_their_share_of_a_small_window() {
        let mut d: Docks<u8> = Docks::default();
        assert_eq!(d.sizes((1000.0, 800.0)), (0.0, 0.0, 0.0));
        d.put(Edge::Left, 1);
        d.put(Edge::Right, 2);
        d.put(Edge::Bottom, 3);
        assert_eq!(d.sizes((2000.0, 1000.0)), (360.0, 360.0, 260.0));
        // 720 px of side docks in a 600 px room: scaled to 60% of it, evenly.
        let (l, r, b) = d.sizes((600.0, 300.0));
        assert!(
            (l - 180.0).abs() < 0.01 && (r - 180.0).abs() < 0.01,
            "{l} {r}"
        );
        assert!((b - 180.0).abs() < 0.01, "{b}");
        assert_eq!(d.sizes((0.0, 0.0)), (0.0, 0.0, 0.0));
    }

    #[test]
    fn an_edge_reads_back_from_its_id() {
        for e in Edge::ALL {
            assert_eq!(Edge::from_id(e.id()), Some(e));
        }
        assert_eq!(Edge::from_id("top"), None);
    }
}
