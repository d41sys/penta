//! When a pane that mirrors the store reads it again. The proxy announces an exchange as it
//! stores it, up to hundreds a second; a pane that read all its rows again for each would keep
//! the store and the UI thread busy for a screen nobody looks at. So a pane reads again only
//! while it is on screen and at most every [`EVERY`]; one that was out of sight when the store
//! changed reads when it comes back.

use std::time::{Duration, Instant};

/// The least time between two reads that events ask for.
const EVERY: Duration = Duration::from_millis(500);

/// What a pane does about an event that outdates what it holds.
#[derive(Debug, PartialEq, Eq)]
pub enum Due {
    /// Read now.
    Now,
    /// Read after the pause: the pane books it with a sleep and calls [`Refresh::started`] when
    /// it reads.
    Later(Duration),
    /// Nothing: a read is booked, or the pane is not on screen.
    Never,
}

#[derive(Debug, Default)]
pub struct Refresh {
    /// The store changed while the pane was off screen.
    stale: bool,
    /// A read is booked for the end of the pause.
    booked: bool,
    last: Option<Instant>,
    /// Reads started, for tests to count.
    #[cfg(test)]
    reads: u64,
}

impl Refresh {
    /// The store changed under what the pane holds. `visible`: the pane is drawn.
    pub fn outdated(&mut self, visible: bool) -> Due {
        if !visible {
            self.stale = true;
            return Due::Never;
        }
        let wait = self
            .last
            .and_then(|at| EVERY.checked_sub(at.elapsed()))
            .filter(|wait| !wait.is_zero());
        match wait {
            None => Due::Now,
            Some(_) if self.booked => Due::Never,
            Some(wait) => {
                self.booked = true;
                Due::Later(wait)
            }
        }
    }

    /// A read starts, for whatever reason.
    pub fn started(&mut self) {
        self.stale = false;
        self.booked = false;
        self.last = Some(Instant::now());
        #[cfg(test)]
        {
            self.reads += 1;
        }
    }

    /// How many reads the pane has started.
    #[cfg(test)]
    pub fn reads(&self) -> u64 {
        self.reads
    }

    /// The pane came on screen: whether what it holds is out of date.
    pub fn opened(&mut self) -> bool {
        std::mem::take(&mut self.stale)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pane_off_screen_reads_once_when_it_comes_back() {
        let mut r = Refresh::default();
        for _ in 0..100 {
            assert_eq!(r.outdated(false), Due::Never);
        }
        assert!(r.opened());
        assert!(!r.opened());
    }

    #[test]
    fn events_on_screen_book_one_read_a_pause() {
        let mut r = Refresh::default();
        assert_eq!(r.outdated(true), Due::Now);
        r.started();
        let Due::Later(wait) = r.outdated(true) else {
            panic!("a read just ran: the next waits");
        };
        assert!(wait <= EVERY);
        for _ in 0..100 {
            assert_eq!(r.outdated(true), Due::Never);
        }
        r.started();
        assert!(matches!(r.outdated(true), Due::Later(_)));
    }
}
