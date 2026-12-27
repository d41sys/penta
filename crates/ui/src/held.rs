//! A result kept across view runs: [`Held`] is shared and numbered, and [`memo_block`] builds an
//! element from it once for each number (and each other thing the element shows), so a view
//! that runs for a key typed elsewhere in the pane does not build its tables again.

use std::hash::{Hash, Hasher};
use std::ops::Deref;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};

use weft::{Cx, El, Theme, memo};

static NEXT: AtomicU64 = AtomicU64::new(1);

/// A value with a number no other `Held` has had: what it shows is what it was when it got it.
pub struct Held<T> {
    rev: u64,
    data: T,
}

impl<T> Held<T> {
    pub fn new(data: T) -> Rc<Held<T>> {
        Rc::new(Held {
            rev: NEXT.fetch_add(1, Ordering::Relaxed),
            data,
        })
    }
}

impl<T> Deref for Held<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.data
    }
}

/// The element `build` makes of `held` and the theme, under `key`: made again only when the
/// number of `held`, one of `shows` (what else it is made from: a chosen row, a width), the
/// colour scheme or the window's language changes.
pub fn memo_block<T: 'static, S: 'static>(
    cx: &Cx,
    key: &str,
    held: &Rc<Held<T>>,
    shows: &[u64],
    build: impl FnOnce(&Theme, &T) -> El<S> + 'static,
) -> El<S> {
    let theme = cx.theme().clone();
    let mut h = std::hash::DefaultHasher::new();
    (held.rev, shows, cx.is_dark(), cx.language()).hash(&mut h);
    let held = Rc::clone(held);
    memo(key.to_string(), h.finish(), move || {
        build(&theme, &held.data)
    })
}
