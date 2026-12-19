//! A block: one instance of a kind of pane. The layout holds blocks, so a kind that allows it
//! can be open in several places at once (two terminals side by side), each with a number of
//! its own.

use std::borrow::Cow;
use std::fmt;
use std::ops::Deref;

/// What the layout needs to know of a kind of pane.
pub trait Kind: Copy + PartialEq {
    /// The kind's id, as layouts are saved and elements keyed.
    fn id(&self) -> &'static str;

    /// Whether more than one of the kind may be open at once.
    fn many(&self) -> bool;
}

/// One open instance of a kind. The first of a kind is instance 0 and is what the kind alone
/// stands for; it reads as its kind (`block.title()`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BlockId<K> {
    pub kind: K,
    pub instance: u32,
}

impl<K> BlockId<K> {
    /// The first of its kind.
    pub const fn first(kind: K) -> Self {
        BlockId { kind, instance: 0 }
    }
}

impl<K> From<K> for BlockId<K> {
    fn from(kind: K) -> Self {
        BlockId::first(kind)
    }
}

impl<K> Deref for BlockId<K> {
    type Target = K;

    fn deref(&self) -> &K {
        &self.kind
    }
}

impl<K: Kind> BlockId<K> {
    /// The block's id: the kind's for the first (`terminal`), numbered from 2 after it
    /// (`terminal-2`), so what was saved before kinds had instances still reads.
    pub fn id(&self) -> Cow<'static, str> {
        match self.instance {
            0 => Cow::Borrowed(self.kind.id()),
            n => Cow::Owned(format!("{}-{}", self.kind.id(), n + 1)),
        }
    }

    /// The block with this id among `kinds`. A number on a kind that allows one instance
    /// reads as nothing, and so does `-1` (the first has no number).
    pub fn parse(id: &str, kinds: &[K]) -> Option<Self> {
        if let Some(kind) = kinds.iter().find(|k| k.id() == id) {
            return Some(BlockId::first(*kind));
        }
        let (kind, number) = id.rsplit_once('-')?;
        let kind = kinds.iter().find(|k| k.id() == kind && k.many())?;
        let number: u32 = number.parse().ok().filter(|n| *n >= 2)?;
        Some(BlockId {
            kind: *kind,
            instance: number - 1,
        })
    }

    /// A block of `kind` that is not among `open`: the lowest free number, so closing the
    /// second of three and opening another gives the second again. `None` for a kind that
    /// allows one instance and has it open.
    pub fn free(kind: K, open: impl IntoIterator<Item = Self>) -> Option<Self> {
        let mut taken: Vec<u32> = open
            .into_iter()
            .filter(|b| b.kind == kind)
            .map(|b| b.instance)
            .collect();
        taken.sort_unstable();
        taken.dedup();
        let instance = (0..)
            .zip(taken.iter().chain(std::iter::once(&u32::MAX)))
            .find(|(n, t)| n != *t)
            .map(|(n, _)| n)?;
        (instance == 0 || kind.many()).then_some(BlockId { kind, instance })
    }
}

impl<K: Kind> fmt::Display for BlockId<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.id())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum K {
        Term,
        Log,
        /// Its id ends in a number, as a kind's may.
        Http2,
    }

    impl Kind for K {
        fn id(&self) -> &'static str {
            match self {
                K::Term => "term",
                K::Log => "log",
                K::Http2 => "http-2",
            }
        }

        fn many(&self) -> bool {
            matches!(self, K::Term)
        }
    }

    const ALL: [K; 3] = [K::Term, K::Log, K::Http2];

    fn block(kind: K, instance: u32) -> BlockId<K> {
        BlockId { kind, instance }
    }

    #[test]
    fn the_first_of_a_kind_keeps_the_kinds_id_and_the_rest_are_numbered() {
        assert_eq!(block(K::Term, 0).id(), "term");
        assert_eq!(block(K::Term, 1).id(), "term-2");
        assert_eq!(block(K::Term, 1).to_string(), "term-2");
        for b in [
            block(K::Term, 0),
            block(K::Term, 1),
            block(K::Term, 41),
            block(K::Log, 0),
        ] {
            assert_eq!(BlockId::parse(&b.id(), &ALL), Some(b));
        }
    }

    #[test]
    fn an_id_that_names_no_block_reads_as_nothing() {
        // A kind whose own id ends in a number is that kind, not a numbered one.
        assert_eq!(BlockId::parse("http-2", &ALL), Some(block(K::Http2, 0)));
        for id in [
            "", "nope", "term-", "term-1", "term-0", "term-x", "log-2", "term-2-2",
        ] {
            assert_eq!(BlockId::parse(id, &ALL), None, "{id}");
        }
    }

    #[test]
    fn a_new_block_takes_the_lowest_free_number_and_a_single_kind_has_one() {
        assert_eq!(BlockId::free(K::Term, []), Some(block(K::Term, 0)));
        let open = [block(K::Term, 0), block(K::Term, 2), block(K::Log, 0)];
        assert_eq!(BlockId::free(K::Term, open), Some(block(K::Term, 1)));
        let open = [block(K::Term, 1), block(K::Term, 0), block(K::Term, 1)];
        assert_eq!(BlockId::free(K::Term, open), Some(block(K::Term, 2)));
        assert_eq!(
            BlockId::free(K::Log, [block(K::Term, 0)]),
            Some(block(K::Log, 0))
        );
        assert_eq!(BlockId::free(K::Log, [block(K::Log, 0)]), None);
    }

    #[test]
    fn a_block_reads_as_its_kind() {
        let b: BlockId<K> = K::Term.into();
        assert_eq!(b, block(K::Term, 0));
        assert!(b.many());
    }
}
