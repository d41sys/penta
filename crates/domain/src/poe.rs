//! Proof-of-exploit level of a finding, as the ledger stores it (`poe_level` columns).
//!
//! L1 claim, L2 cited evidence checked, L3 PoC replayed with a failing control, L4 the PoC
//! fails after a verified fix, L5 formal proof (reserved, no code path produces it).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// How far a finding has been proven. Ordered: a higher level implies every lower one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PoeLevel {
    L1,
    L2,
    L3,
    L4,
    L5,
}

impl PoeLevel {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::L1 => "L1",
            Self::L2 => "L2",
            Self::L3 => "L3",
            Self::L4 => "L4",
            Self::L5 => "L5",
        }
    }

    /// Rank for comparing stored strings; unknown text ranks 0.
    #[must_use]
    pub fn rank_of(stored: &str) -> u8 {
        stored.parse::<Self>().map_or(0, |l| l as u8 + 1)
    }
}

impl fmt::Display for PoeLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Text that names no proof level.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("'{0}' is not a proof level (L1 to L5)")]
pub struct PoeLevelParseError(pub String);

impl FromStr for PoeLevel {
    type Err = PoeLevelParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_uppercase().as_str() {
            "L1" => Ok(Self::L1),
            "L2" => Ok(Self::L2),
            "L3" => Ok(Self::L3),
            "L4" => Ok(Self::L4),
            "L5" => Ok(Self::L5),
            _ => Err(PoeLevelParseError(s.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_level_round_trips_and_orders() {
        let all = [
            PoeLevel::L1,
            PoeLevel::L2,
            PoeLevel::L3,
            PoeLevel::L4,
            PoeLevel::L5,
        ];
        for l in all {
            assert_eq!(l.as_str().parse::<PoeLevel>(), Ok(l));
        }
        assert!(all.windows(2).all(|w| w[0] < w[1]));
        assert!(PoeLevel::rank_of("l4") > PoeLevel::rank_of("L3"));
        assert_eq!(PoeLevel::rank_of("nonsense"), 0);
        assert!("L9".parse::<PoeLevel>().is_err());
    }
}
