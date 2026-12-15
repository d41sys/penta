//! How far an autonomous run may go before it stops: Settings › Agents › Run limits. Saved in the
//! workspace's `agent_run_limits_json` and read when a run starts, so a change reaches the next
//! run and no running one.

use penta_agent::AutonomousConfig;
use penta_core::WorkspaceStore;
use serde::{Deserialize, Serialize};

const KV: &str = "agent_run_limits_json";

/// The limits of a run, and of a run that works toward a goal (which may go on longer).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct RunLimits {
    /// Model calls in one request.
    pub turns: usize,
    /// Tokens spent in one request.
    pub tokens: u64,
    /// Earlier messages sent back to the model with each call.
    pub history: usize,
    pub goal_turns: usize,
    pub goal_tokens: u64,
}

impl Default for RunLimits {
    /// What the agent ran with before these were settings.
    fn default() -> RunLimits {
        RunLimits {
            turns: 12,
            tokens: 120_000,
            history: 80,
            goal_turns: 40,
            goal_tokens: 600_000,
        }
    }
}

/// The least and most of each limit.
pub(crate) const TURNS_RANGE: (usize, usize) = (1, 200);
pub(crate) const TOKENS_RANGE: (u64, u64) = (10_000, 5_000_000);
pub(crate) const HISTORY_RANGE: (usize, usize) = (8, 400);

impl RunLimits {
    fn clamped(self) -> RunLimits {
        RunLimits {
            turns: self.turns.clamp(TURNS_RANGE.0, TURNS_RANGE.1),
            tokens: self.tokens.clamp(TOKENS_RANGE.0, TOKENS_RANGE.1),
            history: self.history.clamp(HISTORY_RANGE.0, HISTORY_RANGE.1),
            goal_turns: self.goal_turns.clamp(TURNS_RANGE.0, TURNS_RANGE.1),
            goal_tokens: self.goal_tokens.clamp(TOKENS_RANGE.0, TOKENS_RANGE.1),
        }
    }

    /// The saved limits; the defaults when none are saved. A saved value out of range is
    /// brought into it.
    pub fn load(store: &WorkspaceStore) -> Result<RunLimits, String> {
        let Some(raw) = store.get_kv(KV).map_err(|e| e.to_string())? else {
            return Ok(RunLimits::default());
        };
        let saved: RunLimits =
            serde_json::from_str(&raw).map_err(|e| format!("{KV} is unreadable: {e}"))?;
        Ok(saved.clamped())
    }

    pub fn save(self, store: &WorkspaceStore, at_ms: i64) -> Result<(), String> {
        let json = serde_json::to_string(&self.clamped()).map_err(|e| e.to_string())?;
        store.set_kv(KV, &json, at_ms).map_err(|e| e.to_string())
    }

    /// Puts the limits on a run's config: the goal's when the run works toward one.
    pub fn apply(self, config: &mut AutonomousConfig, goal: bool) {
        config.max_history_messages = self.history;
        if goal {
            config.max_turns = self.goal_turns;
            config.max_total_tokens = self.goal_tokens;
        } else {
            config.max_turns = self.turns;
            config.max_total_tokens = self.tokens;
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn saved_limits_reach_a_run_and_a_goal_run_takes_its_own() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        let mut config = AutonomousConfig::new("t");
        RunLimits::load(&store).unwrap().apply(&mut config, false);
        assert_eq!(
            (
                config.max_turns,
                config.max_total_tokens,
                config.max_history_messages
            ),
            (12, 120_000, 80),
            "no setting: what the agent ran with before"
        );
        RunLimits::load(&store).unwrap().apply(&mut config, true);
        assert_eq!((config.max_turns, config.max_total_tokens), (40, 600_000));

        let set = RunLimits {
            turns: 3,
            tokens: 50_000,
            history: 16,
            goal_turns: 9,
            goal_tokens: 90_000,
        };
        set.save(&store, 1).unwrap();
        let mut run = AutonomousConfig::new("t");
        RunLimits::load(&store).unwrap().apply(&mut run, false);
        assert_eq!(
            (
                run.max_turns,
                run.max_total_tokens,
                run.max_history_messages
            ),
            (3, 50_000, 16)
        );
        let mut goal = AutonomousConfig::new("t");
        RunLimits::load(&store).unwrap().apply(&mut goal, true);
        assert_eq!((goal.max_turns, goal.max_total_tokens), (9, 90_000));
    }

    #[test]
    fn a_blob_from_a_hand_edit_is_read_in_range_and_a_partial_one_keeps_the_rest() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        store
            .set_kv(KV, r#"{"turns":0,"tokens":9999999999,"history":1}"#, 1)
            .unwrap();
        let read = RunLimits::load(&store).unwrap();
        assert_eq!(read.turns, TURNS_RANGE.0);
        assert_eq!(read.tokens, TOKENS_RANGE.1);
        assert_eq!(read.history, HISTORY_RANGE.0);
        assert_eq!(read.goal_turns, RunLimits::default().goal_turns);
        store.set_kv(KV, "not json", 2).unwrap();
        assert!(RunLimits::load(&store).is_err());
    }
}
