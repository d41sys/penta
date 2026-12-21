//! Pi/Hermes-inspired agent upgrades: `/fork` tree-branching sessions, `smol` vs `reasoning`
//! model role routing, and human-approved playbook/memory refinement proposals.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::llm::ModelProfile;

/// Semantic workload role used to route agent subtasks to the right LLM tier.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelRole {
    /// Fast, low-cost model for log triage, summarization, and command lens enrichment.
    Smol,
    /// Primary general-purpose agent model.
    #[default]
    Default,
    /// High-capability reasoning model for planning, exploit verification, and code review.
    Reasoning,
}

impl ModelRole {
    pub const ALL: [ModelRole; 3] = [ModelRole::Smol, ModelRole::Default, ModelRole::Reasoning];

    pub const fn id(self) -> &'static str {
        match self {
            ModelRole::Smol => "smol",
            ModelRole::Default => "default",
            ModelRole::Reasoning => "reasoning",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            ModelRole::Smol => "Smol (fast)",
            ModelRole::Default => "Default",
            ModelRole::Reasoning => "Reasoning",
        }
    }
}

/// Smallest context window, in tokens, a model needs to hold an agent loop (enforced on a
/// window the operator stated, advisory on one from the built-in table): the system prompt,
/// tool schemas and a few turns of tool output.
pub const MIN_AGENT_CONTEXT_TOKENS: u64 = 32_000;
/// Smallest window for the fast role (summaries and explanations).
pub const MIN_SMOL_CONTEXT_TOKENS: u64 = 4_000;

/// A model that cannot serve a role, and why.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[error("model '{model}' cannot serve the {role} role: {reason}")]
pub struct RoleError {
    pub model: String,
    pub role: &'static str,
    pub reason: String,
}

impl ModelRole {
    /// Whether the role runs the tool-calling agent loop.
    #[must_use]
    pub const fn runs_agent_loop(self) -> bool {
        !matches!(self, ModelRole::Smol)
    }
}

impl ModelProfile {
    /// Checks the model against what `role` needs: tool calling and a window that holds an
    /// agent loop for the loop roles, a small floor for the fast role.
    ///
    /// # Errors
    /// The first missing capability.
    pub fn check_role(&self, role: ModelRole) -> Result<(), RoleError> {
        let fail = |reason: String| RoleError {
            model: self.model.clone(),
            role: role.id(),
            reason,
        };
        let window = self.limits().context_tokens;
        // A window read from the built-in table is a guess and only advisory; the floor holds
        // for a window the operator typed in.
        let stated = self.limits_override.is_some();
        if role.runs_agent_loop() {
            if !self.tool_calling() {
                return Err(fail(
                    "it does not support tool calling, which the agent loop needs".to_string(),
                ));
            }
            if stated && window < MIN_AGENT_CONTEXT_TOKENS {
                return Err(fail(format!(
                    "its context window of {window} tokens is below the {MIN_AGENT_CONTEXT_TOKENS} the agent loop needs"
                )));
            }
        } else if stated && window < MIN_SMOL_CONTEXT_TOKENS {
            return Err(fail(format!(
                "its context window of {window} tokens is below {MIN_SMOL_CONTEXT_TOKENS}"
            )));
        }
        Ok(())
    }
}

/// Per-role model routing preferences (falls back to `default_model` if a role override is blank).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ModelRoleRouting {
    pub default_model: String,
    pub smol_model: Option<String>,
    pub reasoning_model: Option<String>,
}

impl ModelRoleRouting {
    #[must_use]
    pub fn resolve(&self, role: ModelRole) -> &str {
        match role {
            ModelRole::Smol => self
                .smol_model
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&self.default_model),
            ModelRole::Reasoning => self
                .reasoning_model
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&self.default_model),
            ModelRole::Default => &self.default_model,
        }
    }
}

#[derive(Debug, Error)]
pub enum BranchError {
    #[error("branch `{0}` does not exist")]
    UnknownBranch(String),
    #[error("branch turn index {turn} out of bounds (len {len})")]
    InvalidTurn { turn: usize, len: usize },
}

/// One message recorded in a branching `/fork` session tree.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchTurn {
    pub role: String,
    pub content: String,
    pub timestamp_ms: i64,
}

/// One named branch in a `/fork`-enabled agent session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionBranch {
    pub id: String,
    pub label: String,
    pub parent_branch_id: Option<String>,
    pub forked_at_turn: usize,
    pub turns: Vec<BranchTurn>,
}

/// Tree-structured agent session supporting `/fork` at any historical turn without losing context.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionBranchTree {
    pub active_branch_id: String,
    pub branches: BTreeMap<String, SessionBranch>,
    next_seq: u64,
}

impl Default for SessionBranchTree {
    fn default() -> Self {
        let mut branches = BTreeMap::new();
        branches.insert(
            "main".to_string(),
            SessionBranch {
                id: "main".to_string(),
                label: "main".to_string(),
                parent_branch_id: None,
                forked_at_turn: 0,
                turns: Vec::new(),
            },
        );
        Self {
            active_branch_id: "main".to_string(),
            branches,
            next_seq: 1,
        }
    }
}

impl SessionBranchTree {
    /// Append a turn to the currently active branch.
    pub fn push_turn(&mut self, turn: BranchTurn) {
        if let Some(branch) = self.branches.get_mut(&self.active_branch_id) {
            branch.turns.push(turn);
        }
    }

    /// Fork the current branch (or `from_branch_id`) at `at_turn` (exclusive count of turns kept).
    pub fn fork(
        &mut self,
        from_branch_id: Option<&str>,
        at_turn: Option<usize>,
        label: impl Into<String>,
    ) -> Result<String, BranchError> {
        let source_id = from_branch_id.unwrap_or(&self.active_branch_id).to_string();
        let source = self
            .branches
            .get(&source_id)
            .ok_or_else(|| BranchError::UnknownBranch(source_id.clone()))?;
        let keep = at_turn.unwrap_or(source.turns.len());
        if keep > source.turns.len() {
            return Err(BranchError::InvalidTurn {
                turn: keep,
                len: source.turns.len(),
            });
        }
        let cloned_turns = source.turns[..keep].to_vec();
        let id = format!("fork-{}", self.next_seq);
        self.next_seq = self.next_seq.saturating_add(1);
        self.branches.insert(
            id.clone(),
            SessionBranch {
                id: id.clone(),
                label: label.into(),
                parent_branch_id: Some(source_id),
                forked_at_turn: keep,
                turns: cloned_turns,
            },
        );
        self.active_branch_id = id.clone();
        Ok(id)
    }

    /// Switch active branch to `branch_id`.
    pub fn switch(&mut self, branch_id: &str) -> Result<(), BranchError> {
        if !self.branches.contains_key(branch_id) {
            return Err(BranchError::UnknownBranch(branch_id.to_string()));
        }
        self.active_branch_id = branch_id.to_string();
        Ok(())
    }

    #[must_use]
    pub fn active_turns(&self) -> &[BranchTurn] {
        self.branches
            .get(&self.active_branch_id)
            .map_or(&[], |b| b.turns.as_slice())
    }
}

/// Human-approved refinement proposal for workspace `SKILL.md` playbooks or `MEMORY.md` notes.
/// Never auto-applied: an operator must explicitly transition `Pending -> Approved`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalState {
    Pending,
    Approved,
    Rejected,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaybookRefinementProposal {
    pub id: String,
    pub target_file: String,
    pub rationale: String,
    pub proposed_patch: String,
    pub state: ProposalState,
}

impl PlaybookRefinementProposal {
    #[must_use]
    pub fn new(
        id: impl Into<String>,
        target_file: impl Into<String>,
        rationale: impl Into<String>,
        proposed_patch: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            target_file: target_file.into(),
            rationale: rationale.into(),
            proposed_patch: proposed_patch.into(),
            state: ProposalState::Pending,
        }
    }

    pub fn approve(&mut self) {
        self.state = ProposalState::Approved;
    }

    pub fn reject(&mut self) {
        self.state = ProposalState::Rejected;
    }

    #[must_use]
    pub fn can_apply(&self) -> bool {
        self.state == ProposalState::Approved
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn role_routing_fork_tree_and_approval_gate_work() {
        let routing = ModelRoleRouting {
            default_model: "claude-sonnet".into(),
            smol_model: Some("claude-haiku".into()),
            reasoning_model: Some("claude-opus".into()),
        };
        assert_eq!(routing.resolve(ModelRole::Smol), "claude-haiku");
        assert_eq!(routing.resolve(ModelRole::Default), "claude-sonnet");
        assert_eq!(routing.resolve(ModelRole::Reasoning), "claude-opus");

        let mut tree = SessionBranchTree::default();
        tree.push_turn(BranchTurn {
            role: "user".into(),
            content: "Map auth endpoints".into(),
            timestamp_ms: 1,
        });
        tree.push_turn(BranchTurn {
            role: "assistant".into(),
            content: "Found /api/login and /api/token".into(),
            timestamp_ms: 2,
        });
        let fork_id = tree.fork(None, Some(1), "alt-jwt-check").expect("fork");
        assert_eq!(tree.active_turns().len(), 1);
        tree.push_turn(BranchTurn {
            role: "user".into(),
            content: "Test alg=none".into(),
            timestamp_ms: 3,
        });
        assert_eq!(tree.active_turns().len(), 2);
        tree.switch("main").expect("switch main");
        assert_eq!(tree.active_turns().len(), 2);
        assert_eq!(
            tree.active_turns()[1].content,
            "Found /api/login and /api/token"
        );
        tree.switch(&fork_id).expect("switch fork");
        assert_eq!(tree.active_turns()[1].content, "Test alg=none");

        let mut prop = PlaybookRefinementProposal::new(
            "p1",
            "playbooks/oauth/SKILL.md",
            "Add PKCE downgrade check",
            "+ Verify code_verifier enforcement",
        );
        assert!(!prop.can_apply());
        prop.approve();
        assert!(prop.can_apply());
    }
}
