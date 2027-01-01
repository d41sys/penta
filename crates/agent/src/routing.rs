//! Which model does which kind of work.

use serde::{Deserialize, Serialize};

use crate::autonomous::RunMode;

/// A kind of work that can have a model of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModelRole {
    /// Short work beside the conversation: the checkpoints that shorten a long history, and
    /// side questions.
    Small,
    /// Work that is thinking first: plans and code review.
    Reasoning,
}

impl RunMode {
    /// The role that answers a run of this mode, when it is not the chat's own model.
    #[must_use]
    pub fn model_role(self) -> Option<ModelRole> {
        match self {
            Self::Plan => Some(ModelRole::Reasoning),
            Self::Act | Self::Ask | Self::Mentor => None,
        }
    }
}

/// The model of each role, by the id its settings know it by. A role without one is done by the
/// chat's own model.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ModelRoleRouting {
    small: Option<String>,
    reasoning: Option<String>,
}

impl ModelRoleRouting {
    #[must_use]
    pub fn get(&self, role: ModelRole) -> Option<&str> {
        match role {
            ModelRole::Small => self.small.as_deref(),
            ModelRole::Reasoning => self.reasoning.as_deref(),
        }
    }

    pub fn set(&mut self, role: ModelRole, model: Option<String>) {
        match role {
            ModelRole::Small => self.small = model,
            ModelRole::Reasoning => self.reasoning = model,
        }
    }

    /// Gives the roles whose model `linked` does not know back to the chat's own.
    pub fn keep(&mut self, linked: impl Fn(&str) -> bool) {
        for model in [&mut self.small, &mut self.reasoning] {
            if model.as_deref().is_some_and(|id| !linked(id)) {
                *model = None;
            }
        }
    }
}
