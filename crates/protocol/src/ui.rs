//! Bounded declarative UI node intermediate representation (`UiNode`) for the results plugin
//! parsers return and for command lenses, rendered onto Weft.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default unacknowledged UI frames allowed in flight per plugin surface (credit-based backpressure).
pub const DEFAULT_FRAME_CREDITS: u8 = 2;
/// Hard ceiling on total nodes in a single plugin UI tree.
pub const MAX_UI_NODES: usize = 10_000;
/// Hard ceiling on nesting depth of a single plugin UI tree.
pub const MAX_UI_DEPTH: usize = 32;
/// Hard ceiling on retained document state per plugin view (16 MiB).
pub const MAX_UI_STATE_BYTES: usize = 16 * 1024 * 1024;

/// Validation limits applied to every plugin-emitted `UiNode` tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiLimits {
    pub max_nodes: usize,
    pub max_depth: usize,
    pub max_state_bytes: usize,
}

impl Default for UiLimits {
    fn default() -> UiLimits {
        UiLimits {
            max_nodes: MAX_UI_NODES,
            max_depth: MAX_UI_DEPTH,
            max_state_bytes: MAX_UI_STATE_BYTES,
        }
    }
}

/// Errors produced when validating a plugin `UiNode` tree against structural bounds.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum UiValidationError {
    #[error("UI tree nesting depth {depth} exceeds limit {limit}")]
    DepthExceeded { depth: usize, limit: usize },
    #[error("UI tree node count {nodes} exceeds limit {limit}")]
    NodeCountExceeded { nodes: usize, limit: usize },
    #[error("UI tree serialized payload {bytes} bytes exceeds limit {limit} bytes")]
    ByteBudgetExceeded { bytes: usize, limit: usize },
}

/// Semantic color tone resolved through Penta's active Weft theme tokens (never raw hex).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UiTone {
    #[default]
    Neutral,
    Accent,
    Success,
    Warning,
    Danger,
    Info,
    Muted,
}

/// Styled inline text segment inside a `UiNode`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiSpan {
    pub text: String,
    #[serde(default)]
    pub tone: UiTone,
    #[serde(default)]
    pub code: bool,
    #[serde(default)]
    pub strong: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub href: Option<String>,
}

/// Semantic component kind rendered natively onto `weft::El`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UiKind {
    Col,
    Row,
    Card,
    Section,
    Text,
    Badge,
    Code,
    KeyValue,
    List,
    Table,
    Button,
    Input,
    Empty,
}

/// Declarative action trigger attached to an interactive `UiNode`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiAction {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<String>,
}

/// One node in a plugin's declarative UI tree.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct UiNode {
    pub kind: UiKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default)]
    pub tone: UiTone,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub spans: Vec<UiSpan>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub props: BTreeMap<String, serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_click: Option<UiAction>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<UiNode>,
}

impl UiNode {
    pub fn container(kind: UiKind, children: Vec<UiNode>) -> UiNode {
        UiNode {
            kind,
            key: None,
            tone: UiTone::Neutral,
            label: None,
            spans: Vec::new(),
            props: BTreeMap::new(),
            on_click: None,
            children,
        }
    }

    pub fn text(text: impl Into<String>) -> UiNode {
        UiNode {
            kind: UiKind::Text,
            key: None,
            tone: UiTone::Neutral,
            label: Some(text.into()),
            spans: Vec::new(),
            props: BTreeMap::new(),
            on_click: None,
            children: Vec::new(),
        }
    }

    /// Validate that this tree fits within node-count, depth, and serialized byte limits.
    pub fn validate_bounds(&self, limits: UiLimits) -> Result<usize, UiValidationError> {
        let mut nodes = 0usize;
        self.walk_bounds(1, limits, &mut nodes)?;
        let encoded_len = serde_json::to_vec(self).map(|v| v.len()).unwrap_or(0);
        if encoded_len > limits.max_state_bytes {
            return Err(UiValidationError::ByteBudgetExceeded {
                bytes: encoded_len,
                limit: limits.max_state_bytes,
            });
        }
        Ok(nodes)
    }

    /// Whether a person could press or type into some part of this tree.
    #[must_use]
    pub fn is_interactive(&self) -> bool {
        matches!(self.kind, UiKind::Button | UiKind::Input)
            || self.children.iter().any(Self::is_interactive)
    }

    fn walk_bounds(
        &self,
        depth: usize,
        limits: UiLimits,
        nodes: &mut usize,
    ) -> Result<(), UiValidationError> {
        if depth > limits.max_depth {
            return Err(UiValidationError::DepthExceeded {
                depth,
                limit: limits.max_depth,
            });
        }
        *nodes = nodes.saturating_add(1);
        if *nodes > limits.max_nodes {
            return Err(UiValidationError::NodeCountExceeded {
                nodes: *nodes,
                limit: limits.max_nodes,
            });
        }
        for child in &self.children {
            child.walk_bounds(depth + 1, limits, nodes)?;
        }
        Ok(())
    }
}

/// A prop's value as a cell shows it: text as it is, a number or a switch as written, null as
/// nothing.
#[must_use]
pub fn cell_text(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Null => String::new(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_node_count_and_depth_bounds() {
        let ok = UiNode::container(UiKind::Col, vec![UiNode::text("hello")]);
        assert_eq!(ok.validate_bounds(UiLimits::default()), Ok(2));

        let tight = UiLimits {
            max_nodes: 2,
            max_depth: 2,
            max_state_bytes: 1024,
        };
        let too_many = UiNode::container(UiKind::Col, vec![UiNode::text("a"), UiNode::text("b")]);
        assert_eq!(
            too_many.validate_bounds(tight),
            Err(UiValidationError::NodeCountExceeded { nodes: 3, limit: 2 })
        );

        let too_deep = UiNode::container(
            UiKind::Col,
            vec![UiNode::container(UiKind::Row, vec![UiNode::text("deep")])],
        );
        assert_eq!(
            too_deep.validate_bounds(UiLimits {
                max_nodes: 10,
                max_depth: 2,
                max_state_bytes: 1024,
            }),
            Err(UiValidationError::DepthExceeded { depth: 3, limit: 2 })
        );
    }
}
