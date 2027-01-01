//! Block registry of Penta's built-in workbench panes under one [`BlockDescriptor`] model
//! with multi-instance support.

use std::collections::BTreeMap;

use protocol::{BlockCategory, BlockDescriptor};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Unique identifier for one live open instance of a registered block class.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct BlockInstanceId(pub u64);

/// Live runtime entry for an instantiated block.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockInstance {
    pub instance_id: BlockInstanceId,
    pub block_id: String,
    pub title: String,
    pub plugin_id: Option<String>,
}

#[derive(Debug, Error)]
pub enum RegistryError {
    #[error("block id `{0}` is invalid (must be 1..=64 ASCII [a-z0-9._-])")]
    InvalidBlockId(String),
    #[error("block `{0}` is already registered")]
    DuplicateBlock(String),
    #[error("block `{0}` is not registered")]
    UnknownBlock(String),
}

fn valid_block_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_')
        })
}

/// Registry of workbench blocks and their open instances.
#[derive(Debug, Default)]
pub struct BlockRegistry {
    descriptors: BTreeMap<String, BlockDescriptor>,
    instances: BTreeMap<BlockInstanceId, BlockInstance>,
    next_instance: u64,
}

impl BlockRegistry {
    /// Create a registry pre-seeded with Penta's core built-in workbench blocks.
    #[must_use]
    pub fn with_builtins() -> Self {
        let mut reg = Self::default();
        let builtins: &[(&str, &str, BlockCategory, bool)] = &[
            ("history", "HTTP History", BlockCategory::Traffic, false),
            ("intercept", "Intercept", BlockCategory::Traffic, false),
            ("repeater", "Repeater", BlockCategory::Testing, true),
            ("intruder", "Intruder", BlockCategory::Testing, false),
            ("sitemap", "Site Map", BlockCategory::Traffic, false),
            ("scope", "Scope", BlockCategory::Review, false),
            ("websockets", "WebSockets", BlockCategory::Traffic, false),
            (
                "match-replace",
                "Match & Replace",
                BlockCategory::Traffic,
                false,
            ),
            ("decoder", "Decoder", BlockCategory::Testing, false),
            ("comparer", "Comparer", BlockCategory::Testing, false),
            ("sequencer", "Sequencer", BlockCategory::Testing, false),
            ("organizer", "Organizer", BlockCategory::Review, false),
            ("sessions", "Sessions", BlockCategory::Testing, false),
            ("authz", "Authorization", BlockCategory::Testing, false),
            (
                "collaborator",
                "Collaborator",
                BlockCategory::Testing,
                false,
            ),
            ("poc", "PoC Generator", BlockCategory::Testing, false),
            ("scans", "Scans", BlockCategory::Testing, false),
            (
                "dashboard",
                "Analytics & Logs",
                BlockCategory::Review,
                false,
            ),
            ("findings", "Findings", BlockCategory::Review, false),
            ("graph", "Attack Graph", BlockCategory::Analysis, false),
            ("workflows", "Workflows", BlockCategory::Review, false),
            ("protect", "Protect & Vault", BlockCategory::Review, false),
            ("code-review", "Code Review", BlockCategory::Analysis, false),
            ("bench", "Bench & Eval", BlockCategory::Review, false),
            ("reverse", "Disassembler", BlockCategory::Analysis, true),
            ("dynamic-re", "Dynamic RE", BlockCategory::Analysis, false),
            (
                "blue-crypto",
                "Crypto & Blue Ops",
                BlockCategory::Review,
                false,
            ),
            ("privacy", "Privacy & DSAR", BlockCategory::Review, false),
            ("policy-grc", "Policy & GRC", BlockCategory::Review, false),
            ("agent", "Agent", BlockCategory::Workbench, true),
            ("tools", "Tools", BlockCategory::Workbench, false),
            ("extensions", "Extensions", BlockCategory::Plugin, false),
            ("notes", "Notes", BlockCategory::Workbench, true),
            ("file", "File Editor", BlockCategory::Workbench, true),
            ("note", "Note", BlockCategory::Workbench, true),
            ("terminal", "Terminal", BlockCategory::Workbench, true),
        ];
        for &(id, title, category, multi_instance) in builtins {
            let _ = reg.register(BlockDescriptor {
                id: id.to_string(),
                title: title.to_string(),
                category,
                shortcut: None,
                owner_plugin: None,
                multi_instance,
            });
        }
        reg
    }

    pub fn register(&mut self, desc: BlockDescriptor) -> Result<(), RegistryError> {
        if !valid_block_id(&desc.id) {
            return Err(RegistryError::InvalidBlockId(desc.id));
        }
        if self.descriptors.contains_key(&desc.id) {
            return Err(RegistryError::DuplicateBlock(desc.id));
        }
        self.descriptors.insert(desc.id.clone(), desc);
        Ok(())
    }

    #[must_use]
    pub fn list(&self) -> Vec<&BlockDescriptor> {
        self.descriptors.values().collect()
    }

    /// Open a new instance of `block_id`, enforcing single-instance limits.
    pub fn open_instance(
        &mut self,
        block_id: &str,
        custom_title: Option<String>,
    ) -> Result<BlockInstance, RegistryError> {
        let desc = self
            .descriptors
            .get(block_id)
            .ok_or_else(|| RegistryError::UnknownBlock(block_id.to_string()))?
            .clone();
        if !desc.multi_instance
            && let Some(existing) = self.instances.values().find(|i| i.block_id == block_id)
        {
            return Ok(existing.clone());
        }
        self.next_instance = self.next_instance.saturating_add(1);
        let id = BlockInstanceId(self.next_instance);
        let inst = BlockInstance {
            instance_id: id,
            block_id: desc.id,
            title: custom_title.unwrap_or(desc.title),
            plugin_id: desc.owner_plugin,
        };
        self.instances.insert(id, inst.clone());
        Ok(inst)
    }
}
