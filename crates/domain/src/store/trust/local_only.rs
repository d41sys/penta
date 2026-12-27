//! "This workspace's data stays local": whether it is on, and what the person lets through
//! while it is.
//!
//! It is on when the workspace says so, or this person's record does, or either cannot be read:
//! a restore or an import can replace the workspace, never the record, and nothing that comes
//! with a workspace can switch it off. What is let through is only ever in the record, so a
//! workspace from elsewhere that is on reaches this machine and nothing else.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::{cached_trust, trust_dir, update_trust};
use crate::store::{StoreError, WorkspaceStore, unix_ms};

/// The workspace's own copy of the switch.
pub(super) const LOCAL_ONLY_KV: &str = "data_local_only";

/// What this person lets through in one workspace while its data stays local.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LetThrough {
    /// Model servers, as `host:port`.
    pub hosts: BTreeSet<String>,
    /// Agents that run outside Penta, whose model it cannot see.
    pub outside_agents: bool,
    /// MCP servers, by name.
    pub mcp_servers: BTreeSet<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Kept {
    on: bool,
    #[serde(flatten)]
    allowed: LetThrough,
}

/// One thing to let through, or to stop letting through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LetThroughEntry {
    /// As `policy::named_host` writes it.
    Host(String),
    OutsideAgents,
    McpServer(String),
}

/// The switch of one workspace, as it is in force now.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalOnly {
    pub on: bool,
    pub allowed: LetThrough,
    /// What could not be read, which is why it counts as on.
    pub problem: Option<String>,
}

fn no_record() -> std::io::Error {
    std::io::Error::other("there is no folder to keep the record in")
}

/// Whether this person has new workspaces start with their data kept local.
#[must_use]
pub fn new_workspaces_local_only() -> bool {
    trust_dir().is_some_and(|dir| {
        cached_trust(&dir)
            .as_ref()
            .as_ref()
            // A record that cannot be read may have said so.
            .map_or(true, |trust| trust.new_workspaces_local_only)
    })
}

/// # Errors
/// The record cannot be written.
pub fn set_new_workspaces_local_only(on: bool) -> std::io::Result<()> {
    let dir = trust_dir().ok_or_else(no_record)?;
    update_trust(&dir, |trust| trust.new_workspaces_local_only = on)
}

impl WorkspaceStore {
    /// Whether this workspace's data stays local, and what is let through. Asked before every
    /// send, so a change stops the next one.
    #[must_use]
    pub fn local_only(&self) -> LocalOnly {
        let (here, mut problem) = match self.stored_kv(LOCAL_ONLY_KV) {
            Ok(value) => (value.as_deref().is_some_and(|v| v != "off"), None),
            Err(err) => (true, Some(format!("the workspace cannot be read ({err})"))),
        };
        // A database that lives only in this process has no record.
        let Some(key) = self.trust_key() else {
            return LocalOnly {
                on: here,
                allowed: LetThrough::default(),
                problem,
            };
        };
        let kept = match trust_dir().map(|dir| cached_trust(&dir)) {
            Some(record) => match record.as_ref() {
                Ok(trust) => trust.local_only.get(&key).cloned().unwrap_or_default(),
                Err(why) => {
                    problem = Some(why.clone());
                    Kept {
                        on: true,
                        ..Kept::default()
                    }
                }
            },
            None => {
                problem = Some(no_record().to_string());
                Kept {
                    on: true,
                    ..Kept::default()
                }
            }
        };
        LocalOnly {
            on: here || kept.on,
            allowed: kept.allowed,
            problem,
        }
    }

    /// Turn the switch on or off. A person's act: nothing an agent or an import can call.
    ///
    /// # Errors
    /// The workspace or the record cannot be written.
    pub fn set_local_only(&self, on: bool) -> Result<(), StoreError> {
        // On: the record first, which holds whatever happens to the workspace. Off: the
        // workspace first, so that a failure half way leaves it on.
        let word = if on { "on" } else { "off" };
        if on {
            self.keep_local_only(|kept| kept.on = true)?;
        }
        self.set_kv(LOCAL_ONLY_KV, word, unix_ms())?;
        if !on {
            self.keep_local_only(|kept| kept.on = false)?;
        }
        Ok(())
    }

    /// Let `entry` through while the switch is on, or no longer. A person's act.
    ///
    /// # Errors
    /// The record cannot be written.
    pub fn let_through(&self, entry: &LetThroughEntry, allowed: bool) -> Result<(), StoreError> {
        let set = |names: &mut BTreeSet<String>, name: &str| {
            if allowed {
                names.insert(name.to_string());
            } else {
                names.remove(name);
            }
        };
        self.keep_local_only(|kept| match entry {
            LetThroughEntry::Host(host) => set(&mut kept.allowed.hosts, host),
            LetThroughEntry::McpServer(name) => set(&mut kept.allowed.mcp_servers, name),
            LetThroughEntry::OutsideAgents => kept.allowed.outside_agents = allowed,
        })
    }

    fn keep_local_only(&self, change: impl FnOnce(&mut Kept)) -> Result<(), StoreError> {
        let Some(key) = self.trust_key() else {
            return Ok(());
        };
        let dir = trust_dir().ok_or_else(no_record)?;
        update_trust(&dir, |trust| {
            change(trust.local_only.entry(key).or_default())
        })?;
        Ok(())
    }
}
