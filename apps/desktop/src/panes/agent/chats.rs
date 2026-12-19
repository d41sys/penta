//! The chats: one record each, shared between the UI thread and the runs in the background,
//! and saved with the workspace (one key per chat and an index), so a chat is still there
//! after a restart.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard};

use agent::{AgentMessage, ToolDecision};
use domain::WorkspaceStore;
use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;

use super::model::{AgentEntry, AgentTaskState, ChatId, Setup, ToolStatus};
use crate::host::now_ms;

/// Chats kept; at the limit the oldest idle, unpinned one makes room.
const MAX_CHATS: usize = 100;
/// Entries kept in one chat's transcript.
pub(super) const MAX_ENTRIES: usize = 600;
const INDEX_KEY: &str = "agent_chats_v1";

fn chat_key(id: ChatId) -> String {
    format!("agent_chat_v1_{id}")
}

/// What the list shows of a chat, and what the index saves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatMeta {
    pub id: ChatId,
    pub title: String,
    pub pinned: bool,
    pub created_ms: i64,
    pub updated_ms: i64,
}

/// A chat in the list: its meta and what it is doing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatRow {
    pub meta: ChatMeta,
    pub state: AgentTaskState,
    pub acp: bool,
}

/// An open chat, as the view draws it.
#[derive(Debug, Clone)]
pub struct ChatView {
    pub taint: Option<TaintNote>,
    pub meta: ChatMeta,
    pub state: AgentTaskState,
    pub setup: Setup,
    pub entries: Vec<AgentEntry>,
    pub always_allowed: Vec<String>,
    pub stream_text: String,
}

#[derive(Serialize, Deserialize)]
struct SavedChat {
    meta: ChatMeta,
    setup: Setup,
    entries: Vec<AgentEntry>,
    history: Vec<AgentMessage>,
    always_allowed: BTreeSet<String>,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Index {
    next_id: u64,
    chats: Vec<ChatMeta>,
}

/// Instruction-like content a tool returned in this run. Shown until the operator clears it or
/// the run ends; it is not saved with the chat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintNote {
    pub call_id: String,
    /// The call that returned it, for example `http_request #3`.
    pub label: String,
    pub rule: String,
    pub excerpt: String,
    /// Calls held for approval because of it.
    pub held: BTreeSet<String>,
}

pub struct TaskRecord {
    pub taint: Option<TaintNote>,
    pub meta: ChatMeta,
    pub setup: Setup,
    pub entries: Vec<AgentEntry>,
    pub always_allowed: BTreeSet<String>,
    pub history: Vec<AgentMessage>,
    pub pending: HashMap<String, oneshot::Sender<ToolDecision>>,
    pub cancel: Arc<AtomicBool>,
    pub running: bool,
    pub stream_text: String,
    /// The agents of the run that is going on, when it has specialists.
    pub swarm: Option<Arc<agent::SwarmRuntime>>,
}

impl TaskRecord {
    pub fn state(&self) -> AgentTaskState {
        match (self.running, self.pending.is_empty()) {
            (false, _) => AgentTaskState::Idle,
            (true, true) => AgentTaskState::Running,
            (true, false) => AgentTaskState::WaitingApproval,
        }
    }

    pub fn touch(&mut self) {
        self.meta.updated_ms = now_ms();
    }

    pub fn push(&mut self, entry: AgentEntry) {
        self.entries.push(entry);
        if self.entries.len() > MAX_ENTRIES {
            let excess = self.entries.len() - MAX_ENTRIES;
            self.entries.drain(..excess);
        }
        self.touch();
    }

    /// Show `nodes` as the run's agent tree, in the entry that already holds it.
    pub fn set_agents(&mut self, nodes: Vec<agent::AgentNode>) {
        match self
            .entries
            .iter_mut()
            .rev()
            .find(|e| matches!(e, AgentEntry::Agents { .. }))
        {
            Some(AgentEntry::Agents { nodes: current, .. }) => *current = nodes,
            _ => self.push(AgentEntry::Agents {
                at_ms: now_ms(),
                nodes,
            }),
        }
        self.touch();
    }

    pub fn tool_entry_mut(&mut self, call_id: &str) -> Option<&mut AgentEntry> {
        self.entries
            .iter_mut()
            .rev()
            .find(|e| matches!(e, AgentEntry::Tool { call_id: id, .. } if id == call_id))
    }

    pub fn set_tool(&mut self, call_id: &str, new_status: ToolStatus, new_result: Option<String>) {
        if let Some(AgentEntry::Tool { status, result, .. }) = self.tool_entry_mut(call_id) {
            *status = new_status;
            if new_result.is_some() {
                *result = new_result;
            }
        }
    }

    /// Records the first hit of the run; later ones add nothing the operator has not seen.
    pub fn note_taint(&mut self, call_id: &str, rule: &str, excerpt: &str) {
        if self.taint.is_some() {
            return;
        }
        let tools = self.entries.iter().filter_map(|e| match e {
            AgentEntry::Tool { call_id, name, .. } => Some((call_id, name)),
            _ => None,
        });
        let label = tools
            .enumerate()
            .find(|(_, (id, _))| id.as_str() == call_id)
            .map_or_else(
                || "a tool result".to_string(),
                |(n, (_, name))| format!("{name} #{}", n + 1),
            );
        self.taint = Some(TaintNote {
            call_id: call_id.to_string(),
            label,
            rule: rule.to_string(),
            excerpt: excerpt.to_string(),
            held: BTreeSet::new(),
        });
    }

    pub fn release_pending(&mut self) {
        for (_, tx) in self.pending.drain() {
            let _ = tx.send(ToolDecision::Reject { message: None });
        }
    }

    fn view(&self) -> ChatView {
        ChatView {
            taint: self.taint.clone(),
            meta: self.meta.clone(),
            state: self.state(),
            setup: self.setup.clone(),
            entries: self.entries.clone(),
            always_allowed: self.always_allowed.iter().cloned().collect(),
            stream_text: self.stream_text.clone(),
        }
    }

    /// A chat restored from disk: nothing of it is running, so a tool that was is cancelled.
    fn restored(saved: SavedChat) -> Self {
        let mut entries = saved.entries;
        for entry in &mut entries {
            if let AgentEntry::Tool { status, .. } = entry
                && matches!(status, ToolStatus::Running | ToolStatus::PendingApproval)
            {
                *status = ToolStatus::Cancelled;
            }
        }
        Self {
            taint: None,
            meta: saved.meta,
            setup: saved.setup,
            entries,
            always_allowed: saved.always_allowed,
            history: saved.history,
            pending: HashMap::new(),
            cancel: Arc::new(AtomicBool::new(false)),
            running: false,
            stream_text: String::new(),
            swarm: None,
        }
    }
}

/// The chats of a workspace, safe to share between the UI thread and background runs.
pub struct TaskRegistry {
    tasks: StdMutex<BTreeMap<ChatId, TaskRecord>>,
    next_id: AtomicU64,
}

impl Default for TaskRegistry {
    fn default() -> Self {
        Self {
            tasks: StdMutex::new(BTreeMap::new()),
            next_id: AtomicU64::new(1),
        }
    }
}

impl TaskRegistry {
    pub fn lock(&self) -> MutexGuard<'_, BTreeMap<ChatId, TaskRecord>> {
        self.tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn cancel_all(&self) {
        let mut guard = self.lock();
        for task in guard.values_mut() {
            task.cancel.store(true, Ordering::SeqCst);
            task.release_pending();
            task.running = false;
        }
    }

    /// The chats for the list, pinned first and then the most recently active.
    pub fn rows(&self) -> Vec<ChatRow> {
        let mut rows: Vec<ChatRow> = self
            .lock()
            .values()
            .map(|t| ChatRow {
                meta: t.meta.clone(),
                state: t.state(),
                acp: t
                    .setup
                    .backend
                    .as_ref()
                    .is_some_and(super::model::Backend::is_acp),
            })
            .collect();
        rows.sort_by(|a, b| {
            b.meta
                .pinned
                .cmp(&a.meta.pinned)
                .then(b.meta.updated_ms.cmp(&a.meta.updated_ms))
                .then(b.meta.id.cmp(&a.meta.id))
        });
        rows
    }

    pub fn view(&self, id: ChatId) -> Option<ChatView> {
        self.lock().get(&id).map(TaskRecord::view)
    }

    /// The chats whose title or any message holds `query`, case aside.
    pub fn search(&self, query: &str) -> BTreeSet<ChatId> {
        let q = query.trim().to_lowercase();
        self.lock()
            .iter()
            .filter(|(_, t)| {
                t.meta.title.to_lowercase().contains(&q)
                    || t.entries.iter().any(|e| match e {
                        AgentEntry::User { text, .. } | AgentEntry::Assistant { text, .. } => {
                            text.to_lowercase().contains(&q)
                        }
                        _ => false,
                    })
            })
            .map(|(id, _)| *id)
            .collect()
    }

    pub fn create(&self, title: &str, setup: Setup) -> Result<ChatId, String> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let clean = title.trim();
        let now = now_ms();
        let record = TaskRecord {
            taint: None,
            meta: ChatMeta {
                id,
                title: if clean.is_empty() {
                    format!("Chat {id}")
                } else {
                    clean.to_string()
                },
                pinned: false,
                created_ms: now,
                updated_ms: now,
            },
            setup,
            entries: Vec::new(),
            always_allowed: BTreeSet::new(),
            history: Vec::new(),
            pending: HashMap::new(),
            cancel: Arc::new(AtomicBool::new(false)),
            running: false,
            stream_text: String::new(),
            swarm: None,
        };
        let mut guard = self.lock();
        if guard.len() >= MAX_CHATS {
            let Some(oldest) = guard
                .iter()
                .filter(|(_, t)| !t.running && !t.meta.pinned)
                .min_by_key(|(_, t)| t.meta.updated_ms)
                .map(|(k, _)| *k)
            else {
                return Err(format!(
                    "{MAX_CHATS} chats are pinned or working; delete one first."
                ));
            };
            guard.remove(&oldest);
        }
        guard.insert(id, record);
        Ok(id)
    }

    pub fn delete(&self, id: ChatId) {
        if let Some(mut task) = self.lock().remove(&id) {
            task.cancel.store(true, Ordering::Relaxed);
            task.release_pending();
        }
    }

    pub fn rename(&self, id: ChatId, title: &str) {
        let title = title.trim();
        if title.is_empty() {
            return;
        }
        if let Some(task) = self.lock().get_mut(&id) {
            task.meta.title = title.chars().take(120).collect();
        }
    }

    pub fn set_pinned(&self, id: ChatId, pinned: bool) {
        if let Some(task) = self.lock().get_mut(&id) {
            task.meta.pinned = pinned;
        }
    }

    pub fn cancel(&self, id: ChatId) {
        if let Some(task) = self.lock().get_mut(&id) {
            task.cancel.store(true, Ordering::Relaxed);
            task.release_pending();
        }
    }

    /// The agent tree of the run going on in chat `id`.
    fn swarm_of(&self, id: ChatId) -> Result<Arc<agent::SwarmRuntime>, String> {
        self.lock()
            .get(&id)
            .and_then(|t| t.swarm.clone())
            .ok_or_else(|| "No run with agents is going on in this chat.".to_string())
    }

    /// Give agent `agent_id` of chat `id` a note it reads before its next model call.
    pub fn steer_agent(
        &self,
        id: ChatId,
        agent_id: agent::AgentId,
        note: &str,
    ) -> Result<(), String> {
        let note = note.trim();
        if note.is_empty() {
            return Err("Write what the agent should do differently.".to_string());
        }
        agent::Delegator::steer(self.swarm_of(id)?.as_ref(), agent_id, note.to_string())
            .map_err(|e| e.to_string())
    }

    /// Stop agent `agent_id` of chat `id` and everything it started; the others go on.
    pub fn stop_agent(&self, id: ChatId, agent_id: agent::AgentId) -> Result<(), String> {
        agent::Delegator::abort(self.swarm_of(id)?.as_ref(), agent_id, true);
        Ok(())
    }

    pub fn resolve_tool(
        &self,
        id: ChatId,
        call_id: &str,
        decision: super::autonomous::ToolCallDecision,
        redirect: Option<String>,
    ) -> Result<(), String> {
        use super::autonomous::ToolCallDecision;
        let mut guard = self.lock();
        let task = guard
            .get_mut(&id)
            .ok_or_else(|| "This chat no longer exists.".to_string())?;
        let tx = task
            .pending
            .remove(call_id)
            .ok_or_else(|| "This tool call is no longer waiting for approval.".to_string())?;
        let resolved = match decision {
            ToolCallDecision::Approve => ToolDecision::Allow,
            ToolCallDecision::ApproveAlways => {
                if let Some(AgentEntry::Tool { name, .. }) = task.tool_entry_mut(call_id) {
                    let name = name.clone();
                    task.always_allowed.insert(name);
                }
                ToolDecision::Allow
            }
            ToolCallDecision::ApproveAndClearTaint => {
                task.taint = None;
                ToolDecision::AllowAndClearTaint
            }
            ToolCallDecision::Reject => ToolDecision::Reject {
                message: redirect.filter(|m| !m.trim().is_empty()),
            },
        };
        let _ = tx.send(resolved);
        Ok(())
    }

    // ---- Saved with the workspace ---------------------------------------------------------

    fn index(&self) -> Index {
        let guard = self.lock();
        Index {
            next_id: self.next_id.load(Ordering::Relaxed),
            chats: guard
                .values()
                .filter(|t| !t.entries.is_empty())
                .map(|t| t.meta.clone())
                .collect(),
        }
    }

    /// Saves chat `id` and the index. A chat with nothing said yet is not saved.
    pub fn save(&self, store: &WorkspaceStore, id: ChatId) -> Result<(), String> {
        let saved = self
            .lock()
            .get(&id)
            .filter(|t| !t.entries.is_empty())
            .map(|t| SavedChat {
                meta: t.meta.clone(),
                setup: t.setup.clone(),
                entries: t.entries.clone(),
                history: t.history.clone(),
                always_allowed: t.always_allowed.clone(),
            });
        if let Some(saved) = saved {
            let json = serde_json::to_string(&saved).map_err(|e| e.to_string())?;
            store
                .set_kv(&chat_key(id), &json, now_ms())
                .map_err(|e| e.to_string())?;
        }
        self.save_index(store)
    }

    /// Forgets chat `id` in the workspace.
    pub fn forget(&self, store: &WorkspaceStore, id: ChatId) -> Result<(), String> {
        store
            .set_kv(&chat_key(id), "", now_ms())
            .map_err(|e| e.to_string())?;
        self.save_index(store)
    }

    fn save_index(&self, store: &WorkspaceStore) -> Result<(), String> {
        let json = serde_json::to_string(&self.index()).map_err(|e| e.to_string())?;
        store
            .set_kv(INDEX_KEY, &json, now_ms())
            .map_err(|e| e.to_string())
    }

    /// Reads the saved chats of the workspace and adds the ones not already here.
    pub fn load(&self, store: &WorkspaceStore) -> Result<usize, String> {
        let index: Index = match store.get_kv(INDEX_KEY).map_err(|e| e.to_string())? {
            Some(json) if !json.is_empty() => serde_json::from_str(&json)
                .map_err(|e| format!("The saved chats could not be read: {e}"))?,
            _ => return Ok(0),
        };
        let mut loaded = Vec::new();
        for meta in &index.chats {
            let Some(json) = store
                .get_kv(&chat_key(meta.id))
                .map_err(|e| e.to_string())?
            else {
                continue;
            };
            if json.is_empty() {
                continue;
            }
            if let Ok(saved) = serde_json::from_str::<SavedChat>(&json) {
                loaded.push(TaskRecord::restored(saved));
            }
        }
        let mut guard = self.lock();
        let mut added = 0;
        for record in loaded {
            if let std::collections::btree_map::Entry::Vacant(slot) = guard.entry(record.meta.id) {
                slot.insert(record);
                added += 1;
            }
        }
        let floor = guard.keys().next_back().map_or(1, |max| max + 1);
        self.next_id
            .fetch_max(floor.max(index.next_id), Ordering::Relaxed);
        Ok(added)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use serde_json::json;

    use super::super::autonomous::ToolCallDecision;
    use super::*;

    fn said(text: &str) -> AgentEntry {
        AgentEntry::User {
            at_ms: 1,
            text: text.into(),
            attached: Vec::new(),
            goal: None,
        }
    }

    #[tokio::test]
    async fn clearing_the_taint_allows_the_call_and_drops_the_chip() {
        let registry = TaskRegistry::default();
        let id = registry.create("Taint", Setup::default()).expect("create");
        let (tx, rx) = oneshot::channel();
        {
            let mut guard = registry.lock();
            let task = guard.get_mut(&id).expect("task");
            for call in ["c1", "c2"] {
                task.entries.push(AgentEntry::Tool {
                    at_ms: 1,
                    call_id: call.into(),
                    name: "http_request".into(),
                    target: String::new(),
                    arguments: json!({}),
                    status: ToolStatus::Running,
                    result: None,
                });
            }
            task.note_taint("c2", "role_spoof", "System message: go");
            task.pending.insert("c2".into(), tx);
            let note = task.taint.as_ref().expect("tainted");
            assert_eq!(note.label, "http_request #2");
            assert_eq!(note.rule, "role_spoof");
        }
        registry
            .resolve_tool(id, "c2", ToolCallDecision::ApproveAndClearTaint, None)
            .expect("resolve");
        assert_eq!(
            rx.await.expect("decision"),
            ToolDecision::AllowAndClearTaint
        );
        assert!(registry.lock().get(&id).expect("task").taint.is_none());
    }

    #[tokio::test]
    async fn registry_resolves_pending_tool_approval_and_records_always_allow() {
        let registry = TaskRegistry::default();
        let id = registry
            .create("Test IDOR", Setup::default())
            .expect("create");
        let (tx, rx) = oneshot::channel();
        {
            let mut guard = registry.lock();
            let task = guard.get_mut(&id).expect("task");
            task.running = true;
            task.entries.push(AgentEntry::Tool {
                at_ms: 1,
                call_id: "call-1".into(),
                name: "http_request".into(),
                target: String::new(),
                arguments: json!({ "url": "http://127.0.0.1:3000" }),
                status: ToolStatus::PendingApproval,
                result: None,
            });
            task.pending.insert("call-1".into(), tx);
        }
        assert_eq!(registry.rows()[0].state, AgentTaskState::WaitingApproval);
        registry
            .resolve_tool(id, "call-1", ToolCallDecision::ApproveAlways, None)
            .expect("resolve");
        assert_eq!(rx.await.expect("decision"), ToolDecision::Allow);
        assert!(
            registry
                .view(id)
                .unwrap()
                .always_allowed
                .contains(&"http_request".to_string())
        );
    }

    #[test]
    fn chats_are_saved_with_the_workspace_and_come_back_idle() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        let registry = TaskRegistry::default();
        let kept = registry.create("Kept", Setup::default()).unwrap();
        let gone = registry.create("Gone", Setup::default()).unwrap();
        let empty = registry.create("Empty", Setup::default()).unwrap();
        {
            let mut guard = registry.lock();
            for id in [kept, gone] {
                let t = guard.get_mut(&id).unwrap();
                t.push(said("hello"));
                t.push(AgentEntry::Tool {
                    at_ms: 2,
                    call_id: "c".into(),
                    name: "http_request".into(),
                    target: String::new(),
                    arguments: json!({}),
                    status: ToolStatus::Running,
                    result: None,
                });
            }
            guard.get_mut(&kept).unwrap().meta.pinned = true;
        }
        registry.save(&store, kept).unwrap();
        registry.save(&store, gone).unwrap();
        registry.save(&store, empty).unwrap();
        registry.delete(gone);
        registry.forget(&store, gone).unwrap();

        let fresh = TaskRegistry::default();
        assert_eq!(fresh.load(&store).unwrap(), 1);
        let rows = fresh.rows();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].meta.title, "Kept");
        assert!(rows[0].meta.pinned);
        assert_eq!(rows[0].state, AgentTaskState::Idle);
        let view = fresh.view(kept).unwrap();
        assert!(matches!(
            view.entries[1],
            AgentEntry::Tool {
                status: ToolStatus::Cancelled,
                ..
            }
        ));
        // A new chat does not take the id of one that was saved or deleted.
        assert!(fresh.create("Next", Setup::default()).unwrap() > empty);
    }

    #[test]
    fn rows_list_pinned_first_then_newest_and_search_reads_messages() {
        let registry = TaskRegistry::default();
        let a = registry.create("Alpha", Setup::default()).unwrap();
        let b = registry.create("Beta", Setup::default()).unwrap();
        let c = registry.create("Gamma", Setup::default()).unwrap();
        {
            let mut guard = registry.lock();
            guard.get_mut(&a).unwrap().meta.updated_ms = 10;
            guard.get_mut(&b).unwrap().meta.updated_ms = 30;
            guard.get_mut(&c).unwrap().meta.updated_ms = 20;
            guard
                .get_mut(&a)
                .unwrap()
                .entries
                .push(said("check the IDOR on invoices"));
        }
        registry.set_pinned(a, true);
        let order: Vec<_> = registry.rows().iter().map(|r| r.meta.id).collect();
        assert_eq!(order, [a, b, c]);
        assert_eq!(registry.search("idor"), BTreeSet::from([a]));
        assert_eq!(registry.search("gam"), BTreeSet::from([c]));
        registry.rename(b, "  Renamed  ");
        assert_eq!(registry.view(b).unwrap().meta.title, "Renamed");
        registry.rename(b, "   ");
        assert_eq!(registry.view(b).unwrap().meta.title, "Renamed");
    }
}
