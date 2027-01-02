//! The chats: one record each, shared between the UI thread and the runs in the background,
//! and saved with the workspace (one key per chat and an index), so a chat is still there
//! after a restart.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard};

use agent::{AgentMessage, ToolCall, ToolDecision};
use domain::WorkspaceStore;
use policy::ApprovalScope;
use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;

use super::model::{AgentEntry, AgentTaskState, Backend, ChatId, FinishReason, Setup, ToolStatus};
use crate::App;
use crate::host::now_ms;

/// Chats kept; at the limit the oldest idle, unpinned one makes room.
const MAX_CHATS: usize = 100;
/// Entries kept in one chat's transcript.
pub(super) const MAX_ENTRIES: usize = 600;
const INDEX_KEY: &str = "agent_chats_v1";

fn chat_key(id: ChatId) -> String {
    format!("agent_chat_v1_{id}")
}

/// The note a fork starts with, under the messages it took along.
pub(super) const FORKED: &str = "Forked from “{title}”. New messages stay in this chat.";
const NOTHING_TO_FORK: &str = "There is nothing to fork yet: send a message first.";
const GONE: &str = "This chat no longer exists.";
const NOT_WAITING: &str = "This tool call is no longer waiting for approval.";
/// What a read failure starts with; the store's own words follow.
pub(super) const UNREADABLE: &str = "The saved chats could not be read: ";

fn full_words() -> String {
    format!("{MAX_CHATS} chats are pinned or working; delete one first.")
}

/// A registry refusal in the window's language. The registry runs off the window's thread too,
/// so it answers in English.
pub(super) fn say(app: &App, err: &str) -> String {
    match err {
        GONE => app.text("agent.chats.gone"),
        NOTHING_TO_FORK => app.text("agent.fork.nothing"),
        NOT_WAITING => app.text("agent.chats.not_waiting"),
        _ if err == full_words() => app.format("agent.chats.full", &[("count", &MAX_CHATS)]),
        _ => err.to_string(),
    }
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
    pub meta: ChatMeta,
    pub state: AgentTaskState,
    pub setup: Setup,
    pub entries: Vec<AgentEntry>,
    /// What "Always allow" would cover, for each waiting tool call that offers it.
    pub offers: BTreeMap<String, ApprovalScope>,
    pub stream_text: String,
}

#[derive(Serialize, Deserialize)]
struct SavedChat {
    meta: ChatMeta,
    setup: Setup,
    entries: Vec<AgentEntry>,
    history: Vec<AgentMessage>,
    /// The "Always allow" answers. Chats saved before these scopes held bare tool names
    /// (`always_allowed`), which are not read: they allowed any call of the tool.
    #[serde(default)]
    grants: Vec<ApprovalScope>,
    #[serde(default)]
    acp_session: Option<AcpResume>,
    #[serde(default)]
    untold: bool,
}

/// The external agent's session of a chat, to continue it after it stopped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpResume {
    pub agent_id: String,
    pub session_id: String,
}

/// A tool call of Penta's agent that waits for the operator.
pub struct PendingCall {
    /// Takes the answer, and what an "Always allow" saves once that yes is found to hold.
    pub tx: oneshot::Sender<(ToolDecision, Option<ApprovalScope>)>,
    /// What "Always allow" saves, when the call may be allowed for good.
    pub offer: Option<ApprovalScope>,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Index {
    next_id: u64,
    chats: Vec<ChatMeta>,
}

pub struct TaskRecord {
    pub meta: ChatMeta,
    pub setup: Setup,
    pub entries: Vec<AgentEntry>,
    pub grants: Vec<ApprovalScope>,
    pub acp_session: Option<AcpResume>,
    /// An external agent has not been told `history` yet: a fork brought it along, and no
    /// message of the fork has got through.
    pub untold: bool,
    pub history: Vec<AgentMessage>,
    pub pending: HashMap<String, PendingCall>,
    pub cancel: Arc<AtomicBool>,
    pub running: bool,
    pub stream_text: String,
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

    pub fn release_pending(&mut self) {
        for (_, call) in self.pending.drain() {
            let _ = call.tx.send((ToolDecision::Reject { message: None }, None));
        }
    }

    /// Whether an "Always allow" answer of this chat covers `request`.
    pub fn granted(&self, request: &ApprovalScope) -> bool {
        self.grants.iter().any(|g| g.covers(request))
    }

    pub fn grant(&mut self, scope: ApprovalScope) {
        if !self.granted(&scope) {
            self.grants.push(scope);
        }
    }

    /// The entries up to and including the reply made at `up_to` (all of them for `None`), and
    /// the conversation the model is given of them. `None` when there is no such reply.
    fn until(&self, up_to: Option<i64>) -> Option<(Vec<AgentEntry>, Vec<AgentMessage>)> {
        let kept = match up_to {
            None => self.entries.len(),
            Some(at) => {
                1 + self.entries.iter().rposition(
                    |e| matches!(e, AgentEntry::Assistant { at_ms, .. } if *at_ms == at),
                )?
            }
        };
        let said = |e: &AgentEntry| {
            matches!(
                e,
                AgentEntry::User { .. } | AgentEntry::Assistant { .. } | AgentEntry::Tool { .. }
            )
        };
        let mut entries = self.entries[..kept].to_vec();
        cancel_open_tools(&mut entries);
        // The model's own record says more than the transcript does, but it has no marks to cut
        // it at, and an external agent keeps its own.
        let whole = !self.running
            && !self.history.is_empty()
            && !self.setup.backend.as_ref().is_some_and(Backend::is_acp)
            && !self.entries[kept..].iter().any(said);
        let history = if whole {
            self.history.clone()
        } else {
            conversation(&entries)
        };
        Some((entries, history))
    }

    fn view(&self) -> ChatView {
        ChatView {
            meta: self.meta.clone(),
            state: self.state(),
            setup: self.setup.clone(),
            entries: self.entries.clone(),
            offers: self
                .pending
                .iter()
                .filter_map(|(id, call)| Some((id.clone(), call.offer.clone()?)))
                .collect(),
            stream_text: self.stream_text.clone(),
        }
    }

    /// A chat restored from disk: nothing of it is running, so a tool that was is cancelled.
    fn restored(saved: SavedChat) -> Self {
        let mut entries = saved.entries;
        cancel_open_tools(&mut entries);
        Self {
            meta: saved.meta,
            setup: saved.setup,
            entries,
            grants: saved.grants,
            acp_session: saved.acp_session,
            untold: saved.untold,
            history: saved.history,
            pending: HashMap::new(),
            cancel: Arc::new(AtomicBool::new(false)),
            running: false,
            stream_text: String::new(),
        }
    }
}

/// Marks every tool call that has no end as cancelled: what ran it is gone.
pub(super) fn cancel_open_tools(entries: &mut [AgentEntry]) {
    for entry in entries {
        if let AgentEntry::Tool { status, .. } = entry
            && matches!(status, ToolStatus::Running | ToolStatus::PendingApproval)
        {
            *status = ToolStatus::Cancelled;
        }
    }
}

/// What the transcript shows, as the messages a model is given.
fn conversation(entries: &[AgentEntry]) -> Vec<AgentMessage> {
    let mut out: Vec<AgentMessage> = Vec::new();
    let started = entries
        .iter()
        .skip_while(|e| !matches!(e, AgentEntry::User { .. }));
    for entry in started {
        match entry {
            AgentEntry::User { text, goal, .. } => {
                let words = goal.as_ref().unwrap_or(text);
                if let Some(AgentMessage::User { content }) = out.last_mut() {
                    content.push_str("\n\n");
                    content.push_str(words);
                } else {
                    out.push(AgentMessage::User {
                        content: words.clone(),
                    });
                }
            }
            AgentEntry::Assistant { text, .. } if !text.trim().is_empty() => {
                out.push(AgentMessage::Assistant {
                    content: text.clone(),
                    tool_calls: Vec::new(),
                });
            }
            AgentEntry::Tool {
                call_id,
                name,
                arguments,
                result,
                ..
            } => {
                let call = ToolCall {
                    id: call_id.clone(),
                    name: name.clone(),
                    arguments: arguments.clone(),
                };
                if let Some(AgentMessage::Assistant { tool_calls, .. }) = out.last_mut() {
                    tool_calls.push(call);
                } else {
                    out.push(AgentMessage::Assistant {
                        content: String::new(),
                        tool_calls: vec![call],
                    });
                }
                out.push(AgentMessage::ToolResult {
                    tool_call_id: call_id.clone(),
                    name: name.clone(),
                    content: result.clone().unwrap_or_else(|| "No result.".to_string()),
                });
            }
            _ => {}
        }
    }
    out
}

/// The chats of a workspace, safe to share between the UI thread and background runs.
pub struct TaskRegistry {
    tasks: StdMutex<BTreeMap<ChatId, TaskRecord>>,
    next_id: AtomicU64,
    /// Saved chats this Penta cannot read: they stay in the index.
    unreadable: StdMutex<Vec<ChatMeta>>,
}

impl Default for TaskRegistry {
    fn default() -> Self {
        Self {
            tasks: StdMutex::new(BTreeMap::new()),
            next_id: AtomicU64::new(1),
            unreadable: StdMutex::default(),
        }
    }
}

impl TaskRegistry {
    pub fn lock(&self) -> MutexGuard<'_, BTreeMap<ChatId, TaskRecord>> {
        self.tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Ends every running turn as cancelled and saves its chat: the workspace is being closed,
    /// and no run may live to do it.
    pub fn end_all(&self, store: &WorkspaceStore) -> Result<(), String> {
        let mut ended = Vec::new();
        for (id, task) in self.lock().iter_mut() {
            task.cancel.store(true, Ordering::SeqCst);
            task.release_pending();
            if !std::mem::replace(&mut task.running, false) {
                continue;
            }
            cancel_open_tools(&mut task.entries);
            if !task.setup.backend.as_ref().is_some_and(Backend::is_acp) {
                let turn = task
                    .entries
                    .iter()
                    .rposition(|e| matches!(e, AgentEntry::User { .. }))
                    .unwrap_or(0);
                task.history.extend(conversation(&task.entries[turn..]));
            }
            task.push(AgentEntry::Finished {
                at_ms: now_ms(),
                reason: FinishReason::Cancelled,
                detail: String::new(),
            });
            ended.push(*id);
        }
        ended
            .into_iter()
            .map(|id| self.save(store, id))
            .fold(Ok(()), Result::and)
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
        self.add(&mut self.lock(), title, setup, None)
    }

    /// A new chat titled `title` with what was said in chat `from` up to the reply made at
    /// `up_to` (all of it for `None`). The two share nothing from here on: no "Always allow"
    /// answer and no external agent's session goes along.
    pub fn fork(&self, from: ChatId, up_to: Option<i64>, title: &str) -> Result<ChatId, String> {
        let mut guard = self.lock();
        let source = guard.get(&from).ok_or(GONE)?;
        let (mut entries, history) = source.until(up_to).ok_or(GONE)?;
        if !entries
            .iter()
            .any(|e| matches!(e, AgentEntry::User { .. } | AgentEntry::Assistant { .. }))
        {
            return Err(NOTHING_TO_FORK.to_string());
        }
        entries.push(AgentEntry::Notice {
            at_ms: now_ms(),
            text: FORKED.replace("{title}", &source.meta.title),
            error: false,
        });
        let setup = source.setup.clone();
        let id = self.add(&mut guard, title, setup, Some(from))?;
        if let Some(task) = guard.get_mut(&id) {
            task.untold = task.setup.backend.as_ref().is_some_and(Backend::is_acp);
            task.entries = entries;
            task.history = history;
        }
        Ok(id)
    }

    /// Adds an empty chat; the one that makes room for it at the limit is never `keep`.
    fn add(
        &self,
        tasks: &mut BTreeMap<ChatId, TaskRecord>,
        title: &str,
        setup: Setup,
        keep: Option<ChatId>,
    ) -> Result<ChatId, String> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let clean = title.trim();
        let now = now_ms();
        let record = TaskRecord {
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
            grants: Vec::new(),
            acp_session: None,
            untold: false,
            history: Vec::new(),
            pending: HashMap::new(),
            cancel: Arc::new(AtomicBool::new(false)),
            running: false,
            stream_text: String::new(),
        };
        if tasks.len() >= MAX_CHATS {
            let Some(oldest) = tasks
                .iter()
                .filter(|(id, t)| !t.running && !t.meta.pinned && Some(**id) != keep)
                .min_by_key(|(_, t)| t.meta.updated_ms)
                .map(|(k, _)| *k)
            else {
                return Err(full_words());
            };
            tasks.remove(&oldest);
        }
        tasks.insert(id, record);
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

    pub fn resolve_tool(
        &self,
        id: ChatId,
        call_id: &str,
        decision: super::autonomous::ToolCallDecision,
        redirect: Option<String>,
    ) -> Result<(), String> {
        use super::autonomous::ToolCallDecision;
        let mut guard = self.lock();
        let task = guard.get_mut(&id).ok_or_else(|| GONE.to_string())?;
        let call = task
            .pending
            .remove(call_id)
            .ok_or_else(|| NOT_WAITING.to_string())?;
        let resolved = match decision {
            ToolCallDecision::Approve => (ToolDecision::Allow, None),
            ToolCallDecision::ApproveAlways => (ToolDecision::Allow, call.offer),
            ToolCallDecision::Reject => {
                let message = redirect.filter(|m| !m.trim().is_empty());
                (ToolDecision::Reject { message }, None)
            }
        };
        let _ = call.tx.send(resolved);
        Ok(())
    }

    // ---- Saved with the workspace ---------------------------------------------------------

    fn lock_unreadable(&self) -> MutexGuard<'_, Vec<ChatMeta>> {
        self.unreadable
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn index(&self) -> Index {
        let mut chats = self.lock_unreadable().clone();
        let guard = self.lock();
        chats.extend(
            guard
                .values()
                .filter(|t| !t.entries.is_empty())
                .map(|t| t.meta.clone()),
        );
        Index {
            next_id: self.next_id.load(Ordering::Relaxed),
            chats,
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
                grants: t.grants.clone(),
                acp_session: t.acp_session.clone(),
                untold: t.untold,
            });
        let chat = match saved {
            Some(saved) => {
                let json = serde_json::to_string(&saved).map_err(|e| e.to_string())?;
                store
                    .set_kv(&chat_key(id), &json, now_ms())
                    .map_err(|e| e.to_string())
            }
            None => Ok(()),
        };
        // The index too when only part of the chat was taken.
        self.save_index(store).and(chat)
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
            Some(json) if !json.is_empty() => match serde_json::from_str(&json) {
                Ok(index) => index,
                Err(e) => {
                    set_index_aside(store, &json)?;
                    return Err(format!("{UNREADABLE}{e}"));
                }
            },
            _ => return Ok(0),
        };
        let mut loaded = Vec::new();
        let mut unreadable = Vec::new();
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
            match serde_json::from_str::<SavedChat>(&json) {
                Ok(saved) => loaded.push(TaskRecord::restored(saved)),
                Err(_) => unreadable.push(meta.clone()),
            }
        }
        *self.lock_unreadable() = unreadable;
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

/// Keeps an index that cannot be read under another name and starts an empty one, so that the
/// next read lets new chats be made. Their numbers start at the clock's, above every saved
/// chat's, which keeps those from being written over.
fn set_index_aside(store: &WorkspaceStore, damaged: &str) -> Result<(), String> {
    let now = now_ms();
    let fresh = Index {
        next_id: u64::try_from(now).unwrap_or(u64::MAX / 2),
        chats: Vec::new(),
    };
    let fresh = serde_json::to_string(&fresh).map_err(|e| e.to_string())?;
    store
        .set_kv(&format!("{INDEX_KEY}.damaged.{now}"), damaged, now)
        .and_then(|()| store.set_kv(INDEX_KEY, &fresh, now))
        .map_err(|e| e.to_string())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use serde_json::json;

    use super::*;

    fn said(text: &str) -> AgentEntry {
        AgentEntry::User {
            at_ms: 1,
            text: text.into(),
            attached: Vec::new(),
            goal: None,
        }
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
    fn a_saved_chat_that_cannot_be_read_stays_in_the_index() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        let meta =
            json!({ "id": 7, "title": "Newer", "pinned": false, "created_ms": 1, "updated_ms": 1 });
        store.set_kv(&chat_key(7), "{\"from\": 2}", 1).unwrap();
        let index = json!({ "next_id": 8, "chats": [meta] }).to_string();
        store.set_kv(INDEX_KEY, &index, 1).unwrap();

        let registry = TaskRegistry::default();
        assert_eq!(registry.load(&store).unwrap(), 0);
        let id = registry.create("New", Setup::default()).unwrap();
        registry.lock().get_mut(&id).unwrap().push(said("hello"));
        registry.save(&store, id).unwrap();
        let index: Index =
            serde_json::from_str(&store.get_kv(INDEX_KEY).unwrap().unwrap()).unwrap();
        let ids: Vec<ChatId> = index.chats.iter().map(|m| m.id).collect();
        assert_eq!(ids, [7, id]);
    }

    #[test]
    fn a_damaged_index_is_kept_aside_and_new_chats_can_be_made() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        store.set_kv(&chat_key(7), "{}", 1).unwrap();
        store.set_kv(INDEX_KEY, "{not json", 1).unwrap();

        let registry = TaskRegistry::default();
        assert!(registry.load(&store).unwrap_err().starts_with(UNREADABLE));
        assert_eq!(registry.load(&store).unwrap(), 0);
        let id = registry.create("New", Setup::default()).unwrap();
        assert!(id > 7);
        // The damaged list is kept under the number the new chats start at.
        let aside = format!("{INDEX_KEY}.damaged.{id}");
        assert_eq!(store.get_kv(&aside).unwrap().unwrap(), "{not json");
        assert_eq!(store.get_kv(&chat_key(7)).unwrap().unwrap(), "{}");
    }

    #[test]
    fn a_saved_blanket_tool_grant_is_dropped_when_the_chat_is_loaded() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        let meta =
            json!({ "id": 7, "title": "Old", "pinned": false, "created_ms": 1, "updated_ms": 1 });
        let saved = json!({
            "meta": meta,
            "setup": Setup::default(),
            "entries": [said("hello")],
            "history": [],
            "always_allowed": ["http_request"],
        });
        store.set_kv(&chat_key(7), &saved.to_string(), 1).unwrap();
        store
            .set_kv(
                INDEX_KEY,
                &json!({ "next_id": 8, "chats": [meta] }).to_string(),
                1,
            )
            .unwrap();
        let registry = TaskRegistry::default();
        assert_eq!(registry.load(&store).unwrap(), 1);
        let request = super::super::grants::tool_scope(
            super::super::grants::grantee(std::path::Path::new("/ws"), 7, None),
            "http_request",
            &json!({ "url": "http://127.0.0.1:3000/" }),
        )
        .unwrap();
        assert!(!registry.lock()[&7].granted(&request));
        // Saved again, the old names are gone for good.
        registry.save(&store, 7).unwrap();
        let kept = store.get_kv(&chat_key(7)).unwrap().unwrap();
        assert!(!kept.contains("always_allowed"), "{kept}");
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

    #[test]
    fn a_fork_at_the_limit_keeps_its_source_and_answers_every_tool_call() {
        let registry = TaskRegistry::default();
        let source = registry.create("Source", Setup::default()).unwrap();
        {
            let mut guard = registry.lock();
            let t = guard.get_mut(&source).unwrap();
            t.push(said("look"));
            for id in ["a", "b"] {
                t.push(AgentEntry::Tool {
                    at_ms: 2,
                    call_id: id.into(),
                    name: "http_request".into(),
                    target: String::new(),
                    arguments: json!({}),
                    status: ToolStatus::Running,
                    result: None,
                });
            }
            t.grants.push(
                super::super::grants::tool_scope(
                    super::super::grants::grantee(std::path::Path::new("/ws"), source, None),
                    "http_request",
                    &json!({ "url": "http://127.0.0.1:3000/" }),
                )
                .unwrap(),
            );
            t.meta.updated_ms = 0;
        }
        for _ in 1..MAX_CHATS {
            registry.create("Other", Setup::default()).unwrap();
        }
        let fork = registry.fork(source, None, "Fork").unwrap();
        let guard = registry.lock();
        assert!(
            guard.contains_key(&source),
            "the source made room for its fork"
        );
        assert_eq!(guard.len(), MAX_CHATS);
        let fork = &guard[&fork];
        assert!(fork.grants.is_empty(), "the fork inherited an approval");
        let mut open = Vec::new();
        for message in &fork.history {
            match message {
                AgentMessage::Assistant { tool_calls, .. } => {
                    assert!(open.is_empty(), "{:?}", fork.history);
                    open.extend(tool_calls.iter().map(|c| c.id.clone()));
                }
                AgentMessage::ToolResult { tool_call_id, .. } => {
                    assert_eq!(open.pop().as_deref(), Some(tool_call_id.as_str()));
                }
                _ => {}
            }
        }
        assert!(
            open.is_empty() && fork.history.len() == 5,
            "{:?}",
            fork.history
        );
    }
}
