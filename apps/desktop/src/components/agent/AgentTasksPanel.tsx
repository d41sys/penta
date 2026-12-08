import { useEffect, useMemo, useReducer, useRef, useState } from "react";
import {
  AGENT_TASK_EVENT,
  type AgentAttachment,
  type AgentLlm,
  type AgentTaskDetail,
  type AgentTaskEvent,
  type AgentTaskState,
  type AgentTaskSummary,
  APPROVAL_MODES,
  type ApprovalMode,
  addAttachment,
  attachmentKey,
  cancelAgentTask,
  createAgentTask,
  deleteAgentTask,
  getAgentTask,
  listAgentTasks,
  reduceAgentStreams,
  setAgentApprovalMode,
  subscribeAgentAttachments,
} from "../../lib/agentTasks";
import { invokeNative, listenNative } from "../../lib/ipc";
import type { LlmConfig, PlaybookSkillItem } from "../../lib/types";
import { TrashBinMinimalisticIcon } from "../PentaIcons";
import { RuneBadge } from "../RunePrimitives";
import { AgentComposer } from "./AgentComposer";
import { AgentTranscript } from "./AgentTranscript";

const STATE_LABEL: Record<AgentTaskState, string> = {
  idle: "idle",
  running: "running",
  waiting_approval: "needs approval",
};

const STATE_VARIANT: Record<AgentTaskState, "subtle" | "info" | "warn"> = {
  idle: "subtle",
  running: "info",
  waiting_approval: "warn",
};

export function AgentTasksPanel({ llmConfig }: { llmConfig: LlmConfig }) {
  const [tasks, setTasks] = useState<AgentTaskSummary[]>([]);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [title, setTitle] = useState("");
  const [mode, setMode] = useState<ApprovalMode>("ask_targets");
  const [error, setError] = useState<string | null>(null);
  const [skills, setSkills] = useState<PlaybookSkillItem[]>([]);
  const [attachments, setAttachments] = useState<AgentAttachment[]>([]);
  const [streams, dispatchStream] = useReducer(reduceAgentStreams, {});
  const llm: AgentLlm = useMemo(
    () => ({
      provider: llmConfig.provider,
      baseUrl: llmConfig.baseUrl,
      model: llmConfig.model,
      apiKey: llmConfig.apiKey || null,
    }),
    [llmConfig],
  );

  useEffect(
    () => subscribeAgentAttachments((att) => setAttachments((prev) => addAttachment(prev, att))),
    [],
  );

  useEffect(() => {
    let active = true;
    void invokeNative<PlaybookSkillItem[]>("list_playbook_skills_cmd")
      .then((list) => {
        if (active && list) setSkills(list);
      })
      .catch(() => {});
    const refresh = () =>
      void listAgentTasks()
        .then((list) => {
          if (active && list) setTasks(list);
        })
        .catch((err) => {
          if (active) setError(String(err));
        });
    refresh();
    let unlisten: (() => void) | null = null;
    void listenNative<AgentTaskEvent>(AGENT_TASK_EVENT, (event) => {
      if (event.kind === "delta") dispatchStream(event);
      else refresh();
    }).then((dispose) => {
      if (active) unlisten = dispose;
      else dispose();
    });
    return () => {
      active = false;
      unlisten?.();
    };
  }, []);

  const create = async () => {
    setError(null);
    try {
      const task = await createAgentTask(title.trim(), mode);
      if (!task) {
        setError("Agent tasks run in the desktop app.");
        return;
      }
      setTasks((prev) => [...prev.filter((item) => item.id !== task.id), task]);
      setSelectedId(task.id);
      setTitle("");
    } catch (err) {
      setError(String(err));
    }
  };

  const remove = async (taskId: number) => {
    setError(null);
    try {
      await deleteAgentTask(taskId);
      setTasks((prev) => prev.filter((task) => task.id !== taskId));
      if (selectedId === taskId) setSelectedId(null);
      dispatchStream({ kind: "settled", taskId });
    } catch (err) {
      setError(String(err));
    }
  };

  const selected = tasks.find((task) => task.id === selectedId) ?? null;

  return (
    <div className="wb-pane">
      <form
        className="wb-toolbar"
        onSubmit={(e) => {
          e.preventDefault();
          if (title.trim()) void create();
        }}
      >
        <div className="wb-toolbar-group" style={{ flex: 1 }}>
          <input
            aria-label="New task title"
            className="wb-input"
            style={{ flex: 1, minWidth: 160 }}
            placeholder="Task title, for example: Check order access across roles"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
          />
          <select
            aria-label="Approval mode for the new task"
            className="wb-input"
            value={mode}
            onChange={(e) => setMode(e.target.value as ApprovalMode)}
          >
            {APPROVAL_MODES.map((item) => (
              <option key={item.value} value={item.value}>
                {item.label}
              </option>
            ))}
          </select>
          <button type="submit" className="wb-btn wb-btn-primary" disabled={!title.trim()}>
            New task
          </button>
        </div>
      </form>
      {error && (
        <div className="wb-row-wrap" role="alert" style={{ padding: "4px 8px" }}>
          <RuneBadge variant="danger">error</RuneBadge>
          <span style={{ flex: 1 }}>{error}</span>
          <button
            type="button"
            className="wb-btn wb-btn-xs wb-btn-ghost"
            onClick={() => setError(null)}
          >
            Dismiss
          </button>
        </div>
      )}
      <div
        className="wb-split-h"
        style={{ gridTemplateColumns: "minmax(220px, 30%) minmax(0, 1fr)" }}
      >
        <div className="wb-scroll">
          {tasks.length === 0 ? (
            <div className="wb-empty">
              <span>No agent tasks yet.</span>
              <span className="wb-muted">
                Give the task a title and press New task. Each task keeps its own conversation,
                documents and approvals.
              </span>
            </div>
          ) : (
            <table className="wb-table">
              <thead>
                <tr>
                  <th>Task</th>
                  <th>State</th>
                  <th aria-label="Actions" />
                </tr>
              </thead>
              <tbody>
                {tasks.map((task) => (
                  <tr
                    key={task.id}
                    className={task.id === selectedId ? "selected" : undefined}
                    aria-selected={task.id === selectedId}
                    onClick={() => setSelectedId(task.id)}
                  >
                    <td>
                      <div style={{ fontWeight: 600 }}>{task.title}</div>
                      <div className="wb-muted">
                        #{task.id} · {new Date(task.createdAtMs).toLocaleString()}
                      </div>
                    </td>
                    <td>
                      <RuneBadge variant={STATE_VARIANT[task.state]}>
                        {STATE_LABEL[task.state]}
                      </RuneBadge>
                      {task.queued > 0 && <span className="wb-muted"> +{task.queued} queued</span>}
                    </td>
                    <td>
                      <button
                        type="button"
                        className="wb-term-icon-btn"
                        aria-label={`Delete ${task.title}`}
                        title="Delete task"
                        onClick={(e) => {
                          e.stopPropagation();
                          void remove(task.id);
                        }}
                      >
                        <TrashBinMinimalisticIcon size={13} />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
        {selected ? (
          <AgentTaskView
            key={selected.id}
            summary={selected}
            llm={llm}
            skills={skills}
            streamText={streams[selected.id] ?? ""}
            attachments={attachments}
            onRemoveAttachment={(key) =>
              setAttachments((prev) => prev.filter((att) => attachmentKey(att) !== key))
            }
            onSent={() => setAttachments([])}
            onSettled={() => dispatchStream({ kind: "settled", taskId: selected.id })}
            onError={setError}
          />
        ) : (
          <div className="wb-empty">
            <span>Select a task to see its conversation.</span>
            {attachments.length > 0 && (
              <span className="wb-muted">
                {attachments.length} attachment{attachments.length === 1 ? "" : "s"} will be added
                to the next prompt.
              </span>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

function AgentTaskView({
  summary,
  llm,
  skills,
  streamText,
  attachments,
  onRemoveAttachment,
  onSent,
  onSettled,
  onError,
}: {
  summary: AgentTaskSummary;
  llm: AgentLlm;
  skills: PlaybookSkillItem[];
  streamText: string;
  attachments: AgentAttachment[];
  onRemoveAttachment: (key: string) => void;
  onSent: () => void;
  onSettled: () => void;
  onError: (message: string) => void;
}) {
  const taskId = summary.id;
  const [detail, setDetail] = useState<AgentTaskDetail | null>(null);
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const settledRef = useRef(onSettled);
  settledRef.current = onSettled;

  useEffect(() => {
    let active = true;
    let entryCount = -1;
    const load = () =>
      void getAgentTask(taskId)
        .then((next) => {
          if (!active || !next) return;
          // The streamed reply is final once a new entry lands or the run ends.
          if (
            next.summary.state === "idle" ||
            (entryCount >= 0 && next.entries.length > entryCount)
          )
            settledRef.current();
          entryCount = next.entries.length;
          setDetail(next);
        })
        .catch((err) => {
          if (active) onError(String(err));
        });
    load();
    let unlisten: (() => void) | null = null;
    void listenNative<AgentTaskEvent>(AGENT_TASK_EVENT, (event) => {
      if (event.kind === "changed" && event.taskId === taskId) load();
    }).then((dispose) => {
      if (active) unlisten = dispose;
      else dispose();
    });
    return () => {
      active = false;
      unlisten?.();
    };
  }, [taskId, onError]);

  const entryCount = detail?.entries.length ?? 0;
  // biome-ignore lint/correctness/useExhaustiveDependencies: scroll when the transcript grows
  useEffect(() => {
    const el = scrollRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [entryCount, streamText.length]);

  const busy = summary.state !== "idle" || summary.queued > 0;

  return (
    <div className="wb-pane" style={{ minWidth: 0 }}>
      <div className="wb-toolbar">
        <div className="wb-toolbar-group" style={{ minWidth: 0 }}>
          <strong style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
            {summary.title}
          </strong>
          <RuneBadge variant={STATE_VARIANT[summary.state]}>{STATE_LABEL[summary.state]}</RuneBadge>
        </div>
        <div className="wb-toolbar-group">
          <select
            aria-label="Approval mode"
            className="wb-input"
            value={summary.approvalMode}
            onChange={(e) =>
              void setAgentApprovalMode(taskId, e.target.value as ApprovalMode).catch((err) =>
                onError(String(err)),
              )
            }
          >
            {APPROVAL_MODES.map((item) => (
              <option key={item.value} value={item.value}>
                {item.label}
              </option>
            ))}
          </select>
          <button
            type="button"
            className="wb-btn wb-btn-xs wb-btn-danger"
            disabled={!busy}
            title="Stop the run, clear the queue and cancel waiting tool calls"
            onClick={() => void cancelAgentTask(taskId).catch((err) => onError(String(err)))}
          >
            Stop
          </button>
        </div>
      </div>
      {detail && detail.alwaysAllowed.length > 0 && (
        <div className="wb-row-wrap" style={{ padding: "4px 8px" }}>
          <span className="wb-muted">Always allowed:</span>
          {detail.alwaysAllowed.map((name) => (
            <RuneBadge key={name} variant="subtle" mono>
              {name}
            </RuneBadge>
          ))}
        </div>
      )}
      <div ref={scrollRef} className="wb-scroll codex-thread-scroll">
        {detail && detail.entries.length === 0 && !streamText ? (
          <div className="wb-empty">
            <span>No messages yet.</span>
            <span className="wb-muted">
              Describe what to test below. Start with /goal to let the agent keep working until the
              objective is reached or shown impossible.
            </span>
          </div>
        ) : (
          <AgentTranscript
            taskId={taskId}
            entries={detail?.entries ?? []}
            streamText={streamText}
            onError={onError}
          />
        )}
      </div>
      <AgentComposer
        taskId={taskId}
        running={busy}
        llm={llm}
        skills={skills}
        attachments={attachments}
        queue={detail?.queue ?? []}
        documents={detail?.documents ?? []}
        onRemoveAttachment={onRemoveAttachment}
        onSent={onSent}
        onError={onError}
      />
    </div>
  );
}
