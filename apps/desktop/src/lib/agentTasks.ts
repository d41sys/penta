import { invokeNative } from "./ipc";
import { type MessageSelection, registerMessageAction } from "./messageActions";
import { buildRawRequest, parseHttpUrl } from "./rawHttp";

export type ApprovalMode = "ask_targets" | "ask_all" | "auto";
export type AgentTaskState = "idle" | "running" | "waiting_approval";
export type FinishReason =
  | "answered"
  | "goal_achieved"
  | "goal_impossible"
  | "turn_limit"
  | "cancelled"
  | "error";
export type ToolCallStatus = "pending_approval" | "running" | "done" | "rejected" | "cancelled";

export interface AgentTaskSummary {
  id: number;
  title: string;
  state: AgentTaskState;
  queued: number;
  createdAtMs: number;
  approvalMode: ApprovalMode;
}

export type AgentEntry =
  | {
      kind: "user";
      atMs: number;
      text: string;
      skills: string[];
      goal: string | null;
      attachments: string[];
    }
  | { kind: "assistant"; atMs: number; text: string }
  | {
      kind: "tool";
      atMs: number;
      callId: string;
      name: string;
      arguments: unknown;
      status: ToolCallStatus;
      result: string | null;
    }
  | { kind: "finished"; atMs: number; reason: FinishReason; detail: string };

export interface QueuedPrompt {
  text: string;
  skills: string[];
  goal: string | null;
  attachments: string[];
}

export interface AgentDocument {
  name: string;
  bytes: number;
}

export interface AgentTaskDetail {
  summary: AgentTaskSummary;
  entries: AgentEntry[];
  queue: QueuedPrompt[];
  documents: AgentDocument[];
  alwaysAllowed: string[];
}

export interface AgentPrompt {
  text: string;
  skills: string[];
  goal: string | null;
  trafficIds: number[];
  findingIds: string[];
  rawRequests: string[];
}

export interface AgentLlm {
  provider: string;
  baseUrl: string;
  model: string;
  apiKey: string | null;
}

export type AgentTaskEvent =
  | { kind: "changed"; taskId: number }
  | { kind: "delta"; taskId: number; text: string };

export const AGENT_TASK_EVENT = "penta://agent-task";
export const MAX_AGENT_DOCUMENT_BYTES = 256 * 1024;
export const MAX_AGENT_DOCUMENTS = 8;

export const APPROVAL_MODES: { value: ApprovalMode; label: string }[] = [
  { value: "ask_targets", label: "Ask before touching the target" },
  { value: "ask_all", label: "Ask before every tool" },
  { value: "auto", label: "Don't ask" },
];

export const FINISH_LABEL: Record<FinishReason, string> = {
  answered: "Answered",
  goal_achieved: "Goal achieved",
  goal_impossible: "Goal not achievable",
  turn_limit: "Stopped at the turn limit",
  cancelled: "Stopped",
  error: "Failed",
};

export const listAgentTasks = () => invokeNative<AgentTaskSummary[]>("list_agent_tasks");
export const createAgentTask = (title: string, approvalMode: ApprovalMode) =>
  invokeNative<AgentTaskSummary>("create_agent_task", { title, approvalMode });
export const getAgentTask = (taskId: number) =>
  invokeNative<AgentTaskDetail>("get_agent_task", { taskId });
export const sendAgentPrompt = (taskId: number, prompt: AgentPrompt, llm: AgentLlm) =>
  invokeNative<void>("send_agent_prompt", { taskId, prompt, llm });
export const resolveAgentToolCall = (
  taskId: number,
  callId: string,
  decision: "approve" | "approve_always" | "reject",
  message: string,
) => invokeNative<void>("resolve_agent_tool_call", { taskId, callId, decision, message });
export const cancelAgentTask = (taskId: number) =>
  invokeNative<void>("cancel_agent_task", { taskId });
export const removeAgentQueuedPrompt = (taskId: number, index: number) =>
  invokeNative<void>("remove_agent_queued_prompt", { taskId, index });
export const setAgentApprovalMode = (taskId: number, mode: ApprovalMode) =>
  invokeNative<void>("set_agent_approval_mode", { taskId, mode });
export const addAgentDocument = (taskId: number, name: string, text: string) =>
  invokeNative<void>("add_agent_document", { taskId, name, text });
export const removeAgentDocument = (taskId: number, name: string) =>
  invokeNative<void>("remove_agent_document", { taskId, name });
export const deleteAgentTask = (taskId: number) =>
  invokeNative<void>("delete_agent_task", { taskId });

// ── Slash commands ──────────────────────────────────────────────────

export interface ParsedAgentInput {
  text: string;
  skills: string[];
  goal: string | null;
  error?: string;
}

// A command token: "/" then a name with no further slash, ended by whitespace or the input end.
// "/api/users is broken" is therefore prompt text, not a command.
const COMMAND = /^\/([^\s/]+)(?=\s|$)/;

function agentHelpText(skillIds: string[]): string {
  const lines = [
    "Commands go at the start of the message:",
    "/goal <objective>  keep working until the objective is achieved or shown impossible",
    "/<skill-id>  load a playbook skill for this prompt",
    "/help  show this list",
  ];
  lines.push(skillIds.length > 0 ? `Skills: ${skillIds.join(", ")}` : "No skills installed.");
  return lines.join("\n");
}

export function parseAgentInput(text: string, skillIds: string[]): ParsedAgentInput {
  const skills: string[] = [];
  let goal: string | null = null;
  let rest = text.trimStart();
  for (let match = COMMAND.exec(rest); match; match = COMMAND.exec(rest)) {
    const name = match[1] ?? "";
    rest = rest.slice(match[0].length);
    if (name === "help") {
      return { text: "", skills, goal, error: agentHelpText(skillIds) };
    }
    if (name === "goal") {
      const lineEnd = rest.indexOf("\n");
      const objective = (lineEnd < 0 ? rest : rest.slice(0, lineEnd)).trim();
      if (!objective) {
        return { text: "", skills, goal, error: "/goal needs an objective on the same line." };
      }
      goal = objective;
      rest = lineEnd < 0 ? "" : rest.slice(lineEnd + 1);
    } else if (skillIds.includes(name)) {
      if (!skills.includes(name)) skills.push(name);
    } else {
      return {
        text: "",
        skills,
        goal,
        error: `Unknown command /${name}. Type /help to list commands.`,
      };
    }
    rest = rest.trimStart();
  }
  const prompt = rest.trim();
  return { text: prompt || goal || "", skills, goal };
}

export interface SlashSuggestion {
  command: string;
  description: string;
}

/** Commands matching the partial "/word" being typed, when it sits in command position. */
export function slashSuggestions(
  text: string,
  skills: { id: string; name: string }[],
): SlashSuggestion[] {
  const match = /^\s*(?:\/(?!goal(?:\s|$))[^\s/]+\s+)*\/([^\s/]*)$/.exec(text);
  if (!match) return [];
  const partial = (match[1] ?? "").toLowerCase();
  const all: SlashSuggestion[] = [
    { command: "/goal", description: "Keep working until the objective is reached" },
    { command: "/help", description: "List commands and skills" },
    ...skills.map((skill) => ({ command: `/${skill.id}`, description: skill.name })),
  ];
  return all.filter((item) => item.command.slice(1).toLowerCase().startsWith(partial));
}

/** Replaces the partial command at the end of `text` with the chosen one. */
export function applySlashSuggestion(text: string, command: string): string {
  return `${text.replace(/\/[^\s/]*$/, "")}${command} `;
}

// ── Attachments handed to the agent panel ───────────────────────────

export type AgentAttachment =
  | { kind: "traffic"; id: number; label: string }
  | { kind: "finding"; id: string; label: string }
  | { kind: "raw"; request: string; label: string };

export function attachmentKey(att: AgentAttachment): string {
  return att.kind === "raw" ? `raw:${att.request}` : `${att.kind}:${att.id}`;
}

export function addAttachment(list: AgentAttachment[], att: AgentAttachment): AgentAttachment[] {
  const key = attachmentKey(att);
  return list.some((item) => attachmentKey(item) === key) ? list : [...list, att];
}

export function buildAgentPrompt(
  parsed: ParsedAgentInput,
  attachments: AgentAttachment[],
): AgentPrompt {
  const prompt: AgentPrompt = {
    text: parsed.text,
    skills: parsed.skills,
    goal: parsed.goal,
    trafficIds: [],
    findingIds: [],
    rawRequests: [],
  };
  for (const att of attachments) {
    if (att.kind === "traffic") prompt.trafficIds.push(att.id);
    else if (att.kind === "finding") prompt.findingIds.push(att.id);
    else prompt.rawRequests.push(att.request);
  }
  return prompt;
}

// Attachments offered while the panel is not mounted wait here until a subscriber appears.
let pendingAttachments: AgentAttachment[] = [];
const attachmentListeners = new Set<(att: AgentAttachment) => void>();

export function offerAgentAttachment(att: AgentAttachment): void {
  if (attachmentListeners.size === 0) {
    pendingAttachments = addAttachment(pendingAttachments, att);
    return;
  }
  for (const listener of attachmentListeners) listener(att);
}

/** Delivers waiting attachments to `listener` immediately, then each new one. */
export function subscribeAgentAttachments(listener: (att: AgentAttachment) => void): () => void {
  attachmentListeners.add(listener);
  const waiting = pendingAttachments;
  pendingAttachments = [];
  for (const att of waiting) listener(att);
  return () => {
    attachmentListeners.delete(listener);
  };
}

/** "Send to agent": attaches the selected request to the agent composer and opens the panel. */
export function registerAgentMessageAction(openAgent: () => void): () => void {
  return registerMessageAction({
    id: "agent",
    label: "Send to agent",
    group: "send",
    accepts: (selection: MessageSelection) =>
      !selection.analysisOnly &&
      (selection.ref.kind === "traffic" ||
        (selection.ref.kind === "raw" && selection.side === "request")),
    run: (selection, message) => {
      const { ref } = selection;
      const method = message.request?.method ?? "";
      if (ref.kind === "traffic") {
        offerAgentAttachment({
          kind: "traffic",
          id: ref.id,
          label: `#${ref.id} ${method} ${message.url}`.replace(/\s+/g, " "),
        });
      } else if (ref.kind === "raw") {
        const request = ref.request;
        const url = parseHttpUrl(request.url);
        offerAgentAttachment({
          kind: "raw",
          request: buildRawRequest({
            ...request,
            path: url ? `${url.pathname}${url.search}` : request.url,
            hostPort: url?.host ?? "",
          }),
          label: ref.label || `${request.method} ${request.url}`,
        });
      } else {
        return;
      }
      openAgent();
    },
  });
}

// ── Streaming assistant text ────────────────────────────────────────

const MAX_AGENT_STREAM_CHARS = 128_000;

/** In-progress assistant text per task id. */
export type AgentStreams = Readonly<Record<number, string>>;

export type AgentStreamAction = AgentTaskEvent | { kind: "settled"; taskId: number };

/**
 * `delta` appends streamed text; `settled` drops it once the reply has landed in the
 * transcript (a new entry appeared, or the task stopped running). `changed` alone keeps it,
 * since queue or approval-mode changes also emit `changed` mid-reply.
 */
export function reduceAgentStreams(state: AgentStreams, action: AgentStreamAction): AgentStreams {
  switch (action.kind) {
    case "delta": {
      if (!action.text) return state;
      const combined = `${state[action.taskId] ?? ""}${action.text}`;
      return {
        ...state,
        [action.taskId]:
          combined.length > MAX_AGENT_STREAM_CHARS
            ? combined.slice(combined.length - MAX_AGENT_STREAM_CHARS)
            : combined,
      };
    }
    case "settled": {
      if (!(action.taskId in state)) return state;
      const { [action.taskId]: _dropped, ...rest } = state;
      return rest;
    }
    case "changed":
      return state;
  }
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  return `${(bytes / 1024).toFixed(bytes < 10 * 1024 ? 1 : 0)} KiB`;
}
