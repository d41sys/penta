/** The ACP Bridge transcript: what `acp_cmds.rs` emits on `penta://acp`, folded into turns. */

export interface AcpModel {
  id: string;
  name: string;
}

export interface AcpSessionView {
  generation: number;
  agent_id: string;
  agent_name: string;
  session_id: string;
  models: AcpModel[];
  current_model: string | null;
  /** Penta's proxy the agent's HTTP(S) goes through; null when the proxy was off at start. */
  proxy_url: string | null;
}

/** A choice the agent offers for a tool call; `kind` is `allow_once`, `allow_always`,
 * `reject_once` or `reject_always`. */
export interface AcpPermissionOption {
  optionId: string;
  name: string;
  kind: string;
}

export interface AcpPermissionEvent {
  kind: "permission";
  generation: number;
  key: string;
  title: string;
  tool_kind: string;
  command: string | null;
  reason: string;
  options: AcpPermissionOption[];
}

/**
 * The option that answers the operator's choice: a one-time allow first, else the agent's
 * permanent allow (the operator was told approving grants it for good); a one-time reject first.
 * `null` when the agent offers no such option.
 */
export function permissionOption(
  request: AcpPermissionEvent,
  allow: boolean,
): AcpPermissionOption | null {
  const kinds = allow ? ["allow_once", "allow_always"] : ["reject_once", "reject_always"];
  for (const kind of kinds) {
    const option = request.options.find((o) => o.kind === kind);
    if (option) {
      return option;
    }
  }
  return null;
}

export type AcpBridgeEvent =
  | { kind: "update"; generation: number; update: unknown }
  | AcpPermissionEvent
  | { kind: "auto_decision"; generation: number; title: string; allowed: boolean; reason: string }
  | { kind: "closed"; generation: number; reason: string };

type AcpToolStatus = "pending" | "in_progress" | "completed" | "failed";

export type AcpItem =
  | { kind: "user"; id: string; text: string }
  | { kind: "agent"; id: string; text: string }
  | { kind: "thought"; id: string; text: string }
  | { kind: "tool"; id: string; title: string; toolKind: string; status: AcpToolStatus }
  | { kind: "plan"; id: string; entries: Array<{ content: string; status: string }> }
  | { kind: "notice"; id: string; text: string; tone: "info" | "error" };

const MAX_ACP_ITEMS = 400;
const MAX_ACP_TEXT = 128_000;

function field(obj: unknown, key: string): unknown {
  return obj && typeof obj === "object" && Object.hasOwn(obj, key)
    ? Reflect.get(obj, key)
    : undefined;
}

function str(obj: unknown, key: string): string | undefined {
  const value = field(obj, key);
  return typeof value === "string" ? value : undefined;
}

function bounded(items: AcpItem[]): AcpItem[] {
  return items.length > MAX_ACP_ITEMS ? items.slice(items.length - MAX_ACP_ITEMS) : items;
}

function appendText(text: string, delta: string): string {
  const combined = text + delta;
  return combined.length > MAX_ACP_TEXT ? combined.slice(combined.length - MAX_ACP_TEXT) : combined;
}

/** Text of a chunk's content block; other block types (images, resources) have none. */
function chunkText(update: unknown): string {
  const content = field(update, "content");
  return str(content, "type") === "text" ? (str(content, "text") ?? "") : "";
}

function toolStatus(value: string | undefined): AcpToolStatus | undefined {
  return value === "pending" ||
    value === "in_progress" ||
    value === "completed" ||
    value === "failed"
    ? value
    : undefined;
}

/** Fold one `session/update` into the transcript; unknown updates leave it unchanged. */
export function reduceAcpUpdate(
  items: AcpItem[],
  update: unknown,
  nextId: () => string,
): AcpItem[] {
  const kind = str(update, "sessionUpdate");
  const last = items.at(-1);
  switch (kind) {
    case "agent_message_chunk":
    case "agent_thought_chunk": {
      const delta = chunkText(update);
      if (!delta) {
        return items;
      }
      const itemKind = kind === "agent_message_chunk" ? "agent" : "thought";
      if (last && last.kind === itemKind) {
        return [...items.slice(0, -1), { ...last, text: appendText(last.text, delta) }];
      }
      return bounded([...items, { kind: itemKind, id: nextId(), text: delta }]);
    }
    case "tool_call": {
      const id = str(update, "toolCallId") ?? nextId();
      const tool: AcpItem = {
        kind: "tool",
        id,
        title: str(update, "title") ?? "Tool call",
        toolKind: str(update, "kind") ?? "other",
        status: toolStatus(str(update, "status")) ?? "pending",
      };
      const at = items.findIndex((item) => item.kind === "tool" && item.id === id);
      return at === -1
        ? bounded([...items, tool])
        : items.map((item, i) => (i === at ? tool : item));
    }
    case "tool_call_update": {
      const id = str(update, "toolCallId");
      const at = items.findIndex((item) => item.kind === "tool" && item.id === id);
      const current = items[at];
      if (at === -1 || current?.kind !== "tool") {
        return items;
      }
      const updated: AcpItem = {
        ...current,
        title: str(update, "title") ?? current.title,
        status: toolStatus(str(update, "status")) ?? current.status,
      };
      return items.map((item, i) => (i === at ? updated : item));
    }
    case "plan": {
      const raw = field(update, "entries");
      const entries = (Array.isArray(raw) ? raw : []).map((entry: unknown) => ({
        content: str(entry, "content") ?? "",
        status: str(entry, "status") ?? "pending",
      }));
      if (last?.kind === "plan") {
        return [...items.slice(0, -1), { ...last, entries }];
      }
      return bounded([...items, { kind: "plan", id: nextId(), entries }]);
    }
    default:
      return items;
  }
}
