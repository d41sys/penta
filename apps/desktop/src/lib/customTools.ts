import type { CustomToolItem } from "./types";

/** What the Custom Tools editor holds: one tool being written or edited. */
export interface CustomToolDraft {
  name: string;
  kind: CustomToolItem["kind"];
  target: string;
}

/** `check_custom_tool_cmd`: what running a saved tool needs under the approval rules. */
export type CustomToolGate =
  | { decision: "allow" }
  | { decision: "require_approval"; reason: string }
  | { decision: "deny"; reason: string };

function templateTarget(templateJson: string): string {
  try {
    const parsed: unknown = JSON.parse(templateJson);
    if (typeof parsed === "object" && parsed !== null && "target" in parsed) {
      return typeof parsed.target === "string" ? parsed.target : "";
    }
  } catch {
    // A damaged template opens as an empty target the operator can rewrite.
  }
  return "";
}

/** The editor contents for a saved tool. */
export function draftFromTool(tool: CustomToolItem): CustomToolDraft {
  return { name: tool.name, kind: tool.kind, target: templateTarget(tool.template_json) };
}

function draftName(draft: CustomToolDraft): string {
  return draft.name.trim() || "Custom Tool";
}

/** Whether `tool` already holds exactly what the editor shows, so Execute can run it as saved. */
export function toolMatchesDraft(tool: CustomToolItem, draft: CustomToolDraft): boolean {
  return (
    tool.name === draftName(draft) &&
    tool.kind === draft.kind &&
    templateTarget(tool.template_json) === draft.target
  );
}

/** `upsert_custom_tool_cmd` payload. */
export interface CustomToolPayload {
  id: string;
  name: string;
  description: string;
  kind: CustomToolItem["kind"];
  schemaJson: string;
  templateJson: string;
  enabled: boolean;
}

/** The payload saving the editor as tool `id`. */
export function customToolPayload(id: string, draft: CustomToolDraft): CustomToolPayload {
  return {
    id,
    name: draftName(draft),
    description: `${draft.kind} template`,
    kind: draft.kind,
    schemaJson: "{}",
    templateJson: JSON.stringify({ method: "GET", target: draft.target, body: "" }),
    enabled: true,
  };
}

/** The saved tool row a payload becomes (used when the native runtime returns nothing). */
export function toolFromPayload(payload: CustomToolPayload, updatedAtMs: number): CustomToolItem {
  return {
    id: payload.id,
    name: payload.name,
    description: payload.description,
    kind: payload.kind,
    schema_json: payload.schemaJson,
    template_json: payload.templateJson,
    enabled: payload.enabled,
    updated_at_ms: updatedAtMs,
  };
}

/** `tools` with `tool` replacing the row of the same id, or first when it is new. */
export function withSavedTool(tools: CustomToolItem[], tool: CustomToolItem): CustomToolItem[] {
  return tools.some((t) => t.id === tool.id)
    ? tools.map((t) => (t.id === tool.id ? tool : t))
    : [tool, ...tools];
}
