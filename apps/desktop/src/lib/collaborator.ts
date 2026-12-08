import { invokeNative } from "./ipc";
import { type MessageSelection, registerMessageAction } from "./messageActions";

/** Listener settings as stored by the `collaborator_*` commands. */
export interface CollaboratorSettings {
  bind_address: string;
  port: number;
  /** URL that reaches the listener root through a tunnel or DNS name; empty when unused. */
  public_base_url: string;
  cleared_through_id: number;
}

export interface CollaboratorStatus {
  running: boolean;
  listen_addr: string | null;
  reachable_addr: string | null;
  network_exposed: boolean;
  hits_total: number;
  settings: CollaboratorSettings;
  /** Payload URLs are `<payload_base>/<identifier>`. */
  payload_base: string;
}

export interface CollaboratorPayload {
  identifier: string;
  url: string;
  created_at_ms: number;
}

export interface CollaboratorIdentifierRow extends CollaboratorPayload {
  hits: number;
  last_hit_ms: number | null;
}

export interface CollaboratorInteraction {
  id: number;
  token: string;
  label: string;
  method: string;
  path: string;
  headers_json: string;
  body_preview: string;
  remote_addr: string;
  timestamp_ms: number;
  matched_identifier: string | null;
}

export interface CollaboratorSnapshot {
  status: CollaboratorStatus;
  identifiers: CollaboratorIdentifierRow[];
  interactions: CollaboratorInteraction[];
}

export const DEFAULT_COLLABORATOR_SETTINGS: CollaboratorSettings = {
  bind_address: "127.0.0.1",
  port: 8799,
  public_base_url: "",
  cleared_through_id: 0,
};

export const COLLABORATOR_POLL_MS = 2_000;
export const COLLABORATOR_INTERACTION_LIMIT = 500;

/** Window event the app answers by opening the Collaborator pane. */
export const OPEN_COLLABORATOR_EVENT = "penta:open-collaborator";

export function requestOpenCollaborator(): void {
  window.dispatchEvent(new Event(OPEN_COLLABORATOR_EVENT));
}

export const MAX_PAYLOADS_PER_BATCH = 100;

/** Whether binding to `address` keeps the listener reachable from this machine only. */
export function isLoopbackAddress(address: string): boolean {
  const value = address
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, "");
  return value === "::1" || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(value);
}

/** A TCP port from 1 to 65535, or null. */
export function parsePort(text: string): number | null {
  const value = text.trim();
  if (!/^\d+$/.test(value)) return null;
  const port = Number(value);
  return port >= 1 && port <= 65535 ? port : null;
}

/** How many payloads to generate from the count field: 1 to {@link MAX_PAYLOADS_PER_BATCH}. */
export function payloadCount(text: string): number {
  const n = Math.floor(Number(text));
  if (!Number.isFinite(n) || n < 1) return 1;
  return Math.min(n, MAX_PAYLOADS_PER_BATCH);
}

/** Same rules as the native side: http(s) URL with a host, no credentials, query or fragment. */
export function normalizePublicBase(
  input: string,
): { ok: true; value: string } | { ok: false; error: string } {
  const value = input.trim().replace(/\/+$/, "");
  if (!value) return { ok: true, value: "" };
  const match = /^https?:\/\/([^/]*)/i.exec(value);
  if (!match) return { ok: false, error: "Public base URL must start with http:// or https://" };
  const host = match[1] ?? "";
  if (!host || host.includes("@")) {
    return { ok: false, error: "Public base URL needs a host name, without credentials" };
  }
  if (/[\s?#]/.test(value)) {
    return { ok: false, error: "Public base URL cannot contain spaces, a query or a fragment" };
  }
  return { ok: true, value };
}

/** Header name/value pairs from a stored callback's `headers_json`. */
export function callbackHeaders(headersJson: string): Array<[string, string]> {
  try {
    const parsed: unknown = JSON.parse(headersJson);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return [];
    return Object.entries(parsed as Record<string, unknown>).map(([k, v]) => [k, String(v)]);
  } catch {
    return [];
  }
}

/** Interactions whose identifier, method, path, source or body contains `query` (any case). */
export function filterInteractions(
  interactions: CollaboratorInteraction[],
  query: string,
): CollaboratorInteraction[] {
  const needle = query.trim().toLowerCase();
  if (!needle) return interactions;
  return interactions.filter((i) =>
    [i.matched_identifier ?? "", i.token, i.method, i.path, i.remote_addr, i.body_preview]
      .join("\n")
      .toLowerCase()
      .includes(needle),
  );
}

/** URL remote targets use while the listener is exposed to the network, else null. */
export function networkCallbackUrl(status: CollaboratorStatus): string | null {
  if (!status.running || !status.network_exposed || !status.reachable_addr) return null;
  return `http://${status.reachable_addr}/cb/`;
}

export function generatePayloads(count: number): Promise<CollaboratorPayload[] | null> {
  return invokeNative<CollaboratorPayload[]>("collaborator_generate", { count });
}

/**
 * Generate one payload and put its URL on the clipboard. Resolves to the URL, or null outside the
 * desktop app, where there is no listener.
 */
export async function copyFreshPayload(): Promise<string | null> {
  const [payload] = (await generatePayloads(1)) ?? [];
  if (!payload) return null;
  await navigator.clipboard.writeText(payload.url);
  return payload.url;
}

/** "Copy Collaborator payload" in message menus, for pasting into Repeater or Intruder. */
export function registerCollaboratorMessageAction(
  notify: (text: string, tone?: "info" | "error") => void,
): () => void {
  return registerMessageAction({
    id: "collaborator",
    label: "Copy Collaborator payload",
    group: "copy",
    accepts: (selection: MessageSelection) =>
      !selection.analysisOnly && selection.side === "request",
    run: async () => {
      try {
        const url = await copyFreshPayload();
        notify(url ? `Copied ${url}` : "Collaborator payloads need the desktop app.");
      } catch (err) {
        notify(`Could not copy a Collaborator payload: ${String(err)}`, "error");
      }
    },
  });
}
