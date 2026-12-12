import { invokeNative } from "./ipc";
import { type MessageSelection, registerMessageAction } from "./messageActions";
import { type HeaderLine, headerLinesOf } from "./rawHttp";

/** Listener settings as stored by the `collaborator_*` commands. */
export interface CollaboratorSettings {
  bind_address: string;
  port: number;
  /** URL that reaches the listener root through a tunnel or DNS name; empty when unused. */
  public_base_url: string;
  cleared_through_id: number;
  dns_bind_address: string;
  dns_port: number;
  /** Zone the DNS catcher answers for; payload hosts are `<identifier>.<zone>`. Empty: none. */
  dns_zone: string;
  /** IPv4 address `A` answers carry; empty uses this machine's address. */
  dns_answer_ip: string;
}

interface DnsCatcherStatus {
  listen_addr: string;
  zone: string;
  hits_total: number;
  network_exposed: boolean;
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
  /** Null while the DNS catcher is stopped. */
  dns: DnsCatcherStatus | null;
}

export interface CollaboratorPayload {
  identifier: string;
  url: string;
  /** `<identifier>.<zone>` when a DNS zone is configured. */
  dns_host: string | null;
  created_at_ms: number;
}

interface CollaboratorIdentifierRow extends CollaboratorPayload {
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
  dns_bind_address: "127.0.0.1",
  dns_port: 8853,
  dns_zone: "",
  dns_answer_ip: "",
};

export const COLLABORATOR_POLL_MS = 2_000;
export const COLLABORATOR_INTERACTION_LIMIT = 500;

/** Window event the app answers by opening the Collaborator pane. */
export const OPEN_COLLABORATOR_EVENT = "penta:open-collaborator";

/** `MAX_GENERATE_PER_CALL` on the native side. */
const MAX_PAYLOADS_PER_BATCH = 100;
/** The native side remembers this many identifiers; older ones stop being attributed. */
export const MAX_REMEMBERED_PAYLOADS = 500;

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

/**
 * Header lines from a stored callback's `headers_json`: the `[name, value]` array form, or the
 * one-value-per-name object older callbacks were stored with (callbacks are never migrated).
 */
export function callbackHeaders(headersJson: string): HeaderLine[] {
  try {
    const parsed: unknown = JSON.parse(headersJson);
    if (Array.isArray(parsed)) return headerLinesOf(parsed);
    if (!parsed || typeof parsed !== "object") return [];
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

/** Whether a recorded interaction is a DNS lookup rather than an HTTP request. */
export function isDnsInteraction(interaction: CollaboratorInteraction): boolean {
  return interaction.label === "dns";
}

/** Record type of a DNS lookup (`A`, `AAAA`, `TXT`, …). */
export function dnsQueryType(interaction: CollaboratorInteraction): string {
  const stored = callbackHeaders(interaction.headers_json).find(([name]) => name === "qtype");
  return stored?.[1] ?? interaction.method.replace(/^DNS\s+/, "");
}

export type CollaboratorPayloadFormat = "url" | "dns";

/** Payload strings for Intruder: each payload's URL or DNS host wrapped in `prefix`/`suffix`. */
export function collaboratorPayloadLines(
  payloads: readonly CollaboratorPayload[],
  format: CollaboratorPayloadFormat,
  prefix: string,
  suffix: string,
): string[] {
  return payloads.flatMap((p) => {
    const value = format === "dns" ? p.dns_host : p.url;
    return value ? [`${prefix}${value}${suffix}`] : [];
  });
}

export function generatePayloads(count: number): Promise<CollaboratorPayload[] | null> {
  return invokeNative<CollaboratorPayload[]>("collaborator_generate", { count });
}

/**
 * Generate `count` payloads (1 to {@link MAX_REMEMBERED_PAYLOADS}), calling the native side as
 * often as its per-call cap requires. Null outside the desktop app.
 */
export async function generatePayloadBatches(count: number): Promise<CollaboratorPayload[] | null> {
  const total = Math.min(Math.max(Math.floor(count) || 1, 1), MAX_REMEMBERED_PAYLOADS);
  const all: CollaboratorPayload[] = [];
  while (all.length < total) {
    const batch = await generatePayloads(Math.min(total - all.length, MAX_PAYLOADS_PER_BATCH));
    if (!batch) return null;
    if (batch.length === 0) break;
    all.push(...batch);
  }
  return all;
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
