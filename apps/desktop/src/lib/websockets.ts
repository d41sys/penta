import type { TrafficTool } from "./types";

export type WsDirection = "client_to_server" | "server_to_client";
export type WsOpcode = "continuation" | "text" | "binary" | "close" | "ping" | "pong";

export interface WsConnectionItem {
  id: number;
  traffic_id: number | null;
  url: string;
  tool: TrafficTool;
  source_connection_id: number | null;
  opened_ms: number;
  closed_ms: number | null;
  request_headers_json: string;
  frames_to_server: number;
  frames_to_client: number;
}

export interface WsFrameRecordItem {
  id: number;
  traffic_id: number | null;
  timestamp_ms: number;
  direction: WsDirection;
  opcode: string;
  payload_preview: string;
  payload_blob_hash: string | null;
  connection_id: number | null;
  payload_len: number | null;
  edited: boolean;
}

/** Payload as lowercase hex plus its UTF-8 text when it decodes cleanly. */
export interface WsPayloadItem {
  hex: string;
  text: string | null;
}

export interface WsFrameDetailItem {
  frame: WsFrameRecordItem;
  payload: WsPayloadItem | null;
}

export interface WsHeldFrameItem {
  id: number;
  connection_id: number | null;
  url: string;
  direction: WsDirection;
  opcode: WsOpcode;
  payload: WsPayloadItem;
  held_at_ms: number;
}

export interface WsInterceptStateItem {
  proxy_running: boolean;
  to_server: boolean;
  to_client: boolean;
  held: WsHeldFrameItem[];
}

export type WsRuleDirection = WsDirection | "both";
export type WsMatchKind = "literal" | "regex";

export interface WsRewriteRuleItem {
  id: string;
  enabled: boolean;
  direction: WsRuleDirection;
  kind: WsMatchKind;
  pattern: string;
  replacement: string;
  comment: string;
}

export interface WsRepeaterTemplateItem {
  url: string;
  headers: Record<string, string>;
}

export interface WsRepeaterOpenedItem {
  connection_id: number;
  handshake_status: number;
  handshake_headers: Record<string, string>;
}

export type WsPayloadMode = "text" | "hex";
export type WsPayloadInput = { kind: WsPayloadMode; value: string };

export const DIRECTION_ARROW: Record<WsDirection, string> = {
  client_to_server: "→",
  server_to_client: "←",
};

export const DIRECTION_LABEL: Record<WsDirection, string> = {
  client_to_server: "Client → server",
  server_to_client: "Server → client",
};

/** Classic 16-bytes-per-row dump: offset, hex bytes, printable ASCII. */
export function formatHexDump(hex: string): string {
  const bytes = hex.match(/[0-9a-f]{2}/gi) ?? [];
  const rows: string[] = [];
  for (let offset = 0; offset < bytes.length; offset += 16) {
    const row = bytes.slice(offset, offset + 16);
    const hexCols = row
      .map((b, i) => (i === 8 ? ` ${b.toLowerCase()}` : b.toLowerCase()))
      .join(" ")
      .padEnd(16 * 3, " ");
    const ascii = row
      .map((b) => {
        const code = Number.parseInt(b, 16);
        return code >= 0x20 && code < 0x7f ? String.fromCharCode(code) : ".";
      })
      .join("");
    rows.push(`${offset.toString(16).padStart(8, "0")}  ${hexCols} |${ascii}|`);
  }
  return rows.join("\n");
}

/** Hex digits grouped as space-separated bytes for editing. */
export function spacedHex(hex: string): string {
  return (hex.match(/[0-9a-f]{2}/gi) ?? []).join(" ");
}

/** `null` when the text is valid hex (whitespace ignored), else the reason it is not. */
export function hexError(input: string): string | null {
  const digits = input.replace(/\s+/g, "");
  if (/[^0-9a-f]/i.test(digits)) return "Hex may only contain 0-9 and a-f.";
  if (digits.length % 2 !== 0) return "Hex needs an even number of digits.";
  return null;
}

/** UTF-8 bytes of `text` as lowercase hex. */
export function textToHex(text: string): string {
  return Array.from(new TextEncoder().encode(text), (b) => b.toString(16).padStart(2, "0")).join(
    "",
  );
}

/** Text of hex bytes, or `null` when they are not valid UTF-8. */
export function hexToText(hex: string): string | null {
  const digits = hex.replace(/\s+/g, "");
  if (hexError(digits)) return null;
  const bytes = new Uint8Array(digits.length / 2);
  for (let i = 0; i < bytes.length; i += 1) {
    bytes[i] = Number.parseInt(digits.slice(i * 2, i * 2 + 2), 16);
  }
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

/** `Name: value` lines to a header map; blank lines are skipped, malformed lines reported. */
export function parseHeaderLines(text: string): {
  headers: Record<string, string>;
  error: string | null;
} {
  const headers: Record<string, string> = {};
  for (const [index, line] of text.split(/\r?\n/).entries()) {
    if (!line.trim()) continue;
    const colon = line.indexOf(":");
    const name = colon > 0 ? line.slice(0, colon).trim() : "";
    if (!name) {
      return { headers, error: `Line ${index + 1} needs the form "Name: value".` };
    }
    headers[name] = line.slice(colon + 1).trim();
  }
  return { headers, error: null };
}

export function formatHeaderLines(headers: Record<string, string>): string {
  return Object.entries(headers)
    .map(([name, value]) => `${name}: ${value}`)
    .join("\n");
}

export function formatBytes(length: number | null): string {
  if (length === null) return "—";
  if (length < 1024) return `${length} B`;
  if (length < 1024 * 1024) return `${(length / 1024).toFixed(1)} KB`;
  return `${(length / (1024 * 1024)).toFixed(1)} MB`;
}

export function formatClock(ms: number): string {
  const d = new Date(ms);
  const pad = (n: number, width = 2) => String(n).padStart(width, "0");
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${pad(d.getMilliseconds(), 3)}`;
}

/** Move the item at `index` by `delta` places; out-of-range moves return the list unchanged. */
export function moveItem<T>(items: readonly T[], index: number, delta: number): T[] {
  const target = index + delta;
  if (index < 0 || index >= items.length || target < 0 || target >= items.length) {
    return [...items];
  }
  const next = [...items];
  next.splice(target, 0, ...next.splice(index, 1));
  return next;
}
