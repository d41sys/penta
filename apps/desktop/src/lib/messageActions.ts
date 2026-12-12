import { findTraffic, invokeNative } from "./ipc";
import {
  bodyBytes,
  buildRawRequest,
  buildRawResponse,
  buildTrafficUrl,
  parseHttpUrl,
  parseRawRequest,
  parseRawResponse,
  type RawRequest,
  type RawResponse,
} from "./rawHttp";
import type { PendingInterceptItem, TrafficExchangeItem } from "./types";

export type MessageRef =
  | { kind: "traffic"; id: number }
  | { kind: "intercept"; id: number }
  | { kind: "raw"; request: RawRequest; response?: RawResponse; label?: string };

export type MessageSide = "request" | "response";
export type MessageSelection = {
  ref: MessageRef;
  side: MessageSide;
  text?: string;
  analysisOnly?: boolean;
  rawText?: string;
};

export type SinkId =
  | "repeater"
  | "intruder"
  | "comparer"
  | "decoder"
  | "organizer"
  | "sequencer"
  | "scanner"
  | "csrf_poc"
  | "clickjack_poc"
  | "scope_add"
  | "scope_remove"
  | "copy_url"
  | "copy_curl"
  | "collaborator"
  | "run_script"
  | "authz"
  | "api_scan"
  | "desync_scan"
  | "param_discovery"
  | "jwt_attack"
  | "agent";

export interface ResolvedMessage {
  url: string;
  request?: RawRequest;
  response?: RawResponse;
  requestText?: string;
  responseText?: string;
}

export type CompareSlot = "left" | "right";
type ActionOptions = { slot?: CompareSlot; paneId?: string };

interface MessageAction {
  id: SinkId;
  label: string;
  /** The letter that runs it with ⌘ (Ctrl elsewhere) while a message is selected. */
  shortcut?: string;
  group: string;
  accepts: (selection: MessageSelection) => boolean;
  run: (
    selection: MessageSelection,
    message: ResolvedMessage,
    options?: ActionOptions,
  ) => void | Promise<void>;
}

const actions = new Map<SinkId, MessageAction>();

export function registerMessageAction(action: MessageAction): () => void {
  actions.set(action.id, action);
  return () => {
    if (actions.get(action.id) === action) actions.delete(action.id);
  };
}

export function messageActionsFor(selection: MessageSelection): MessageAction[] {
  return Array.from(actions.values()).filter((action) => action.accepts(selection));
}

/** The action a chord (`mod+r`, as `eventChord` writes it) runs on the selected message. */
export function messageShortcutAction(chord: string): SinkId | undefined {
  for (const action of actions.values()) {
    if (action.shortcut && chord === `mod+${action.shortcut}`) return action.id;
  }
  return undefined;
}

export function trafficMessage(id: number, side: MessageSide = "request"): MessageSelection {
  return { ref: { kind: "traffic", id }, side };
}

export function requestFromExchange(item: TrafficExchangeItem): RawRequest {
  const url = buildTrafficUrl(item);
  if (item.requestHeaders !== undefined && item.requestBody !== undefined) {
    return {
      method: item.method,
      url,
      headers: item.requestHeaders,
      body: item.requestBody,
      bodyB64: item.requestBodyB64,
    };
  }
  const request = parseRawRequest(item.requestRaw);
  return {
    method: request.method,
    url: request.url ?? url,
    headers: request.headers,
    body: request.body,
  };
}

export async function resolveMessage(
  ref: MessageRef,
  current?: { exchanges: TrafficExchangeItem[]; intercepts: PendingInterceptItem[] },
): Promise<ResolvedMessage> {
  switch (ref.kind) {
    case "raw":
      return { url: ref.request.url, request: ref.request, response: ref.response };
    case "traffic": {
      const exchange =
        current?.exchanges.find(({ id }) => id === ref.id) ?? (await findTraffic(ref.id));
      if (!exchange) throw new Error(`Traffic #${ref.id} is no longer available.`);
      const request = requestFromExchange(exchange);
      const response =
        exchange.statusCode >= 100 && exchange.responseRaw
          ? { ...parseRawResponse(exchange.responseRaw), bodyB64: exchange.responseBodyB64 }
          : undefined;
      return {
        url: request.url,
        request,
        response,
        requestText: exchange.requestRaw,
        responseText: exchange.responseRaw || undefined,
      };
    }
    case "intercept": {
      const item =
        current?.intercepts.find(({ id }) => id === ref.id) ??
        (await invokeNative<PendingInterceptItem[]>("list_pending_intercepts"))?.find(
          ({ id }) => id === ref.id,
        );
      if (!item) throw new Error(`Intercept #${ref.id} is no longer pending.`);
      const url = buildTrafficUrl(item);
      const content = { headers: item.headers, body: item.body_text ?? "", bodyB64: item.body_b64 };
      return item.phase === "request"
        ? { url, request: { ...content, method: item.method, url } }
        : { url, response: { ...content, statusCode: item.status_code } };
    }
  }
}

export async function runMessageAction(
  id: SinkId,
  selection: MessageSelection,
  options?: ActionOptions,
  resolve: (ref: MessageRef) => Promise<ResolvedMessage> = resolveMessage,
): Promise<void> {
  if (!actions.get(id)?.accepts(selection)) return;
  const message = await resolve(selection.ref);
  const action = actions.get(id);
  if (action?.accepts(selection)) {
    await action.run(selection, message, options);
  }
}

function selectedSideText(selection: MessageSelection, message: ResolvedMessage): string {
  if (selection.rawText !== undefined) return selection.rawText;
  if (selection.side === "response") {
    if (message.responseText !== undefined) return message.responseText;
    if (message.response) return buildRawResponse(message.response);
    throw new Error("This message has no captured response.");
  }
  if (message.requestText !== undefined) return message.requestText;
  const request = requireRequest(message);
  const url = parseHttpUrl(request.url);
  return buildRawRequest({
    ...request,
    path: url ? `${url.pathname}${url.search}` : request.url,
    hostPort: url?.host ?? "",
  });
}

function requireRequest(message: ResolvedMessage): RawRequest {
  if (!message.request) throw new Error("This message has no captured request.");
  return message.request;
}

function shellQuote(value: string): string {
  return `'${value.replace(/'/g, "'\\''")}'`;
}

/** The bytes as text when they are UTF-8 a shell argument can carry (no NUL), else null. */
function argumentText(bytes: Uint8Array): string | null {
  if (bytes.includes(0)) return null;
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

/** A `printf` format that writes exactly `bytes`: printable ASCII as is, the rest as octal. */
function printfBytes(bytes: Uint8Array): string {
  let format = "";
  for (const byte of bytes) {
    const safe = byte >= 0x20 && byte <= 0x7e && byte !== 0x27 && byte !== 0x5c && byte !== 0x25;
    format += safe ? String.fromCharCode(byte) : `\\${byte.toString(8).padStart(3, "0")}`;
  }
  return format;
}

/** A cURL command sending every header line in order and the exact body bytes. */
export function buildCurlCommand(request: RawRequest): string {
  const method = request.method.trim().toUpperCase();
  const parts = [
    `curl --globoff -i -X ${shellQuote(/^[A-Z][A-Z0-9-]{0,15}$/.test(method) ? method : "GET")}`,
  ];
  for (const [name, value] of request.headers) {
    const key = name.replace(/[\r\n]+/g, "").trim();
    if (!key || /^(host|content-length)$/i.test(key) || key.startsWith(":")) continue;
    const clean = value.replace(/[\r\n]+/g, " ");
    // curl drops a header given as `Name:`; `Name;` sends it empty.
    parts.push(`  -H ${shellQuote(clean === "" ? `${key};` : `${key}: ${clean}`)}`);
  }
  const bytes = bodyBytes(request);
  if (bytes.length > 0) {
    const text = argumentText(bytes);
    if (text === null) {
      parts[0] = `printf '${printfBytes(bytes)}' | ${parts[0]}`;
      parts.push("  --data-binary @-");
    } else {
      parts.push(`  --data-raw ${shellQuote(text)}`);
    }
  }
  parts.push(`  -- ${shellQuote(request.url.replace(/[\r\n]+/g, "").trim())}`);
  return parts.join(" \\\n");
}

interface WorkbenchSinks {
  openRepeater: (request: RawRequest, sourcePaneId?: string) => void;
  openComparer: (seed: Partial<Record<CompareSlot, string>>) => void;
  openDecoder: (text: string) => void;
  openIntruder: (request: RawRequest) => void;
  openSequencer: (request: RawRequest) => void;
  changeScope: (host: string, add: boolean) => void | Promise<void>;
  copyText: (text: string, notice: string) => void | Promise<void>;
}

export function registerWorkbenchMessageActions(sinks: WorkbenchSinks): () => void {
  const hasRequest = (selection: MessageSelection) =>
    !selection.analysisOnly && (selection.ref.kind !== "intercept" || selection.side === "request");
  const hasSide = ({ ref, side, rawText }: MessageSelection) =>
    side === "request" || ref.kind !== "raw" || ref.response !== undefined || rawText !== undefined;
  const registrations: MessageAction[] = [
    {
      id: "repeater",
      label: "Send to Repeater",
      shortcut: "r",
      group: "send",
      accepts: hasRequest,
      run: (_, message, options) => sinks.openRepeater(requireRequest(message), options?.paneId),
    },
    {
      id: "intruder",
      label: "Send to Intruder",
      shortcut: "i",
      group: "send",
      accepts: hasRequest,
      run: (_, message) => sinks.openIntruder(requireRequest(message)),
    },
    {
      id: "comparer",
      label: "Send to Comparer",
      group: "send",
      accepts: hasSide,
      run: (selection, message, options) =>
        sinks.openComparer({ [options?.slot ?? "left"]: selectedSideText(selection, message) }),
    },
    {
      id: "decoder",
      label: "Send to Decoder",
      group: "send",
      accepts: hasSide,
      run: (selection, message) =>
        sinks.openDecoder(selection.text || selectedSideText(selection, message)),
    },
    {
      id: "sequencer",
      label: "Send to Sequencer",
      group: "send",
      accepts: hasRequest,
      run: (_, message) => sinks.openSequencer(requireRequest(message)),
    },
  ];
  for (const [id, label, add] of [
    ["scope_add", "Add host to scope", true],
    ["scope_remove", "Remove host from scope", false],
  ] as const) {
    registrations.push({
      id,
      label,
      group: "scope",
      accepts: (selection) => !selection.analysisOnly,
      run: (_, { url }) => {
        const host = parseHttpUrl(url)?.host;
        if (!host) throw new Error("This message has no valid HTTP host.");
        return sinks.changeScope(host, add);
      },
    });
  }
  registrations.push(
    {
      id: "copy_url",
      label: "Copy URL",
      group: "copy",
      accepts: (selection) => !selection.analysisOnly,
      run: (_, { url }) => sinks.copyText(url, "URL copied"),
    },
    {
      id: "copy_curl",
      label: "Copy cURL",
      group: "copy",
      accepts: hasRequest,
      run: (_, message) => sinks.copyText(buildCurlCommand(requireRequest(message)), "cURL copied"),
    },
  );
  const unregister = registrations.map(registerMessageAction);
  return () => {
    for (const dispose of unregister) dispose();
  };
}
