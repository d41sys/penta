import { invokeNative } from "./ipc";
import { type ResolvedMessage, registerMessageAction } from "./messageActions";
import {
  buildRawRequest,
  guessScheme,
  type HeaderLine,
  headerValue,
  parseHttpUrl,
  parseRawRequest,
  toWireRequest,
  type WireRequest,
} from "./rawHttp";
import type { AuditIssue } from "./scanTasks";

export interface ScriptRecord {
  id: string;
  name: string;
  source: string;
  updatedAtMs: number;
}

/** What a script's entry function receives: one request and, when known, its response. */
export interface ScriptMessage {
  label: string;
  url: string;
  method: string;
  /** `[name, value]` pairs in wire order, repeats kept. */
  headers: HeaderLine[];
  body: string;
  response: { status: number; headers: HeaderLine[]; body: string } | null;
}

export interface ScriptRunOutput {
  output: unknown;
  durationMs: number;
}

export interface CheckRunSummary {
  id: number;
  state: "running" | "finished" | "stopped" | "failed";
  startedAtMs: number;
  finishedAtMs: number | null;
  templateIds: string[];
  hosts: string[];
  total: number;
  done: number;
  matches: number;
  error: string | null;
}

export interface CheckMatch {
  runId: number;
  templateId: string;
  templateName: string;
  severity: string;
  trafficId: number;
  method: string;
  host: string;
  path: string;
  statusCode: number;
  evidence: string;
}

export const CUSTOM_CHECK_EVENT = "penta://custom-checks";

export const SAMPLE_SCRIPT = `-- run(msg) gets the selected message and returns anything printable.
-- msg: url, method, headers, body, response (status, headers, body) or nil.
-- headers: ordered list of { name = ..., value = ... } (wire order, repeats kept);
--   iterate with ipairs (h.name, h.value). headers["Host"] reads the first value (any case);
--   headers["X-A"] = "v" replaces the first line and drops repeats (appends if absent);
--   headers["X-A"] = nil removes every line.
-- Helpers: penta.base64_encode/decode, hex_encode/decode, sha256, hmac_sha256,
-- url_encode/decode, json_encode/decode.
function run(msg)
  local out = { url = msg.url, request_bytes = #msg.body }
  if msg.response then
    out.status = msg.response.status
    out.body_sha256 = penta.sha256(msg.response.body)
  end
  return out
end
`;

function requireDesktop<T>(value: T | null): T {
  if (value === null) throw new Error("Extensions run inside Penta.app.");
  return value;
}

export async function listScripts(): Promise<ScriptRecord[]> {
  return (await invokeNative<ScriptRecord[]>("list_scripts")) ?? [];
}

export async function saveScript(
  id: string | null,
  name: string,
  source: string,
): Promise<ScriptRecord> {
  return requireDesktop(await invokeNative<ScriptRecord>("save_script", { id, name, source }));
}

export async function deleteScript(id: string): Promise<void> {
  await invokeNative("delete_script", { id });
}

export async function runScript(source: string, message: ScriptMessage): Promise<ScriptRunOutput> {
  return requireDesktop(
    await invokeNative<ScriptRunOutput>("run_script", { source, entry: "run", message }),
  );
}

function scriptMessageFrom(message: ResolvedMessage, label: string): ScriptMessage {
  const { request, response } = message;
  return {
    label,
    url: message.url,
    method: request?.method ?? "",
    headers: request?.headers ?? [],
    body: request?.body ?? "",
    response: response
      ? { status: response.statusCode, headers: response.headers, body: response.body }
      : null,
  };
}

export const SCRIPT_TARGET_EVENT = "penta:script-target";

let scriptTarget: ScriptMessage | null = null;

/** The message most recently sent with "Run script…", kept for an Extensions pane mounting later. */
export function currentScriptTarget(): ScriptMessage | null {
  return scriptTarget;
}

function setScriptTarget(message: ScriptMessage): void {
  scriptTarget = message;
  window.dispatchEvent(new CustomEvent<ScriptMessage>(SCRIPT_TARGET_EVENT, { detail: message }));
}

/** "Run script…" on any request: hand it to the Extensions pane and open it. */
export function registerRunScriptAction(openExtensions: () => void): () => void {
  return registerMessageAction({
    id: "run_script",
    label: "Run script…",
    group: "extensions",
    accepts: ({ ref, analysisOnly }) => !analysisOnly && ref.kind !== "intercept",
    run: (selection, message) => {
      const { ref } = selection;
      const label =
        ref.kind === "traffic"
          ? `#${ref.id} ${message.url}`
          : ref.kind === "raw"
            ? (ref.label ?? message.url)
            : message.url;
      setScriptTarget(scriptMessageFrom(message, label));
      openExtensions();
    },
  });
}

export async function listCheckHosts(): Promise<string[]> {
  return (await invokeNative<string[]>("list_check_hosts")) ?? [];
}

export async function startCheckRun(spec: {
  templateIds: string[];
  hosts: string[];
  limit: number;
}): Promise<CheckRunSummary> {
  return requireDesktop(await invokeNative<CheckRunSummary>("start_custom_check_run", { spec }));
}

export async function listCheckRuns(): Promise<CheckRunSummary[]> {
  return (await invokeNative<CheckRunSummary[]>("list_custom_check_runs")) ?? [];
}

export async function stopCheckRun(runId: number): Promise<void> {
  await invokeNative("stop_custom_check_run", { runId });
}

export async function listCheckResults(runId: number | null): Promise<CheckMatch[]> {
  return (await invokeNative<CheckMatch[]>("list_custom_check_results", { runId })) ?? [];
}

export async function clearCheckResults(runId: number | null): Promise<number> {
  return (await invokeNative<number>("clear_custom_check_results", { runId })) ?? 0;
}

/** One probe an active check sent from the test bench. */
interface ActiveCheckStep {
  insertionPoint: string | null;
  payload: string;
  method: string;
  url: string;
  status: number | null;
  length: number;
  matched: boolean;
  evidence: string;
  trafficId: number | null;
}

export interface ActiveCheckReport {
  baselineStatus: number | null;
  baselineMatched: boolean;
  steps: ActiveCheckStep[];
  issues: AuditIssue[];
  requestsSent: number;
}

/** A template with a top-level `active:` section sends its own requests instead of reading history. */
export function isActiveTemplate(yaml: string): boolean {
  return /^active:/m.test(yaml);
}

export async function getSampleActiveCheck(): Promise<string> {
  return requireDesktop(await invokeNative<string>("get_sample_active_check"));
}

export async function testActiveCheck(
  yamlText: string,
  request: WireRequest,
  testHeaders: string[],
): Promise<ActiveCheckReport> {
  return requireDesktop(
    await invokeNative<ActiveCheckReport>("test_active_check", { yamlText, request, testHeaders }),
  );
}

/** Bench request text: a raw HTTP request plus the origin it goes to when the request line has only a path. */
export interface BenchRequestDraft {
  raw: string;
  target: string;
}

export function benchDraftFrom(request: {
  method: string;
  url: string;
  headers: HeaderLine[];
  body: string;
}): BenchRequestDraft | null {
  const url = parseHttpUrl(request.url);
  if (!url) return null;
  return {
    raw: buildRawRequest({
      method: request.method || "GET",
      path: `${url.pathname}${url.search}`,
      hostPort: url.host,
      headers: request.headers,
      body: request.body,
    }),
    target: url.origin,
  };
}

/**
 * Throws a user-facing message when the raw request or the target origin is unusable. A blank
 * target falls back to the request's Host header.
 */
export function wireRequestFromDraft({ raw, target }: BenchRequestDraft): WireRequest {
  const { method, path, url, headers, body } = parseRawRequest(raw);
  if (url) return toWireRequest({ method, url, headers, body });
  const host = headerValue(headers, "host");
  const fallback = !target.trim() && host ? `${guessScheme(host)}://${host}` : target;
  const origin = /^https?:\/\/[^/?#\\]+(?=\/?$)/i.exec(fallback.trim())?.[0];
  const base = origin ? parseHttpUrl(origin) : null;
  if (!base || base.username || base.password) {
    throw new Error("Enter a target origin like https://example.com:8443.");
  }
  if (!path.startsWith("/")) {
    throw new Error("Start the request path with /, or include a complete HTTP or HTTPS URL.");
  }
  return toWireRequest({ method, url: `${base.origin}${path}`, headers, body });
}
