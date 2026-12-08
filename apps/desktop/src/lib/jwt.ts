import { type MessageSelection, registerMessageAction } from "./messageActions";
import {
  buildRawRequest,
  guessScheme,
  parseHttpUrl,
  parseRawRequest,
  type RawRequest,
} from "./rawHttp";
import type { EndpointFinding } from "./scanTasks";

/** One forged token from native `jwt_forge`. */
interface JwtVariant {
  id: string;
  description: string;
  token: string;
}

/** Native `jwt_forge` result. */
export interface JwtForgeResult {
  variants: JwtVariant[];
  crackedSecret: string | null;
  jwksJson: string;
}

interface JwtProbeSummary {
  status: number;
  length: number;
  trafficId: number;
}

interface JwtAttackResult extends JwtVariant {
  response: JwtProbeSummary | null;
  accepted: boolean;
}

/** Native `jwt_attack` result. */
export interface JwtAttackReport {
  baseline: JwtProbeSummary | null;
  control: JwtProbeSummary | null;
  inconclusive: boolean;
  results: JwtAttackResult[];
  findings: EndpointFinding[];
  error: string | null;
}

/** Token and request handed to the Decoder's JWT attack panel. */
export interface JwtAttackSeed {
  token: string;
  request: RawRequest;
}

const JWT_PATTERN = /eyJ[\w-]*\.eyJ[\w-]*\.[\w-]*/;

function headerValue(headers: Record<string, string>, name: string): string | undefined {
  const entry = Object.entries(headers).find(([key]) => key.toLowerCase() === name);
  return entry?.[1];
}

/** The first JWT in the Authorization header, cookies, body or URL, in that order. */
export function findJwtInRequest(request: RawRequest): string | null {
  const sources = [
    headerValue(request.headers, "authorization"),
    headerValue(request.headers, "cookie"),
    request.body,
    request.url,
  ];
  for (const source of sources) {
    const match = source ? JWT_PATTERN.exec(source) : null;
    if (match) return match[0];
  }
  return null;
}

/** Parse the claim overrides textarea: blank means none; anything else must be a JSON object. */
export function parseClaimOverrides(text: string): Record<string, unknown> {
  if (text.trim() === "") return {};
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch (error) {
    throw new Error(
      `Claim overrides are not valid JSON: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new Error('Claim overrides must be a JSON object, like {"role": "admin"}.');
  }
  return value as Record<string, unknown>;
}

/** The request shape native commands expect (`WireRequest`). */
export function toWireRequest(request: RawRequest) {
  return {
    method: request.method,
    url: request.url,
    headers: request.headers,
    bodyUtf8: request.body,
  };
}

/** Split a request into the attack panel's target origin and raw request text. */
export function requestToEditor(request: RawRequest): { origin: string; raw: string } {
  const url = parseHttpUrl(request.url);
  return {
    origin: url?.origin ?? "",
    raw: buildRawRequest({
      ...request,
      path: url ? `${url.pathname}${url.search}` : request.url,
      hostPort: url?.host ?? "",
    }),
  };
}

/**
 * The request in the attack panel: an absolute request line wins, then the target origin,
 * then the Host header.
 */
export function requestFromEditor(origin: string, raw: string): RawRequest {
  const parsed = parseRawRequest(raw);
  const { method, headers, body } = parsed;
  if (parsed.url) return { method, url: parsed.url, headers, body };
  const base = parseHttpUrl(origin.trim());
  if (base) return { method, url: `${base.origin}${parsed.path}`, headers, body };
  const host = headerValue(headers, "host")?.trim();
  if (!host) throw new Error("Add the target origin (https://host) or a Host header.");
  return { method, url: `${guessScheme(host)}://${host}${parsed.path}`, headers, body };
}

let pendingSeed: JwtAttackSeed | null = null;
const seedListeners = new Set<(seed: JwtAttackSeed) => void>();

export function takePendingJwtAttack(): JwtAttackSeed | null {
  const seed = pendingSeed;
  pendingSeed = null;
  return seed;
}

export function onJwtAttackSeed(listener: (seed: JwtAttackSeed) => void): () => void {
  seedListeners.add(listener);
  return () => seedListeners.delete(listener);
}

function offerSeed(seed: JwtAttackSeed) {
  if (seedListeners.size === 0) {
    pendingSeed = seed;
    return;
  }
  for (const listener of seedListeners) listener(seed);
}

function acceptsRequest(selection: MessageSelection): boolean {
  return (
    !selection.analysisOnly &&
    (selection.ref.kind === "traffic" ||
      (selection.ref.kind === "raw" && selection.side === "request"))
  );
}

/** "Test JWT attacks": loads the request and its JWT into the Decoder's attack panel. */
export function registerJwtAttackMessageAction(openDecoder: () => void): () => void {
  return registerMessageAction({
    id: "jwt_attack",
    label: "Test JWT attacks…",
    group: "send",
    accepts: acceptsRequest,
    run: (_, message) => {
      if (!message.request) throw new Error("This message has no captured request.");
      const token = findJwtInRequest(message.request);
      if (!token) {
        throw new Error("No JWT found in the Authorization header, cookies, body or URL.");
      }
      offerSeed({ token, request: message.request });
      openDecoder();
    },
  });
}
