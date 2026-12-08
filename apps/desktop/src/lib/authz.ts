import { invokeNative } from "./ipc";
import { type MessageSelection, registerMessageAction } from "./messageActions";

export type AuthzVerdict = "bypassed" | "enforced" | "uncertain";
interface AuthzIdentity {
  name: string;
  headers: Record<string, string>;
}
interface AuthzConfig {
  identities: AuthzIdentity[];
  testUnauthenticated: boolean;
  /** Empty means ["Cookie", "Authorization"]. */
  sessionHeaders: string[];
  /** Case-insensitive text in the body or Location that means "refused". */
  enforcedMarkers: string[];
  /** 0..1 */
  similarityThreshold: number;
  /** false: only GET/HEAD/OPTIONS are replayed. */
  includeUnsafeMethods: boolean;
}
export type VaultRole = "user_a" | "user_b" | "admin" | "anon";
export interface AuthzSettings {
  config: AuthzConfig;
  vaultRoles: VaultRole[];
  live: boolean;
}
export interface AuthzVariant {
  identity: string;
  status: number;
  length: number;
  similarity: number;
  verdict: AuthzVerdict;
  trafficId: number;
}
export interface AuthzResult {
  originalTrafficId: number | null;
  method: string;
  url: string;
  originalStatus: number;
  originalLength: number;
  variants: AuthzVariant[];
  checkedAtMs: number;
}
export interface AuthzRunSummary {
  id: number;
  state: "running" | "finished" | "stopped";
  total: number;
  done: number;
  tested: number;
  startedAtMs: number;
  finishedAtMs: number | null;
}
/** Empty `trafficIds` means the newest `limit` proxy exchanges, optionally only `hosts`. */
export interface AuthzRunSpec {
  trafficIds: number[];
  hosts: string[];
  limit: number;
}

export const AUTHZ_EVENT = "penta://authz";
export type AuthzEvent =
  | { kind: "run"; run: AuthzRunSummary }
  | { kind: "result"; result: AuthzResult }
  | { kind: "cleared" };

export const VAULT_ROLES: VaultRole[] = ["user_a", "user_b", "admin", "anon"];
export const DEFAULT_SESSION_HEADERS = ["Cookie", "Authorization"];
export const MAX_RESULTS = 2000;

export function defaultAuthzSettings(): AuthzSettings {
  return {
    config: {
      identities: [],
      testUnauthenticated: false,
      sessionHeaders: [],
      enforcedMarkers: [],
      similarityThreshold: 0.9,
      includeUnsafeMethods: false,
    },
    vaultRoles: [],
    live: false,
  };
}

export const getAuthzSettings = () => invokeNative<AuthzSettings>("get_authz_settings");
export const saveAuthzSettings = (settings: AuthzSettings) =>
  invokeNative<AuthzSettings>("save_authz_settings", { settings });
export const startAuthzRun = (spec: AuthzRunSpec) =>
  invokeNative<number>("start_authz_run", { spec });
export const stopAuthzRun = (runId: number) => invokeNative<void>("stop_authz_run", { runId });
export const listAuthzRuns = () => invokeNative<AuthzRunSummary[]>("list_authz_runs");
export const listAuthzResults = () => invokeNative<AuthzResult[]>("list_authz_results");
export const clearAuthzResults = () => invokeNative<void>("clear_authz_results");

/** Non-empty trimmed lines. */
export function parseLines(text: string): string[] {
  return text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
}

/** `Name: value` lines to a header map; lines without a name and a colon are returned as rejected. */
export function parseHeaderLines(text: string): {
  headers: Record<string, string>;
  rejected: string[];
} {
  const headers: Record<string, string> = {};
  const rejected: string[] = [];
  for (const line of parseLines(text)) {
    const colon = line.indexOf(":");
    const name = colon > 0 ? line.slice(0, colon).trim() : "";
    if (!name || /\s/.test(name)) {
      rejected.push(line);
      continue;
    }
    headers[name] = line.slice(colon + 1).trim();
  }
  return { headers, rejected };
}

export function formatHeaderLines(headers: Record<string, string>): string {
  return Object.entries(headers)
    .map(([name, value]) => `${name}: ${value}`)
    .join("\n");
}

/** Editable form state: header maps and lists are kept as text while the user types. */
export interface AuthzForm {
  identities: { name: string; headersText: string }[];
  vaultRoles: VaultRole[];
  testUnauthenticated: boolean;
  sessionHeadersText: string;
  markersText: string;
  similarityThreshold: number;
  includeUnsafeMethods: boolean;
  live: boolean;
}

export function formFromSettings({ config, vaultRoles, live }: AuthzSettings): AuthzForm {
  return {
    identities: config.identities.map(({ name, headers }) => ({
      name,
      headersText: formatHeaderLines(headers),
    })),
    vaultRoles,
    testUnauthenticated: config.testUnauthenticated,
    sessionHeadersText: config.sessionHeaders.join("\n"),
    markersText: config.enforcedMarkers.join("\n"),
    similarityThreshold: config.similarityThreshold,
    includeUnsafeMethods: config.includeUnsafeMethods,
    live,
  };
}

/** Settings from the form, or the problems that stop it from being saved. */
export function settingsFromForm(form: AuthzForm): { settings: AuthzSettings; errors: string[] } {
  const errors: string[] = [];
  const seen = new Set<string>();
  const identities = form.identities.map(({ name, headersText }, index) => {
    const label = name.trim() || `Identity ${index + 1}`;
    const { headers, rejected } = parseHeaderLines(headersText);
    if (!name.trim()) errors.push(`${label} needs a name.`);
    else if (seen.has(name.trim().toLowerCase())) errors.push(`${label} is listed twice.`);
    seen.add(name.trim().toLowerCase());
    if (Object.keys(headers).length === 0) errors.push(`${label} has no headers.`);
    for (const line of rejected) errors.push(`${label}: "${line}" is not a Name: value header.`);
    return { name: name.trim(), headers };
  });
  const threshold = form.similarityThreshold;
  if (!Number.isFinite(threshold) || threshold < 0 || threshold > 1) {
    errors.push("Similarity threshold must be between 0 and 1.");
  }
  return {
    settings: {
      config: {
        identities,
        testUnauthenticated: form.testUnauthenticated,
        sessionHeaders: parseLines(form.sessionHeadersText),
        enforcedMarkers: parseLines(form.markersText),
        similarityThreshold: threshold,
        includeUnsafeMethods: form.includeUnsafeMethods,
      },
      vaultRoles: form.vaultRoles,
      live: form.live,
    },
    errors,
  };
}

const VERDICT_RANK: Record<AuthzVerdict, number> = { enforced: 0, uncertain: 1, bypassed: 2 };

/** The most serious verdict across a result's identities; null when nothing was replayed. */
export function worstVerdict(result: AuthzResult): AuthzVerdict | null {
  let worst: AuthzVerdict | null = null;
  for (const { verdict } of result.variants) {
    if (worst === null || VERDICT_RANK[verdict] > VERDICT_RANK[worst]) worst = verdict;
  }
  return worst;
}

/** Results counted by their worst verdict. */
export function verdictCounts(results: AuthzResult[]): Record<AuthzVerdict, number> {
  const counts: Record<AuthzVerdict, number> = { bypassed: 0, enforced: 0, uncertain: 0 };
  for (const result of results) {
    const worst = worstVerdict(result);
    if (worst) counts[worst] += 1;
  }
  return counts;
}

function resultHost(url: string): string {
  try {
    return new URL(url).host;
  } catch {
    return "";
  }
}

export type AuthzSort = "newest" | "verdict" | "host";

/**
 * Results where any identity got `verdict` (or all) and whose method, URL or identity names
 * contain `text`, ordered by `sort`.
 */
export function filterResults(
  results: AuthzResult[],
  verdict: AuthzVerdict | "all",
  text: string,
  sort: AuthzSort = "newest",
): AuthzResult[] {
  const needle = text.trim().toLowerCase();
  const kept = results.filter(
    (result) =>
      (verdict === "all" || result.variants.some((variant) => variant.verdict === verdict)) &&
      (!needle ||
        `${result.method} ${result.url}`.toLowerCase().includes(needle) ||
        result.variants.some(({ identity }) => identity.toLowerCase().includes(needle))),
  );
  const newest = (a: AuthzResult, b: AuthzResult) => b.checkedAtMs - a.checkedAtMs;
  if (sort === "verdict") {
    const rank = (result: AuthzResult) => {
      const worst = worstVerdict(result);
      return worst ? VERDICT_RANK[worst] : -1;
    };
    return kept.sort((a, b) => rank(b) - rank(a) || newest(a, b));
  }
  if (sort === "host") {
    return kept.sort((a, b) => resultHost(a.url).localeCompare(resultHost(b.url)) || newest(a, b));
  }
  return kept.sort(newest);
}

/** Identity names across results, in the order they first appear: one table column each. */
export function identityColumns(results: AuthzResult[]): string[] {
  const names = new Set<string>();
  for (const result of results) for (const { identity } of result.variants) names.add(identity);
  return Array.from(names);
}

export function upsertRun(runs: AuthzRunSummary[], run: AuthzRunSummary): AuthzRunSummary[] {
  const index = runs.findIndex(({ id }) => id === run.id);
  if (index < 0) return [run, ...runs];
  const next = runs.slice();
  next[index] = run;
  return next;
}

/**
 * "Check authorization": replays the selected history request as each configured identity and
 * opens the Authorization pane. `notify` reports the started run or why it could not start.
 */
export function registerAuthzMessageAction(
  openAuthz: () => void,
  notify: (text: string, tone?: "info" | "error") => void,
): () => void {
  return registerMessageAction({
    id: "authz",
    label: "Check authorization",
    group: "send",
    accepts: (selection: MessageSelection) =>
      !selection.analysisOnly && selection.ref.kind === "traffic",
    run: async (selection) => {
      if (selection.ref.kind !== "traffic") return;
      try {
        const runId = await startAuthzRun({ trafficIds: [selection.ref.id], hosts: [], limit: 1 });
        if (runId === null) {
          notify("Authorization checks run in the desktop app.", "error");
          return;
        }
        notify(`Checking authorization for request #${selection.ref.id}`);
        openAuthz();
      } catch (err) {
        notify(`Authorization check did not start: ${String(err)}`, "error");
        openAuthz();
      }
    },
  });
}
