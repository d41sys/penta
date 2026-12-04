import type {
  FindingItem,
  GraphEdgeData,
  GraphNodeData,
  MentorCardItem,
  PluginItem,
  TrafficExchangeItem,
} from "./types";

declare global {
  interface Window {
    __TAURI_INTERNALS__?: unknown;
  }
}

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && Boolean(window.__TAURI_INTERNALS__);
}

export async function invokeNative<T>(
  command: string,
  args?: Record<string, unknown>,
): Promise<T | null> {
  if (!isTauriRuntime()) {
    return null;
  }
  const { invoke } = await import("@tauri-apps/api/core");
  return invoke<T>(command, args);
}

export async function listenNative<T>(
  eventName: string,
  handler: (payload: T) => void,
): Promise<() => void> {
  if (!isTauriRuntime()) {
    return () => {};
  }
  const { listen } = await import("@tauri-apps/api/event");
  const unlisten = await listen<T>(eventName, (event) => {
    handler(event.payload);
  });
  return unlisten;
}

export const STARTER_PLUGINS: PluginItem[] = [
  {
    id: "httpx",
    name: "httpx",
    version: "1.6.10",
    summary: "Fast HTTP prober for status codes, titles, TLS info, and tech detection.",
    tier: 1,
    risk: "passive",
    capabilities: ["http-probe", "tech-detect"],
    installed: false,
    ephemeralSupported: true,
    guideMarkdown:
      "# Plugin Guide: `httpx`\n\n**Tier 1 · Single Go Binary (~15 MB) · Passive**\n\nProbes live web origins for status codes, titles, and tech fingerprints.\n\n```bash\nhttpx -u http://127.0.0.1:3000 -status-code -title -tech-detect\n```",
  },
  {
    id: "ffuf",
    name: "ffuf",
    version: "2.1.0",
    summary: "Fast Go web fuzzer for hidden routes, parameters, and vhosts.",
    tier: 1,
    risk: "active",
    capabilities: ["dir-fuzz", "param-fuzz"],
    installed: false,
    ephemeralSupported: true,
    guideMarkdown:
      "# Plugin Guide: `ffuf`\n\n**Tier 1 · Single Go Binary (~10 MB) · Active**\n\nReplaces `FUZZ` with wordlist entries to discover undocumented endpoints.\n\n```bash\nffuf -u http://127.0.0.1:3000/api/FUZZ -w wordlist.txt -mc 200,401,403\n```",
  },
  {
    id: "jwt-tool",
    name: "jwt-tool",
    version: "2.3.0",
    summary: "Inspect and audit JWT headers for alg=none and weak signing keys.",
    tier: 1,
    risk: "active",
    capabilities: ["jwt-audit", "auth-test"],
    installed: false,
    ephemeralSupported: true,
    guideMarkdown:
      "# Plugin Guide: `jwt-tool`\n\n**Tier 1 · Lightweight CLI · Active**\n\nInspect `Authorization: Bearer eyJ...` headers for missing algorithm pinning (`alg: none`).\n\n```bash\ncurl -s http://127.0.0.1:3000/api/auth/token\n```",
  },
  {
    id: "nuclei",
    name: "nuclei",
    version: "3.3.7",
    summary: "Template-based scanner for known CVEs and misconfigurations.",
    tier: 1,
    risk: "active",
    capabilities: ["template-scan", "cve-check"],
    installed: false,
    ephemeralSupported: true,
    guideMarkdown:
      "# Plugin Guide: `nuclei`\n\n**Tier 1 · Single Go Binary (~25 MB) · Active**\n\nAlways filter with `-tags` matching the detected stack instead of running every template.\n\n```bash\nnuclei -u http://127.0.0.1:3000 -tags misconfig -jsonl\n```",
  },
  {
    id: "opengrep",
    name: "opengrep",
    version: "1.0.0",
    summary: "Offline static analysis (SAST) for optional grey-box code auditing.",
    tier: 1,
    risk: "passive",
    capabilities: ["sast-scan", "greybox-audit"],
    installed: false,
    ephemeralSupported: true,
    guideMarkdown:
      "# Plugin Guide: `opengrep`\n\n**Tier 1 · Offline Binary · Passive**\n\nScans a read-only target repo to correlate source sinks with live HTTP traffic.\n\n```bash\nopengrep scan --json ./target-repo\n```",
  },
  {
    id: "sqlmap",
    name: "sqlmap",
    version: "1.8.12",
    summary: "Automated SQLi verification in an ephemeral thin container.",
    tier: 2,
    risk: "intrusive",
    capabilities: ["sqli-test"],
    installed: false,
    ephemeralSupported: true,
    guideMarkdown:
      "# Plugin Guide: `sqlmap`\n\n**Tier 2 · Ephemeral Container · Intrusive (Approval Required)**\n\nUse only after spotting a concrete SQL error signal on one specific parameter (`-p`).\n\n```bash\nsqlmap -u 'http://127.0.0.1:3000/api/products/search?q=apple' -p q --level=1 --risk=1 --banner --batch\n```",
  },
];

export const LAB_SAMPLE_TRAFFIC: TrafficExchangeItem[] = [
  {
    id: 1,
    method: "GET",
    host: "127.0.0.1:3000",
    path: "/api/invoices/101",
    statusCode: 200,
    requestRaw:
      "GET /api/invoices/101 HTTP/1.1\nHost: 127.0.0.1:3000\nAuthorization: Bearer demo-token-alice",
    responseRaw:
      'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"id":101,"owner":"alice","amount":42}',
  },
  {
    id: 2,
    method: "GET",
    host: "127.0.0.1:3000",
    path: "/api/invoices/102",
    statusCode: 200,
    requestRaw:
      "GET /api/invoices/102 HTTP/1.1\nHost: 127.0.0.1:3000\nAuthorization: Bearer demo-token-alice",
    responseRaw:
      'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"id":102,"owner":"bob","amount":9900,"flag":"PENTA{idor_verified_102}"}',
  },
  {
    id: 3,
    method: "GET",
    host: "127.0.0.1:3000",
    path: "/api/products/search?q=apple'",
    statusCode: 500,
    requestRaw: "GET /api/products/search?q=apple' HTTP/1.1\nHost: 127.0.0.1:3000",
    responseRaw:
      'HTTP/1.1 500 Internal Server Error\n\n{"error":"SQL syntax error: unrecognized token"}',
  },
];

export const LAB_SAMPLE_FINDINGS: FindingItem[] = [
  {
    id: "F-001",
    title: "Broken Object Level Authorization (IDOR) on /api/invoices/{id}",
    severity: "high",
    vulnClass: "CWE-639 · OWASP API1",
    status: "verified",
    assetId: "endpoint:/api/invoices/102",
    summary:
      "Alice's Bearer token retrieved Bob's invoice #102 with no server-side ownership check.",
    pocCurl:
      "curl -sS -i -H 'Authorization: Bearer demo-token-alice' 'http://127.0.0.1:3000/api/invoices/102'",
  },
  {
    id: "F-002",
    title: "SQL Injection in /api/products/search?q=",
    severity: "critical",
    vulnClass: "CWE-89",
    status: "verified",
    assetId: "endpoint:/api/products/search",
    summary:
      "Query parameter `q` is concatenated directly into SQLite, allowing UNION SELECT extraction.",
    pocCurl:
      "curl -sS -i 'http://127.0.0.1:3000/api/products/search?q=x%27%20UNION%20SELECT%20key_name,value%20FROM%20secrets--'",
  },
];

export const LAB_SAMPLE_MENTOR: MentorCardItem[] = [
  {
    conceptKey: "idor",
    title: "Broken Object Level Authorization (IDOR)",
    asvsRef: "OWASP ASVS V4.2.1 · API1",
    what: "The API checks that you are logged in, but forgets to verify whether your account owns the requested invoice ID.",
    whyNow:
      "Traffic #1 showed `/api/invoices/101` owned by `alice`. Test incrementing the ID to `102` using the same Bearer token.",
    tryInTerminal:
      "curl -i -H 'Authorization: Bearer demo-token-alice' http://127.0.0.1:3000/api/invoices/102",
  },
  {
    conceptKey: "sqli",
    title: "SQL Error Signal & Parameterized Queries",
    asvsRef: "OWASP ASVS V5.3.4 · CWE-89",
    what: "A single quote `'` returning HTTP 500 with a SQL syntax error indicates user input is being concatenated into a query string.",
    whyNow:
      "Traffic #3 returned a SQLite syntax error on `?q=apple'`. Either run a manual UNION probe or approve Tier-2 `sqlmap`.",
    tryInTerminal: "curl -s 'http://127.0.0.1:3000/api/products/search?q=apple%27'",
  },
];

export const INITIAL_ASSET_NODES: GraphNodeData[] = [
  { id: "origin", label: "http://127.0.0.1:3000", kind: "ORIGIN", focal: true },
  { id: "ep-inv", label: "GET /api/invoices/{id}", kind: "ENDPOINT" },
  { id: "ep-sqli", label: "GET /api/products/search", kind: "ENDPOINT" },
  { id: "ep-jwt", label: "GET /api/admin/flag", kind: "ENDPOINT" },
  { id: "ep-xss", label: "GET /search?q=", kind: "ENDPOINT" },
];

export const INITIAL_ASSET_EDGES: GraphEdgeData[] = [
  { id: "e1", source: "origin", target: "ep-inv", label: "EXPOSES" },
  { id: "e2", source: "origin", target: "ep-sqli", label: "EXPOSES" },
  { id: "e3", source: "origin", target: "ep-jwt", label: "EXPOSES" },
  { id: "e4", source: "origin", target: "ep-xss", label: "EXPOSES" },
];

export const INITIAL_EXPLORATION_NODES: GraphNodeData[] = [
  { id: "goal-1", label: "Audit Local Practice Lab", kind: "GOAL", focal: true },
  { id: "intent-1", label: "Tier-0 HTTP Fingerprint", kind: "INTENT" },
  { id: "intent-2", label: "Cross-Role IDOR Replay", kind: "INTENT" },
  { id: "finding-1", label: "Verified: IDOR #102", kind: "FINDING", focal: true },
];

export const INITIAL_EXPLORATION_EDGES: GraphEdgeData[] = [
  { id: "ex1", source: "goal-1", target: "intent-1", label: "DECOMPOSE" },
  { id: "ex2", source: "goal-1", target: "intent-2", label: "DECOMPOSE" },
  { id: "ex3", source: "intent-2", target: "finding-1", label: "VERIFIED" },
];
