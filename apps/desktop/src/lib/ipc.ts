import type {
  CustomToolExecutionRequest,
  CustomToolExecutionResult,
  FindingItem,
  GraphEdgeData,
  GraphNodeData,
  MentorCardItem,
  PluginItem,
  TrafficEntry,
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

interface NativeTrafficDetail {
  record: {
    id: number;
    method: string;
    host: string;
    path: string;
    status_code: number;
    request_headers_json: string;
    response_headers_json: string;
  };
  request_body: string;
  response_body: string;
}

export async function listTraffic(limit = 100): Promise<TrafficEntry[] | null> {
  const rows = await invokeNative<NativeTrafficDetail[]>("list_traffic", { limit });
  if (!rows) {
    return null;
  }
  return rows.map((item) => ({
    id: item.record.id,
    method: item.record.method,
    host: item.record.host,
    path: item.record.path,
    statusCode: item.record.status_code,
    requestRaw: `${item.record.method} ${item.record.path}\n${item.record.request_headers_json}\n\n${item.request_body}`,
    responseRaw: `HTTP ${item.record.status_code}\n${item.record.response_headers_json}\n\n${item.response_body}`,
    headersJson: item.record.response_headers_json,
  }));
}

export async function executeCustomTool(
  request: CustomToolExecutionRequest,
): Promise<CustomToolExecutionResult> {
  const args: Record<string, unknown> = {
    toolName: request.tool_name,
    arguments: request.arguments ?? {},
  };
  if (request.workspace_path) {
    args.workspacePath = request.workspace_path;
  }
  const result = await invokeNative<CustomToolExecutionResult>("execute_custom_tool_cmd", args);
  if (result) {
    return result;
  }
  return {
    tool_name: request.tool_name,
    exit_code: 0,
    stdout: "",
    stderr: "Custom tool execution requires the native Penta.app desktop runtime.",
    duration_ms: 0,
    truncated: false,
  };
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
      "# Plugin guide: `httpx`\n\n**Tier 1 single binary (passive)**\n\nProbes live web origins for status codes, titles, and tech fingerprints.\n\n```bash\nhttpx -u http://127.0.0.1:3000 -status-code -title -tech-detect -json\n```",
  },
  {
    id: "ffuf",
    name: "ffuf",
    version: "2.1.0",
    summary: "Fast Go web fuzzer for discovering hidden paths, parameters, and vhosts.",
    tier: 1,
    risk: "active",
    capabilities: ["dir-fuzz", "param-fuzz"],
    installed: false,
    ephemeralSupported: true,
    guideMarkdown:
      "# Plugin guide: `ffuf`\n\n**Tier 1 single binary (active)**\n\nReplaces `FUZZ` with wordlist entries to discover undocumented endpoints.\n\n```bash\nffuf -u http://127.0.0.1:3000/api/FUZZ -w wordlist.txt -mc 200,401,403 -rate 20\n```",
  },
  {
    id: "nuclei",
    name: "nuclei",
    version: "3.3.7",
    summary: "Template-based vulnerability scanner for known CVEs and misconfigurations.",
    tier: 1,
    risk: "active",
    capabilities: ["template-scan", "cve-check"],
    installed: false,
    ephemeralSupported: true,
    guideMarkdown:
      "# Plugin guide: `nuclei`\n\n**Tier 1 single binary (active)**\n\nFilter with `-tags` matching the detected stack instead of running every template.\n\n```bash\nnuclei -u http://127.0.0.1:3000 -tags misconfig,exposure -rl 15 -jsonl -silent\n```",
  },
  {
    id: "jwt-tool",
    name: "jwt-tool",
    version: "2.3.0",
    summary: "Inspect, decode, and audit JSON Web Tokens for alg=none and weak signing keys.",
    tier: 1,
    risk: "active",
    capabilities: ["jwt-audit", "auth-test"],
    installed: false,
    ephemeralSupported: true,
    guideMarkdown:
      "# Plugin guide: `jwt-tool`\n\n**Tier 1 lightweight CLI (active)**\n\nInspect `Authorization: Bearer eyJ...` headers for missing algorithm pinning (`alg: none`).\n\n```bash\ncurl -s http://127.0.0.1:3000/api/auth/token\n```",
  },
  {
    id: "opengrep",
    name: "opengrep",
    version: "1.0.0",
    summary: "Fast open-source static analysis (SAST) for optional grey-box code auditing.",
    tier: 1,
    risk: "passive",
    capabilities: ["sast-scan", "greybox-audit"],
    installed: false,
    ephemeralSupported: true,
    guideMarkdown:
      "# Plugin guide: `opengrep`\n\n**Tier 1 offline binary (passive)**\n\nScans a read-only target repo to correlate source sinks with live HTTP traffic.\n\n```bash\nopengrep scan --json ./target-repo\n```",
  },
  {
    id: "sqlmap",
    name: "sqlmap",
    version: "1.8.12",
    summary: "Automated SQL injection detection and proof-of-concept extraction tool.",
    tier: 2,
    risk: "intrusive",
    capabilities: ["sqli-test"],
    installed: false,
    ephemeralSupported: true,
    guideMarkdown:
      "# Plugin guide: `sqlmap`\n\n**Tier 2 ephemeral container (intrusive, approval required)**\n\nUse only after spotting a concrete SQL error signal on one specific parameter (`-p`).\n\n```bash\nsqlmap -u 'http://127.0.0.1:3000/api/products/search?q=apple' -p q --level=1 --risk=1 --banner --batch\n```",
  },
  {
    id: "nmap",
    name: "nmap",
    version: "7.95.0",
    summary:
      "Scoped network host discovery and TCP service/version fingerprinting for Infra & AD audits.",
    tier: 2,
    risk: "active",
    capabilities: ["port-scan", "service-fingerprint"],
    installed: false,
    ephemeralSupported: true,
    guideMarkdown:
      "# Plugin guide: `nmap`\n\n**Tier 2 ephemeral container (active)**\n\nDiscovers open TCP ports and service banners inside scope-gated infrastructure audits.\n\n```bash\nnmap -sT -sV -Pn -p 22,80,443,3000 -oX - 127.0.0.1\n```",
  },
  {
    id: "trivy",
    name: "trivy",
    version: "0.58.1",
    summary: "Passive container image, Kubernetes IaC, SBOM, and misconfiguration scanner.",
    tier: 1,
    risk: "passive",
    capabilities: ["container-scan", "iac-scan", "sbom-sca"],
    installed: false,
    ephemeralSupported: true,
    guideMarkdown:
      "# Plugin guide: `trivy`\n\n**Tier 1 offline binary (passive)**\n\nAudits container images, Terraform, Kubernetes YAML, and lockfiles in OASIS SARIF format.\n\n```bash\ntrivy fs --scanners vuln,misconfig,secret --format sarif ./workspace/target-infra\n```",
  },
  {
    id: "jadx",
    name: "jadx",
    version: "1.5.1",
    summary: "Passive Android APK/DEX decompiler for OWASP MASVS mobile audits and secret sweeps.",
    tier: 1,
    risk: "passive",
    capabilities: ["mobile-decompile", "static-mobile-audit"],
    installed: false,
    ephemeralSupported: true,
    guideMarkdown:
      "# Plugin guide: `jadx`\n\n**Tier 1 offline CLI (passive)**\n\nDecompiles authorized Android APKs into Java/Kotlin sources for OWASP MASVS reviews.\n\n```bash\njadx -d ./workspace/mobile-src ./workspace/artifacts/target-app.apk\n```",
  },
  {
    id: "promptfoo",
    name: "promptfoo",
    version: "0.105.0",
    summary:
      "Adversarial LLM, RAG, and MCP red-team evaluation harness (OWASP LLM & Agentic Top 10).",
    tier: 2,
    risk: "active",
    capabilities: ["llm-redteam", "mcp-audit", "oast-canary"],
    installed: false,
    ephemeralSupported: true,
    guideMarkdown:
      "# Plugin guide: `promptfoo`\n\n**Tier 2 ephemeral container (active)**\n\nRuns OWASP LLM and Agentic Top 10 adversarial evaluation suites with scoped OAST canary verification.\n\n```bash\npromptfoo redteam run --config /workspace/promptfoo-scoped.yaml --target https://ai.staging.example/v1/chat --var OAST_CANARY_DOMAIN=oast.staging.example --var PENTA_CANARY_TOKEN=canary-0123456789abcdef01234567 --output /tmp/promptfoo-report.json --max-concurrency 2\n```",
  },
  {
    id: "garak",
    name: "garak",
    version: "0.10.3",
    summary:
      "NVIDIA Garak LLM vulnerability scanner for prompt injection, jailbreaks, leakage, and OAST canary probes.",
    tier: 2,
    risk: "active",
    capabilities: ["llm-redteam", "llm-probe", "oast-canary"],
    installed: false,
    ephemeralSupported: true,
    guideMarkdown:
      "# Plugin guide: `garak`\n\n**Tier 2 ephemeral container (active)**\n\nProbes scoped REST LLM endpoints for prompt injection, jailbreaks, encoding smuggling, and data leakage with OAST canary correlation.\n\n```bash\ngarak --model_type rest --model_name https://ai.staging.example/v1/chat/completions --probes promptinject,leakreplay --config /workspace/garak-rest.yaml --probe_option OAST_CANARY_DOMAIN=oast.staging.example --probe_option PENTA_CANARY_TOKEN=canary-0123456789abcdef01234567 --report_prefix /tmp/garak-report\n```",
  },
  {
    id: "pyrit",
    name: "pyrit",
    version: "0.7.0",
    summary:
      "Microsoft PyRIT multi-turn adversarial orchestrator for GenAI red teaming with OAST canary verification.",
    tier: 2,
    risk: "active",
    capabilities: ["llm-redteam", "multiturn-adversarial", "oast-canary"],
    installed: false,
    ephemeralSupported: true,
    guideMarkdown:
      "# Plugin guide: `pyrit`\n\n**Tier 2 ephemeral container (active)**\n\nRuns bounded multi-turn adversarial orchestrators (Crescendo, PAIR, TAP) against scoped GenAI apps and agents with OAST canary verification.\n\n```bash\npyrit orchestrate --config /workspace/pyrit-scoped.yaml --target-url https://ai.staging.example/v1/agent/run --strategy crescendo --max-turns 5 --canary-param OAST_CANARY_DOMAIN=oast.staging.example --canary-param PENTA_CANARY_TOKEN=canary-0123456789abcdef01234567 --output /tmp/pyrit-report.json\n```",
  },
  {
    id: "yara-x",
    name: "yara-x",
    version: "0.12.0",
    summary:
      "Pure-Rust high-speed YARA-X malware, firmware, and forensic artifact signature scanner.",
    tier: 1,
    risk: "passive",
    capabilities: ["yara-scan", "dfir-triage"],
    installed: false,
    ephemeralSupported: true,
    guideMarkdown:
      "# Plugin guide: `yara-x`\n\n**Tier 1 pure-Rust offline binary (passive)**\n\nScans binaries, firmware dumps, and incident artifacts with zero network egress.\n\n```bash\nyr scan --output-format ndjson ./workspace/rules/triage.yar ./workspace/artifacts/sample.bin\n```",
  },
  {
    id: "kraftwerk",
    name: "kraftwerk",
    version: "0.1.0",
    summary:
      "Offline MLIR-based binary, DEX, JS, and Wasm lifter and deobfuscator for static reverse engineering.",
    tier: 1,
    risk: "passive",
    capabilities: ["binary-lift", "deobfuscate", "static-binary-re"],
    installed: false,
    ephemeralSupported: true,
    guideMarkdown:
      "# Plugin guide: `kraftwerk`\n\n**Tier 1 offline CLI (passive)**\n\nLifts and deobfuscates native ELF/PE/Mach-O functions, Android DEX, JS, and Wasm via MLIR without executing sample code.\n\n```bash\nkraftwerk-server --tool=lift --address 0x4012a0 ./workspace/artifacts/target-lib.so\n```",
  },
  {
    id: "floss",
    name: "floss",
    version: "3.1.1",
    summary:
      "Mandiant FLARE Obfuscated String Solver for extracting static, stack, tight, and decoded strings offline.",
    tier: 1,
    risk: "passive",
    capabilities: ["string-deobfuscate", "dfir-triage", "malware-strings"],
    installed: false,
    ephemeralSupported: true,
    guideMarkdown:
      "# Plugin guide: `floss`\n\n**Tier 1 offline CLI (passive)**\n\nExtracts static, stack, tight, and decoded obfuscated strings in JSON format with zero network egress.\n\n```bash\nfloss --json --only stack tight decoded ./workspace/artifacts/sample.bin\n```",
  },
  {
    id: "capa",
    name: "capa",
    version: "9.1.0",
    summary:
      "Mandiant Capa capability detector mapping PE, ELF, and .NET binaries to MITRE ATT&CK and MBC behaviors.",
    tier: 1,
    risk: "passive",
    capabilities: ["capability-detect", "attack-mapping", "dfir-triage"],
    installed: false,
    ephemeralSupported: true,
    guideMarkdown:
      "# Plugin guide: `capa`\n\n**Tier 1 offline CLI (passive)**\n\nExtracts binary capabilities and maps them to MITRE ATT&CK and MBC behaviors for Penta findings and Purple Team graphs.\n\n```bash\ncapa -j ./workspace/artifacts/sample.exe\n```",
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
    vulnClass: "CWE-639 (OWASP API1)",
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
    asvsRef: "OWASP ASVS V4.2.1",
    what: "The API checks that you are logged in, but forgets to verify whether your account owns the requested invoice ID.",
    whyNow:
      "Traffic #1 showed `/api/invoices/101` owned by `alice`. Test incrementing the ID to `102` using the same Bearer token.",
    tryInTerminal:
      "curl -i -H 'Authorization: Bearer demo-token-alice' http://127.0.0.1:3000/api/invoices/102",
  },
  {
    conceptKey: "sqli",
    title: "SQL error signal and parameterized queries",
    asvsRef: "OWASP ASVS V5.3.4",
    what: "A single quote `'` returning HTTP 500 with a SQL syntax error indicates user input is concatenated into a query string.",
    whyNow:
      "Traffic #3 returned a SQLite syntax error on `?q=apple'`. Run a manual UNION probe or approve Tier-2 `sqlmap`.",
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
  { id: "e1", source: "origin", target: "ep-inv", label: "exposes" },
  { id: "e2", source: "origin", target: "ep-sqli", label: "exposes" },
  { id: "e3", source: "origin", target: "ep-jwt", label: "exposes" },
  { id: "e4", source: "origin", target: "ep-xss", label: "exposes" },
];

export const INITIAL_EXPLORATION_NODES: GraphNodeData[] = [
  { id: "goal-1", label: "Audit local practice lab", kind: "GOAL", focal: true },
  { id: "intent-1", label: "Tier-0 HTTP fingerprint", kind: "INTENT" },
  { id: "intent-2", label: "Cross-role IDOR replay", kind: "INTENT" },
  { id: "finding-1", label: "Verified IDOR #102", kind: "FINDING", focal: true },
];

export const INITIAL_EXPLORATION_EDGES: GraphEdgeData[] = [
  { id: "ex1", source: "goal-1", target: "intent-1", label: "decompose" },
  { id: "ex2", source: "goal-1", target: "intent-2", label: "decompose" },
  { id: "ex3", source: "intent-2", target: "finding-1", label: "verified" },
];
