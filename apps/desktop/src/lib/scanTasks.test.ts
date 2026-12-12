import { afterEach, describe, expect, it, vi } from "vitest";
import { type MessageSelection, messageActionsFor } from "./messageActions";
import type { RawRequest } from "./rawHttp";
import {
  apiSpecFileProblem,
  appendEndpointFinding,
  defaultSpec,
  type EndpointFinding,
  evidenceSnippets,
  filterTasks,
  onScanDraft,
  parseSeeds,
  progressPercent,
  registerApiScanMessageAction,
  registerDesyncScanMessageAction,
  registerParamDiscoveryMessageAction,
  type ScanTaskSpec,
  type ScanTaskSummary,
  scanDraftProblem,
  takePendingScanDraft,
  upsertTask,
} from "./scanTasks";

function task(id: number, patch: Partial<ScanTaskSummary> = {}): ScanTaskSummary {
  return {
    id,
    name: `Scan ${id}`,
    kind: "crawl_and_audit",
    state: "finished",
    createdAtMs: 0,
    finishedAtMs: null,
    pagesCrawled: 0,
    pathsFound: 0,
    itemsTotal: 0,
    itemsDone: 0,
    requestsSent: 0,
    currentUrl: null,
    issueCounts: {},
    error: null,
    ...patch,
  };
}

describe("parseSeeds", () => {
  it("keeps http(s) URLs once, adds a scheme to bare hosts and reports the rest", () => {
    const { seeds, rejected } = parseSeeds(
      "https://a.test/\nhttps://a.test/\n  b.test/login , ftp://c.test/\nhttp://[bad\n\n",
    );
    expect(seeds).toEqual(["https://a.test/", "https://b.test/login"]);
    expect(rejected).toEqual(["ftp://c.test/", "http://[bad"]);
  });
});

describe("task list helpers", () => {
  it("filters by running state and by name, kind or state text", () => {
    const tasks = [
      task(1, { name: "nightly", state: "auditing" }),
      task(2, { name: "login form", kind: "audit", state: "paused" }),
      task(3, { name: "docs", kind: "crawl" }),
    ];
    expect(filterTasks(tasks, "", "running").map((t) => t.id)).toEqual([1, 2]);
    expect(filterTasks(tasks, "", "done").map((t) => t.id)).toEqual([3]);
    expect(filterTasks(tasks, "crawl and", "all").map((t) => t.id)).toEqual([1]);
    expect(filterTasks(tasks, "LOGIN", "all").map((t) => t.id)).toEqual([2]);
  });

  it("replaces a task's summary in place and keeps newest first", () => {
    const list = upsertTask([task(1), task(3)], task(2));
    expect(list.map((t) => t.id)).toEqual([3, 2, 1]);
    expect(upsertTask(list, task(2, { name: "renamed" })).find((t) => t.id === 2)?.name).toBe(
      "renamed",
    );
  });

  it("reports progress only for running tasks", () => {
    expect(progressPercent(task(1, { state: "auditing", itemsTotal: 4, itemsDone: 1 }))).toBe(25);
    expect(progressPercent(task(1, { state: "crawling" }))).toBe(0);
    expect(progressPercent(task(1, { state: "stopped", itemsTotal: 4, itemsDone: 1 }))).toBe(100);
  });
});

describe("evidenceSnippets", () => {
  it("returns context around each found needle and skips missing ones", () => {
    const body = `${"x".repeat(100)}root:x:0:0:root${"y".repeat(5)}`;
    expect(evidenceSnippets(body, ["root:x:0:0:", "absent"], 4)).toEqual([
      { before: "…xxxx", match: "root:x:0:0:", after: "root…" },
    ]);
  });
});

describe("API scan drafts", () => {
  it("defaults to safe methods only, both probes on and no active audit", () => {
    expect(defaultSpec("api").api).toEqual({
      spec: "",
      baseUrl: "",
      headers: [],
      includeUnsafeMethods: false,
      probeCors: true,
      probeGraphql: true,
      activeAudit: false,
    });
  });

  it("needs a definition or selected requests, and ignores seeds", () => {
    const empty = defaultSpec("api");
    expect(scanDraftProblem(empty, 3)).not.toBeNull();
    expect(scanDraftProblem({ ...empty, api: { ...empty.api, spec: "openapi: 3.0.0" } }, 0)).toBe(
      null,
    );
    expect(scanDraftProblem({ ...empty, trafficIds: [7] }, 0)).toBeNull();
    expect(
      scanDraftProblem(
        { ...empty, trafficIds: [7], api: { ...empty.api, baseUrl: "api.test" } },
        0,
      ),
    ).toMatch(/http/);
  });

  it("keeps the existing rules for other scan types", () => {
    expect(scanDraftProblem(defaultSpec("crawl"), 0)).not.toBeNull();
    expect(scanDraftProblem(defaultSpec("crawl"), 1)).toBeNull();
    expect(scanDraftProblem(defaultSpec("audit"), 5)).not.toBeNull();
    expect(scanDraftProblem({ ...defaultSpec("audit"), trafficIds: [1] }, 0)).toBeNull();
  });

  it("accepts definition files up to 2 MiB with a known extension", () => {
    expect(apiSpecFileProblem({ name: "Petstore.YAML", size: 2 * 1024 * 1024 })).toBeNull();
    expect(apiSpecFileProblem({ name: "schema.graphql", size: 10 })).toBeNull();
    expect(apiSpecFileProblem({ name: "big.json", size: 2 * 1024 * 1024 + 1 })).toMatch(/2 MiB/);
    expect(apiSpecFileProblem({ name: "notes.txt", size: 10 })).toMatch(/notes\.txt/);
  });
});

describe("request smuggling drafts", () => {
  it("defaults to an 8 s timeout with every probe on", () => {
    expect(defaultSpec("desync").desync).toEqual({
      timeoutMs: 8000,
      probeClTe: true,
      probeTeCl: true,
      probeCl0: true,
    });
  });

  it("needs selected requests, a timeout of at least 1 s and one probe", () => {
    const empty = defaultSpec("desync");
    expect(scanDraftProblem(empty, 3)).toBe("Select requests to scan first.");
    const selected = { ...empty, trafficIds: [4] };
    expect(scanDraftProblem(selected, 0)).toBeNull();
    expect(
      scanDraftProblem({ ...selected, desync: { ...selected.desync, timeoutMs: 999 } }, 0),
    ).toMatch(/1000 ms/);
    expect(
      scanDraftProblem(
        {
          ...selected,
          desync: { ...selected.desync, probeClTe: false, probeTeCl: false, probeCl0: false },
        },
        0,
      ),
    ).toMatch(/probe/);
  });
});

describe("parameter discovery drafts", () => {
  it("defaults to every location, the built-in list, batches of 48 and 3000 requests", () => {
    expect(defaultSpec("param_discovery").params).toEqual({
      query: true,
      headers: true,
      body: true,
      extraWords: [],
      batchSize: 48,
      maxRequests: 3000,
    });
  });

  it("needs selected requests, one location and batch/request limits in range", () => {
    const empty = defaultSpec("param_discovery");
    expect(scanDraftProblem(empty, 3)).toBe("Select requests to scan first.");
    const selected = {
      ...empty,
      requests: [{ method: "GET", url: "https://a.test/", headers: [], body: "" }],
    };
    expect(scanDraftProblem(selected, 0)).toBeNull();
    const withParams = (patch: Partial<ScanTaskSpec["params"]>) =>
      scanDraftProblem({ ...selected, params: { ...selected.params, ...patch } }, 0);
    expect(withParams({ query: false, headers: false, body: false })).toMatch(/at least one/);
    expect(withParams({ query: false, headers: false })).toBeNull();
    expect(withParams({ batchSize: 0 })).toMatch(/batch size/);
    expect(withParams({ batchSize: 129 })).toMatch(/batch size/);
    expect(withParams({ maxRequests: 0 })).toMatch(/Max requests/);
    expect(withParams({ maxRequests: Number.NaN })).toMatch(/Max requests/);
  });
});

describe("browser crawl drafts", () => {
  it("defaults to 50 pages, depth 3, a 15 s page timeout, no clicking and DOM hooks on", () => {
    expect(defaultSpec("browser_crawl").browser).toEqual({
      maxPages: 50,
      maxDepth: 3,
      pageTimeoutMs: 15000,
      clickElements: false,
      domHooks: true,
    });
  });

  it("needs seed URLs like a plain crawl", () => {
    for (const kind of ["browser_crawl", "browser_crawl_and_audit"] as const) {
      expect(scanDraftProblem({ ...defaultSpec(kind), trafficIds: [1] }, 0)).toMatch(/URL/);
      expect(scanDraftProblem(defaultSpec(kind), 1)).toBeNull();
    }
  });
});

describe("API findings", () => {
  const finding: EndpointFinding = {
    ruleId: "bola-numeric-id",
    category: "API1:2023",
    cwe: "CWE-639",
    severity: "high",
    title: "Object ID in path",
    evidence: "/users/42",
    remediation: "Check object ownership.",
    method: "GET",
    url: "https://api.test/users/42",
    trafficId: 9,
    findingId: null,
  };

  it("appends live findings once even when a reload already delivered them", () => {
    const once = appendEndpointFinding([], finding);
    expect(once).toEqual([finding]);
    expect(appendEndpointFinding(once, { ...finding, trafficId: 10 })).toBe(once);
    expect(
      appendEndpointFinding(once, { ...finding, url: "https://api.test/users/43" }),
    ).toHaveLength(2);
  });
});

describe("API scan message action", () => {
  let unregister: (() => void) | undefined;
  afterEach(() => {
    unregister?.();
    takePendingScanDraft();
  });

  function apiAction(selection: MessageSelection) {
    return messageActionsFor(selection).find((action) => action.id === "api_scan");
  }

  it("hands a traffic row to the Scans pane as an API draft", async () => {
    const openScans = vi.fn();
    unregister = registerApiScanMessageAction(openScans);
    const selection: MessageSelection = { ref: { kind: "traffic", id: 42 }, side: "request" };
    const action = apiAction(selection);
    expect(action?.label).toBe("API scan…");
    await action?.run(selection, { url: "https://api.test:8443/v1/users?id=1" });
    const draft = takePendingScanDraft();
    expect(draft?.kind).toBe("api");
    expect(draft?.trafficIds).toEqual([42]);
    expect(draft?.requests).toEqual([]);
    expect(draft?.api.baseUrl).toBe("https://api.test:8443");
    expect(openScans).toHaveBeenCalledOnce();
  });

  it("sends a raw request to an open Scans pane, but not a raw response", async () => {
    unregister = registerApiScanMessageAction(() => {});
    const request: RawRequest = {
      method: "POST",
      url: "https://api.test/graphql",
      headers: [["Content-Type", "application/json"]],
      body: '{"query":"{ me { id } }"}',
    };
    const selection: MessageSelection = { ref: { kind: "raw", request }, side: "request" };
    expect(apiAction({ ...selection, side: "response" })).toBeUndefined();
    expect(apiAction({ ...selection, analysisOnly: true })).toBeUndefined();
    const received: ScanTaskSpec[] = [];
    const stop = onScanDraft((draft) => received.push(draft));
    await apiAction(selection)?.run(selection, { url: request.url, request });
    stop();
    expect(received).toEqual([expect.objectContaining({ trafficIds: [], requests: [request] })]);
  });
});

describe("request smuggling message action", () => {
  let unregister: (() => void) | undefined;
  afterEach(() => {
    unregister?.();
    takePendingScanDraft();
  });

  it("hands a traffic row to the Scans pane as a desync draft", async () => {
    const openScans = vi.fn();
    unregister = registerDesyncScanMessageAction(openScans);
    const selection: MessageSelection = { ref: { kind: "traffic", id: 5 }, side: "request" };
    const action = messageActionsFor(selection).find((a) => a.id === "desync_scan");
    expect(action?.label).toBe("Scan for request smuggling…");
    await action?.run(selection, { url: "https://shop.test/cart" });
    const draft = takePendingScanDraft();
    expect(draft?.kind).toBe("desync");
    expect(draft?.trafficIds).toEqual([5]);
    expect(openScans).toHaveBeenCalledOnce();
  });
});

describe("parameter discovery message action", () => {
  let unregister: (() => void) | undefined;
  afterEach(() => {
    unregister?.();
    takePendingScanDraft();
  });

  it("hands a traffic row to the Scans pane as a parameter discovery draft", async () => {
    const openScans = vi.fn();
    unregister = registerParamDiscoveryMessageAction(openScans);
    const selection: MessageSelection = { ref: { kind: "traffic", id: 9 }, side: "request" };
    const action = messageActionsFor(selection).find((a) => a.id === "param_discovery");
    expect(action?.label).toBe("Guess hidden parameters…");
    expect(messageActionsFor({ ...selection, analysisOnly: true })).not.toContainEqual(
      expect.objectContaining({ id: "param_discovery" }),
    );
    await action?.run(selection, { url: "https://shop.test/search" });
    const draft = takePendingScanDraft();
    expect(draft?.kind).toBe("param_discovery");
    expect(draft?.trafficIds).toEqual([9]);
    expect(openScans).toHaveBeenCalledOnce();
  });
});
