import { describe, expect, it } from "vitest";
import {
  evidenceSnippets,
  filterTasks,
  parseSeeds,
  progressPercent,
  type ScanTaskSummary,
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
