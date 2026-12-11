import { describe, expect, it } from "vitest";
import type { TrafficQueryRow, TrafficSort } from "../../lib/historyFilter";
import {
  appendNewerById,
  exchangeDuration,
  exchangeStatus,
  gridNavIndex,
  highlightOf,
  mergeTail,
  newestLoadedId,
  responseBadge,
  selectedRowFor,
  trafficEventEffect,
  upsertRows,
} from "./historyLive";

function row(id: number, note = ""): TrafficQueryRow {
  return {
    record: {
      id,
      timestamp_ms: id,
      method: "GET",
      host: "a.test",
      path: `/${id}`,
      status_code: 200,
      request_blob_hash: null,
      response_blob_hash: null,
      request_headers_json: "[]",
      response_headers_json: "[]",
      scheme: "https",
      tool: "proxy",
      http_version: "HTTP/1.1",
      state: "complete",
      state_reason: "",
    },
    response_length: null,
    mime_type: null,
    page_title: "",
    duration_ms: null,
    extension: "",
    has_params: false,
    color: "",
    note,
    bookmarked: false,
    tags: [],
  };
}

/** A row as History shows it while its exchange waits for the response. */
function pending(id: number): TrafficQueryRow {
  const r = row(id);
  return {
    ...r,
    record: { ...r.record, status_code: 0, state: "pending", timestamp_ms: 1_000 },
  };
}

const NEWEST_FIRST: TrafficSort = { column: "id", descending: true };
const OLDEST_FIRST: TrafficSort = { column: "id", descending: false };

const ids = (rows: TrafficQueryRow[]) => rows.map((r) => r.record.id);

describe("mergeTail", () => {
  it("puts new captures on top of a newest-first window without dropping scrolled rows", () => {
    // 2500 loaded rows: a live update must keep every one of them.
    const loaded = Array.from({ length: 2500 }, (_, i) => row(2500 - i));
    const merged = mergeTail(
      { rows: loaded, total: 4000 },
      { rows: [row(2501), row(2502)], total: 2 },
      true,
    );
    expect(merged.rows).toHaveLength(2502);
    expect(ids(merged.rows).slice(0, 3)).toEqual([2502, 2501, 2500]);
    expect(merged.total).toBe(4002);
    expect(merged.more).toBe(false);
  });

  it("reports more when the batch was cut by the page limit", () => {
    const merged = mergeTail({ rows: [row(1)], total: 1 }, { rows: [row(2)], total: 5 }, true);
    expect(merged.more).toBe(true);
    expect(newestLoadedId(merged.rows)).toBe(2);
  });

  it("appends to a fully loaded oldest-first window", () => {
    const merged = mergeTail(
      { rows: [row(1), row(2)], total: 2 },
      { rows: [row(3)], total: 1 },
      false,
    );
    expect(ids(merged.rows)).toEqual([1, 2, 3]);
    expect(merged.total).toBe(3);
  });

  it("only recounts an oldest-first window that still has pages to load", () => {
    const merged = mergeTail(
      { rows: [row(1), row(2)], total: 10 },
      { rows: [row(3), row(4)], total: 9 },
      false,
    );
    expect(ids(merged.rows)).toEqual([1, 2]);
    expect(merged.total).toBe(11);
    expect(merged.more).toBe(false);
  });

  it("ignores rows already loaded", () => {
    const merged = mergeTail(
      { rows: [row(2), row(1)], total: 2 },
      { rows: [row(2)], total: 1 },
      true,
    );
    expect(ids(merged.rows)).toEqual([2, 1]);
    expect(merged.total).toBe(2);
  });
});

describe("upsertRows", () => {
  it("replaces refreshed rows in place and drops rows the query no longer returns", () => {
    const prev = { rows: [row(3), row(2), row(1)], total: 3 };
    const next = upsertRows(prev, [3, 2], [row(2, "noted")], NEWEST_FIRST);
    expect(ids(next.rows)).toEqual([2, 1]);
    expect(next.rows[0]?.note).toBe("noted");
    expect(next.total).toBe(2);
  });

  it("completes a pending row in place, keeping its position", () => {
    const prev = { rows: [row(3), pending(2), row(1)], total: 3 };
    const next = upsertRows(prev, [2], [row(2)], NEWEST_FIRST);
    expect(ids(next.rows)).toEqual([3, 2, 1]);
    expect(next.rows[1]?.record.state).toBe("complete");
    expect(next.rows[1]?.record.status_code).toBe(200);
    expect(next.total).toBe(3);
  });

  it("lets a finished row the filter hid while pending join the gap it belongs in", () => {
    const prev = { rows: [row(5), row(3), row(1)], total: 3 };
    const next = upsertRows(prev, [4], [row(4)], NEWEST_FIRST);
    expect(ids(next.rows)).toEqual([5, 4, 3, 1]);
    expect(next.total).toBe(4);
    const oldestFirst = upsertRows(
      { rows: [row(1), row(3)], total: 9 },
      [2],
      [row(2)],
      OLDEST_FIRST,
    );
    expect(ids(oldestFirst.rows)).toEqual([1, 2, 3]);
  });

  it("leaves newer ids to the tail and older ones to paging", () => {
    const prev = { rows: [row(5), row(3)], total: 10 };
    const next = upsertRows(prev, [7, 2], [row(7), row(2)], NEWEST_FIRST);
    expect(ids(next.rows)).toEqual([5, 3]);
    expect(next.total).toBe(10);
    // A newest-first window loaded to its end has no paging left: older rows join it.
    const full = upsertRows({ rows: [row(5), row(3)], total: 2 }, [2], [row(2)], NEWEST_FIRST);
    expect(ids(full.rows)).toEqual([5, 3, 2]);
  });

  it("never inserts into a window sorted by another column", () => {
    const prev = { rows: [row(5), row(3)], total: 2 };
    const next = upsertRows(prev, [4], [row(4)], { column: "status", descending: true });
    expect(ids(next.rows)).toEqual([5, 3]);
  });
});

describe("trafficEventEffect", () => {
  it("tails a started exchange and re-reads a finished one", () => {
    expect(trafficEventEffect("traffic_exchange_started", { traffic_id: 7 })).toEqual({
      tail: true,
      settle: null,
    });
    expect(trafficEventEffect("traffic_exchange_captured", { traffic_id: 7 })).toEqual({
      tail: false,
      settle: 7,
    });
    expect(trafficEventEffect("traffic_exchange_failed", { traffic_id: 8 })).toEqual({
      tail: false,
      settle: 8,
    });
  });

  it("tails a capture without an id and ignores other kinds", () => {
    expect(trafficEventEffect("traffic_exchange_captured", {})).toEqual({
      tail: true,
      settle: null,
    });
    expect(trafficEventEffect("web_socket_frame_captured", { traffic_id: 1 })).toBeNull();
  });
});

describe("exchangeStatus", () => {
  it("shows pending, muted outcomes, and status codes", () => {
    expect(exchangeStatus(pending(1).record)).toMatchObject({ text: "pending", tone: "pending" });
    const failed = {
      ...row(1).record,
      status_code: 0,
      state: "failed" as const,
      state_reason: "502 Bad Gateway: upstream connect failed",
    };
    expect(exchangeStatus(failed)).toEqual({
      text: "failed",
      tone: "muted",
      title: "502 Bad Gateway: upstream connect failed",
    });
    expect(exchangeStatus({ ...row(1).record, state: "dropped" }).text).toBe("200 dropped");
    expect(exchangeStatus({ ...failed, state: "dropped" }).text).toBe("dropped");
    expect(exchangeStatus({ ...failed, state: "interrupted" }).tone).toBe("muted");
    expect(exchangeStatus(row(1).record)).toMatchObject({ text: "200", tone: "status" });
  });

  it("counts a pending exchange's time so far", () => {
    expect(exchangeDuration(pending(1), 3_500)).toBe("2.50 s");
    expect(exchangeDuration({ ...row(1), duration_ms: 12 }, 3_500)).toBe("12 ms");
  });
});

describe("appendNewerById", () => {
  it("appends only frames after the last loaded one", () => {
    const prev = [{ id: 1 }, { id: 2 }];
    expect(appendNewerById(prev, [{ id: 2 }, { id: 3 }]).map((f) => f.id)).toEqual([1, 2, 3]);
    expect(appendNewerById(prev, [{ id: 2 }])).toBe(prev);
    expect(appendNewerById([], [{ id: 5 }]).map((f) => f.id)).toEqual([5]);
  });
});

describe("selectedRowFor", () => {
  it("never falls back to another row", () => {
    const rows = [row(2), row(1)];
    expect(selectedRowFor(rows, null)).toBeNull();
    expect(selectedRowFor(rows, 9)).toBeNull();
    expect(selectedRowFor(rows, 1)?.record.id).toBe(1);
  });
});

describe("responseBadge", () => {
  it("shows no badge for an exchange without a response", () => {
    expect(responseBadge(0)).toBeNull();
  });

  it("colours by status class", () => {
    expect(responseBadge(200)).toEqual({ variant: "ok", label: "HTTP 200" });
    expect(responseBadge(302)?.variant).toBe("info");
    expect(responseBadge(404)?.variant).toBe("warn");
    expect(responseBadge(503)?.variant).toBe("danger");
  });
});

describe("highlightOf", () => {
  it("accepts the Burp highlight names and nothing else", () => {
    expect(highlightOf("red")).toBe("red");
    expect(highlightOf("magenta")).toBe("magenta");
    expect(highlightOf("")).toBeNull();
    expect(highlightOf("danger")).toBeNull();
  });
});

describe("gridNavIndex", () => {
  it("steps one row with the arrows (and j/k), clamped to the ends", () => {
    expect(gridNavIndex("ArrowDown", 3, 10, 5)).toBe(4);
    expect(gridNavIndex("ArrowUp", 3, 10, 5)).toBe(2);
    expect(gridNavIndex("j", 9, 10, 5)).toBe(9);
    expect(gridNavIndex("k", 0, 10, 5)).toBe(0);
  });

  it("starts at the first row when nothing is selected", () => {
    expect(gridNavIndex("ArrowDown", -1, 10, 5)).toBe(0);
    expect(gridNavIndex("ArrowUp", -1, 10, 5)).toBe(0);
    expect(gridNavIndex("PageDown", -1, 10, 5)).toBe(0);
  });

  it("pages by the visible row count and jumps with Home/End", () => {
    expect(gridNavIndex("PageDown", 2, 10, 5)).toBe(7);
    expect(gridNavIndex("PageDown", 7, 10, 5)).toBe(9);
    expect(gridNavIndex("PageUp", 7, 10, 5)).toBe(2);
    expect(gridNavIndex("PageUp", 7, 10, 0)).toBe(6);
    expect(gridNavIndex("Home", 7, 10, 5)).toBe(0);
    expect(gridNavIndex("End", 2, 10, 5)).toBe(9);
  });

  it("ignores other keys and empty grids", () => {
    expect(gridNavIndex("Enter", 2, 10, 5)).toBeNull();
    expect(gridNavIndex("ArrowDown", -1, 0, 5)).toBeNull();
  });
});
