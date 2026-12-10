import { describe, expect, it } from "vitest";
import type { TrafficQueryRow } from "../../lib/historyFilter";
import type { TrafficAnnotationItem } from "../../lib/types";
import {
  annotationChanges,
  appendNewerById,
  draftFromAnnotation,
  mergeTail,
  newestLoadedId,
  patchRows,
  responseBadge,
  selectedRowFor,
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
    },
    response_length: null,
    mime_type: null,
    page_title: "",
    duration_ms: null,
    extension: "",
    has_params: false,
    color: "",
    note,
  };
}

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

describe("patchRows", () => {
  it("replaces refreshed rows in place and drops rows the query no longer returns", () => {
    const prev = { rows: [row(3), row(2), row(1)], total: 3 };
    const next = patchRows(prev, [3, 2], [row(2, "noted")]);
    expect(ids(next.rows)).toEqual([2, 1]);
    expect(next.rows[0]?.note).toBe("noted");
    expect(next.total).toBe(2);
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

describe("annotation drafts", () => {
  const stored: TrafficAnnotationItem = {
    traffic_id: 7,
    color: "danger",
    bookmarked: true,
    tags: ["authz", "idor"],
    note: "check owner",
    updated_at_ms: 1,
  };

  it("has nothing to save for an untouched draft", () => {
    expect(annotationChanges(draftFromAnnotation(7, stored), stored)).toBeNull();
    expect(annotationChanges(draftFromAnnotation(8, undefined), undefined)).toBeNull();
  });

  it("saves typed tags and note, trimmed", () => {
    const draft = {
      ...draftFromAnnotation(7, stored),
      tagsText: " authz , ,sqli ",
      noteText: " x ",
    };
    expect(annotationChanges(draft, stored)).toEqual({
      color: "danger",
      tags: ["authz", "sqli"],
      note: "x",
    });
  });

  it("saves a note typed on an exchange with no annotation yet", () => {
    const draft = { ...draftFromAnnotation(8, undefined), noteText: "login form" };
    expect(annotationChanges(draft, undefined)).toEqual({
      color: "accent",
      tags: [],
      note: "login form",
    });
  });
});
