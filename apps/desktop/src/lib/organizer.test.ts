import { describe, expect, it } from "vitest";
import { messageActionsFor } from "./messageActions";
import {
  nextSort,
  ORGANIZER_LABEL,
  type OrganizerItem,
  registerOrganizerMessageAction,
  sortItems,
  splitItemUrl,
  stashInputFor,
} from "./organizer";

function item(id: number, overrides: Partial<OrganizerItem> = {}): OrganizerItem {
  return {
    id,
    collection_id: 1,
    status: "new",
    notes: "",
    tool: "proxy",
    method: "GET",
    url: `https://shop.test/item/${id}`,
    status_code: 200,
    response_len: 100,
    source_traffic_id: null,
    created_ms: id * 1000,
    updated_ms: id * 1000,
    ...overrides,
  };
}

describe("splitItemUrl", () => {
  it("separates host (with port) from path and query", () => {
    expect(splitItemUrl("https://shop.test:8443/cart?id=2")).toEqual({
      host: "shop.test:8443",
      path: "/cart?id=2",
    });
  });

  it("keeps a non-HTTP URL whole as the path", () => {
    expect(splitItemUrl("not a url")).toEqual({ host: "", path: "not a url" });
  });
});

describe("sortItems", () => {
  const items = [
    item(1, { status: "done", status_code: 500, url: "https://b.test/" }),
    item(2, { status: "new", status_code: null, url: "https://a.test/" }),
    item(3, { status: "in_progress", status_code: 200, url: "https://c.test/" }),
  ];
  const ids = (sorted: OrganizerItem[]) => sorted.map(({ id }) => id);

  it("orders item status by workflow, not alphabetically", () => {
    expect(ids(sortItems(items, { column: "status", descending: false }))).toEqual([2, 3, 1]);
  });

  it("puts items without a response first when sorting status codes ascending", () => {
    expect(ids(sortItems(items, { column: "status_code", descending: false }))).toEqual([2, 3, 1]);
    expect(ids(sortItems(items, { column: "status_code", descending: true }))).toEqual([1, 3, 2]);
  });

  it("sorts by host text and breaks ties newest first", () => {
    expect(ids(sortItems(items, { column: "host", descending: false }))).toEqual([2, 1, 3]);
    expect(ids(sortItems(items, { column: "method", descending: false }))).toEqual([3, 2, 1]);
  });

  it("does not reorder the input array", () => {
    sortItems(items, { column: "time", descending: true });
    expect(ids(items)).toEqual([1, 2, 3]);
  });
});

describe("nextSort", () => {
  it("flips direction on the same column and starts a new column ascending", () => {
    expect(nextSort({ column: "host", descending: false }, "host")).toEqual({
      column: "host",
      descending: true,
    });
    expect(nextSort({ column: "host", descending: true }, "path")).toEqual({
      column: "path",
      descending: false,
    });
    expect(nextSort({ column: "host", descending: false }, "time")).toEqual({
      column: "time",
      descending: true,
    });
  });
});

describe("stashInputFor", () => {
  const request = { method: "POST", url: "https://shop.test/login", headers: {}, body: "a=1" };

  it("stashes the whole stored exchange even when the response side is selected", () => {
    const input = stashInputFor(
      { ref: { kind: "traffic", id: 7 }, side: "response" },
      {
        url: request.url,
        request,
        requestText: "POST /login HTTP/1.1\r\nHost: shop.test\r\n\r\na=1",
        responseText: "HTTP/1.1 302 Found\r\n\r\n",
      },
      4,
      "repeater",
    );
    expect(input).toEqual({
      collection_id: 4,
      tool: "repeater",
      method: "POST",
      url: "https://shop.test/login",
      request_raw: "POST /login HTTP/1.1\r\nHost: shop.test\r\n\r\na=1",
      response_raw: "HTTP/1.1 302 Found\r\n\r\n",
      source_traffic_id: 7,
    });
  });

  it("keeps an edited raw request as typed and has no response or source", () => {
    const typed = "POST /login HTTP/1.1\r\nHost: shop.test\r\nX-Edited: 1\r\n\r\na=1";
    const input = stashInputFor(
      { ref: { kind: "raw", request }, side: "request", rawText: typed },
      { url: request.url, request },
      1,
    );
    expect(input.request_raw).toBe(typed);
    expect(input.response_raw).toBeNull();
    expect(input.source_traffic_id).toBeNull();
    expect(input.tool).toBe("manual");
  });

  it("uses the ref label as the tool when one is given", () => {
    const input = stashInputFor(
      { ref: { kind: "raw", request, label: "intruder" }, side: "request" },
      { url: request.url, request },
      1,
    );
    expect(input.tool).toBe("intruder");
    expect(input.request_raw.startsWith("POST /login HTTP/1.1")).toBe(true);
  });
});

describe("Send to Organizer", () => {
  it("is offered on stored and edited messages but not on the Organizer's own items", () => {
    const dispose = registerOrganizerMessageAction(() => {});
    const request = { method: "GET", url: "https://shop.test/", headers: {}, body: "" };
    const offered = (selection: Parameters<typeof messageActionsFor>[0]) =>
      messageActionsFor(selection).some(({ id }) => id === "organizer");
    try {
      expect(offered({ ref: { kind: "traffic", id: 1 }, side: "response" })).toBe(true);
      expect(offered({ ref: { kind: "raw", request }, side: "request" })).toBe(true);
      expect(
        offered({ ref: { kind: "raw", request, label: ORGANIZER_LABEL }, side: "request" }),
      ).toBe(false);
      expect(
        offered({ ref: { kind: "traffic", id: 1 }, side: "request", analysisOnly: true }),
      ).toBe(false);
    } finally {
      dispose();
    }
  });
});
