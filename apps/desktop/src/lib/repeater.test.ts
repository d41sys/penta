import { describe, expect, it } from "vitest";
import { bytesToBase64, bytesToText, textToBytes } from "./bytes";
import {
  canStepHistory,
  contentLengthMismatch,
  currentSnapshot,
  deserializeRepeaterTabs,
  EMPTY_HISTORY,
  jumpHistory,
  legacyRepeaterTabs,
  pushHistory,
  type RepeaterHop,
  type RepeaterSnapshot,
  restoreHop,
  type SavedRepeaterTab,
  serializeRepeaterTabs,
  syncContentLength,
  verbatimRequestBytes,
  verbatimUrl,
} from "./repeater";

const snap = (raw: string): RepeaterSnapshot => ({
  sentAt: 0,
  target: "http://a.test",
  raw,
  hops: [],
  stop: "final",
  error: null,
});

describe("repeater history", () => {
  it("shows each new send and steps back and forward through earlier ones", () => {
    let history = pushHistory(EMPTY_HISTORY, snap("one"));
    history = pushHistory(history, snap("two"));
    expect(currentSnapshot(history)?.raw).toBe("two");
    expect(canStepHistory(history, 1)).toBe(false);
    expect(canStepHistory(history, -1)).toBe(true);

    history = jumpHistory(history, history.cursor - 1);
    expect(currentSnapshot(history)?.raw).toBe("one");
    expect(canStepHistory(history, -1)).toBe(false);

    history = pushHistory(history, snap("three"));
    expect(history.entries.map((e) => e.raw)).toEqual(["one", "two", "three"]);
    expect(currentSnapshot(history)?.raw).toBe("three");
  });

  it("drops the oldest sends past the limit and clamps jumps", () => {
    let history = EMPTY_HISTORY;
    for (const raw of ["a", "b", "c", "d"]) {
      history = pushHistory(history, snap(raw), 3);
    }
    expect(history.entries.map((e) => e.raw)).toEqual(["b", "c", "d"]);
    expect(currentSnapshot(jumpHistory(history, -5))?.raw).toBe("b");
    expect(currentSnapshot(jumpHistory(history, 99))?.raw).toBe("d");
    expect(currentSnapshot(EMPTY_HISTORY)).toBeNull();
  });
});

describe("Content-Length sync", () => {
  it("rewrites a stale header to the UTF-8 body length and keeps CRLF framing", () => {
    const raw = "POST /x HTTP/1.1\r\nHost: a\r\ncontent-length: 2\r\nX: y\r\n\r\nhé!";
    expect(syncContentLength(raw)).toBe(
      "POST /x HTTP/1.1\r\nHost: a\r\ncontent-length: 4\r\nX: y\r\n\r\nhé!",
    );
  });

  it("adds a header for a new body, and leaves correct, chunked or headless requests alone", () => {
    expect(syncContentLength("POST / HTTP/1.1\nHost: a\n\nabc")).toBe(
      "POST / HTTP/1.1\nHost: a\nContent-Length: 3\n\nabc",
    );
    const correct = "POST / HTTP/1.1\nContent-Length: 3\n\nabc";
    expect(syncContentLength(correct)).toBe(correct);
    const chunked = "POST / HTTP/1.1\nTransfer-Encoding: chunked\n\n3\nabc\n0\n\n";
    expect(syncContentLength(chunked)).toBe(chunked);
    expect(syncContentLength("GET / HTTP/1.1\nHost: a\n\n")).toBe("GET / HTTP/1.1\nHost: a\n\n");
    expect(syncContentLength("GET / HTTP/1.1\nHost: a")).toBe("GET / HTTP/1.1\nHost: a");
  });

  it("reports a declared length that disagrees with the body", () => {
    expect(contentLengthMismatch("POST / HTTP/1.1\nContent-Length: 9\n\nabc")).toEqual({
      declared: 9,
      actual: 3,
    });
    expect(contentLengthMismatch("POST / HTTP/1.1\nContent-Length: 3\n\nabc")).toBeNull();
    expect(contentLengthMismatch("POST / HTTP/1.1\n\nabc")).toBeNull();
  });
});

describe("verbatim sends", () => {
  it("writes the head as typed with CRLF line breaks, keeping repeats and conflicts", () => {
    const raw =
      "POST /x HTTP/1.0\nhOsT: a.test\nContent-Length: 3\ncontent-length: 5\nTransfer-Encoding: chunked\n\n0\n\nG";
    expect(bytesToText(verbatimRequestBytes(raw))).toBe(
      "POST /x HTTP/1.0\r\nhOsT: a.test\r\nContent-Length: 3\r\ncontent-length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nG",
    );
    expect(bytesToText(verbatimRequestBytes("GET / HTTP/1.1\nHost: a\n"))).toBe(
      "GET / HTTP/1.1\r\nHost: a\r\n\r\n",
    );
  });

  it("sends a held body's exact bytes while its text is unedited", () => {
    const exact = new Uint8Array([0x7b, 0x0a, 0xff, 0x7d]);
    const held = { text: "{\n\uFFFD}", b64: bytesToBase64(exact) };
    const raw = `PUT /b HTTP/1.1\nContent-Length: 4\n\n${held.text}`;
    const bytes = verbatimRequestBytes(raw, held);
    expect(Array.from(bytes.slice(-4))).toEqual(Array.from(exact));
    expect(contentLengthMismatch(raw, held)).toBeNull();
    // Edited text is sent as typed, and counted that way.
    const edited = `PUT /b HTTP/1.1\nContent-Length: 4\n\na\nb`;
    expect(bytesToText(verbatimRequestBytes(edited, held)).endsWith("\r\n\r\na\r\nb")).toBe(true);
    expect(contentLengthMismatch(edited, held)).toBeNull();
  });

  it("connects to the request line's URL or the tab's target origin", () => {
    expect(verbatimUrl("GET /p?q=1 HTTP/1.1\nHost: x", "https://a.test:8443")).toBe(
      "https://a.test:8443/p?q=1",
    );
    expect(verbatimUrl("GET http://b.test/z HTTP/1.1", "https://a.test")).toBe("http://b.test/z");
    expect(verbatimUrl("OPTIONS * HTTP/1.1", "http://a.test/")).toBe("http://a.test/");
    expect(verbatimUrl("GET / HTTP/1.1", "a.test")).toBeNull();
  });
});

const hop = (trafficId: number): RepeaterHop => ({
  method: "GET",
  url: "http://a.test/",
  trafficId,
  statusCode: 302,
  headers: [["Location", "/next"]],
  body: "large body",
  bodyB64: bytesToBase64(textToBytes("large body")),
  bodyLen: 10,
  durationMs: 12,
  httpVersion: "HTTP/1.1",
});

const tab = (id: string, history = EMPTY_HISTORY): SavedRepeaterTab => ({
  id,
  name: `Tab ${id}`,
  target: "http://a.test",
  raw: "POST / HTTP/1.1\nHost: a.test\n\nx=1",
  redirectMode: "same_host",
  autoContentLength: false,
  http2: true,
  history,
});

describe("saved Repeater tabs", () => {
  it("round-trips drafts and history positions, keeping traffic ids instead of bodies", () => {
    let history = pushHistory(EMPTY_HISTORY, { ...snap("one"), sentAt: 1, hops: [hop(7)] });
    history = pushHistory(history, { ...snap("two"), sentAt: 2, hops: [hop(8), hop(9)] });
    history = jumpHistory(history, 0);
    const json = serializeRepeaterTabs({
      tabs: [tab("rep-1", history), tab("rep-4")],
      activeTabId: "rep-4",
    });
    expect(json).not.toContain("large body");

    const back = deserializeRepeaterTabs(json);
    expect(back.activeTabId).toBe("rep-4");
    expect(back.tabs.map((t) => t.id)).toEqual(["rep-1", "rep-4"]);
    const [first] = back.tabs;
    expect(first).toMatchObject({
      name: "Tab rep-1",
      raw: tab("x").raw,
      redirectMode: "same_host",
      autoContentLength: false,
      http2: true,
    });
    expect(first?.history.cursor).toBe(0);
    expect(first?.history.entries.map((e) => e.raw)).toEqual(["one", "two"]);
    expect(first?.history.entries[1]?.hops.map((h) => h.trafficId)).toEqual([8, 9]);
    expect(first?.history.entries[0]?.hops[0]).toEqual({
      method: "GET",
      url: "http://a.test/",
      trafficId: 7,
      statusCode: 302,
      headers: [],
      body: "",
      bodyB64: "",
      bodyLen: 10,
      durationMs: 12,
      httpVersion: "HTTP/1.1",
      restored: "pending",
    });
    expect(back.tabs[1]?.history).toEqual(EMPTY_HISTORY);
  });

  it("keeps a held body only while the draft's body is unedited", () => {
    const held = { text: "x=1", b64: bytesToBase64(textToBytes("x=1")) };
    const kept = deserializeRepeaterTabs(
      serializeRepeaterTabs({ tabs: [{ ...tab("rep-1"), heldBody: held }], activeTabId: null }),
    );
    expect(kept.tabs[0]?.heldBody).toEqual(held);
    const edited = deserializeRepeaterTabs(
      serializeRepeaterTabs({
        tabs: [{ ...tab("rep-1"), raw: "POST / HTTP/1.1\n\nx=2", heldBody: held }],
        activeTabId: null,
      }),
    );
    expect(edited.tabs[0]?.heldBody).toBeUndefined();
  });

  it("skips unreadable tabs and sends, and clamps the history position", () => {
    const json = JSON.stringify({
      version: 2,
      activeTabId: "gone",
      tabs: [
        { id: 3 },
        {
          id: "rep-2",
          name: "Kept",
          target: "http://a.test",
          raw: "GET / HTTP/1.1",
          redirectMode: "sideways",
          history: {
            cursor: 9,
            entries: [
              { sentAt: 1, target: "t", raw: "r", stop: "final", error: null, hops: [] },
              { sentAt: "x" },
            ],
          },
        },
      ],
    });
    const back = deserializeRepeaterTabs(json);
    expect(back.activeTabId).toBeNull();
    expect(back.tabs).toHaveLength(1);
    expect(back.tabs[0]?.redirectMode).toBe("never");
    expect(back.tabs[0]?.autoContentLength).toBe(true);
    expect(back.tabs[0]?.history.entries).toHaveLength(1);
    expect(back.tabs[0]?.history.cursor).toBe(0);
    expect(deserializeRepeaterTabs("not json")).toEqual({ tabs: [], activeTabId: null });
  });

  it("reads the old browser-wide drafts, including the first url/method rows", () => {
    const tabs = legacyRepeaterTabs(
      JSON.stringify([
        { id: "rep-1", name: "New", target: "https://a.test", raw: "GET / HTTP/1.1" },
        {
          id: "rep-2",
          name: "Old",
          method: "POST",
          url: "http://b.test/login",
          authHeader: "Bearer t",
          body: "u=1",
        },
        { name: "no id" },
      ]),
    );
    expect(tabs.map((t) => [t.id, t.target, t.history])).toEqual([
      ["rep-1", "https://a.test", EMPTY_HISTORY],
      ["rep-2", "http://b.test", EMPTY_HISTORY],
    ]);
    expect(tabs[1]?.raw).toBe("POST /login HTTP/1.1\nHost: b.test\nAuthorization: Bearer t\n\nu=1");
    expect(legacyRepeaterTabs("{")).toEqual([]);
  });

  it("fills a restored hop from History, or marks it missing", () => {
    const pending: RepeaterHop = {
      ...hop(5),
      headers: [],
      body: "",
      bodyB64: "",
      restored: "pending",
    };
    const filled = restoreHop(pending, {
      id: 5,
      method: "GET",
      host: "a.test:80",
      path: "/",
      statusCode: 200,
      requestRaw: "",
      responseRaw: "HTTP/1.1 200 OK\nContent-Type: text/plain\n\nhi\n\nthere",
      responseHeaders: [["Content-Type", "text/plain"]],
      responseBodyB64: bytesToBase64(textToBytes("hi\n\nthere")),
    });
    expect(filled).toEqual({
      ...hop(5),
      statusCode: 200,
      headers: [["Content-Type", "text/plain"]],
      body: "hi\n\nthere",
      bodyB64: bytesToBase64(textToBytes("hi\n\nthere")),
      bodyLen: 9,
    });
    expect(restoreHop(pending, null).restored).toBe("missing");
  });
});
