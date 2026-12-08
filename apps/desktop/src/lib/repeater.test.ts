import { describe, expect, it } from "vitest";
import {
  canStepHistory,
  contentLengthMismatch,
  currentSnapshot,
  EMPTY_HISTORY,
  jumpHistory,
  pushHistory,
  type RepeaterSnapshot,
  syncContentLength,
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
