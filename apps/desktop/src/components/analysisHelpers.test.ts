import { describe, expect, it } from "vitest";
import { byteChangeMasks } from "./ComparerPane";
import { buildCaptureRequest, parseSamples } from "./SequencerPane";

describe("Sequencer capture request", () => {
  it("resolves a relative request line against the target origin", () => {
    const request = buildCaptureRequest(
      "POST /login?next=%2F HTTP/1.1\nHost: shop.test\nCookie: a=1\n\nuser=x",
      "https://shop.test:8443",
    );
    expect(request).toEqual({
      method: "POST",
      url: "https://shop.test:8443/login?next=%2F",
      headers: [
        ["Host", "shop.test"],
        ["Cookie", "a=1"],
      ],
      body: "user=x",
    });
  });

  it("prefers an absolute request-line URL and rejects a missing origin", () => {
    expect(buildCaptureRequest("GET http://a.test/x HTTP/1.1\n\n", "").url).toBe("http://a.test/x");
    expect(() => buildCaptureRequest("GET /x HTTP/1.1\n\n", "shop.test")).toThrow(/origin/);
  });

  it("reads one trimmed token per non-empty line", () => {
    expect(parseSamples(" abc \r\n\n def\n")).toEqual(["abc", "def"]);
  });
});

describe("Comparer byte diff highlighting", () => {
  it("marks removed bytes on the left and added bytes on the right", () => {
    const masks = byteChangeMasks(
      {
        left_len: 6,
        right_len: 7,
        equal_bytes: 5,
        added_bytes: 2,
        removed_bytes: 1,
        truncated: false,
        coarse: false,
        ranges: [
          { op: "equal", left_offset: 0, right_offset: 0, len: 2 },
          { op: "removed", left_offset: 2, right_offset: 2, len: 1 },
          { op: "added", left_offset: 3, right_offset: 2, len: 1 },
          { op: "equal", left_offset: 3, right_offset: 3, len: 3 },
          { op: "added", left_offset: 6, right_offset: 6, len: 1 },
        ],
      },
      6,
      7,
    );
    expect(Array.from(masks.left)).toEqual([0, 0, 1, 0, 0, 0]);
    expect(Array.from(masks.right)).toEqual([0, 0, 1, 0, 0, 0, 1]);
  });
});
