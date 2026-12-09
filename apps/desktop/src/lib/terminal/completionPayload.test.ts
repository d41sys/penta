import { describe, expect, it } from "vitest";
import {
  insertionText,
  KILL_PREFIX_KEY,
  moveSelection,
  parseCompletions,
} from "./completionPayload";

const T = "tok-1";
const item = (word: string, desc = "") => ({ word, desc });

describe("parseCompletions", () => {
  it("reads zsh's payload", () => {
    expect(
      parseCompletions(
        {
          token: T,
          prefix: "ch",
          items: [item("checkout ", "checkout branch"), item("cherry-pick ")],
        },
        T,
      ),
    ).toEqual({
      prefix: "ch",
      items: [item("checkout ", "checkout branch"), item("cherry-pick ")],
    });
  });

  it("rejects malformed payloads", () => {
    expect(parseCompletions({}, T)).toBeNull();
    expect(parseCompletions({ token: T, prefix: 1, items: [item("a"), item("b")] }, T)).toBeNull();
    expect(parseCompletions({ token: T, prefix: "", items: "a b" }, T)).toBeNull();
    // Fewer than two usable candidates: nothing to choose between.
    expect(
      parseCompletions({ token: T, prefix: "", items: [item("a"), null, 3, { word: 4 }] }, T),
    ).toBeNull();
  });

  it("rejects a payload without this session's token", () => {
    const payload = { prefix: "", items: [item("a"), item("b")] };
    expect(parseCompletions(payload, T)).toBeNull();
    expect(parseCompletions({ ...payload, token: "forged" }, T)).toBeNull();
    expect(parseCompletions({ ...payload, token: 1 }, T)).toBeNull();
    // No token from the pty: nothing is accepted, not even an empty or missing one.
    expect(parseCompletions({ ...payload, token: "" }, "")).toBeNull();
    expect(parseCompletions(payload, null)).toBeNull();
    expect(parseCompletions({ ...payload, token: T }, T)?.items).toHaveLength(2);
  });

  it("drops candidates that would type a control character", () => {
    const parsed = parseCompletions(
      {
        token: T,
        prefix: "x",
        items: [item("x\nrm -rf ~"), item("x\u001b[2J"), item("x\u009c"), item("xa "), item("xb ")],
      },
      T,
    );
    expect(parsed?.items.map((i) => i.word)).toEqual(["xa ", "xb "]);
    expect(
      parseCompletions({ token: T, prefix: "x\r", items: [item("xa"), item("xb")] }, T),
    ).toBeNull();
  });

  it("cleans descriptions and drops duplicates", () => {
    const parsed = parseCompletions(
      {
        token: T,
        prefix: "",
        items: [item("a", "one\u0007\ttwo"), item("a", "again"), { word: "b", desc: 5 }],
      },
      T,
    );
    expect(parsed?.items).toEqual([item("a", "one  two"), item("b")]);
  });

  it("caps oversized payloads", () => {
    const items = Array.from({ length: 5000 }, (_, i) => item(`w${i}`, "d".repeat(1000)));
    const parsed = parseCompletions(
      { token: T, prefix: "", items: [item("x".repeat(600)), ...items] },
      T,
    );
    expect(parsed?.items).toHaveLength(200);
    expect(parsed?.items[0]?.word).toBe("w0");
    expect(parsed?.items[0]?.desc.length).toBe(160);
  });
});

describe("insertionText", () => {
  it("types the rest of a word that extends the prefix", () => {
    expect(insertionText("ch", "checkout ")).toBe("eckout ");
    expect(insertionText("", "a\\ b ")).toBe("a\\ b ");
  });

  it("replaces a prefix the word does not extend, never pressing Enter", () => {
    const text = insertionText("doc", "Documents/");
    expect(text).toBe(`${KILL_PREFIX_KEY}Documents/`);
    expect(text).not.toMatch(/[\r\n]/);
  });
});

describe("moveSelection", () => {
  it("wraps at both ends", () => {
    expect(moveSelection(2, 1, 3)).toBe(0);
    expect(moveSelection(0, -1, 3)).toBe(2);
  });
});
