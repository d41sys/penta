import { describe, expect, it } from "vitest";
import {
  formatHexDump,
  hexError,
  hexToText,
  moveItem,
  parseHeaderLines,
  textToHex,
} from "./websockets";

describe("websocket payload helpers", () => {
  it("dumps hex with offsets, a mid-row gap and printable ASCII", () => {
    const hex = textToHex("Hello, WebSocket!\u0001");
    expect(formatHexDump(hex).split("\n")).toEqual([
      "00000000  48 65 6c 6c 6f 2c 20 57  65 62 53 6f 63 6b 65 74 |Hello, WebSocket|",
      "00000010  21 01                                            |!.|",
    ]);
    expect(formatHexDump("")).toBe("");
  });

  it("round-trips text through hex and rejects invalid hex or UTF-8", () => {
    expect(hexToText(textToHex("héllo"))).toBe("héllo");
    expect(hexToText("ff fe")).toBeNull();
    expect(hexError("de ad be")).toBeNull();
    expect(hexError("abc")).toMatch(/even/);
    expect(hexError("zz")).toMatch(/0-9/);
  });

  it("parses header lines and reports the malformed one", () => {
    expect(parseHeaderLines("Cookie: a=b; c=d\n\nOrigin: https://x.test")).toEqual({
      headers: [
        ["Cookie", "a=b; c=d"],
        ["Origin", "https://x.test"],
      ],
      error: null,
    });
    expect(parseHeaderLines("Cookie: a\nbroken").error).toMatch(/Line 2/);
  });

  it("moves rules within bounds only", () => {
    expect(moveItem(["a", "b", "c"], 2, -1)).toEqual(["a", "c", "b"]);
    expect(moveItem(["a", "b"], 0, -1)).toEqual(["a", "b"]);
  });
});
