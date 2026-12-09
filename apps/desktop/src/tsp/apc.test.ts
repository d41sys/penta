import { describe, expect, it } from "vitest";
import { encodeTsp, type OutputPiece, TspChunkJoiner, TspOutputSplitter } from "./apc";

const ESC = "\x1b";

function splitAll(chunks: string[]): { text: string; messages: OutputPiece[] } {
  const splitter = new TspOutputSplitter();
  let text = "";
  const messages: OutputPiece[] = [];
  for (const chunk of chunks) {
    for (const piece of splitter.feed(chunk)) {
      if (piece.kind === "text") text += piece.data;
      else messages.push(piece);
    }
  }
  return { text, messages };
}

describe("TspOutputSplitter", () => {
  const stream = `pre${ESC}_tsp;f;c=1;m=1;{"a":"é😀"}${ESC}\\mid${ESC}_25a1;s${ESC}\\post${ESC}[c`;

  it("extracts the message and keeps text order wherever the stream is cut", () => {
    for (let cut = 0; cut <= stream.length; cut += 1) {
      const { text, messages } = splitAll([stream.slice(0, cut), stream.slice(cut)]);
      expect(text, `cut at ${cut}`).toBe(`premid${ESC}_25a1;s${ESC}\\post${ESC}[c`);
      expect(messages).toEqual([
        { kind: "tsp", message: { verb: "f", params: { c: "1", m: "1" }, body: '{"a":"é😀"}' } },
      ]);
    }
  });

  it("emits text before a message ahead of it, so a reply can precede the DA1 after it", () => {
    const splitter = new TspOutputSplitter();
    const pieces = splitter.feed(`a${ESC}_tsp;q;{"q":"hello"}${ESC}\\${ESC}[c`);
    expect(pieces.map((piece) => piece.kind)).toEqual(["text", "tsp", "text"]);
  });

  it("holds a trailing ESC that may start a message, then releases it as text", () => {
    const splitter = new TspOutputSplitter();
    expect(splitter.feed(`x${ESC}`)).toEqual([{ kind: "text", data: "x" }]);
    expect(splitter.feed("[0m")).toEqual([{ kind: "text", data: `${ESC}[0m` }]);
  });

  it("gives up on an APC string over the limit and shows it as text", () => {
    const body = "y".repeat(262_145);
    const { text, messages } = splitAll([`${ESC}_tsp;f;`, body, `${ESC}\\after`]);
    expect(messages).toEqual([]);
    expect(text.endsWith("after")).toBe(true);
    expect(text.length).toBeGreaterThan(262_145);
  });
});

describe("TspChunkJoiner", () => {
  it("joins a chunk sequence, keeping the first chunk's parameters", () => {
    const joiner = new TspChunkJoiner();
    expect(
      joiner.feed({
        verb: "b",
        params: { c: "z", m: "1", id: "ab", mime: "image/png" },
        body: "AA",
      }),
    ).toEqual({
      message: null,
    });
    expect(joiner.feed({ verb: "b", params: { c: "z" }, body: "BB" })).toEqual({
      message: { verb: "b", params: { id: "ab", mime: "image/png" }, body: "AABB" },
    });
  });

  it("drops an interrupted sequence with an error and still delivers the interrupting message", () => {
    const joiner = new TspChunkJoiner();
    joiner.feed({ verb: "f", params: { c: "1", m: "1" }, body: "{" });
    const result = joiner.feed({ verb: "x", params: {}, body: "{}" });
    expect(result.message).toEqual({ verb: "x", params: {}, body: "{}" });
    expect(result.error).toMatch(/dropped: interrupted/);
  });
});

describe("encodeTsp", () => {
  it("leaves nothing a shell would expand when no program reads the reply", () => {
    const line = encodeTsp("e", { ev: "error", msg: "unknown surface $(touch /tmp/pwn) `id` !!" });
    expect(line).not.toMatch(/[$`!]/);
    const json = line.slice(line.indexOf(";", 6) + 1, -2);
    expect(JSON.parse(json).msg).toBe("unknown surface $(touch /tmp/pwn) `id` !!");
  });

  it("frames a reply as one APC string", () => {
    expect(encodeTsp("e", { ev: "ack", sf: "s:1", s: 3 })).toBe(
      `${ESC}_tsp;e;{"ev":"ack","sf":"s:1","s":3}${ESC}\\`,
    );
  });
});
