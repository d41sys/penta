import { describe, expect, it } from "vitest";
import { TspSession } from "./session";

const ESC = "\x1b";
const apc = (verb: string, body: unknown, params = "") =>
  `${ESC}_tsp;${verb};${params}${typeof body === "string" ? body : JSON.stringify(body)}${ESC}\\`;

const HELLO = apc("q", { q: "hello", v: [1], app: "omp" });

/** `held`: pty writes resolve only on `release()`, like a slow Tauri invoke. */
function harness(enabled = true, held = false, logReplies = true) {
  const writes: string[] = [];
  const order: string[] = [];
  let release: () => void = () => {};
  let cols = 100;
  const session = new TspSession({
    write: (data) => {
      writes.push(data);
      if (logReplies) {
        order.push("reply");
      }
      if (!held) {
        return Promise.resolve();
      }
      return new Promise<void>((resolve) => {
        release = resolve;
      });
    },
    cols: () => cols,
    cell: () => ({ w: 8, h: 17 }),
    fontSize: () => 13,
    dark: () => true,
    reduceMotion: () => false,
    enabled: () => enabled,
  });
  const grid = (text: string) => order.push(`grid:${text}`);
  return {
    session,
    writes,
    order,
    grid,
    release: () => release(),
    setCols: (next: number) => {
      cols = next;
    },
  };
}

const events = (writes: string[]) =>
  writes.map(
    (data) => JSON.parse(data.slice(data.indexOf(";", 6) + 1, -2)) as Record<string, unknown>,
  );

describe("TspSession", () => {
  it("writes the hello reply before the DA1 that follows it reaches the grid", async () => {
    const h = harness(true, true);
    const done = h.session.ingest(
      `${apc("q", { q: "hello", v: [1], app: "omp" })}${ESC}[c`,
      h.grid,
    );
    await Promise.resolve();
    expect(h.order).toEqual(["reply"]);
    h.release();
    await done;
    expect(h.order).toEqual(["reply", `grid:${ESC}[c`]);
    const [reply] = events(h.writes);
    expect(reply).toMatchObject({
      r: "hello",
      v: 1,
      term: "penta",
      cols: 100,
      cell: { w: 8, h: 17 },
      dark: true,
    });
    expect(reply?.kinds).toHaveLength(52);
  });

  it("stays silent when native surfaces are off, so the program draws rows", async () => {
    const h = harness(false);
    await h.session.ingest(apc("q", { q: "hello", v: [1] }), h.grid);
    expect(h.writes).toEqual([]);
  });

  it("rebuilds documents from a replay without answering the program", async () => {
    const h = harness();
    const stream =
      apc("q", { q: "hello", v: [1] }) +
      apc("o", { id: "s:1", mode: "inline" }) +
      apc("f", { sf: "s:1", s: 1, ops: [["add", "main", "s:1", null, { id: "main", k: "col" }]] });
    await h.session.ingest(stream, h.grid, true);
    await Promise.resolve();
    expect(h.writes).toEqual([]);
    expect(h.session.document("s:1")?.region("main")).toBeDefined();
  });

  it("reports a frame for a surface it does not hold, so the program reopens it", async () => {
    const h = harness();
    await h.session.ingest(HELLO + apc("f", { sf: "s:9", s: 4, ops: [] }), h.grid);
    h.writes.shift();
    expect(events(h.writes)).toEqual([
      { ev: "error", sf: "s:9", s: 4, msg: "unknown surface s:9" },
    ]);
  });

  it("answers an adopt for an unknown surface with gone", async () => {
    const h = harness();
    await h.session.ingest(HELLO + apc("o", { id: "s:1", adopt: true }), h.grid);
    h.writes.shift();
    expect(events(h.writes)).toEqual([{ ev: "gone", ids: ["s:1"] }]);
  });

  it("keeps a blob only when its bytes match the sha256 id", async () => {
    const h = harness();
    const bytes = new TextEncoder().encode("png-bytes");
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
    const good = Array.from(digest, (byte) => byte.toString(16).padStart(2, "0")).join("");
    const bad = "0".repeat(64);
    const base64 = btoa("png-bytes");
    await h.session.ingest(HELLO + apc("b", base64, `id=${good};mime=image/png;`), h.grid);
    h.writes.shift();
    await h.session.ingest(apc("b", base64, `id=${bad};mime=image/png;`), h.grid);
    expect(h.session.blob(good)?.url).toBe(`data:image/png;base64,${base64}`);
    expect(h.session.blob(bad)).toBeUndefined();
    expect(events(h.writes)[0]?.msg).toMatch(/does not match its bytes/);
  });

  it("sends nothing for a surface after the program closed it", async () => {
    const h = harness();
    await h.session.ingest(
      HELLO + apc("o", { id: "s:1" }) + apc("x", { id: "s:1", keep: false }),
      h.grid,
    );
    const before = h.writes.length;
    h.session.emit("s:1", { ev: "action", id: "main", act: "x" });
    expect(h.writes).toHaveLength(before);
  });

  describe("surface modes", () => {
    const P = `${ESC}]133;A${ESC}\\`;
    const main = (sf: string) =>
      apc("f", { sf, s: 1, ops: [["add", "main", sf, null, { id: "main", k: "col" }]] });

    /**
     * A program that said hello, with the grid's steps in order. Replies stay out of the order,
     * and `replies()` leaves out resizes.
     */
    async function withGrid() {
      const h = harness(true, false, false);
      await h.session.ingest(HELLO, h.grid);
      h.writes.length = 0;
      const grid = {
        anchor: async (sf: string) => {
          h.order.push(`anchor:${sf}`);
        },
        release: async (sf: string, undo: boolean) => {
          h.order.push(`release:${sf}:${undo}`);
        },
        settle: async () => {
          h.order.push("settle");
        },
      };
      h.session.setGrid(grid);
      const state = () =>
        h.session
          .snapshot()
          .surfaces.map(
            (doc) => `${doc.id}:${doc.meta.mode}:${doc.meta.closed ? "closed" : "live"}`,
          );
      const replies = () => events(h.writes).filter((event) => event.ev !== "resize");
      return { ...h, state, replies };
    }

    it("anchors inline and flow surfaces in stream order, before the output after them", async () => {
      const h = await withGrid();
      await h.session.ingest(
        `a${apc("o", { id: "f", mode: "flow" })}b${apc("o", { id: "sc", mode: "screen" })}c`,
        h.grid,
      );
      expect(h.order).toEqual(["grid:a", "anchor:f", "grid:b", "grid:c"]);
    });

    it("holds grid output until the views have drawn a changed flow block", async () => {
      const h = await withGrid();
      await h.session.ingest(`${apc("o", { id: "f", mode: "flow" })}${main("f")}out`, h.grid);
      expect(h.order).toEqual(["anchor:f", "settle", "grid:out"]);
    });

    it("keeps flow surfaces at the prompt and discards inline and screen ones", async () => {
      const h = await withGrid();
      await h.session.ingest(
        apc("o", { id: "f", mode: "flow" }) +
          apc("x", { id: "f" }) +
          apc("o", { id: "g", mode: "flow" }) +
          apc("o", { id: "i" }) +
          apc("o", { id: "sc", mode: "screen" }),
        h.grid,
      );
      // A second flow `o` closed the first as kept; the screen covers the inline one.
      expect(h.state()).toEqual([
        "f:flow:closed",
        "g:flow:live",
        "i:inline:live",
        "sc:screen:live",
      ]);
      h.order.length = 0;
      await h.session.ingest(`before${P}prompt`, h.grid);
      expect(h.state()).toEqual(["f:flow:closed", "g:flow:closed"]);
      // The kept flow block settles before the output after it.
      expect(h.order).toEqual(["settle", "grid:before", "release:i:true", `grid:${P}prompt`]);
    });

    it("closes the live inline surface as kept when another opens, and discards screens", async () => {
      const h = await withGrid();
      await h.session.ingest(
        apc("o", { id: "a" }) + apc("o", { id: "sc", mode: "screen" }) + apc("o", { id: "b" }),
        h.grid,
      );
      expect(h.state()).toEqual(["a:inline:closed", "b:inline:live"]);
    });

    it("discards a screen surface on close whatever keep says, and undoes an inline anchor on keep:false", async () => {
      const h = await withGrid();
      await h.session.ingest(
        apc("o", { id: "i" }) +
          apc("o", { id: "sc", mode: "screen" }) +
          apc("x", { id: "sc", keep: true }) +
          apc("x", { id: "i", keep: false }),
        h.grid,
      );
      expect(h.state()).toEqual([]);
      expect(h.order).toEqual(["anchor:i", "release:i:true"]);
    });

    it("adopts a kept inline surface with its document, and ignores an adopt of a live one", async () => {
      const h = await withGrid();
      await h.session.ingest(apc("o", { id: "i" }) + main("i") + apc("x", { id: "i" }), h.grid);
      const kept = h.session.document("i");
      await h.session.ingest(apc("o", { id: "i", adopt: true, title: "again" }), h.grid);
      const adopted = h.session.document("i");
      expect(adopted).toBe(kept);
      expect(adopted?.meta).toMatchObject({ closed: false, title: "again" });
      expect(adopted?.region("main")).toBeDefined();
      await h.session.ingest(apc("o", { id: "i", adopt: true }), h.grid);
      expect(h.replies()).toEqual([]);
      expect(h.order.filter((step) => step.startsWith("anchor"))).toEqual(["anchor:i"]);
    });

    it("sends nothing about a surface opened with listen:false", async () => {
      const h = await withGrid();
      await h.session.ingest(
        apc("o", { id: "ls", mode: "flow", listen: false }) +
          apc("f", { sf: "ls", s: 1, ops: [["del", "nope"]] }),
        h.grid,
      );
      h.session.emit("ls", { ev: "action", id: "main", act: "x" });
      expect(h.writes).toEqual([]);
    });

    it("reports a surface whose anchor row left the grid as gone", async () => {
      const h = await withGrid();
      await h.session.ingest(apc("o", { id: "f", mode: "flow" }), h.grid);
      h.session.anchorLost("f");
      expect(h.state()).toEqual([]);
      expect(h.replies()).toEqual([{ ev: "gone", sf: "f", ids: ["f"] }]);
    });
  });

  describe("replies only reach a program", () => {
    it("draws nothing and says nothing for TSP that cat printed, with no program attached", async () => {
      const h = harness();
      await h.session.ingest(
        apc("o", { id: "s:1", mode: "screen" }) +
          apc("f", {
            sf: "s:1",
            s: 1,
            ops: [["add", "main", "s:1", null, { id: "main", k: "col" }]],
          }) +
          apc("f", { sf: "$(touch /tmp/pwn)", s: 1, ops: [] }) +
          apc("q", { q: "blobs", ids: ["x"] }) +
          apc("s", { sf: "s:1", name: "a", css: "a{}" }),
        h.grid,
      );
      expect(h.writes).toEqual([]);
      expect(h.session.document("s:1")).toBeUndefined();
      expect(h.session.attached()).toBe(false);
    });

    it("forgets the program at the prompt, so later resizes and acks are not typed into the shell", async () => {
      const h = harness();
      await h.session.ingest(
        HELLO +
          apc("o", { id: "s:1" }) +
          apc("f", {
            sf: "s:1",
            s: 1,
            ops: [["add", "main", "s:1", null, { id: "main", k: "col" }]],
          }),
        h.grid,
      );
      await h.session.ingest(`${ESC}]133;A${ESC}\\$ `, h.grid);
      const before = h.writes.length;
      h.setCols(80);
      h.session.resized();
      h.session.themeChanged();
      h.session.drawn("s:1", 1);
      await Promise.resolve();
      expect(h.writes).toHaveLength(before);
      expect(h.session.attached()).toBe(false);
    });

    it("stops answering once the shell has the terminal back after the program died", async () => {
      const h = harness();
      await h.session.ingest(HELLO + apc("o", { id: "s:1" }), h.grid);
      expect(h.session.attached()).toBe(true);
      await h.session.programGone();
      const before = h.writes.length;
      h.setCols(90);
      h.session.resized();
      expect(h.writes).toHaveLength(before);
      expect(h.session.document("s:1")).toBeUndefined();
    });

    it("gives no reply to an unknown verb or query", async () => {
      const h = harness();
      await h.session.ingest(HELLO + apc("z", {}) + apc("q", { q: "future" }), h.grid);
      expect(events(h.writes).map((event) => event.r ?? event.ev)).toEqual(["hello"]);
    });

    it("ignores every TSP message while native surfaces are off", async () => {
      const h = harness(false);
      await h.session.ingest(
        apc("o", { id: "s:1" }) + apc("s", { sf: "s:1", name: "a", css: "}* {color:red}" }),
        h.grid,
      );
      expect(h.session.document("s:1")).toBeUndefined();
      expect(h.writes).toEqual([]);
    });
  });
});
