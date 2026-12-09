import { describe, expect, it } from "vitest";
import { AnsiScreen, BOLD, escapeLength, INVERSE, UNDERLINE } from "./ansiScreen";

function screenOf(...chunks: string[]): AnsiScreen {
  const screen = new AnsiScreen();
  for (const chunk of chunks) screen.feed(chunk);
  return screen;
}

function textOf(screen: AnsiScreen): string[] {
  return Array.from({ length: screen.lineCount() }, (_, index) => screen.text(index));
}

describe("AnsiScreen", () => {
  it("joins an escape split across feeds", () => {
    const whole = screenOf("\x1b[1;31mred\x1b[0m plain");
    const split = screenOf("\x1b", "[1;", "31", "mred\x1b[", "0m plain");
    expect(textOf(split)).toEqual(["red plain"]);
    expect(split.runs(0)).toEqual(whole.runs(0));
    expect(split.styles[split.runs(0)[0]?.style ?? 0]).toMatchObject({ fg: 1, flags: BOLD });
  });

  it("joins an OSC 8 link split across feeds", () => {
    const screen = screenOf("see \x1b]8;;https://ex", "ample.com\x1b", "\\docs\x1b]8;;\x1b\\ end");
    const runs = screen.runs(0);
    expect(runs.map((run) => run.text)).toEqual(["see ", "docs", " end"]);
    expect(screen.styles[runs[1]?.style ?? 0]?.link).toBe("https://example.com");
    expect(screen.styles[runs[2]?.style ?? 0]?.link).toBe("");
  });

  it("joins a surrogate pair and a ZWJ emoji split across feeds", () => {
    const screen = screenOf("a\ud83d", "\ude00b", "\u{1f469}\u200d", "\u{1f4bb}c");
    expect(textOf(screen)).toEqual(["a\u{1f600}b\u{1f469}\u200d\u{1f4bb}c"]);
  });

  it("overwrites from the line start after CR, keeping the longer tail", () => {
    expect(textOf(screenOf("progress 10%\rprogress 100%\rdone"))).toEqual(["doneress 100%"]);
    expect(textOf(screenOf("[##   ] 40%", "\r[#####] 100%\n"))).toEqual(["[#####] 100%"]);
  });

  it("treats CRLF as one line break", () => {
    expect(textOf(screenOf("a\r\nb\r", "\nc"))).toEqual(["a", "b", "c"]);
  });

  it("erases with CSI K in each mode", () => {
    expect(textOf(screenOf("hello world\r\x1b[Kbye"))).toEqual(["bye"]);
    expect(textOf(screenOf("hello world\x1b[6D\x1b[0K"))).toEqual(["hello"]);
    expect(textOf(screenOf("hello world\x1b[7D\x1b[1K"))).toEqual(["      world"]);
    expect(textOf(screenOf("hello world\x1b[2Kx"))).toEqual(["           x"]);
  });

  it("redraws a spinner line with CR and CSI K across feeds", () => {
    const screen = new AnsiScreen();
    for (const frame of ["⠋ build", "⠙ build", "⠹ build"]) screen.feed(`\r\x1b[2K${frame}`);
    screen.feed("\r\x1b[2K✓ built\n");
    expect(textOf(screen)).toEqual(["✓ built"]);
  });

  it("steps back with backspace and overwrites", () => {
    expect(textOf(screenOf("abc\b\bX"))).toEqual(["aXc"]);
    expect(textOf(screenOf("\b\bab"))).toEqual(["ab"]);
  });

  it("moves the cursor up to rewrite an earlier line", () => {
    expect(textOf(screenOf("one\ntwo\n\x1b[2A\x1b[2Kuno\n\n"))).toEqual(["uno", "two"]);
  });

  it("drops private modes and other escapes", () => {
    expect(textOf(screenOf("\x1b[?25la\x1b(Bb\x1b]0;title\x07c\x1bPdcs\x1b\\d\x1b=e"))).toEqual([
      "abcde",
    ]);
  });

  it("parses 256-colour and truecolour in both separator forms", () => {
    const screen = screenOf(
      "\x1b[38;5;208ma\x1b[48;2;1;2;3mb\x1b[38:2::255:0:16mc\x1b[38:5:21md\x1b[7;4me",
    );
    const styles = screen.runs(0).map((run) => screen.styles[run.style]);
    expect(styles[0]).toMatchObject({ fg: 208, bg: null });
    expect(styles[1]).toMatchObject({ fg: 208, bg: "#010203" });
    expect(styles[2]).toMatchObject({ fg: "#ff0010", bg: "#010203" });
    expect(styles[3]).toMatchObject({ fg: 21 });
    expect(styles[4]?.flags).toBe(INVERSE | UNDERLINE);
  });

  it("maps bright colours and resets single attributes", () => {
    const screen = screenOf("\x1b[1;92;101ma\x1b[22;39mb\x1b[49mc");
    const styles = screen.runs(0).map((run) => screen.styles[run.style]);
    expect(styles[0]).toMatchObject({ fg: 10, bg: 9, flags: BOLD });
    expect(styles[1]).toMatchObject({ fg: null, bg: 9, flags: 0 });
    expect(styles[2]).toMatchObject({ fg: null, bg: null, flags: 0 });
  });

  it("keeps a wide character's two cells together when half is overwritten", () => {
    expect(textOf(screenOf("漢字\rab"))).toEqual(["ab字"]);
    expect(textOf(screenOf("漢字\x1b[2GX"))).toEqual([" X字"]);
  });

  it("leaves out a trailing newline and plain trailing blanks", () => {
    const screen = screenOf("a   \n\n");
    expect(screen.lineCount()).toBe(1);
    expect(screen.text(0)).toBe("a");
  });

  it("bumps only the chunk a change lands in", () => {
    const screen = new AnsiScreen();
    screen.feed(`${"x\n".repeat(70)}`);
    const before = [...screen.chunkVersions];
    screen.feed("tail");
    expect(screen.chunkVersions[0]).toBe(before[0]);
    expect(screen.chunkVersions[1]).toBeGreaterThan(before[1] ?? 0);
  });
});

describe("escapeLength", () => {
  it("reports incomplete and malformed sequences", () => {
    expect(escapeLength("\x1b", 0)).toBe(-1);
    expect(escapeLength("\x1b[12", 0)).toBe(-1);
    expect(escapeLength("\x1b]8;;x", 0)).toBe(-1);
    expect(escapeLength("\x1b[1m", 0)).toBe(4);
    expect(escapeLength("\x1b\x01", 0)).toBe(0);
  });
});
