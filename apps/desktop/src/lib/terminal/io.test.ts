import { describe, expect, it } from "vitest";
import {
  KittyNotifications,
  type PasteRules,
  parseOsc9,
  parseOsc52,
  parseOsc777,
  pasteRisk,
  preparePaste,
  quoteUrl,
  sanitizeControls,
} from "./io";

/** The defaults, with bracketed paste off at a running program. */
const RULES: PasteRules = {
  bracketed: false,
  atPrompt: false,
  confirmRisky: true,
  confirmLarge: true,
  largeKb: 5,
  sanitize: false,
  newlinesWithoutEnter: false,
  quoteUrls: true,
};

const b64 = (text: string) => btoa(String.fromCharCode(...new TextEncoder().encode(text)));

describe("pasteRisk", () => {
  it("passes one-line text, tabs and a bracketed multi-line paste", () => {
    expect(pasteRisk("git status", RULES)).toBeNull();
    expect(pasteRisk("a\tb", RULES)).toBeNull();
    expect(pasteRisk("line one\nline two\n", { ...RULES, bracketed: true })).toBeNull();
  });

  it("flags line breaks only while the program has bracketed paste off", () => {
    expect(pasteRisk("rm -rf build\n", RULES)).toBe("multi-line");
    expect(pasteRisk("one\rtwo", RULES)).toBe("multi-line");
  });

  it("flags C0, DEL and C1 controls even inside bracketed paste", () => {
    const bracketed = { ...RULES, bracketed: true };
    expect(pasteRisk("echo \x1b[201~; id\n", bracketed)).toBe("control-codes");
    expect(pasteRisk("a\x7f", bracketed)).toBe("control-codes");
    expect(pasteRisk("a\u009b2J", bracketed)).toBe("control-codes");
  });

  it("asks nothing risky when control codes paste as symbols or breaks as NEL", () => {
    expect(pasteRisk("a\x1b[2J", { ...RULES, sanitize: true })).toBeNull();
    expect(pasteRisk("a\nb", { ...RULES, newlinesWithoutEnter: true })).toBeNull();
    expect(pasteRisk("a\x1b\nb", { ...RULES, confirmRisky: false })).toBeNull();
  });

  it("flags text over the KB threshold in UTF-8 bytes", () => {
    expect(pasteRisk("x".repeat(5 * 1024), RULES)).toBeNull();
    expect(pasteRisk("x".repeat(5 * 1024 + 1), RULES)).toBe("large");
    // é is two bytes: 2561 of them are 5122 bytes.
    expect(pasteRisk("é".repeat(2561), RULES)).toBe("large");
    expect(pasteRisk("x".repeat(1024 + 1), { ...RULES, largeKb: 1 })).toBe("large");
    expect(pasteRisk("x".repeat(6 * 1024), { ...RULES, confirmLarge: false })).toBeNull();
  });
});

describe("sanitizeControls", () => {
  it("shows C0, DEL and C1 controls as Control Pictures, keeping tabs and line breaks", () => {
    expect(sanitizeControls("a\x1b[201~b")).toBe("a\u241b[201~b");
    expect(sanitizeControls("\x00\x03\x7f")).toBe("\u2400\u2403\u2421");
    expect(sanitizeControls("x\u009b2J")).toBe("x\u241b[2J");
    expect(sanitizeControls("a\tb\r\nc")).toBe("a\tb\r\nc");
  });
});

describe("preparePaste", () => {
  it("pastes line breaks as NEL only without bracketed paste", () => {
    const nel = { ...RULES, newlinesWithoutEnter: true };
    expect(preparePaste("a\r\nb\rc\nd", nel)).toBe("a\u0085b\u0085c\u0085d");
    expect(preparePaste("a\nb", { ...nel, bracketed: true })).toBe("a\nb");
    expect(preparePaste("a\nb", RULES)).toBe("a\nb");
  });

  it("sanitizes before NEL, so the NEL it adds stays", () => {
    const both = { ...RULES, sanitize: true, newlinesWithoutEnter: true };
    expect(preparePaste("\x1b\n", both)).toBe("\u241b\u0085");
  });

  it("quotes a single URL only at the prompt", () => {
    const prompt = { ...RULES, atPrompt: true };
    expect(preparePaste("https://x.test/?a=1&b=2", prompt)).toBe("'https://x.test/?a=1&b=2'");
    expect(preparePaste("https://x.test/?a=1&b=2", RULES)).toBe("https://x.test/?a=1&b=2");
    expect(preparePaste("https://x.test/", { ...prompt, quoteUrls: false })).toBe(
      "https://x.test/",
    );
  });
});

describe("quoteUrl", () => {
  it("escapes ' as '\\''", () => {
    expect(quoteUrl("https://x.test/it's")).toBe("'https://x.test/it'\\''s'");
  });

  it("leaves non-URLs, several words and several lines alone", () => {
    expect(quoteUrl("git status")).toBeNull();
    expect(quoteUrl("x.test/path")).toBeNull();
    expect(quoteUrl("curl https://x.test/")).toBeNull();
    expect(quoteUrl("https://x.test/\nhttps://y.test/")).toBeNull();
    expect(quoteUrl("https://x.test/\n")).toBeNull();
    expect(quoteUrl("https://x.test/\x1b[2J")).toBeNull();
  });
});

describe("parseOsc52", () => {
  it("decodes a base64 UTF-8 write with its targets", () => {
    expect(parseOsc52(`c;${b64("héllo ✓")}`)).toEqual({
      kind: "write",
      targets: "c",
      text: "héllo ✓",
    });
    expect(parseOsc52(`;${b64("x")}`)).toEqual({ kind: "write", targets: "s0", text: "x" });
    expect(parseOsc52(`pc;${b64("x")}`)).toEqual({ kind: "write", targets: "pc", text: "x" });
  });

  it("reads a query as a query, never as a write", () => {
    expect(parseOsc52("c;?")).toEqual({ kind: "query", targets: "c" });
  });

  it("drops bad targets, bad base64 and empty payloads", () => {
    expect(parseOsc52(`z;${b64("x")}`)).toBeNull();
    expect(parseOsc52("c;not base64!")).toBeNull();
    expect(parseOsc52("c;")).toBeNull();
    expect(parseOsc52("c")).toBeNull();
  });
});

describe("program notifications", () => {
  it("reads OSC 9 text and skips ConEmu subcommands", () => {
    expect(parseOsc9("Build done")).toEqual({ title: "", body: "Build done" });
    expect(parseOsc9("4;1;50")).toBeNull();
    expect(parseOsc9("")).toBeNull();
  });

  it("reads OSC 777 notify with ; in the body", () => {
    expect(parseOsc777("notify;Tests;3 passed; 0 failed")).toEqual({
      title: "Tests",
      body: "3 passed; 0 failed",
    });
    expect(parseOsc777("precmd;x")).toBeNull();
  });

  it("strips control codes and line breaks from the text", () => {
    expect(parseOsc777("notify;a\x1b[31m;b\nc")).toEqual({ title: "a[31m", body: "b c" });
  });

  it("assembles kitty OSC 99 chunks by id, base64 or plain", () => {
    const kitty = new KittyNotifications();
    expect(kitty.feed("i=1:d=0;Hello")).toBeNull();
    expect(kitty.feed(`i=1:p=body:e=1;${b64("wörld")}`)).toEqual({
      title: "Hello",
      body: "wörld",
    });
    expect(kitty.feed(";Just a title")).toEqual({ title: "Just a title", body: "" });
    expect(kitty.feed("i=2:p=?;")).toBeNull();
    expect(kitty.feed("i=3:p=close;")).toBeNull();
  });
});
