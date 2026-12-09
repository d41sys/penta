import { describe, expect, it, vi } from "vitest";
import { pasteRisk } from "./terminalPool";

vi.mock("@xterm/xterm", () => ({ Terminal: class {} }));
vi.mock("@xterm/addon-fit", () => ({ FitAddon: class {} }));

describe("pasteRisk", () => {
  it("passes one-line text, tabs and a bracketed multi-line paste", () => {
    expect(pasteRisk("git status", false)).toBeNull();
    expect(pasteRisk("a\tb", false)).toBeNull();
    expect(pasteRisk("line one\nline two\n", true)).toBeNull();
  });

  it("flags line breaks only while the program has bracketed paste off", () => {
    expect(pasteRisk("rm -rf build\n", false)).toBe("multi-line");
    expect(pasteRisk("one\rtwo", false)).toBe("multi-line");
  });

  it("flags C0, DEL and C1 controls even inside bracketed paste", () => {
    expect(pasteRisk("echo \x1b[201~; id\n", true)).toBe("control-codes");
    expect(pasteRisk("a\x7f", true)).toBe("control-codes");
    expect(pasteRisk("a\u009b2J", true)).toBe("control-codes");
  });

  it("flags text over 5000 characters", () => {
    expect(pasteRisk("x".repeat(5000), false)).toBeNull();
    expect(pasteRisk("x".repeat(5001), true)).toBe("large");
  });
});
