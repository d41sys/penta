import { describe, expect, it } from "vitest";
import {
  addWidget,
  commandProgram,
  DEFAULT_WIDGET_BAR,
  formatDuration,
  formatExit,
  formatLines,
  gitInfo,
  moveWidget,
  parseWidgetBar,
  shortPath,
  tildePath,
  toggleWidgetBar,
} from "./widgets";

describe("parseWidgetBar", () => {
  it("falls back to the default for anything but an object", () => {
    expect(parseWidgetBar(undefined)).toEqual(DEFAULT_WIDGET_BAR);
    expect(parseWidgetBar(["cwd"])).toEqual(DEFAULT_WIDGET_BAR);
  });

  it("keeps known ids in order, drops unknown and repeated ones, lets spacers repeat", () => {
    const bar = parseWidgetBar({
      ids: ["cwd", "cpu", "git", "cwd", "spacer", { id: "lines" }, "size@ring", "spacer", 7],
      look: "pills",
      hidden: true,
    });
    expect(bar).toEqual({
      ids: ["cwd", "git", "spacer", "lines", "size", "spacer"],
      look: "pills",
      hidden: true,
    });
  });

  it("rejects an unknown look and a non-boolean hidden", () => {
    const bar = parseWidgetBar({ ids: ["run"], look: "neon", hidden: "yes" });
    expect(bar.look).toBe("plain");
    expect(bar.hidden).toBe(false);
  });
});

describe("editing the bar", () => {
  it("adds a widget once but a spacer any number of times", () => {
    expect(addWidget(["cwd"], "cwd")).toEqual(["cwd"]);
    expect(addWidget(["spacer"], "spacer")).toEqual(["spacer", "spacer"]);
    expect(addWidget(["cwd", "size"], "git", 1)).toEqual(["cwd", "git", "size"]);
  });

  it("moves a widget, clamping the target", () => {
    expect(moveWidget(["cwd", "git", "run"], 0, 2)).toEqual(["git", "run", "cwd"]);
    expect(moveWidget(["cwd", "git", "run"], 2, -4)).toEqual(["run", "cwd", "git"]);
  });

  it("toggling shows an empty bar with the classic set and hides a shown one", () => {
    const shown = toggleWidgetBar(DEFAULT_WIDGET_BAR);
    expect(shown.hidden).toBe(false);
    expect(shown.ids).toContain("cwd");
    const hidden = toggleWidgetBar(shown);
    expect(hidden).toEqual({ ...shown, hidden: true });
    expect(toggleWidgetBar(hidden)).toEqual(shown);
  });
});

describe("formatters", () => {
  it("abbreviates the home directory and long paths", () => {
    expect(tildePath("/Users/ann/src/penta", "ann")).toBe("~/src/penta");
    expect(tildePath("/home/ann", "ann")).toBe("~");
    expect(tildePath("/Users/annie/x", "ann")).toBe("/Users/annie/x");
    expect(shortPath("~/a/b/c/d")).toBe("…/b/c/d");
    expect(shortPath("/a/b")).toBe("/a/b");
  });

  it("reads git from prompt data defensively", () => {
    expect(gitInfo({ git: { branch: "main", dirty: true } })).toEqual({
      branch: "main",
      dirty: true,
    });
    expect(gitInfo({ git: { branch: "main", dirty: null } })).toEqual({
      branch: "main",
      dirty: null,
    });
    expect(gitInfo({ git: null })).toBeNull();
    expect(gitInfo({ git: { branch: "" } })).toBeNull();
    expect(gitInfo(null)).toBeNull();
  });

  it("counts lines and durations", () => {
    expect(formatLines(1)).toBe("1 line");
    expect(formatLines(12345)).toBe("12,345 lines");
    expect(formatDuration(820)).toBe("820ms");
    expect(formatDuration(4290)).toBe("4.2s");
    expect(formatDuration(185_000)).toBe("3m 05s");
    expect(formatDuration(3_725_000)).toBe("1h 02m");
  });

  it("says how the last command ended", () => {
    expect(formatExit(null, 10)).toBeNull();
    expect(formatExit(0, 1200)).toEqual({
      text: "✓ 1.2s",
      title: "Last command finished in 1.2s",
      tone: "ok",
    });
    expect(formatExit(127, null)).toEqual({
      text: "✗ 127",
      title: "Last command failed with 127",
      tone: "err",
    });
  });

  it("names the program a command line runs", () => {
    expect(commandProgram("sudo RUST_LOG=debug /usr/bin/cargo build")).toBe("cargo");
    expect(commandProgram("  vim notes.md")).toBe("vim");
    expect(commandProgram("")).toBe("");
  });
});
