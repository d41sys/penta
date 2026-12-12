import { describe, expect, it } from "vitest";
import { newTerminalCwd, rememberSpawnCwd, takeSpawnCwd } from "./spawnCwd";

describe("newTerminalCwd", () => {
  it("starts in the focused terminal's folder, else the workspace's", () => {
    expect(newTerminalCwd("/src/app", "/work", "focused", "~/x")).toBe("/src/app");
    expect(newTerminalCwd(null, "/work", "focused", "~/x")).toBe("/work");
    expect(newTerminalCwd(null, null, "focused", "~/x")).toBeNull();
  });

  it("starts in the workspace folder whatever is focused", () => {
    expect(newTerminalCwd("/src/app", "/work", "workspace", "~/x")).toBe("/work");
    expect(newTerminalCwd("/src/app", null, "workspace", "~/x")).toBeNull();
  });

  it("starts in the custom folder as typed, leaving `~` to expand natively", () => {
    expect(newTerminalCwd("/src/app", "/work", "custom", "~/projects")).toBe("~/projects");
    expect(newTerminalCwd("/src/app", "/work", "custom", "  /opt/tools ")).toBe("/opt/tools");
  });

  it("leaves an empty custom folder to the workspace folder", () => {
    expect(newTerminalCwd("/src/app", "/work", "custom", "")).toBeNull();
    expect(newTerminalCwd("/src/app", "/work", "custom", "   ")).toBeNull();
  });
});

describe("takeSpawnCwd", () => {
  it("returns the remembered folder once", () => {
    rememberSpawnCwd("s1", "/src/app");
    expect(takeSpawnCwd("s1")).toBe("/src/app");
    expect(takeSpawnCwd("s1")).toBeNull();
    expect(takeSpawnCwd("never")).toBeNull();
  });
});
