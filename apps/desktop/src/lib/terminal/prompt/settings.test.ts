import { describe, expect, it } from "vitest";
import { DEFAULT_PROMPT_SETTINGS, parsePromptSettings, resolvePromptLook } from "./settings";

describe("parsePromptSettings", () => {
  it("reads Tern's own prompt_parts layout", () => {
    const parsed = parsePromptSettings({
      style: "starship",
      layout: {
        left: ["dir", "vcs", "node_version", "virtualenv", "background_jobs", "status"],
        right: ["command_execution_time"],
      },
    });
    expect(parsed.left).toEqual([
      "dir",
      "vcs",
      "node_version",
      "virtualenv",
      "background_jobs",
      "status",
    ]);
    expect(parsed.right).toEqual(["command_execution_time"]);
  });

  it("keeps segments it does not draw, drops malformed names and duplicates", () => {
    const parsed = parsePromptSettings({ left: ["dir", "kubecontext", "dir", "Bad Name", 3] });
    expect(parsed.left).toEqual(["dir", "kubecontext"]);
  });

  it("falls back per part on bad values", () => {
    expect(parsePromptSettings({ style: "imported", blankLine: "yes", char: "" })).toEqual(
      DEFAULT_PROMPT_SETTINGS,
    );
    expect(parsePromptSettings(null)).toEqual(DEFAULT_PROMPT_SETTINGS);
  });

  it("takes a prompt character of one or two characters, without control codes", () => {
    expect(parsePromptSettings({ char: " λ " }).char).toBe("λ");
    expect(parsePromptSettings({ char: "→→→" }).char).toBeNull();
    expect(parsePromptSettings({ char: "\u001b" }).char).toBeNull();
  });
});

describe("resolvePromptLook", () => {
  it("takes the preset's part where the user picked none", () => {
    const look = resolvePromptLook({ ...DEFAULT_PROMPT_SETTINGS, style: "robbyrussell" });
    expect(look).toMatchObject({ left: ["dir", "vcs"], right: [], blankLine: false, char: "➜" });
  });

  it("puts the user's parts over the preset's", () => {
    const look = resolvePromptLook({
      style: "starship",
      left: ["time"],
      right: [],
      blankLine: false,
      collapse: true,
      char: "$",
    });
    expect(look).toMatchObject({
      left: ["time"],
      right: [],
      blankLine: false,
      collapse: true,
      char: "$",
    });
  });
});
