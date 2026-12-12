import { describe, expect, it } from "vitest";
import {
  buildSegments,
  formatDuration,
  gitText,
  parsePromptState,
  shortenPath,
  statusText,
} from "./segments";

describe("formatDuration", () => {
  it("hides commands under two seconds", () => {
    expect(formatDuration(null)).toBeNull();
    expect(formatDuration(1999)).toBeNull();
  });

  it("shows tenths under ten seconds, then whole units", () => {
    expect(formatDuration(2000)).toBe("2s");
    expect(formatDuration(2560)).toBe("2.5s");
    expect(formatDuration(42_900)).toBe("42s");
    expect(formatDuration(65_000)).toBe("1m 5s");
    expect(formatDuration(120_000)).toBe("2m");
    expect(formatDuration(3_600_000 + 180_000 + 7000)).toBe("1h 3m");
  });
});

describe("shortenPath", () => {
  it("writes the home directory as ~", () => {
    expect(shortenPath("/Users/me", "/Users/me", 3)).toBe("~");
    expect(shortenPath("/Users/me/src", "/Users/me/", 3)).toBe("~/src");
    expect(shortenPath("/Users/meme/src", "/Users/me", 0)).toBe("/Users/meme/src");
  });

  it("keeps the last parts, counting ~ as one", () => {
    expect(shortenPath("/Users/me/a/b", "/Users/me", 3)).toBe("~/a/b");
    expect(shortenPath("/Users/me/a/b/c", "/Users/me", 3)).toBe("a/b/c");
    expect(shortenPath("/usr/local/lib/node", null, 3)).toBe("local/lib/node");
    expect(shortenPath("/usr/lib", null, 3)).toBe("/usr/lib");
    expect(shortenPath("/", "/Users/me", 1)).toBe("/");
  });
});

describe("status and git", () => {
  it("names signals and hides success", () => {
    expect(statusText(0)).toBeNull();
    expect(statusText(1)).toBe("1");
    expect(statusText(130)).toBe("INT");
    expect(statusText(255)).toBe("255");
  });

  it("marks a dirty work tree", () => {
    expect(gitText({ branch: "main", dirty: true })).toBe("main *");
    expect(gitText({ branch: "main", dirty: null })).toBe("main");
  });
});

describe("buildSegments", () => {
  const state = parsePromptState(
    {
      cwd: "/Users/me/src/penta",
      status: 130,
      duration_ms: 5400,
      jobs: 2,
      venv: "env",
      user: "me",
      host: "mac",
      git: { branch: "main", dirty: false },
    },
    { home: "/Users/me", node: "v22.1.0" },
  );

  it("builds the user's starship layout, skipping segments with nothing to show", () => {
    const left = buildSegments(
      ["dir", "vcs", "node_version", "virtualenv", "background_jobs", "status", "kubecontext"],
      state,
      "starship",
      new Date(2026, 0, 1, 9, 5, 7),
    );
    expect(left.map((s) => [s.lead, s.text, s.tone])).toEqual([
      ["", "~/src/penta", "dir"],
      ["on", "main", "vcs"],
      ["via", "v22.1.0", "node"],
      ["via", "(env)", "venv"],
      ["", "✦ 2", "jobs"],
      ["", "✘ INT", "error"],
    ]);
  });

  it("drops starship's words in other styles", () => {
    const right = buildSegments(
      ["command_execution_time", "context", "time"],
      state,
      "lean",
      new Date(2026, 0, 1, 9, 5, 7),
    );
    expect(right.map((s) => [s.lead, s.text])).toEqual([
      ["", "5.4s"],
      ["", "me@mac"],
      ["", "09:05:07"],
    ]);
  });

  it("ignores malformed payload fields", () => {
    const bad = parsePromptState({ cwd: 3, git: { branch: "" }, jobs: -1, status: "x" }, null);
    expect(
      buildSegments(["dir", "vcs", "background_jobs", "status"], bad, "starship", new Date()),
    ).toEqual([]);
  });
});
