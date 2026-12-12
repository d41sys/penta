import { describe, expect, it } from "vitest";
import { type Rankable, rankPalette } from "./paletteSearch";
import { SETTINGS_REGISTRY } from "./settingsRegistry";
import { PANE_CATALOG } from "./splitTree";

// The palette's real entries, built the way App builds them.
const actions: Rankable[] = [
  ...PANE_CATALOG.map((item) => ({
    label: item.title,
    group: "Open View",
    keywords: `${item.kind} tab open`,
    primary: true,
  })),
  ...PANE_CATALOG.map((item) => ({
    label: `Split ${item.title} right`,
    group: "Split Right",
    keywords: `${item.kind} split right horizontal`,
  })),
  { label: "Increase Terminal Font Size", group: "Controls", keywords: "zoom bigger" },
  { label: "Import cURL into Repeater", group: "Controls", keywords: "curl paste request" },
  ...SETTINGS_REGISTRY.map((item) => ({
    label: `Settings: ${item.label}`,
    group: "Settings",
    keywords: `${item.keywords.join(" ")} ${item.scope} preferences settings`,
  })),
];

const top = (query: string) => rankPalette(actions, query)[0]?.label;

describe("rankPalette", () => {
  it("puts the pane a query names first", () => {
    expect(top("Intercept")).toBe("Intercept");
    expect(top("intercept")).toBe("Intercept");
    expect(top("Repeater")).toBe("Repeater");
    expect(top("hist")).toBe("HTTP History");
  });

  it("finds settings by their words", () => {
    expect(top("font")).toMatch(/font/i);
    expect(top("ui font")).toBe("Settings: UI font");
  });

  it("does not match letters scattered across a label", () => {
    const labels = rankPalette(actions, "intercept").map((a) => a.label);
    expect(labels).not.toContain("Settings: Terminal font");
    expect(labels).not.toContain("Settings: UI font");
  });

  it("returns rows grouped, so the visual order is the cursor order", () => {
    const groups = rankPalette(actions, "e").map((a) => a.group);
    const seen = new Set<string>();
    groups.forEach((group, i) => {
      if (group !== groups[i - 1]) {
        expect(seen.has(group)).toBe(false);
        seen.add(group);
      }
    });
  });

  it("keeps the given order for an empty query", () => {
    expect(rankPalette(actions, "  ")).toEqual(actions);
  });
});
