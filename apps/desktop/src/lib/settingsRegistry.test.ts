import { describe, expect, it } from "vitest";
import {
  SETTINGS_REGISTRY,
  SETTINGS_SECTION_LABELS,
  SETTINGS_TABS,
  type SettingsEntry,
  searchSettings,
  sectionsOf,
} from "./settingsRegistry";

const ids = (items: SettingsEntry[]) => items.map((item) => item.id);

describe("searchSettings", () => {
  it("ranks an exact label above prefix, word and keyword matches", () => {
    const registry: SettingsEntry[] = [
      {
        id: "kw",
        label: "Network",
        section: "storage",
        keywords: ["proxy"],
        scope: "workspace",
        pane: "settings",
      },
      {
        id: "word",
        label: "Upstream proxy rules",
        section: "storage",
        keywords: [],
        scope: "workspace",
        pane: "settings",
      },
      {
        id: "prefix",
        label: "Proxy listener",
        section: "storage",
        keywords: [],
        scope: "workspace",
        pane: "settings",
      },
      {
        id: "exact",
        label: "Proxy",
        section: "storage",
        keywords: [],
        scope: "workspace",
        pane: "settings",
      },
    ];
    expect(ids(searchSettings("proxy", "all", registry))).toEqual([
      "exact",
      "prefix",
      "word",
      "kw",
    ]);
  });

  it("requires every token to match and ignores case and spacing", () => {
    expect(ids(searchSettings("  PROXY  ca ")).at(0)).toBe("ca-cert");
    expect(searchSettings("proxy zzznothing")).toEqual([]);
  });

  it("finds settings by keyword when the label does not mention the word", () => {
    expect(ids(searchSettings("dark"))).toEqual(["theme", "terminal-palette"]);
    expect(ids(searchSettings("token")).slice(0, 1)).toEqual(["vault"]);
  });

  it("filters by user or workspace scope", () => {
    const user = searchSettings("", "user");
    expect(user.length).toBeGreaterThan(0);
    expect(user.every((item) => item.scope === "user")).toBe(true);
    expect(ids(searchSettings("theme", "workspace"))).toEqual([]);
    expect(searchSettings("")).toHaveLength(SETTINGS_REGISTRY.length);
  });

  it("maps results to the Settings sections that hold them", () => {
    const sections = sectionsOf(searchSettings("scope"));
    expect(sections.has("scope")).toBe(true);
    expect(sections.has("appearance")).toBe(false);
    expect(sectionsOf(searchSettings("luau")).size).toBe(0);
  });

  it("keeps registry ids unique", () => {
    expect(new Set(ids([...SETTINGS_REGISTRY])).size).toBe(SETTINGS_REGISTRY.length);
  });
});

describe("SETTINGS_TABS", () => {
  it("puts every Settings section in exactly one tab, so none is unreachable", () => {
    const tabbed = SETTINGS_TABS.flatMap((tab) => tab.sections);
    expect([...tabbed].sort()).toEqual(Object.keys(SETTINGS_SECTION_LABELS).sort());
  });
});
