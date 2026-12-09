import { afterEach, describe, expect, it, vi } from "vitest";
import {
  applyAppearanceToDocument,
  DEFAULT_APPEARANCE,
  loadAppearance,
  saveAppearance,
  terminalFontStack,
} from "./appearance";
import { tr } from "./i18n";
import { STARTER_PLUGINS } from "./ipc";
import { formatScopeBadge, suggestPluginsForCapability } from "./workspace";

function createMemoryStorage(initial: Record<string, string> = {}) {
  const store = new Map<string, string>(Object.entries(initial));
  return {
    getItem(key: string): string | null {
      return store.has(key) ? (store.get(key) ?? null) : null;
    },
    setItem(key: string, value: string): void {
      store.set(key, value);
    },
    removeItem(key: string): void {
      store.delete(key);
    },
  };
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("i18n.tr prototype safety", () => {
  it("resolves known keys and rejects prototype-chain properties", () => {
    expect(tr("en", "pane.history")).toBe("HTTP History");
    expect(tr("vi", "pane.history")).toBe("Lịch sử HTTP");
    expect(tr("en", "toString")).toBe("toString");
    expect(tr("en", "constructor")).toBe("constructor");
    expect(tr("en", "__proto__", "safe-fallback")).toBe("safe-fallback");
    expect(tr("vi", "valueOf", "fallback-val")).toBe("fallback-val");
  });
});

describe("appearance persistence & DOM sync", () => {
  it("handles null, array, and corrupt JSON without skipping legacy penta-theme migration", () => {
    for (const corruptValue of ["null", "[]", '"dark"', "42", "{not-json"]) {
      const storage = createMemoryStorage({
        "penta-appearance-v1": corruptValue,
        "penta-theme": "light",
      });
      vi.stubGlobal("window", { localStorage: storage });

      const cfg = loadAppearance();
      expect(cfg.theme, `failed fallback for ${corruptValue}`).toBe("light");
      expect(cfg.termFontSize).toBe(DEFAULT_APPEARANCE.termFontSize);
    }
  });

  it("guards non-finite termFontSize values and clamps valid bounds", () => {
    const storage = createMemoryStorage({
      "penta-appearance-v1": JSON.stringify({
        theme: "light",
        termFontSize: 99,
        locale: "vi",
      }),
    });
    vi.stubGlobal("window", { localStorage: storage });

    const loaded = loadAppearance();
    expect(loaded.termFontSize).toBe(32);
    expect(loaded.locale).toBe("vi");

    storage.setItem("penta-appearance-v1", JSON.stringify({ termFontSize: Number.NaN }));
    expect(loadAppearance().termFontSize).toBe(DEFAULT_APPEARANCE.termFontSize);
  });

  it("keeps the terminal font a single family that cannot break the font stack", () => {
    const storage = createMemoryStorage({
      "penta-appearance-v1": JSON.stringify({ termFontFamily: ' MesloLGS NF", serif; } ' }),
    });
    vi.stubGlobal("window", { localStorage: storage });

    const family = loadAppearance().termFontFamily;
    expect(family).toBe("MesloLGS NF serif");
    expect(terminalFontStack(family, "Geist Mono, monospace")).toBe(
      '"MesloLGS NF serif", "Penta Nerd Symbols", Geist Mono, monospace',
    );
    expect(terminalFontStack("", "Geist Mono, monospace")).toBe(
      '"Penta Nerd Symbols", Geist Mono, monospace',
    );

    storage.setItem("penta-appearance-v1", JSON.stringify({ termFontFamily: 42 }));
    expect(loadAppearance().termFontFamily).toBe("");
  });

  it("persists appearance and updates documentElement.lang", () => {
    const storage = createMemoryStorage();
    vi.stubGlobal("window", { localStorage: storage });
    const style = { setProperty: () => {}, removeProperty: () => {} };
    const root = { dataset: {} as Record<string, string>, lang: "", style };
    vi.stubGlobal("document", { documentElement: root });

    const next = { ...DEFAULT_APPEARANCE, theme: "system" as const, locale: "vi" as const };
    saveAppearance(next);
    applyAppearanceToDocument(next, "light");

    expect(loadAppearance()).toEqual(next);
    expect(root.lang).toBe("vi");
    expect(root.dataset.theme).toBe("light");
  });
});

describe("workspace scope & capability helpers", () => {
  it("filters blank and whitespace-only hosts so empty scope fails closed", () => {
    expect(formatScopeBadge(["", "   ", "\t\n"])).toBe("Scope: Locked (fail-closed)");
    expect(formatScopeBadge(["  127.0.0.1:3000 ", "", "  api.local\n"])).toBe(
      "Scope: 127.0.0.1:3000, api.local",
    );
  });

  it("short-circuits on empty or whitespace capability queries", () => {
    expect(suggestPluginsForCapability(STARTER_PLUGINS, "")).toEqual([]);
    expect(suggestPluginsForCapability(STARTER_PLUGINS, "   \t  ")).toEqual([]);
    expect(suggestPluginsForCapability(STARTER_PLUGINS, "  sqli-test ").map((p) => p.id)).toEqual([
      "sqlmap",
    ]);
  });
});
