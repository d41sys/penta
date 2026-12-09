import { describe, expect, it } from "vitest";
import { DEFAULT_TSP_SETTINGS } from "../tsp/settings";
import {
  clampSetting,
  DEFAULT_APPEARANCE,
  parseAppearance,
  resolveTheme,
  TERM_LIMITS,
  zoomTermFontSize,
} from "./appearance";

describe("parseAppearance", () => {
  it("clamps every numeric terminal field to its range and snaps it to the step", () => {
    const cfg = parseAppearance({
      termFontSize: 4,
      termFontWeight: 1000,
      termFontWeightBold: 649,
      termLineHeight: 0.5,
      termLetterSpacing: 0.3,
      termPadding: 41,
      termScrollback: 250000,
      termMinContrast: 4.4,
      cursorWidth: 0,
      scrollSpeed: 10,
    });
    expect(cfg).toMatchObject({
      termFontSize: 8,
      termFontWeight: 900,
      termFontWeightBold: 600,
      termLineHeight: 1,
      termLetterSpacing: 0.5,
      termPadding: 40,
      termScrollback: 100000,
      termMinContrast: 4.5,
      cursorWidth: 1,
      scrollSpeed: 25,
    });
  });

  it("keeps the default line height and letter spacing on their step grids", () => {
    expect(clampSetting(1.38, TERM_LIMITS.lineHeight, 0)).toBe(1.38);
    expect(clampSetting(1.379, TERM_LIMITS.lineHeight, 0)).toBe(1.38);
    expect(clampSetting(-3, TERM_LIMITS.letterSpacing, 0)).toBe(-1);
    expect(clampSetting("2", TERM_LIMITS.letterSpacing, 0)).toBe(0);
  });

  it("defaults unknown enum values and non-boolean flags field by field", () => {
    const cfg = parseAppearance({
      theme: "sepia",
      termPalette: "not-a-palette",
      cursorInactiveStyle: "blink",
      optionAsMeta: "LEFT",
      scrollbar: "auto",
      copyOnSelect: "yes",
      termBoldAsBright: false,
    });
    expect(cfg).toMatchObject({
      theme: DEFAULT_APPEARANCE.theme,
      termPalette: DEFAULT_APPEARANCE.termPalette,
      cursorInactiveStyle: DEFAULT_APPEARANCE.cursorInactiveStyle,
      optionAsMeta: DEFAULT_APPEARANCE.optionAsMeta,
      scrollbar: DEFAULT_APPEARANCE.scrollbar,
      copyOnSelect: DEFAULT_APPEARANCE.copyOnSelect,
      termBoldAsBright: false,
    });
    expect(parseAppearance({ theme: "system", termPalette: "dark-nord" })).toMatchObject({
      theme: "system",
      termPalette: "dark-nord",
    });
  });

  it("parses program settings on their own, keeping valid fields of a partial object", () => {
    expect(parseAppearance({})?.programs).toEqual(DEFAULT_TSP_SETTINGS);
    expect(parseAppearance({ programs: "reader" })?.programs).toEqual(DEFAULT_TSP_SETTINGS);
    expect(
      parseAppearance({ programs: { chatStyle: "spine", tabWidth: 40, prefsPlacement: "dock" } })
        ?.programs,
    ).toEqual({ ...DEFAULT_TSP_SETTINGS, chatStyle: "spine", tabWidth: 16 });
  });

  it("rejects stored values that are not objects", () => {
    for (const raw of [null, [], "dark", 42]) {
      expect(parseAppearance(raw)).toBeNull();
    }
  });
});

describe("terminal zoom and system theme", () => {
  it("zooms the font size within 8–32 and resets to the default", () => {
    expect(zoomTermFontSize(32, 1)).toBe(32);
    expect(zoomTermFontSize(8, -1)).toBe(8);
    expect(zoomTermFontSize(20, 0)).toBe(DEFAULT_APPEARANCE.termFontSize);
  });

  it("resolves System from the system appearance and keeps explicit choices", () => {
    expect(resolveTheme("system", true)).toBe("dark");
    expect(resolveTheme("system", false)).toBe("light");
    expect(resolveTheme("dark", false)).toBe("dark");
  });
});
