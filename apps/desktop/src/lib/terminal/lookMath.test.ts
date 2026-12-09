import { describe, expect, it } from "vitest";
import {
  compensatedFontSize,
  cssFamilyList,
  faceFallbacks,
  fontSlotPlan,
  slotWeightRanges,
  thickenStroke,
  uiZoom,
  withAlpha,
} from "./lookMath";

const slots = {
  termFontFamily: "Fira Code",
  termFontFamilyBold: "",
  termFontFamilyItalic: "",
  termFontFamilyBoldItalic: "",
};

describe("UI zoom", () => {
  it("keeps zoom 1 at the default UI size and scales from 13 px", () => {
    expect(uiZoom(null)).toBe(1);
    expect(uiZoom(13)).toBe(1);
    expect(uiZoom(26)).toBe(2);
  });

  it("compensates the terminal so its text keeps its own size on screen", () => {
    for (const size of [9, 13, 15, 24]) {
      const zoom = uiZoom(size);
      expect(compensatedFontSize(14, zoom) * zoom).toBeCloseTo(14, 1);
    }
    expect(compensatedFontSize(13, 1)).toBe(13);
  });
});

describe("terminal font slots", () => {
  it("draws unset slots in the terminal font's own faces", () => {
    expect(fontSlotPlan(slots)).toEqual({
      regular: { family: "Fira Code", bold: false, italic: false },
      bold: { family: "Fira Code", bold: true, italic: false },
      italic: { family: "Fira Code", bold: false, italic: true },
      boldItalic: { family: "Fira Code", bold: true, italic: true },
    });
  });

  it("takes each set slot from its own family", () => {
    const plan = fontSlotPlan({
      ...slots,
      termFontFamilyBold: "JetBrains Mono",
      termFontFamilyBoldItalic: "Menlo",
    });
    expect(plan.bold.family).toBe("JetBrains Mono");
    expect(plan.italic.family).toBe("Fira Code");
    // Bold italic follows its own setting, not the bold or italic font.
    expect(plan.boldItalic).toEqual({ family: "Menlo", bold: true, italic: true });
  });

  it("falls back to the nearest face as it is, never a synthesized one", () => {
    expect(faceFallbacks({ family: "X", bold: true, italic: true })).toEqual([
      { family: "X", bold: true, italic: true },
      { family: "X", bold: false, italic: true },
      { family: "X", bold: true, italic: false },
      { family: "X", bold: false, italic: false },
    ]);
    // An italic-less family draws upright.
    expect(faceFallbacks({ family: "X", bold: false, italic: true })).toEqual([
      { family: "X", bold: false, italic: true },
      { family: "X", bold: false, italic: false },
    ]);
  });

  it("splits weights so xterm's regular and bold weights reach their own faces", () => {
    expect(slotWeightRanges(400, 700)).toEqual({ regular: "1 550", bold: "551 1000" });
    expect(slotWeightRanges(300, 400)).toEqual({ regular: "1 350", bold: "351 1000" });
    // Bold no heavier than regular: one set of faces serves both.
    expect(slotWeightRanges(500, 500)).toEqual({ regular: "1 1000", bold: null });
  });
});

describe("look helpers", () => {
  it("puts a typed font ahead of the built-in faces", () => {
    expect(cssFamilyList("Iosevka", "var(--font-mono-builtin)")).toBe(
      '"Iosevka", var(--font-mono-builtin)',
    );
    expect(cssFamilyList("", "var(--font-sans-builtin)")).toBe("var(--font-sans-builtin)");
  });

  it("thickens from a hairline to under half a pixel across the strength range", () => {
    expect(thickenStroke(0)).toBe(0);
    expect(thickenStroke(255)).toBe(0.45);
    expect(thickenStroke(999)).toBe(0.45);
    expect(thickenStroke(128)).toBeGreaterThan(thickenStroke(64));
  });

  it("makes hex backgrounds translucent and leaves the rest alone", () => {
    expect(withAlpha("#151820", 0.5)).toBe("rgba(21, 24, 32, 0.5)");
    expect(withAlpha("#fff", 0.25)).toBe("rgba(255, 255, 255, 0.25)");
    expect(withAlpha("#151820", 1)).toBe("#151820");
    expect(withAlpha("rgb(1, 2, 3)", 0.5)).toBe("rgb(1, 2, 3)");
  });
});
