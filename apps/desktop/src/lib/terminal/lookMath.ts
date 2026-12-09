/** The interface font size (px) the app's chrome is drawn at without zoom. */
const UI_BASE_FONT_SIZE = 13;

/** The webview zoom that draws the interface at `uiFontSize` px; `null` keeps the base size. */
export function uiZoom(uiFontSize: number | null): number {
  return (uiFontSize ?? UI_BASE_FONT_SIZE) / UI_BASE_FONT_SIZE;
}

/** The xterm.js font size that still draws `termFontSize` px on screen under webview `zoom`. */
export function compensatedFontSize(termFontSize: number, zoom: number): number {
  return zoom > 0 ? Math.round((termFontSize / zoom) * 100) / 100 : termFontSize;
}

/** A CSS font-family list: `family` (normalized) first, then `fallback`; `fallback` when empty. */
export function cssFamilyList(family: string, fallback: string): string {
  return family ? `"${family}", ${fallback}` : fallback;
}

/** `-webkit-text-stroke-width` (px) that Thicken text draws at `strength` (0–255). */
export function thickenStroke(strength: number): number {
  const share = Math.min(255, Math.max(0, strength)) / 255;
  return Math.round(share * 0.45 * 1000) / 1000;
}

/**
 * `color` (`#rgb` or `#rrggbb`) at `alpha` (0–1) as `rgba()`; other notations come back as they
 * are, since the terminal palettes only use hex.
 */
export function withAlpha(color: string, alpha: number): string {
  const hex = /^#([0-9a-f]{3}|[0-9a-f]{6})$/i.exec(color.trim())?.[1];
  if (!hex || alpha >= 1) return color;
  const full = hex.length === 3 ? [...hex].map((c) => c + c).join("") : hex;
  const channel = (i: number) => Number.parseInt(full.slice(i, i + 2), 16);
  return `rgba(${channel(0)}, ${channel(2)}, ${channel(4)}, ${Math.max(0, alpha)})`;
}

/** One face of the terminal's synthesized family: which family to draw it from, and how. */
export interface FaceRequest {
  /** The family as typed; empty is the built-in face. */
  readonly family: string;
  readonly bold: boolean;
  readonly italic: boolean;
}

export type FaceSlot = "regular" | "bold" | "italic" | "boldItalic";

export interface FontSlotSettings {
  readonly termFontFamily: string;
  readonly termFontFamilyBold: string;
  readonly termFontFamilyItalic: string;
  readonly termFontFamilyBoldItalic: string;
}

/** Whether any of Bold, Italic or Bold italic font is set apart from the terminal font. */
export function hasFontSlots(cfg: FontSlotSettings): boolean {
  return (
    cfg.termFontFamilyBold !== "" ||
    cfg.termFontFamilyItalic !== "" ||
    cfg.termFontFamilyBoldItalic !== ""
  );
}

/**
 * Where each face of the synthesized family comes from (Tern's Bold, Italic and Bold italic
 * font): the slot's own family at its weight and slant, else the terminal font's own face.
 */
export function fontSlotPlan(cfg: FontSlotSettings): Record<FaceSlot, FaceRequest> {
  const base = cfg.termFontFamily;
  return {
    regular: { family: base, bold: false, italic: false },
    bold: { family: cfg.termFontFamilyBold || base, bold: true, italic: false },
    italic: { family: cfg.termFontFamilyItalic || base, bold: false, italic: true },
    boldItalic: { family: cfg.termFontFamilyBoldItalic || base, bold: true, italic: true },
  };
}

/**
 * The faces to try for `request`, in order, so that a family without the face draws its
 * nearest one as it is (bold is never synthesized; an italic-less family draws upright):
 * bold italic, then italic, then bold, then regular.
 */
export function faceFallbacks(request: FaceRequest): FaceRequest[] {
  const { family, bold, italic } = request;
  const out: FaceRequest[] = [request];
  if (bold && italic) out.push({ family, bold: false, italic: true });
  if (italic) out.push({ family, bold, italic: false });
  if (bold) out.push({ family, bold: false, italic: false });
  return out.filter(
    (face, index) =>
      out.findIndex((other) => other.bold === face.bold && other.italic === face.italic) === index,
  );
}

/**
 * `font-weight` descriptor ranges that send xterm.js's regular weight to the regular faces and
 * its bold weight to the bold ones. The bold range is null when bold is not heavier.
 */
export function slotWeightRanges(
  weight: number,
  weightBold: number,
): { regular: string; bold: string | null } {
  if (weightBold <= weight) return { regular: "1 1000", bold: null };
  const split = Math.floor((weight + weightBold) / 2) + 1;
  return { regular: `1 ${split - 1}`, bold: `${split} 1000` };
}
