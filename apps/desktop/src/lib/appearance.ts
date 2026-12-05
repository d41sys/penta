import type { SpinnerVariant } from "../components/PentaSpinner";
import type { ThemeMode } from "./types";

export type AccentPresetId = "cyan" | "cobalt" | "emerald" | "amber" | "rose" | "mono";
export type LayoutStyle = "islands" | "flush";
export type UiDensity = "compact" | "default" | "comfortable";
export type CornerStyle = "sharp" | "soft" | "round";
export type CursorShape = "block" | "bar" | "underline";
export type LoaderStyle = Exclude<SpinnerVariant, "pulse">;
export type UiLocale = "en" | "vi";

export const LOADER_STYLES: Array<{ value: LoaderStyle; label: string }> = [
  { value: "orbit", label: "Orbit 3D" },
  { value: "dual-orbit", label: "Dual Orbit" },
  { value: "triad", label: "Triad 3D" },
  { value: "helix", label: "Helix Wave" },
  { value: "radar", label: "Radar Sweep" },
  { value: "neural", label: "Neural Core" },
  { value: "matrix", label: "Quantum Matrix" },
];

export interface AppearanceConfig {
  theme: ThemeMode;
  accent: AccentPresetId;
  layout: LayoutStyle;
  density: UiDensity;
  corners: CornerStyle;
  termFontSize: number;
  cursorStyle: CursorShape;
  cursorBlink: boolean;
  spinnerStyle: LoaderStyle;
  glassBackdrop: boolean;
  privacyBlur: boolean;
  locale: UiLocale;
}

export interface AccentPreset {
  id: AccentPresetId;
  label: string;
  dark: string;
  light: string;
}

export const ACCENT_PRESETS: AccentPreset[] = [
  { id: "cyan", label: "Tern Cyan", dark: "#1ba6e0", light: "#0e85b8" },
  { id: "cobalt", label: "Cobalt", dark: "#4f8df7", light: "#2563eb" },
  { id: "emerald", label: "Emerald", dark: "#34c174", light: "#15803d" },
  { id: "amber", label: "Amber", dark: "#e8a33d", light: "#b45309" },
  { id: "rose", label: "Rose", dark: "#f06285", light: "#be123c" },
  { id: "mono", label: "Monochrome", dark: "#9ba3b1", light: "#4b5262" },
];

export const DEFAULT_APPEARANCE: AppearanceConfig = {
  theme: "dark",
  accent: "cyan",
  layout: "islands",
  density: "default",
  corners: "round",
  termFontSize: 13,
  cursorStyle: "block",
  cursorBlink: true,
  spinnerStyle: "orbit",
  glassBackdrop: true,
  privacyBlur: false,
  locale: "en",
};

const STORAGE_KEY = "penta-appearance-v1";

export function loadAppearance(): AppearanceConfig {
  if (typeof window === "undefined") {
    return DEFAULT_APPEARANCE;
  }
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as Partial<AppearanceConfig>;
      const fontSize =
        typeof parsed.termFontSize === "number"
          ? Math.max(11, Math.min(18, Math.round(parsed.termFontSize)))
          : DEFAULT_APPEARANCE.termFontSize;
      return {
        theme: parsed.theme === "light" || parsed.theme === "dark" ? parsed.theme : "dark",
        accent: ACCENT_PRESETS.some((p) => p.id === parsed.accent)
          ? (parsed.accent as AccentPresetId)
          : "cyan",
        layout: parsed.layout === "flush" ? "flush" : "islands",
        density:
          parsed.density === "compact" || parsed.density === "comfortable"
            ? parsed.density
            : "default",
        corners: parsed.corners === "sharp" || parsed.corners === "soft" ? parsed.corners : "round",
        termFontSize: fontSize,
        cursorStyle:
          parsed.cursorStyle === "bar" || parsed.cursorStyle === "underline"
            ? parsed.cursorStyle
            : "block",
        cursorBlink: typeof parsed.cursorBlink === "boolean" ? parsed.cursorBlink : true,
        spinnerStyle: LOADER_STYLES.some((s) => s.value === parsed.spinnerStyle)
          ? (parsed.spinnerStyle as LoaderStyle)
          : "orbit",
        glassBackdrop: typeof parsed.glassBackdrop === "boolean" ? parsed.glassBackdrop : true,
        privacyBlur: typeof parsed.privacyBlur === "boolean" ? parsed.privacyBlur : false,
        locale: parsed.locale === "vi" ? "vi" : "en",
      };
    }
    const legacyTheme = window.localStorage.getItem("penta-theme");
    if (legacyTheme === "light" || legacyTheme === "dark") {
      return { ...DEFAULT_APPEARANCE, theme: legacyTheme };
    }
  } catch {
    // Ignore storage read errors
  }
  return DEFAULT_APPEARANCE;
}

export function saveAppearance(cfg: AppearanceConfig): void {
  if (typeof window === "undefined") {
    return;
  }
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(cfg));
    window.localStorage.setItem("penta-theme", cfg.theme);
  } catch {
    // Ignore storage write errors
  }
}

export function resolveAccentHex(accent: AccentPresetId, theme: ThemeMode): string {
  const preset = ACCENT_PRESETS.find((p) => p.id === accent) ?? ACCENT_PRESETS[0];
  return theme === "light" ? (preset?.light ?? "#0e85b8") : (preset?.dark ?? "#1ba6e0");
}

export function applyAppearanceToDocument(cfg: AppearanceConfig): void {
  if (typeof document === "undefined") {
    return;
  }
  const root = document.documentElement;
  root.dataset.theme = cfg.theme;
  root.dataset.accent = cfg.accent;
  root.dataset.layout = cfg.layout;
  root.dataset.density = cfg.density;
  root.dataset.corners = cfg.corners;
  root.dataset.backdrop = cfg.glassBackdrop ? "glass" : "solid";
  root.dataset.privacy = cfg.privacyBlur ? "on" : "off";
}
