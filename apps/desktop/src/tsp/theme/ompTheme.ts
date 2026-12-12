/**
 * omp's colour themes as CSS custom properties. Programs name theme keys (`accent`, `mdHeading`,
 * `toolDiffAdded`, …) in span styles; Penta exposes each as `--omp-<key>` on a surface, the way
 * https://docs.stencil.so/tern/styles/variables.html describes. Theme data is omp's built-in set
 * (MIT, packages/tui/src/theme/data; see ./omp/LICENSE).
 */

import ompDark from "./omp/dark.json";
import ompCatalog from "./omp/defaults.json";
import ompLight from "./omp/light.json";

type ColorValue = string | number;

interface OmpThemeJson {
  name: string;
  vars?: Record<string, ColorValue>;
  colors: Record<string, ColorValue>;
  terminal?: {
    background?: ColorValue;
    foreground?: ColorValue;
    chrome?: ColorValue;
    widget?: ColorValue;
    ansi?: ColorValue[];
  };
}

/** A theme with every colour as CSS text. */
export interface ResolvedOmpTheme {
  name: string;
  /** `--omp-<key>` → colour, for each key the theme sets (an empty value means "terminal default"). */
  variables: Record<string, string>;
  terminal: {
    background: string | null;
    foreground: string | null;
    chrome: string | null;
    widget: string | null;
    /** The 16 ANSI colours, when the theme names them. */
    ansi: string[] | null;
  };
}

const STANDARD_ANSI = [
  "#000000",
  "#cd0000",
  "#00cd00",
  "#cdcd00",
  "#0000ee",
  "#cd00cd",
  "#00cdcd",
  "#e5e5e5",
  "#7f7f7f",
  "#ff0000",
  "#00ff00",
  "#ffff00",
  "#5c5cff",
  "#ff00ff",
  "#00ffff",
  "#ffffff",
];

function hex2(value: number): string {
  return value.toString(16).padStart(2, "0");
}

/** Colour `index` of the xterm 256-colour palette. */
export function xterm256(index: number, ansi: readonly string[]): string {
  if (index < 16) {
    return ansi[index] ?? STANDARD_ANSI[index] ?? "#000000";
  }
  if (index < 232) {
    const steps = [0, 95, 135, 175, 215, 255];
    const n = index - 16;
    return `#${hex2(steps[Math.floor(n / 36)] ?? 0)}${hex2(steps[Math.floor(n / 6) % 6] ?? 0)}${hex2(steps[n % 6] ?? 0)}`;
  }
  const gray = 8 + (index - 232) * 10;
  return `#${hex2(gray)}${hex2(gray)}${hex2(gray)}`;
}

/** Only colour syntax reaches CSS: hex, named colours and functional notations. */
const CSS_COLOR =
  /^(#[0-9a-f]{3,8}|[a-z]+|(rgb|rgba|hsl|hsla|oklch|oklab|lab|lch|color)\([^;{}()]*\))$/i;

function resolveOmpTheme(theme: OmpThemeJson): ResolvedOmpTheme {
  const vars = theme.vars ?? {};
  const resolveAnsi = (value: ColorValue | undefined, depth: number): string | null => {
    if (value === undefined || value === "") {
      return null;
    }
    if (typeof value === "number") {
      return Number.isInteger(value) && value >= 0 && value < 256
        ? xterm256(value, STANDARD_ANSI)
        : null;
    }
    if (value in vars && depth < 8) {
      return resolveAnsi(vars[value], depth + 1);
    }
    return CSS_COLOR.test(value) ? value : null;
  };
  const ansi =
    theme.terminal?.ansi?.map(
      (value, index) => resolveAnsi(value, 0) ?? STANDARD_ANSI[index] ?? "#000000",
    ) ?? null;
  const palette = ansi ?? STANDARD_ANSI;
  const resolve = (value: ColorValue | undefined, depth: number): string | null => {
    if (value === undefined) {
      return null;
    }
    if (typeof value === "number") {
      return Number.isInteger(value) && value >= 0 && value < 256 ? xterm256(value, palette) : null;
    }
    if (value === "") {
      return "";
    }
    if (value in vars && depth < 8) {
      return resolve(vars[value], depth + 1);
    }
    return CSS_COLOR.test(value) ? value : null;
  };
  const variables: Record<string, string> = {};
  for (const [key, value] of Object.entries(theme.colors)) {
    const color = resolve(value, 0);
    if (color !== null && /^[A-Za-z0-9]+$/.test(key)) {
      variables[key] = color;
    }
  }
  return {
    name: theme.name,
    variables,
    terminal: {
      background: resolve(theme.terminal?.background, 0) || null,
      foreground: resolve(theme.terminal?.foreground, 0) || null,
      chrome: resolve(theme.terminal?.chrome, 0) || null,
      widget: resolve(theme.terminal?.widget, 0) || null,
      ansi,
    },
  };
}

/** The palettes omp ships with besides `dark` and `light`. */
const CATALOG = ompCatalog as unknown as Record<string, OmpThemeJson>;

/** omp's built-in theme names, `dark` and `light` first. */
export const OMP_THEME_NAMES: readonly string[] = ["dark", "light", ...Object.keys(CATALOG).sort()];

const resolved = new Map<string, ResolvedOmpTheme>();

/** omp's built-in theme `name`; an unknown name falls back to `dark` or `light`. */
export function ompTheme(name: string, dark: boolean): ResolvedOmpTheme {
  const key =
    name === "dark" || name === "light" || name in CATALOG ? name : dark ? "dark" : "light";
  let theme = resolved.get(key);
  if (!theme) {
    const json = key === "dark" ? ompDark : key === "light" ? ompLight : CATALOG[key];
    theme = resolveOmpTheme({ ...(json as unknown as OmpThemeJson), name: key });
    resolved.set(key, theme);
  }
  return theme;
}

/** `--omp-<key>` declarations (and `--ansi0`…`--ansi15` from the terminal palette) for a surface's style attribute. */
export function ompThemeStyle(theme: ResolvedOmpTheme): Record<string, string> {
  const style: Record<string, string> = {};
  for (const [key, color] of Object.entries(theme.variables)) {
    if (color) {
      style[`--omp-${key}`] = color;
    }
  }
  theme.terminal.ansi?.forEach((color, index) => {
    style[`--ansi${index}`] = color;
  });
  return style;
}
