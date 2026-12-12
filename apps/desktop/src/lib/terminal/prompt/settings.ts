/**
 * The native prompt's settings (Tern's `prompt_style` and `prompt_parts`): a preset style, and
 * the parts the user picked over it. A part left `null` takes the preset's; picking a preset
 * clears them.
 */

/** The presets Penta draws. Tern's p10k import (`imported`) has no equivalent here. */
export type PromptStyle =
  | "starship"
  | "lean"
  | "classic"
  | "rainbow"
  | "pure"
  | "spaceship"
  | "robbyrussell"
  | "agnoster";

/** How a style draws its segments: coloured text, tinted chips, or solid powerline blocks. */
export type PromptLook = "plain" | "chips" | "powerline";

/** The segments Penta can draw, by their p10k element names as Tern stores them. */
export const PROMPT_SEGMENTS = [
  "dir",
  "vcs",
  "node_version",
  "virtualenv",
  "background_jobs",
  "status",
  "command_execution_time",
  "context",
  "time",
] as const;

type PromptSegmentId = (typeof PROMPT_SEGMENTS)[number];

export interface PromptSettings {
  style: PromptStyle;
  /**
   * Segment names left and right, in order. Names Penta does not draw are kept (Tern keeps
   * them "for the Tern that added it") and skipped when drawing.
   */
  left: string[] | null;
  right: string[] | null;
  /** A blank line above each prompt. Read by the shell when it starts. */
  blankLine: boolean | null;
  /** Past prompts shrink to their prompt character (the shell redraws them when it starts). */
  collapse: boolean | null;
  /** The prompt character, one or two characters. */
  char: string | null;
}

interface Preset {
  label: string;
  look: PromptLook;
  left: readonly PromptSegmentId[];
  right: readonly PromptSegmentId[];
  blankLine: boolean;
  char: string;
}

const P10K_RIGHT: readonly PromptSegmentId[] = [
  "status",
  "command_execution_time",
  "background_jobs",
  "virtualenv",
  "node_version",
  "context",
  "time",
];

export const PROMPT_PRESETS: Readonly<Record<PromptStyle, Preset>> = {
  starship: {
    label: "Starship",
    look: "plain",
    left: ["dir", "vcs", "node_version", "virtualenv", "background_jobs", "status"],
    right: ["command_execution_time"],
    blankLine: true,
    char: "❯",
  },
  lean: {
    label: "Lean",
    look: "plain",
    left: ["dir", "vcs"],
    right: P10K_RIGHT,
    blankLine: true,
    char: "❯",
  },
  classic: {
    label: "Classic",
    look: "chips",
    left: ["dir", "vcs"],
    right: P10K_RIGHT,
    blankLine: true,
    char: "❯",
  },
  rainbow: {
    label: "Rainbow",
    look: "powerline",
    left: ["dir", "vcs"],
    right: P10K_RIGHT,
    blankLine: true,
    char: "❯",
  },
  pure: {
    label: "Pure",
    look: "plain",
    left: ["dir", "vcs", "command_execution_time"],
    right: [],
    blankLine: true,
    char: "❯",
  },
  spaceship: {
    label: "Spaceship",
    look: "plain",
    left: [
      "context",
      "dir",
      "vcs",
      "node_version",
      "virtualenv",
      "command_execution_time",
      "background_jobs",
      "status",
    ],
    right: [],
    blankLine: true,
    char: "➜",
  },
  robbyrussell: {
    label: "robbyrussell",
    look: "plain",
    left: ["dir", "vcs"],
    right: [],
    blankLine: false,
    char: "➜",
  },
  agnoster: {
    label: "agnoster",
    look: "powerline",
    left: ["status", "context", "dir", "vcs"],
    right: [],
    blankLine: false,
    char: "$",
  },
};

export const PROMPT_STYLES = Object.keys(PROMPT_PRESETS) as PromptStyle[];

export const DEFAULT_PROMPT_SETTINGS: PromptSettings = {
  style: "starship",
  left: null,
  right: null,
  blankLine: null,
  collapse: null,
  char: null,
};

/** Segments one side may hold; more are dropped. */
const MAX_SEGMENTS = 24;
const SEGMENT_NAME = /^[a-z0-9_]{1,48}$/;

function segmentList(raw: unknown): string[] | null {
  if (!Array.isArray(raw)) {
    return null;
  }
  const out: string[] = [];
  for (const item of raw) {
    if (typeof item === "string" && SEGMENT_NAME.test(item) && !out.includes(item)) {
      out.push(item);
    }
    if (out.length === MAX_SEGMENTS) {
      break;
    }
  }
  return out;
}

/** A usable prompt character from `raw`: one or two printable characters, or null. */
export function parsePromptChar(raw: unknown): string | null {
  if (typeof raw !== "string") {
    return null;
  }
  const text = raw.trim();
  const chars = Array.from(text);
  if (chars.length === 0 || chars.length > 2) {
    return null;
  }
  for (const ch of chars) {
    const code = ch.codePointAt(0) ?? 0;
    if (code < 0x20 || (code >= 0x7f && code < 0xa0)) {
      return null;
    }
  }
  return text;
}

function isStyle(raw: unknown): raw is PromptStyle {
  return typeof raw === "string" && Object.hasOwn(PROMPT_PRESETS, raw);
}

/**
 * Reads the stored prompt settings. Also takes Tern's own shape (`style`, and the segments
 * under `layout.left` / `layout.right`), so a copied Tern `prompt_parts` works.
 */
export function parsePromptSettings(raw: unknown): PromptSettings {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return DEFAULT_PROMPT_SETTINGS;
  }
  const cfg = raw as Record<string, unknown>;
  const layout =
    cfg.layout && typeof cfg.layout === "object" && !Array.isArray(cfg.layout)
      ? (cfg.layout as Record<string, unknown>)
      : null;
  return {
    style: isStyle(cfg.style) ? cfg.style : DEFAULT_PROMPT_SETTINGS.style,
    left: segmentList(cfg.left ?? layout?.left),
    right: segmentList(cfg.right ?? layout?.right),
    blankLine: typeof cfg.blankLine === "boolean" ? cfg.blankLine : null,
    collapse: typeof cfg.collapse === "boolean" ? cfg.collapse : null,
    char: parsePromptChar(cfg.char),
  };
}

/** The settings with every part resolved against the style's preset. */
interface PromptLookResolved {
  style: PromptStyle;
  look: PromptLook;
  left: readonly string[];
  right: readonly string[];
  blankLine: boolean;
  collapse: boolean;
  char: string;
}

export function resolvePromptLook(settings: PromptSettings): PromptLookResolved {
  const preset = PROMPT_PRESETS[settings.style];
  return {
    style: settings.style,
    look: preset.look,
    left: settings.left ?? preset.left,
    right: settings.right ?? preset.right,
    blankLine: settings.blankLine ?? preset.blankLine,
    collapse: settings.collapse ?? false,
    char: settings.char ?? preset.char,
  };
}

export function isKnownSegment(id: string): id is PromptSegmentId {
  return (PROMPT_SEGMENTS as readonly string[]).includes(id);
}
