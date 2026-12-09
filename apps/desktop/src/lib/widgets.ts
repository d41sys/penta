/**
 * The widget bar along the window's foot, as Tern's (`widgets`, `widget_look`,
 * `widgets_hidden`): which widgets it holds in order, how it sets them apart, and whether it is
 * put away. The bar shows while it holds a widget and is not hidden. Everything here is pure: the
 * settings parser, the editor's list operations and the formatters the widgets draw with.
 */

/** Widgets that follow the focused terminal pane, then those about Penta itself. */
export type WidgetId =
  | "cwd"
  | "git"
  | "run"
  | "status"
  | "lines"
  | "size"
  | "venv"
  | "proxy"
  | "clock"
  | "spacer";

/** How the bar sets its widgets apart: an even space, soft pills, hairline outlines, or hairlines between them. */
type WidgetLook = "plain" | "pills" | "outline" | "divided";

export interface WidgetBarSettings {
  /** The placed widgets, in order; `spacer` may repeat, every other widget appears once. */
  ids: WidgetId[];
  look: WidgetLook;
  /** Put away (Show/hide widget bar): it keeps `ids` for when it shows again. */
  hidden: boolean;
}

interface WidgetInfo {
  id: WidgetId;
  name: string;
  description: string;
  group: "pane" | "general";
}

export const WIDGETS: readonly WidgetInfo[] = [
  { id: "cwd", name: "Directory", description: "The focused pane's directory", group: "pane" },
  { id: "git", name: "Branch", description: "Its branch and changes", group: "pane" },
  {
    id: "run",
    name: "Last command",
    description: "What it runs, or the command it ran last",
    group: "pane",
  },
  {
    id: "status",
    name: "Exit status",
    description: "How the last command ended, and how long it took",
    group: "pane",
  },
  { id: "lines", name: "Scrollback", description: "Lines of scrollback", group: "pane" },
  { id: "size", name: "Grid size", description: "Columns × rows", group: "pane" },
  { id: "venv", name: "Python env", description: "The active virtualenv", group: "pane" },
  { id: "proxy", name: "Proxy", description: "Penta's proxy listener", group: "general" },
  { id: "clock", name: "Clock", description: "The time", group: "general" },
  {
    id: "spacer",
    name: "Flexible space",
    description: "Pushes the widgets after it to the far end",
    group: "general",
  },
];

export const WIDGET_LOOKS: readonly { value: WidgetLook; label: string }[] = [
  { value: "plain", label: "Plain" },
  { value: "pills", label: "Pills" },
  { value: "outline", label: "Outline" },
  { value: "divided", label: "Divided" },
];

/** Tern's classic set: the widgets of the old status line. */
export const CLASSIC_WIDGETS: readonly WidgetId[] = [
  "cwd",
  "git",
  "run",
  "spacer",
  "lines",
  "size",
  "status",
];

/** None placed by default, as Tern: the bar stays out of the way until the user fills it. */
export const DEFAULT_WIDGET_BAR: WidgetBarSettings = { ids: [], look: "plain", hidden: false };

const MAX_WIDGETS = 32;
const IDS = new Set<string>(WIDGETS.map((widget) => widget.id));

function isWidgetId(value: unknown): value is WidgetId {
  return typeof value === "string" && IDS.has(value);
}

/** Whether `id` can be added to `ids`: a spacer always can, any other widget once. */
export function canAddWidget(ids: readonly WidgetId[], id: WidgetId): boolean {
  return ids.length < MAX_WIDGETS && (id === "spacer" || !ids.includes(id));
}

/**
 * Reads the stored bar leniently, as Tern does: unknown or repeated ids drop out and the rest
 * keep their order; an entry may be an id or Tern's `{id}` / `id@style` form.
 */
export function parseWidgetBar(raw: unknown): WidgetBarSettings {
  const d = DEFAULT_WIDGET_BAR;
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return d;
  }
  const v = raw as Record<string, unknown>;
  const ids: WidgetId[] = [];
  if (Array.isArray(v.ids)) {
    for (const entry of v.ids) {
      const id =
        typeof entry === "string"
          ? entry.split("@")[0]?.trim()
          : entry && typeof entry === "object"
            ? (entry as Record<string, unknown>).id
            : undefined;
      if (isWidgetId(id) && canAddWidget(ids, id)) {
        ids.push(id);
      }
    }
  }
  const look = WIDGET_LOOKS.find((option) => option.value === v.look)?.value ?? d.look;
  return { ids, look, hidden: typeof v.hidden === "boolean" ? v.hidden : d.hidden };
}

/** `ids` with `id` added at `at` (the end by default), unchanged when it can't be added. */
export function addWidget(ids: readonly WidgetId[], id: WidgetId, at = ids.length): WidgetId[] {
  if (!canAddWidget(ids, id)) {
    return [...ids];
  }
  const next = [...ids];
  next.splice(Math.max(0, Math.min(at, ids.length)), 0, id);
  return next;
}

export function removeWidgetAt(ids: readonly WidgetId[], index: number): WidgetId[] {
  return ids.filter((_, i) => i !== index);
}

/** `ids` with the widget at `from` moved to index `to` (clamped). */
export function moveWidget(ids: readonly WidgetId[], from: number, to: number): WidgetId[] {
  const next = [...ids];
  const [moved] = next.splice(from, 1);
  if (moved === undefined) {
    return next;
  }
  next.splice(Math.max(0, Math.min(to, next.length)), 0, moved);
  return next;
}

/** A stable key per placed widget: its id, with `#n` for the n-th repeat of a spacer. */
export function widgetKeys(ids: readonly WidgetId[]): string[] {
  const seen = new Map<WidgetId, number>();
  return ids.map((id) => {
    const n = (seen.get(id) ?? 0) + 1;
    seen.set(id, n);
    return n === 1 ? id : `${id}#${n}`;
  });
}

/** The bar shows while it holds a widget and the user hasn't put it away. */
export function widgetBarShown(bar: WidgetBarSettings): boolean {
  return !bar.hidden && bar.ids.length > 0;
}

/**
 * Show/hide widget bar (Tern's `toggle_widget_bar`): a shown bar is put away with its widgets;
 * otherwise it shows, starting from the classic set when it holds none.
 */
export function toggleWidgetBar(bar: WidgetBarSettings): WidgetBarSettings {
  if (widgetBarShown(bar)) {
    return { ...bar, hidden: true };
  }
  return { ...bar, hidden: false, ids: bar.ids.length > 0 ? bar.ids : [...CLASSIC_WIDGETS] };
}

// ── Formatters ──────────────────────────────────────────────────────────────────────────────

/** `cwd` with the user's home as `~` (`/Users/<user>` or `/home/<user>`, from the prompt data). */
export function tildePath(cwd: string, user: string | null): string {
  if (user) {
    for (const home of [`/Users/${user}`, `/home/${user}`]) {
      if (cwd === home) {
        return "~";
      }
      if (cwd.startsWith(`${home}/`)) {
        return `~${cwd.slice(home.length)}`;
      }
    }
  }
  return cwd;
}

/** A path short enough for the bar: its last `keep` parts after `…/`. */
export function shortPath(path: string, keep = 3): string {
  const parts = path.split("/").filter((part) => part.length > 0);
  if (parts.length <= keep) {
    return path;
  }
  return `…/${parts.slice(-keep).join("/")}`;
}

interface GitInfo {
  branch: string;
  /** Uncommitted changes; null when the shell didn't look (native prompt off). */
  dirty: boolean | null;
}

/** The prompt data's `git`, or null outside a repository. */
export function gitInfo(promptData: Record<string, unknown> | null): GitInfo | null {
  const git = promptData?.git;
  if (!git || typeof git !== "object" || Array.isArray(git)) {
    return null;
  }
  const { branch, dirty } = git as Record<string, unknown>;
  if (typeof branch !== "string" || branch.length === 0) {
    return null;
  }
  return { branch, dirty: typeof dirty === "boolean" ? dirty : null };
}

/** A string field of the prompt data, or null when missing or empty. */
export function promptText(promptData: Record<string, unknown> | null, key: string): string | null {
  const value = promptData?.[key];
  return typeof value === "string" && value.length > 0 ? value : null;
}

/** A non-negative number field of the prompt data, or null. */
export function promptNumber(
  promptData: Record<string, unknown> | null,
  key: string,
): number | null {
  const value = promptData?.[key];
  return typeof value === "number" && Number.isFinite(value) && value >= 0 ? value : null;
}

/** `1 line`, `12,345 lines`. */
export function formatLines(n: number): string {
  return n === 1 ? "1 line" : `${n.toLocaleString("en-US")} lines`;
}

/** `120×36`. */
export function formatSize(cols: number, rows: number): string {
  return `${cols}×${rows}`;
}

/** `820ms`, `4.2s`, `3m 05s`, `1h 02m`. */
export function formatDuration(ms: number): string {
  if (ms < 1000) {
    return `${Math.max(0, Math.round(ms))}ms`;
  }
  if (ms < 60_000) {
    return `${(Math.floor(ms / 100) / 10).toFixed(1)}s`;
  }
  const seconds = Math.floor(ms / 1000);
  if (seconds < 3600) {
    return `${Math.floor(seconds / 60)}m ${String(seconds % 60).padStart(2, "0")}s`;
  }
  const minutes = Math.floor(seconds / 60);
  return `${Math.floor(minutes / 60)}h ${String(minutes % 60).padStart(2, "0")}m`;
}

export type WidgetTone = "ok" | "err" | "run" | undefined;

interface ExitView {
  text: string;
  title: string;
  tone: WidgetTone;
}

/** How the last command ended (`✓ 1.2s`, `✗ 127 · 3.4s`), or null before any finished. */
export function formatExit(exit: number | null, durationMs: number | null): ExitView | null {
  if (exit === null) {
    return null;
  }
  const took = durationMs === null ? null : formatDuration(durationMs);
  if (exit === 0) {
    return {
      text: took ? `✓ ${took}` : "✓",
      title: took ? `Last command finished in ${took}` : "Last command finished",
      tone: "ok",
    };
  }
  return {
    text: took ? `✗ ${exit} · ${took}` : `✗ ${exit}`,
    title: took
      ? `Last command failed with ${exit} after ${took}`
      : `Last command failed with ${exit}`,
    tone: "err",
  };
}

/** The program a command line starts: its first word without a path, past `sudo` and `VAR=x`. */
export function commandProgram(line: string): string {
  const words = line.trim().split(/\s+/);
  for (const word of words) {
    if (word === "sudo" || word === "exec" || word === "time" || /^[A-Za-z_]\w*=/.test(word)) {
      continue;
    }
    return word.split("/").pop() ?? word;
  }
  return "";
}

/** `14:05`, local time. */
export function formatClock(date: Date): string {
  return `${String(date.getHours()).padStart(2, "0")}:${String(date.getMinutes()).padStart(2, "0")}`;
}
