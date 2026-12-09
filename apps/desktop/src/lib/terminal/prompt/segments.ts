import type { PromptStyle } from "./settings";

/**
 * What a prompt bar shows, from the shell integration's `OSC 6973;prompt;<json>` and the
 * native prompt script's own `OSC 6973;nprompt;<json>` (home directory, node version).
 */
export interface PromptState {
  cwd: string | null;
  home: string | null;
  /** The last command's exit status. */
  status: number | null;
  durationMs: number | null;
  jobs: number;
  venv: string | null;
  user: string | null;
  host: string | null;
  git: { branch: string; dirty: boolean | null } | null;
  node: string | null;
}

/** The colour role a segment is drawn in; the bar maps roles onto the terminal palette. */
export type SegmentTone =
  | "dir"
  | "vcs"
  | "vcsDirty"
  | "node"
  | "venv"
  | "jobs"
  | "error"
  | "duration"
  | "context"
  | "time";

export interface Segment {
  id: string;
  /** Dim words before the value, as starship writes them (`on`, `via`, `took`). */
  lead: string;
  text: string;
  tone: SegmentTone;
}

/** Strings longer than this from the shell are cut. */
const MAX_TEXT = 512;

function text(raw: unknown): string | null {
  return typeof raw === "string" && raw.length > 0 ? raw.slice(0, MAX_TEXT) : null;
}

function int(raw: unknown): number | null {
  return typeof raw === "number" && Number.isFinite(raw) ? Math.trunc(raw) : null;
}

/** The prompt state from the shell's payloads; anything missing or malformed is left out. */
export function parsePromptState(
  data: Record<string, unknown>,
  extra: Record<string, unknown> | null,
): PromptState {
  const git =
    data.git && typeof data.git === "object" ? (data.git as Record<string, unknown>) : null;
  const branch = git ? text(git.branch) : null;
  return {
    cwd: text(data.cwd),
    home: text(extra?.home),
    status: int(data.status),
    durationMs: int(data.duration_ms),
    jobs: Math.max(0, int(data.jobs) ?? 0),
    venv: text(data.venv),
    user: text(data.user),
    host: text(data.host),
    git: branch ? { branch, dirty: typeof git?.dirty === "boolean" ? git.dirty : null } : null,
    node: text(extra?.node),
  };
}

/** Commands shorter than this show no duration, as starship's `cmd_duration.min_time`. */
const MIN_DURATION_MS = 2000;

/** A command's duration as `2.5s`, `42s`, `1m 5s` or `2h 3m`; null below two seconds. */
export function formatDuration(ms: number | null): string | null {
  if (ms === null || ms < MIN_DURATION_MS) {
    return null;
  }
  if (ms < 10_000) {
    return `${(Math.floor(ms / 100) / 10).toString()}s`;
  }
  const total = Math.floor(ms / 1000);
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  if (h > 0) {
    return m > 0 ? `${h}h ${m}m` : `${h}h`;
  }
  if (m > 0) {
    return s > 0 ? `${m}m ${s}s` : `${m}m`;
  }
  return `${s}s`;
}

/**
 * `cwd` with the home directory as `~`, keeping only its last `keep` parts (0 keeps all), as
 * starship's `truncation_length` does: `~` counts as a part, and a truncated path shows no `~`.
 */
export function shortenPath(cwd: string, home: string | null, keep: number): string {
  const trimmedHome = home && home.length > 1 ? home.replace(/\/+$/, "") : null;
  let path = cwd;
  if (trimmedHome && (cwd === trimmedHome || cwd.startsWith(`${trimmedHome}/`))) {
    path = `~${cwd.slice(trimmedHome.length)}`;
  }
  if (path === "/" || keep <= 0) {
    return path;
  }
  const parts = path.split("/").filter((part, index) => part.length > 0 || index === 0);
  // An absolute path splits to a leading "" that stands for the root.
  const named = parts[0] === "" ? parts.slice(1) : parts;
  if (named.length <= keep) {
    return path;
  }
  return named.slice(-keep).join("/");
}

/** Signal names whose numbers macOS and Linux share. */
const SIGNALS: Readonly<Record<number, string>> = {
  1: "HUP",
  2: "INT",
  3: "QUIT",
  4: "ILL",
  5: "TRAP",
  6: "ABRT",
  8: "FPE",
  9: "KILL",
  11: "SEGV",
  13: "PIPE",
  14: "ALRM",
  15: "TERM",
};

/** A failed status as the bar shows it: `1`, or the signal (`INT` for 130); null on success. */
export function statusText(status: number | null): string | null {
  if (status === null || status === 0) {
    return null;
  }
  return (status > 128 && SIGNALS[status - 128]) || String(status);
}

/** The branch, with `*` when the work tree has changes. */
export function gitText(git: NonNullable<PromptState["git"]>): string {
  return git.dirty ? `${git.branch} *` : git.branch;
}

/** How many directory parts each style keeps (0: all, -1: only the last). */
function dirKeep(style: PromptStyle): number {
  switch (style) {
    case "starship":
    case "spaceship":
      return 3;
    case "robbyrussell":
      return 1;
    default:
      return 0;
  }
}

/** The segments `ids` names that have something to show, in order. */
export function buildSegments(
  ids: readonly string[],
  state: PromptState,
  style: PromptStyle,
  now: Date,
): Segment[] {
  const words = style === "starship" || style === "spaceship";
  const out: Segment[] = [];
  const push = (id: string, value: string | null, tone: SegmentTone, lead: string) => {
    if (value) {
      out.push({ id, text: value, tone, lead: words ? lead : "" });
    }
  };
  for (const id of ids) {
    switch (id) {
      case "dir":
        push(id, state.cwd && shortenPath(state.cwd, state.home, dirKeep(style)), "dir", "");
        break;
      case "vcs":
        push(id, state.git && gitText(state.git), state.git?.dirty ? "vcsDirty" : "vcs", "on");
        break;
      case "node_version":
        push(id, state.node, "node", "via");
        break;
      case "virtualenv":
        push(id, state.venv && `(${state.venv})`, "venv", "via");
        break;
      case "background_jobs":
        push(id, state.jobs > 0 ? (state.jobs > 1 ? `✦ ${state.jobs}` : "✦") : null, "jobs", "");
        break;
      case "status": {
        const failed = statusText(state.status);
        push(id, failed && `✘ ${failed}`, "error", "");
        break;
      }
      case "command_execution_time":
        push(id, formatDuration(state.durationMs), "duration", "took");
        break;
      case "context":
        push(
          id,
          state.user && state.host ? `${state.user}@${state.host}` : state.user,
          "context",
          "",
        );
        break;
      case "time":
        push(
          id,
          [now.getHours(), now.getMinutes(), now.getSeconds()]
            .map((part) => String(part).padStart(2, "0"))
            .join(":"),
          "time",
          "at",
        );
        break;
      default:
        break;
    }
  }
  return out;
}
