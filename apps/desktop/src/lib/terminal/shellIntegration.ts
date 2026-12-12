import type { IMarker, Terminal } from "@xterm/xterm";

/**
 * What Penta's shell integration (crates/penta-pty/shell) tells a terminal, read from escape
 * codes in its output:
 * - OSC 133 (FinalTerm marks): `A` prompt starts, `B` input starts (prompt drawn), `C` the
 *   command runs, `D;<exit>` it finished.
 * - OSC 7 `file://host/path`: the shell's working directory.
 * - OSC 6973 (Penta's own): `prompt;<json>` the data a native prompt bar draws, and
 *   `complete;<json>` the candidates of a Tab completion.
 *
 * Any program can print these, so their payloads are display data only: nothing here runs or
 * types anything.
 */

/** Where the shell is, from its last OSC 133 mark; `unknown` before the first one. */
export type ShellPhase = "unknown" | "prompt" | "input" | "running";

type ShellEvent =
  /** `marker` is the row the prompt starts on. */
  | { type: "prompt"; marker: IMarker | undefined }
  | { type: "input"; marker: IMarker | undefined }
  /** `marker` is the row the command's output starts on. */
  | { type: "command"; marker: IMarker | undefined }
  | { type: "finished"; marker: IMarker | undefined; exit: number | null }
  | { type: "cwd"; cwd: string }
  | { type: "prompt-data"; data: Record<string, unknown> }
  | { type: "completions"; data: Record<string, unknown> };

export interface ShellIntegration {
  readonly phase: ShellPhase;
  /** The shell's working directory, once it reported one. */
  readonly cwd: string | null;
  /** The exit status of the last finished command. */
  readonly lastExit: number | null;
  /** The last `prompt;` payload. */
  readonly promptData: Record<string, unknown> | null;
  /** Calls `listener` for every event; returns the unsubscribe. */
  on(listener: (event: ShellEvent) => void): () => void;
  dispose(): void;
}

/** OSC 6973 payloads larger than this are dropped. */
const MAX_PAYLOAD = 256 * 1024;
const PENTA_OSC = 6973;

/** The path of an OSC 7 `file://host/path` URL, or null. */
function cwdFromOsc7(data: string): string | null {
  if (!data.startsWith("file://")) {
    return null;
  }
  const slash = data.indexOf("/", "file://".length);
  if (slash < 0) {
    return null;
  }
  try {
    return decodeURIComponent(data.slice(slash));
  } catch {
    return null;
  }
}

/** A JSON object from `text`, or null. */
function jsonObject(text: string): Record<string, unknown> | null {
  if (text.length > MAX_PAYLOAD) {
    return null;
  }
  try {
    const value: unknown = JSON.parse(text);
    return value && typeof value === "object" && !Array.isArray(value)
      ? (value as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

/** Reads the shell integration's escape codes from `term`'s output. */
export function attachShellIntegration(term: Terminal): ShellIntegration {
  const listeners = new Set<(event: ShellEvent) => void>();
  const state = {
    phase: "unknown" as ShellPhase,
    cwd: null as string | null,
    lastExit: null as number | null,
    promptData: null as Record<string, unknown> | null,
  };
  const emit = (event: ShellEvent) => {
    for (const listener of listeners) {
      listener(event);
    }
  };
  const marker = () => term.registerMarker(0);

  const disposables = [
    term.parser.registerOscHandler(133, (data) => {
      const [kind, ...rest] = data.split(";");
      switch (kind) {
        case "A":
          state.phase = "prompt";
          emit({ type: "prompt", marker: marker() });
          break;
        case "B":
          state.phase = "input";
          emit({ type: "input", marker: marker() });
          break;
        case "C":
          state.phase = "running";
          emit({ type: "command", marker: marker() });
          break;
        case "D": {
          const exit = Number.parseInt(rest[0] ?? "", 10);
          state.lastExit = Number.isFinite(exit) ? exit : null;
          emit({ type: "finished", marker: marker(), exit: state.lastExit });
          break;
        }
        default:
          return false;
      }
      return true;
    }),
    term.parser.registerOscHandler(7, (data) => {
      const cwd = cwdFromOsc7(data);
      if (cwd !== null) {
        state.cwd = cwd;
        emit({ type: "cwd", cwd });
      }
      return true;
    }),
    term.parser.registerOscHandler(PENTA_OSC, (data) => {
      const split = data.indexOf(";");
      const kind = split < 0 ? data : data.slice(0, split);
      if (kind !== "prompt" && kind !== "complete") {
        // Another feature's kind (e.g. the native prompt's `nprompt`): let its handler see it.
        return false;
      }
      const payload = jsonObject(data.slice(split + 1));
      if (payload && kind === "prompt") {
        state.promptData = payload;
        emit({ type: "prompt-data", data: payload });
      } else if (payload) {
        emit({ type: "completions", data: payload });
      }
      return true;
    }),
  ];

  return {
    get phase() {
      return state.phase;
    },
    get cwd() {
      return state.cwd;
    },
    get lastExit() {
      return state.lastExit;
    },
    get promptData() {
      return state.promptData;
    },
    on(listener) {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    dispose() {
      listeners.clear();
      for (const disposable of disposables) {
        disposable.dispose();
      }
    },
  };
}
