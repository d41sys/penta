import type { IDisposable, IMarker } from "@xterm/xterm";
import { resolveAccentHex } from "../../appearance";
import type { TerminalContext, TerminalFeature, TerminalFeatureFactory } from "../features";
import { barPalette, renderBar, renderChar } from "./bar";
import { buildSegments, parsePromptState } from "./segments";
import { resolvePromptLook } from "./settings";

/**
 * The native prompt: when the shell runs Penta's prompt script (penta-prompt.zsh / .bash), it
 * leaves an empty row above its input line and two blank columns at its start. This draws the
 * bar on that row and the prompt character over those columns, in a layer over xterm's screen
 * that follows the rows' markers as the buffer scrolls and reflows, and spans the pane at every
 * width. (xterm's decorations would do the same, but are a proposed API.)
 *
 * The script reports itself with `OSC 6973;nprompt;{"home":…,"node":…}` after the integration's
 * `prompt;` payload, and with `nprompt;{"collapse":true}` at the start of an accepted line it
 * redrew on the bar's row (Tern's "Collapse past prompts"). A shell without the script reports neither,
 * and gets nothing drawn.
 */

const PENTA_OSC = 6973;
const NPROMPT = "nprompt;";
/** Opacity of a past prompt's bar, Tern's "dim copy". */
const PAST_OPACITY = "0.45";

interface PromptRecord {
  data: Record<string, unknown>;
  extra: Record<string, unknown> | null;
  /** When the prompt was drawn, for the `time` segment. */
  at: Date;
  /** The shell runs the prompt script, so the bar's row is reserved. */
  native: boolean;
  /** A later prompt has started. */
  past: boolean;
  /** The shell redrew the accepted line on the bar's row. */
  collapsed: boolean;
  barMarker: IMarker | null;
  charMarker: IMarker | null;
  barEl: HTMLDivElement | null;
  charEl: HTMLDivElement | null;
  /** The appearance version the elements were drawn for. */
  drawn: number;
}

function parseJson(text: string): Record<string, unknown> | null {
  try {
    const value: unknown = JSON.parse(text);
    return value && typeof value === "object" && !Array.isArray(value)
      ? (value as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

/** Removes what `record` drew and the markers it owns. */
function drop(record: PromptRecord) {
  const { barMarker, charMarker } = record;
  record.barMarker = null;
  record.charMarker = null;
  record.barEl?.remove();
  record.charEl?.remove();
  record.barEl = null;
  record.charEl = null;
  barMarker?.dispose();
  if (charMarker !== barMarker) {
    charMarker?.dispose();
  }
}

function rowEl(): HTMLDivElement {
  const el = document.createElement("div");
  el.style.position = "absolute";
  el.style.left = "0";
  el.style.whiteSpace = "pre";
  return el;
}

export const nativePromptFeature: TerminalFeatureFactory = (
  ctx: TerminalContext,
): TerminalFeature => {
  const { term } = ctx;
  const records = new Set<PromptRecord>();
  let current: PromptRecord | null = null;
  /** Bumped when the appearance or theme changes, so every prompt draws again. */
  let version = 0;
  let layer: HTMLDivElement | null = null;

  /** The layer over xterm's screen the bars go in, once the terminal is open. */
  const ensureLayer = () => {
    const screen = term.element?.querySelector<HTMLElement>(".xterm-screen");
    if (!screen) {
      return null;
    }
    if (!layer || layer.parentElement !== screen) {
      layer = document.createElement("div");
      layer.className = "penta-prompt-layer";
      Object.assign(layer.style, {
        position: "absolute",
        inset: "0",
        overflow: "hidden",
        pointerEvents: "none",
        zIndex: "1",
      });
      screen.append(layer);
    }
    return layer;
  };

  const draw = (record: PromptRecord) => {
    const resolved = resolvePromptLook(ctx.appearance().prompt);
    const palette = barPalette(
      term.options.theme ?? {},
      resolveAccentHex(ctx.appearance().accent, ctx.theme()),
    );
    const state = parsePromptState(record.data, record.extra);
    if (record.barEl) {
      renderBar(
        record.barEl,
        buildSegments(resolved.left, state, resolved.style, record.at),
        buildSegments(resolved.right, state, resolved.style, record.at),
        resolved.look,
        palette,
      );
    }
    if (record.charEl) {
      renderChar(
        record.charEl,
        resolved.char,
        state.status !== null && state.status !== 0,
        palette,
      );
    }
    record.drawn = version;
  };

  /** Puts every prompt on its row, hiding those outside the viewport. */
  const layout = () => {
    const el = ensureLayer();
    if (!el || term.rows === 0) {
      return;
    }
    const alternate = term.buffer.active.type === "alternate";
    el.style.display = alternate ? "none" : "";
    if (alternate) {
      return;
    }
    const cellHeight = el.clientHeight / term.rows;
    const font = {
      fontFamily: term.options.fontFamily ?? "monospace",
      fontSize: `${term.options.fontSize ?? 13}px`,
      height: `${cellHeight}px`,
      lineHeight: `${cellHeight}px`,
    };
    Object.assign(el.style, { fontFamily: font.fontFamily, fontSize: font.fontSize });
    const collapse = resolvePromptLook(ctx.appearance().prompt).collapse;
    const top = term.buffer.active.viewportY;
    const place = (child: HTMLDivElement | null, marker: IMarker | null, opacity: string) => {
      if (!child || !marker) {
        return;
      }
      const row = marker.line - top;
      const visible = row >= 0 && row < term.rows && opacity !== "0";
      child.style.visibility = visible ? "visible" : "hidden";
      if (visible) {
        Object.assign(child.style, {
          top: `${row * cellHeight}px`,
          height: font.height,
          lineHeight: font.lineHeight,
          opacity,
        });
      }
    };
    for (const record of records) {
      if (record.drawn !== version) {
        draw(record);
      }
      const dim = record.past && !record.collapsed;
      place(record.barEl, record.barMarker, record.past ? (collapse ? "0" : PAST_OPACITY) : "1");
      place(record.charEl, record.charMarker, dim && !collapse ? PAST_OPACITY : "1");
    }
  };

  /**
   * Marks the prompt's rows from the cursor's: the input line is the cursor's row, and the bar
   * the row above it, unless the line collapsed onto the bar's row. Called again whenever the
   * shell redraws the prompt, since a redraw erases the rows and their markers.
   */
  const anchor = (record: PromptRecord, withBar: boolean) => {
    const el = ensureLayer();
    if (!el) {
      return;
    }
    drop(record);
    const charMarker = term.registerMarker(0);
    const life = withBar ? term.registerMarker(-1) : charMarker;
    record.barMarker = life;
    record.charMarker = charMarker;
    life.onDispose(() => {
      if (record.barMarker === life) {
        drop(record);
        records.delete(record);
      }
    });
    if (withBar) {
      record.barEl = rowEl();
      record.barEl.style.right = "0";
      el.append(record.barEl);
    }
    record.charEl = rowEl();
    el.append(record.charEl);
    record.drawn = -1;
    records.add(record);
  };

  const unsubscribe = ctx.shell.on((event) => {
    if (event.type === "prompt-data") {
      if (current) {
        current.past = true;
      }
      current = {
        data: event.data,
        extra: null,
        at: new Date(),
        native: false,
        past: false,
        collapsed: false,
        barMarker: null,
        charMarker: null,
        barEl: null,
        charEl: null,
        drawn: -1,
      };
    } else if (event.type === "input" && current?.native && !current.collapsed) {
      anchor(current, true);
    }
  });

  const disposables: IDisposable[] = [
    // Registered after the shell integration's handler, so it sees `nprompt;` first; anything
    // else goes on to the integration.
    term.parser.registerOscHandler(PENTA_OSC, (data) => {
      if (!data.startsWith(NPROMPT)) {
        return false;
      }
      const payload = parseJson(data.slice(NPROMPT.length));
      if (payload && current) {
        if (payload.collapse === true) {
          // Sent from the start of the redrawn line, so the cursor is on it.
          if (current.native && !current.collapsed) {
            current.collapsed = true;
            anchor(current, false);
          }
        } else {
          current.extra = payload;
          current.native = true;
        }
      }
      return true;
    }),
    term.onRender(layout),
    term.onResize(layout),
  ];

  return {
    appearanceChanged() {
      version += 1;
      layout();
    },
    dispose() {
      unsubscribe();
      for (const disposable of disposables) {
        disposable.dispose();
      }
      for (const record of records) {
        drop(record);
      }
      records.clear();
      layer?.remove();
      layer = null;
      current = null;
    },
  };
};
