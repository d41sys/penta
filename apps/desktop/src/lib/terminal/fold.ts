import type { IDisposable, IMarker, Terminal } from "@xterm/xterm";
import type { TerminalContext, TerminalFeature } from "./features";
import { foldLabel, planFold, rewrapRows, type WrapRow } from "./foldPlan";

/**
 * Folds a finished command's long output (`foldOutputLines`, Tern's `fold_output_lines`) to its
 * first and last rows around one fold row; clicking the fold row unfolds it, and again folds it.
 *
 * xterm.js has no public way to remove scrollback rows, so this splices its normal buffer's
 * line list, the same list `Terminal.clear()` and reflow edit. That list moves every marker
 * after the cut (later commands' marks, other features' anchors) and disposes only the markers
 * on hidden rows, and hidden rows are the buffer's own line objects, so colours and wrapping
 * come back exactly. Serializing the buffer and writing it back after `reset()` would instead
 * drop every marker and decoration in the terminal, reset its modes, and re-parse the whole
 * scrollback. If a later xterm.js changes this internal shape, `coreBuffer` finds nothing and
 * output stays as printed.
 */

/** xterm.js's internal buffer line (BufferLine). */
type CoreLine = WrapRow;

/** xterm.js's internal CircularList of lines. */
interface CoreLines {
  readonly length: number;
  get(index: number): CoreLine | undefined;
  splice(start: number, deleteCount: number, ...items: CoreLine[]): void;
}

/** xterm.js's internal Buffer. */
interface CoreBuffer {
  readonly lines: CoreLines;
  ybase: number;
  ydisp: number;
  getBlankLine(attr: undefined, isWrapped?: boolean): CoreLine;
}

interface Core {
  readonly buffers: { readonly normal: CoreBuffer };
  readonly _onScroll: { fire(event: { position: number; source: number }): void };
}

/** The normal buffer and scroll emitter behind `term`, or null if xterm.js's internals moved. */
function coreOf(term: Terminal): Core | null {
  const found: unknown = Reflect.get(term, "_core");
  const core = found && typeof found === "object" ? (found as Partial<Core>) : undefined;
  const buffer = core?.buffers?.normal;
  if (
    typeof buffer?.lines?.splice !== "function" ||
    typeof buffer.lines.get !== "function" ||
    typeof buffer.getBlankLine !== "function" ||
    typeof buffer.ybase !== "number" ||
    typeof core?._onScroll?.fire !== "function"
  ) {
    return null;
  }
  return core as Core;
}

/** Most rows one `splice` call takes as arguments (WebKit limits argument counts). */
const SPLICE_CHUNK = 8192;

interface Fold {
  /** The fold row. */
  row: IMarker;
  /** The fold row's control, over the fold row in the overlay. */
  label: HTMLButtonElement;
  /** Output rows hidden when the fold was made. */
  hidden: number;
  /** Kept hidden rows, from the top and the bottom of the hidden range. */
  before: CoreLine[];
  after: CoreLine[];
  dropped: number;
  /** Whether the row after the hidden range continued a hidden row's line. */
  tailWrapped: boolean;
  /** While unfolded: the row after the restored rows, and the row standing for dropped rows. */
  open: { end: IMarker; gap: { row: IMarker; label: HTMLElement } | undefined } | null;
}

interface Pending {
  start: IMarker;
  end: IMarker;
}

export function attachOutputFold(ctx: TerminalContext): TerminalFeature {
  const { term } = ctx;
  const core = coreOf(term);
  const folds = new Set<Fold>();
  const pending: Pending[] = [];
  let commandStart: IMarker | undefined;

  /** Whether the buffer can be edited now: no command runs and no full-screen program shows. */
  const editable = () =>
    core !== null &&
    ctx.shell.phase !== "running" &&
    term.buffer.active.type === "normal" &&
    core.buffers.normal.ybase === core.buffers.normal.lines.length - term.rows;

  /** A marker on buffer row `row` of the normal buffer. */
  const markRow = (row: number) => {
    const normal = term.buffer.normal;
    return term.registerMarker(row - (normal.baseY + normal.cursorY));
  };

  /**
   * Puts the screen back on the last rows after `lines` changed at row `at`: `added` rows went
   * in there (negative: came out), and `oldLength - added + length` were trimmed off the top.
   */
  const settle = (buffer: CoreBuffer, at: number, added: number, oldLength: number) => {
    const trimmed = oldLength + added - buffer.lines.length;
    const { ybase: oldBase, ydisp: oldDisp } = buffer;
    buffer.ybase = Math.max(0, buffer.lines.length - term.rows);
    let disp = oldDisp >= oldBase ? buffer.ybase : oldDisp;
    if (oldDisp < oldBase && oldDisp > at) {
      disp = Math.max(at, oldDisp + added);
    }
    buffer.ydisp = Math.min(Math.max(0, disp - trimmed), buffer.ybase);
    if (term.hasSelection()) {
      term.clearSelection();
    }
    core?._onScroll.fire({ position: buffer.ydisp, source: 0 });
    term.refresh(0, term.rows - 1);
  };

  // Labels sit in an overlay over xterm.js's screen, one row tall each, moved on every render.
  // (xterm.js's decorations would need its proposed API switched on for every terminal.)
  const overlay = document.createElement("div");
  Object.assign(overlay.style, {
    position: "absolute",
    inset: "0",
    overflow: "hidden",
    pointerEvents: "none",
    zIndex: "7",
  });
  const screen = term.element?.querySelector(".xterm-screen") ?? ctx.hostEl;
  screen.appendChild(overlay);

  const labelStyle = (el: HTMLElement) =>
    Object.assign(el.style, {
      all: "unset",
      position: "absolute",
      left: "0",
      right: "0",
      display: "none",
      paddingLeft: "1ch",
      font: "inherit",
      whiteSpace: "pre",
      overflow: "hidden",
    });

  /** Shows `el` over buffer row `row`, or hides it while that row is off screen. */
  const place = (el: HTMLElement, row: IMarker, rowHeight: number) => {
    const line = row.line - term.buffer.active.viewportY;
    const shown = !row.isDisposed && term.buffer.active.type === "normal" && line >= 0;
    if (!shown || line >= term.rows) {
      el.style.display = "none";
      return;
    }
    el.style.display = "block";
    el.style.top = `${line * rowHeight}px`;
    el.style.height = `${rowHeight}px`;
    el.style.lineHeight = `${rowHeight}px`;
  };

  const placeAll = () => {
    const rowHeight = screen.clientHeight / term.rows;
    for (const item of folds) {
      place(item.label, item.row, rowHeight);
      if (item.open?.gap) {
        place(item.open.gap.label, item.open.gap.row, rowHeight);
      }
    }
  };

  const paint = () => {
    overlay.style.color = term.options.theme?.foreground ?? "inherit";
    overlay.style.fontFamily = term.options.fontFamily ?? "monospace";
    overlay.style.fontSize = `${term.options.fontSize ?? 13}px`;
    const locale = ctx.appearance().locale;
    for (const item of folds) {
      item.label.textContent = foldLabel(item.hidden, item.open ? "open" : "folded", locale);
      if (item.open?.gap) {
        item.open.gap.label.textContent = foldLabel(item.dropped, "dropped", locale);
      }
    }
  };

  const makeLabel = (target: Fold | null) => {
    const button = document.createElement("button");
    button.type = "button";
    labelStyle(button);
    if (!target) {
      button.disabled = true;
      button.style.opacity = "0.45";
      return button;
    }
    button.style.opacity = "0.6";
    button.style.cursor = "pointer";
    button.style.pointerEvents = "auto";
    // xterm.js would start a selection on this press; the fold row is a control.
    button.addEventListener("mousedown", (event) => {
      event.stopPropagation();
      event.preventDefault();
    });
    button.addEventListener("click", (event) => {
      event.stopPropagation();
      toggle(target);
      term.focus();
    });
    return button;
  };

  const forget = (fold: Fold) => {
    if (!folds.delete(fold)) {
      return;
    }
    fold.label.remove();
    fold.open?.gap?.label.remove();
    fold.open?.gap?.row.dispose();
    fold.open?.end.dispose();
    fold.row.dispose();
    fold.before = [];
    fold.after = [];
  };

  /** Folds the output between `start` (or the oldest row, if trimmed) and `end`. */
  const fold = (item: Pending) => {
    if (!core || item.end.isDisposed) {
      return;
    }
    const buffer = core.buffers.normal;
    const a = ctx.appearance();
    const plan = planFold({
      start: item.start.isDisposed ? 0 : item.start.line,
      end: item.end.line,
      limit: buffer.ybase,
      foldLines: a.foldOutputLines,
      scrollback: a.termScrollback,
    });
    if (!plan) {
      return;
    }
    const { hideStart, hideEnd } = plan;
    const hidden = hideEnd - hideStart;
    const before: CoreLine[] = [];
    const after: CoreLine[] = [];
    for (let i = 0; i < plan.keepBefore; i++) {
      before.push(buffer.lines.get(hideStart + i) as CoreLine);
    }
    for (let i = hideEnd - plan.keepAfter; i < hideEnd; i++) {
      after.push(buffer.lines.get(i) as CoreLine);
    }
    const tail = buffer.lines.get(hideEnd);
    const tailWrapped = tail?.isWrapped ?? false;
    if (tail) {
      tail.isWrapped = false;
    }
    const length = buffer.lines.length;
    buffer.lines.splice(hideStart, hidden, buffer.getBlankLine(undefined, false));
    settle(buffer, hideStart, 1 - hidden, length);
    const row = markRow(hideStart);
    if (!row) {
      return;
    }
    const made: Fold = {
      row,
      label: document.createElement("button"),
      hidden,
      before,
      after,
      dropped: plan.dropped,
      tailWrapped,
      open: null,
    };
    made.label = makeLabel(made);
    overlay.appendChild(made.label);
    folds.add(made);
    row.onDispose(() => forget(made));
    paint();
    placeAll();
  };

  /** Puts `fold`'s kept rows back under its fold row. */
  const unfold = (target: Fold) => {
    if (!core) {
      return;
    }
    const buffer = core.buffers.normal;
    const blank = () => buffer.getBlankLine(undefined, false);
    const width = term.cols;
    const rewrapped = target.before.concat(target.after).some((line) => line.length !== width);
    // The first rows put back follow the fold row and the dropped-rows row, not their old lines.
    for (const first of [target.before[0], target.dropped > 0 ? target.after[0] : undefined]) {
      if (first) {
        first.isWrapped = false;
      }
    }
    const rows = rewrapRows(target.before, width, blank);
    const gapAt = target.dropped > 0 ? rows.length : -1;
    if (gapAt >= 0) {
      rows.push(blank());
    }
    for (const line of rewrapRows(target.after, width, blank)) {
      rows.push(line);
    }
    const length = buffer.lines.length;
    const at = target.row.line + 1;
    for (let done = 0; done < rows.length && !target.row.isDisposed; done += SPLICE_CHUNK) {
      buffer.lines.splice(target.row.line + 1 + done, 0, ...rows.slice(done, done + SPLICE_CHUNK));
    }
    if (target.row.isDisposed) {
      // The scrollback was too short to hold the rows: the fold row itself scrolled out.
      settle(buffer, 0, rows.length, length);
      return;
    }
    const endRow = target.row.line + 1 + rows.length;
    const tail = buffer.lines.get(endRow);
    if (tail && !rewrapped && (target.dropped === 0 || target.after.length > 0)) {
      tail.isWrapped = target.tailWrapped;
    }
    settle(buffer, at, rows.length, length);
    const end = markRow(target.row.line + 1 + rows.length);
    if (!end) {
      return;
    }
    const gapRow = gapAt >= 0 ? markRow(target.row.line + 1 + gapAt) : undefined;
    const gap = gapRow ? { row: gapRow, label: makeLabel(null) } : undefined;
    if (gap) {
      overlay.appendChild(gap.label);
    }
    target.before = [];
    target.after = [];
    target.open = { end, gap };
    paint();
    placeAll();
  };

  /** Hides `fold`'s restored rows again. */
  const refold = (target: Fold) => {
    const open = target.open;
    if (!core || !open) {
      return;
    }
    const buffer = core.buffers.normal;
    const from = target.row.line + 1;
    const to = open.end.line;
    // The restored rows must all be in the scrollback (a taller window can pull them on screen).
    if (open.end.isDisposed || to > buffer.ybase || to < from) {
      return;
    }
    const gapLine = open.gap && !open.gap.row.isDisposed ? open.gap.row.line : -1;
    const before: CoreLine[] = [];
    const after: CoreLine[] = [];
    for (let i = from; i < to; i++) {
      if (i === gapLine) {
        continue;
      }
      (gapLine >= 0 && i > gapLine ? after : before).push(buffer.lines.get(i) as CoreLine);
    }
    const tail = buffer.lines.get(to);
    target.tailWrapped = tail?.isWrapped ?? false;
    if (tail) {
      tail.isWrapped = false;
    }
    open.gap?.label.remove();
    open.gap?.row.dispose();
    open.end.dispose();
    target.open = null;
    target.before = before;
    target.after = after;
    const length = buffer.lines.length;
    buffer.lines.splice(from, to - from);
    settle(buffer, from, from - to, length);
    paint();
    placeAll();
  };

  const toggle = (target: Fold) => {
    if (!folds.has(target) || target.row.isDisposed || !editable()) {
      return;
    }
    if (target.open) {
      refold(target);
    } else {
      unfold(target);
    }
  };

  /** Folds every finished command waiting for the shell to be back at its prompt. */
  const flush = () => {
    if (pending.length === 0 || !editable()) {
      return;
    }
    for (const item of pending.splice(0)) {
      fold(item);
    }
  };

  // A full reset (RIS) replaces the normal buffer without disposing its markers.
  let normal = core?.buffers.normal;
  const bufferChanged = () => {
    if (core && core.buffers.normal !== normal) {
      normal = core.buffers.normal;
      pending.length = 0;
      commandStart = undefined;
      for (const item of [...folds]) {
        forget(item);
      }
    }
  };

  const disposables: IDisposable[] = [
    term.onWriteParsed(flush),
    term.onRender(placeAll),
    term.buffer.onBufferChange(bufferChanged),
  ];
  const unsubscribe = ctx.shell.on((event) => {
    if (event.type === "command") {
      commandStart = event.marker;
    } else if (event.type === "finished") {
      const start = commandStart;
      commandStart = undefined;
      // Folds made before stay when the setting goes to 0; new output is left as printed.
      if (core && start && event.marker && ctx.appearance().foldOutputLines > 0) {
        pending.push({ start, end: event.marker });
      }
    }
  });

  return {
    appearanceChanged: paint,
    dispose() {
      unsubscribe();
      for (const disposable of disposables) {
        disposable.dispose();
      }
      pending.length = 0;
      for (const item of [...folds]) {
        forget(item);
      }
      overlay.remove();
    },
  };
}
