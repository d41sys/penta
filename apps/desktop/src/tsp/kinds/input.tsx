/**
 * Input kinds: `editor`, `input`, `button`, `buttons`
 * (https://docs.stencil.so/tern/elements/input.html, .../protocol/input.html).
 *
 * The program owns a field's text: keys go to it through the terminal and it answers with new
 * `text` and `cursor`. Penta draws the text, the caret, selections and decorations, keeps a native
 * selection of its own when the program's hello lists `edit` (sent back as `edit` events), takes
 * the undo key as `undo` with `undo`, and draws IME composition at the caret.
 */

import {
  type CSSProperties,
  type MouseEvent as ReactMouseEvent,
  type ReactNode,
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  useSyncExternalStore,
} from "react";
import { attachTerminalFieldInput } from "../../lib/terminalPool";
import type { TspDocument, TspNodeRecord } from "../document";
import type { TspText } from "../protocol";
import "../styles/input.css";
import {
  type SurfaceContextValue,
  useFocused,
  useSurface,
  useTspSettings,
  useViewState,
} from "../view/context";
import {
  Children,
  cx,
  emitAction,
  eventMods,
  type KindView,
  type KindViewProps,
  num,
  str,
} from "../view/node";
import { plainText, Spans, spanStyle } from "../view/spans";
import { highlightRanges } from "./highlight";
import { IconGlyph, KeyCaps, keyCap } from "./icons";
import {
  type Atom,
  buildRuns,
  charLeft,
  charRight,
  clampOffset,
  domPointOfOffset,
  lineRange,
  lineStarts,
  type Mark,
  markdownMarks,
  offsetOfDomPoint,
  type Run,
  snapToAtoms,
  widenToAtoms,
  wordLeft,
  wordRange,
  wordRight,
} from "./inputText";

const NO_FEATURES: readonly string[] = [];

/** What the program's hello said it handles (`edit`, `undo`, `send`). */
function useProgramFeatures(): readonly string[] {
  const { session } = useSurface();
  const subscribe = useCallback(
    (listener: () => void) => session?.subscribe(listener) ?? (() => {}),
    [session],
  );
  return useSyncExternalStore(subscribe, () => session?.snapshot().programFeatures ?? NO_FEATURES);
}

/** The node's ancestors, nearest first. */
function ancestorsOf(doc: TspDocument, node: TspNodeRecord): TspNodeRecord[] {
  const out: TspNodeRecord[] = [];
  for (let at = node.parent ? doc.get(node.parent) : undefined; at; ) {
    out.push(at);
    at = at.parent ? doc.get(at.parent) : undefined;
  }
  return out;
}

/** Whether `id`'s subtree holds a node `match` accepts. */
function subtreeHas(
  doc: TspDocument,
  id: string,
  match: (node: TspNodeRecord) => boolean,
): boolean {
  const node = doc.get(id);
  return (
    node !== undefined && (match(node) || node.c.some((child) => subtreeHas(doc, child, match)))
  );
}

/** The program's own send control: omp's ⏎ chip, or a button submitting or sending. */
function isSendControl(node: TspNodeRecord): boolean {
  const click = (node.p.actions as { click?: unknown } | undefined)?.click;
  return node.p.role === "omp.composer.send" || click === "submit" || click === "send";
}

interface DecorEntry {
  from: number;
  to: number;
  s?: string;
  fx?: string;
  atom?: boolean;
  plain?: string;
  blob?: string;
}

function decorOf(value: unknown): DecorEntry[] {
  if (!Array.isArray(value)) {
    return [];
  }
  return value.filter(
    (entry): entry is DecorEntry =>
      !!entry && typeof entry.from === "number" && typeof entry.to === "number",
  );
}

/** A per-line prop (`gutter`, `virt`): entry `line`, or nothing. */
function lineEntry(value: unknown, line: number): TspText | undefined {
  const entry = Array.isArray(value) ? value[line] : undefined;
  return typeof entry === "string" || Array.isArray(entry) ? (entry as TspText) : undefined;
}

/** Classes and style a run draws with, from the marks covering it. */
function runLook(run: Run): { className?: string; style?: CSSProperties } {
  const classes: string[] = [];
  let style: CSSProperties | undefined;
  for (const mark of run.marks) {
    if (mark.s || mark.fg) {
      const look = spanStyle(mark.s, mark.fg);
      classes.push(look.className);
      if (look.style) style = { ...style, ...look.style };
    }
    if (mark.cls) classes.push(mark.cls);
    if (mark.fx && mark.fx !== "none") classes.push(`sf-fx-${mark.fx}`);
  }
  return { className: classes.length > 0 ? classes.join(" ") : undefined, style };
}

/** The UTF-16 offset under viewport point (x, y), clamped into the field's visible text. */
function offsetAtPoint(
  textEl: HTMLElement,
  scroller: HTMLElement,
  x: number,
  y: number,
  length: number,
): number | null {
  const box = scroller.getBoundingClientRect();
  const text = textEl.getBoundingClientRect();
  if (y < text.top) return 0;
  if (y > text.bottom) return length;
  const range = document.caretRangeFromPoint(
    Math.min(Math.max(x, box.left + 1), box.right - 1),
    Math.min(Math.max(y, box.top + 1), box.bottom - 1),
  );
  return range ? offsetOfDomPoint(textEl, range.startContainer, range.startOffset) : null;
}

/** Copies `[from, to)` of a field: atoms as their `plain` text, image ranges as the image. */
function copyRange(
  ctx: SurfaceContextValue,
  shown: string,
  from: number,
  to: number,
  decor: readonly DecorEntry[],
): void {
  const inside = decor
    .filter((entry) => entry.from >= from && entry.to <= to && (entry.plain || entry.blob))
    .sort((a, b) => a.from - b.from);
  let plain = "";
  let html = "";
  let images = 0;
  let at = from;
  const escapeHtml = (text: string) =>
    text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  for (const entry of inside) {
    if (entry.from < at) continue;
    const before = shown.slice(at, entry.from);
    const own = entry.plain ?? shown.slice(entry.from, entry.to);
    const url = entry.blob ? ctx.session?.blob(entry.blob)?.url : undefined;
    plain += before + own;
    html +=
      escapeHtml(before) + (url ? `<img src="${url}" alt="${escapeHtml(own)}">` : escapeHtml(own));
    if (url) images += 1;
    at = entry.to;
  }
  plain += shown.slice(at, to);
  html += escapeHtml(shown.slice(at, to));
  if (images === 0 || typeof ClipboardItem === "undefined") {
    void navigator.clipboard?.writeText(plain);
    return;
  }
  void navigator.clipboard.write([
    new ClipboardItem({
      "text/plain": new Blob([plain], { type: "text/plain" }),
      "text/html": new Blob([html], { type: "text/html" }),
    }),
  ]);
}

/** Penta's own selection in a natively edited field, valid while the text is `text`. */
interface NativeSelection {
  anchor: number;
  head: number;
  text: string;
}

/** Typing kept while the field has `typeahead`: drawn at the caret, written once it clears. */
interface KeptTyping {
  typed: string;
  /** The field's text when it was kept: the typing draws until a frame changes it. */
  base: string;
  held: boolean;
}

const ADDON_PROPS = [
  "icon",
  "keys",
  "clear",
  "prefix",
  "suffix",
  "unit",
  "stepper",
  "secret",
  "buttons",
] as const;

interface FieldButton {
  act: string;
  text?: string;
  icon?: string;
  variant?: string;
  keys?: string[];
  title?: string;
  disabled?: boolean | string;
  busy?: boolean;
}

const BUTTON_VARIANTS = new Set(["default", "primary", "quiet", "danger"]);

function fieldButtons(value: unknown): FieldButton[] {
  return Array.isArray(value)
    ? value.filter(
        (entry): entry is FieldButton =>
          !!entry && typeof entry.act === "string" && entry.act !== "",
      )
    : [];
}

function Orbit(): ReactNode {
  return (
    <span className="sf-orbit" aria-hidden="true">
      <i />
    </span>
  );
}

/** Keeps a press on a pointer-only control from taking focus or placing a caret. */
function holdFocus(event: ReactMouseEvent): void {
  event.preventDefault();
  event.stopPropagation();
}

/** An attached or inset field button (`buttons` of `input` and `editor`). */
function FieldButtonView({
  button,
  inEditor,
  onAct,
}: {
  button: FieldButton;
  inEditor: boolean;
  onAct: (act: string, event: ReactMouseEvent) => void;
}): ReactNode {
  const variant = BUTTON_VARIANTS.has(button.variant ?? "") ? button.variant : "default";
  const inert = Boolean(button.disabled) || button.busy === true;
  const label = button.text ?? "";
  const keys = Array.isArray(button.keys) ? button.keys : [];
  const title =
    typeof button.disabled === "string"
      ? button.disabled
      : (button.title ??
        ([label, keys.map((key) => keyCap(key).cap).join(" ")].filter(Boolean).join("  ") ||
          undefined));
  const icon = button.busy ? <Orbit /> : button.icon ? <IconGlyph name={button.icon} /> : null;
  const click = (event: ReactMouseEvent) => {
    event.stopPropagation();
    if (!inert) onAct(button.act, event);
  };
  if (variant === "default" && !inEditor) {
    return (
      <button
        type="button"
        tabIndex={-1}
        className={cx(
          "sf-in-seg sf-in-act",
          !label && "only-ic",
          button.disabled && "disabled",
          button.busy && "busy",
        )}
        data-act={button.act}
        title={title}
        aria-label={label ? undefined : (button.title ?? button.act)}
        aria-disabled={inert || undefined}
        onMouseDown={holdFocus}
        onClick={click}
      >
        {icon}
        {label ? <span className="sf-btn-label">{label}</span> : null}
      </button>
    );
  }
  return (
    <button
      type="button"
      tabIndex={-1}
      className={cx(
        "sf-button sf-in-btn sf-in-act",
        !label && "only-ic",
        button.disabled && "disabled",
        button.busy && "busy",
      )}
      data-act={button.act}
      data-variant={variant === "default" && inEditor ? "quiet" : variant}
      data-size="sm"
      title={title}
      aria-label={label ? undefined : (button.title ?? button.act)}
      aria-disabled={Boolean(button.disabled) || undefined}
      aria-busy={button.busy || undefined}
      onMouseDown={holdFocus}
      onClick={click}
    >
      {icon ? <span className="sf-btn-ic">{icon}</span> : null}
      {label ? <span className="sf-btn-label">{label}</span> : null}
      {keys.length > 0 ? <KeyCaps keys={keys} /> : null}
    </button>
  );
}

/** `editor` (multi-line) and `input` (one line, with addons). */
function FieldView({ node, root }: KindViewProps): ReactNode {
  const ctx = useSurface();
  const { doc } = ctx;
  const focused = useFocused(node.id);
  const settings = useTspSettings();
  const features = useProgramFeatures();
  const p = node.p;
  const single = node.k === "input";

  const text = str(p.text) ?? "";
  const cursor = clampOffset(text, p.cursor ?? text.length);
  const programAnchor = typeof p.anchor === "number" ? clampOffset(text, p.anchor) : null;
  const mode = str(p.mode);
  const readonly = p.readonly === true;
  const lang = str(p.lang);
  const secret = single && p.secret === true;
  const decor = useMemo(() => decorOf(p.decor), [p.decor]);
  const atoms = useMemo<Atom[]>(() => decor.filter((entry) => entry.atom === true), [decor]);
  const maxLines = single ? undefined : num(p.maxLines);
  const capped = maxLines !== undefined && maxLines > 0;
  const nowrap = single || p.nowrap === true;
  const topline = num(p.topline);
  const nativeOn =
    settings.nativeEditing && features.includes("edit") && mode === undefined && !readonly;
  const undoOn = nativeOn && features.includes("undo");
  const typeahead = p.typeahead === true && mode === undefined && !readonly;

  const [local, setLocal] = useState<NativeSelection | null>(null);
  const [preedit, setPreedit] = useState<string | null>(null);
  const [kept, setKept] = useState<KeptTyping | null>(null);
  const [eye, setEye] = useViewState<boolean | null>(node, "eye", null);
  const [seenReveal, setSeenReveal] = useViewState<unknown>(node, "reveal", p.reveal);
  const reveal = p.reveal === true;
  useEffect(() => {
    if (p.reveal !== seenReveal) {
      setSeenReveal(p.reveal);
      setEye(null);
    }
  }, [p.reveal, seenReveal, setSeenReveal, setEye]);
  const revealed = secret && (eye ?? reveal);

  const selection = local && local.text === text && nativeOn ? local : null;
  const ahead = kept && kept.base === text ? kept.typed : "";
  const caret = selection ? selection.head : cursor;
  const range: readonly [number, number] | null = selection
    ? [Math.min(selection.anchor, selection.head), Math.max(selection.anchor, selection.head)]
    : programAnchor !== null && programAnchor !== cursor
      ? [Math.min(programAnchor, cursor), Math.max(programAnchor, cursor)]
      : null;
  const [rangeFrom, rangeTo] = range ?? [0, 0];
  const shown = secret && !revealed ? "•".repeat(text.length) : text;

  // Typing kept for `typeahead` goes to the program once it can read again.
  const writeInput = ctx.writeInput;
  useEffect(() => {
    if (!typeahead && kept?.held) {
      if (kept.typed) writeInput(kept.typed);
      setKept({ ...kept, held: false });
    }
  }, [typeahead, kept, writeInput]);

  const ancestors = useMemo(() => ancestorsOf(doc, node), [doc, node]);
  const composer = ancestors.find(
    (at) =>
      at.p.composerPart === "composer" ||
      (typeof at.p.role === "string" && at.p.role.startsWith("omp.editor")),
  );
  const inDock = ancestors.at(-1)?.id === "dock";
  const markdown =
    !lang &&
    !secret &&
    (p.markdown === true ||
      ancestors.some((at) => at.p.markdown === true) ||
      (composer !== undefined && settings.composerText === "markdown"));

  const marks = useMemo(() => {
    const out: Mark[] = [];
    if (lang && !secret && p.highlight !== false) {
      for (const span of highlightRanges(text, lang)) {
        out.push({ from: span.from, to: span.to, cls: `tk-${span.tk}` });
      }
    }
    if (markdown) out.push(...markdownMarks(text));
    for (const entry of decor) {
      if (typeof entry.s === "string" || entry.fx) {
        out.push({ from: entry.from, to: entry.to, s: entry.s, fx: entry.fx });
      }
    }
    if (rangeFrom !== rangeTo) out.push({ from: rangeFrom, to: rangeTo, cls: "sf-ed-sel" });
    return out;
  }, [lang, secret, p.highlight, text, markdown, decor, rangeFrom, rangeTo]);
  const runs = useMemo(() => buildRuns(shown, marks, [caret]), [shown, marks, caret]);

  const fieldRef = useRef<HTMLElement | null>(null);
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const textRef = useRef<HTMLDivElement | null>(null);
  const caretRef = useRef<HTMLSpanElement | null>(null);
  const goalX = useRef<number | null>(null);
  const rootRef = root.ref;
  const setRoot = useCallback(
    (element: HTMLElement | null) => {
      fieldRef.current = element;
      rootRef(element);
    },
    [rootRef],
  );

  // Keep the caret in view (capped editors, one-line inputs), or the program's `topline` on top.
  useLayoutEffect(() => {
    const scroller = scrollRef.current;
    const textEl = textRef.current;
    if (!scroller || !textEl || !(capped || single)) return;
    if (topline !== undefined && !single) {
      const start = lineStarts(text)[Math.max(0, Math.trunc(topline))];
      const point = start === undefined ? null : domPointOfOffset(textEl, start);
      if (point) {
        const at = document.createRange();
        at.setStart(point.node as Node, point.offset);
        const top = at.getBoundingClientRect().top - textEl.getBoundingClientRect().top;
        scroller.scrollTop = top;
      }
      return;
    }
    const caretEl = caretRef.current;
    if (!caretEl || p.followCursor === false) return;
    const box = scroller.getBoundingClientRect();
    const at = caretEl.getBoundingClientRect();
    // Scroll by whole rows so a capped editor never shows a cut line.
    const row = Number.parseFloat(getComputedStyle(textEl).lineHeight) || at.height;
    const rowTop = Math.floor((at.top - textEl.getBoundingClientRect().top) / row) * row;
    if (rowTop < scroller.scrollTop) scroller.scrollTop = rowTop;
    else if (rowTop + row > scroller.scrollTop + scroller.clientHeight)
      scroller.scrollTop = rowTop + row - scroller.clientHeight;
    if (at.left < box.left + 2) scroller.scrollLeft -= box.left + 2 - at.left;
    else if (at.right > box.right - 2) scroller.scrollLeft += at.right - box.right + 2;
  });

  /** Everything the keyboard handler reads, current as of the last render. */
  const live = useRef({
    text,
    cursor,
    selection,
    ahead,
    kept,
    nativeOn,
    undoOn,
    typeahead,
    atoms,
    decor,
    shown,
    inDock,
  });
  live.current = {
    text,
    cursor,
    selection,
    ahead,
    kept,
    nativeOn,
    undoOn,
    typeahead,
    atoms,
    decor,
    shown,
    inDock,
  };

  const emitCaret = useCallback(
    (offset: number) => {
      const s = live.current;
      if (offset !== s.cursor) {
        ctx.emit({
          ev: "edit",
          id: node.id,
          from: offset,
          to: offset,
          text: "",
          cursor: offset,
          len: s.text.length,
        });
      }
    },
    [ctx, node.id],
  );

  const select = useCallback(
    (anchor: number, head: number) => {
      const s = live.current;
      setLocal(anchor === head ? null : { anchor, head, text: s.text });
      emitCaret(head);
    },
    [emitCaret],
  );

  /** The caret's offset one drawn line up or down; null on the first or last drawn line. */
  const drawnLineMove = useCallback((dir: -1 | 1): number | null => {
    const caretEl = caretRef.current;
    const textEl = textRef.current;
    const scroller = scrollRef.current;
    if (!caretEl || !textEl || !scroller) return null;
    let at = caretEl.getBoundingClientRect();
    const height = at.height || Number.parseFloat(getComputedStyle(caretEl).lineHeight) || 16;
    const bounds = textEl.getBoundingClientRect();
    const y = dir < 0 ? at.top - height / 2 : at.bottom + height / 2;
    if (y < bounds.top || y > bounds.bottom) return null;
    const box = scroller.getBoundingClientRect();
    if (y < box.top || y > box.bottom) {
      scroller.scrollTop += dir * height;
      at = caretEl.getBoundingClientRect();
    }
    goalX.current ??= at.left;
    return offsetAtPoint(
      textEl,
      scroller,
      goalX.current,
      dir < 0 ? at.top - height / 2 : at.bottom + height / 2,
      live.current.text.length,
    );
  }, []);

  /** The start or end of the drawn line the caret is on. */
  const drawnLineEdge = useCallback((end: boolean): number | null => {
    const caretEl = caretRef.current;
    const textEl = textRef.current;
    const scroller = scrollRef.current;
    if (!caretEl || !textEl || !scroller) return null;
    const at = caretEl.getBoundingClientRect();
    const bounds = textEl.getBoundingClientRect();
    const length = live.current.text.length;
    return offsetAtPoint(
      textEl,
      scroller,
      end ? bounds.right - 1 : bounds.left + 1,
      at.top + at.height / 2,
      length,
    );
  }, []);

  /** Whether an `overlay` anchored at this field's caret is open (its list takes ↑/↓). */
  const caretOverlayOpen = useCallback(() => {
    const layer = doc.region("layer");
    return (
      layer !== undefined &&
      subtreeHas(doc, layer.id, (at) => {
        const anchor = at.p.anchor as { caret?: unknown } | undefined;
        return at.k === "overlay" && anchor?.caret === node.id && at.p.hidden !== true;
      })
    );
  }, [doc, node.id]);

  const onKey = useCallback(
    (event: KeyboardEvent): boolean => {
      const s = live.current;
      const key = event.key;
      const plainKey = !event.metaKey && !event.ctrlKey && [...key].length === 1;

      if (s.typeahead) {
        if (plainKey && !event.altKey) {
          setKept({ typed: s.ahead + key, base: s.text, held: true });
          return true;
        }
        if (key === "Backspace" && s.ahead) {
          setKept({
            typed: s.ahead.slice(0, charLeft(s.ahead, s.ahead.length)),
            base: s.text,
            held: true,
          });
          return true;
        }
        if (s.ahead && s.kept?.held) {
          writeInput(s.ahead);
          setKept({ ...s.kept, held: false });
        }
        return false;
      }
      if (
        (key === "PageUp" || key === "PageDown") &&
        !event.shiftKey &&
        !event.metaKey &&
        !event.ctrlKey &&
        !event.altKey &&
        s.inDock &&
        !caretOverlayOpen()
      ) {
        const main = fieldRef.current
          ?.closest(".sf-surface")
          ?.querySelector<HTMLElement>(".sf-main");
        if (main) {
          main.scrollBy({ top: (key === "PageUp" ? -0.9 : 0.9) * main.clientHeight });
          return true;
        }
      }
      const command = event.metaKey || event.ctrlKey;
      if (command && key.toLowerCase() === "z" && !event.shiftKey && s.undoOn) {
        ctx.emit({ ev: "undo", id: node.id });
        return true;
      }
      if (!s.nativeOn || s.ahead || s.text.length === 0) {
        return false;
      }
      const length = s.text.length;
      const vertical = key === "ArrowUp" || key === "ArrowDown";
      if (!vertical) goalX.current = null;
      if (command && key.toLowerCase() === "a" && !event.shiftKey && !event.altKey) {
        select(0, length);
        return true;
      }
      const sel = s.selection;
      if (sel) {
        const [lo, hi] = widenToAtoms(
          Math.min(sel.anchor, sel.head),
          Math.max(sel.anchor, sel.head),
          s.atoms,
        );
        const replace = (insert: string) => {
          ctx.emit({
            ev: "edit",
            id: node.id,
            from: lo,
            to: hi,
            text: insert,
            cursor: lo + insert.length,
            len: length,
          });
          setLocal(null);
        };
        if (command && key.toLowerCase() === "c") {
          copyRange(ctx, s.shown, lo, hi, s.decor);
          return true;
        }
        if (command && key.toLowerCase() === "x") {
          copyRange(ctx, s.shown, lo, hi, s.decor);
          replace("");
          return true;
        }
        if (key === "Backspace" || key === "Delete") {
          replace("");
          return true;
        }
        if (plainKey) {
          replace(key);
          return true;
        }
      }
      const horizontal = key === "ArrowLeft" || key === "ArrowRight";
      const lineKey = key === "Home" || key === "End";
      if (!horizontal && !vertical && !lineKey) {
        return false;
      }
      const forward = key === "ArrowRight" || key === "ArrowDown" || key === "End";
      const dir = forward ? 1 : -1;
      const head = sel ? sel.head : s.cursor;

      if (event.shiftKey) {
        let next: number | null;
        if (lineKey || (horizontal && event.metaKey)) next = drawnLineEdge(forward);
        else if (horizontal && (event.altKey || event.ctrlKey))
          next = forward ? wordRight(s.text, head) : wordLeft(s.text, head);
        else if (horizontal) next = forward ? charRight(s.text, head) : charLeft(s.text, head);
        else if (event.metaKey) next = forward ? length : 0;
        else next = drawnLineMove(dir) ?? (forward ? length : 0);
        if (next === null) return false;
        select(sel ? sel.anchor : s.cursor, snapToAtoms(next, s.atoms, dir));
        return true;
      }
      if (event.altKey || event.ctrlKey) {
        return false;
      }
      if (sel && horizontal && !event.metaKey) {
        const [lo, hi] = widenToAtoms(
          Math.min(sel.anchor, sel.head),
          Math.max(sel.anchor, sel.head),
          s.atoms,
        );
        setLocal(null);
        emitCaret(forward ? hi : lo);
        return true;
      }
      if (lineKey || (horizontal && event.metaKey)) {
        const edge = drawnLineEdge(forward);
        if (edge === null) return false;
        setLocal(null);
        emitCaret(snapToAtoms(edge, s.atoms, dir));
        return true;
      }
      if (vertical && !event.metaKey && !caretOverlayOpen()) {
        const next = drawnLineMove(dir);
        if (next === null) {
          setLocal(null);
          return false;
        }
        setLocal(null);
        emitCaret(snapToAtoms(next, s.atoms, dir));
        return true;
      }
      return false;
    },
    [ctx, node.id, writeInput, caretOverlayOpen, select, emitCaret, drawnLineEdge, drawnLineMove],
  );

  // The focused field takes the terminal's keyboard: native editing keys and IME composition.
  const session = ctx.session;
  useEffect(() => {
    if (!focused || !session) return undefined;
    const detach = attachTerminalFieldInput(session, {
      key: onKey,
      compose: setPreedit,
      caretRect: () => caretRef.current?.getBoundingClientRect() ?? null,
    });
    return () => {
      detach();
      setPreedit(null);
    };
  }, [focused, session, onKey]);

  /** A press in the field: `focus` for an unfocused field, then caret placement and selection. */
  const onPress = (event: MouseEvent) => {
    const target = event.target instanceof Element ? event.target : null;
    if (event.button !== 0 || readonly || target?.closest(".sf-in-act, .sf-ed-buttons")) return;
    event.preventDefault();
    if (!focused) ctx.emit({ ev: "focus", id: node.id });
    const textEl = textRef.current;
    const scroller = scrollRef.current;
    if (!nativeOn || !textEl || !scroller) return;
    goalX.current = null;
    const hit = (x: number, y: number) => offsetAtPoint(textEl, scroller, x, y, text.length);
    const at = hit(event.clientX, event.clientY);
    if (at === null) return;
    if (event.detail === 2 || event.detail >= 3) {
      const [from, to] = event.detail === 2 ? wordRange(text, at) : lineRange(text, at);
      const [lo, hi] = widenToAtoms(from, to, atoms);
      select(lo, hi);
      return;
    }
    const start = snapToAtoms(at, atoms);
    if (event.shiftKey) {
      const anchor = selection ? selection.anchor : cursor;
      const [lo, hi] = widenToAtoms(Math.min(anchor, start), Math.max(anchor, start), atoms);
      select(anchor <= start ? lo : hi, anchor <= start ? hi : lo);
      return;
    }
    let head = start;
    setLocal(null);
    const onMove = (move: MouseEvent) => {
      const next = hit(move.clientX, move.clientY);
      if (next === null) return;
      const [lo, hi] = widenToAtoms(Math.min(start, next), Math.max(start, next), atoms);
      head = next >= start ? hi : lo;
      const anchor = next >= start ? lo : hi;
      setLocal(anchor === head ? null : { anchor, head, text: live.current.text });
    };
    const onUp = () => {
      document.removeEventListener("mousemove", onMove);
      document.removeEventListener("mouseup", onUp);
      emitCaret(head);
    };
    document.addEventListener("mousemove", onMove);
    document.addEventListener("mouseup", onUp);
  };
  const press = useRef(onPress);
  press.current = onPress;
  // A native listener: the field is a drawing, not a control, so it takes no React handlers.
  useEffect(() => {
    const field = fieldRef.current;
    if (!field) return undefined;
    const listener = (event: MouseEvent) => press.current(event);
    field.addEventListener("mousedown", listener);
    return () => field.removeEventListener("mousedown", listener);
  }, []);

  // ─── Drawing ────────────────────────────────────────────────────────────────────────────
  const placeholder = p.placeholder;
  const ghost = str(p.ghost);
  const caretParts: ReactNode[] = [];
  if (ahead) {
    caretParts.push(
      <span key="ahead" className="sf-ed-ahead" data-at={caret}>
        {secret && !revealed ? "•".repeat(ahead.length) : ahead}
      </span>,
    );
  }
  const caretEl = <span key="caret" ref={caretRef} className="sf-caret" data-at={caret} />;
  if (preedit !== null) {
    caretParts.push(
      <span key="preedit" className="sf-ed-preedit" data-at={caret}>
        {preedit}
        {caretEl}
      </span>,
    );
  } else {
    caretParts.push(caretEl);
    if (ghost && !secret && !selection) {
      caretParts.push(
        <span key="ghost" className="sf-ed-ghost" data-at={caret}>
          {ghost}
        </span>,
      );
    } else if (text === "" && !ahead && placeholder !== undefined) {
      caretParts.push(
        <span key="ph" className="sf-ed-ph" data-at={0}>
          <Spans text={placeholder} />
        </span>,
      );
    }
  }

  const gutterProp = p.gutter;
  const virtProp = p.virt;
  const gutterWidth = Array.isArray(gutterProp)
    ? Math.max(0, ...gutterProp.map((entry) => [...plainText(entry)].length))
    : 0;
  const lines: ReactNode[] = [];
  let content: ReactNode[] = [];
  let line = 0;
  let lineStart = 0;
  const closeLine = (end: number, newline: Run | null) => {
    if (caret === end && (newline || end === shown.length)) content.push(...caretParts);
    const virt = lineEntry(virtProp, line);
    if (virt !== undefined) {
      content.push(
        <span key="virt" className="sf-ed-virt" aria-hidden="true" data-at={end}>
          <Spans text={virt} />
        </span>,
      );
    }
    if (newline) {
      content.push(
        <span key={`o${newline.from}`} className="sf-ed-nl" data-o={newline.from}>
          {"\n"}
        </span>,
      );
    }
    const gutter = lineEntry(gutterProp, line);
    lines.push(
      <div key={lineStart} className="sf-ed-line">
        {gutterWidth > 0 ? (
          <span
            className="sf-ed-gutter"
            aria-hidden="true"
            data-at={lineStart}
            style={{ width: `calc(${gutterWidth} * var(--sf-cw))` }}
          >
            {gutter === undefined ? null : <Spans text={gutter} />}
          </span>
        ) : null}
        <span className="sf-ed-flow">{content}</span>
      </div>,
    );
    content = [];
    line += 1;
    lineStart = end + 1;
  };
  const prompt = p.prompt;
  if (prompt !== undefined && prompt !== null) {
    content.push(
      <span key="prompt" className="sf-ed-prompt" data-at={0}>
        <Spans text={prompt} />
      </span>,
    );
  }
  for (const run of runs) {
    if (shown[run.from] === "\n" && run.to === run.from + 1) {
      closeLine(run.from, run);
      continue;
    }
    if (run.from === caret) content.push(...caretParts);
    const look = runLook(run);
    content.push(
      <span key={`o${run.from}`} data-o={run.from} className={look.className} style={look.style}>
        {shown.slice(run.from, run.to)}
      </span>,
    );
  }
  closeLine(shown.length, null);

  // ─── Addons ─────────────────────────────────────────────────────────────────────────────
  const buttons = fieldButtons(p.buttons);
  const addons = single
    ? ADDON_PROPS.some((name) => p[name] !== undefined && p[name] !== false)
    : buttons.length > 0;
  const variant =
    p.variant === "field" || p.variant === "well" ? p.variant : addons ? "field" : "well";
  const act = (name: string, event: ReactMouseEvent) => {
    if (doc.meta.closed) return;
    if (name === "copy") {
      void navigator.clipboard?.writeText(text);
      return;
    }
    emitAction(ctx, node.id, name, { mods: eventMods(event) });
  };
  const sendFeature = features.includes("send");
  const ownSend =
    !single &&
    sendFeature &&
    p.sendable === true &&
    !readonly &&
    p.hidden !== true &&
    p.disabled !== true &&
    (composer !== undefined || inDock) &&
    !subtreeHas(doc, (composer ?? ancestors.at(-1) ?? node).id, isSendControl);
  const empty = text === "";
  const keys = p.keys;
  const clear = single && p.clear === true && !empty && !readonly;

  return (
    <div
      {...root}
      ref={setRoot}
      className={cx(
        root.className,
        focused && "focused",
        readonly && "readonly",
        empty && "empty",
        lang && "code",
        capped && "capped",
        !single && p.nowrap === true && "nowrap",
        selection && "selecting",
        markdown && "markdown",
        secret && "secret",
        revealed && "revealed",
        p.mono === true && "mono",
      )}
      data-mode={mode?.toLowerCase()}
      data-variant={addons || p.variant !== undefined ? variant : undefined}
    >
      {single && typeof p.prefix === "string" ? (
        <span className="sf-in-pre sf-in-well">{p.prefix}</span>
      ) : null}
      {single && typeof p.icon === "string" ? (
        <span className="sf-in-ic" aria-hidden="true">
          <IconGlyph name={p.icon} />
        </span>
      ) : null}
      <div
        ref={scrollRef}
        className={cx("sf-ed-scroll", nowrap && "nowrap")}
        style={capped ? ({ "--sf-ed-lines": maxLines } as CSSProperties) : undefined}
      >
        <div ref={textRef} className="sf-ed-text">
          {lines}
        </div>
      </div>
      {single && typeof p.unit === "string" ? <span className="sf-in-unit">{p.unit}</span> : null}
      {clear ? (
        <button
          type="button"
          tabIndex={-1}
          className="sf-in-x sf-in-act"
          data-act="clear"
          aria-label="Clear"
          title="Clear"
          onMouseDown={holdFocus}
          onClick={(event) => {
            event.stopPropagation();
            act("clear", event);
          }}
        >
          <IconGlyph name="x" />
        </button>
      ) : null}
      {single && keys !== undefined && !focused && empty ? (
        <KeyCaps keys={typeof keys === "string" ? [keys] : keys} className="sf-in-keys" />
      ) : null}
      {mode ? (
        <span className="sf-ed-mode on" data-mode={mode.toLowerCase()} title={`Mode: ${mode}`}>
          {mode}
        </span>
      ) : null}
      {single &&
      (typeof p.suffix === "string" || secret || buttons.length > 0 || p.stepper === true) ? (
        <div className="sf-in-end">
          {typeof p.suffix === "string" ? (
            <span className="sf-in-suf sf-in-well">{p.suffix}</span>
          ) : null}
          {secret ? (
            <button
              type="button"
              tabIndex={-1}
              className={cx("sf-in-seg sf-in-act sf-in-eye only-ic", revealed && "on")}
              aria-label={revealed ? "Hide" : "Show"}
              aria-pressed={revealed}
              title={revealed ? "Hide" : "Show"}
              onMouseDown={holdFocus}
              onClick={(event) => {
                event.stopPropagation();
                if (!doc.meta.closed && ctx.session) setEye(!revealed);
              }}
            >
              <IconGlyph name={revealed ? "eye-off" : "eye"} />
            </button>
          ) : null}
          {buttons.map((button) => (
            <FieldButtonView
              key={`${button.act}:${button.text ?? button.icon ?? ""}`}
              button={button}
              inEditor={false}
              onAct={act}
            />
          ))}
          {p.stepper === true ? (
            <fieldset className={cx("sf-in-step", readonly && "disabled")}>
              {(["inc", "dec"] as const).map((step) => (
                <button
                  key={step}
                  type="button"
                  tabIndex={-1}
                  className="sf-in-stepb sf-in-act"
                  data-act={step}
                  aria-label={step === "inc" ? "Increment" : "Decrement"}
                  aria-disabled={readonly || undefined}
                  onMouseDown={holdFocus}
                  onClick={(event) => {
                    event.stopPropagation();
                    if (!readonly) act(step, event);
                  }}
                >
                  <IconGlyph name={step === "inc" ? "chev-up" : "chev"} />
                </button>
              ))}
            </fieldset>
          ) : null}
        </div>
      ) : null}
      {!single && (buttons.length > 0 || ownSend) ? (
        <span className="sf-ed-buttons">
          {buttons.map((button) => (
            <FieldButtonView
              key={`${button.act}:${button.text ?? button.icon ?? ""}`}
              button={button}
              inEditor={true}
              onAct={act}
            />
          ))}
          {ownSend ? (
            <button
              type="button"
              tabIndex={-1}
              className={cx("sf-button sf-in-btn sf-ed-send only-ic", empty && "disabled")}
              data-variant="primary"
              data-size="sm"
              title="Send  ⏎"
              aria-label="Send"
              aria-disabled={empty || undefined}
              onMouseDown={holdFocus}
              onClick={(event) => {
                event.stopPropagation();
                if (text.trim() !== "") ctx.emit({ ev: "send", id: node.id, text });
              }}
            >
              <span className="sf-btn-ic">
                <IconGlyph name="send" />
              </span>
            </button>
          ) : null}
        </span>
      ) : null}
    </div>
  );
}

// ─── button / buttons ───────────────────────────────────────────────────────────────────────

function ButtonView({ node, root }: KindViewProps): ReactNode {
  const ctx = useSurface();
  const p = node.p;
  const group = node.parent ? ctx.doc.get(node.parent) : undefined;
  const groupSize = group?.k === "buttons" ? group.p.size : undefined;
  const size = (groupSize ?? p.size) === "sm" ? "sm" : "md";
  const variant =
    typeof p.variant === "string" && BUTTON_VARIANTS.has(p.variant) ? p.variant : "default";
  const label = str(p.text) ?? "";
  const keys = Array.isArray(p.keys)
    ? p.keys.filter((key): key is string => typeof key === "string")
    : [];
  const disabled = p.disabled === true || (typeof p.disabled === "string" && p.disabled !== "");
  const busy = p.busy === true;
  const title =
    typeof p.disabled === "string" && p.disabled !== ""
      ? p.disabled
      : (str(p.title) ??
        ([label, keys.map((key) => keyCap(key).cap).join(" ")].filter(Boolean).join("  ") ||
          undefined));
  const click = (p.actions as { click?: unknown } | undefined)?.click;
  const act = typeof click === "string" && click !== "" ? click : "click";
  return (
    <button
      {...root}
      type="button"
      tabIndex={-1}
      className={cx(
        root.className.replace(" sf-act", ""),
        p.on === true && "on",
        disabled && "disabled",
        busy && "busy",
        !label && "only-ic",
      )}
      data-variant={variant}
      data-size={size}
      title={title}
      aria-pressed={p.on === true ? true : undefined}
      aria-disabled={disabled || undefined}
      aria-busy={busy || undefined}
      onMouseDown={(event) => event.preventDefault()}
      onClick={(event) => {
        event.stopPropagation();
        if (!disabled && !busy) emitAction(ctx, node.id, act, { mods: eventMods(event) });
      }}
      onDoubleClick={disabled || busy ? (event) => event.stopPropagation() : root.onDoubleClick}
    >
      {busy ? (
        <span className="sf-btn-ic">
          <Orbit />
        </span>
      ) : typeof p.icon === "string" ? (
        <span className="sf-btn-ic">
          <IconGlyph name={p.icon} />
        </span>
      ) : null}
      {label ? <span className="sf-btn-label">{label}</span> : null}
      {keys.length > 0 ? <KeyCaps keys={keys} /> : null}
    </button>
  );
}

const GROUP_VARIANTS = new Set(["joined", "split", "toolbar"]);

function ButtonsView({ node, root }: KindViewProps): ReactNode {
  const p = node.p;
  const variant =
    typeof p.variant === "string" && GROUP_VARIANTS.has(p.variant) ? p.variant : "joined";
  const label = str(p.label) ?? root["aria-label"];
  const size = p.size === "sm" ? "sm" : "md";
  if (variant === "toolbar") {
    return (
      <div {...root} role="toolbar" aria-label={label} data-variant={variant} data-size={size}>
        <Children node={node} />
      </div>
    );
  }
  return (
    <fieldset {...root} aria-label={label} data-variant={variant} data-size={size}>
      <Children node={node} />
    </fieldset>
  );
}

export const INPUT_VIEWS: Record<string, KindView> = {
  editor: FieldView,
  input: FieldView,
  button: ButtonView,
  buttons: ButtonsView,
};
