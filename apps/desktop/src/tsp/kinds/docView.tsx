/**
 * `doc`: a Markdown document the user reads, edits in place and comments on
 * (https://docs.stencil.so/tern/elements/text.html#doc). It reads in the `md` prose look; a double
 * click (with `edit`) turns it into its source in an editor that holds real DOM focus
 * (`data-keeps-focus`) until Escape or a press outside, sending `change` 300 ms after typing pauses
 * and at once when editing ends. With `comment`, a still selection offers a Comment bubble, and
 * `comments` draw as tints over their quotes with cards in a right margin.
 */

import {
  type CSSProperties,
  type KeyboardEvent,
  type ReactNode,
  useCallback,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
} from "react";
import { Pressable, TextArea } from "../../components/ui";
import { useSurface } from "../view/context";
import { cx, type KindViewProps, num, str } from "../view/node";
import { MdBody } from "./markdown";
import { alignOffsets } from "./mdparse";

interface DocComment {
  id: string;
  quote: string;
  at?: number;
  note: string;
}

interface Draft {
  quote: string;
  at: number;
  note: string;
  /** Sent: it stays, faded, until `comments` holds it. */
  saved: boolean;
}

interface Box {
  top: number;
  left: number;
  width: number;
  height: number;
}

interface Layout {
  tints: Array<{ id: string; boxes: Box[] }>;
  cards: Record<string, number>;
}

/** The unsaved card's key: a space keeps it apart from program comment ids, and it survives `CSS.escape`. */
const DRAFT = " draft";
const CARD_GAP = 8;
const CHANGE_DELAY_MS = 300;
const BUBBLE_DELAY_MS = 300;

function commentsOf(value: unknown): DocComment[] {
  if (!Array.isArray(value)) {
    return [];
  }
  return value.flatMap((item: unknown) =>
    item &&
    typeof item === "object" &&
    "id" in item &&
    typeof item.id === "string" &&
    "quote" in item &&
    typeof item.quote === "string"
      ? [
          {
            id: item.id,
            quote: item.quote,
            at: "at" in item && typeof item.at === "number" ? item.at : undefined,
            note: "note" in item && typeof item.note === "string" ? item.note : "",
          },
        ]
      : [],
  );
}

/** Where a comment's quote is in the source: at `at` when the text holds it there, else its first occurrence. */
function quoteAt(source: string, quote: string, at: number | undefined): number {
  if (quote === "") {
    return -1;
  }
  return at !== undefined && source.startsWith(quote, at) ? at : source.indexOf(quote);
}

/** The innermost rendered block holding source offset `offset` (its `data-from`/`data-to`). */
function blockAt(container: HTMLElement, offset: number, end: boolean): HTMLElement | null {
  let found: HTMLElement | null = null;
  for (const element of container.querySelectorAll<HTMLElement>("[data-from]")) {
    const from = Number(element.dataset.from);
    const to = Number(element.dataset.to);
    if (from <= offset && (end ? offset <= to : offset < to)) {
      found = element;
    }
  }
  return found;
}

function blockSpan(block: HTMLElement | null, source: string): { from: number; to: number } {
  return block
    ? { from: Number(block.dataset.from), to: Number(block.dataset.to) }
    : { from: 0, to: source.length };
}

/** The DOM point drawing source offset `offset`. */
function pointAt(
  container: HTMLElement,
  source: string,
  offset: number,
  end: boolean,
): { node: Node; offset: number } | null {
  const block = blockAt(container, offset, end) ?? container;
  const { from, to } = blockSpan(block === container ? null : block, source);
  const text = block.textContent ?? "";
  const map = alignOffsets(text, source.slice(from, to));
  let index = 0;
  while (index < text.length && (map[index] ?? 0) < offset - from) index++;
  const walker = document.createTreeWalker(block, NodeFilter.SHOW_TEXT);
  let last: Node | null = null;
  for (let node = walker.nextNode(); node; node = walker.nextNode()) {
    const length = node.textContent?.length ?? 0;
    if (index <= length && !(end && index === 0 && last)) {
      return { node, offset: index };
    }
    index -= length;
    last = node;
  }
  return last ? { node: last, offset: last.textContent?.length ?? 0 } : null;
}

/**
 * The source offset a DOM point draws. An `end` point sits right after the character before it,
 * so markup between two rendered characters (a list marker, a closing `**`) stays outside it.
 */
function offsetAt(
  container: HTMLElement,
  source: string,
  node: Node,
  offset: number,
  end: boolean,
): number {
  const element = node instanceof Element ? node : node.parentElement;
  const found = element?.closest<HTMLElement>("[data-from]");
  const block = found && container.contains(found) ? found : container;
  const { from, to } = blockSpan(block === container ? null : block, source);
  const before = document.createRange();
  before.setStart(block, 0);
  before.setEnd(node, offset);
  const index = before.toString().length;
  const map = alignOffsets(block.textContent ?? "", source.slice(from, to));
  return from + (end && index > 0 ? (map[index - 1] ?? 0) + 1 : (map[index] ?? 0));
}

function rangeOf(container: HTMLElement, source: string, from: number, to: number): Range | null {
  const start = pointAt(container, source, from, false);
  const end = pointAt(container, source, to, true);
  if (!start || !end) {
    return null;
  }
  const range = document.createRange();
  range.setStart(start.node, start.offset);
  range.setEnd(end.node, end.offset);
  return range;
}

function boxesOf(range: Range, origin: DOMRect, scrollTop: number): Box[] {
  return Array.from(range.getClientRects(), (rect) => ({
    top: rect.top - origin.top + scrollTop,
    left: rect.left - origin.left,
    width: rect.width,
    height: rect.height,
  })).filter((box) => box.width > 0);
}

/**
 * Card tops: orphans first in the margin, then each card at its quote's line, pushed 8 px past the
 * card above. The active card keeps its line where the cards above it fit; they move up to make
 * room, and when they cannot, it moves down just enough.
 */
function placeCards(
  located: Array<{ id: string; top: number; height: number }>,
  orphans: Array<{ id: string; height: number }>,
  active: string | null,
): Record<string, number> {
  const tops: Record<string, number> = {};
  let floor = 0;
  for (const orphan of orphans) {
    tops[orphan.id] = floor;
    floor += orphan.height + CARD_GAP;
  }
  const sorted = [...located].sort((a, b) => a.top - b.top);
  const pinned = sorted.findIndex((card) => card.id === active);
  let next = floor;
  for (let index = 0; index < pinned; index++) {
    next += (sorted[index] as (typeof sorted)[number]).height + CARD_GAP;
  }
  for (let index = pinned === -1 ? 0 : pinned; index < sorted.length; index++) {
    const card = sorted[index] as (typeof sorted)[number];
    const top = Math.max(card.top, next);
    tops[card.id] = top;
    next = top + card.height + CARD_GAP;
  }
  if (pinned > 0) {
    let limit = tops[(sorted[pinned] as (typeof sorted)[number]).id] ?? 0;
    for (let index = pinned - 1; index >= 0; index--) {
      const card = sorted[index] as (typeof sorted)[number];
      const top = Math.max(floor, Math.min(card.top, limit - CARD_GAP - card.height));
      tops[card.id] = top;
      limit = top;
    }
  }
  return tops;
}

/** The marker continuing a list line (`- `, `3. `, `- [ ] `), or "" off a list. */
function listContinuation(line: string): { marker: string; bare: boolean } | null {
  const match = /^(\s*)([-*+]|(\d+)([.)]))( \[[ xX]\])? (.*)$/.exec(line);
  if (!match) {
    return null;
  }
  const [, indent = "", bullet = "", number, delimiter = ".", task, rest = ""] = match;
  const next = number !== undefined ? `${Number(number) + 1}${delimiter}` : bullet;
  return { marker: `${indent}${next}${task ? " [ ]" : ""} `, bare: rest.trim() === "" };
}

/** Inserts text at the caret through the editing pipeline, so undo and redo keep it. */
function insertText(field: HTMLTextAreaElement, text: string): void {
  if (!document.execCommand("insertText", false, text)) {
    field.setRangeText(text, field.selectionStart, field.selectionEnd, "end");
    field.dispatchEvent(new Event("input", { bubbles: true }));
  }
}

function CommentField({
  initial,
  placeholder,
  onSave,
  onCancel,
}: {
  initial: string;
  placeholder: string;
  onSave: (note: string) => void;
  onCancel: () => void;
}): ReactNode {
  const ref = useRef<HTMLTextAreaElement | null>(null);
  useEffect(() => {
    ref.current?.focus();
  }, []);
  return (
    <TextArea
      bare
      ref={ref}
      className="sf-doc-field"
      aria-label="Comment"
      placeholder={placeholder}
      defaultValue={initial}
      data-keeps-focus
      rows={2}
      onClick={(event) => event.stopPropagation()}
      onKeyDown={(event) => {
        event.stopPropagation();
        if (event.key === "Escape") {
          event.preventDefault();
          onCancel();
        } else if (event.key === "Enter" && !event.shiftKey && !event.nativeEvent.isComposing) {
          event.preventDefault();
          const note = event.currentTarget.value.trim();
          if (note) onSave(note);
        }
      }}
    />
  );
}

/** See the module docs. */
export function DocView({ node, root }: KindViewProps): ReactNode {
  const ctx = useSurface();
  const p = node.p;
  const text = str(p.text) ?? "";
  const canEdit = p.edit === true;
  const canComment = p.comment === true;
  const comments = commentsOf(p.comments);
  const label = str(p.label) ?? "Document";
  const jump =
    p.jump && typeof p.jump === "object" && "heading" in p.jump && "n" in p.jump
      ? { heading: num(p.jump.heading), n: num(p.jump.n) }
      : undefined;

  const rootRef = useRef<HTMLElement | null>(null);
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const textRef = useRef<HTMLDivElement | null>(null);
  const fieldRef = useRef<HTMLTextAreaElement | null>(null);
  const marginRef = useRef<HTMLDivElement | null>(null);

  const [editing, setEditing] = useState(false);
  const [source, setSource] = useState(text);
  const sourceRef = useRef(text);
  /** The source the program has: its `text`, or the last `change` sent. */
  const sentRef = useRef(text);
  const caretRef = useRef<number | null>(null);
  const changeTimer = useRef(0);

  const [active, setActive] = useState<string | null>(null);
  const [draft, setDraft] = useState<Draft | null>(null);
  const [editingNote, setEditingNote] = useState<string | null>(null);
  const [bubble, setBubble] = useState<{ x: number; y: number; from: number; to: number } | null>(
    null,
  );
  const [layout, setLayout] = useState<Layout>({ tints: [], cards: {} });
  /** Bumped when the text box resizes: a re-render re-lays the tints and cards. */
  const [, relayout] = useState(0);

  const shown = editing ? source : text;

  // A new `text` equal to what the doc shows is its own change echoed: nothing moves. A different
  // one replaces the source, keeping the caret where the change left it.
  useEffect(() => {
    sentRef.current = text;
    if (text === sourceRef.current) {
      return;
    }
    const field = fieldRef.current;
    if (field) {
      const before = sourceRef.current;
      let same = 0;
      while (same < before.length && same < text.length && before[same] === text[same]) same++;
      const caret = field.selectionStart;
      caretRef.current =
        caret <= same ? caret : Math.max(same, caret + text.length - before.length);
    }
    sourceRef.current = text;
    setSource(text);
  }, [text]);

  const sendChange = useCallback(() => {
    window.clearTimeout(changeTimer.current);
    if (sourceRef.current !== sentRef.current) {
      sentRef.current = sourceRef.current;
      ctx.emit({ ev: "change", id: node.id, text: sourceRef.current });
    }
  }, [ctx, node.id]);

  const endEditing = useCallback(() => {
    sendChange();
    setEditing(false);
    ctx.emit({ ev: "editing", id: node.id, on: false });
    ctx.focusTerminal();
  }, [ctx, node.id, sendChange]);

  // `edit` turned off ends an editing under way; so does a press outside the doc.
  useEffect(() => {
    if (!editing) {
      return undefined;
    }
    if (!canEdit) {
      endEditing();
      return undefined;
    }
    const onPointerDown = (event: PointerEvent) => {
      if (event.target instanceof Node && !rootRef.current?.contains(event.target)) {
        endEditing();
      }
    };
    document.addEventListener("pointerdown", onPointerDown, true);
    return () => document.removeEventListener("pointerdown", onPointerDown, true);
  }, [editing, canEdit, endEditing]);

  useEffect(() => () => window.clearTimeout(changeTimer.current), []);

  // The editor grows with its text and takes the caret where the double click (or a change) put it.
  useLayoutEffect(() => {
    const field = fieldRef.current;
    if (!field) {
      return;
    }
    field.style.height = "auto";
    field.style.height = `${field.scrollHeight}px`;
    if (caretRef.current !== null) {
      if (document.activeElement !== field) {
        field.focus({ preventScroll: true });
      }
      field.setSelectionRange(caretRef.current, caretRef.current);
      caretRef.current = null;
    }
  });

  const startEditing = (x: number, y: number) => {
    const container = textRef.current;
    let caret = text.length;
    const point = document.caretRangeFromPoint?.(x, y);
    if (container && point && container.contains(point.startContainer)) {
      caret = offsetAt(container, text, point.startContainer, point.startOffset, true);
    }
    window.getSelection()?.removeAllRanges();
    sourceRef.current = text;
    setSource(text);
    caretRef.current = caret;
    setBubble(null);
    setEditing(true);
    ctx.emit({ ev: "editing", id: node.id, on: true });
  };

  const onEditorKey = (event: KeyboardEvent<HTMLTextAreaElement>) => {
    event.stopPropagation();
    const field = event.currentTarget;
    if (event.key === "Escape") {
      event.preventDefault();
      endEditing();
      return;
    }
    if (event.nativeEvent.isComposing || event.metaKey || event.ctrlKey || event.altKey) {
      return;
    }
    const value = field.value;
    const caret = field.selectionStart;
    const lineStart = value.lastIndexOf("\n", caret - 1) + 1;
    if (event.key === "Enter" && !event.shiftKey && caret === field.selectionEnd) {
      const list = listContinuation(value.slice(lineStart, caret));
      if (list) {
        event.preventDefault();
        if (list.bare) {
          // Enter on an empty item ends the list.
          field.setSelectionRange(lineStart, caret);
          insertText(field, "");
        } else {
          insertText(field, `\n${list.marker}`);
        }
      }
    } else if (event.key === "Tab") {
      event.preventDefault();
      if (listContinuation(value.slice(lineStart, caret)) && !event.shiftKey) {
        field.setSelectionRange(lineStart, lineStart);
        insertText(field, "  ");
        field.setSelectionRange(caret + 2, caret + 2);
      } else if (event.shiftKey && value.startsWith("  ", lineStart)) {
        field.setSelectionRange(lineStart, lineStart + 2);
        insertText(field, "");
        field.setSelectionRange(Math.max(lineStart, caret - 2), Math.max(lineStart, caret - 2));
      } else if (!event.shiftKey) {
        insertText(field, "\t");
      }
    }
  };

  // The Comment bubble: a non-empty selection in the text, held still for 300 ms.
  useEffect(() => {
    if (!canComment || editing) {
      setBubble(null);
      return undefined;
    }
    let timer = 0;
    const onSelection = () => {
      window.clearTimeout(timer);
      setBubble(null);
      timer = window.setTimeout(() => {
        const selection = window.getSelection();
        const container = textRef.current;
        const box = rootRef.current;
        if (
          !selection ||
          selection.isCollapsed ||
          !container ||
          !box ||
          selection.rangeCount === 0
        ) {
          return;
        }
        const range = selection.getRangeAt(0);
        if (!container.contains(range.startContainer) || !container.contains(range.endContainer)) {
          return;
        }
        const from = offsetAt(container, text, range.startContainer, range.startOffset, false);
        const to = offsetAt(container, text, range.endContainer, range.endOffset, true);
        if (to <= from) {
          return;
        }
        const rect = range.getBoundingClientRect();
        const origin = box.getBoundingClientRect();
        setBubble({
          x: rect.left - origin.left + rect.width / 2,
          y: rect.top - origin.top,
          from,
          to,
        });
      }, BUBBLE_DELAY_MS);
    };
    document.addEventListener("selectionchange", onSelection);
    return () => {
      window.clearTimeout(timer);
      document.removeEventListener("selectionchange", onSelection);
    };
  }, [canComment, editing, text]);

  // A sent draft gives way once `comments` holds it.
  useEffect(() => {
    if (draft?.saved && comments.some((c) => c.quote === draft.quote && c.at === draft.at)) {
      setDraft(null);
    }
  }, [draft, comments]);

  // The text box and every card re-lay the margin when they resize (a card's field grows).
  const [resizes] = useState(() => new ResizeObserver(() => relayout((n) => n + 1)));
  const observeCard = useCallback(
    (element: HTMLDivElement | null) => {
      if (!element) {
        return undefined;
      }
      resizes.observe(element);
      return () => resizes.unobserve(element);
    },
    [resizes],
  );
  useEffect(() => {
    const element = editing ? null : textRef.current;
    if (!element) {
      return undefined;
    }
    resizes.observe(element);
    return () => resizes.unobserve(element);
  }, [editing, resizes]);

  // Tints and cards follow the rendered text: re-measured after every render (a no-op when unchanged).
  useLayoutEffect(() => {
    const container = textRef.current;
    const scroller = scrollRef.current;
    if (!container || !scroller || editing) {
      setLayout((current) => (current.tints.length === 0 ? current : { tints: [], cards: {} }));
      return;
    }
    const origin = scroller.getBoundingClientRect();
    const all: Array<{ id: string; quote: string; at?: number }> = [
      ...comments,
      ...(draft ? [{ id: DRAFT, quote: draft.quote, at: draft.at }] : []),
    ];
    const tints: Layout["tints"] = [];
    const located: Array<{ id: string; top: number; height: number }> = [];
    const orphans: Array<{ id: string; height: number }> = [];
    const heightOf = (id: string) =>
      marginRef.current?.querySelector<HTMLElement>(`[data-card="${CSS.escape(id)}"]`)
        ?.offsetHeight ?? 0;
    for (const comment of all) {
      const at = quoteAt(text, comment.quote, comment.at);
      const range = at === -1 ? null : rangeOf(container, text, at, at + comment.quote.length);
      const boxes = range ? boxesOf(range, origin, scroller.scrollTop) : [];
      if (boxes.length === 0) {
        orphans.push({ id: comment.id, height: heightOf(comment.id) });
        continue;
      }
      tints.push({ id: comment.id, boxes });
      located.push({ id: comment.id, top: (boxes[0] as Box).top, height: heightOf(comment.id) });
    }
    const cards = placeCards(located, orphans, active);
    setLayout((current) =>
      JSON.stringify(current) === JSON.stringify({ tints, cards }) ? current : { tints, cards },
    );
  });

  // Clicking a card activates it; clicking a tint (drawn under the text) activates its card.
  const tintsRef = useRef(layout.tints);
  tintsRef.current = layout.tints;
  useEffect(() => {
    const scroller = scrollRef.current;
    if (!scroller) {
      return undefined;
    }
    const onClick = (event: MouseEvent) => {
      const card = event.target instanceof Element ? event.target.closest("[data-card]") : null;
      if (card) {
        setActive(card.getAttribute("data-card"));
        return;
      }
      if (window.getSelection()?.toString()) {
        return;
      }
      const box = scroller.getBoundingClientRect();
      const x = event.clientX - box.left;
      const y = event.clientY - box.top + scroller.scrollTop;
      const hit = tintsRef.current.find((tint) =>
        tint.boxes.some(
          (b) => x >= b.left && x <= b.left + b.width && y >= b.top && y <= b.top + b.height,
        ),
      );
      if (hit) setActive(hit.id);
    };
    scroller.addEventListener("click", onClick);
    return () => scroller.removeEventListener("click", onClick);
  }, []);

  // `jump`: each new `n` scrolls heading number `heading` to the top of the doc.
  const jumpN = jump?.n;
  const jumpHeading = jump?.heading;
  useEffect(() => {
    if (jumpN === undefined || jumpHeading === undefined) {
      return;
    }
    const scroller = scrollRef.current;
    const heading = textRef.current?.querySelectorAll("h1, h2, h3, h4, h5, h6")[jumpHeading];
    if (scroller && heading) {
      scroller.scrollTop +=
        heading.getBoundingClientRect().top - scroller.getBoundingClientRect().top;
    }
  }, [jumpN, jumpHeading]);

  const orphaned = new Set(
    comments.filter((c) => !layout.tints.some((tint) => tint.id === c.id)).map((c) => c.id),
  );
  const margin = canComment && !editing && (comments.length > 0 || draft !== null);

  const startDraft = () => {
    if (!bubble) {
      return;
    }
    setDraft({
      quote: text.slice(bubble.from, bubble.to),
      at: bubble.from,
      note: "",
      saved: false,
    });
    setActive(DRAFT);
    setBubble(null);
    window.getSelection()?.removeAllRanges();
  };

  return (
    <div
      {...root}
      ref={(element) => {
        root.ref(element);
        rootRef.current = element;
      }}
      className={cx(root.className, editing && "editing", margin && "margin")}
      data-keeps-focus={editing ? true : undefined}
    >
      <div className="sf-doc-scroll" ref={scrollRef}>
        {editing ? (
          <div className="sf-doc-text sf-md" role="document" aria-label={label}>
            <TextArea
              bare
              ref={fieldRef}
              className="sf-doc-editor"
              aria-label={label}
              value={source}
              spellCheck
              data-keeps-focus
              onChange={(event) => {
                sourceRef.current = event.currentTarget.value;
                setSource(event.currentTarget.value);
                window.clearTimeout(changeTimer.current);
                changeTimer.current = window.setTimeout(sendChange, CHANGE_DELAY_MS);
              }}
              onKeyDown={onEditorKey}
              onClick={(event) => event.stopPropagation()}
            />
          </div>
        ) : (
          <div
            ref={textRef}
            className="sf-doc-text sf-md"
            role="document"
            aria-label={label}
            onMouseDown={(event) => {
              // A double click starts editing; it selects no word on the way.
              if (canEdit && event.detail === 2) event.preventDefault();
            }}
            onDoubleClick={(event) => {
              if (canEdit) {
                event.stopPropagation();
                startEditing(event.clientX, event.clientY);
              }
            }}
          >
            <div className="md">
              <MdBody text={shown} />
            </div>
          </div>
        )}
        {margin ? (
          <div className="sf-doc-hls" aria-hidden="true">
            {layout.tints.flatMap((tint) =>
              tint.boxes.map((b) => (
                <div
                  key={`${tint.id}:${b.top}:${b.left}`}
                  className={cx(
                    "sf-doc-hl",
                    active === tint.id && "active",
                    tint.id === DRAFT && "draft",
                  )}
                  style={{ top: b.top, left: b.left, width: b.width, height: b.height }}
                />
              )),
            )}
          </div>
        ) : null}
        {margin ? (
          <aside className="sf-doc-margin" ref={marginRef} aria-label="Comments">
            {comments.map((comment) => (
              <div
                key={comment.id}
                ref={observeCard}
                data-card={comment.id}
                className={cx(
                  "sf-doc-card",
                  active === comment.id && "active",
                  orphaned.has(comment.id) && "orphan",
                )}
                style={{ top: layout.cards[comment.id] ?? 0 } as CSSProperties}
              >
                {editingNote === comment.id ? (
                  <CommentField
                    initial={comment.note}
                    placeholder="Edit comment"
                    onCancel={() => setEditingNote(null)}
                    onSave={(note) => {
                      ctx.emit({ ev: "comment", id: node.id, comment: comment.id, note });
                      setEditingNote(null);
                    }}
                  />
                ) : (
                  <Pressable
                    className="sf-doc-note"
                    title="Edit comment"
                    onClick={(event) => {
                      event.stopPropagation();
                      setActive(comment.id);
                      setEditingNote(comment.id);
                    }}
                  >
                    {comment.note}
                  </Pressable>
                )}
                <Pressable
                  className="sf-doc-del"
                  aria-label="Delete comment"
                  title="Delete comment"
                  onClick={(event) => {
                    event.stopPropagation();
                    ctx.emit({ ev: "uncomment", id: node.id, comment: comment.id });
                  }}
                >
                  ×
                </Pressable>
              </div>
            ))}
            {draft ? (
              <div
                ref={observeCard}
                data-card={DRAFT}
                className={cx(
                  "sf-doc-card",
                  "draft",
                  draft.saved && "saved",
                  active === DRAFT && "active",
                )}
                style={{ top: layout.cards[DRAFT] ?? 0 }}
              >
                {draft.saved ? (
                  <div className="sf-doc-note">{draft.note}</div>
                ) : (
                  <CommentField
                    initial=""
                    placeholder="Add a comment"
                    onCancel={() => {
                      setDraft(null);
                      ctx.focusTerminal();
                    }}
                    onSave={(note) => {
                      // Edits before the comment go first, so `at` matches the source the program has.
                      sendChange();
                      ctx.emit({
                        ev: "comment",
                        id: node.id,
                        quote: draft.quote,
                        at: draft.at,
                        note,
                      });
                      setDraft({ ...draft, note, saved: true });
                      ctx.focusTerminal();
                    }}
                  />
                )}
              </div>
            ) : null}
          </aside>
        ) : null}
      </div>
      {canComment ? (
        <div
          className={cx("sf-doc-bubble", bubble && "on")}
          style={bubble ? { left: bubble.x, top: bubble.y } : undefined}
        >
          <Pressable
            className="sf-doc-bubble-comment"
            onMouseDown={(event) => event.preventDefault()}
            onClick={(event) => {
              event.stopPropagation();
              startDraft();
            }}
          >
            Comment
          </Pressable>
        </div>
      ) : null}
    </div>
  );
}
