/**
 * `code` (https://docs.stencil.so/tern/elements/text.html#code): a highlighted block with an
 * optional path header, line numbers (`start` or `nums` with `…` gap rows), marked lines (tone
 * bars, heat and wash ramps, byte ranges), folds, an overview strip and a preview clamp.
 */

import {
  type CSSProperties,
  type MouseEvent,
  type ReactNode,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { Pressable } from "../../components/ui";
import type { TspNodeRecord } from "../document";
import type { TspPropNode } from "../protocol";
import { useSurface, useTspSettings, useViewState } from "../view/context";
import { cx, type KindViewProps, num, str } from "../view/node";
import { openHovercard } from "../view/popups";
import { Spans } from "../view/spans";
import {
  type CodeFold,
  type CodeMark,
  codeRows,
  lineEms,
  parseFolds,
  parseMarks,
} from "./codeModel";
import { grammarFor, type HlRun, highlightLines } from "./highlight";

/** Lines longer than this many UTF-8 bytes draw only their head. */
const LINE_BYTES = 4096;

/** A line's head of at most `LINE_BYTES` bytes, and how many characters were cut. */
export function elide(line: string): { head: string; more: number } {
  if (line.length * 3 <= LINE_BYTES) {
    return { head: line, more: 0 };
  }
  let bytes = 0;
  let at = 0;
  for (const char of line) {
    const code = char.codePointAt(0) ?? 0;
    const size = code < 0x80 ? 1 : code < 0x800 ? 2 : code < 0x10000 ? 3 : 4;
    if (bytes + size > LINE_BYTES) break;
    bytes += size;
    at += char.length;
  }
  if (at >= line.length) {
    return { head: line, more: 0 };
  }
  return { head: line.slice(0, at), more: [...line.slice(at)].length };
}

/** Highlighted runs with `ems` (UTF-16 `[from, to)` ranges) wrapped in `.sf-em`. */
export function HlText({
  runs,
  ems,
}: {
  runs: readonly HlRun[];
  ems?: readonly (readonly [number, number])[];
}): ReactNode {
  const out: ReactNode[] = [];
  let at = 0;
  let key = 0;
  const push = (t: string, tk: string | undefined, em: boolean) => {
    key += 1;
    const content = tk ? (
      <span key={key} className={`tk-${tk}`}>
        {t}
      </span>
    ) : (
      t
    );
    out.push(
      em ? (
        <span key={`e${key}`} className="sf-em">
          {content}
        </span>
      ) : (
        content
      ),
    );
  };
  for (const run of runs) {
    const end = at + run.t.length;
    let cursor = at;
    for (const [from, to] of ems ?? []) {
      if (to <= cursor || from >= end) continue;
      const a = Math.max(from, cursor);
      const b = Math.min(to, end);
      if (a > cursor) push(run.t.slice(cursor - at, a - at), run.tk, false);
      push(run.t.slice(a - at, b - at), run.tk, true);
      cursor = b;
    }
    if (cursor < end) push(run.t.slice(cursor - at), run.tk, false);
    at = end;
  }
  return out;
}

/** The `heat` ramp: untinted at 0 to a strong amber-to-red at 1, in ten steps. */
function heatStep(value: unknown): number {
  const score = typeof value === "number" && Number.isFinite(value) ? value : 0;
  return Math.round(Math.max(0, Math.min(1, score)) * 10);
}

function heatColor(step: number): string {
  return step === 0
    ? "transparent"
    : `rgb(from color-mix(in srgb, var(--bad) ${step * 10}%, var(--warn)) r g b / ${(0.06 + step * 0.034).toFixed(3)})`;
}

/** A row's `--wash`: one score flat, several a gradient left to right. */
function washOf(wash: readonly number[] | undefined, heat: number): string | undefined {
  if (wash && wash.length > 0) {
    const steps = wash.map(heatStep);
    if (steps.every((step) => step === 0)) return undefined;
    const [only] = steps;
    return steps.length === 1 && only !== undefined
      ? heatColor(only)
      : `linear-gradient(90deg, ${steps.map(heatColor).join(", ")})`;
  }
  return heat > 0 ? heatColor(heat) : undefined;
}

/** The nearest collapsible ancestor (card, section, tool) and whether it is folded. */
function useDisclosure(node: TspNodeRecord): TspNodeRecord | undefined {
  const { doc } = useSurface();
  for (let id = node.parent; id; ) {
    const parent = doc.get(id);
    if (!parent) return undefined;
    if (parent.p.collapsible === true) return parent;
    id = parent.parent;
  }
  return undefined;
}

function FileIcon(): ReactNode {
  return (
    <svg className="ico" viewBox="0 0 16 16" aria-hidden="true">
      <path
        d="M4 1.75h5.2L12.5 5v9.25h-8.5z M9 1.75V5.2h3.5"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.2"
        strokeLinejoin="round"
      />
    </svg>
  );
}

function Chevron(): ReactNode {
  return (
    <svg className="ico chev" viewBox="0 0 16 16" aria-hidden="true">
      <path d="M4.5 6.5 8 10l3.5-3.5" fill="none" stroke="currentColor" strokeWidth="1.4" />
    </svg>
  );
}

/** A sparkline of the folded lines' heat. */
function Sparkline({ heats }: { heats: readonly (readonly [number, number])[] }): ReactNode {
  if (!heats.some(([, heat]) => heat > 0)) return null;
  return (
    <span className="spark" aria-hidden="true">
      {heats.map(([line, heat]) => (
        <i key={line} style={{ height: `${Math.max(1, heat) * 10}%` }} />
      ))}
    </span>
  );
}

function FoldRow({
  fold,
  open,
  heats,
  onToggle,
}: {
  fold: CodeFold;
  open: boolean;
  heats: readonly (readonly [number, number])[];
  onToggle: () => void;
}): ReactNode {
  const { sf } = useSurface();
  const span = fold.from === fold.to ? `line ${fold.from}` : `lines ${fold.from}-${fold.to}`;
  const label = open ? span : (fold.label ?? `… [${span}]`);
  const hovercard = fold.hovercard as TspPropNode | undefined;
  return (
    <Pressable
      className={cx("sf-fold", open && "open")}
      data-tone={fold.tone}
      tabIndex={-1}
      aria-expanded={open}
      onClick={(event) => {
        event.stopPropagation();
        onToggle();
      }}
      onMouseEnter={
        hovercard && !open
          ? (event) => openHovercard(sf, hovercard, event.currentTarget)
          : undefined
      }
    >
      <span className="sf-gut" aria-hidden="true">
        <Chevron />
      </span>
      <span className="sf-lt">
        <span className="lbl">{label}</span>
        {open ? null : <Sparkline heats={heats} />}
        {fold.note !== undefined && !open ? (
          <span className="note">
            <Spans text={fold.note} />
          </span>
        ) : null}
      </span>
    </Pressable>
  );
}

function Overview({
  lines,
  marks,
  outside,
  body,
}: {
  lines: readonly number[];
  marks: ReadonlyMap<number, CodeMark>;
  outside: readonly boolean[];
  body: { current: HTMLDivElement | null };
}): ReactNode {
  const stripRef = useRef<HTMLDivElement | null>(null);
  const [view, setView] = useState<[number, number]>([0, 1]);
  useEffect(() => {
    const update = () => {
      const element = body.current;
      if (!element) return;
      const rect = element.getBoundingClientRect();
      if (rect.height <= 0) return;
      const top = Math.max(0, -rect.top) / rect.height;
      const bottom = Math.min(rect.height, window.innerHeight - rect.top) / rect.height;
      setView([Math.max(0, top), Math.max(top, Math.min(1, bottom))]);
    };
    update();
    document.addEventListener("scroll", update, { capture: true, passive: true });
    window.addEventListener("resize", update);
    return () => {
      document.removeEventListener("scroll", update, { capture: true });
      window.removeEventListener("resize", update);
    };
  }, [body]);
  const scrollTo = (event: MouseEvent<HTMLDivElement>) => {
    const strip = stripRef.current;
    const element = body.current;
    if (!strip || !element || lines.length === 0) return;
    const rect = strip.getBoundingClientRect();
    const at = Math.max(
      0,
      Math.min(
        lines.length - 1,
        Math.floor(((event.clientX - rect.left) / rect.width) * lines.length),
      ),
    );
    element
      .querySelector(`[data-line="${lines[at]}"]`)
      ?.scrollIntoView({ block: "center", behavior: "smooth" });
  };
  return (
    <div
      ref={stripRef}
      className="sf-code-map"
      aria-hidden="true"
      onMouseDown={scrollTo}
      onMouseMove={(event) => {
        if (event.buttons === 1) scrollTo(event);
      }}
    >
      <div className="bars">
        {lines.map((line) => {
          const mark = marks.get(line);
          return (
            <i
              key={line}
              data-tone={mark?.tone}
              style={{ height: `${Math.max(mark ? 12 : 0, heatStep(mark?.heat) * 10)}%` }}
            />
          );
        })}
      </div>
      <div className="band">
        {outside.map((out, at) => (
          <i key={lines[at]} className={out ? "on" : undefined} />
        ))}
      </div>
      <div
        className="bracket"
        style={{ left: `${view[0] * 100}%`, width: `${(view[1] - view[0]) * 100}%` }}
      />
    </div>
  );
}

export function CodeView({ node, root }: KindViewProps): ReactNode {
  const p = node.p;
  const ctx = useSurface();
  const settings = useTspSettings();
  const text = (str(p.text) ?? "").replace(/\r\n?/g, "\n");
  const path = str(p.path);
  const grammar = grammarFor(str(p.lang), path);
  const highlighted = useMemo(() => highlightLines(text, grammar), [text, grammar]);
  const lines = text === "" ? [] : highlighted;
  const sources = useMemo(() => text.split("\n"), [text]);
  const start = num(p.start) ?? 1;
  const numbers = p.numbers === true;
  const wrap = typeof p.wrap === "boolean" ? p.wrap : settings.wrapCode;
  const model = useMemo(
    () => codeRows(lines.length, start, p.nums, parseMarks(p.marks), parseFolds(p.folds)),
    [lines.length, start, p.nums, p.marks, p.folds],
  );
  const [opened, setOpened] = useViewState<Record<number, boolean>>(node, "folds", {});
  const isOpen = (fold: CodeFold) => opened[fold.from] ?? fold.open === true;
  const toggleFold = (fold: CodeFold) => setOpened({ ...opened, [fold.from]: !isOpen(fold) });

  const disclosure = useDisclosure(node);
  const preview = p.preview;
  const previewLines =
    preview &&
    typeof preview === "object" &&
    "lines" in preview &&
    typeof preview.lines === "number"
      ? Math.trunc(preview.lines)
      : 0;
  const [expanded, setExpanded] = useViewState(node, "expanded", false);
  const previewKey = JSON.stringify(p.preview ?? null);
  const [seenPreview, setSeenPreview] = useViewState(node, "previewKey", previewKey);
  useEffect(() => {
    if (seenPreview !== previewKey) {
      setSeenPreview(previewKey);
      setExpanded(false);
    }
  }, [previewKey, seenPreview, setSeenPreview, setExpanded]);
  const disclosureOpen = disclosure ? disclosure.p.collapsed !== true : false;
  const previewing = previewLines >= 1 && !disclosureOpen;

  const bodyRef = useRef<HTMLDivElement | null>(null);
  const [clamp, setClamp] = useState<{ height: number; more: number } | null>(null);
  const measure = useCallback(() => {
    const body = bodyRef.current;
    if (!body || !previewing) {
      setClamp(null);
      return;
    }
    const rows = body.querySelectorAll<HTMLElement>(".sf-ln, .sf-fold");
    const first = rows[0];
    if (!first) {
      setClamp(null);
      return;
    }
    const lineHeight = Number.parseFloat(getComputedStyle(first).lineHeight) || first.offsetHeight;
    let drawn = 0;
    let height = 0;
    let more = 0;
    for (const row of rows) {
      const count = Math.max(1, Math.round(row.offsetHeight / lineHeight));
      if (drawn + count <= previewLines) {
        drawn += count;
        height = row.offsetTop + row.offsetHeight - first.offsetTop;
      } else {
        more += count;
      }
    }
    setClamp(more > 0 ? { height, more } : null);
  }, [previewing, previewLines]);
  useEffect(() => {
    measure();
    // The lines resize with the content even while the clamped body does not.
    const lines = bodyRef.current?.firstElementChild;
    if (!lines) return undefined;
    const observer = new ResizeObserver(() => measure());
    observer.observe(lines);
    return () => observer.disconnect();
  }, [measure]);

  const clamped = previewing && clamp !== null && !expanded;
  const showMore = previewing && clamp !== null;
  const onMore = () => {
    if (disclosure && !disclosureOpen) {
      ctx.emit({
        ev: "toggle",
        id: disclosure.id,
        collapsed: false,
        ...(typeof disclosure.p.key === "string" ? { key: disclosure.p.key } : {}),
      });
      return;
    }
    setExpanded(!expanded);
  };

  const gutterDigits = String(Math.max(1, ...model.numbers)).length;
  const style = { ...root.style, "--sf-gw": `${gutterDigits + 1}ch` } as CSSProperties;
  const matches = [...model.marks.values()].some((mark) => mark.tone === "accent" && mark.bar);

  const renderLine = (index: number, folded: boolean) => {
    const line = model.numbers[index] ?? start + index;
    const mark = model.marks.get(line);
    const { head, more } = elide(sources[index] ?? "");
    const runs = (more > 0 ? highlightLines(head, grammar)[0] : lines[index]) ?? [];
    const heat = heatStep(mark?.heat);
    const wash = mark ? washOf(mark.wash, heat) : undefined;
    const tone = mark?.bar ? mark.tone : undefined;
    return (
      <div
        key={`l${line}`}
        className={cx("sf-ln", mark?.bar && "mk", wash && "wash", folded && "folded")}
        data-line={line}
        data-tone={tone}
        data-heat={mark && (mark.heat !== undefined || mark.wash) ? heat : undefined}
        style={wash ? ({ "--wash": wash } as CSSProperties) : undefined}
      >
        {numbers ? (
          <span className="sf-gut" aria-hidden="true">
            {line}
          </span>
        ) : null}
        <span className="sf-lt">
          <HlText runs={runs} ems={mark ? lineEms(head, mark.ranges) : undefined} />
          {more > 0 ? (
            <span className="sf-elided">
              … {more} more character{more === 1 ? "" : "s"}
            </span>
          ) : null}
          {"\n"}
        </span>
      </div>
    );
  };

  const rows: ReactNode[] = [];
  for (const row of model.rows) {
    if (row.kind === "gap") {
      rows.push(
        <div key={`g${row.before}`} className="sf-ln sf-gap" aria-hidden="true">
          {numbers ? <span className="sf-gut">…</span> : null}
          <span className="sf-lt">{numbers ? "" : "…"}</span>
        </div>,
      );
    } else if (row.kind === "line") {
      rows.push(renderLine(row.index, false));
    } else {
      const open = isOpen(row.fold);
      const heats = row.indexes.map((index) => {
        const line = model.numbers[index] ?? start + index;
        return [line, heatStep(model.marks.get(line)?.heat)] as const;
      });
      rows.push(
        <FoldRow
          key={`f${row.fold.from}`}
          fold={row.fold}
          open={open}
          heats={heats}
          onToggle={() => toggleFold(row.fold)}
        />,
      );
      if (open) {
        for (const index of row.indexes) rows.push(renderLine(index, true));
      }
    }
  }

  const overview =
    p.overview === true ? (
      <Overview
        lines={model.numbers}
        marks={model.marks}
        outside={model.numbers.map((_, index) => !model.foldedIndexes.has(index))}
        body={bodyRef}
      />
    ) : null;

  const dir = path ? path.slice(0, path.lastIndexOf("/") + 1) : "";
  const name = path ? path.slice(path.lastIndexOf("/") + 1) : "";
  return (
    <div
      {...root}
      className={cx(
        root.className,
        numbers && "numbers",
        wrap && "wrap",
        clamped && "clamped",
        matches && "matches",
      )}
      style={style}
    >
      <div className={cx("sf-code-head", !path && "sf-hidden")}>
        <FileIcon />
        <span className="sf-code-path" title={path}>
          {dir ? <span className="dir">{dir}</span> : null}
          <span className="name">{name}</span>
        </span>
      </div>
      {overview}
      <div
        ref={bodyRef}
        className="sf-code-body"
        style={clamped ? ({ "--sf-clamp": `${clamp.height}px` } as CSSProperties) : undefined}
      >
        <div className="sf-code-lines">{rows}</div>
      </div>
      <Pressable
        className={cx("sf-code-more", !showMore && "sf-hidden", showMore && expanded && "open")}
        title={expanded ? "Show fewer lines" : "Show all lines"}
        aria-expanded={showMore && expanded}
        onClick={(event) => {
          event.stopPropagation();
          onMore();
        }}
      >
        {disclosure && !disclosureOpen
          ? "Expand"
          : expanded
            ? "Show less"
            : `${clamp?.more ?? 0} more line${clamp?.more === 1 ? "" : "s"}`}
        <Chevron />
      </Pressable>
    </div>
  );
}
