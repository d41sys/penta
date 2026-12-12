/**
 * Shared pieces of the terminal-text kinds: an incrementally fed `AnsiScreen` per node, the
 * `.tv-mini` line renderer (repainting only the chunks whose lines changed), the preview's
 * more/less button and the disclosure a preview gives way to.
 */

import { type CSSProperties, type MouseEvent, memo, type ReactNode, useRef } from "react";
import { Pressable } from "../../components/ui";
import { openExternal, safeHref } from "../../lib/externalLinks";
import type { TspNodeRecord } from "../document";
import { xterm256 } from "../theme/ompTheme";
import { useNode, useSurface } from "../view/context";
import { cx } from "../view/node";
import {
  ANSI_CHUNK,
  type AnsiColor,
  AnsiScreen,
  type AnsiStyle,
  BOLD,
  DIM,
  HIDDEN,
  INVERSE,
  ITALIC,
  OVERLINE,
  STRIKE,
  UNDERLINE,
} from "./ansiScreen";
import { useToolFold } from "./workFold";

/**
 * The screen showing `text`. Text that only grew feeds just its new tail; any other change starts
 * the screen over. Feeding is keyed by the text, so a repeated render feeds nothing.
 */
export function useAnsiScreen(text: string): AnsiScreen {
  const ref = useRef<{ screen: AnsiScreen; text: string } | null>(null);
  let state = ref.current;
  if (!state || (text !== state.text && !text.startsWith(state.text))) {
    state = { screen: new AnsiScreen(), text: "" };
    ref.current = state;
  }
  if (text.length > state.text.length) {
    state.screen.feed(text.slice(state.text.length));
    state.text = text;
  }
  return state.screen;
}

function colorCss(color: AnsiColor | null): string | undefined {
  if (color === null) {
    return undefined;
  }
  if (typeof color === "string") {
    return color;
  }
  return color < 16 ? `var(--ansi${color})` : xterm256(color, []);
}

interface RunLook {
  className: string | undefined;
  style: CSSProperties | undefined;
  href: string | undefined;
}

const looks = new WeakMap<AnsiStyle, RunLook>();

function runLook(style: AnsiStyle): RunLook {
  let look = looks.get(style);
  if (!look) {
    let fg = colorCss(style.fg);
    let bg = colorCss(style.bg);
    if (style.flags & INVERSE) {
      [fg, bg] = [bg ?? "var(--sf-ansi-ground)", fg ?? "var(--sf-ansi-fg)"];
    }
    const css: CSSProperties = {};
    if (fg) css.color = fg;
    if (bg) css.backgroundColor = bg;
    const f = style.flags;
    look = {
      className:
        cx(
          (f & BOLD) !== 0 && "a-b",
          (f & DIM) !== 0 && "a-d",
          (f & ITALIC) !== 0 && "a-i",
          (f & UNDERLINE) !== 0 && "a-u",
          (f & STRIKE) !== 0 && "a-s",
          (f & OVERLINE) !== 0 && "a-o",
          (f & HIDDEN) !== 0 && "a-h",
          style.link && "sf-link",
        ) || undefined,
      style: fg || bg ? css : undefined,
      href: style.link ? (safeHref(style.link) ?? undefined) : undefined,
    };
    looks.set(style, look);
  }
  return look;
}

function Line({ screen, index }: { screen: AnsiScreen; index: number }): ReactNode {
  const runs = screen.runs(index);
  return (
    <div className="tv-line">
      {runs.map((run, at) => {
        const style = screen.styles[run.style] as AnsiStyle;
        if (run.style === 0) {
          return run.text;
        }
        const look = runLook(style);
        const key = `${at}`;
        const href = look.href;
        if (href) {
          // ⌘-click opens the link; a plain click selects, as in the terminal.
          return (
            <a
              key={key}
              className={look.className}
              style={look.style}
              href={href}
              data-href={href}
              tabIndex={-1}
              title={`${href}\n⌘-click to open`}
              onClick={(event) => {
                event.preventDefault();
                if (event.metaKey && !window.getSelection()?.toString()) {
                  event.stopPropagation();
                  openExternal(href);
                }
              }}
            >
              {run.text}
            </a>
          );
        }
        return (
          <span
            key={key}
            className={look.className}
            style={look.style}
            title={style.link || undefined}
          >
            {run.text}
          </span>
        );
      })}
    </div>
  );
}

const Chunk = memo(function Chunk({
  screen,
  from,
  to,
}: {
  screen: AnsiScreen;
  from: number;
  to: number;
  /** Only compared: the chunk's version, so it repaints when one of its lines changed. */
  version: number;
}): ReactNode {
  const lines: ReactNode[] = [];
  for (let index = from; index < to; index++) {
    lines.push(<Line key={index} screen={screen} index={index} />);
  }
  return <div className="tv-chunk">{lines}</div>;
});

/** Lines `from`…`to` of `screen` as a mini terminal. */
export function TvMini({
  screen,
  from,
  to,
  className,
  style,
}: {
  screen: AnsiScreen;
  from: number;
  to: number;
  className?: string;
  style?: CSSProperties;
}): ReactNode {
  const chunks: ReactNode[] = [];
  for (let start = from; start < to; ) {
    const chunk = Math.floor(start / ANSI_CHUNK);
    const end = Math.min(to, (chunk + 1) * ANSI_CHUNK);
    chunks.push(
      <Chunk
        key={chunk}
        screen={screen}
        from={start}
        to={end}
        version={screen.chunkVersions[chunk] ?? 0}
      />,
    );
    start = end;
  }
  return (
    <div className={cx("tv-mini", className)} style={style}>
      {chunks}
    </div>
  );
}

/** The disclosure a preview gives way to: the nearest collapsible tool, card or section. */
export interface Disclosure {
  folded: boolean;
  expand: () => void;
}

const DISCLOSURE_KINDS: Record<string, true> = { card: true, section: true, tool: true };

/**
 * The nearest collapsible card, section or tool around `node`, or null. A tool's fold is its
 * local state (shared by the work kinds); a card's or section's is its `collapsed` prop.
 */
export function useDisclosure(node: TspNodeRecord): Disclosure | null {
  const ctx = useSurface();
  const toolFold = useToolFold();
  let id: string | undefined;
  for (let at = node.parent ? ctx.doc.get(node.parent) : undefined; at; ) {
    if (DISCLOSURE_KINDS[at.k] && at.p.collapsible === true) {
      id = at.id;
      break;
    }
    at = at.parent ? ctx.doc.get(at.parent) : undefined;
  }
  const holder = useNode(id ?? "");
  if (!holder) {
    return null;
  }
  if (holder.k === "tool") {
    return toolFold;
  }
  return {
    folded: holder.p.collapsed === true,
    expand: () =>
      ctx.emit({
        ev: "toggle",
        id: holder.id,
        collapsed: false,
        ...(typeof holder.p.key === "string" ? { key: holder.p.key } : {}),
      }),
  };
}

/** Keeps a press from moving focus off the terminal. */
export function keepTerminalFocus(event: MouseEvent): void {
  event.preventDefault();
}

/** The preview's expand/fold button. */
export function MoreButton({
  className,
  label,
  open,
  title,
  onClick,
}: {
  className: string;
  label: string;
  open: boolean;
  title: string;
  onClick: () => void;
}): ReactNode {
  return (
    <Pressable
      className={cx(className, open && "open")}
      title={title}
      aria-expanded={open}
      onMouseDown={keepTerminalFocus}
      onClick={(event) => {
        event.stopPropagation();
        onClick();
      }}
    >
      {label}
      <svg className="ico chev" viewBox="0 0 16 16" aria-hidden="true">
        <path d="M4 6l4 4 4-4" />
      </svg>
    </Pressable>
  );
}

/** "1 more line", "12 earlier lines". */
export function countLabel(count: number, what: "more" | "earlier"): string {
  return `${count} ${what} line${count === 1 ? "" : "s"}`;
}

/** `{lines: N}` as N (undefined for anything else, `"auto"` included). */
export function previewLines(value: unknown): number | undefined {
  if (!value || typeof value !== "object" || !("lines" in value)) {
    return undefined;
  }
  const lines = value.lines;
  return typeof lines === "number" && Number.isFinite(lines) && lines >= 0
    ? Math.floor(lines)
    : undefined;
}
