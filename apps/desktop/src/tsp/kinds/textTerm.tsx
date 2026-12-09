/** Terminal-text kinds (ansi, rows, shell, doc): https://docs.stencil.so/tern/elements/text.html */

import { type CSSProperties, type ReactNode, useLayoutEffect, useMemo, useRef } from "react";
import { useViewState } from "../view/context";
import { cx, type KindView, type KindViewProps, num, str } from "../view/node";
import { AnsiScreen } from "./ansiScreen";
import { DocView } from "./docView";
import { ShellView } from "./shellView";
import {
  countLabel,
  MoreButton,
  previewLines,
  TvMini,
  useAnsiScreen,
  useDisclosure,
} from "./termView";
import "../styles/textTerm.css";

/** Program output in a mini terminal, with an optional clamp and tail-following. */
function AnsiView({ node, root }: KindViewProps): ReactNode {
  const p = node.p;
  const screen = useAnsiScreen(str(p.text) ?? "");
  const count = screen.lineCount();
  const preview = previewLines(p.preview);
  const follow = p.follow === true;
  const cols = num(p.cols);
  const scroll =
    typeof p.max === "object" && p.max !== null && "h" in p.max && p.max.h !== undefined;
  const disclosure = useDisclosure(node);
  // A new `preview` value resets the expansion: the open state remembers which preview it opened.
  const previewKey = preview === undefined ? "" : String(preview);
  const [openFor, setOpenFor] = useViewState<string | null>(node, "ansi.open", null);
  const expanded = openFor === previewKey;
  const hidden = preview === undefined ? 0 : Math.max(0, count - preview);
  const disclosed = disclosure !== null && !disclosure.folded;
  const clamped = hidden > 0 && !disclosed && (disclosure !== null || !expanded);
  const showButton = hidden > 0 && !disclosed;
  const from = clamped && follow ? count - (preview ?? 0) : 0;
  const to = clamped && !follow ? (preview ?? 0) : count;

  const element = useRef<HTMLElement | null>(null);
  const stuck = useRef(true);
  // With a height bound, follow the tail until the user scrolls away; follow again at the bottom.
  useLayoutEffect(() => {
    const box = element.current;
    if (box && scroll && follow && stuck.current) {
      box.scrollTop = box.scrollHeight;
    }
  });

  const label = disclosure
    ? "Expand"
    : expanded
      ? "Show less"
      : countLabel(hidden, follow ? "earlier" : "more");
  const button = showButton ? (
    <MoreButton
      className={cx("sf-ansi-more", follow && !expanded && !disclosure && "tail")}
      label={label}
      open={expanded && !disclosure}
      title="Show all output"
      onClick={() => {
        if (disclosure) {
          disclosure.expand();
        } else {
          setOpenFor(expanded ? null : previewKey);
        }
      }}
    />
  ) : null;
  const tailFirst = follow && clamped;
  const clipStyle = clamped
    ? ({ "--sf-clip": `calc(${preview} * var(--sf-lh))` } as CSSProperties)
    : undefined;
  const miniStyle =
    cols !== undefined ? ({ "--sf-ansi-cols": String(cols) } as CSSProperties) : undefined;

  return (
    <div
      {...root}
      ref={(el) => {
        root.ref(el);
        element.current = el;
      }}
      className={cx(root.className, scroll && "scroll", cols !== undefined && "cols")}
      onScroll={(event) => {
        const box = event.currentTarget;
        stuck.current = box.scrollTop + box.clientHeight >= box.scrollHeight - 2;
      }}
    >
      {tailFirst ? button : null}
      <div
        className={cx(
          "sf-term-clip",
          clamped && "clamped",
          clamped && (follow ? "fade-top" : "fade-bottom"),
        )}
        style={clipStyle}
      >
        <TvMini screen={screen} from={from} to={to} style={miniStyle} />
      </div>
      {tailFirst ? null : button}
    </div>
  );
}

/** Rows a program already rendered for a terminal, at exactly `cols` columns. */
function RowsView({ node, root }: KindViewProps): ReactNode {
  const p = node.p;
  const lines = p.lines;
  const cols = num(p.cols) ?? 80;
  const screen = useMemo(() => {
    const rows = Array.isArray(lines) ? lines.filter((line) => typeof line === "string") : [];
    const parsed = new AnsiScreen();
    // Each row stands alone: a reset and a fresh line around it, so one row's state can't leak.
    parsed.feed(rows.map((row) => `\x1b[0m\x1b]8;;\x1b\\${row}`).join("\r\n"));
    return { screen: parsed, count: rows.length };
  }, [lines]);
  const title = `Fallback rows (${screen.count})`;
  return (
    <div {...root}>
      <span className="sf-rows-mark" title={title}>
        fallback
      </span>
      <div className="sf-term-clip">
        <TvMini
          screen={screen.screen}
          from={0}
          to={screen.count}
          style={{ "--sf-rows-cols": String(cols) } as CSSProperties}
        />
      </div>
    </div>
  );
}

export const TEXT_TERM_VIEWS: Record<string, KindView> = {
  ansi: AnsiView,
  rows: RowsView,
  shell: ShellView,
  doc: DocView,
};
