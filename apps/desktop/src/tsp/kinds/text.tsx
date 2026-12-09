/** Text and code kinds: https://docs.stencil.so/tern/elements/text.html */

import { type ReactNode, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { TspCiteSource, TspSpan } from "../protocol";
import { cx, type KindView, type KindViewProps, num } from "../view/node";
import {
  type CiteLook,
  citeSources,
  nodeText,
  numberSources,
  plainText,
  Spans,
  siteOf,
  spanStyle,
  toSpans,
} from "../view/spans";
import "../styles/text.css";
import { CodeView } from "./code";
import { DiffView } from "./diff";
import { MdView } from "./markdown";
import { MathView } from "./math";
import { fitSpans, type Truncate } from "./textFit";

/** Draws `spans` into `element` as the view would (classes only), for measuring a candidate cut. */
function fill(element: HTMLElement, spans: readonly TspSpan[]): void {
  element.replaceChildren(
    ...spans.map((span) => {
      if (!span.s) return document.createTextNode(span.t);
      const child = document.createElement("span");
      child.className = spanStyle(span.s).className;
      child.textContent = span.t;
      return child;
    }),
  );
}

/** A hidden copy of `element` at its width, to measure cuts in. */
function probeOf(element: HTMLElement): HTMLElement {
  const probe = element.cloneNode(false) as HTMLElement;
  probe.removeAttribute("data-id");
  probe.removeAttribute("id");
  probe.setAttribute("aria-hidden", "true");
  Object.assign(probe.style, {
    position: "absolute",
    visibility: "hidden",
    pointerEvents: "none",
    left: "0",
    top: "0",
    width: `${element.getBoundingClientRect().width}px`,
    height: "auto",
    maxHeight: "none",
    minHeight: "0",
  });
  return probe;
}

function SourcesList({ spans }: { spans: readonly TspSpan[] }): ReactNode {
  const numbers = numberSources(spans);
  const seen = new Map<string, TspCiteSource>();
  for (const source of spans.flatMap(citeSources)) {
    if (!seen.has(source.href)) seen.set(source.href, source);
  }
  const rows = [...seen.values()].sort(
    (a, b) => (numbers.get(a.href) ?? 0) - (numbers.get(b.href) ?? 0),
  );
  return (
    <div className="sf-cite-list">
      {rows.map((source) => (
        <a
          key={source.href}
          className="src"
          href={source.href}
          data-href={source.href}
          onClick={(event) => {
            event.preventDefault();
            event.stopPropagation();
            if (event.shiftKey || window.getSelection()?.toString()) return;
            if (/^(?:https?|mailto):/i.test(source.href)) {
              window.open(source.href, "_blank", "noopener,noreferrer");
            }
          }}
        >
          <span className="n">{numbers.get(source.href)}</span>
          <span className="url">{siteOf(source)}</span>
          <span className="ttl">{source.title}</span>
        </a>
      ))}
    </div>
  );
}

function TextView({ node, root }: KindViewProps): ReactNode {
  const p = node.p;
  const spans = useMemo(() => toSpans(nodeText(p)), [p]);
  const lines = Math.max(0, Math.trunc(num(p.lines) ?? 0));
  const truncate: Truncate | undefined =
    p.truncate === undefined
      ? undefined
      : p.truncate === "start" || p.truncate === "middle"
        ? p.truncate
        : "end";
  const wrap = p.wrap === "char" || p.wrap === "none" ? p.wrap : "word";
  const oneLine =
    wrap === "none" ||
    lines === 1 ||
    (truncate !== undefined && p.wrap === undefined && lines === 0);
  const fitted = oneLine || lines > 0;
  const look: CiteLook = p.cite === "pill" || p.cite === "note" ? p.cite : "chip";
  const sources = (typeof p.sources === "boolean" ? p.sources : look === "note") && !fitted;

  const elementRef = useRef<HTMLElement | null>(null);
  const [cut, setCut] = useState<TspSpan[] | null>(null);
  const [width, setWidth] = useState(0);
  useLayoutEffect(() => {
    const element = elementRef.current;
    if (!fitted || !element) return undefined;
    const observer = new ResizeObserver(([entry]) =>
      setWidth(Math.round(entry?.contentRect.width ?? 0)),
    );
    observer.observe(element);
    return () => observer.disconnect();
  }, [fitted]);
  useLayoutEffect(() => {
    const element = elementRef.current;
    if (!fitted || !element?.parentElement || width === 0) {
      setCut(null);
      return;
    }
    const probe = probeOf(element);
    element.parentElement.appendChild(probe);
    try {
      const lineHeight = Number.parseFloat(getComputedStyle(probe).lineHeight) || 18;
      const fits = (candidate: readonly TspSpan[]) => {
        fill(probe, candidate);
        return oneLine
          ? probe.scrollWidth <= probe.clientWidth + 0.5
          : probe.scrollHeight <= lines * lineHeight + 1;
      };
      const result = fitSpans(spans, oneLine ? (truncate ?? "end") : "end", fits);
      setCut(plainText(result) === plainText(spans) ? null : result);
    } finally {
      probe.remove();
    }
  }, [fitted, oneLine, lines, truncate, spans, width]);

  const ref = (element: HTMLElement | null) => {
    elementRef.current = element;
    root.ref(element);
  };
  const title = root.title ?? (cut ? plainText(spans) : undefined);
  return (
    <div
      {...root}
      ref={ref}
      title={title}
      className={cx(
        root.className,
        oneLine && "nowrap",
        wrap === "char" && "char",
        p.measure === "prose" && "prose",
        spans.some((span) => span.cite) && `cite-${look}`,
      )}
    >
      <Spans text={cut ?? spans} cite={look} />
      {sources && spans.some((span) => span.cite) ? <SourcesList spans={spans} /> : null}
    </div>
  );
}

export const TEXT_VIEWS: Record<string, KindView> = {
  text: TextView,
  md: MdView,
  code: CodeView,
  diff: DiffView,
  math: MathView,
};
