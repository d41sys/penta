/**
 * `diff` (https://docs.stencil.so/tern/elements/text.html#diff): unified or side by side
 * (`mode`, else the Edits setting), syntax highlighted on both sides, paired lines with
 * word-level emphasis, fold rows between hunks, indent guides, and long diffs in row groups laid
 * out only near the viewport.
 */

import {
  type CSSProperties,
  type ReactNode,
  useEffect,
  useMemo,
  useRef,
  useState,
  type WheelEvent,
} from "react";
import { useTspSettings } from "../view/context";
import { cx, type KindViewProps, str } from "../view/node";
import { elide, HlText } from "./code";
import { type DiffLine, diffModel, gapBetween, indentGuides, splitRows } from "./diffModel";
import { grammarFor, type HlRun, highlightLines } from "./highlight";

const GROUP_ROWS = 64;
/** Cells a side-by-side diff needs before the `split` Edits setting draws it so. */
const SPLIT_CELLS = 112;

type Side = { old: HlRun[][]; new: HlRun[][] };

function runsOf(line: DiffLine, sides: Side): HlRun[] {
  return (line.kind === "del" ? sides.old[line.side] : sides.new[line.side]) ?? [{ t: line.text }];
}

function LineText({
  line,
  sides,
  tab,
  nowrap,
}: {
  line: DiffLine;
  sides: Side;
  tab: number;
  nowrap: boolean;
}): ReactNode {
  const { head, more } = elide(line.text);
  const runs = more > 0 ? [{ t: head }] : runsOf(line, sides);
  const guides = line.kind === "ctx" ? undefined : indentGuides(head, tab);
  const style = guides
    ? ({ "--ind": guides.cells, "--ind-unit": guides.unit } as CSSProperties)
    : undefined;
  const body = (
    <>
      <HlText runs={runs} ems={more > 0 ? undefined : line.em} />
      {more > 0 ? (
        <span className="sf-elided">
          … {more} more character{more === 1 ? "" : "s"}
        </span>
      ) : null}
    </>
  );
  return nowrap ? (
    <span className="sf-dt">
      <span className={cx("sf-dx", guides && "ind")} style={style}>
        {body}
      </span>
    </span>
  ) : (
    <span className={cx("sf-dt", guides && "ind")} style={style}>
      {body}
    </span>
  );
}

const MARKS = { add: "+", del: "-", ctx: " " } as const;

function Row({
  line,
  number,
  half,
  sides,
  tab,
  nowrap,
}: {
  line: DiffLine | undefined;
  number: number | undefined;
  half: boolean;
  sides: Side;
  tab: number;
  nowrap: boolean;
}): ReactNode {
  if (!line) {
    return (
      <div className="sf-dl half nil" aria-hidden="true">
        <span className="sf-dg" />
        <span className="sf-dm" />
        <span className="sf-dt" />
      </div>
    );
  }
  return (
    <div className={cx("sf-dl", half && "half", line.kind)}>
      <span className="sf-dg" aria-hidden="true">
        {number}
      </span>
      <span className="sf-dm" aria-hidden="true">
        {MARKS[line.kind]}
      </span>
      <LineText line={line} sides={sides} tab={tab} nowrap={nowrap} />
    </div>
  );
}

export function DiffView({ node, root }: KindViewProps): ReactNode {
  const p = node.p;
  const settings = useTspSettings();
  const model = useMemo(() => diffModel(p.text, p.hunks), [p.text, p.hunks]);
  const grammar = grammarFor(str(p.lang), str(p.path) ?? model.path);
  const sides = useMemo<Side>(
    () => ({
      old: highlightLines(model.oldText, grammar),
      new: highlightLines(model.newText, grammar),
    }),
    [model, grammar],
  );
  const nowrap = p.wrap === false;
  const tab = settings.tabWidth;

  const rootRef = useRef<HTMLElement | null>(null);
  const [wide, setWide] = useState(false);
  const auto = p.mode !== "unified" && p.mode !== "split";
  useEffect(() => {
    const element = rootRef.current;
    if (!auto || settings.diffs !== "split" || !element) return undefined;
    const measure = () => {
      const cell = Number.parseFloat(getComputedStyle(element).getPropertyValue("--sf-cw")) || 7.8;
      setWide(element.clientWidth / cell > SPLIT_CELLS);
    };
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(element);
    return () => observer.disconnect();
  }, [auto, settings.diffs]);
  const split = p.mode === "split" || (auto && settings.diffs === "split" && wide);

  const [dx, setDx] = useState(0);
  const onWheel = (event: WheelEvent<HTMLDivElement>) => {
    const delta = event.shiftKey && event.deltaX === 0 ? event.deltaY : event.deltaX;
    if (!nowrap || delta === 0) return;
    let max = 0;
    for (const text of event.currentTarget.querySelectorAll<HTMLElement>(".sf-dt")) {
      const inner = text.firstElementChild as HTMLElement | null;
      if (inner) max = Math.max(max, inner.scrollWidth - text.clientWidth);
    }
    setDx((current) => Math.max(0, Math.min(max, current + delta)));
  };

  const rows: ReactNode[] = [];
  const keys: string[] = [];
  const push = (key: string, row: ReactNode) => {
    keys.push(key);
    rows.push(row);
  };
  const lineKey = (line: DiffLine | undefined) =>
    line ? `${line.kind}${line.old ?? ""}:${line.new ?? ""}` : "nil";
  let prev: (typeof model.hunks)[number] | undefined;
  for (const hunk of model.hunks) {
    const hunkKey = `${hunk.oldStart}/${hunk.newStart}`;
    if (prev) {
      const gap = gapBetween(prev, hunk);
      push(
        `s${hunkKey}`,
        <div key={`s${hunkKey}`} className="sf-dsep">
          {gap === undefined ? "⋯" : `⋯ ${gap} unchanged line${gap === 1 ? "" : "s"}`}
          {hunk.fn ? <span className="fn">{hunk.fn}</span> : null}
        </div>,
      );
    }
    if (split) {
      for (const row of splitRows(hunk.lines)) {
        const key = `${hunkKey}:${lineKey(row.left)}|${lineKey(row.right)}`;
        push(
          key,
          <div key={key} className="sf-dr">
            <Row
              line={row.left}
              number={row.left?.old}
              half
              sides={sides}
              tab={tab}
              nowrap={nowrap}
            />
            <Row
              line={row.right}
              number={row.right?.new}
              half
              sides={sides}
              tab={tab}
              nowrap={nowrap}
            />
          </div>,
        );
      }
    } else {
      for (const line of hunk.lines) {
        const key = `${hunkKey}:${lineKey(line)}`;
        push(
          key,
          <Row
            key={key}
            line={line}
            number={line.kind === "del" ? line.old : line.new}
            half={false}
            sides={sides}
            tab={tab}
            nowrap={nowrap}
          />,
        );
      }
    }
    prev = hunk;
  }

  let body: ReactNode = rows;
  if (rows.length > GROUP_ROWS) {
    const groups: ReactNode[] = [];
    for (let at = 0; at < rows.length; at += GROUP_ROWS) {
      const count = Math.min(GROUP_ROWS, rows.length - at);
      groups.push(
        <div
          key={`g:${keys[at]}`}
          className="sf-dgrp"
          style={{
            contentVisibility: "auto",
            containIntrinsicHeight: `auto calc(${count} * var(--sf-lh))`,
          }}
        >
          {rows.slice(at, at + GROUP_ROWS)}
        </div>,
      );
    }
    body = groups;
  }

  let digits = 1;
  for (const hunk of model.hunks) {
    for (const line of hunk.lines)
      digits = Math.max(digits, String(line.old ?? line.new ?? 0).length);
  }
  const style = {
    ...root.style,
    "--sf-gw": `${digits + 1}ch`,
    ...(nowrap ? { "--sf-dx": `${dx}px` } : {}),
  } as CSSProperties;
  const ref = (element: HTMLElement | null) => {
    rootRef.current = element;
    root.ref(element);
  };
  return (
    <div
      {...root}
      ref={ref}
      className={cx(root.className, split && "split", nowrap && "nowrap")}
      style={style}
    >
      <div className="sf-diff-body" onWheel={onWheel}>
        {model.hunks.length === 0 ? <div className="sf-diff-empty">No changes</div> : body}
      </div>
    </div>
  );
}
