/** The `chart` kind: https://docs.stencil.so/tern/elements/motion.html#chart */

import { type CSSProperties, type ReactNode, useEffect, useId, useRef, useState } from "react";
import { Pressable } from "../../components/ui";
import type { TspNodeRecord } from "../document";
import { useSurface } from "../view/context";
import { cx, type KindViewProps, num, str } from "../view/node";
import { plainText, Spans } from "../view/spans";
import {
  type Frontier,
  fraction,
  heatLevel,
  linearTicks,
  lineDomain,
  logTicks,
  paretoFront,
  slotKey,
  thinLabels,
  tokenColor,
  withUnit,
} from "./motionMath";

type Vars = CSSProperties & Record<`--${string}`, string | number>;
type Entry = Record<string, unknown>;

const CHART_KINDS = new Set(["heatmap", "bars", "spark", "line", "area", "donut", "scatter"]);
const CHART_SIZES = new Set(["sm", "md", "lg"]);
const PLOT_H: Readonly<Record<string, number>> = { sm: 60, md: 112, lg: 176 };
const RING_D: Readonly<Record<string, number>> = { sm: 76, md: 112, lg: 152 };
const FRONTIERS: ReadonlySet<unknown> = new Set(["up-left", "up-right", "down-left", "down-right"]);

function isFrontier(value: unknown): value is Frontier {
  return FRONTIERS.has(value);
}

function isEntry(value: unknown): value is Entry {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

function list(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

/** Colour of the `i`th series, segment or group: its token, else `--chart-c` then `--chart-2…10`. */
function seriesColor(i: number, token?: unknown): string {
  const own = tokenColor(token);
  if (own) return own;
  const slot = i % 10;
  return slot === 0 ? "var(--chart-c)" : `var(--chart-${slot + 1})`;
}

/** The first draw's element count: elements past it (added later) skip the arrival. */
function useArrivalCount(count: number, shape: string): number {
  const first = useRef<{ shape: string; count: number } | null>(null);
  if (!first.current || first.current.shape !== shape) {
    first.current = { shape, count };
  }
  return first.current.count;
}

// ─── heatmap ────────────────────────────────────────────────────────────────

function Heatmap({ p }: { p: TspNodeRecord["p"] }): ReactNode {
  const cells = list(p.cells).map(list);
  const tips = list(p.tips).map(list);
  const rowLabels = list(p.rows).map((label) => str(label) ?? "");
  const cols = list(p.cols).flatMap((col) => {
    if (!isEntry(col)) return [];
    const at = num(col.at);
    const label = str(col.label);
    return at !== undefined && Number.isInteger(at) && at >= 0 && label ? [{ at, label }] : [];
  });
  const width = cells.reduce((max, row) => Math.max(max, row.length), 0);
  return (
    <div className={cx("hm", rowLabels.some(Boolean) && "has-rows")}>
      {cols.length > 0 && (
        <div className="mls">
          {cols.map((col) => (
            <span key={`${col.at}:${col.label}`} className="ml" style={{ "--at": col.at } as Vars}>
              {col.label}
            </span>
          ))}
        </div>
      )}
      <div className="grid">
        {rowLabels.length > 0 && (
          <div className="rls">
            {cells.map((_, r) => (
              // Rows are positional: row r is the r-th weekday.
              <span key={slotKey("r", r)} className="rl">
                {rowLabels[r] ?? ""}
              </span>
            ))}
          </div>
        )}
        {Array.from({ length: width }, (_, x) => (
          <div key={slotKey("w", x)} className="wk" style={{ "--x": x } as Vars}>
            {cells.map((row, r) => (
              <span
                key={slotKey("c", r)}
                className="c"
                data-l={heatLevel(row[x])}
                title={str(tips[r]?.[x])}
              />
            ))}
          </div>
        ))}
      </div>
    </div>
  );
}

// ─── bars / spark ───────────────────────────────────────────────────────────

interface ChartMark {
  value: number;
  tone?: string;
  title?: string;
}

function chartMarks(raw: unknown): ChartMark[] {
  return list(raw).flatMap((mark) => {
    if (!isEntry(mark)) return [];
    const value = num(mark.value);
    return value === undefined ? [] : [{ value, tone: str(mark.tone), title: str(mark.title) }];
  });
}

function Bars({ p, kind }: { p: TspNodeRecord["p"]; kind: string }): ReactNode {
  const series = list(p.series).map((entry) => (isEntry(entry) ? entry : {}));
  const marks = chartMarks(p.marks);
  const values = series.map((entry) => num(entry.value));
  const min = num(p.min) ?? 0;
  const max =
    num(p.max) ??
    Math.max(
      0,
      ...values.filter((v): v is number => v !== undefined),
      ...marks.map((m) => m.value),
    );
  const arrived = useArrivalCount(series.length, kind);
  return (
    <div className="bars">
      {series.map((entry, x) => {
        const v = values[x];
        const f = v === undefined || v <= 0 ? 0 : fraction(v, min, max);
        return (
          <span
            // Bars are positional: a kept bar eases to its new height.
            key={slotKey("b", x)}
            className={cx("b", x < arrived && "in")}
            data-tone={str(entry.tone)}
            title={str(entry.title) ?? str(entry.label)}
            style={{ "--v": f, "--x": x } as Vars}
          />
        );
      })}
      {marks.map((mark, i) => (
        <span
          key={slotKey("m", i)}
          className="mk"
          data-tone={mark.tone}
          title={mark.title}
          style={{ "--v": fraction(mark.value, min, max) } as Vars}
        />
      ))}
    </div>
  );
}

// ─── line / area ────────────────────────────────────────────────────────────

interface LineSeries {
  label?: string;
  color: string;
  values: Array<number | undefined>;
  titles: Array<string | undefined>;
}

function pointValue(point: unknown): { value?: number; title?: string; label?: string } {
  if (isEntry(point)) {
    return { value: num(point.value), title: str(point.title), label: str(point.label) };
  }
  return { value: num(point) };
}

function lineSeries(p: TspNodeRecord["p"]): {
  series: LineSeries[];
  labels: string[];
  multi: boolean;
} {
  const raw = list(p.series);
  const multi = raw.some((entry) => isEntry(entry) && Array.isArray(entry.values));
  if (multi) {
    const series = raw.filter(isEntry).flatMap((entry, i) => {
      if (!Array.isArray(entry.values)) return [];
      const points = entry.values.map(pointValue);
      return [
        {
          label: str(entry.label),
          color: seriesColor(i, entry.token),
          values: points.map((pt) => pt.value),
          titles: points.map((pt) => pt.title),
        },
      ];
    });
    return { series, labels: list(p.labels).map((l) => str(l) ?? ""), multi };
  }
  const points = raw.map(pointValue);
  const labels = Array.isArray(p.labels)
    ? p.labels.map((l) => str(l) ?? "")
    : points.map((pt) => pt.label ?? "");
  return {
    series: [
      {
        color: seriesColor(0),
        values: points.map((pt) => pt.value),
        titles: points.map((pt) => pt.title),
      },
    ],
    labels,
    multi,
  };
}

const VW = 1000;
const VH = 100;

/** SVG path through the points, broken at gaps; `area` closes each run down to the baseline. */
function linePath(ys: Array<number | undefined>, count: number, area: boolean): string {
  const xAt = (i: number) => (count > 1 ? (i / (count - 1)) * VW : VW / 2);
  const runs: Array<Array<[number, number]>> = [];
  let run: Array<[number, number]> = [];
  ys.forEach((y, i) => {
    if (y === undefined) {
      if (run.length) runs.push(run);
      run = [];
    } else {
      run.push([xAt(i), (1 - y) * VH]);
    }
  });
  if (run.length) runs.push(run);
  return runs
    .map((pts) => {
      const line = pts
        .map(([x, y], i) => `${i ? "L" : "M"}${x.toFixed(2)} ${y.toFixed(2)}`)
        .join("");
      if (!area) return line;
      const first = pts[0];
      const last = pts[pts.length - 1];
      return first && last
        ? `${line}L${last[0].toFixed(2)} ${VH}L${first[0].toFixed(2)} ${VH}Z`
        : "";
    })
    .join("");
}

function LineChart({ p, kind }: { p: TspNodeRecord["p"]; kind: string }): ReactNode {
  const gradient = useId();
  const { series, labels, multi } = lineSeries(p);
  const marks = chartMarks(p.marks);
  const unit = str(p.unit);
  const count = Math.max(0, ...series.map((s) => s.values.length));
  const all = series.flatMap((s) => s.values.filter((v): v is number => v !== undefined));
  const [min, max] = lineDomain([...all, ...marks.map((m) => m.value)], num(p.min), num(p.max));
  const frac = (v: number | undefined) => (v === undefined ? undefined : fraction(v, min, max));
  const xAt = (i: number) => (count > 1 ? i / (count - 1) : 0.5);
  const shape = `${kind}:${series.length}`;
  const one = series.length === 1 ? series[0] : undefined;
  let lastIndex = -1;
  if (one) {
    for (let i = one.values.length - 1; i >= 0; i--) {
      if (one.values[i] !== undefined) {
        lastIndex = i;
        break;
      }
    }
  }
  const lastValue = one?.values[lastIndex];
  const lastText =
    !multi && p.last !== false && lastValue !== undefined
      ? p.last === undefined || p.last === true
        ? withUnit(lastValue, unit)
        : p.last
      : undefined;
  const labelled = labels.flatMap((label, i) => (label && i < count ? [i] : []));
  const shownLabels = thinLabels(labelled.length).map((k) => labelled[k] ?? 0);
  return (
    <>
      {multi && (
        <div className="lg">
          {series.map((s, i) => (
            <span key={slotKey("l", i)} className="lgi" style={{ "--sc": s.color } as Vars}>
              <i className="dot" />
              <span className="t">{s.label}</span>
            </span>
          ))}
        </div>
      )}
      <div className="ln">
        <div className="pc">
          <div className="plot">
            <div className="gl" aria-hidden="true">
              {[0, 0.25, 0.5, 0.75, 1].map((g) => (
                <i key={g} className={cx("g", g === 0 && "base")} style={{ "--g": g } as Vars} />
              ))}
            </div>
            <svg
              key={shape}
              className="sv"
              aria-hidden="true"
              viewBox={`0 0 ${VW} ${VH}`}
              preserveAspectRatio="none"
            >
              <defs className="df">
                {series.map((s, i) => (
                  <linearGradient
                    key={slotKey("g", i)}
                    className="ag"
                    id={`${gradient}${i}`}
                    x1="0"
                    y1="0"
                    x2="0"
                    y2="1"
                    style={{ "--sc": s.color } as Vars}
                  >
                    <stop className="s0" offset="0" />
                    <stop className="s1" offset="1" />
                  </linearGradient>
                ))}
              </defs>
              {series.map((s, i) => {
                const ys = s.values.map(frac);
                const filled = kind === "area" || !multi;
                return (
                  <g
                    key={slotKey("s", i)}
                    className="se"
                    style={{ "--sc": s.color, "--i": i } as Vars}
                  >
                    {filled && (
                      <path
                        className="fa"
                        d={linePath(ys, count, true)}
                        fill={`url(#${gradient}${i})`}
                      />
                    )}
                    <path className="st" d={linePath(ys, count, false)} pathLength={1} />
                  </g>
                );
              })}
            </svg>
            {series.map((s, i) => {
              let at = -1;
              for (let k = s.values.length - 1; k >= 0; k--) {
                if (s.values[k] !== undefined) {
                  at = k;
                  break;
                }
              }
              return at < 0 ? null : (
                <span
                  key={`${shape}:${slotKey("e", i)}`}
                  className="end"
                  style={
                    {
                      "--sc": s.color,
                      "--x": xAt(at),
                      "--v": frac(s.values[at]) ?? 0,
                      "--i": i,
                    } as Vars
                  }
                />
              );
            })}
            <div className="ov">
              {Array.from({ length: count }, (_, i) => {
                const label = labels[i];
                const title =
                  one?.titles[i] ??
                  [
                    label,
                    ...series.map((s) => {
                      const v = s.values[i];
                      const text = v === undefined ? "–" : withUnit(v, unit);
                      return multi && s.label ? `${s.label} ${text}` : text;
                    }),
                  ]
                    .filter(Boolean)
                    .join(" · ");
                const half = count > 1 ? 0.5 / (count - 1) : 0.5;
                return (
                  <span
                    key={slotKey("c", i)}
                    className="col"
                    title={title}
                    style={
                      {
                        "--x0": Math.max(0, xAt(i) - half),
                        "--x1": Math.min(1, xAt(i) + half),
                        "--px": xAt(i),
                      } as Vars
                    }
                  >
                    <i className="vl" />
                    {series.map((s, k) =>
                      s.values[i] === undefined ? null : (
                        <i
                          key={slotKey("p", k)}
                          className="pd"
                          style={{ "--sc": s.color, "--v": frac(s.values[i]) ?? 0 } as Vars}
                        />
                      ),
                    )}
                  </span>
                );
              })}
              {marks.map((mark, i) => (
                <span
                  key={slotKey("m", i)}
                  className="mk"
                  data-tone={mark.tone}
                  title={mark.title}
                  style={{ "--v": fraction(mark.value, min, max) } as Vars}
                />
              ))}
            </div>
          </div>
          {shownLabels.length > 0 && (
            <div className="xl" aria-hidden="true">
              {shownLabels.map((i, k) => (
                <span
                  key={slotKey("x", i)}
                  className={cx(
                    "x",
                    k === 0 && xAt(i) < 0.15 && "s",
                    k === shownLabels.length - 1 && xAt(i) > 0.85 && "e",
                  )}
                  style={{ "--x": xAt(i) } as Vars}
                >
                  {labels[i]}
                </span>
              ))}
            </div>
          )}
        </div>
        {lastText !== undefined && (
          <div className="sd">
            <span key={shape} className="lv" style={{ "--v": frac(lastValue) ?? 0 } as Vars}>
              <Spans text={lastText} />
            </span>
          </div>
        )}
      </div>
    </>
  );
}

// ─── donut ──────────────────────────────────────────────────────────────────

/** Gap between segments and the round cap's reach, in hundredths of the ring. */
const DONUT_GAP = 1.6;
const DONUT_CAP = 3.8;

function Donut({ p }: { p: TspNodeRecord["p"] }): ReactNode {
  const unit = str(p.unit);
  const segments = list(p.series).map((entry, i) => {
    const pt = pointValue(entry);
    const token = isEntry(entry) ? entry.token : undefined;
    return { ...pt, value: pt.value ?? 0, color: seriesColor(i, token) };
  });
  const total = segments.reduce((sum, s) => sum + Math.max(0, s.value), 0);
  const drawn = segments.filter((s) => s.value > 0);
  const single = drawn.length === 1;
  const round = !single && drawn.every((s) => (s.value / total) * 100 > DONUT_GAP + DONUT_CAP + 1);
  let start = 0;
  return (
    <div className="dn">
      <div className="fig">
        <div className="ring">
          <svg
            key={segments.length}
            className={cx("dv", round && "rd")}
            viewBox="0 0 100 100"
            aria-hidden="true"
          >
            <circle className="tr" cx="50" cy="50" r="40" />
            {segments.map((s, i) => {
              const share = total > 0 ? (Math.max(0, s.value) / total) * 100 : 0;
              const from = start;
              start += share;
              if (share <= 0) return null;
              const trim = single ? 0 : DONUT_GAP + (round ? DONUT_CAP : 0);
              const length = Math.max(share / 2, share - trim);
              const title =
                s.title ?? `${s.label ?? ""} · ${withUnit(s.value, unit)} · ${Math.round(share)}%`;
              return (
                <circle
                  key={slotKey("s", i)}
                  className="sg"
                  cx="50"
                  cy="50"
                  r="40"
                  pathLength={100}
                  transform="rotate(-90 50 50)"
                  style={
                    {
                      "--sc": s.color,
                      "--i": i,
                      strokeDasharray: `${length} ${100 - length}`,
                      strokeDashoffset: -(from + trim / 2),
                    } as Vars
                  }
                >
                  <title>{title}</title>
                </circle>
              );
            })}
          </svg>
          <div className="ctr">
            <span className="tot">
              {p.total !== undefined ? <Spans text={p.total} /> : withUnit(total, unit)}
            </span>
          </div>
        </div>
        {p.caption !== undefined && (
          <span className="cap">
            <Spans text={p.caption} />
          </span>
        )}
      </div>
      <div className="leg">
        {segments.map((s, i) => {
          const share = total > 0 ? (Math.max(0, s.value) / total) * 100 : 0;
          return (
            <div
              key={slotKey("r", i)}
              className="lr"
              title={
                s.title ?? `${s.label ?? ""} · ${withUnit(s.value, unit)} · ${Math.round(share)}%`
              }
              style={{ "--sc": s.color, "--i": i } as Vars}
            >
              <i className="dot" />
              <span className="t">{s.label}</span>
              <span className="v">{withUnit(s.value, unit)}</span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

// ─── scatter ────────────────────────────────────────────────────────────────

interface ScatterPoint {
  id?: string;
  x: number;
  y: number;
  size?: number;
  label?: string;
  group?: string;
  tag?: string;
  tone?: string;
  title?: string;
}

/** A padded axis over `[lo, hi]` (log₁₀ when `log`): position of a value 0–1, and its ticks. */
function scatterAxis(
  values: number[],
  log: boolean,
  padLo: number,
  padHi: number,
  tickCount: number,
): { at: (v: number) => number; ticks: number[] } {
  const t = (v: number) => (log ? Math.log10(v) : v);
  const lo0 = values.length ? Math.min(...values.map(t)) : 0;
  const hi0 = values.length ? Math.max(...values.map(t)) : 1;
  const span = hi0 - lo0 || (log ? 1 : Math.abs(hi0) || 1);
  const lo = hi0 === lo0 ? lo0 - span / 2 : lo0 - span * padLo;
  const hi = hi0 === lo0 ? hi0 + span / 2 : hi0 + span * padHi;
  const ticks = log ? logTicks(10 ** lo, 10 ** hi) : linearTicks(lo, hi, tickCount);
  return { at: (v: number) => (t(v) - lo) / (hi - lo), ticks };
}

const LABEL_FONT_W = 6.4;
const LABEL_LINE_H = 13;

interface PlacedLabel {
  index: number;
  lx: number;
  ly: number;
  left: boolean;
}

/** Places labels right of their dot, else left, skipping covered spots, in priority order. */
function placeLabels(
  candidates: number[],
  dots: Array<{ px: number; py: number; r: number; point: ScatterPoint }>,
  important: Set<number>,
  width: number,
  height: number,
  priority: Set<number>,
): PlacedLabel[] {
  const boxes: Array<[number, number, number, number]> = [];
  const placed: PlacedLabel[] = [];
  const hits = (x: number, y: number, w: number, h: number) =>
    boxes.some(([bx, by, bw, bh]) => x < bx + bw && x + w > bx && y < by + bh && y + h > by);
  const coversDot = (x: number, y: number, w: number, h: number, self: number) =>
    [...important].some((k) => {
      const d = dots[k];
      return (
        k !== self &&
        !!d &&
        d.px + d.r > x &&
        d.px - d.r < x + w &&
        d.py + d.r > y &&
        d.py - d.r < y + h
      );
    });
  for (const index of candidates) {
    const dot = dots[index];
    if (!dot) continue;
    const { label, tag } = dot.point;
    const w = Math.max(label?.length ?? 0, tag?.length ?? 0) * LABEL_FONT_W + 4;
    const h = (label ? LABEL_LINE_H : 0) + (tag ? LABEL_LINE_H : 0);
    const y = dot.py - h + (label ? LABEL_LINE_H / 2 : 0);
    const free = (x: number) =>
      x >= 0 &&
      x + w <= width &&
      y >= -LABEL_LINE_H &&
      y <= height &&
      !hits(x, y, w, h) &&
      (priority.has(index) || !coversDot(x, y, w, h, index));
    const right = dot.px + dot.r + 4;
    const left = dot.px - dot.r - 4 - w;
    const x = free(right) ? right : free(left) ? left : undefined;
    if (x === undefined) continue;
    boxes.push([x, y, w, h]);
    placed.push({ index, lx: x, ly: y, left: x === left && x !== right });
  }
  return placed;
}

function Scatter({ node, size }: { node: TspNodeRecord; size: string }): ReactNode {
  const ctx = useSurface();
  const p = node.p;
  const plotRef = useRef<HTMLDivElement | null>(null);
  const [width, setWidth] = useState(0);
  useEffect(() => {
    const el = plotRef.current;
    if (!el) return undefined;
    const observer = new ResizeObserver(() => setWidth(el.clientWidth));
    observer.observe(el);
    setWidth(el.clientWidth);
    return () => observer.disconnect();
  }, []);
  const xLog = p.xLog === true;
  const points: ScatterPoint[] = list(p.points).flatMap((raw) => {
    if (!isEntry(raw)) return [];
    const x = num(raw.x);
    const y = num(raw.y);
    if (x === undefined || y === undefined || (xLog && x <= 0)) return [];
    const sz = num(raw.size);
    return [
      {
        x,
        y,
        id: str(raw.id),
        size: sz !== undefined && sz >= 0 ? sz : undefined,
        label: str(raw.label),
        group: str(raw.group),
        tag: str(raw.tag),
        tone: str(raw.tone),
        title: str(raw.title),
      },
    ];
  });
  const xUnit = str(p.xUnit);
  const yUnit = str(p.yUnit);
  const xLabel = str(p.xLabel);
  const yLabel = str(p.yLabel);
  const selected = str(p.selected);
  const frontier = isFrontier(p.frontier) ? p.frontier : undefined;
  const xa = scatterAxis(
    points.map((pt) => pt.x),
    xLog,
    0.06,
    0.06,
    5,
  );
  const ya = scatterAxis(
    points.map((pt) => pt.y),
    false,
    0.1,
    0.22,
    4,
  );
  const xTicks = xa.ticks.filter((v) => xa.at(v) >= -1e-6 && xa.at(v) <= 1 + 1e-6).slice(0, 6);
  const yTicks = ya.ticks.filter((v) => ya.at(v) >= -1e-6 && ya.at(v) <= 1 + 1e-6).slice(0, 5);
  const groups: string[] = [];
  for (const pt of points) {
    if (pt.group !== undefined && !groups.includes(pt.group)) groups.push(pt.group);
  }
  const maxSize = Math.max(0, ...points.map((pt) => pt.size ?? 0));
  const front = new Set(frontier ? paretoFront(points, frontier) : []);
  const height = PLOT_H[size] ?? 112;
  const dots = points.map((point) => {
    const r = Math.sqrt(9 + (64 - 9) * (maxSize > 0 ? (point.size ?? 0) / maxSize : 0));
    return {
      point,
      r,
      fx: xa.at(point.x),
      fy: ya.at(point.y),
      px: xa.at(point.x) * width,
      py: (1 - ya.at(point.y)) * height,
    };
  });
  const selIndex = points.findIndex((pt) => selected !== undefined && pt.id === selected);
  const tagged = points.flatMap((pt, i) => (pt.tag && i !== selIndex ? [i] : []));
  const rest = [...front]
    .filter((i) => i !== selIndex && !tagged.includes(i))
    .sort((a, b) => (dots[a]?.py ?? 0) - (dots[b]?.py ?? 0));
  const priority = new Set([...(selIndex >= 0 ? [selIndex] : []), ...tagged]);
  const important = new Set([...front, ...priority]);
  const candidates = [...priority, ...rest].filter((i) => points[i]?.label || points[i]?.tag);
  const labels = width > 0 ? placeLabels(candidates, dots, important, width, height, priority) : [];
  const frontPath = [...front]
    .map(
      (i, k) =>
        `${k ? "L" : "M"}${((dots[i]?.fx ?? 0) * VW).toFixed(1)} ${((1 - (dots[i]?.fy ?? 0)) * VW).toFixed(1)}`,
    )
    .join("");
  const arrived = useArrivalCount(points.length, "scatter");
  const fmt = (v: number, unit?: string) => withUnit(v, unit);
  const groupColor = (group?: string) =>
    seriesColor(group === undefined ? 0 : groups.indexOf(group));
  return (
    <>
      <div className="sc" style={{ "--plot-h": `${height}px` } as Vars}>
        <div className="ya" aria-hidden="true">
          {yLabel && <span className="yn">{yLabel}</span>}
          {yTicks.map((v) => (
            <span
              key={`y${v}`}
              className={cx("y", yLabel && ya.at(v) > 0.86 && "sf-hidden")}
              style={{ "--v": ya.at(v) } as Vars}
            >
              {fmt(v, yUnit)}
            </span>
          ))}
        </div>
        <div className="pc">
          <div className="plot" ref={plotRef}>
            <div className="gl" aria-hidden="true">
              {yTicks.map((v) => (
                <i key={`gy${v}`} className="gy" style={{ "--v": ya.at(v) } as Vars} />
              ))}
              {xTicks.map((v) => (
                <i key={`gx${v}`} className="gx" style={{ "--x": xa.at(v) } as Vars} />
              ))}
            </div>
            {front.size > 1 && (
              <svg
                className="sv"
                aria-hidden="true"
                viewBox={`0 0 ${VW} ${VW}`}
                preserveAspectRatio="none"
              >
                <path className="fl" d={frontPath} pathLength={1} />
              </svg>
            )}
            <div className="ov">
              {dots.map((dot, i) => {
                const pt = dot.point;
                const title =
                  pt.title ??
                  [pt.label, fmt(pt.x, xUnit), fmt(pt.y, yUnit)].filter(Boolean).join(" · ");
                const pick = pt.id;
                const dotProps = {
                  className: cx(
                    "pt",
                    i < arrived && "in",
                    frontier && (front.has(i) ? "fr" : "dim"),
                    i === selIndex && "sel",
                  ),
                  title,
                  style: {
                    "--x": dot.fx,
                    "--v": dot.fy,
                    "--r": dot.r.toFixed(2),
                    "--i": i,
                    "--sc": groupColor(pt.group),
                  } as Vars,
                };
                // Dots are kept by index, as the spec moves them in place. A dot with an id is a
                // pointer target only: the program owns the keys, so it never takes focus.
                return pick ? (
                  <Pressable
                    key={slotKey("p", i)}
                    tabIndex={-1}
                    data-item={pick}
                    aria-label={title}
                    onClick={(event) => {
                      event.stopPropagation();
                      ctx.emit({ ev: "select", id: node.id, item: pick });
                    }}
                    {...dotProps}
                  />
                ) : (
                  <span key={slotKey("p", i)} {...dotProps} />
                );
              })}
            </div>
            <div className="lb" aria-hidden="true">
              {labels.map((placed) => {
                const pt = points[placed.index];
                if (!pt) return null;
                return (
                  <span
                    key={`l${placed.index}`}
                    className={cx("pl", placed.left && "lf", placed.index === selIndex && "sel")}
                    style={{ "--lx": placed.lx.toFixed(1), "--ly": placed.ly.toFixed(1) } as Vars}
                  >
                    {pt.tag && (
                      <span className="tg" data-tone={pt.tone}>
                        {pt.tag}
                      </span>
                    )}
                    {pt.label && <span className="lt">{pt.label}</span>}
                  </span>
                );
              })}
            </div>
          </div>
          <div className="xl" aria-hidden="true">
            {xTicks.map((v) => (
              <span
                key={`x${v}`}
                className={cx("x", xLabel && xa.at(v) > 0.86 && "sf-hidden")}
                style={{ "--x": xa.at(v) } as Vars}
              >
                {fmt(v, xUnit)}
              </span>
            ))}
            {xLabel && <span className="xn">{xLabel}</span>}
          </div>
        </div>
      </div>
      {groups.length > 0 && (
        <div className="lg">
          {groups.map((group, i) => (
            <span key={group} className="lgi" style={{ "--sc": seriesColor(i) } as Vars}>
              <i className="dot" />
              <span className="t">{group}</span>
            </span>
          ))}
        </div>
      )}
    </>
  );
}

// ─── chart ──────────────────────────────────────────────────────────────────

/** Bumps on every prop change, so a heatmap rebuilds (and replays its arrival) when anything changes. */
function useRevision(p: object): number {
  const seen = useRef<{ p: object; n: number }>({ p, n: 0 });
  if (seen.current.p !== p) {
    seen.current = { p, n: seen.current.n + 1 };
  }
  return seen.current.n;
}

export function ChartView({ node, root }: KindViewProps): ReactNode {
  const p = node.p;
  const kind = typeof p.kind === "string" && CHART_KINDS.has(p.kind) ? p.kind : "heatmap";
  const size = typeof p.size === "string" && CHART_SIZES.has(p.size) ? p.size : "md";
  const revision = useRevision(p);
  const summary = plainText(p.summary);
  const style: Vars = {
    ...root.style,
    "--chart-c": tokenColor(p.token) ?? "var(--accent)",
    "--ph": `${PLOT_H[size] ?? 112}px`,
    "--ring": `${RING_D[size] ?? 112}px`,
  };
  let body: ReactNode;
  if (kind === "bars" || kind === "spark") {
    body = <Bars p={p} kind={kind} />;
  } else if (kind === "line" || kind === "area") {
    body = <LineChart p={p} kind={kind} />;
  } else if (kind === "donut") {
    body = <Donut p={p} />;
  } else if (kind === "scatter") {
    body = <Scatter node={node} size={size} />;
  } else {
    body = <Heatmap key={revision} p={p} />;
  }
  return (
    <figure
      {...root}
      data-kind={kind}
      data-size={size}
      aria-label={root["aria-label"] ?? (summary || undefined)}
      style={style}
    >
      {body}
      {summary && (
        <div className="sum">
          <Spans text={p.summary} />
        </div>
      )}
    </figure>
  );
}
