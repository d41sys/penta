/**
 * The `table` kind (https://docs.stencil.so/tern/elements/data.html#table): measured columns that
 * hide by priority, truncation, selectable / multi-picked rows, program-owned sorting, a selection
 * bar, and text, badge, button, spark and meter cells.
 */

import {
  type CSSProperties,
  type MouseEvent,
  type ReactNode,
  useCallback,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
} from "react";
import { Pressable, Table } from "../../components/ui";
import { TSP_TONES } from "../protocol";
import type { SurfaceContextValue } from "../view/context";
import { useSurface } from "../view/context";
import { cx, emitAction, eventMods, type KindViewProps, num, str } from "../view/node";
import { openMenu } from "../view/popups";
import { plainText, Spans } from "../view/spans";
import { IconGlyph, KeyCaps } from "./icons";
import { positionalKeys } from "./keys";
import { useOwnedProp } from "./owned";
import { layoutColumns, truncateMiddle, truncateStart } from "./tableLayout";

type Align = "start" | "center" | "end";
type Truncate = "end" | "start" | "middle";

interface Col {
  id: string;
  head: unknown;
  align: Align;
  truncate: Truncate;
  priority: number;
  grow: number;
  mono: boolean;
  sortable: boolean;
}

interface Row {
  id: string;
  cells: Record<string, unknown>;
  disabled: string | boolean;
  menu: string[];
  title?: string;
}

interface Sort {
  col: string;
  dir: "asc" | "desc";
}

interface BarAction {
  act: string;
  text?: string;
  icon?: string;
  keys?: unknown;
  variant?: string;
  disabled: boolean;
  title?: string;
}

type Obj = Record<string, unknown>;

function obj(value: unknown): Obj | undefined {
  return value && typeof value === "object" && !Array.isArray(value) ? (value as Obj) : undefined;
}

function tone(value: unknown): string | undefined {
  return typeof value === "string" && TSP_TONES.has(value) ? value : undefined;
}

function parseCols(value: unknown): Col[] {
  if (!Array.isArray(value)) return [];
  const cols: Col[] = [];
  for (const raw of value) {
    const col = obj(raw);
    const id = str(col?.id);
    if (!col || !id) continue;
    cols.push({
      id,
      head: col.head,
      align: col.align === "center" || col.align === "end" ? col.align : "start",
      truncate: col.truncate === "start" || col.truncate === "middle" ? col.truncate : "end",
      priority: num(col.priority) ?? 0,
      grow: num(col.grow) ?? 0,
      mono: col.mono === true,
      sortable: col.sortable === true,
    });
  }
  return cols;
}

function parseRows(value: unknown): Row[] {
  if (!Array.isArray(value)) return [];
  const seen = new Set<string>();
  const rows: Row[] = [];
  for (const raw of value) {
    const row = obj(raw);
    const id = str(row?.id);
    if (!row || !id || seen.has(id)) continue;
    seen.add(id);
    rows.push({
      id,
      cells: obj(row.cells) ?? {},
      disabled: typeof row.disabled === "string" ? row.disabled : row.disabled === true,
      menu: Array.isArray(row.menu)
        ? row.menu.filter((entry): entry is string => typeof entry === "string")
        : [],
      title: str(row.title),
    });
  }
  return rows;
}

function parseSort(value: unknown): Sort | null {
  const sort = obj(value);
  const col = str(sort?.col);
  return col ? { col, dir: sort?.dir === "desc" ? "desc" : "asc" } : null;
}

function parseBar(value: unknown): BarAction[] {
  if (!Array.isArray(value)) return [];
  return value.flatMap((raw) => {
    const action = obj(raw);
    if (!action) return [];
    return [
      {
        act: str(action.act) ?? "click",
        text: str(action.text),
        icon: str(action.icon),
        keys: action.keys,
        variant: str(action.variant),
        disabled: Boolean(action.disabled) || Boolean(action.busy),
        title: str(action.title),
      },
    ];
  });
}

/** What a cell holds, read once for drawing, sizing and copying. */
type Cell =
  | { kind: "spans"; text: unknown }
  | { kind: "text"; text: unknown; dot?: string; icon?: string; tone?: string; title?: string }
  | { kind: "badge"; text: string; tone?: string; title?: string }
  | { kind: "button"; button: Obj }
  | { kind: "spark"; spark: Obj }
  | { kind: "meter"; meter: Obj };

function readCell(value: unknown): Cell {
  if (typeof value === "number" || typeof value === "boolean") {
    return { kind: "spans", text: String(value) };
  }
  const cell = obj(value);
  if (!cell) {
    return { kind: "spans", text: value ?? "" };
  }
  const badge = obj(cell.badge);
  if (badge) {
    return {
      kind: "badge",
      text: plainText(badge.text),
      tone: tone(badge.tone),
      title: str(badge.title),
    };
  }
  const button = obj(cell.button);
  if (button) return { kind: "button", button };
  const spark = obj(cell.spark);
  if (spark) return { kind: "spark", spark };
  const meter = obj(cell.meter);
  if (meter) return { kind: "meter", meter };
  if ("text" in cell) {
    return {
      kind: "text",
      text: cell.text,
      dot: tone(cell.dot),
      icon: str(cell.icon),
      tone: tone(cell.tone),
      title: str(cell.title),
    };
  }
  const inner = Object.values(cell)
    .map(obj)
    .find((entry) => entry && "text" in entry);
  return { kind: "spans", text: inner?.text ?? "" };
}

function cellCopy(cell: Cell): string {
  switch (cell.kind) {
    case "spans":
    case "text":
      return plainText(cell.text);
    case "badge":
      return cell.text;
    case "button":
      return plainText(cell.button.text);
    case "spark":
      return "";
    case "meter": {
      const value = num(cell.meter.value);
      return value === undefined ? "" : `${Math.round(value * 100)}%`;
    }
  }
}

/** Fonts the cells and headers draw in, read from the probe, and a canvas to measure with. */
interface Measurer {
  cell: (text: string) => number;
  head: (text: string) => number;
  /** Width of one cell of the cell font ("0"). */
  cw: number;
}

function makeMeasurer(probe: HTMLElement): Measurer | null {
  const context = document.createElement("canvas").getContext("2d");
  const cellEl = probe.querySelector<HTMLElement>(".sf-tbl-c");
  const headEl = probe.querySelector<HTMLElement>(".sf-tbl-h");
  if (!context || !cellEl || !headEl) return null;
  const font = (element: HTMLElement) => {
    const style = getComputedStyle(element);
    return `${style.fontStyle} ${style.fontWeight} ${style.fontSize} ${style.fontFamily}`;
  };
  const cellFont = font(cellEl);
  const headFont = font(headEl);
  const measure = (fontName: string) => (text: string) => {
    context.font = fontName;
    return context.measureText(text).width;
  };
  const cell = measure(cellFont);
  return { cell, head: measure(headFont), cw: cell("0") };
}

const PAD = 14;
const CHECK_TRACK = 30;

function naturalCell(cell: Cell, m: Measurer): number {
  switch (cell.kind) {
    case "spans":
      return m.cell(plainText(cell.text)) + PAD;
    case "text":
      return m.cell(plainText(cell.text)) + (cell.icon ? 22 : cell.dot ? 12 : 0) + PAD;
    case "badge":
      return m.head(cell.text) + 16 + PAD;
    case "button": {
      const keys = Array.isArray(cell.button.keys) ? cell.button.keys.length * 21 : 0;
      return m.cell(plainText(cell.button.text)) + 20 + (cell.button.icon ? 18 : 0) + keys + PAD;
    }
    case "spark":
    case "meter":
      return 8 * m.cw + PAD;
  }
}

interface Layout {
  widths: Array<number | null>;
  measurer: Measurer;
}

function Spark({ spark }: { spark: Obj }): ReactNode {
  const values = Array.isArray(spark.values)
    ? spark.values.filter(
        (value): value is number => typeof value === "number" && Number.isFinite(value),
      )
    : [];
  const min = num(spark.min) ?? Math.min(...values);
  const max = num(spark.max) ?? Math.max(...values);
  const span = max - min || 1;
  const points = values
    .map((value, index) => {
      const x = values.length > 1 ? (index / (values.length - 1)) * 100 : 50;
      const y = 19 - ((Math.min(max, Math.max(min, value)) - min) / span) * 18;
      return `${x.toFixed(2)},${y.toFixed(2)}`;
    })
    .join(" ");
  return (
    <svg
      className="sf-chart"
      data-tone={tone(spark.tone) ?? "accent"}
      viewBox="0 0 100 20"
      preserveAspectRatio="none"
    >
      <title>{str(spark.title) ?? values.join(", ")}</title>
      {values.length > 0 && <polyline points={points} />}
    </svg>
  );
}

function Meter({ meter }: { meter: Obj }): ReactNode {
  const parts = Array.isArray(meter.parts)
    ? meter.parts.map(obj).filter((part): part is Obj => Boolean(part))
    : [];
  let room = 1;
  const fills = parts.map((part) => {
    const value = Math.min(room, Math.max(0, num(part.value) ?? 0));
    room -= value;
    return { value, token: str(part.token), label: str(part.label), hatch: part.hatch === true };
  });
  const partSum = fills.reduce((sum, part) => sum + part.value, 0);
  const raw = num(meter.value) ?? (parts.length > 0 ? partSum : undefined);
  const value = raw === undefined ? undefined : Math.min(1, Math.max(0, raw));
  const thresholds = obj(meter.thresholds);
  const warn = num(thresholds?.warn);
  const bad = num(thresholds?.bad);
  const level =
    value === undefined
      ? undefined
      : bad !== undefined && value >= bad
        ? "bad"
        : warn !== undefined && value >= warn
          ? "warn"
          : undefined;
  const title =
    str(meter.title) ??
    (fills
      .filter((part) => part.label)
      .map((part) => `${part.label} ${Math.round(part.value * 100)}%`)
      .join(" · ") ||
      undefined);
  const partKeys = positionalKeys(fills.map((part) => part.token ?? ""));
  return (
    <div
      className={cx("sf-meter", value === undefined && "unknown")}
      data-style="bar"
      data-size="sm"
      data-level={level}
      data-tone={tone(meter.tone)}
      title={title}
    >
      <div className="sf-mt-track">
        {fills.length > 0 ? (
          fills.map((part, index) => (
            <div
              key={partKeys[index]}
              className={cx("sf-mt-part", part.hatch && "hatch")}
              style={{
                width: `${part.value * 100}%`,
                ...(part.token ? { background: `var(--omp-${part.token}, var(--accent))` } : {}),
              }}
              title={part.label}
            />
          ))
        ) : (
          <div className="sf-mt-fill" style={{ width: `${(value ?? 0) * 100}%` }} />
        )}
      </div>
    </div>
  );
}

function SmallButton({
  button,
  className,
  onClick,
  inert,
}: {
  button: {
    text?: unknown;
    icon?: unknown;
    keys?: unknown;
    variant?: unknown;
    disabled?: unknown;
    title?: unknown;
    act: string;
  };
  className?: string;
  onClick: (event: MouseEvent<HTMLButtonElement>) => void;
  inert: boolean;
}): ReactNode {
  const disabled = Boolean(button.disabled);
  return (
    <Pressable
      className={cx("sf-button", className)}
      data-variant={str(button.variant) ?? "default"}
      data-size="sm"
      data-act={button.act}
      disabled={disabled}
      title={typeof button.disabled === "string" ? button.disabled : str(button.title)}
      onClick={(event) => {
        event.stopPropagation();
        if (!disabled && !inert) onClick(event);
      }}
      onDoubleClick={(event) => event.stopPropagation()}
    >
      {typeof button.icon === "string" && <IconGlyph name={button.icon} />}
      {button.text !== undefined && <Spans text={button.text} />}
      {Array.isArray(button.keys) && button.keys.length > 0 && <KeyCaps keys={button.keys} />}
    </Pressable>
  );
}

function CellView({
  cell,
  col,
  width,
  layout,
  row,
  ctx,
  id,
  inert,
  sorted,
}: {
  cell: Cell;
  col: Col;
  width: number | null | undefined;
  layout: Layout | null;
  row: Row;
  ctx: SurfaceContextValue;
  id: string;
  inert: boolean;
  sorted: boolean;
}): ReactNode {
  const base = cx(
    "sf-tbl-c",
    col.align !== "start" && `ta-${col.align}`,
    col.mono && "mono",
    width === null && "off",
    sorted && "sorted",
  );
  const fitted = (text: unknown, lead: number): ReactNode => {
    if (
      typeof text !== "string" ||
      col.truncate === "end" ||
      !layout ||
      typeof width !== "number"
    ) {
      return <Spans text={text} />;
    }
    const room = width - PAD - lead;
    const fits = (candidate: string) => layout.measurer.cell(candidate) <= room;
    return col.truncate === "start" ? truncateStart(text, fits) : truncateMiddle(text, fits);
  };
  switch (cell.kind) {
    case "spans":
      return (
        <td
          className={base}
          title={typeof cell.text === "string" ? undefined : plainText(cell.text)}
        >
          <span className="sf-tbl-t">{fitted(cell.text, 0)}</span>
        </td>
      );
    case "text":
      return (
        <td className={cx(base, "c-text")} title={cell.title}>
          {cell.icon ? (
            <span className="sf-tbl-ic" data-tone={cell.tone}>
              <IconGlyph name={cell.icon} />
            </span>
          ) : (
            cell.dot && <span className="sf-tbl-dot" data-tone={cell.dot} />
          )}
          <span className="sf-tbl-t">{fitted(cell.text, cell.icon ? 22 : cell.dot ? 12 : 0)}</span>
        </td>
      );
    case "badge":
      return (
        <td className={cx(base, "c-badge")}>
          <span className="sf sf-badge" data-tone={cell.tone} title={cell.title}>
            {cell.text}
          </span>
        </td>
      );
    case "button": {
      const act = str(cell.button.act) ?? "click";
      return (
        <td className={cx(base, "c-btn")}>
          <SmallButton
            button={{ ...cell.button, act }}
            inert={inert}
            onClick={(event) => emitAction(ctx, id, act, { item: row.id, mods: eventMods(event) })}
          />
        </td>
      );
    }
    case "spark":
      return (
        <td className={cx(base, "c-spark")} title={str(cell.spark.title)}>
          <Spark spark={cell.spark} />
        </td>
      );
    case "meter":
      return (
        <td className={cx(base, "meter")}>
          <Meter meter={cell.meter} />
        </td>
      );
  }
}

function SortArrow(): ReactNode {
  return (
    <span className="sf-tbl-sort" aria-hidden="true">
      <IconGlyph name="arrow-down" />
    </span>
  );
}

/** The kit's box; the row's `aria-selected` and the header's title carry its meaning. */
function CheckBox({ state }: { state: "on" | "mixed" | "off" }): ReactNode {
  return (
    <span
      className={cx("cbx", state === "on" && "on", state === "mixed" && "mixed")}
      aria-hidden="true"
    >
      {state === "on" ? (
        <IconGlyph name="check" />
      ) : state === "mixed" ? (
        <IconGlyph name="minus" />
      ) : null}
    </span>
  );
}

export function TableView({ node, root }: KindViewProps): ReactNode {
  const ctx = useSurface();
  const p = node.p;
  const cols = parseCols(p.cols);
  const rows = parseRows(p.rows);
  const selectable = p.selectable === true;
  const selected = str(p.selected);
  const multi = p.multi === true;
  const variant = p.variant === "bar" ? "bar" : "check";
  const checks = multi && variant === "check";
  const bar = parseBar(p.bar);
  const [sort, setSort] = useOwnedProp<Sort | null>(node, "sort", parseSort(p.sort));
  const sentPicked = Array.isArray(p.picked)
    ? p.picked.filter((entry): entry is string => typeof entry === "string")
    : [];
  const [picked, setPicked] = useOwnedProp<string[]>(node, "picked", sentPicked);
  const [anchor, setAnchor] = useState<string | null>(null);
  const [layout, setLayout] = useState<Layout | null>(null);
  const element = useRef<HTMLElement | null>(null);
  const probe = useRef<HTMLDivElement | null>(null);
  const rootRef = root.ref;
  const ref = useCallback(
    (el: HTMLElement | null) => {
      element.current = el;
      rootRef(el);
    },
    [rootRef],
  );

  const inert = ctx.doc.meta.closed || ctx.session === null;
  const hasHead = cols.some((col) => plainText(col.head) !== "");
  const parsed = rows.map((row) => ({
    row,
    cells: cols.map((col) => readCell(row.cells[col.id])),
  }));

  // Sizing: measure every column's natural width, then hide and share by priority and grow.
  const latest = useRef({ cols, rows });
  latest.current = { cols, rows };
  const measureKey = JSON.stringify([p.cols, p.rows]);
  useLayoutEffect(() => {
    const el = element.current;
    const probeEl = probe.current;
    if (!el || !probeEl || !measureKey) return undefined;
    const run = () => {
      const measurer = makeMeasurer(probeEl);
      if (!measurer) return;
      const measures = latest.current.cols.map((col) => {
        const head = plainText(col.head);
        let natural = head ? measurer.head(head) + PAD + (col.sortable ? 22 : 0) : 0;
        for (const row of latest.current.rows) {
          natural = Math.max(natural, naturalCell(readCell(row.cells[col.id]), measurer));
        }
        return { natural: Math.ceil(natural), grow: col.grow, priority: col.priority };
      });
      const available = el.clientWidth + PAD - (checks ? CHECK_TRACK : 0);
      setLayout({ widths: layoutColumns(measures, available, 24 * measurer.cw + PAD), measurer });
    };
    run();
    const observer = new ResizeObserver(run);
    observer.observe(el);
    return () => observer.disconnect();
  }, [measureKey, checks]);

  // A changed `selected` scrolls its row into view while the table is on screen.
  const lastSelected = useRef(selected);
  useEffect(() => {
    if (lastSelected.current === selected) return;
    lastSelected.current = selected;
    const el = element.current;
    if (!el || !selected) return;
    const rect = el.getBoundingClientRect();
    if (rect.bottom <= 0 || rect.top >= window.innerHeight) return;
    el.querySelector(`.sf-tbl-row[data-key="${CSS.escape(selected)}"]`)?.scrollIntoView({
      block: "nearest",
    });
  }, [selected]);

  const enabledIds = rows.filter((row) => !row.disabled).map((row) => row.id);
  const pickedSet = new Set(picked);
  const known = new Set(rows.map((row) => row.id));
  const allPicked = enabledIds.length > 0 && enabledIds.every((rowId) => pickedSet.has(rowId));
  const headState: "on" | "mixed" | "off" = allPicked
    ? "on"
    : picked.length > 0 || picked.some((rowId) => !known.has(rowId))
      ? "mixed"
      : "off";

  const pick = (next: string[]) => {
    setPicked(next);
    ctx.emit({ ev: "change", id: node.id, value: next });
  };

  const rowOf = (target: EventTarget | null): Row | undefined => {
    const key =
      target instanceof Element
        ? target.closest<HTMLElement>(".sf-tbl-body > .sf-tbl-row")?.dataset.key
        : undefined;
    return key === undefined ? undefined : rows.find((row) => row.id === key);
  };

  const onRowClick = (row: Row, event: globalThis.MouseEvent) => {
    if (multi && event.detail < 2) {
      if (event.shiftKey && anchor) {
        const from = rows.findIndex((entry) => entry.id === anchor);
        const to = rows.findIndex((entry) => entry.id === row.id);
        const [lo, hi] = from < to ? [from, to] : [to, from];
        const range = rows
          .slice(Math.max(0, lo), hi + 1)
          .filter((entry) => !entry.disabled && !pickedSet.has(entry.id))
          .map((entry) => entry.id);
        pick([...picked, ...range]);
      } else {
        pick(
          pickedSet.has(row.id) ? picked.filter((rowId) => rowId !== row.id) : [...picked, row.id],
        );
      }
      setAnchor(row.id);
    }
    if (selectable && event.detail < 2) {
      ctx.emit({ ev: "select", id: node.id, item: row.id });
    }
  };

  const onRowMenu = (row: Row, event: globalThis.MouseEvent) => {
    const cells = cols.map((col) => readCell(row.cells[col.id]));
    const copy = "\u0000copy-row";
    openMenu(
      ctx.sf,
      [...row.menu.map((act) => ({ id: act, label: act })), "-", { id: copy, label: "Copy row" }],
      event.clientX,
      event.clientY,
      (entry) => {
        if (entry.id === copy) {
          void navigator.clipboard.writeText(cells.map(cellCopy).join("\t"));
        } else if (!inert) {
          emitAction(ctx, node.id, entry.id, { item: row.id });
        }
      },
    );
  };

  const onSort = (colId: string) => {
    const next: Sort = {
      col: colId,
      dir: sort?.col === colId && sort.dir === "asc" ? "desc" : "asc",
    };
    setSort(next);
    ctx.emit({ ev: "action", id: node.id, act: "sort", value: next });
  };

  // Rows and headers never take focus (keys go to the program): one delegated listener per gesture.
  const handlers = useRef({
    click: (_event: globalThis.MouseEvent) => {},
    dblclick: (_event: globalThis.MouseEvent) => {},
    contextmenu: (_event: globalThis.MouseEvent) => {},
  });
  handlers.current = {
    click: (event) => {
      const target = event.target instanceof Element ? event.target : null;
      if (!target || target.closest("button")) return;
      const head = target.closest<HTMLElement>(".sf-tbl-row.head > .sf-tbl-h");
      if (head) {
        event.stopPropagation();
        if (inert) return;
        if (head.classList.contains("c-check")) {
          pick(
            allPicked ? [] : [...picked, ...enabledIds.filter((rowId) => !pickedSet.has(rowId))],
          );
        } else if (head.classList.contains("sortable") && head.dataset.col) {
          onSort(head.dataset.col);
        }
        return;
      }
      const row = rowOf(target);
      if (!row || !(selectable || multi)) return;
      event.stopPropagation();
      if (!inert && !row.disabled) onRowClick(row, event);
    },
    dblclick: (event) => {
      const row = rowOf(event.target);
      if (!row || !(selectable || multi) || (event.target as Element).closest("button")) return;
      event.stopPropagation();
      if (!inert && !row.disabled) ctx.emit({ ev: "activate", id: node.id, item: row.id });
    },
    contextmenu: (event) => {
      const row = rowOf(event.target);
      if (!row || row.disabled || row.menu.length === 0) return;
      event.preventDefault();
      event.stopPropagation();
      onRowMenu(row, event);
    },
  };
  useEffect(() => {
    const el = element.current;
    if (!el) return undefined;
    const gestures = ["click", "dblclick", "contextmenu"] as const;
    const listeners = gestures.map((name) => {
      const listener = (event: globalThis.MouseEvent) => handlers.current[name](event);
      el.addEventListener(name, listener);
      return () => el.removeEventListener(name, listener);
    });
    return () => {
      for (const remove of listeners) remove();
    };
  }, []);

  const widths = layout?.widths;
  const template = [
    ...(checks ? [`${CHECK_TRACK}px`] : []),
    ...cols.flatMap((_, index) => {
      if (!widths) return ["auto"];
      const width = widths[index];
      if (width === null || width === undefined) return [];
      // With no rows the empty line spans the table, so the header takes the full width.
      const px = `${Math.max(0, Math.floor(width))}px`;
      return [rows.length === 0 ? `minmax(${px}, 1fr)` : px];
    }),
  ].join(" ");

  const style: CSSProperties = { gridTemplateColumns: template };

  return (
    <div
      {...root}
      ref={ref}
      className={cx(root.className, selectable && "selectable", multi && "multi")}
      data-variant={multi ? variant : undefined}
    >
      <Table bare className="sf-tbl" aria-rowcount={rows.length + (hasHead ? 1 : 0)} style={style}>
        {hasHead && (
          <thead className="sf-tbl-head">
            <tr className="sf-tbl-row head" aria-rowindex={1}>
              {checks && (
                <th className="sf-tbl-h c-check" title="Select all rows">
                  <CheckBox state={headState} />
                </th>
              )}
              {cols.map((col, index) => {
                const isSorted = sort?.col === col.id;
                const className = cx(
                  "sf-tbl-h",
                  col.align !== "start" && `ta-${col.align}`,
                  widths?.[index] === null && "off",
                  col.sortable && "sortable",
                  isSorted && "sorted",
                  isSorted && sort?.dir === "asc" && "asc",
                );
                if (!col.sortable) {
                  return (
                    <th key={col.id} className={className} data-col={col.id}>
                      <Spans text={col.head} />
                    </th>
                  );
                }
                return (
                  <th
                    key={col.id}
                    className={className}
                    data-col={col.id}
                    aria-sort={
                      isSorted ? (sort?.dir === "asc" ? "ascending" : "descending") : "none"
                    }
                  >
                    <span className="sf-tbl-hw">
                      <span className="sf-tbl-hl">
                        <Spans text={col.head} />
                      </span>
                      <SortArrow />
                    </span>
                  </th>
                );
              })}
            </tr>
          </thead>
        )}
        <tbody className="sf-tbl-body">
          {parsed.map(({ row, cells }, rowIndex) => {
            const isPicked = multi && pickedSet.has(row.id);
            const isSelected = selected === row.id;
            return (
              <tr
                key={row.id}
                className={cx(
                  "sf-tbl-row",
                  isSelected && "sel",
                  isPicked && "picked",
                  row.disabled && "dis",
                  rowIndex === rows.length - 1 && "last",
                )}
                aria-rowindex={rowIndex + (hasHead ? 2 : 1)}
                aria-selected={isSelected || isPicked || undefined}
                aria-disabled={row.disabled ? true : undefined}
                data-key={row.id}
                title={typeof row.disabled === "string" ? row.disabled : row.title}
              >
                {checks && (
                  <td className="sf-tbl-c c-check">
                    <CheckBox state={isPicked ? "on" : "off"} />
                  </td>
                )}
                {cols.map((col, index) => (
                  <CellView
                    key={col.id}
                    cell={cells[index] as Cell}
                    col={col}
                    width={widths?.[index]}
                    layout={layout}
                    row={row}
                    ctx={ctx}
                    id={node.id}
                    inert={inert || Boolean(row.disabled)}
                    sorted={sort?.col === col.id}
                  />
                ))}
              </tr>
            );
          })}
        </tbody>
        <tfoot className={cx("sf-tbl-foot", rows.length > 0 && "sf-hidden")}>
          <tr>
            <td className="sf-tbl-empty">{p.empty !== undefined && <Spans text={p.empty} />}</td>
          </tr>
        </tfoot>
      </Table>
      <div ref={probe} className="sf-tbl-probe" aria-hidden="true">
        <span className="sf-tbl-h">0</span>
        <span className="sf-tbl-c">0</span>
      </div>
      {multi && (
        <div
          className={cx("sf-tbl-bar", picked.length === 0 && "sf-hidden")}
          role="toolbar"
          aria-label="Selection"
        >
          <span className="sf-tbl-count">{picked.length} selected</span>
          {p.hint !== undefined && (
            <>
              <span className="sf-tbl-sep">·</span>
              <span className="sf-tbl-hint">
                <Spans text={p.hint} />
              </span>
            </>
          )}
          <div className="sf-tbl-acts">
            {bar.map((action) => (
              <SmallButton
                key={action.act}
                button={action}
                inert={inert}
                onClick={() =>
                  ctx.emit({ ev: "action", id: node.id, act: action.act, value: picked })
                }
              />
            ))}
          </div>
          <SmallButton
            className="sf-tbl-clear"
            button={{ act: "clear", text: "Clear", variant: "quiet", keys: ["esc"] }}
            inert={inert}
            onClick={() => pick([])}
          />
        </div>
      )}
    </div>
  );
}
