/**
 * The `picker` kind: omp's data-first modal sheet
 * (https://docs.stencil.so/tern/elements/lists.html#picker). The program sends the catalog, what
 * to show and the selection; keys stay the program's, pointer gestures become events. Rows are
 * virtualized at fixed heights per layout; with the `window` feature the list is laid out at its
 * full length and the rows the program has not sent ask for themselves with `range`.
 */

import {
  type CSSProperties,
  type MouseEvent,
  type PointerEvent,
  type ReactNode,
  type RefObject,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import type { TspDocument } from "../document";
import type { TspMenuEntry } from "../protocol";
import { useSurface } from "../view/context";
import { Children, cx, type KindViewProps, num, str } from "../view/node";
import { openMenu } from "../view/popups";
import { plainText, Spans } from "../view/spans";
import { IconGlyph } from "./icons";
import {
  applyCatalog,
  fitColumns,
  flowUp,
  levelHeat,
  mountedSpan,
  orderEntries,
  PICKER_WINDOW_MAX,
  type PickerEntry,
  type PickerItem,
  type PickerLayout,
  type PickerRows,
  parseRanges,
  plainRows,
  revealOffset,
  spanNeedsLoad,
  type TextRange,
  thousands,
  windowRows,
} from "./listModel";
import {
  actionTitle,
  ChipDot,
  ColumnHeads,
  type FactColumn,
  type Fields,
  fields,
  isEscape,
  type PickerAction,
  PickerRow,
  type PickerScope,
  parseActions,
  parseColumns,
  parseScopes,
  reason,
  records,
  ScopeLead,
  useSecondTick,
} from "./pickerParts";

const LAYOUTS: Readonly<Record<string, PickerLayout>> = {
  rows: "rows",
  cards: "cards",
  timeline: "timeline",
  tree: "tree",
  tiles: "tiles",
};
/** Rows drawn past each edge of the view. */
const OVERSCAN = 6;
/** Rows of the loading skeleton. */
const SKELETON = ["a", "b", "c", "d", "e", "f", "g", "h"];
/** Changed rows that stagger in, and the stagger. */
const ARRIVALS = 8;
const ARRIVAL_STEP_MS = 24;

type Anchor = "composer" | { caret: string; query?: TextRange };
type Search = "head" | "list" | "bar" | "none";
type Preview = "side" | "below" | "none" | "aside";

/** When each catalog entry arrived: an `elapsed` fact's value is its age at that moment. */
const arrivedAt = new WeakMap<PickerItem, number>();
function sinceOf(item: PickerItem): number {
  let at = arrivedAt.get(item);
  if (at === undefined) {
    at = Date.now();
    arrivedAt.set(item, at);
  }
  return at;
}

function parseAnchor(value: unknown): Anchor | undefined {
  if (value === "composer") return "composer";
  const anchor = fields(value);
  const caret = str(anchor?.caret);
  if (!caret) return undefined;
  const [query] = parseRanges([anchor?.query]);
  return query ? { caret, query } : { caret };
}

/** The catalog kept across frames: `items` rebuilds it, `itemsAdd` and `itemsDel` patch it. */
function useCatalog(p: Fields): ReadonlyMap<string, PickerItem> {
  const ref = useRef<{ items: unknown; add: unknown; del: unknown; map: Map<string, PickerItem> }>(
    null,
  );
  const prev = ref.current;
  if (!prev || prev.items !== p.items || prev.add !== p.itemsAdd || prev.del !== p.itemsDel) {
    const rebuild = !prev || prev.items !== p.items;
    const map = applyCatalog(
      rebuild ? undefined : prev.map,
      rebuild ? (p.items ?? []) : undefined,
      rebuild || prev.add !== p.itemsAdd ? p.itemsAdd : undefined,
      rebuild || prev.del !== p.itemsDel ? p.itemsDel : undefined,
    );
    ref.current = { items: p.items, add: p.itemsAdd, del: p.itemsDel, map };
    return map;
  }
  return prev.map;
}

/** An element's width, kept current. */
function useWidth(ref: RefObject<HTMLElement | null>): number {
  const [width, setWidth] = useState(0);
  useLayoutEffect(() => {
    const element = ref.current;
    if (!element) return undefined;
    setWidth(element.clientWidth);
    const observer = new ResizeObserver(() => setWidth(element.clientWidth));
    observer.observe(element);
    return () => observer.disconnect();
  }, [ref]);
  return width;
}

/**
 * How far a row of content folds (0–2) to fit its box: back to 0 whenever `key` (its room and
 * contents) changes, then one step further per layout that still overflows.
 */
function useFold(ref: RefObject<HTMLElement | null>, key: string): number {
  const [fold, setFold] = useState({ key, level: 0 });
  const level = fold.key === key ? fold.level : 0;
  useLayoutEffect(() => {
    const element = ref.current;
    if (element && level < 2 && element.scrollWidth > element.clientWidth + 1) {
      setFold({ key, level: level + 1 });
    }
  });
  return level;
}

/** The node drawn as the program's composer (`composerPart = "composer"`), if any. */
function findComposer(doc: TspDocument): string | undefined {
  const stack = ["dock", "main"];
  for (let id = stack.pop(); id !== undefined; id = stack.pop()) {
    const node = doc.get(id);
    if (!node) continue;
    if (node.p.composerPart === "composer") return node.id;
    stack.push(...node.c);
  }
  return undefined;
}

/** The first node under `id` the program marks as the preview's focused block. */
function findFocused(doc: TspDocument, ids: readonly string[]): string | undefined {
  const stack = [...ids].reverse();
  for (let id = stack.pop(); id !== undefined; id = stack.pop()) {
    const node = doc.get(id);
    if (!node) continue;
    if (node.p.focused === true || node.p.role === "omp.picker.block.focused") return node.id;
    stack.push(...[...node.c].reverse());
  }
  return undefined;
}

interface Placement {
  style: CSSProperties;
  drop: boolean;
  aside: CSSProperties | null;
  asideLeft: boolean;
}

function same(a: Placement | null, b: Placement | null): boolean {
  return JSON.stringify(a) === JSON.stringify(b);
}

/**
 * Where an anchored sheet sits: rising from the composer (or dropping from it when the rows need
 * more room than there is above), or by an editor's caret line. Null: its size's own place.
 */
function place(
  rootEl: HTMLElement,
  placeEl: HTMLElement,
  anchor: Anchor,
  barSearch: boolean,
  rising: boolean,
  want: number,
  aside: boolean,
): Placement | null {
  const surface = rootEl.closest(".sf-surface");
  const docFind = (id: string) =>
    surface?.querySelector<HTMLElement>(`[data-id="${CSS.escape(id)}"]`);
  if (!surface) return null;
  const composerId = rootEl.dataset.composer;
  const composer = composerId ? docFind(composerId) : null;
  const root = rootEl.getBoundingClientRect();
  const editor = typeof anchor === "object" ? docFind(anchor.caret) : null;
  const caret = editor?.querySelector<HTMLElement>(".sf-caret, .caret, [data-caret]");
  const style: CSSProperties = {};
  let drop = false;
  if (caret && !barSearch && typeof anchor === "object") {
    const k = caret.getBoundingClientRect();
    style.left = Math.max(8, Math.min(k.left - root.left - 16, root.width - 528));
    style.width = Math.min(520, root.width - 16);
    if (k.bottom + 4 + want <= root.bottom - 8) {
      style.top = k.bottom - root.top + 4;
      style.maxHeight = root.bottom - k.bottom - 12;
      drop = true;
    } else {
      style.bottom = root.bottom - k.top + 4;
      style.maxHeight = k.top - root.top - 12;
    }
  } else if (composer) {
    const c = composer.getBoundingClientRect();
    const width = barSearch
      ? Math.max(520, Math.min(820, c.width))
      : Math.max(520, (c.width * 2) / 3);
    style.width = Math.min(width, root.width - 16);
    style.left = Math.max(
      8,
      Math.min(c.left - root.left, root.width - 8 - (style.width as number)),
    );
    const above = c.top - root.top - 16;
    const below = root.bottom - c.bottom - 16;
    const cap = Math.min(380, above);
    if (!rising && want > cap && below > above) {
      drop = true;
      style.top = c.bottom - root.top + 8;
      style.maxHeight = Math.min(380, below);
    } else {
      style.bottom = root.bottom - c.top + 8;
      style.maxHeight = cap;
    }
  } else {
    return null;
  }
  let asideStyle: CSSProperties | null = null;
  let asideLeft = false;
  if (aside) {
    const s = placeEl.getBoundingClientRect();
    const left = (style.left as number) ?? s.left - root.left;
    const width = (style.width as number) ?? s.width;
    const roomRight = root.width - (left + width) - 18;
    const roomLeft = left - 18;
    asideLeft = roomLeft > roomRight;
    const room = Math.max(roomLeft, roomRight);
    if (room >= 300) {
      const cardWidth = Math.min(480, room);
      const vertical = drop ? root.bottom - s.top - 8 : s.bottom - root.top - 8;
      asideStyle = {
        "--pk-ax": `${asideLeft ? left - 10 - cardWidth : left + width + 10}px`,
        "--pk-aw": `${cardWidth}px`,
        "--pk-ae": `${drop ? s.top - root.top : root.bottom - s.bottom}px`,
        "--pk-ah": `${Math.min(vertical, Math.max(s.height, 260))}px`,
      } as CSSProperties;
    }
  }
  return { style, drop, aside: asideStyle, asideLeft };
}

interface ListProps {
  rows: PickerRows;
  layout: PickerLayout;
  windowSpec: { at: number; loaded: number; size: number } | undefined;
  selected: string | undefined;
  current: ReadonlySet<string>;
  hits: Fields | undefined;
  columns: readonly FactColumn[];
  arrivals: ReadonlyMap<string, { name: string; delay: number }>;
  rowsKey: unknown;
  confirm: Fields | undefined;
  heads: boolean;
  onRow: (event: MouseEvent<HTMLElement>) => void;
  act: (act: string, value?: string) => void;
  emitRange: (from: number, to: number) => void;
  listRef: RefObject<HTMLDivElement | null>;
}

function groupKey(entry: PickerEntry): string {
  return entry.kind === "group" ? `grp:${entry.group.group}` : entry.item.id;
}

function GroupRow({
  entry,
  heads,
  columns,
  top,
  height,
  sticky,
}: {
  entry: Extract<PickerEntry, { kind: "group" }>;
  heads: boolean;
  columns: readonly FactColumn[];
  top?: number;
  height: number;
  sticky?: boolean;
}): ReactNode {
  const count = num(entry.group.count);
  return (
    <div
      className={cx("pk-row grp", sticky && "pk-sticky")}
      role="presentation"
      style={{ top, height }}
    >
      <span className="pk-gl">
        <Spans text={entry.group.label} />
      </span>
      {count !== undefined ? <span className="pk-gc">{thousands(count)}</span> : null}
      {heads ? <ColumnHeads columns={columns} /> : null}
    </div>
  );
}

function PickerList(props: ListProps): ReactNode {
  const { rows, selected, windowSpec, layout } = props;
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const [view, setView] = useState({ top: 0, height: 0 });
  const now = useSecondTick(props.columns.some((column) => column.format === "elapsed"));

  useLayoutEffect(() => {
    const scroller = scrollRef.current;
    if (!scroller) return undefined;
    const read = () =>
      setView((prev) =>
        prev.top === scroller.scrollTop && prev.height === scroller.clientHeight
          ? prev
          : { top: scroller.scrollTop, height: scroller.clientHeight },
      );
    read();
    scroller.addEventListener("scroll", read, { passive: true });
    const observer = new ResizeObserver(read);
    observer.observe(scroller);
    return () => {
      scroller.removeEventListener("scroll", read);
      observer.disconnect();
    };
  }, []);

  // Keep the selection in view: on open, on a layout change, when `selected` changes or first
  // loads, and when rows change while it was visible. A list scrolled away from stays put.
  const selIndex = selected ? rows.indexOf(selected) : -1;
  const shown = useRef<{ selected?: string; layout?: string; rowsKey?: unknown; visible: boolean }>(
    {
      visible: true,
    },
  );
  useLayoutEffect(() => {
    const scroller = scrollRef.current;
    const last = shown.current;
    if (!scroller || selIndex < 0) {
      if (selected !== last.selected) last.visible = false;
      return;
    }
    const top = rows.top(selIndex);
    const height = rows.rowHeight(selIndex);
    const moved = selected !== last.selected || layout !== last.layout;
    const changed = props.rowsKey !== last.rowsKey;
    if (moved || (changed && last.visible)) {
      const next = revealOffset(scroller.scrollTop, scroller.clientHeight, top, height);
      if (next !== scroller.scrollTop) scroller.scrollTop = next;
    }
    shown.current = { selected, layout, rowsKey: props.rowsKey, visible: true };
  }, [selIndex, selected, layout, props.rowsKey, rows]);
  useEffect(() => {
    if (selIndex < 0) return;
    const top = rows.top(selIndex);
    shown.current.visible =
      top + rows.rowHeight(selIndex) > view.top && top < view.top + view.height;
  }, [view, selIndex, rows]);

  const span = mountedSpan(rows, view.top, view.height || 600, OVERSCAN);

  // Placeholders in sight ask for their entries, once per span.
  const asked = useRef("");
  const emitRange = props.emitRange;
  useEffect(() => {
    if (!windowSpec || !spanNeedsLoad(span.from, span.to, windowSpec.at, windowSpec.loaded)) return;
    const key = `${span.from}:${span.to}`;
    if (asked.current === key) return;
    asked.current = key;
    emitRange(span.from, span.to);
  }, [windowSpec, span.from, span.to, emitRange]);

  const first = rows.indexAt(view.top);
  let sticky: Extract<PickerEntry, { kind: "group" }> | undefined;
  if (!windowSpec) {
    for (let index = first; index >= 0; index -= 1) {
      const slot = rows.slot(index);
      if (slot.kind === "group") {
        if (rows.top(index) < view.top) sticky = slot;
        break;
      }
    }
  }
  const hits = props.hits;
  const drawn: ReactNode[] = [];
  for (let index = span.from; index < span.to; index += 1) {
    const slot = rows.slot(index);
    const top = rows.top(index);
    const height = rows.rowHeight(index);
    if (slot.kind === "hole") {
      drawn.push(
        <div
          key={`hole:${index}`}
          className="pk-row hole"
          aria-hidden="true"
          style={{ top, height }}
        >
          <span className="pk-sk" />
        </div>,
      );
    } else if (slot.kind === "group") {
      drawn.push(
        <GroupRow
          key={groupKey(slot)}
          entry={slot}
          heads={props.heads}
          columns={props.columns}
          top={top}
          height={height}
        />,
      );
    } else {
      const { item } = slot;
      const own = hits && item.id in hits ? hits[item.id] : item.hits;
      drawn.push(
        <PickerRow
          key={item.id}
          item={item}
          layout={layout}
          columns={props.columns}
          hits={parseRanges(own)}
          selected={item.id === selected}
          current={props.current.has(item.id)}
          hasCurrent={props.current.size > 0}
          top={top}
          height={height}
          arrival={props.arrivals.get(item.id)}
          since={sinceOf(item)}
          now={now}
          onClick={props.onRow}
        />,
      );
    }
  }
  const confirm = props.confirm;
  const confirmText = confirm?.text;
  return (
    <div ref={props.listRef} className="pk-list">
      {sticky ? (
        <GroupRow
          entry={sticky}
          heads={props.heads}
          columns={props.columns}
          height={rows.rowHeight(0)}
          sticky
        />
      ) : null}
      <div ref={scrollRef} className="pk-scroll">
        <div
          className={cx("pk-rows", confirm && selIndex >= 0 && "confirming")}
          role="listbox"
          tabIndex={-1}
          aria-activedescendant={selIndex >= 0 && selected ? `pk-${selected}` : undefined}
          style={{ height: rows.height }}
        >
          {selIndex >= 0 ? (
            <div
              className="pk-selbar"
              style={{
                transform: `translateY(${rows.top(selIndex)}px)`,
                height: rows.rowHeight(selIndex),
              }}
            />
          ) : null}
          {drawn}
          {confirm && selIndex >= 0 ? (
            <div
              className="pk-confirm"
              role="alertdialog"
              style={{ top: rows.top(selIndex), height: rows.rowHeight(selIndex) }}
            >
              <IconGlyph name="trash" className="pk-ct-ic" />
              <span className="pk-ct">
                <Spans text={confirmText} />
              </span>
              <button
                type="button"
                tabIndex={-1}
                className="pk-btn danger"
                onClick={(event) => {
                  event.stopPropagation();
                  props.act(str(confirm.act) ?? "confirm");
                }}
              >
                {str(confirm.label) ?? "Delete"}
              </button>
              <button
                type="button"
                tabIndex={-1}
                className="pk-btn"
                onClick={(event) => {
                  event.stopPropagation();
                  props.act("cancel");
                }}
              >
                Keep
              </button>
            </div>
          ) : null}
        </div>
      </div>
    </div>
  );
}

/** Tiles left to right; labels give way to short names, then to icons, when they overflow. */
function Tiles({
  entries,
  selected,
  columns,
  onRow,
}: {
  entries: readonly PickerEntry[];
  selected: string | undefined;
  columns: readonly FactColumn[];
  onRow: (event: MouseEvent<HTMLElement>) => void;
}): ReactNode {
  const ref = useRef<HTMLDivElement | null>(null);
  const [hot, setHot] = useState<string | null>(null);
  const width = useWidth(ref);
  const items = entries.flatMap((entry) => (entry.kind === "item" ? [entry.item] : []));
  const fold = useFold(ref, `${width}:${items.map((item) => item.id).join("\n")}`);
  const short = columns[0];
  const shortOf = (item: PickerItem) => {
    const facts = fields(item.facts);
    return short && facts ? plainText(facts[short.id]) : "";
  };
  const shownId = hot ?? selected;
  const shownItem = items.find((item) => item.id === shownId);
  return (
    <>
      <div
        ref={ref}
        className={cx("pk-tiles", fold === 1 && "tf-short", fold === 2 && "tf-icon")}
        role="listbox"
        onMouseLeave={() => setHot(null)}
      >
        {items.map((item) => {
          const facts = fields(item.facts) ?? {};
          const icon = str(item.icon);
          return (
            <button
              type="button"
              tabIndex={-1}
              key={item.id}
              className={cx(
                "pk-cell",
                item.id === selected && "sel",
                item.id === hot && "hot",
                reason(item.disabled) && "off",
              )}
              role="option"
              aria-selected={item.id === selected}
              data-pk="row"
              data-v={item.id}
              data-icon={icon?.replace(/^git-/, "")}
              title={str(item.title)}
              onMouseEnter={() => setHot(item.id)}
              onClick={onRow}
            >
              <IconGlyph name={icon ?? item.role} className="pk-cell-ic" />
              <span className="pk-cell-l">
                <Spans text={item.label} />
              </span>
              <span className="pk-cell-s">{shortOf(item)}</span>
              <span className="pk-cell-n">
                {columns.slice(1).map((column) => (
                  <span key={column.id}>{plainText(facts[column.id])}</span>
                ))}
              </span>
            </button>
          );
        })}
      </div>
      <div className="pk-tdesc">
        {shownItem ? (
          <>
            <span className="k">{shortOf(shownItem) || plainText(shownItem.label)}</span>
            <span className="d">
              <Spans text={shownItem.detail} />
            </span>
          </>
        ) : null}
      </div>
    </>
  );
}

/** The stepped slider: a press or drag ending on another step sends `level`. */
function Level({ level, act }: { level: Fields; act: (act: string, value?: string) => void }) {
  const steps = records(level.steps).filter((step) => typeof step.id === "string");
  const value = str(level.value) ?? "";
  const [drag, setDrag] = useState<number | null>(null);
  const disabled = reason(level.disabled);
  const at = Math.max(
    0,
    steps.findIndex((step) => step.id === value),
  );
  const shownIndex = drag ?? at;
  const shown = steps[shownIndex];
  const label = str(level.label) ?? "";
  const icon = str(level.icon);
  const keys = Array.isArray(level.keys) ? level.keys.filter((key) => typeof key === "string") : [];
  const stepAt = (event: PointerEvent<HTMLElement>) => {
    const rect = event.currentTarget.getBoundingClientRect();
    const fraction = Math.max(
      0,
      Math.min(1, (event.clientX - rect.left - 13) / Math.max(1, rect.width - 26)),
    );
    return Math.round(fraction * Math.max(0, steps.length - 1));
  };
  const fill = steps.length > 1 ? shownIndex / (steps.length - 1) : 1;
  const stepId = String(shown?.id ?? "");
  return (
    <div
      className={cx("pk-level", disabled && "off")}
      data-heat={levelHeat(stepId, shownIndex, steps.length)}
      title={
        typeof disabled === "string"
          ? disabled
          : keys.length > 0
            ? `${label}  ${keys.join(" ")}`
            : undefined
      }
    >
      {icon ? (
        <span className="pk-lv-l" title={label}>
          <IconGlyph name={icon} />
        </span>
      ) : (
        <span className="pk-lv-l">{label}</span>
      )}
      <div
        className="pk-lv-track"
        role="slider"
        aria-label={label}
        aria-valuemin={0}
        aria-valuemax={Math.max(0, steps.length - 1)}
        aria-valuenow={shownIndex}
        aria-valuetext={String(shown?.label ?? "")}
        tabIndex={-1}
        onPointerDown={(event) => {
          if (disabled) return;
          event.currentTarget.setPointerCapture(event.pointerId);
          setDrag(stepAt(event));
        }}
        onPointerMove={(event) => {
          if (drag !== null) setDrag(stepAt(event));
        }}
        onPointerUp={(event) => {
          if (drag === null) return;
          const index = stepAt(event);
          setDrag(null);
          const step = steps[index];
          if (step && step.id !== value) act("level", String(step.id));
        }}
        onPointerCancel={() => setDrag(null)}
      >
        <span className="pk-lv-fill" style={{ width: `calc(26px + (100% - 26px) * ${fill})` }} />
        {steps.map((step, index) => (
          <span
            key={String(step.id)}
            className={cx("pk-lv-dot", index <= shownIndex && "on")}
            style={{
              left: `calc(13px + (100% - 26px) * ${steps.length > 1 ? index / (steps.length - 1) : 0.5})`,
            }}
          />
        ))}
        <span className="pk-lv-chip">
          <span className={cx("pk-lv-ring", stepId === "auto" && "auto")} />
          <span className="pk-lv-v">{String(shown?.label ?? "").toLowerCase()}</span>
          {typeof level.detail === "string" ? (
            <span className="pk-lv-d">{level.detail}</span>
          ) : null}
        </span>
      </div>
    </div>
  );
}

/** The scope bar: the search as a pill, then a round button per other scope. */
function ScopeBar({
  scopes,
  scope,
  query,
  placeholder,
  completion,
  held,
  act,
}: {
  scopes: readonly PickerScope[];
  scope: string | undefined;
  query: string;
  placeholder: string;
  completion: string | undefined;
  held: boolean;
  act: (act: string, value?: string) => void;
}): ReactNode {
  const ref = useRef<HTMLDivElement | null>(null);
  const width = useWidth(ref);
  const at = scopes.findIndex((entry) => entry.id === scope);
  const active = at >= 0 ? scopes[at] : undefined;
  // Buttons start with the scope after the active one and wrap; those leaving the pill under
  // 132px are cut from the end; none while a query is typed.
  const others = at >= 0 ? [...scopes.slice(at + 1), ...scopes.slice(0, at)] : scopes;
  const room = Math.max(0, Math.floor((width - 132) / 34));
  const buttons = query ? [] : others.slice(0, room);
  return (
    <div ref={ref} className={cx("pk-sbar", active && "scoped")} data-icon={active?.icon}>
      <div className="pk-sb-pill">
        <button
          type="button"
          tabIndex={-1}
          className="pk-sb-lead"
          disabled={!active}
          onClick={() => active && act("scope", active.id)}
        >
          {active ? <ScopeLead scope={active} /> : <IconGlyph name="search" />}
        </button>
        <span className="pk-sb-q">
          {query ? <span className="q">{query}</span> : <span className="ph">{placeholder}</span>}
          {held ? <span className="caret" /> : null}
          {completion && query ? <span className="pk-sb-c">{completion}</span> : null}
        </span>
        {active?.count !== undefined ? (
          <span className="pk-sb-n">{thousands(active.count)}</span>
        ) : null}
      </div>
      {buttons.map((entry) => (
        <button
          key={entry.id}
          type="button"
          tabIndex={-1}
          className="pk-sb"
          data-icon={entry.icon}
          title={`${plainText(entry.label)}${entry.count !== undefined ? `  ${thousands(entry.count)}` : ""}`}
          onClick={() => act("scope", entry.id)}
        >
          <ScopeLead scope={entry} />
          {entry.dot ? <span className="pk-dot corner" data-tone={entry.dot} /> : null}
        </button>
      ))}
    </div>
  );
}

function Scopes({
  scopes,
  scope,
  rail,
  act,
}: {
  scopes: readonly PickerScope[];
  scope: string | undefined;
  rail: boolean;
  act: (act: string, value?: string) => void;
}): ReactNode {
  const out: ReactNode[] = [];
  let group: string | undefined;
  scopes.forEach((entry, index) => {
    if (entry.group !== group) {
      if (entry.group && !rail) {
        out.push(
          <div key={`g:${entry.id}`} className="pk-sgh">
            {entry.group}
          </div>,
        );
      } else if (index > 0) {
        out.push(<div key={`s:${entry.id}`} className="pk-ssep" />);
      }
      group = entry.group;
    }
    const tip = `${plainText(entry.label)}${entry.count !== undefined ? `  ${thousands(entry.count)}` : ""}${
      typeof entry.disabled === "string" ? `\n${entry.disabled}` : ""
    }`;
    out.push(
      <button
        type="button"
        tabIndex={-1}
        key={entry.id}
        className={cx("pk-scope nav-row", entry.id === scope && "on", entry.disabled && "dis")}
        role="tab"
        aria-selected={entry.id === scope}
        data-pk="scope"
        data-v={entry.id}
        title={rail || entry.disabled ? tip : undefined}
        onClick={(event) => {
          event.stopPropagation();
          act("scope", entry.id);
        }}
      >
        <span className="pk-scope-lead">
          <ScopeLead scope={entry} />
        </span>
        {rail ? null : (
          <>
            <span className="pk-scope-l">
              <Spans text={entry.label} />
            </span>
            {entry.disabled ? <IconGlyph name="lock" className="pk-lock" /> : null}
            {entry.count !== undefined ? (
              <span className="pk-scope-n">{thousands(entry.count)}</span>
            ) : null}
          </>
        )}
      </button>,
    );
  });
  return (
    <div className="pk-scopes" role="tablist" aria-orientation="vertical">
      {out}
    </div>
  );
}

function ActionButton({
  action,
  act,
}: {
  action: PickerAction;
  act: (act: string, value?: string) => void;
}): ReactNode {
  return (
    <button
      type="button"
      tabIndex={-1}
      className={cx(
        "pk-btn",
        action.primary && "primary",
        action.danger && "danger",
        action.on && "on",
        action.disabled && "off",
        isEscape(action) && "esc",
      )}
      aria-pressed={action.on || undefined}
      aria-disabled={action.disabled ? true : undefined}
      data-pk="act"
      data-v={action.id}
      title={actionTitle(action)}
      onClick={(event) => {
        event.stopPropagation();
        if (!action.disabled) act(action.id);
      }}
    >
      {action.icon ? <IconGlyph name={action.icon} /> : null}
      {action.label}
    </button>
  );
}

export function PickerView({ node, root }: KindViewProps): ReactNode {
  const ctx = useSurface();
  const p = node.p;
  const size = p.size === "md" || p.size === "screen" ? p.size : "lg";
  const layout: PickerLayout =
    typeof p.layout === "string" && Object.hasOwn(LAYOUTS, p.layout)
      ? (LAYOUTS[p.layout] ?? "rows")
      : "rows";
  const snug = p.density === "snug";
  const anchor = parseAnchor(p.anchor);
  const modal = p.modal !== false;
  const search: Search =
    p.search === "list" || p.search === "none"
      ? p.search
      : p.search === "bar" && anchor
        ? "bar"
        : "head";
  const preview: Preview =
    p.preview === "side" || p.preview === "below" || p.preview === "none"
      ? p.preview
      : p.preview === "aside"
        ? anchor && size === "md"
          ? "aside"
          : "side"
        : size === "md"
          ? "none"
          : "side";
  const query = typeof p.query === "string" ? p.query : undefined;
  const noun = str(p.noun) ?? "items";
  const placeholder = str(p.placeholder) ?? `Search ${noun}…`;
  const state = p.state === "loading" || p.state === "error" ? p.state : "ready";
  const up = p.flow === "up" && search === "bar";
  const selected = str(p.selected);
  const focus = str(p.focus) ?? "list";
  const columns = useMemo(() => parseColumns(p.columns), [p.columns]);
  const actions = useMemo(() => parseActions(p.actions), [p.actions]);
  const scopes = useMemo(() => parseScopes(p.scopes), [p.scopes]);
  const scope = str(p.scope);
  const rail = p.scopeStyle === "rail";
  const current = useMemo(
    () => new Set(Array.isArray(p.current) ? p.current.filter((id) => typeof id === "string") : []),
    [p.current],
  );
  const catalog = useCatalog(p);
  const windowFields = layout !== "tiles" && !up ? fields(p.window) : undefined;
  const windowAt = num(windowFields?.at);
  const windowSize = num(windowFields?.size);
  const windowed = windowAt !== undefined && windowSize !== undefined;
  const entries = useMemo(() => {
    const ordered = orderEntries(catalog, p.order, windowed);
    return up ? flowUp(ordered) : ordered;
  }, [catalog, p.order, windowed, up]);
  const windowSpec = useMemo(
    () =>
      windowed
        ? {
            at: Math.max(0, Math.floor(windowAt ?? 0)),
            loaded: entries.length,
            size: Math.min(PICKER_WINDOW_MAX, Math.max(0, Math.floor(windowSize ?? 0))),
          }
        : undefined,
    [windowed, windowAt, windowSize, entries.length],
  );
  const rows = useMemo(
    () =>
      windowSpec
        ? windowRows(entries, windowSpec.at, windowSpec.size, layout, snug)
        : plainRows(entries, layout, snug),
    [entries, windowSpec, layout, snug],
  );
  // Moving the window over the same list keeps the rows in place: only a new size is new rows.
  const rowsKey = windowSpec ? windowSpec.size : entries;

  // Changed rows stagger in (not while a window moves).
  const seen = useRef<{ ids: ReadonlySet<string>; generation: number } | null>(null);
  const arrivals = useMemo(() => {
    const ids = new Set<string>();
    for (const entry of entries) if (entry.kind === "item") ids.add(entry.item.id);
    const prev = seen.current;
    const generation = (prev?.generation ?? 0) + 1;
    seen.current = { ids, generation };
    const out = new Map<string, { name: string; delay: number }>();
    if (!prev || windowSpec) return out;
    for (const id of ids) {
      if (out.size >= ARRIVALS) break;
      if (!prev.ids.has(id)) {
        out.set(id, {
          name: generation % 2 ? "arr-a" : "arr-b",
          delay: out.size * ARRIVAL_STEP_MS,
        });
      }
    }
    return out;
  }, [entries, windowSpec]);

  const act = (name: string, value?: string) =>
    ctx.emit({ ev: "action", id: node.id, act: name, ...(value !== undefined ? { value } : {}) });
  const emitRange = useMemo(
    () => (from: number, to: number) => ctx.emit({ ev: "range", id: node.id, from, to }),
    [ctx, node.id],
  );

  // Click a row: select it; the selected row, the row clicked last, or a double-click: activate.
  const lastClicked = useRef<string | null>(null);
  const firstActivated = useRef(false);
  const onRow = (event: MouseEvent<HTMLElement>) => {
    const row =
      event.target instanceof Element ? event.target.closest<HTMLElement>("[data-pk='row']") : null;
    const id = row?.dataset.v;
    if (!id) return;
    event.stopPropagation();
    const disabled = !!reason(catalog.get(id)?.disabled);
    if (event.detail >= 2) {
      if (event.detail === 2 && !firstActivated.current && !disabled) {
        ctx.emit({ ev: "activate", id: node.id, item: id });
      }
      return;
    }
    firstActivated.current = id === selected || id === lastClicked.current;
    lastClicked.current = id;
    if (firstActivated.current) {
      if (!disabled) ctx.emit({ ev: "activate", id: node.id, item: id });
    } else {
      ctx.emit({ ev: "select", id: node.id, item: id });
    }
  };

  // Width states of the sheet.
  const sheetRef = useRef<HTMLDivElement | null>(null);
  const listRef = useRef<HTMLDivElement | null>(null);
  const sheetWidth = useWidth(sheetRef);
  const listWidth = useWidth(listRef);
  const narrow = sheetWidth > 0 && sheetWidth < 760;
  const pvHide = sheetWidth > 0 && sheetWidth < 640;
  const pvBelowAuto = preview === "side" && sheetWidth > 0 && sheetWidth < 980;

  // Fact columns: text ones grow to their widest value; the lowest priority hide first.
  const factColumns = useMemo<FactColumn[]>(() => {
    const items = entries
      .slice(0, 400)
      .flatMap((entry) => (entry.kind === "item" ? [entry.item] : []));
    const wants = columns.map((column) => {
      let widest = column.min ?? 0;
      for (const item of items) {
        const value = fields(item.facts)?.[column.id];
        if (value !== undefined && typeof value !== "number")
          widest = Math.max(widest, plainText(value).length);
      }
      return widest * 7 + 16;
    });
    const room = Math.max(0, (listWidth || 640) - 72 - (current.size > 0 ? 24 : 0));
    const widths = fitColumns(
      columns.map((column, index) => ({
        format: column.format,
        priority: column.priority,
        wants: wants[index] ?? 0,
      })),
      room,
    );
    // A shown column is never narrower than its `min` characters or its head.
    return columns.map((column, index) => ({
      ...column,
      index,
      width: widths[index]
        ? Math.max(widths[index], (column.min ?? 0) * 7, column.head.length * 6.5 + 12)
        : 0,
    }));
  }, [columns, entries, listWidth, current.size]);
  const heads = columns.some((column) => column.head);

  // Action bar: secondary left, `end` ones right, the primary last; the Escape action folds into
  // the head's esc when the buttons overflow.
  const barRef = useRef<HTMLDivElement | null>(null);
  const fold = useFold(barRef, `${sheetWidth}:${actions.map((action) => action.id).join("\n")}`);
  const escAction = actions.find((action) => !action.head && isEscape(action));
  const escFolded = fold > 0 && escAction !== undefined && !escAction.primary;
  const barActions = actions.filter(
    (action) => !action.head && !(escFolded && action === escAction),
  );
  const secondary = barActions.filter((action) => !action.end && !action.primary);
  const ending = barActions.filter((action) => action.end && !action.primary);
  const primary = barActions.filter((action) => action.primary);
  const headActions = actions.filter((action) => action.head);
  const escAct = escAction?.id ?? "close";
  const showEsc = search !== "list" && (!escAction || escFolded);

  // Anchored placement.
  const rootEl = useRef<HTMLElement | null>(null);
  const placeRef = useRef<HTMLDivElement | null>(null);
  const [placement, setPlacement] = useState<Placement | null>(null);
  const composerId = anchor ? findComposer(ctx.doc) : undefined;
  const hasChildren = node.c.length > 0;
  const tallest = useRef(0);
  tallest.current = size === "md" ? Math.max(tallest.current, rows.height) : rows.height;
  useLayoutEffect(() => {
    const element = rootEl.current;
    const placeEl = placeRef.current;
    if (!anchor || size !== "md" || !element || !placeEl) {
      setPlacement((prev) => (prev === null ? prev : null));
      return undefined;
    }
    const update = () => {
      const list = listRef.current;
      const want = placeEl.offsetHeight - (list?.clientHeight ?? 0) + tallest.current;
      const next = place(
        element,
        placeEl,
        anchor,
        search === "bar",
        up,
        want,
        preview === "aside" && hasChildren,
      );
      setPlacement((prev) => (same(prev, next) ? prev : next));
    };
    update();
    const observer = new ResizeObserver(update);
    observer.observe(element);
    window.addEventListener("resize", update);
    return () => {
      observer.disconnect();
      window.removeEventListener("resize", update);
    };
  });

  // While the preview has the keys, bring the block they walk to into view, once per move.
  const focusedId =
    focus === "preview" && preview !== "none" ? findFocused(ctx.doc, node.c) : undefined;
  useEffect(() => {
    if (!focusedId) return;
    const element = rootEl.current?.querySelector<HTMLElement>(
      `[data-id="${CSS.escape(focusedId)}"]`,
    );
    element?.scrollIntoView({ block: "nearest" });
  }, [focusedId]);

  const shownCount = windowSpec
    ? windowSpec.size
    : entries.reduce((count, entry) => count + (entry.kind === "item" ? 1 : 0), 0);
  const total = num(p.total);
  const count =
    state === "loading"
      ? "…"
      : total !== undefined && total !== shownCount
        ? `${thousands(shownCount)} of ${thousands(total)}`
        : thousands(shownCount);
  const title = p.title;
  const hasTitle = title !== undefined && plainText(title) !== "";
  const tabs = records(p.tabs).filter((tab) => typeof tab.id === "string");
  const strip = fields(p.strip);
  const stripItems = records(strip?.items).filter((chip) => typeof chip.id === "string");
  const level = fields(p.level);
  const showScopes = scopes.length > 0 && search !== "bar" && (rail || !narrow);
  const cursor =
    query === undefined ? 0 : Math.max(0, Math.min(query.length, num(p.cursor) ?? query.length));
  const activeScope = scopes.find((entry) => entry.id === scope);
  const anchored = placement !== null;
  const empty = state === "ready" && rows.count === 0;
  const tabAction = actions.find((action) => action.keys.includes("tab"));
  const retry = actions.find((action) => action.id === "retry");

  const searchLine =
    query === undefined || search === "none" || search === "bar" ? null : (
      <div className="pk-search">
        <IconGlyph name="search" className="pk-sglyph" />
        {query ? (
          <span className="q">
            {query.slice(0, cursor)}
            <span className="caret" />
            {query.slice(cursor)}
          </span>
        ) : (
          <>
            <span className="caret" />
            <span className="ph">{placeholder}</span>
          </>
        )}
      </div>
    );

  const head =
    search === "list" || search === "bar" ? null : (
      <div className="pk-head">
        <span className="pk-ic">
          <IconGlyph name={str(p.icon) ?? "list"} />
        </span>
        {hasTitle ? (
          <div className="pk-title">
            <span className="t">
              <Spans text={title} />
            </span>
            {p.subtitle !== undefined && !(size === "md" && query) ? (
              <span className="sub">
                <Spans text={p.subtitle} />
              </span>
            ) : null}
          </div>
        ) : null}
        {scopes.length > 0 && narrow && !rail ? (
          <button
            type="button"
            tabIndex={-1}
            className="pk-scopebtn"
            data-pk="menu"
            onClick={(event) => {
              event.stopPropagation();
              const rect = event.currentTarget.getBoundingClientRect();
              const menu: TspMenuEntry[] = scopes.map((entry) => ({
                id: entry.id,
                label: plainText(entry.label),
                checked: entry.id === scope,
                radio: true,
              }));
              openMenu(ctx.sf, menu, rect.left, rect.bottom + 4, (picked) =>
                act("scope", picked.id),
              );
            }}
          >
            {activeScope ? <ScopeLead scope={activeScope} /> : null}
            <span>{activeScope ? plainText(activeScope.label) : "Scope"}</span>
            <IconGlyph name="chev" />
          </button>
        ) : null}
        {searchLine}
        <span className="pk-count">{count}</span>
        {headActions.length > 0 ? (
          <span className="pk-hacts">
            {headActions.map((action) => (
              <button
                key={action.id}
                type="button"
                tabIndex={-1}
                className={cx("pk-hact", action.on && "on", action.disabled && "off")}
                data-pk="act"
                data-v={action.id}
                aria-pressed={action.on}
                title={actionTitle(action)}
                onClick={(event) => {
                  event.stopPropagation();
                  if (!action.disabled) act(action.id);
                }}
              >
                {action.icon ? (
                  <IconGlyph name={action.icon} />
                ) : (
                  action.label.charAt(0).toUpperCase()
                )}
              </button>
            ))}
          </span>
        ) : null}
        {showEsc ? (
          <button
            type="button"
            tabIndex={-1}
            className="pk-esc"
            data-pk="act"
            data-v={escAct}
            title={escAction ? actionTitle(escAction) : "Close  esc"}
            onClick={(event) => {
              event.stopPropagation();
              act(escAct);
            }}
          >
            <span className="kbd">esc</span>
          </button>
        ) : null}
      </div>
    );

  let body: ReactNode;
  if (state === "loading") {
    body = (
      <div className="pk-state loading">
        {SKELETON.map((key) => (
          <div key={key} className="pk-sk" />
        ))}
      </div>
    );
  } else if (state === "error") {
    body = (
      <div className="pk-state error">
        <div className="pk-err" role="alert">
          <IconGlyph name="warn" />
          <span>
            <Spans text={p.message} />
          </span>
          {retry ? <ActionButton action={retry} act={act} /> : null}
        </div>
      </div>
    );
  } else if (empty) {
    body = (
      <div className="pk-state empty">
        <div className="pk-empty">
          {query ? (
            <>
              <span>
                No {noun} match “{query}”
              </span>
              <button
                type="button"
                tabIndex={-1}
                className="pk-btn"
                onClick={(event) => {
                  event.stopPropagation();
                  act("clear");
                }}
              >
                Clear search
              </button>
            </>
          ) : (
            <>
              <span>{p.empty !== undefined ? <Spans text={p.empty} /> : `No ${noun} yet`}</span>
              {tabAction ? <ActionButton action={tabAction} act={act} /> : null}
            </>
          )}
        </div>
      </div>
    );
  } else if (layout === "tiles") {
    body = <Tiles entries={entries} selected={selected} columns={factColumns} onRow={onRow} />;
  } else {
    body = (
      <PickerList
        rows={rows}
        layout={layout}
        windowSpec={windowSpec}
        selected={selected}
        current={current}
        hits={fields(p.hits)}
        columns={factColumns}
        arrivals={arrivals}
        rowsKey={rowsKey}
        confirm={fields(p.confirm)}
        heads={heads}
        onRow={onRow}
        act={act}
        emitRange={emitRange}
        listRef={listRef}
      />
    );
  }

  const firstIsGroup = rows.count > 0 && rows.slot(0).kind === "group";
  const colhead =
    search === "list" ||
    (heads && !firstIsGroup && state === "ready" && !empty && layout !== "tiles") ? (
      <div className="pk-colhead">
        {search === "list" ? searchLine : <span className="pk-colhead-fill" />}
        {heads ? <ColumnHeads columns={factColumns} /> : null}
      </div>
    ) : null;

  const previewPane =
    preview === "none" ? null : (
      <div
        className={cx(
          "pk-pv",
          preview === "aside" && placement?.asideLeft && "aside-l",
          focus === "preview" && "focus",
        )}
        style={preview === "aside" ? (placement?.aside ?? undefined) : undefined}
      >
        {hasChildren ? null : <span className="pk-pv-empty">Nothing to preview</span>}
        <div className="pk-pv-slot">
          <Children node={node} />
        </div>
      </div>
    );

  const rootRef = root.ref;
  return (
    <div
      {...root}
      ref={(element) => {
        rootEl.current = element;
        rootRef(element);
      }}
      title={undefined}
      data-composer={composerId}
      className={cx(
        root.className,
        `sz-${size}`,
        `lay-${layout}`,
        `pv-${preview}`,
        preview === "aside" && (!placement?.aside || !hasChildren) && "aside-off",
        current.size > 0 && "has-cur",
        !hasTitle && "no-title",
        query === undefined && "no-query",
        state !== "ready" && `st-${state}`,
        snug && "snug",
        search === "list" && "sq-list",
        search === "bar" && "sq-bar",
        search === "bar" && typeof anchor === "object" && anchor.query && "sq-held",
        search === "bar" && !!query && "filtering",
        rail && "sc-rail",
        narrow && "narrow",
        pvBelowAuto && "pv-below-auto",
        pvHide && "pv-hide",
        anchored && "at-composer",
        placement?.drop && "drop",
        up && "flow-up",
        !modal && "modeless",
        escFolded && "fold-esc",
        fold > 1 && "fold-keys",
        ...factColumns.map((column) => column.width === 0 && `h${column.index}`),
      )}
    >
      {modal && size !== "screen" ? (
        <div
          className="pk-dim"
          aria-hidden="true"
          onClick={(event) => {
            event.stopPropagation();
            act(escAct);
          }}
        />
      ) : null}
      <div ref={placeRef} className="pk-place" style={placement?.style}>
        {search === "bar" && placement?.drop ? (
          <ScopeBar
            scopes={scopes}
            scope={scope}
            query={query ?? ""}
            placeholder={placeholder}
            completion={str(p.completion)}
            held={typeof anchor === "object" && !!anchor.query}
            act={act}
          />
        ) : null}
        <div
          ref={sheetRef}
          className={`pk-sheet f-${focus}`}
          role="dialog"
          aria-modal={modal}
          aria-label={hasTitle ? plainText(title) : (str(p.placeholder) ?? noun)}
          style={{ "--pk-rows-h": `${tallest.current}px` } as CSSProperties}
        >
          {head}
          <div className="pk-body">
            {showScopes ? <Scopes scopes={scopes} scope={scope} rail={rail} act={act} /> : null}
            <div className="pk-center">
              <div className="pk-main">
                {tabs.length > 0 ? (
                  <div className={cx("pk-tabs", tabs.length <= 4 ? "seg" : "chips")}>
                    <div className="pk-tabs-in" role="tablist">
                      {tabs.map((tab) => (
                        <button
                          key={String(tab.id)}
                          type="button"
                          tabIndex={-1}
                          role="tab"
                          aria-selected={tab.id === p.tab}
                          className={cx("pk-tab", tab.id === p.tab && "on")}
                          data-pk="tab"
                          data-v={String(tab.id)}
                          onClick={(event) => {
                            event.stopPropagation();
                            act("tab", String(tab.id));
                          }}
                        >
                          <Spans text={tab.label} />
                          {num(tab.count) !== undefined ? (
                            <span className="n">{thousands(num(tab.count) ?? 0)}</span>
                          ) : null}
                        </button>
                      ))}
                    </div>
                  </div>
                ) : null}
                {colhead}
                {body}
              </div>
              {preview === "aside" ? null : previewPane}
            </div>
          </div>
          {stripItems.length > 0 ? (
            <div className="pk-strip" role="toolbar">
              {strip?.label !== undefined ? (
                <span className="pk-strip-l">
                  <Spans text={strip.label} />
                </span>
              ) : null}
              {stripItems.map((chip) => (
                <button
                  key={String(chip.id)}
                  data-v={String(chip.id)}
                  type="button"
                  tabIndex={-1}
                  className={cx(
                    "pk-schip",
                    chip.on === true && "on",
                    chip.id === strip?.selected && "sel",
                  )}
                  aria-pressed={chip.on === true}
                  onClick={(event) => {
                    event.stopPropagation();
                    act("strip", String(chip.id));
                  }}
                >
                  {chip.on === true ? <IconGlyph name="check" /> : null}
                  {typeof chip.dot === "string" ? <ChipDot token={chip.dot} /> : null}
                  <Spans text={chip.label} />
                </button>
              ))}
            </div>
          ) : null}
          {level ? <Level level={level} act={act} /> : null}
          {barActions.length > 0 ? (
            <div ref={barRef} className="pk-bar" role="toolbar">
              {secondary.map((action) => (
                <ActionButton key={action.id} action={action} act={act} />
              ))}
              <span className="pk-bar-fill" />
              {ending.map((action) => (
                <ActionButton key={action.id} action={action} act={act} />
              ))}
              {primary.map((action) => (
                <ActionButton key={action.id} action={action} act={act} />
              ))}
            </div>
          ) : null}
        </div>
        {search === "bar" && !placement?.drop ? (
          <ScopeBar
            scopes={scopes}
            scope={scope}
            query={query ?? ""}
            placeholder={placeholder}
            completion={str(p.completion)}
            held={typeof anchor === "object" && !!anchor.query}
            act={act}
          />
        ) : null}
      </div>
      {preview === "aside" ? previewPane : null}
    </div>
  );
}
