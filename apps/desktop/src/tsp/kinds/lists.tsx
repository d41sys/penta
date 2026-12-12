/** List kinds: https://docs.stencil.so/tern/elements/lists.html */

import {
  type CSSProperties,
  createContext,
  type MouseEvent,
  type ReactNode,
  useCallback,
  useContext,
  useLayoutEffect,
  useRef,
  useState,
} from "react";
import type { TspNodeRecord } from "../document";
import type { TspNodeEvent } from "../protocol";
import { useNode, useSurface } from "../view/context";
import { Children, cx, type KindView, type KindViewProps, num, str } from "../view/node";
import { plainText, Spans } from "../view/spans";
import { IconGlyph, KeyCaps } from "./icons";
import { filterRanges, revealOffset } from "./listModel";
import { Marked } from "./marked";
import { MenuView } from "./menu";
import { PickerView } from "./picker";
import "../styles/lists.css";
import { Pressable } from "../../components/ui";

/** Past this many `item` children a list virtualizes its rows. */
const VIRTUAL_MIN = 200;
/** Rows drawn past each edge of a virtual list's view. */
const OVERSCAN = 8;
/** A row's height before one is measured: one 13px line at 1.5 plus 6px. */
const ROW_ESTIMATE = 26;

interface ListState {
  id: string;
  selected: string | undefined;
  filter: string;
}

/** The list an `item` sits in (its parent), for selection, filter marks and event ids. */
const ListContext = createContext<ListState | null>(null);

/** `max`: `{lines = n}` rows of `--sf-row`, or a fraction of the window height. */
function listMax(max: unknown): string | undefined {
  if (typeof max === "number") {
    return max > 0 ? `${max * 100}vh` : undefined;
  }
  const lines = max && typeof max === "object" && "lines" in max ? num(max.lines) : undefined;
  return lines !== undefined && lines > 0 ? `calc(${lines} * var(--sf-row))` : undefined;
}

/** The nearest element scrolling vertically from `element` up (the document's when none). */
function scrollParent(element: HTMLElement): HTMLElement | null {
  for (let at = element.parentElement; at; at = at.parentElement) {
    const overflow = getComputedStyle(at).overflowY;
    if (overflow === "auto" || overflow === "scroll") {
      return at;
    }
  }
  return null;
}

/** Select on click, activate on double-click; nothing for a disabled row or a link click. */
function rowHandlers(
  emit: (event: TspNodeEvent) => void,
  id: string,
  item: string,
  disabled: boolean,
) {
  return {
    onClick: (event: MouseEvent<HTMLElement>) => {
      const link = event.target instanceof Element && event.target.closest("a");
      if (disabled || event.detail > 1 || link) return;
      event.stopPropagation();
      emit({ ev: "select", id, item });
    },
    onDoubleClick: (event: MouseEvent<HTMLElement>) => {
      if (disabled) return;
      event.stopPropagation();
      emit({ ev: "activate", id, item });
    },
  };
}

/** An item's parts: icon, label (filter hits marked), detail, value, keycaps. */
function ItemParts({ p, filter }: { p: Readonly<Record<string, unknown>>; filter: string }) {
  const icon = str(p.icon);
  const value = plainText(p.value);
  const hint = Array.isArray(p.hint) && p.hint.length > 0;
  return (
    <>
      <IconGlyph name={icon} className={cx("sf-item-ic", !icon && "sf-hidden")} />
      <span className="sf-item-label">
        <Marked text={p.label} ranges={filterRanges(plainText(p.label), filter)} />
      </span>
      <span className="sf-item-detail">
        <Spans text={p.detail} />
      </span>
      <span className={cx("sf-item-value", !value && "sf-hidden")}>
        <Spans text={p.value} />
      </span>
      {hint ? (
        <KeyCaps keys={p.hint} className="sf-item-hint" />
      ) : (
        <span className="sf-item-hint kbds sf-hidden" />
      )}
    </>
  );
}

function ItemView({ node, root }: KindViewProps): ReactNode {
  const { emit } = useSurface();
  const list = useContext(ListContext);
  const inList = list?.id === node.parent ? list : null;
  const disabled = node.p.disabled === true;
  const selected = inList?.selected === node.id;
  const handlers = rowHandlers(emit, inList?.id ?? node.id, node.id, disabled);
  const option = inList ? { role: "option", "aria-selected": selected } : {};
  return (
    <Pressable
      tabIndex={-1}
      {...root}
      {...option}
      className={cx(root.className, selected && "sel", disabled && "off")}
      aria-disabled={disabled || undefined}
      onClick={root.onClick ?? handlers.onClick}
      onDoubleClick={root.onDoubleClick ?? handlers.onDoubleClick}
    >
      <ItemParts p={node.p} filter={inList?.filter ?? ""} />
    </Pressable>
  );
}

/** A virtual list's row: the child's item props drawn without mounting the node. */
function VirtualRow({ id, list, top }: { id: string; list: ListState; top: number }) {
  const { emit } = useSurface();
  const node = useNode(id);
  if (!node) return null;
  const disabled = node.p.disabled === true;
  const selected = list.selected === id;
  const tone = str(node.p.tone);
  return (
    <Pressable
      tabIndex={-1}
      className={cx("sf sf-item", selected && "sel", disabled && "off")}
      role="option"
      data-item={id}
      data-tone={tone}
      aria-selected={selected}
      aria-disabled={disabled || undefined}
      style={{ top }}
      {...rowHandlers(emit, list.id, id, disabled)}
    >
      <ItemParts p={node.p} filter={list.filter} />
    </Pressable>
  );
}

/** Draws only the rows near the view; the others' space is kept as padding. */
function VirtualRows({ node, list }: { node: TspNodeRecord; list: ListState }) {
  const slotRef = useRef<HTMLDivElement | null>(null);
  const [rowHeight, setRowHeight] = useState(ROW_ESTIMATE);
  const [span, setSpan] = useState({ from: 0, to: 40 });
  const count = node.c.length;

  useLayoutEffect(() => {
    const slot = slotRef.current;
    if (!slot) return undefined;
    const measure = () => {
      const slotTop = slot.getBoundingClientRect().top;
      const scroller = scrollParent(slot);
      const view = scroller?.getBoundingClientRect() ?? { top: 0, bottom: window.innerHeight };
      const from = Math.floor((view.top - slotTop) / rowHeight) - OVERSCAN;
      const to = Math.ceil((view.bottom - slotTop) / rowHeight) + OVERSCAN;
      const next = {
        from: Math.max(0, Math.min(count, from)),
        to: Math.max(0, Math.min(count, to)),
      };
      setSpan((prev) => (prev.from === next.from && prev.to === next.to ? prev : next));
    };
    measure();
    document.addEventListener("scroll", measure, true);
    const observer = new ResizeObserver(measure);
    observer.observe(slot);
    return () => {
      document.removeEventListener("scroll", measure, true);
      observer.disconnect();
    };
  }, [rowHeight, count]);

  // Rows share the tallest drawn row's height (a stylesheet may make rows taller).
  useLayoutEffect(() => {
    let tallest = 0;
    for (const row of slotRef.current?.children ?? []) {
      if (row instanceof HTMLElement) tallest = Math.max(tallest, row.offsetHeight);
    }
    if (tallest > 0 && tallest !== rowHeight) setRowHeight(tallest);
  });

  const ids = node.c.slice(span.from, span.to);
  return (
    <div ref={slotRef} className="sf-list-slot" style={{ height: count * rowHeight }}>
      {ids.map((id, index) => (
        <VirtualRow key={id} id={id} list={list} top={(span.from + index) * rowHeight} />
      ))}
    </div>
  );
}

function ListView({ node, root }: KindViewProps): ReactNode {
  const { doc } = useSurface();
  const p = node.p;
  const max = listMax(p.max);
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const list: ListState = {
    id: node.id,
    selected: str(p.selected),
    filter: str(p.filter) ?? "",
  };
  const virtual =
    p.virtual === true ||
    (node.c.length > VIRTUAL_MIN && node.c.every((id) => doc.get(id)?.k === "item"));
  const empty = node.c.length === 0;
  const index = list.selected ? node.c.indexOf(list.selected) : -1;

  // Keep the selection in view of the list's own scroller (only when `max` caps it).
  useLayoutEffect(() => {
    const scroller = scrollRef.current;
    if (!max || !scroller || index < 0) return;
    const slot = scroller.firstElementChild;
    let top: number;
    let height: number;
    if (virtual) {
      const row = slot?.firstElementChild;
      height = row instanceof HTMLElement ? row.offsetHeight : ROW_ESTIMATE;
      top = index * height;
    } else {
      const row = slot?.children[index];
      if (!(row instanceof HTMLElement)) return;
      top = row.offsetTop;
      height = row.offsetHeight;
    }
    scroller.scrollTop = revealOffset(scroller.scrollTop, scroller.clientHeight, top, height);
  }, [index, max, virtual]);

  return (
    <div
      {...root}
      className={cx(root.className, virtual && "virtual")}
      role="listbox"
      style={{ ...root.style, ...(max ? { "--sf-list-max": max } : {}) } as CSSProperties}
    >
      <div ref={scrollRef} className={cx("sf-list-scroll", max && "max", empty && "sf-hidden")}>
        {virtual ? (
          <VirtualRows node={node} list={list} />
        ) : (
          <div className="sf-list-slot">
            <ListContext.Provider value={list}>
              <Children node={node} />
            </ListContext.Provider>
          </div>
        )}
      </div>
      <div className={cx("sf-list-empty", (!empty || p.empty === undefined) && "sf-hidden")}>
        <Spans text={p.empty} />
      </div>
    </div>
  );
}

function TabsView({ node, root }: KindViewProps): ReactNode {
  const { emit } = useSurface();
  const stripRef = useRef<HTMLElement | null>(null);
  const items = Array.isArray(node.p.items)
    ? node.p.items.filter(
        (item): item is { id: string; label?: unknown } =>
          !!item && typeof item === "object" && typeof item.id === "string",
      )
    : [];
  const active = str(node.p.active);
  const rootRef = root.ref;
  const ref = useCallback(
    (element: HTMLElement | null) => {
      stripRef.current = element;
      rootRef(element);
    },
    [rootRef],
  );

  // A strip a sheet lets scroll sideways keeps the active tab in view, inside its scroll-padding.
  useLayoutEffect(() => {
    const strip = stripRef.current;
    const tab = active
      ? strip?.querySelector<HTMLElement>(`.sf-tab[data-tab="${CSS.escape(active)}"]`)
      : null;
    if (!strip || !tab || strip.scrollWidth <= strip.clientWidth) return;
    const style = getComputedStyle(strip);
    const padStart = Number.parseFloat(style.scrollPaddingLeft) || 0;
    const padEnd = Number.parseFloat(style.scrollPaddingRight) || 0;
    const left = tab.offsetLeft - strip.offsetLeft - padStart;
    const right = tab.offsetLeft - strip.offsetLeft + tab.offsetWidth + padEnd;
    if (left < strip.scrollLeft) strip.scrollLeft = left;
    else if (right > strip.scrollLeft + strip.clientWidth) {
      strip.scrollLeft = right - strip.clientWidth;
    }
  }, [active]);

  return (
    <div
      {...root}
      ref={ref}
      className={cx(root.className, node.p.variant === "segmented" && "seg")}
      role="tablist"
    >
      {items.map((item) => {
        const on = item.id === active;
        return (
          <Pressable
            key={item.id}
            tabIndex={-1}
            className={cx("sf-tab", on && "on")}
            role="tab"
            aria-selected={on}
            data-tab={item.id}
            onClick={(event) => {
              event.stopPropagation();
              emit({ ev: "select", id: node.id, item: item.id });
            }}
          >
            <Spans text={item.label} />
          </Pressable>
        );
      })}
    </div>
  );
}

export const LISTS_VIEWS: Record<string, KindView> = {
  list: ListView,
  item: ItemView,
  tabs: TabsView,
  menu: MenuView,
  picker: PickerView,
};
