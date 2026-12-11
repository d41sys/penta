/**
 * Context menus (`actions.menu` / `actions.hold`) and hovercards, drawn in one layer above the
 * surfaces. A hovercard is an id-less node tree, drawn from a detached document that raises no
 * events.
 */

import {
  type ReactNode,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  useSyncExternalStore,
} from "react";
import { Pressable } from "../../components/ui";
import { TspDocument } from "../document";
import type { TspMenuEntry, TspPropNode, TspWireNode } from "../protocol";
import { SurfaceContext, type SurfaceContextValue } from "./context";
import { cx, NodeView } from "./node";

type MenuItem = Extract<TspMenuEntry, { id: string }>;

type Popup = { sf: string } & (
  | {
      kind: "menu";
      entries: readonly TspMenuEntry[];
      x: number;
      y: number;
      pick: (entry: MenuItem) => void;
    }
  | { kind: "hovercard"; doc: TspDocument; anchor: HTMLElement }
);

let popup: Popup | null = null;
const listeners = new Set<() => void>();

function setPopup(next: Popup | null): void {
  popup = next;
  for (const listener of [...listeners]) {
    listener();
  }
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

/** Opens a menu over surface `sf` at viewport point (x, y). */
export function openMenu(
  sf: string,
  entries: readonly TspMenuEntry[],
  x: number,
  y: number,
  pick: (entry: MenuItem) => void,
): void {
  setPopup({ sf, kind: "menu", entries, x, y, pick });
}

function closePopup(): void {
  setPopup(null);
}

let hovercardSeq = 0;

/** Gives every node of an id-less tree a fresh id under `prefix`. */
function withIds(node: TspPropNode, prefix: string, index: number): TspWireNode {
  const id = `${prefix}/${index}`;
  return {
    id,
    k: node.k,
    ...(node.p ? { p: node.p } : {}),
    ...(node.c ? { c: node.c.map((child, at) => withIds(child, id, at)) } : {}),
  };
}

/** A detached document holding one id-less tree, for drawing it outside its surface. */
function detachedDocument(tree: TspPropNode): TspDocument {
  hovercardSeq += 1;
  const root = `hc:${hovercardSeq}`;
  const doc = new TspDocument({ id: root, mode: "inline" });
  doc.applyFrame(0, [["add", `${root}/0`, root, null, withIds(tree, root, 0)]]);
  return doc;
}

/** Shows an id-less node tree next to `anchor`, over surface `sf`. */
export function openHovercard(sf: string, tree: TspPropNode, anchor: HTMLElement): void {
  if (popup?.kind === "hovercard" && popup.anchor === anchor) {
    return;
  }
  setPopup({ sf, kind: "hovercard", doc: detachedDocument(tree), anchor });
}

/** A detached document's context: no session, so its nodes raise nothing. */
function detachedContext(doc: TspDocument): SurfaceContextValue {
  return {
    doc,
    session: null,
    sf: doc.id,
    emit: () => {},
    focusTerminal: () => {},
    writeInput: () => {},
  };
}

/** Draws a detached document's root children. */
function DetachedTree({ doc }: { doc: TspDocument }): ReactNode {
  const root = doc.get(doc.id);
  return (
    <SurfaceContext.Provider value={detachedContext(doc)}>
      {root?.c.map((id) => (
        <NodeView key={id} id={id} />
      ))}
    </SurfaceContext.Provider>
  );
}

function clampInto(element: HTMLElement, x: number, y: number): { left: number; top: number } {
  const width = element.offsetWidth;
  const height = element.offsetHeight;
  return {
    left: Math.max(4, Math.min(x, window.innerWidth - width - 4)),
    top: Math.max(4, Math.min(y, window.innerHeight - height - 4)),
  };
}

/** Entries with stable keys: an item's id, a header's text, a separator after its neighbour. */
function keyedEntries(entries: readonly TspMenuEntry[]): Array<[string, TspMenuEntry]> {
  let previous = "start";
  return entries.map((entry) => {
    const key =
      typeof entry === "string"
        ? `sep:${previous}`
        : "header" in entry
          ? `header:${entry.header}`
          : `item:${entry.id}`;
    previous = key;
    return [key, entry];
  });
}

/** The ARIA role of an entry: plain, checkbox or radio (only the latter two carry aria-checked). */
function menuRole(entry: MenuItem) {
  if (entry.checked === undefined) {
    return { role: "menuitem" } as const;
  }
  return {
    role: entry.radio ? "menuitemradio" : "menuitemcheckbox",
    "aria-checked": entry.checked,
  } as const;
}

function MenuList({
  entries,
  x,
  y,
  pick,
}: {
  entries: readonly TspMenuEntry[];
  x: number;
  y: number;
  pick: (entry: MenuItem) => void;
}): ReactNode {
  const ref = useRef<HTMLDivElement | null>(null);
  const [position, setPosition] = useState({ left: x, top: y });
  const [open, setOpen] = useState<{ entry: MenuItem; x: number; y: number } | null>(null);
  useLayoutEffect(() => {
    if (ref.current) {
      setPosition(clampInto(ref.current, x, y));
    }
  }, [x, y]);
  return (
    <div ref={ref} className="sf-popup sf-menu-popup" role="menu" style={position}>
      {keyedEntries(entries).map(([key, entry]) => {
        if (typeof entry === "string") {
          return <hr key={key} className="sf-menu-sep" />;
        }
        if ("header" in entry) {
          return (
            <div key={key} className="sf-menu-header">
              {entry.header}
            </div>
          );
        }
        if (entry.hidden) {
          return null;
        }
        const disabled = entry.disabled === true || typeof entry.disabled === "string";
        const sub = entry.items && entry.items.length > 0 ? entry.items : null;
        return (
          <Pressable
            key={key}
            {...menuRole(entry)}
            className={cx(
              "sf-menu-entry",
              entry.danger && "danger",
              open?.entry === entry && "open",
            )}
            disabled={disabled}
            title={typeof entry.disabled === "string" ? entry.disabled : entry.detail}
            onMouseEnter={(event) => {
              const rect = event.currentTarget.getBoundingClientRect();
              setOpen(sub ? { entry, x: rect.right - 2, y: rect.top - 4 } : null);
            }}
            onClick={() => {
              if (!sub) {
                pick(entry);
                closePopup();
              }
            }}
          >
            <span className="sf-menu-check">{entry.checked ? (entry.radio ? "●" : "✓") : ""}</span>
            <span className="sf-menu-label">{entry.label ?? entry.id}</span>
            {entry.keys && entry.keys.length > 0 ? (
              <kbd className="sf-menu-keys">{entry.keys.join(" ")}</kbd>
            ) : null}
            {sub ? <span className="sf-menu-more">›</span> : null}
          </Pressable>
        );
      })}
      {open?.entry.items ? (
        <MenuList entries={open.entry.items} x={open.x} y={open.y} pick={pick} />
      ) : null}
    </div>
  );
}

function Hovercard({ doc, anchor }: { doc: TspDocument; anchor: HTMLElement }): ReactNode {
  const ref = useRef<HTMLDivElement | null>(null);
  const [position, setPosition] = useState<{ left: number; top: number }>({
    left: -9999,
    top: -9999,
  });
  useLayoutEffect(() => {
    if (!ref.current) {
      return;
    }
    const rect = anchor.getBoundingClientRect();
    const below = rect.bottom + 6;
    const fitsBelow = below + ref.current.offsetHeight < window.innerHeight;
    setPosition(
      clampInto(
        ref.current,
        rect.left,
        fitsBelow ? below : rect.top - ref.current.offsetHeight - 6,
      ),
    );
  }, [anchor]);
  useEffect(() => {
    const leave = (event: PointerEvent) => {
      const target = event.target;
      if (target instanceof Node && (anchor.contains(target) || ref.current?.contains(target))) {
        return;
      }
      closePopup();
    };
    document.addEventListener("pointermove", leave);
    return () => document.removeEventListener("pointermove", leave);
  }, [anchor]);
  return (
    <div ref={ref} className="sf-popup sf-hovercard" style={position}>
      <DetachedTree doc={doc} />
    </div>
  );
}

/** Draws the open menu or hovercard of surface `sf`, inside it so it reads the surface's variables. */
export function PopupLayer({ sf }: { sf: string }): ReactNode {
  const open = useSyncExternalStore(subscribe, () => popup);
  const current = open?.sf === sf ? open : null;
  useEffect(() => {
    if (current?.kind !== "menu") {
      return undefined;
    }
    const close = (event: Event) => {
      if (event instanceof KeyboardEvent && event.key !== "Escape") {
        return;
      }
      if (event.target instanceof Element && event.target.closest(".sf-menu-popup")) {
        return;
      }
      closePopup();
    };
    document.addEventListener("pointerdown", close, true);
    document.addEventListener("keydown", close, true);
    window.addEventListener("blur", closePopup);
    return () => {
      document.removeEventListener("pointerdown", close, true);
      document.removeEventListener("keydown", close, true);
      window.removeEventListener("blur", closePopup);
    };
  }, [current]);
  if (!current) {
    return null;
  }
  return current.kind === "menu" ? (
    <MenuList entries={current.entries} x={current.x} y={current.y} pick={current.pick} />
  ) : (
    <Hovercard doc={current.doc} anchor={current.anchor} />
  );
}
