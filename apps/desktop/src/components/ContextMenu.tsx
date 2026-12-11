import {
  type ReactNode,
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { createPortal } from "react-dom";
import { menuHost, placeAnchoredMenu } from "../lib/anchoredMenu";
import { useFlipIndicator } from "../lib/useFlipSlide";
import { AltArrowDownIcon } from "./PentaIcons";
import { RuneKeybind } from "./RunePrimitives";
import { Pressable } from "./ui";

type MenuItem = {
  type: "item";
  id: string;
  label: string;
  title?: string;
  icon?: ReactNode;
  shortcut?: string;
  shortcutKey?: string;
  danger?: boolean;
  disabled?: boolean;
  onSelect: () => void;
};

type MenuSep = { type: "sep"; id: string };

/**
 * One row of a menu: an action, a separator, or a submenu that opens to the side (hover,
 * click, ArrowRight or Enter; ArrowLeft or Escape closes it). Submenus nest one level deep.
 */
export type ContextMenuEntry =
  | MenuItem
  | MenuSep
  | {
      type: "submenu";
      id: string;
      label: string;
      icon?: ReactNode;
      disabled?: boolean;
      entries: Array<MenuItem | MenuSep>;
    };

type MenuSubmenu = Extract<ContextMenuEntry, { type: "submenu" }>;
type MenuRow = MenuItem | MenuSubmenu;

/**
 * An open menu: at the pointer (`x`, `y`) for a right-click, or under `trigger` (4px off its edge,
 * flipped above when it does not fit) for a menu a button opens.
 */
export interface ContextMenuState {
  x: number;
  y: number;
  entries: ContextMenuEntry[];
  trigger?: { element: HTMLElement; label: string };
}

interface Props {
  menu: ContextMenuState | null;
  onClose: () => void;
}

/** Closest a menu comes to the window edge; a menu taller than the window scrolls inside. */
const VIEWPORT_PAD = 8;
/** The menu's padding plus border: a submenu's first row lines up with the row that opened it. */
const PANEL_INSET = 5;

/**
 * Clamp floating menu coordinates so the rendered menu stays inside the viewport.
 */
export function clampMenuPosition(
  x: number,
  y: number,
  width: number,
  height: number,
  viewportW: number,
  viewportH: number,
  pad = VIEWPORT_PAD,
): { left: number; top: number } {
  const maxLeft = Math.max(pad, viewportW - width - pad);
  const maxTop = Math.max(pad, viewportH - height - pad);
  return {
    left: Math.max(pad, Math.min(x, maxLeft)),
    top: Math.max(pad, Math.min(y, maxTop)),
  };
}

const enabledRows = (entries: ContextMenuEntry[]) =>
  entries.filter((e): e is MenuRow => e.type !== "sep" && !e.disabled);

/** The row an arrow/Home/End key moves to from `currentId` (wrapping; from none: first or last). */
function stepRow(rows: MenuRow[], currentId: string | null, key: string): MenuRow | undefined {
  const idx = rows.findIndex((r) => r.id === currentId);
  if (key === "Home") return rows[0];
  if (key === "End") return rows[rows.length - 1];
  if (key === "ArrowDown") return rows[idx === -1 ? 0 : (idx + 1) % rows.length];
  return rows[idx === -1 ? rows.length - 1 : (idx - 1 + rows.length) % rows.length];
}

/**
 * Rune-styled native right-click menu with GPU FLIP gliding highlight, side submenus,
 * viewport clamping (scrolling inside when taller than the window), WAI-ARIA keyboard
 * navigation, and Escape/click-away dismissal.
 */
export function ContextMenu({ menu, onClose }: Props) {
  const menuRef = useRef<HTMLDivElement | null>(null);
  const subRef = useRef<HTMLDivElement | null>(null);
  const sliderRef = useRef<HTMLSpanElement | null>(null);
  const subSliderRef = useRef<HTMLSpanElement | null>(null);
  const itemRefs = useRef<Map<string, HTMLButtonElement>>(new Map());
  const prevFocusRef = useRef<HTMLElement | null>(null);
  const [activeId, setActiveId] = useState<string | null>(null);
  // The open submenu; `subActiveId` is set while the keyboard or pointer is inside it.
  const [subId, setSubId] = useState<string | null>(null);
  const [subActiveId, setSubActiveId] = useState<string | null>(null);
  const [pos, setPos] = useState({ left: 0, top: 0, maxHeight: 0 });
  const [subPos, setSubPos] = useState({ left: 0, top: 0, maxHeight: 0 });

  const rows = useMemo(() => (menu ? enabledRows(menu.entries) : []), [menu]);
  const sub = useMemo(
    () =>
      menu?.entries.find((e): e is MenuSubmenu => e.type === "submenu" && e.id === subId) ?? null,
    [menu, subId],
  );
  const subRows = useMemo(() => (sub ? enabledRows(sub.entries) : []), [sub]);

  const focusRow = useCallback((id: string | undefined) => {
    if (id) itemRefs.current.get(id)?.focus();
  }, []);

  useLayoutEffect(() => {
    setSubId(null);
    setSubActiveId(null);
    if (!menu) {
      setActiveId(null);
      return;
    }
    if (typeof document !== "undefined" && document.activeElement instanceof HTMLElement) {
      prevFocusRef.current = document.activeElement;
    }
    const firstId = rows[0]?.id ?? null;
    setActiveId(firstId);
    const el = menuRef.current;
    // Layout sizes, not the bounding box: the entrance animation scales the menu.
    const width = el?.offsetWidth || 232;
    const height = el ? el.scrollHeight + el.offsetHeight - el.clientHeight : 240;
    const viewport = { width: window.innerWidth, height: window.innerHeight };
    const maxHeight = viewport.height - 2 * VIEWPORT_PAD;
    if (menu.trigger) {
      const placed = placeAnchoredMenu(
        menu.trigger.element.getBoundingClientRect(),
        { width, height },
        viewport,
      );
      // Below, a long list (every workspace) runs past the dropdown cap to the window edge.
      const room =
        placed.placement === "bottom"
          ? viewport.height - placed.top - VIEWPORT_PAD
          : placed.maxHeight;
      setPos({ left: placed.left, top: placed.top, maxHeight: room });
    } else {
      const fitted = Math.min(height, maxHeight);
      setPos({
        ...clampMenuPosition(menu.x, menu.y, width, fitted, viewport.width, viewport.height),
        maxHeight,
      });
    }
    if (firstId) {
      focusRow(firstId);
    } else {
      el?.focus();
    }
  }, [menu, rows, focusRow]);

  // Beside the row that opened it: right of the menu, left when there is no room.
  useLayoutEffect(() => {
    const row = subId ? itemRefs.current.get(subId) : undefined;
    const panel = subRef.current;
    const parent = menuRef.current;
    if (!row || !panel || !parent) return;
    const rowRect = row.getBoundingClientRect();
    const parentRect = parent.getBoundingClientRect();
    const width = panel.offsetWidth;
    const height = panel.scrollHeight + panel.offsetHeight - panel.clientHeight;
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    const right = parentRect.right + 2;
    const left = right + width <= vw - VIEWPORT_PAD ? right : parentRect.left - width - 2;
    const maxHeight = vh - 2 * VIEWPORT_PAD;
    setSubPos({
      ...clampMenuPosition(
        left,
        rowRect.top - PANEL_INSET,
        width,
        Math.min(height, maxHeight),
        vw,
        vh,
      ),
      maxHeight,
    });
  }, [subId]);

  const activeEntry = rows.find((r) => r.id === activeId);
  const subActiveEntry = subRows.find((r) => r.id === subActiveId);

  useFlipIndicator(menuRef, sliderRef, {
    activeKey: menu && activeId ? `${menu.x}:${menu.y}:${activeId}` : null,
    getTarget: () => (activeId ? (itemRefs.current.get(activeId) ?? null) : null),
    duration: 190,
    fullWidthInset: 4,
  });

  useFlipIndicator(subRef, subSliderRef, {
    activeKey: subId && subActiveId ? `${subId}:${subActiveId}` : null,
    getTarget: () => (subActiveId ? (itemRefs.current.get(subActiveId) ?? null) : null),
    duration: 190,
    fullWidthInset: 4,
  });

  const openSub = useCallback(
    (entry: MenuSubmenu, focusFirst: boolean) => {
      setSubId(entry.id);
      const first = enabledRows(entry.entries)[0];
      if (focusFirst && first) {
        setSubActiveId(first.id);
        // The panel mounts this render; focus once it exists.
        requestAnimationFrame(() => focusRow(first.id));
      } else {
        setSubActiveId(null);
      }
    },
    [focusRow],
  );

  const closeSub = useCallback(() => {
    const id = subId;
    setSubId(null);
    setSubActiveId(null);
    if (id) {
      setActiveId(id);
      focusRow(id);
    }
  }, [subId, focusRow]);

  useEffect(() => {
    if (!menu) {
      return;
    }
    const closeAndRestoreFocus = () => {
      onClose();
      prevFocusRef.current?.focus();
    };
    const select = (item: MenuItem) => {
      if (menu.trigger) closeAndRestoreFocus();
      else onClose();
      item.onSelect();
    };
    const onPointerDown = (e: MouseEvent) => {
      if (
        e.target instanceof Node &&
        !menuRef.current?.contains(e.target) &&
        !subRef.current?.contains(e.target) &&
        !menu.trigger?.element.contains(e.target)
      ) {
        onClose();
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      const inSub = sub !== null && subActiveId !== null;
      if (e.key === "Escape" || (inSub && e.key === "ArrowLeft")) {
        e.preventDefault();
        if (inSub || (sub && e.key === "Escape")) closeSub();
        else closeAndRestoreFocus();
        return;
      }
      if (e.key === "Tab") {
        e.preventDefault();
        closeAndRestoreFocus();
        return;
      }
      if ((e.metaKey || e.ctrlKey) && !e.shiftKey && !e.altKey) {
        const key = e.key.toLowerCase();
        const shortcut = menu.entries
          .flatMap((entry) => (entry.type === "submenu" ? entry.entries : [entry]))
          .find((r): r is MenuItem => r.type === "item" && !r.disabled && r.shortcutKey === key);
        if (shortcut) {
          e.preventDefault();
          e.stopPropagation();
          if (!e.repeat) {
            onClose();
            shortcut.onSelect();
          }
          return;
        }
      }
      const list = inSub ? subRows : rows;
      if (list.length === 0) {
        return;
      }
      const current = inSub ? subActiveId : activeId;
      const entry = list.find((r) => r.id === current);
      if (e.key === "ArrowDown" || e.key === "ArrowUp" || e.key === "Home" || e.key === "End") {
        e.preventDefault();
        const next = stepRow(list, current, e.key);
        if (!next) return;
        if (inSub) {
          setSubActiveId(next.id);
        } else {
          setActiveId(next.id);
          if (sub) setSubId(null);
        }
        focusRow(next.id);
      } else if (e.key === "ArrowRight" && entry?.type === "submenu") {
        e.preventDefault();
        openSub(entry, true);
      } else if (e.key === "Enter" || e.key === " ") {
        if (!entry) return;
        e.preventDefault();
        if (entry.type === "submenu") openSub(entry, true);
        else select(entry);
      }
    };
    const onBlur = () => onClose();
    window.addEventListener("mousedown", onPointerDown, true);
    window.addEventListener("keydown", onKeyDown, true);
    window.addEventListener("blur", onBlur);
    return () => {
      window.removeEventListener("mousedown", onPointerDown, true);
      window.removeEventListener("keydown", onKeyDown, true);
      window.removeEventListener("blur", onBlur);
    };
  }, [menu, rows, subRows, sub, activeId, subActiveId, onClose, closeSub, openSub, focusRow]);

  if (!menu) {
    return null;
  }

  const focusableId = activeId ?? rows[0]?.id ?? null;

  const renderEntry = (entry: ContextMenuEntry, inSub: boolean) => {
    if (entry.type === "sep") {
      return <hr key={entry.id} className="tern-ctx-sep" />;
    }
    const isSub = entry.type === "submenu";
    const highlighted = inSub ? subActiveId === entry.id : activeId === entry.id;
    const focusable = inSub ? subActiveId === entry.id : entry.id === focusableId;
    return (
      <Pressable
        key={entry.id}
        ref={(node) => {
          if (node) {
            itemRefs.current.set(entry.id, node);
          } else {
            itemRefs.current.delete(entry.id);
          }
        }}
        role="menuitem"
        title={isSub ? undefined : entry.title}
        disabled={entry.disabled}
        aria-disabled={entry.disabled ? true : undefined}
        aria-haspopup={isSub ? "menu" : undefined}
        aria-expanded={isSub ? subId === entry.id : undefined}
        tabIndex={entry.disabled || !focusable ? -1 : 0}
        className={`tern-ctx-item ${!isSub && entry.danger ? "danger" : ""} ${highlighted ? "highlighted" : ""}`}
        onMouseEnter={() => {
          if (entry.disabled) return;
          if (inSub) {
            setSubActiveId(entry.id);
            return;
          }
          setActiveId(entry.id);
          if (isSub) openSub(entry, false);
          else if (subId) setSubId(null);
        }}
        onFocus={() => {
          if (entry.disabled) return;
          if (inSub) setSubActiveId(entry.id);
          else setActiveId(entry.id);
        }}
        onClick={() => {
          if (entry.disabled) return;
          if (isSub) {
            openSub(entry, true);
            return;
          }
          onClose();
          menu.trigger?.element.focus();
          entry.onSelect();
        }}
      >
        <span className="tern-ctx-main">
          {entry.icon && <span className="tern-ctx-icon">{entry.icon}</span>}
          <span>{entry.label}</span>
        </span>
        {isSub ? (
          <AltArrowDownIcon size={13} className="tern-ctx-sub-chevron" aria-hidden="true" />
        ) : (
          entry.shortcut && <RuneKeybind shortcut={entry.shortcut} variant="ghost" />
        )}
      </Pressable>
    );
  };

  const danger = (e: MenuRow | undefined) => e?.type === "item" && Boolean(e.danger);

  // Out of the tile: a menu inside one would be placed against the tile (its `container-type`
  // makes it the containing block of `position: fixed`), not the window. Into an open modal
  // dialog, though, or the inert page around it eats the clicks.
  const node = (
    <>
      <div
        ref={menuRef}
        role="menu"
        tabIndex={-1}
        aria-label={menu.trigger?.label ?? "Context menu"}
        className={`tern-ctx-menu${menu.trigger ? " workspace-switcher-menu" : ""}`}
        style={{ left: pos.left, top: pos.top, maxHeight: pos.maxHeight || undefined }}
        onContextMenu={(e) => e.preventDefault()}
      >
        <span
          ref={sliderRef}
          aria-hidden="true"
          className={`tern-list-slider ${danger(activeEntry) ? "danger" : ""}`}
        />
        {menu.entries.map((entry) => renderEntry(entry, false))}
      </div>
      {sub && (
        <div
          ref={subRef}
          role="menu"
          tabIndex={-1}
          aria-label={sub.label}
          className="tern-ctx-menu"
          style={{ left: subPos.left, top: subPos.top, maxHeight: subPos.maxHeight || undefined }}
          onContextMenu={(e) => e.preventDefault()}
        >
          <span
            ref={subSliderRef}
            aria-hidden="true"
            className={`tern-list-slider ${danger(subActiveEntry) ? "danger" : ""}`}
          />
          {sub.entries.map((entry) => renderEntry(entry, true))}
        </div>
      )}
    </>
  );
  return typeof document === "undefined"
    ? node
    : createPortal(node, menuHost(menu.trigger?.element, document));
}
