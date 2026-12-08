import { type ReactNode, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { useFlipIndicator } from "../lib/useFlipSlide";
import { RuneKeybind } from "./RunePrimitives";

export type ContextMenuEntry =
  | {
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
    }
  | {
      type: "sep";
      id: string;
    };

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

type ContextMenuItemEntry = Extract<ContextMenuEntry, { type: "item" }>;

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
  pad = 8,
): { left: number; top: number } {
  const maxLeft = Math.max(pad, viewportW - width - pad);
  const maxTop = Math.max(pad, viewportH - height - pad);
  return {
    left: Math.max(pad, Math.min(x, maxLeft)),
    top: Math.max(pad, Math.min(y, maxTop)),
  };
}

/**
 * Rune-styled native right-click menu with GPU FLIP gliding highlight,
 * viewport clamping, WAI-ARIA keyboard navigation, and Escape/click-away dismissal.
 */
export function ContextMenu({ menu, onClose }: Props) {
  const menuRef = useRef<HTMLDivElement | null>(null);
  const sliderRef = useRef<HTMLSpanElement | null>(null);
  const itemRefs = useRef<Map<string, HTMLButtonElement>>(new Map());
  const prevFocusRef = useRef<HTMLElement | null>(null);
  const activeIdRef = useRef<string | null>(null);
  const [activeId, setActiveId] = useState<string | null>(null);
  const [pos, setPos] = useState<{ left: number; top: number }>({ left: 0, top: 0 });

  const enabledItems = useMemo<ContextMenuItemEntry[]>(
    () =>
      menu
        ? menu.entries.filter(
            (entry): entry is ContextMenuItemEntry => entry.type === "item" && !entry.disabled,
          )
        : [],
    [menu],
  );

  activeIdRef.current = activeId;

  useLayoutEffect(() => {
    if (!menu) {
      setActiveId(null);
      return;
    }
    if (typeof document !== "undefined" && document.activeElement instanceof HTMLElement) {
      prevFocusRef.current = document.activeElement;
    }
    const firstId = enabledItems[0]?.id ?? null;
    setActiveId(firstId);
    const el = menuRef.current;
    const rect = el?.getBoundingClientRect();
    const width = rect && rect.width > 0 ? rect.width : el?.offsetWidth || 232;
    const height = rect && rect.height > 0 ? rect.height : el?.offsetHeight || 240;
    setPos(clampMenuPosition(menu.x, menu.y, width, height, window.innerWidth, window.innerHeight));
    if (firstId) {
      itemRefs.current.get(firstId)?.focus();
    } else {
      el?.focus();
    }
  }, [menu, enabledItems]);

  const activeEntry = menu?.entries.find((e) => e.type === "item" && e.id === activeId);
  const isDangerHover = activeEntry?.type === "item" && Boolean(activeEntry.danger);

  useFlipIndicator(menuRef, sliderRef, {
    activeKey: menu && activeId ? `${menu.x}:${menu.y}:${activeId}` : null,
    getTarget: () => (activeId ? (itemRefs.current.get(activeId) ?? null) : null),
    duration: 190,
    fullWidthInset: 4,
  });

  useEffect(() => {
    if (!menu) {
      return;
    }
    const focusEntry = (entry: ContextMenuItemEntry | undefined) => {
      if (!entry) {
        return;
      }
      setActiveId(entry.id);
      itemRefs.current.get(entry.id)?.focus();
    };
    const closeAndRestoreFocus = () => {
      onClose();
      prevFocusRef.current?.focus();
    };
    const onPointerDown = (e: MouseEvent) => {
      if (
        menuRef.current &&
        e.target instanceof Node &&
        !menuRef.current.contains(e.target) &&
        !menu.trigger?.element.contains(e.target)
      ) {
        onClose();
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        closeAndRestoreFocus();
        return;
      }
      if (e.key === "Tab") {
        e.preventDefault();
        closeAndRestoreFocus();
        return;
      }
      if (enabledItems.length === 0) {
        return;
      }
      if ((e.metaKey || e.ctrlKey) && !e.shiftKey && !e.altKey) {
        const shortcut = enabledItems.find((entry) => entry.shortcutKey === e.key.toLowerCase());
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
      const currentIdx = enabledItems.findIndex((item) => item.id === activeIdRef.current);
      if (e.key === "ArrowDown") {
        e.preventDefault();
        const nextIdx = currentIdx === -1 ? 0 : (currentIdx + 1) % enabledItems.length;
        focusEntry(enabledItems[nextIdx]);
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        const prevIdx =
          currentIdx === -1
            ? enabledItems.length - 1
            : (currentIdx - 1 + enabledItems.length) % enabledItems.length;
        focusEntry(enabledItems[prevIdx]);
      } else if (e.key === "Home") {
        e.preventDefault();
        focusEntry(enabledItems[0]);
      } else if (e.key === "End") {
        e.preventDefault();
        focusEntry(enabledItems[enabledItems.length - 1]);
      } else if (e.key === "Enter" || e.key === " ") {
        const target = currentIdx >= 0 ? enabledItems[currentIdx] : undefined;
        if (target) {
          e.preventDefault();
          if (menu.trigger) closeAndRestoreFocus();
          else onClose();
          target.onSelect();
        }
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
  }, [menu, enabledItems, onClose]);

  if (!menu) {
    return null;
  }

  const focusableId = activeId ?? enabledItems[0]?.id ?? null;

  return (
    <div
      ref={menuRef}
      role="menu"
      tabIndex={-1}
      aria-label={menu.trigger?.label ?? "Context menu"}
      className={`tern-ctx-menu${menu.trigger ? " workspace-switcher-menu" : ""}`}
      style={{ left: pos.left, top: pos.top }}
      onContextMenu={(e) => e.preventDefault()}
    >
      <span
        ref={sliderRef}
        aria-hidden="true"
        className={`tern-list-slider ${isDangerHover ? "danger" : ""}`}
      />
      {menu.entries.map((entry) => {
        if (entry.type === "sep") {
          return <hr key={entry.id} className="tern-ctx-sep" />;
        }
        return (
          <button
            key={entry.id}
            ref={(node) => {
              if (node) {
                itemRefs.current.set(entry.id, node);
              } else {
                itemRefs.current.delete(entry.id);
              }
            }}
            type="button"
            role="menuitem"
            title={entry.title}
            disabled={entry.disabled}
            aria-disabled={entry.disabled ? true : undefined}
            tabIndex={entry.disabled ? -1 : entry.id === focusableId ? 0 : -1}
            className={`tern-ctx-item ${entry.danger ? "danger" : ""} ${activeId === entry.id ? "highlighted" : ""}`}
            onMouseEnter={() => {
              if (!entry.disabled) {
                setActiveId(entry.id);
              }
            }}
            onFocus={() => {
              if (!entry.disabled) {
                setActiveId(entry.id);
              }
            }}
            onClick={() => {
              if (entry.disabled) {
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
            {entry.shortcut && <RuneKeybind shortcut={entry.shortcut} variant="ghost" />}
          </button>
        );
      })}
    </div>
  );
}
