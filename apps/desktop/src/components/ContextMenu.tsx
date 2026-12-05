import { type ReactNode, useEffect, useLayoutEffect, useRef, useState } from "react";
import { useFlipIndicator } from "../lib/useFlipSlide";
import { RuneKeybind } from "./RunePrimitives";

export type ContextMenuEntry =
  | {
      type: "item";
      id: string;
      label: string;
      icon?: ReactNode;
      shortcut?: string;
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
}

interface Props {
  menu: ContextMenuState | null;
  onClose: () => void;
}

/**
 * Rune-styled native right-click menu with GPU FLIP gliding hover highlight,
 * viewport clamping, and Escape/click-away dismissal.
 */
export function ContextMenu({ menu, onClose }: Props) {
  const menuRef = useRef<HTMLDivElement | null>(null);
  const sliderRef = useRef<HTMLSpanElement | null>(null);
  const itemRefs = useRef<Map<string, HTMLButtonElement>>(new Map());
  const [hoveredId, setHoveredId] = useState<string | null>(null);
  const [pos, setPos] = useState<{ left: number; top: number }>({ left: 0, top: 0 });

  useLayoutEffect(() => {
    if (!menu) {
      setHoveredId(null);
      return;
    }
    setHoveredId(null);
    const el = menuRef.current;
    const width = el?.offsetWidth ?? 232;
    const height = el?.offsetHeight ?? 240;
    const pad = 8;
    const left = Math.max(pad, Math.min(menu.x, window.innerWidth - width - pad));
    const top = Math.max(pad, Math.min(menu.y, window.innerHeight - height - pad));
    setPos({ left, top });
  }, [menu]);

  const hoveredEntry = menu?.entries.find((e) => e.type === "item" && e.id === hoveredId);
  const isDangerHover = hoveredEntry?.type === "item" && Boolean(hoveredEntry.danger);

  useFlipIndicator(menuRef, sliderRef, {
    activeKey: menu && hoveredId ? `${menu.x}:${menu.y}:${hoveredId}` : null,
    getTarget: () => (hoveredId ? (itemRefs.current.get(hoveredId) ?? null) : null),
    duration: 190,
    fullWidthInset: 4,
  });

  useEffect(() => {
    if (!menu) {
      return;
    }
    const onPointerDown = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) {
        onClose();
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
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
  }, [menu, onClose]);

  if (!menu) {
    return null;
  }

  return (
    <div
      ref={menuRef}
      role="menu"
      aria-label="Context menu"
      className="tern-ctx-menu"
      style={{ left: pos.left, top: pos.top }}
      onContextMenu={(e) => e.preventDefault()}
      onMouseLeave={() => setHoveredId(null)}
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
            disabled={entry.disabled}
            className={`tern-ctx-item ${entry.danger ? "danger" : ""} ${hoveredId === entry.id ? "highlighted" : ""}`}
            onMouseEnter={() => {
              if (!entry.disabled) {
                setHoveredId(entry.id);
              }
            }}
            onClick={() => {
              onClose();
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
