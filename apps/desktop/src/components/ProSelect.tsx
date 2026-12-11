import { useCallback, useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import {
  type AnchoredMenuPosition,
  MAX_MENU_HEIGHT,
  menuHost,
  placeAnchoredMenu,
} from "../lib/anchoredMenu";
import { useFlipIndicator } from "../lib/useFlipSlide";
import { AltArrowDownIcon, CheckIcon } from "./PentaIcons";
import { Pressable } from "./ui/Pressable";

export interface SelectOption<T extends string = string> {
  value: T;
  label: string;
  className?: string;
}

interface Props<T extends string = string> {
  ariaLabel: string;
  value: T;
  options: Array<SelectOption<T>>;
  onChange: (next: T) => void;
  variant?: "default" | "request-method";
  valueClassName?: string;
}

/** A 28px row plus the 2px gap, and the menu's 4px padding and 1px border on each side. */
const estimatedMenuHeight = (optionCount: number) => Math.max(1, optionCount) * 30 + 8;

export function ProSelect<T extends string = string>({
  ariaLabel,
  value,
  options,
  onChange,
  variant = "default",
  valueClassName = "",
}: Props<T>) {
  const baseId = useId();
  const listboxId = `${baseId}-listbox`;
  const [open, setOpen] = useState(false);
  const [hoveredValue, setHoveredValue] = useState<T | null>(null);
  const [menuPos, setMenuPos] = useState<AnchoredMenuPosition>({
    top: 0,
    left: 0,
    minWidth: 120,
    maxHeight: MAX_MENU_HEIGHT,
    placement: "bottom",
  });
  const btnRef = useRef<HTMLButtonElement | null>(null);
  const menuRef = useRef<HTMLDivElement | null>(null);
  const sliderRef = useRef<HTMLSpanElement | null>(null);
  const optRefs = useRef<Map<T, HTMLButtonElement>>(new Map());

  const selected = options.find((o) => o.value === value) ?? options[0];
  const activeOptValue = hoveredValue ?? value;
  const activeOptIdx = options.findIndex((o) => o.value === activeOptValue);
  const activeDescendantId =
    open && activeOptIdx >= 0 ? `${baseId}-opt-${activeOptIdx}` : undefined;
  const minWidthFloor = variant === "request-method" ? 116 : 148;

  // The menu's own size once drawn (its natural height, past any scroll), an estimate before.
  const updateMenuPosition = useCallback(() => {
    const btn = btnRef.current;
    if (!btn) {
      return;
    }
    const menu = menuRef.current;
    const size = menu
      ? {
          width: menu.offsetWidth,
          height: menu.scrollHeight + menu.offsetHeight - menu.clientHeight,
        }
      : { width: 0, height: estimatedMenuHeight(options.length) };
    setMenuPos(
      placeAnchoredMenu(
        btn.getBoundingClientRect(),
        size,
        { width: window.innerWidth, height: window.innerHeight },
        minWidthFloor,
      ),
    );
  }, [options.length, minWidthFloor]);

  // Measure the drawn menu before the first paint so it lands exactly MENU_GAP off the trigger.
  useLayoutEffect(() => {
    if (open) {
      updateMenuPosition();
    }
  }, [open, updateMenuPosition]);

  useFlipIndicator(menuRef, sliderRef, {
    activeKey: open ? activeOptValue : null,
    getTarget: () => optRefs.current.get(activeOptValue) ?? null,
    duration: 190,
    fullWidthInset: 4,
  });

  useEffect(() => {
    if (!open) {
      setHoveredValue(null);
      return;
    }
    const onMouseDown = (e: MouseEvent) => {
      if (e.target instanceof Node) {
        if (btnRef.current?.contains(e.target) || menuRef.current?.contains(e.target)) {
          return;
        }
      }
      setOpen(false);
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        setOpen(false);
        btnRef.current?.focus();
      }
    };
    const onResize = () => {
      updateMenuPosition();
    };
    const onScroll = (e: Event) => {
      if (e.target instanceof Node && menuRef.current?.contains(e.target)) {
        return;
      }
      const btn = btnRef.current;
      if (!btn) {
        setOpen(false);
        return;
      }
      const rect = btn.getBoundingClientRect();
      if (rect.bottom < 0 || rect.top > window.innerHeight) {
        setOpen(false);
        return;
      }
      updateMenuPosition();
    };
    window.addEventListener("mousedown", onMouseDown);
    window.addEventListener("keydown", onKeyDown);
    window.addEventListener("resize", onResize);
    window.addEventListener("scroll", onScroll, true);
    return () => {
      window.removeEventListener("mousedown", onMouseDown);
      window.removeEventListener("keydown", onKeyDown);
      window.removeEventListener("resize", onResize);
      window.removeEventListener("scroll", onScroll, true);
    };
  }, [open, updateMenuPosition]);

  const toggleOpen = () => {
    if (!open) {
      updateMenuPosition();
    }
    setOpen((prev) => !prev);
  };

  const triggerClass =
    variant === "request-method"
      ? `pro-request-method ${valueClassName}`
      : `wb-select ${valueClassName}`;

  return (
    <>
      <Pressable
        ref={btnRef}
        role="combobox"
        aria-label={ariaLabel}
        aria-expanded={open}
        aria-haspopup="listbox"
        aria-controls={listboxId}
        aria-activedescendant={activeDescendantId}
        className={triggerClass}
        onClick={toggleOpen}
        onKeyDown={(e) => {
          if (options.length === 0) {
            return;
          }
          if (e.key === "ArrowDown" || e.key === "ArrowUp") {
            e.preventDefault();
            const currentIdx = options.findIndex((o) => o.value === activeOptValue);
            const delta = e.key === "ArrowDown" ? 1 : -1;
            const next = options[(currentIdx + delta + options.length) % options.length];
            if (next) {
              if (open) {
                setHoveredValue(next.value);
              } else {
                onChange(next.value);
              }
            }
          } else if (open && e.key === "Home") {
            e.preventDefault();
            const first = options[0];
            if (first) {
              setHoveredValue(first.value);
            }
          } else if (open && e.key === "End") {
            e.preventDefault();
            const last = options[options.length - 1];
            if (last) {
              setHoveredValue(last.value);
            }
          } else if (open && (e.key === "Enter" || e.key === " ")) {
            e.preventDefault();
            onChange(activeOptValue);
            setOpen(false);
          }
        }}
      >
        <span className="pro-select-label">{selected?.label ?? value}</span>
        <AltArrowDownIcon size={13} className="pro-select-chevron" aria-hidden="true" />
      </Pressable>

      {/* Out of the tile: inside one the menu would be placed against the tile (its
          `container-type` makes it the containing block of `position: fixed`), not the window.
          Into an open modal dialog, though, or the inert page around it eats the clicks. */}
      {open &&
        createPortal(
          <div
            ref={menuRef}
            id={listboxId}
            role="listbox"
            aria-label={ariaLabel}
            className="pro-select-menu"
            data-placement={menuPos.placement}
            style={{
              top: menuPos.top,
              left: menuPos.left,
              minWidth: menuPos.minWidth,
              maxHeight: menuPos.maxHeight,
            }}
            onMouseLeave={() => setHoveredValue(null)}
          >
            <span ref={sliderRef} aria-hidden="true" className="tern-list-slider" />
            {options.map((opt, idx) => {
              const isSelected = opt.value === value;
              const isHighlighted = opt.value === activeOptValue;
              return (
                <Pressable
                  key={opt.value}
                  id={`${baseId}-opt-${idx}`}
                  ref={(node) => {
                    if (node) {
                      optRefs.current.set(opt.value, node);
                    } else {
                      optRefs.current.delete(opt.value);
                    }
                  }}
                  role="option"
                  aria-selected={isSelected}
                  tabIndex={-1}
                  className={`pro-select-opt ${isSelected ? "selected" : ""} ${isHighlighted ? "highlighted" : ""}`}
                  onMouseEnter={() => setHoveredValue(opt.value)}
                  onClick={() => {
                    onChange(opt.value);
                    setOpen(false);
                    btnRef.current?.focus();
                  }}
                >
                  <span className={opt.className}>{opt.label}</span>
                  {isSelected && <CheckIcon size={13} aria-hidden="true" />}
                </Pressable>
              );
            })}
          </div>,
          menuHost(btnRef.current, document),
        )}
    </>
  );
}
