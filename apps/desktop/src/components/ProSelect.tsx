import { useCallback, useEffect, useId, useRef, useState } from "react";
import { useFlipIndicator } from "../lib/useFlipSlide";
import { AltArrowDownIcon, CheckIcon } from "./PentaIcons";

export interface SelectOption<T extends string = string> {
  value: T;
  label: string;
  className?: string;
}

export interface SelectTriggerRect {
  top: number;
  bottom: number;
  left: number;
  width: number;
}

export interface SelectDropdownPosition {
  top: number;
  left: number;
  minWidth: number;
  maxHeight: number;
  placement: "bottom" | "top";
}

interface Props<T extends string = string> {
  ariaLabel: string;
  value: T;
  options: Array<SelectOption<T>>;
  onChange: (next: T) => void;
  variant?: "default" | "request-method";
  valueClassName?: string;
}

const DROPDOWN_GAP = 4;
const VIEWPORT_PAD = 8;
const OPTION_ROW_HEIGHT = 32;
const MENU_VERTICAL_PADDING = 10;
const MAX_MENU_HEIGHT = 280;

/**
 * Compute dropdown coordinates clamped within `viewportHeight` (and `viewportWidth`),
 * flipping upward above the trigger when overflowing the bottom edge.
 */
export function computeSelectDropdownPosition(
  rect: SelectTriggerRect,
  optionCount: number,
  viewportHeight: number,
  viewportWidth = typeof window !== "undefined" ? window.innerWidth : 1280,
  minWidthFloor = 148,
): SelectDropdownPosition {
  const estimatedHeight = Math.min(
    MAX_MENU_HEIGHT,
    Math.max(1, optionCount) * OPTION_ROW_HEIGHT + MENU_VERTICAL_PADDING,
  );
  const spaceBelow = viewportHeight - rect.bottom - DROPDOWN_GAP - VIEWPORT_PAD;
  const spaceAbove = rect.top - DROPDOWN_GAP - VIEWPORT_PAD;
  const fitsBelow = spaceBelow >= estimatedHeight;
  const flipUp = !fitsBelow && spaceAbove > spaceBelow;
  const availableSpace = Math.max(0, flipUp ? spaceAbove : spaceBelow);
  const maxHeight = Math.max(
    OPTION_ROW_HEIGHT + MENU_VERTICAL_PADDING,
    Math.min(MAX_MENU_HEIGHT, Math.floor(availableSpace)),
  );
  const renderedHeight = Math.min(estimatedHeight, maxHeight);
  const maxTop = Math.max(VIEWPORT_PAD, viewportHeight - renderedHeight - VIEWPORT_PAD);
  const top = flipUp
    ? Math.max(VIEWPORT_PAD, Math.min(rect.top - DROPDOWN_GAP - renderedHeight, maxTop))
    : Math.max(VIEWPORT_PAD, Math.min(rect.bottom + DROPDOWN_GAP, maxTop));
  const minWidth = Math.max(rect.width, minWidthFloor);
  const maxLeft = Math.max(VIEWPORT_PAD, viewportWidth - Math.max(minWidth, 160) - VIEWPORT_PAD);
  const left = Math.max(VIEWPORT_PAD, Math.min(rect.left, maxLeft));
  return {
    top,
    left,
    minWidth,
    maxHeight,
    placement: flipUp ? "top" : "bottom",
  };
}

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
  const [menuPos, setMenuPos] = useState<SelectDropdownPosition>({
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

  const updateMenuPosition = useCallback(() => {
    const btn = btnRef.current;
    if (!btn) {
      return;
    }
    const rect = btn.getBoundingClientRect();
    setMenuPos(
      computeSelectDropdownPosition(
        rect,
        options.length,
        window.innerHeight,
        window.innerWidth,
        minWidthFloor,
      ),
    );
  }, [options.length, minWidthFloor]);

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
      <button
        ref={btnRef}
        type="button"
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
      </button>

      {open && (
        <div
          ref={menuRef}
          id={listboxId}
          role="listbox"
          aria-label={ariaLabel}
          className="pro-select-menu"
          style={{
            top: menuPos.top,
            left: menuPos.left,
            minWidth: menuPos.minWidth,
            maxHeight: menuPos.maxHeight,
            overflowY: "auto",
          }}
          onMouseLeave={() => setHoveredValue(null)}
        >
          <span ref={sliderRef} aria-hidden="true" className="tern-list-slider" />
          {options.map((opt, idx) => {
            const isSelected = opt.value === value;
            const isHighlighted = opt.value === activeOptValue;
            return (
              <button
                key={opt.value}
                id={`${baseId}-opt-${idx}`}
                ref={(node) => {
                  if (node) {
                    optRefs.current.set(opt.value, node);
                  } else {
                    optRefs.current.delete(opt.value);
                  }
                }}
                type="button"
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
              </button>
            );
          })}
        </div>
      )}
    </>
  );
}
