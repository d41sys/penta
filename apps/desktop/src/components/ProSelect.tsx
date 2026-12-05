import { useEffect, useRef, useState } from "react";
import { useFlipIndicator } from "../lib/useFlipSlide";
import { AltArrowDownIcon, CheckIcon } from "./PentaIcons";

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

export function ProSelect<T extends string = string>({
  ariaLabel,
  value,
  options,
  onChange,
  variant = "default",
  valueClassName = "",
}: Props<T>) {
  const [open, setOpen] = useState(false);
  const [hoveredValue, setHoveredValue] = useState<T | null>(null);
  const [menuPos, setMenuPos] = useState<{ top: number; left: number; minWidth: number }>({
    top: 0,
    left: 0,
    minWidth: 120,
  });
  const btnRef = useRef<HTMLButtonElement | null>(null);
  const menuRef = useRef<HTMLDivElement | null>(null);
  const sliderRef = useRef<HTMLSpanElement | null>(null);
  const optRefs = useRef<Map<T, HTMLButtonElement>>(new Map());

  const selected = options.find((o) => o.value === value) ?? options[0];
  const activeOptValue = hoveredValue ?? value;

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
      const target = e.target as Node | null;
      if (btnRef.current?.contains(target) || menuRef.current?.contains(target)) {
        return;
      }
      setOpen(false);
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setOpen(false);
        btnRef.current?.focus();
      }
    };
    window.addEventListener("mousedown", onMouseDown);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("mousedown", onMouseDown);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [open]);

  const toggleOpen = () => {
    if (!open && btnRef.current) {
      const rect = btnRef.current.getBoundingClientRect();
      setMenuPos({
        top: rect.bottom + 4,
        left: Math.min(rect.left, window.innerWidth - Math.max(rect.width, 160) - 8),
        minWidth: Math.max(rect.width, variant === "request-method" ? 116 : 148),
      });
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
        className={triggerClass}
        onClick={toggleOpen}
        onKeyDown={(e) => {
          if (e.key === "ArrowDown" || e.key === "ArrowUp") {
            e.preventDefault();
            const idx = options.findIndex((o) => o.value === value);
            const delta = e.key === "ArrowDown" ? 1 : -1;
            const next = options[(idx + delta + options.length) % options.length];
            if (next) {
              onChange(next.value);
            }
          }
        }}
      >
        <span className="pro-select-label">{selected?.label ?? value}</span>
        <AltArrowDownIcon size={13} className="pro-select-chevron" aria-hidden="true" />
      </button>

      {open && (
        <div
          ref={menuRef}
          role="listbox"
          aria-label={ariaLabel}
          className="pro-select-menu"
          style={{ top: menuPos.top, left: menuPos.left, minWidth: menuPos.minWidth }}
          onMouseLeave={() => setHoveredValue(null)}
        >
          <span ref={sliderRef} aria-hidden="true" className="tern-list-slider" />
          {options.map((opt) => {
            const isSelected = opt.value === value;
            const isHighlighted = opt.value === activeOptValue;
            return (
              <button
                key={opt.value}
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
