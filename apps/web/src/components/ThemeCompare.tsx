"use client";

import { useRef, useState, type KeyboardEvent, type PointerEvent } from "react";
import { useMotionValueEvent, useScroll } from "framer-motion";

const ACCENTS = [
  { id: "amber", label: "Amber (default)" },
  { id: "cyan", label: "Cyan" },
  { id: "cobalt", label: "Cobalt" },
  { id: "emerald", label: "Emerald" },
  { id: "rose", label: "Rose" },
  { id: "mono", label: "Mono" },
] as const;

const PAIRS = {
  agent: {
    label: "AI Agent",
    dark: "/screens/agent-dark.webp",
    light: "/screens/agent-light.webp",
    darkAlt: "Penta desktop AI Agent screen in native dark appearance",
    lightAlt: "Penta desktop AI Agent screen in native light appearance",
  },
  history: {
    label: "HTTP History",
    dark: "/screens/history-exchange-dark.webp",
    light: "/screens/history-exchange-light.webp",
    darkAlt: "Penta desktop HTTP History screen in native dark appearance",
    lightAlt: "Penta desktop HTTP History screen in native light appearance",
  },
} as const;

type PairId = keyof typeof PAIRS;

export function ThemeCompare() {
  const wrapRef = useRef<HTMLDivElement | null>(null);
  const boxRef = useRef<HTMLDivElement | null>(null);
  const [pairId, setPairId] = useState<PairId>("agent");
  const [percent, setPercent] = useState(50);
  const [dragging, setDragging] = useState(false);
  const [manual, setManual] = useState(false);

  const { scrollYProgress } = useScroll({
    target: wrapRef,
    offset: ["start 82%", "end 32%"],
  });

  // Automatically scrub dark -> light across the real Penta capture as you scroll past
  useMotionValueEvent(scrollYProgress, "change", (v) => {
    if (manual || dragging) return;
    const mapped = Math.round(84 - v * 68);
    setPercent(Math.max(16, Math.min(84, mapped)));
  });

  const updateFromX = (clientX: number) => {
    const el = boxRef.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    const next = ((clientX - rect.left) / Math.max(1, rect.width)) * 100;
    setPercent(Math.max(8, Math.min(92, Math.round(next))));
  };

  const onPointerDown = (e: PointerEvent<HTMLDivElement>) => {
    setManual(true);
    setDragging(true);
    e.currentTarget.setPointerCapture(e.pointerId);
    updateFromX(e.clientX);
  };

  const onPointerMove = (e: PointerEvent<HTMLDivElement>) => {
    if (!dragging) return;
    updateFromX(e.clientX);
  };

  const onPointerUp = (e: PointerEvent<HTMLDivElement>) => {
    if (dragging) {
      setDragging(false);
      e.currentTarget.releasePointerCapture(e.pointerId);
    }
  };

  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    if (e.key === "ArrowLeft") {
      e.preventDefault();
      setManual(true);
      setPercent((p) => Math.max(8, p - 6));
    } else if (e.key === "ArrowRight") {
      e.preventDefault();
      setManual(true);
      setPercent((p) => Math.min(92, p + 6));
    }
  };

  const snapTo = (value: number) => {
    setManual(true);
    setPercent(value);
  };

  const pair = PAIRS[pairId];

  return (
    <div ref={wrapRef} className="compare-wrap">
      <div className="compare-toolbar">
        <div className="compare-controls">
          <div
            className="scheme-switch"
            role="group"
            aria-label="Choose screen to compare"
          >
            {(Object.keys(PAIRS) as PairId[]).map((id) => (
              <button
                key={id}
                type="button"
                className={`scheme-switch__btn ${pairId === id ? "is-on" : ""}`}
                aria-pressed={pairId === id}
                onClick={() => setPairId(id)}
              >
                {PAIRS[id].label}
              </button>
            ))}
          </div>

          <div
            className="scheme-switch"
            role="group"
            aria-label="Snap comparison view"
          >
            <button
              type="button"
              className={`scheme-switch__btn ${percent >= 80 ? "is-on" : ""}`}
              onClick={() => snapTo(88)}
            >
              Dark
            </button>
            <button
              type="button"
              className={`scheme-switch__btn ${percent > 22 && percent < 80 ? "is-on" : ""}`}
              onClick={() => snapTo(50)}
            >
              Split
            </button>
            <button
              type="button"
              className={`scheme-switch__btn ${percent <= 22 ? "is-on" : ""}`}
              onClick={() => snapTo(12)}
            >
              Light
            </button>
          </div>
        </div>

        <ul className="accent-list" aria-label="Built-in desktop accent presets">
          {ACCENTS.map((accent) => (
            <li key={accent.id} className="accent-item">
              <span
                className={`accent-swatch accent-swatch--${accent.id}`}
                aria-hidden="true"
              />
              <span>{accent.label}</span>
            </li>
          ))}
        </ul>
      </div>

      <div
        ref={boxRef}
        className={`theme-compare ${dragging || !manual ? "is-live-scrub" : ""}`}
        onPointerDown={onPointerDown}
        onPointerMove={onPointerMove}
        onPointerUp={onPointerUp}
        onPointerCancel={onPointerUp}
      >
        <img
          src={pair.light}
          width={1600}
          height={1005}
          alt={pair.lightAlt}
          className="theme-compare__img"
          loading="lazy"
          draggable={false}
        />
        <img
          src={pair.dark}
          width={1600}
          height={1005}
          alt={pair.darkAlt}
          className="theme-compare__img theme-compare__img--top"
          style={{ clipPath: `inset(0 ${100 - percent}% 0 0)` }}
          loading="lazy"
          draggable={false}
        />

        <div
          className="theme-compare__track"
          style={{ transform: `translateX(${percent}%)` }}
        >
          <div
            role="slider"
            tabIndex={0}
            aria-label="Compare Penta native dark and light themes"
            aria-valuemin={8}
            aria-valuemax={92}
            aria-valuenow={percent}
            aria-valuetext={`${percent}% dark theme visible`}
            className="theme-compare__rail"
            onKeyDown={onKeyDown}
          >
            <span className="theme-compare__knob" aria-hidden="true">
              <svg viewBox="0 0 16 16" fill="none" width="16" height="16">
                <path
                  d="M5.5 4L2 8L5.5 12M10.5 4L14 8L10.5 12"
                  stroke="currentColor"
                  strokeWidth="1.6"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
              </svg>
            </span>
          </div>
        </div>
      </div>

      <div className="theme-compare__foot">
        <span>Dark theme (default Amber accent)</span>
        <span>Scroll to scrub automatically, or drag the divider</span>
        <span>Light theme (configurable density and corner style)</span>
      </div>
    </div>
  );
}
