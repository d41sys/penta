/** Pieces the work kinds share: live timers, local folds, progress rings, compact numbers. */

import { type ReactNode, useEffect, useRef, useState } from "react";
import type { TspNodeRecord } from "../document";
import { useSurface, useViewState } from "../view/context";

/** `640ms`, `4.2s`, `12s`, `1m 12s`, `2h 5m`. */
export function formatDuration(ms: number): string {
  const value = Math.max(0, ms);
  if (value < 1000) {
    return `${Math.round(value)}ms`;
  }
  if (value < 10_000) {
    return `${(Math.floor(value / 100) / 10).toFixed(1)}s`;
  }
  const seconds = Math.floor(value / 1000);
  if (seconds < 60) {
    return `${seconds}s`;
  }
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) {
    return `${minutes}m ${seconds % 60}s`;
  }
  return `${Math.floor(minutes / 60)}h ${minutes % 60}m`;
}

/** A running timer: whole seconds, so it ticks once a second (`0s`, `12s`, `1m 12s`). */
export function formatLive(ms: number): string {
  return ms < 60_000 ? `${Math.floor(Math.max(0, ms) / 1000)}s` : formatDuration(ms);
}

/** `950`, `12K`, `1.2M`. */
export function compactCount(value: number): string {
  if (value < 1000) {
    return String(Math.round(value));
  }
  if (value < 1_000_000) {
    return value < 10_000
      ? `${(value / 1000).toFixed(1).replace(/\.0$/, "")}K`
      : `${Math.round(value / 1000)}K`;
  }
  return `${(value / 1_000_000).toFixed(1).replace(/\.0$/, "")}M`;
}

/**
 * Milliseconds that count on from `base` (ms already elapsed when it arrived) while `live`. The
 * count restarts only when `base` itself changes, so a patch of other props leaves it running.
 */
export function useCountUp(base: number | undefined, live: boolean): number | undefined {
  const arrival = useRef<{ base: number | undefined; at: number }>({ base, at: Date.now() });
  if (arrival.current.base !== base) {
    arrival.current = { base, at: Date.now() };
  }
  const [, tick] = useState(0);
  const counting = live && base !== undefined;
  useEffect(() => {
    if (!counting) {
      return undefined;
    }
    const timer = window.setInterval(() => tick((n) => n + 1), 1000);
    return () => window.clearInterval(timer);
  }, [counting]);
  if (base === undefined) {
    return undefined;
  }
  return counting ? base + (Date.now() - arrival.current.at) : base;
}

/**
 * A local fold remembered by the node's `key` (else its id) under its parent. The program's
 * `collapsed` sets it; a later change of that prop resets the remembered state to it.
 */
function useFold(node: TspNodeRecord, collapsed: boolean): [boolean, (next: boolean) => void] {
  const [state, setState] = useViewState<{ prop: boolean; folded: boolean } | null>(
    node,
    `fold@${node.parent ?? ""}`,
    null,
  );
  const folded = state && state.prop === collapsed ? state.folded : collapsed;
  return [folded, (next) => setState({ prop: collapsed, folded: next })];
}

/** Flips a collapsible node's fold locally and tells the program (`toggle`). */
export function useToggle(
  node: TspNodeRecord,
  collapsible: boolean,
): { folded: boolean; flip: (next?: boolean) => void } {
  const ctx = useSurface();
  const [folded, setFolded] = useFold(node, collapsible && node.p.collapsed === true);
  const key = typeof node.p.key === "string" ? node.p.key : undefined;
  const flip = (next = !folded) => {
    if (!collapsible || next === folded) {
      return;
    }
    setFolded(next);
    ctx.emit({ ev: "toggle", id: node.id, collapsed: next, ...(key ? { key } : {}) });
  };
  return { folded: collapsible && folded, flip };
}

const RING_R = 6;
const RING_C = 2 * Math.PI * RING_R;

/** A small progress ring, `fraction` 0–1 filled. */
export function Ring({ fraction }: { fraction: number }): ReactNode {
  const f = Math.max(0, Math.min(1, fraction));
  return (
    <svg className={f >= 1 ? "sf-ring full" : "sf-ring"} viewBox="0 0 16 16" aria-hidden="true">
      <circle className="tr" cx="8" cy="8" r={RING_R} />
      {f > 0 ? (
        <circle
          className="fl"
          cx="8"
          cy="8"
          r={RING_R}
          style={{ strokeDasharray: `${f * RING_C} ${RING_C}` }}
          transform="rotate(-90 8 8)"
        />
      ) : null}
    </svg>
  );
}

/** `{ text, tone?, title? }` entries of a `badges` prop. */
function badgesOf(value: unknown): { text: string; tone?: string; title?: string }[] {
  if (!Array.isArray(value)) {
    return [];
  }
  return value.filter(
    (badge): badge is { text: string; tone?: string; title?: string } =>
      Boolean(badge) && typeof badge === "object" && typeof badge.text === "string",
  );
}

/** Stable React keys for repeatable values: each value's name plus its occurrence so far. */
export function keyed<T>(
  items: readonly T[],
  name: (item: T) => string,
): { key: string; item: T }[] {
  const seen = new Map<string, number>();
  return items.map((item) => {
    const base = name(item);
    const n = seen.get(base) ?? 0;
    seen.set(base, n + 1);
    return { key: `${base}#${n}`, item };
  });
}

/** Badge chips (`.sf-badge`, toned by `data-tone`). */
export function Badges({ value }: { value: unknown }): ReactNode {
  return keyed(badgesOf(value), (badge) => badge.text).map(({ key, item: badge }) => (
    <span
      key={key}
      className="sf-badge"
      data-tone={badge.tone}
      title={typeof badge.title === "string" ? badge.title : undefined}
    >
      {badge.text}
    </span>
  ));
}
