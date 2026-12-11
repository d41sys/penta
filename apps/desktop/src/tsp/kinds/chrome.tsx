/** Chrome kinds: https://docs.stencil.so/tern/elements/chrome.html */

import {
  type CSSProperties,
  type ReactNode,
  useCallback,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  useSyncExternalStore,
} from "react";
import { createPortal } from "react-dom";
import type { TspNodeRecord } from "../document";
import { type SurfaceContextValue, useSurface } from "../view/context";
import {
  Children,
  cx,
  emitAction,
  type KindView,
  type KindViewProps,
  num,
  str,
} from "../view/node";
import { nodeText, plainText, Spans } from "../view/spans";
import { fitStatus, placeAnchored, type StatusItem } from "./chromeMath";
import { IconGlyph, iconGlyph } from "./icons";
import "../styles/chrome.css";
import { Pressable } from "../../components/ui";

// --- status / seg ---

/** Ids of `seg` children with `side = "right"`, re-rendering when a child's side changes. */
function useRightIds(node: TspNodeRecord): string {
  const { doc } = useSurface();
  const subscribe = useCallback(
    (listener: () => void) => {
      const offs = node.c.map((id) => doc.subscribe(id, listener));
      return () => {
        for (const off of offs) off();
      };
    },
    [doc, node.c],
  );
  return useSyncExternalStore(subscribe, () =>
    node.c
      .filter((id) => {
        const child = doc.get(id);
        return child?.k === "seg" && child.p.side === "right";
      })
      .join("\n"),
  );
}

/** A `min.w` extent in px: `"<n>ch"` cells or a fraction of the row. */
function minWidth(min: unknown, row: number, cell: number): number | undefined {
  const w = (min as { w?: unknown } | null)?.w;
  if (typeof w === "number" && Number.isFinite(w) && w >= 0) return w <= 1 ? w * row : undefined;
  const match = typeof w === "string" ? /^(\d+(?:\.\d+)?)ch$/.exec(w.trim()) : null;
  return match ? Number(match[1]) * cell : undefined;
}

/** The surface's cell width in px (`--sf-cw`, a px value or em of the font size). */
function cellWidth(element: HTMLElement): number {
  const style = getComputedStyle(element);
  const raw = style.getPropertyValue("--sf-cw").trim();
  const value = Number.parseFloat(raw);
  if (!Number.isFinite(value)) return 7.8;
  return raw.endsWith("em") ? value * Number.parseFloat(style.fontSize) : value;
}

/** Measures every child whole (`.measuring`), then hides or truncates segments to fit the row. */
function fitStrip(element: HTMLElement, doc: SurfaceContextValue["doc"]): void {
  const row = element.querySelector<HTMLElement>(":scope > .sf-st-row");
  if (!row) return;
  const kids = [
    ...row.querySelectorAll<HTMLElement>(":scope > .sf-st-l > *, :scope > .sf-st-r > *"),
  ];
  element.classList.add("measuring");
  const width = row.clientWidth;
  const gap = Number.parseFloat(getComputedStyle(row).columnGap) || 0;
  const cell = cellWidth(element);
  const items: StatusItem[] = kids.map((kid) => {
    const record = doc.get(kid.dataset.id ?? "");
    const seg = record?.k === "seg";
    const min = seg ? minWidth(record?.p.min, width, cell) : undefined;
    return {
      side: kid.parentElement?.classList.contains("sf-st-r") ? "r" : "l",
      seg,
      priority: num(record?.p.priority) ?? 0,
      natural: kid.classList.contains("sf-hidden") ? 0 : kid.getBoundingClientRect().width,
      ...(min !== undefined ? { min } : {}),
    };
  });
  element.classList.remove("measuring");
  const { dropped, shrinks } = fitStatus(items, width, gap);
  kids.forEach((kid, i) => {
    kid.classList.toggle("sf-drop", dropped.has(i));
    kid.classList.toggle("shrinks", shrinks.has(i));
    const min = items[i]?.min;
    if (shrinks.has(i) && min !== undefined) kid.style.setProperty("--seg-min", `${min}px`);
    else kid.style.removeProperty("--seg-min");
  });
  for (const group of row.children) {
    group.classList.toggle("shrinks", group.querySelector(":scope > .shrinks") !== null);
  }
}

function StatusView({ node, root }: KindViewProps): ReactNode {
  const { doc } = useSurface();
  const right = useRightIds(node);
  const rightIds = right ? right.split("\n") : [];
  const leftIds = node.c.filter((id) => !rightIds.includes(id));
  const own = useRef<HTMLFieldSetElement | null>(null);
  const rootRef = root.ref;
  const ref = useCallback(
    (element: HTMLFieldSetElement | null) => {
      own.current = element;
      rootRef(element);
    },
    [rootRef],
  );
  useLayoutEffect(() => {
    const element = own.current;
    if (!element) return undefined;
    const options = { subtree: true, childList: true, characterData: true, attributes: true };
    const mutations = new MutationObserver(() => refit());
    const refit = () => {
      mutations.disconnect();
      fitStrip(element, doc);
      mutations.takeRecords();
      mutations.observe(element, options);
    };
    refit();
    const resize = new ResizeObserver(refit);
    resize.observe(element);
    return () => {
      mutations.disconnect();
      resize.disconnect();
    };
  }, [doc]);
  return (
    <fieldset
      {...root}
      ref={ref}
      className={cx(root.className, node.p.transparent === true && "transparent")}
      aria-label={str(node.p.aria) ?? "Status"}
    >
      <div className="sf-st-row">
        <div className="sf-st-l">
          <Children node={node} ids={leftIds} />
        </div>
        <div className="sf-st-r">
          <Children node={node} ids={rightIds} />
        </div>
      </div>
    </fieldset>
  );
}

function SegView({ node, root }: KindViewProps): ReactNode {
  const p = node.p;
  const role = str(p.role);
  const icon = str(p.icon) ?? (role?.startsWith("omp.status.") ? role.slice(11) : undefined);
  const glyph = iconGlyph(icon);
  const actions = p.actions as { dblclick?: unknown } | undefined;
  const text = nodeText(p);
  return (
    <div
      {...root}
      // `min.w` is the strip's truncation floor, not a CSS min-width.
      style={{ ...root.style, minWidth: undefined }}
      className={cx(root.className, actions?.dblclick !== undefined && "sf-act")}
    >
      <span className={cx("sf-seg-ic", !glyph && "sf-hidden")}>
        {glyph ? <IconGlyph name={icon} /> : null}
      </span>
      <span className={cx("sf-seg-k", node.c.length === 0 && "sf-hidden")}>
        <Children node={node} />
      </span>
      <span className="sf-seg-t">
        <Spans text={text ?? ""} />
      </span>
    </div>
  );
}

// --- overlay ---

type Anchor = { node: string; side: "above" | "below" } | { caret: string };

function anchorOf(value: unknown): Anchor | "center" | "top" | "bottom" {
  if (value === "top" || value === "bottom") return value;
  if (value && typeof value === "object") {
    const a = value as { node?: unknown; side?: unknown; caret?: unknown };
    if (typeof a.caret === "string") return { caret: a.caret };
    if (typeof a.node === "string")
      return { node: a.node, side: a.side === "above" ? "above" : "below" };
  }
  return "center";
}

const SIZES = new Set(["sm", "md", "lg", "full"]);
const SHEET_SIDES = new Set(["right", "left", "bottom"]);
/** omp's read-only panel sheets: a press on their backdrop types Escape for the program. */
const ESCAPE_SHEETS = new Set([
  "report",
  "context",
  "usage",
  "sessionInfo",
  "jobs",
  "hotkeys",
  "btwHistory",
  "spotlight",
]);
/** Head icons omp's `omp.overlay.<name>` roles imply. */
const OVERLAY_ICONS: Readonly<Record<string, string>> = {
  hotkeys: "keyboard",
  usage: "gauge",
  context: "layers",
  sessionInfo: "info",
  jobs: "run",
  report: "doc",
  btwHistory: "history",
  spotlight: "search",
  tape: "activity",
  autoresearch: "search",
};

/** Overlays that cover `main` and `dock` per surface (their animations pause underneath). */
const covering = new WeakMap<Element, number>();

function useCover(element: HTMLElement | null, on: boolean): void {
  useEffect(() => {
    const surface = element?.closest(".sf-surface");
    if (!on || !surface) return undefined;
    const regions = surface.querySelectorAll(":scope > .sf-main, :scope > .sf-dock");
    covering.set(surface, (covering.get(surface) ?? 0) + 1);
    for (const region of regions) region.classList.add("sf-covered");
    return () => {
      const left = (covering.get(surface) ?? 1) - 1;
      covering.set(surface, left);
      if (left === 0) for (const region of regions) region.classList.remove("sf-covered");
    };
  }, [element, on]);
}

interface CardPlace {
  style: CSSProperties;
  above: boolean;
  lost: boolean;
}

/** The anchor's box relative to the layer, or null while it isn't drawn. */
function anchorBox(anchor: Anchor, surface: Element, layer: DOMRect): DOMRect | null {
  const id = "caret" in anchor ? anchor.caret : anchor.node;
  const target = surface.querySelector<HTMLElement>(`[data-id="${CSS.escape(id)}"]`);
  if (!target || target.getClientRects().length === 0) return null;
  if ("caret" in anchor) {
    if (!target.classList.contains("sf-editor") && !target.classList.contains("sf-input"))
      return null;
    const caret = target.querySelector(".sf-caret");
    const box = (
      caret && caret.getClientRects().length > 0 ? caret : target
    ).getBoundingClientRect();
    return new DOMRect(box.left - layer.left, box.top - layer.top, box.width, box.height);
  }
  const box = target.getBoundingClientRect();
  return new DOMRect(box.left - layer.left, box.top - layer.top, box.width, box.height);
}

/** Places a node- or caret-anchored card after every update (the anchor may move). */
function useAnchored(
  overlay: HTMLElement | null,
  card: HTMLElement | null,
  anchor: Anchor | null,
): CardPlace {
  const [place, setPlace] = useState<CardPlace>({ style: {}, above: false, lost: false });
  const key = anchor ? JSON.stringify(anchor) : "";
  useLayoutEffect(() => {
    const surface = overlay?.closest(".sf-surface");
    if (!overlay || !card || !surface || !key) return undefined;
    const spec = JSON.parse(key) as Anchor;
    let frame = 0;
    const measure = () => {
      frame = 0;
      const layer = overlay.getBoundingClientRect();
      const box = anchorBox(spec, surface, layer);
      if (!box) {
        setPlace((prev) =>
          prev.lost ? prev : { style: prev.style, above: prev.above, lost: true },
        );
        return;
      }
      const caret = "caret" in spec;
      const at = placeAnchored(
        layer,
        box,
        { width: card.offsetWidth, height: card.scrollHeight },
        caret ? "below" : spec.side,
        4,
        caret ? box.left - 10 : box.left,
      );
      const style: CSSProperties = {
        left: at.left,
        top: at.top,
        ...(at.maxHeight !== undefined ? { maxHeight: at.maxHeight } : {}),
      };
      setPlace((prev) =>
        prev.style.left === style.left &&
        prev.style.top === style.top &&
        prev.style.maxHeight === style.maxHeight &&
        prev.above === at.above &&
        !prev.lost
          ? prev
          : { style, above: at.above, lost: false },
      );
    };
    const schedule = () => {
      if (!frame) frame = requestAnimationFrame(measure);
    };
    measure();
    const mutations = new MutationObserver(schedule);
    mutations.observe(surface, {
      subtree: true,
      childList: true,
      characterData: true,
      attributes: true,
    });
    const resize = new ResizeObserver(schedule);
    resize.observe(overlay);
    resize.observe(card);
    surface.addEventListener("scroll", schedule, true);
    return () => {
      cancelAnimationFrame(frame);
      mutations.disconnect();
      resize.disconnect();
      surface.removeEventListener("scroll", schedule, true);
    };
  }, [overlay, card, key]);
  return place;
}

function OverlayView({ node, root }: KindViewProps): ReactNode {
  const ctx = useSurface();
  const p = node.p;
  const [overlay, setOverlay] = useState<HTMLDivElement | null>(null);
  const [card, setCard] = useState<HTMLDivElement | null>(null);
  const rootRef = root.ref;
  const ref = useCallback(
    (element: HTMLDivElement | null) => {
      setOverlay(element);
      rootRef(element);
    },
    [rootRef],
  );
  const role = str(p.role);
  const ompSheet = role?.startsWith("omp.overlay.") ? role.slice(12) : undefined;
  const side = str(p.side) && SHEET_SIDES.has(p.side as string) ? (p.side as string) : undefined;
  const anchor = side ? "center" : anchorOf(p.anchor);
  const anchored = typeof anchor === "object" ? anchor : null;
  const fraction = num(p.size);
  const named = str(p.size) && SIZES.has(p.size as string) ? (p.size as string) : undefined;
  const size = side
    ? named === undefined || named === "full"
      ? fraction !== undefined && fraction > 0 && fraction <= 1
        ? undefined
        : "md"
      : named
    : (named ?? (anchored ? "sm" : "md"));
  const modal = p.modal === true;
  const place = useAnchored(overlay, card, anchored);
  useCover(overlay, modal || size === "full");
  const headText = p.head;
  const hasHead = plainText(headText).trim() !== "";
  const icon = str(p.icon) ?? (ompSheet ? (OVERLAY_ICONS[ompSheet] ?? ompSheet) : undefined);
  const glyph = iconGlyph(icon);
  const end =
    str(p.end) !== undefined && node.c.includes(p.end as string) ? (p.end as string) : undefined;
  const foot =
    str(p.foot) !== undefined && node.c.includes(p.foot as string) ? (p.foot as string) : undefined;
  const bodyIds = node.c.filter((id) => id !== end && id !== foot);
  const outside = (p.actions as { outside?: unknown } | undefined)?.outside;
  const label = str(p.aria) ?? (plainText(headText) || undefined);
  const placeClass = side
    ? cx("at-side", `side-${side}`, p.variant === "inset" && "inset")
    : typeof anchor === "string"
      ? `at-${anchor}`
      : "caret" in anchor
        ? "at-caret"
        : "at-node";
  const cardStyle: CSSProperties = {
    ...(anchored ? place.style : {}),
    ...(side && size === undefined && fraction !== undefined
      ? ({ "--ov-size": `${fraction * 100}%` } as CSSProperties)
      : {}),
  };
  return (
    <div
      {...root}
      ref={ref}
      className={cx(root.className, size && `sz-${size}`, placeClass, modal && "modal")}
    >
      {modal ? (
        <div
          className="sf-ov-dim"
          aria-hidden="true"
          onPointerDown={(event) => {
            event.preventDefault();
            if (ompSheet && ESCAPE_SHEETS.has(ompSheet)) ctx.writeInput("\x1b");
            else if (typeof outside === "string") emitAction(ctx, node.id, outside);
          }}
        />
      ) : null}
      <div
        ref={setCard}
        className={cx(
          "sf-ov-card",
          anchored && place.above && "above",
          anchored && place.lost && "lost",
          !hasHead && "nohead",
          foot !== undefined && "foot",
        )}
        role="dialog"
        aria-modal={modal ? "true" : undefined}
        aria-label={label}
        style={cardStyle}
      >
        {hasHead ? (
          <div className="sf-ov-head">
            <span className={cx("sf-ov-ic", !glyph && "sf-hidden")} aria-hidden="true">
              {glyph ? <IconGlyph name={icon} /> : null}
            </span>
            <span className="sf-ov-title">
              <Spans text={headText} />
            </span>
            {p.meta !== undefined ? (
              <span className="sf-ov-meta">
                <Spans text={p.meta} />
              </span>
            ) : null}
            {end !== undefined ? (
              <div className="sf-ov-end">
                <Children node={node} ids={[end]} />
              </div>
            ) : null}
          </div>
        ) : null}
        <div className="sf-ov-body">
          <Children node={node} ids={bodyIds} />
        </div>
        {foot !== undefined ? (
          <div className="sf-ov-foot">
            <Children node={node} ids={[foot]} />
          </div>
        ) : null}
      </div>
    </div>
  );
}

// --- toast ---

interface ToastShow {
  owner: object;
  text: string;
  sub: string;
  look: "ok" | "info" | "err";
  action?: string;
  label: string;
  /** Fresh notices animate in; an update in place does not. */
  fresh: boolean;
  leaving: boolean;
  fade: number;
  dock: HTMLElement | null;
  pick: () => void;
}

let shown: ToastShow | null = null;
let timers: number[] = [];
const toastListeners = new Set<() => void>();

function setShown(next: ToastShow | null): void {
  shown = next;
  for (const listener of [...toastListeners]) listener();
}

function clearTimers(): void {
  for (const timer of timers) window.clearTimeout(timer);
  timers = [];
}

/** Shows `toast`, replacing whatever notice is up; it stays `stay` ms, then fades over `fade`. */
function showToast(toast: Omit<ToastShow, "fresh" | "leaving">, stay: number): void {
  clearTimers();
  const fresh = !(shown && shown.owner === toast.owner && !shown.leaving);
  setShown({ ...toast, fresh, leaving: false });
  timers.push(
    window.setTimeout(() => {
      if (shown?.owner === toast.owner) setShown({ ...shown, leaving: true });
      timers.push(
        window.setTimeout(() => {
          if (shown?.owner === toast.owner) setShown(null);
        }, toast.fade),
      );
    }, stay),
  );
}

function hideToast(owner: object): void {
  if (shown?.owner !== owner) return;
  clearTimers();
  setShown(null);
}

/** `undo` → `Undo`, `open-file` → `Open file` (omp's `actionLabel`, MIT). */
function actionLabel(action: string): string {
  const words = action.replace(/[-_]+/g, " ").trim();
  return words.charAt(0).toUpperCase() + words.slice(1);
}

function ToastNotice(): ReactNode {
  const toast = useSyncExternalStore(
    (listener) => {
      toastListeners.add(listener);
      return () => toastListeners.delete(listener);
    },
    () => shown,
  );
  const [bottom, setBottom] = useState(28);
  const dock = toast?.dock ?? null;
  useLayoutEffect(() => {
    const measure = () => {
      const box = dock?.getBoundingClientRect();
      setBottom(box && box.height > 0 ? window.innerHeight - box.top + 12 : 28);
    };
    measure();
    window.addEventListener("resize", measure);
    return () => window.removeEventListener("resize", measure);
  }, [dock]);
  if (!toast) return null;
  const err = toast.look === "err";
  return createPortal(
    <div
      className={cx(
        "toast sf-toast-notice",
        toast.look === "info" && "info",
        err && "err",
        toast.fresh && "fresh",
        toast.leaving && "leaving",
      )}
      role={err ? "alert" : "status"}
      aria-live={err ? "assertive" : "polite"}
      style={{ bottom, "--toast-fade": `${toast.fade}ms` } as CSSProperties}
    >
      <IconGlyph name={err ? "warn" : toast.look === "info" ? "info" : "check"} />
      <span>{toast.text}</span>
      {toast.sub ? <span className="toast-sub">{toast.sub}</span> : null}
      {toast.action ? (
        <Pressable className="toast-act" onClick={toast.pick}>
          {toast.label}
        </Pressable>
      ) : null}
    </div>,
    document.body,
  );
}

function ToastView({ node, root }: KindViewProps): ReactNode {
  const ctx = useSurface();
  const p = node.p;
  const [owner] = useState(() => ({}));
  const element = useRef<HTMLDivElement | null>(null);
  const rootRef = root.ref;
  const ref = useCallback(
    (el: HTMLDivElement | null) => {
      element.current = el;
      rootRef(el);
    },
    [rootRef],
  );
  const text = str(p.text) ?? "";
  const sub = (str(p.sub) ?? "").split("\n")[0]?.slice(0, 120) ?? "";
  const tone = str(p.tone);
  const look = tone === "error" ? "err" : tone === "info" || tone === "accent" ? "info" : "ok";
  const ttl = num(p.ttl);
  const action = str(p.action) || undefined;
  const label = str(p.label) ?? (action ? actionLabel(action.split("=")[0] ?? action) : "");
  const id = node.id;
  const latest = useRef({ action, label, ctx });
  latest.current = { action, label, ctx };

  // Re-shown when text, sub, tone or ttl change; action and label alone update a notice in place.
  useEffect(() => {
    const stay0 = latest.current.action ? 6000 : look === "ok" ? 2200 : 5200;
    const cut = ttl !== undefined && ttl >= 0 ? Math.trunc(ttl) : undefined;
    const stay = cut !== undefined && cut < stay0 ? cut : stay0;
    showToast(
      {
        owner,
        text,
        sub,
        look,
        label: latest.current.label,
        fade: cut !== undefined && cut < stay0 ? 200 : 260,
        dock: element.current?.closest(".sf-surface")?.querySelector(":scope > .sf-dock") ?? null,
        pick: () => {
          const act = latest.current.action;
          hideToast(owner);
          if (act) emitAction(latest.current.ctx, id, act);
        },
        ...(latest.current.action ? { action: latest.current.action } : {}),
      },
      stay,
    );
  }, [owner, text, sub, look, ttl, id]);

  useEffect(() => {
    if (shown?.owner === owner && (shown.action !== action || shown.label !== label)) {
      setShown({ ...shown, label, action });
    }
  }, [owner, action, label]);

  useEffect(() => () => hideToast(owner), [owner]);

  const showing = useSyncExternalStore(
    (listener) => {
      toastListeners.add(listener);
      return () => toastListeners.delete(listener);
    },
    () => shown?.owner === owner,
  );
  return (
    <div {...root} ref={ref} aria-hidden="true">
      {showing ? <ToastNotice /> : null}
    </div>
  );
}

export const CHROME_VIEWS: Record<string, KindView> = {
  status: StatusView,
  seg: SegView,
  overlay: OverlayView,
  toast: ToastView,
};
