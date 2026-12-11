/** Layout kinds: https://docs.stencil.so/tern/elements/layout.html */

import {
  type CSSProperties,
  type MouseEvent,
  type ReactNode,
  type RefObject,
  useCallback,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import type { TspNodeRecord } from "../document";
import { useSurface, useViewState } from "../view/context";
import {
  Children,
  cx,
  type KindView,
  type KindViewProps,
  num,
  type RootProps,
  str,
} from "../view/node";
import { Spans } from "../view/spans";
import { IconGlyph, iconGlyph } from "./icons";
import { ToolFoldContext } from "./workFold";
import "../styles/layout.css";
import { Pressable } from "../../components/ui";

const GAPS = new Set(["none", "xs", "sm", "md", "lg"]);
const ALIGNS = new Set(["start", "center", "end", "baseline", "stretch"]);
const JUSTIFIES = new Set(["between", "end"]);

/** The `gap-*`, `al-*`, `js-*` and `wrap` classes of a flex container. */
function flexClasses(p: Readonly<Record<string, unknown>>): string {
  const gap = str(p.gap);
  const align = str(p.align);
  const justify = str(p.justify);
  return cx(
    gap && `gap-${GAPS.has(gap) ? gap : gap.replace(/[^\w-]/g, "")}`,
    align && ALIGNS.has(align) && `al-${align}`,
    justify && JUSTIFIES.has(justify) && `js-${justify}`,
    p.wrap === true && "wrap",
  );
}

/** The root's callback ref plus a local ref to the same element. */
function useOwnRef<T extends HTMLElement>(
  root: RootProps,
): [RefObject<T | null>, (el: T | null) => void] {
  const own = useRef<T | null>(null);
  const rootRef = root.ref;
  const ref = useCallback(
    (element: T | null) => {
      own.current = element;
      rootRef(element);
    },
    [rootRef],
  );
  return [own, ref];
}

function isDrawn(element: Element): boolean {
  const list = element.classList;
  return !(list.contains("sf-hidden") || list.contains("sf-void") || list.contains("sf-toast"));
}

/**
 * `sf-void` on a stack whose drawn children are all hidden or empty (or that has none), unless it
 * grows (an empty growing stack is a spacer). Re-checked as children come, go or change class.
 */
function useVoid(ref: RefObject<HTMLElement | null>, keep: boolean): void {
  useLayoutEffect(() => {
    const element = ref.current;
    if (!element) {
      return undefined;
    }
    const observer = new MutationObserver(() => update());
    const update = () => {
      observer.disconnect();
      const kids = [...element.children];
      element.classList.toggle("sf-void", !keep && !kids.some(isDrawn));
      observer.observe(element, { childList: true, attributes: true, attributeFilter: ["class"] });
      for (const kid of kids) {
        observer.observe(kid, { attributes: true, attributeFilter: ["class"] });
      }
    };
    update();
    return () => observer.disconnect();
  }, [ref, keep]);
}

function StackView({ node, root }: KindViewProps): ReactNode {
  const [own, ref] = useOwnRef<HTMLDivElement>(root);
  useVoid(own, (num(node.p.grow) ?? 0) > 0);
  return (
    <div {...root} ref={ref} className={cx(root.className, flexClasses(node.p))}>
      <Children node={node} />
    </div>
  );
}

// --- Disclosures (card, section) ---

/** A string `head` that names one of the node's own children. */
function headChild(node: TspNodeRecord): string | undefined {
  const head = str(node.p.head);
  return head !== undefined && node.c.includes(head) ? head : undefined;
}

function hasText(text: unknown): boolean {
  if (typeof text === "string") return text.trim() !== "";
  return Array.isArray(text) && text.some((span) => typeof span?.t === "string" && span.t !== "");
}

interface Fold {
  collapsed: boolean;
  flip: () => void;
}

/**
 * The local fold of a collapsible card or section: starts from `collapsed`, a user flip wins until
 * the program sends a different `collapsed`. A flip raises `toggle`.
 */
function useFold(node: TspNodeRecord, collapsible: boolean): Fold {
  const ctx = useSurface();
  const sent = node.p.collapsed === true;
  const [local, setLocal] = useViewState<{ v: boolean; base: boolean } | null>(node, "fold", null);
  const collapsed = collapsible && (local && local.base === sent ? local.v : sent);
  const key = str(node.p.key);
  const flip = useCallback(() => {
    const next = !collapsed;
    setLocal({ v: next, base: sent });
    ctx.emit({ ev: "toggle", id: node.id, collapsed: next, ...(key !== undefined ? { key } : {}) });
  }, [collapsed, sent, setLocal, ctx, node.id, key]);
  return useMemo(() => ({ collapsed, flip }), [collapsed, flip]);
}

/** What `ansi`/`code` previews inside an open collapsible disclosure read (null when not collapsible). */
function useFoldContext(collapsible: boolean, fold: Fold) {
  return useMemo(
    () =>
      collapsible
        ? {
            folded: fold.collapsed,
            expand: () => {
              if (fold.collapsed) fold.flip();
            },
          }
        : null,
    [collapsible, fold],
  );
}

/** Head-row props that flip a collapsible disclosure (⌘-click leaves links in the head alone). */
function headButton(collapsible: boolean, fold: Fold) {
  if (!collapsible) return {};
  return {
    role: "button",
    "aria-expanded": !fold.collapsed,
    onClick: (event: MouseEvent<HTMLElement>) => {
      if (event.metaKey || event.defaultPrevented || window.getSelection()?.toString()) return;
      if ((event.target as Element).closest(".sf-card-end")) return;
      event.stopPropagation();
      fold.flip();
    },
  };
}

/** A card's own `actions.click = "toggle"` flips it instead of sending the action. */
function rootWithToggle(
  root: RootProps,
  node: TspNodeRecord,
  collapsible: boolean,
  fold: Fold,
): RootProps {
  const actions = node.p.actions as { click?: unknown } | undefined;
  if (!collapsible || actions?.click !== "toggle") return root;
  return {
    ...root,
    onClick: (event) => {
      if (event.defaultPrevented) return;
      event.stopPropagation();
      fold.flip();
    },
  };
}

function Chevron(): ReactNode {
  return (
    <span className="sf-chev" aria-hidden="true">
      <IconGlyph name="chev" />
    </span>
  );
}

// --- card ---

const LENS_ICONS: Readonly<Record<string, string>> = { git: "branch", build: "hammer" };

/** The head icon a role implies (https://docs.stencil.so/tern/elements/layout.html#card). */
function roleIcon(role: string | undefined): string | undefined {
  if (!role) return undefined;
  const parts = role.split(".");
  if (parts[0] === "lens" && parts[1]) {
    return LENS_ICONS[parts[1]] ?? (iconGlyph(parts[1]) ? parts[1] : "terminal");
  }
  if (parts[0] === "omp" && parts[1] === "tool" && parts[2]) {
    return iconGlyph(parts[2]) ? parts[2] : "plug";
  }
  return parts[1] && iconGlyph(parts[1]) ? parts[1] : undefined;
}

const STATUS_CHIPS: Readonly<Record<string, { icon: string; label: string }>> = {
  pending: { icon: "clock", label: "Pending" },
  running: { icon: "", label: "Running" },
  done: { icon: "check", label: "Done" },
  error: { icon: "x", label: "Failed" },
  cancelled: { icon: "stop", label: "Canceled" },
};

/** Lines a collapsed card shows: `"auto"` is 10, `{lines}` truncated, anything else none. */
function previewLines(preview: unknown): number | undefined {
  if (preview === "auto") return 10;
  const lines = num((preview as { lines?: unknown } | null)?.lines);
  return lines !== undefined && lines >= 1 ? Math.trunc(lines) : undefined;
}

/** Lines past the clamp: a partial line counts once more than a quarter of it is cut. */
function hiddenLines(full: number, clamp: number, line: number): number {
  const over = (full - clamp) / line;
  if (over <= 0) return 0;
  const whole = Math.floor(over);
  return whole + (over - whole > 0.25 ? 1 : 0);
}

function useClamp(
  body: RefObject<HTMLDivElement | null>,
  lines: number | undefined,
): {
  clamp: number;
  hidden: number;
} {
  const [state, setState] = useState({ clamp: 0, hidden: 0 });
  useLayoutEffect(() => {
    const element = body.current;
    if (!element || lines === undefined) {
      setState({ clamp: 0, hidden: 0 });
      return undefined;
    }
    const measure = () => {
      const style = getComputedStyle(element);
      const line =
        Number.parseFloat(style.lineHeight) || Number.parseFloat(style.fontSize) * 1.5 || 20;
      const clamp = Math.round(lines * line);
      const hidden = hiddenLines(element.scrollHeight, clamp, line);
      setState((prev) =>
        prev.clamp === clamp && prev.hidden === hidden ? prev : { clamp, hidden },
      );
    };
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(element);
    for (const kid of element.children) observer.observe(kid);
    const mutations = new MutationObserver(measure);
    mutations.observe(element, { childList: true, subtree: true, characterData: true });
    return () => {
      observer.disconnect();
      mutations.disconnect();
    };
  }, [body, lines]);
  return state;
}

function CardView({ node, root }: KindViewProps): ReactNode {
  const p = node.p;
  const collapsible = p.collapsible === true;
  const fold = useFold(node, collapsible);
  const bodyRef = useRef<HTMLDivElement | null>(null);
  const head = headChild(node);
  const end =
    str(p.end) !== undefined && node.c.includes(p.end as string) ? (p.end as string) : undefined;
  const bodyIds = useMemo(
    () => node.c.filter((id) => id !== head && id !== end),
    [node.c, head, end],
  );
  const lines = previewLines(p.preview);
  const clamping = fold.collapsed && lines !== undefined;
  const { clamp, hidden } = useClamp(bodyRef, clamping ? lines : undefined);
  const clamped = clamping && hidden > 0;
  const icon = str(p.icon) ?? roleIcon(str(p.role));
  const glyph = iconGlyph(icon);
  const status = str(p.status);
  const chip = status ? STATUS_CHIPS[status] : undefined;
  const hasHead = head !== undefined || hasText(p.head);
  const hasMeta = hasText(p.meta);
  const kind = str(p.kind);
  const shown = rootWithToggle(root, node, collapsible, fold);
  const foldValue = useFoldContext(collapsible, fold);
  const more = hidden === 1 ? "1 more line" : `${hidden} more lines`;
  return (
    <div
      {...shown}
      className={cx(
        root.className,
        collapsible && "collapsible",
        fold.collapsed && "collapsed",
        fold.collapsed && lines === undefined && "nopreview",
        clamped && "clamped",
        p.selected === true && "selected",
        p.inset === true && "inset",
        p.variant === "bare" && "bare",
        !hasHead && !chip && !collapsible && "nohead",
        !glyph && "noic",
      )}
      style={
        clamped ? ({ ...root.style, "--sf-clamp": `${clamp}px` } as CSSProperties) : root.style
      }
      data-kind={kind === "image" || kind === "video" || kind === "paste" ? kind : undefined}
      data-expansion={kind === "paste" ? str(p.expansion) : undefined}
    >
      <div className={cx("sf-card-head", hasMeta && "meta")} {...headButton(collapsible, fold)}>
        <span className={cx("sf-card-ic", !glyph && "sf-hidden")} aria-hidden="true">
          {glyph ? <IconGlyph name={icon} /> : null}
        </span>
        <div className="sf-head">
          {head !== undefined ? <Children node={node} ids={[head]} /> : <Spans text={p.head} />}
        </div>
        {hasMeta ? (
          <span className="sf-card-meta">
            <Spans text={p.meta} />
          </span>
        ) : null}
        {end !== undefined ? (
          <div className="sf-card-end">
            <Children node={node} ids={[end]} />
          </div>
        ) : null}
        {chip ? (
          <span className={cx("sf-chip", `st-${status}`)}>
            {chip.icon ? (
              <IconGlyph name={chip.icon} />
            ) : (
              <span className="dot" aria-hidden="true" />
            )}
            {chip.label}
          </span>
        ) : null}
        <Chevron />
      </div>
      <ToolFoldContext.Provider value={foldValue}>
        <div ref={bodyRef} className="sf-card-body">
          <Children node={node} ids={bodyIds} />
        </div>
      </ToolFoldContext.Provider>
      {clamped ? (
        <Pressable
          className="sf-more"
          aria-hidden="false"
          title={`Show all  ${more}`}
          onClick={(event) => {
            event.stopPropagation();
            fold.flip();
          }}
        >
          {more}
          <IconGlyph name="chev" />
        </Pressable>
      ) : null}
    </div>
  );
}

// --- section ---

/** omp's duration format (`formatDuration`, pi-utils, MIT): 840ms, 1.2s, 3m4s, 2h5m. */
function formatTook(ms: number): string {
  if (ms <= 0) return "0ms";
  if (ms < 1000) return `${Math.floor(ms)}ms`;
  if (ms < 60_000) {
    const tenths = Math.round(ms / 100);
    return tenths < 600 ? `${(tenths / 10).toFixed(1)}s` : "1m";
  }
  const [big, small, unitBig, unitSmall] =
    ms < 3_600_000
      ? [Math.floor(ms / 60_000), Math.floor((ms % 60_000) / 1000), "m", "s"]
      : [Math.floor(ms / 3_600_000), Math.floor((ms % 3_600_000) / 60_000), "h", "m"];
  return small > 0 ? `${big}${unitBig}${small}${unitSmall}` : `${big}${unitBig}`;
}

function SectionView({ node, root }: KindViewProps): ReactNode {
  const p = node.p;
  const collapsible = p.collapsible === true;
  const fold = useFold(node, collapsible);
  const head = headChild(node);
  const bodyIds = useMemo(() => node.c.filter((id) => id !== head), [node.c, head]);
  const took = num(p.took);
  const foldValue = useFoldContext(collapsible, fold);
  return (
    <div
      {...rootWithToggle(root, node, collapsible, fold)}
      className={cx(
        root.className,
        collapsible && "collapsible",
        fold.collapsed && "collapsed nopreview",
      )}
    >
      <div className="sf-section-head" {...headButton(collapsible, fold)}>
        <Chevron />
        <div className="sf-head">
          {head !== undefined ? <Children node={node} ids={[head]} /> : <Spans text={p.head} />}
        </div>
        {took !== undefined ? <span className="sf-section-took">{formatTook(took)}</span> : null}
      </div>
      <ToolFoldContext.Provider value={foldValue}>
        <div className="sf-section-body">
          <Children node={node} ids={bodyIds} />
        </div>
      </ToolFoldContext.Provider>
    </div>
  );
}

// --- rule ---

function RuleView({ node, root }: KindViewProps): ReactNode {
  const p = node.p;
  const variant = p.variant === "note" || p.variant === "pin" ? p.variant : "line";
  const end =
    str(p.end) !== undefined && node.c.includes(p.end as string) ? (p.end as string) : undefined;
  const icon = iconGlyph(p.icon) ? str(p.icon) : undefined;
  const time = str(p.time) || undefined;
  const label = hasText(p.label);
  const bare = !label && !icon && !time && end === undefined;
  const ic = icon ? <IconGlyph name={icon} className="sf-rule-ic" /> : null;
  const endHolder =
    end !== undefined ? (
      <span className="sf-rule-end">
        <Children node={node} ids={[end]} />
      </span>
    ) : null;
  const labelEl = label ? (
    <span className="sf-rule-label">
      <Spans text={p.label} />
    </span>
  ) : null;
  let content: ReactNode;
  if (variant === "pin") {
    content = (
      <>
        <span className="sf-rule-pill">
          {ic}
          {labelEl}
          {time ? <span className="sf-rule-time">{time}</span> : null}
        </span>
        {endHolder}
      </>
    );
  } else if (variant === "note") {
    content = (
      <>
        {ic}
        {labelEl ?? <span className="sf-rule-label" />}
        {time ? <span className="sf-rule-time">{time}</span> : null}
        {endHolder}
      </>
    );
  } else {
    content = bare ? null : (
      <>
        <span className="sf-rule-label">
          {ic}
          <Spans text={p.label} />
          {time ? <span className="sf-rule-time"> · {time}</span> : null}
        </span>
        {endHolder}
      </>
    );
  }
  return (
    <div
      {...root}
      className={cx(
        root.className,
        bare && "bare",
        variant !== "line" && `v-${variant}`,
        variant === "note" && end !== undefined && "framed",
      )}
      role={end !== undefined ? "group" : "separator"}
    >
      {content}
    </div>
  );
}

// --- spacer ---

function SpacerView({ node, root }: KindViewProps): ReactNode {
  const size = str(node.p.size) ?? "md";
  return (
    <div
      {...root}
      className={cx(root.className, `sz-${size.replace(/[^\w-]/g, "")}`)}
      aria-hidden="true"
    />
  );
}

export const LAYOUT_VIEWS: Record<string, KindView> = {
  col: StackView,
  row: StackView,
  card: CardView,
  section: SectionView,
  rule: RuleView,
  spacer: SpacerView,
};
