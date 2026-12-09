/**
 * Turns a node record into DOM following Tern's styling contract
 * (https://docs.stencil.so/tern/styles/): `<tag class="sf sf-<kind>" data-id data-role data-tone
 * data-mark title aria-label>`, with the common props (layout bounds, pointer actions, hovercards)
 * handled once here for every kind.
 */

import {
  type CSSProperties,
  type HTMLAttributes,
  type MouseEvent,
  type ReactNode,
  useCallback,
  useEffect,
  useRef,
} from "react";
import { sanitizeMarkdownUrl } from "../../lib/markdown";
import type { TspNodeRecord } from "../document";
import { KIND_VIEWS } from "../kinds/registry";
import {
  TSP_TONES,
  type TspActions,
  type TspExtent,
  type TspMenuEntry,
  type TspPropNode,
} from "../protocol";
import { type SurfaceContextValue, useNode, useSurface } from "./context";
import { openHovercard, openMenu } from "./popups";
import { chatPartOf, chatView, isLiveThought } from "./transcript";

/** Attributes and handlers a kind view spreads onto its root element. */
export type RootProps = HTMLAttributes<HTMLElement> & {
  /** A callback ref, so it fits whichever element a kind draws its root with. */
  ref: (element: HTMLElement | null) => void;
  className: string;
  "data-id": string;
  "data-role"?: string;
  "data-tone"?: string;
  "data-mark"?: string;
  "data-href"?: string;
  "data-chat-part"?: string;
  "data-live"?: string;
};

export interface KindViewProps {
  node: TspNodeRecord;
  root: RootProps;
}

export type KindView = (props: KindViewProps) => ReactNode;

/** `"40ch"`, `"10lines"`, or a fraction of the available extent, as a CSS length. */
export function cssExtent(value: TspExtent | undefined): string | undefined {
  if (typeof value === "number" && Number.isFinite(value)) {
    return value <= 1 ? `${Math.max(0, value) * 100}%` : `${value}px`;
  }
  if (typeof value !== "string") {
    return undefined;
  }
  const match = /^(\d+(?:\.\d+)?)(ch|lines?|px|%)$/.exec(value.trim());
  if (!match) {
    return undefined;
  }
  const amount = Number(match[1]);
  switch (match[2]) {
    case "ch":
      return `calc(${amount} * var(--sf-cw))`;
    case "px":
      return `${amount}px`;
    case "%":
      return `${amount}%`;
    default:
      return `calc(${amount} * var(--sf-lh))`;
  }
}

/** Joins class names, skipping empty ones. */
export function cx(...names: Array<string | false | null | undefined>): string {
  return names.filter(Boolean).join(" ");
}

/** A string prop, or undefined. */
export function str(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined;
}

/** A finite number prop, or undefined. */
export function num(value: unknown): number | undefined {
  return typeof value === "number" && Number.isFinite(value) ? value : undefined;
}

/** A link a click may follow: web and mail links only, like the rest of Penta's markdown. */
export function safeHref(value: unknown): string | undefined {
  return typeof value === "string" ? (sanitizeMarkdownUrl(value) ?? undefined) : undefined;
}

/** Opens a link outside Penta; anything `safeHref` refuses is never opened. */
export function openExternal(href: unknown): void {
  const safe = safeHref(href);
  if (safe) window.open(safe, "_blank", "noopener,noreferrer");
}

/** Modifier keys of a pointer event, as `action.mods` names them. */
export function eventMods(event: {
  shiftKey: boolean;
  altKey: boolean;
  ctrlKey: boolean;
  metaKey: boolean;
}): string[] {
  const mods: string[] = [];
  if (event.shiftKey) mods.push("shift");
  if (event.altKey) mods.push("alt");
  if (event.ctrlKey) mods.push("ctrl");
  if (event.metaKey) mods.push("cmd");
  return mods;
}

/** Raises `action` for act string `act` (`name=value` splits into act and value). */
export function emitAction(
  ctx: SurfaceContextValue,
  id: string,
  act: string,
  extra: { mods?: string[]; checked?: boolean; item?: string } = {},
): void {
  const eq = act.indexOf("=");
  const mods = extra.mods && extra.mods.length > 0 ? extra.mods : undefined;
  ctx.emit({
    ev: "action",
    id,
    ...(eq > 0 ? { act: act.slice(0, eq), value: act.slice(eq + 1) } : { act }),
    ...(mods ? { mods } : {}),
    ...(extra.checked !== undefined ? { checked: extra.checked } : {}),
    ...(extra.item !== undefined ? { item: extra.item } : {}),
  });
}

function actionsOf(node: TspNodeRecord): TspActions | undefined {
  const actions = node.p.actions;
  return actions && typeof actions === "object" && !Array.isArray(actions)
    ? (actions as TspActions)
    : undefined;
}

/** Opens a context menu of `entries` at the pointer; a picked entry raises an action on `id`. */
function showMenu(
  ctx: SurfaceContextValue,
  id: string,
  entries: readonly TspMenuEntry[],
  x: number,
  y: number,
): void {
  openMenu(ctx.sf, entries, x, y, (entry) => {
    emitAction(ctx, id, entry.id, entry.checked === undefined ? {} : { checked: !entry.checked });
  });
}

/** Root attributes, style and handlers for `node`; `className` adds kind-specific classes. */
function useRootProps(node: TspNodeRecord, ctx: SurfaceContextValue): RootProps {
  const p = node.p;
  const elementRef = useRef<HTMLElement | null>(null);
  const actions = actionsOf(node);
  const href = safeHref(p.href);
  const tone = typeof p.tone === "string" && TSP_TONES.has(p.tone) ? p.tone : undefined;
  const style: CSSProperties = {};
  const grow = num(p.grow);
  const shrink = num(p.shrink);
  if (grow !== undefined) style.flexGrow = grow;
  if (shrink !== undefined) style.flexShrink = shrink;
  if (p.basis === "content") style.flexBasis = "content";
  else if (typeof p.basis === "number") style.flexBasis = cssExtent(p.basis);
  const min = p.min as { w?: TspExtent; h?: TspExtent } | undefined;
  const max = p.max as { w?: TspExtent; h?: TspExtent } | undefined;
  if (min && typeof min === "object") {
    style.minWidth = cssExtent(min.w);
    style.minHeight = cssExtent(min.h);
  }
  if (max && typeof max === "object") {
    style.maxWidth = cssExtent(max.w);
    style.maxHeight = cssExtent(max.h);
  }

  const outside = actions?.outside;
  useEffect(() => {
    if (!outside) {
      return undefined;
    }
    const onPointerDown = (event: PointerEvent) => {
      const element = elementRef.current;
      if (element && event.target instanceof Node && !element.contains(event.target)) {
        emitAction(ctx, node.id, outside);
      }
    };
    document.addEventListener("pointerdown", onPointerDown, true);
    return () => document.removeEventListener("pointerdown", onPointerDown, true);
  }, [outside, ctx, node.id]);

  const swipe = actions?.swipe;
  useEffect(() => {
    const element = elementRef.current;
    if (!swipe || !element) {
      return undefined;
    }
    let dx = 0;
    let dy = 0;
    let timer = 0;
    const onWheel = (event: WheelEvent) => {
      dx += event.deltaX;
      dy += event.deltaY;
      window.clearTimeout(timer);
      timer = window.setTimeout(() => {
        dx = 0;
        dy = 0;
      }, 180);
      const act =
        Math.abs(dx) > 160
          ? dx > 0
            ? swipe.left
            : swipe.right
          : Math.abs(dy) > 400
            ? dy > 0
              ? swipe.up
              : swipe.down
            : undefined;
      if (act) {
        dx = 0;
        dy = 0;
        emitAction(ctx, node.id, act);
      }
    };
    element.addEventListener("wheel", onWheel, { passive: true });
    return () => {
      window.clearTimeout(timer);
      element.removeEventListener("wheel", onWheel);
    };
  }, [swipe, ctx, node.id]);

  const hovercard = p.hovercard as TspPropNode | undefined;
  const onMouseEnter = useCallback(
    (event: MouseEvent<HTMLElement>) => {
      if (hovercard && typeof hovercard === "object") {
        openHovercard(ctx.sf, hovercard, event.currentTarget);
      }
    },
    [hovercard, ctx.sf],
  );

  const ref = useCallback((element: HTMLElement | null) => {
    elementRef.current = element;
  }, []);

  const root: RootProps = {
    ref,
    className: cx(
      "sf",
      `sf-${node.k}`,
      p.hidden === true && "sf-hidden",
      (actions?.click || href) && "sf-act",
      node.settled && "sf-settled",
    ),
    "data-id": node.id,
    style,
  };
  if (typeof p.role === "string") root["data-role"] = p.role;
  const part = chatPartOf(p);
  if (part) root["data-chat-part"] = part;
  if (part === "thought" && isLiveThought(p)) root["data-live"] = "true";
  if (tone) root["data-tone"] = tone;
  if (p.mark === "pick" || p.mark === "drop") root["data-mark"] = p.mark;
  if (href) root["data-href"] = href;
  if (typeof p.title === "string") root.title = p.title;
  if (typeof p.aria === "string") root["aria-label"] = p.aria;
  if (hovercard) root.onMouseEnter = onMouseEnter;

  const click = actions?.click;
  if (click || href) {
    root.onClick = (event) => {
      if (event.defaultPrevented || window.getSelection()?.toString()) {
        return;
      }
      event.stopPropagation();
      if (click) {
        emitAction(ctx, node.id, click, { mods: eventMods(event) });
      } else if (href) {
        openExternal(href);
      }
    };
  }
  if (actions?.dblclick) {
    const act = actions.dblclick;
    root.onDoubleClick = (event) => {
      event.stopPropagation();
      emitAction(ctx, node.id, act, { mods: eventMods(event) });
    };
  }
  const menu = [...(actions?.menu ?? []), ...(actions?.hold ?? [])];
  if (menu.length > 0) {
    root.onContextMenu = (event) => {
      event.preventDefault();
      event.stopPropagation();
      showMenu(ctx, node.id, menu, event.clientX, event.clientY);
    };
  }
  return root;
}

function FallbackView({ node, root }: KindViewProps): ReactNode {
  const text = typeof node.p.text === "string" ? node.p.text : null;
  return (
    <div {...root}>
      {text}
      <Children node={node} />
    </div>
  );
}

/** Draws node `id` with its kind's view; nothing once the node is gone. `className` adds classes to its root. */
export function NodeView({ id, className }: { id: string; className?: string }): ReactNode {
  const node = useNode(id);
  const ctx = useSurface();
  if (!node) {
    return null;
  }
  return <BoundNode node={node} ctx={ctx} className={className} />;
}

function BoundNode({
  node,
  ctx,
  className,
}: {
  node: TspNodeRecord;
  ctx: SurfaceContextValue;
  className: string | undefined;
}): ReactNode {
  const root = useRootProps(node, ctx);
  if (className) {
    root.className = cx(root.className, className);
  }
  const View = chatView(node) ?? KIND_VIEWS[node.k] ?? FallbackView;
  return <View node={node} root={root} />;
}

/**
 * The node's children, in order (pass `ids` to draw a subset). `classOf` adds classes to a child's
 * root, for a parent whose sheet styles its children by position (a tool body's dividers).
 */
export function Children({
  node,
  ids,
  classOf,
}: {
  node: TspNodeRecord;
  ids?: readonly string[];
  classOf?: (id: string) => string | undefined;
}): ReactNode {
  return (ids ?? node.c).map((id) => <NodeView key={id} id={id} className={classOf?.(id)} />);
}
