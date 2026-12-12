/**
 * The el kind: https://docs.stencil.so/tern/elements/el.html. One HTML element of an allowed tag
 * with the program's classes and allowlisted attributes, its `text` before its children, and
 * pointer-only checkbox and radio controls whose flips raise `change`.
 */

import {
  createElement,
  type MouseEvent,
  type ReactNode,
  useCallback,
  useEffect,
  useLayoutEffect,
  useRef,
  useSyncExternalStore,
} from "react";
import type { TspNodeRecord } from "../document";
import type { TspActions, TspMenuEntry } from "../protocol";
import { tspScopeName } from "../stylesheet";
import { type SurfaceContextValue, useSurface } from "../view/context";
import {
  Children,
  cx,
  eventMods,
  type KindView,
  type KindViewProps,
  type RootProps,
} from "../view/node";
import { openMenu } from "../view/popups";
import {
  clickFlips,
  controlName,
  controlType,
  controlValue,
  type ElControlType,
  FLIP_FIELD,
  firstControl,
  flipSlot,
  formValues,
  isChecked,
  isDisabled,
  isLabel,
  nearestLabel,
  radioGroup,
} from "./elForm";
import "../styles/el.css";

/** Allowed tags and the element each draws as. */
const TAGS: Readonly<Record<string, string>> = {
  div: "div",
  span: "span",
  p: "p",
  section: "section",
  header: "header",
  footer: "footer",
  nav: "nav",
  aside: "aside",
  main: "main",
  article: "article",
  figure: "figure",
  blockquote: "blockquote",
  ul: "ul",
  ol: "ol",
  li: "li",
  dl: "dl",
  dt: "dt",
  dd: "dd",
  h1: "h1",
  h2: "h2",
  h3: "h3",
  h4: "h4",
  pre: "pre",
  code: "code",
  kbd: "kbd",
  strong: "strong",
  b: "b",
  em: "em",
  i: "i",
  del: "del",
  mark: "mark",
  hr: "hr",
  table: "table",
  thead: "thead",
  tbody: "tbody",
  tr: "tr",
  th: "th",
  td: "td",
  label: "label",
  button: "button",
  form: "div",
};

/** Attributes Tern owns, which `attrs` never sets. */
const OWNED: Readonly<Record<string, true>> = {
  "data-id": true,
  "data-role": true,
  "data-tone": true,
  "data-mark": true,
  "data-href": true,
  "data-scope": true,
  "aria-label": true,
  "aria-checked": true,
};
const NAMED = /^(?:data|aria)-[a-z0-9_-]+$/;
/** Allowlisted names React spells differently from HTML. */
const REACT_NAMES: Readonly<Record<string, string>> = { colspan: "colSpan", rowspan: "rowSpan" };

/** Unknown-tag errors already sent, once per node version. */
const reported = new WeakSet<TspNodeRecord>();

/** The program's classes, without Tern's `sf` and `sf-*`. */
function programClasses(value: unknown): string | undefined {
  if (typeof value !== "string") {
    return undefined;
  }
  const names = value.split(/\s+/).filter((name) => name && !/^sf(?:-|$)/.test(name));
  return names.length > 0 ? names.join(" ") : undefined;
}

/** The allowlisted `attrs`, as React props. */
function programAttrs(value: unknown, control: boolean): Record<string, string> {
  const out: Record<string, string> = {};
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return out;
  }
  for (const [name, raw] of Object.entries(value)) {
    if (typeof raw !== "string" && typeof raw !== "boolean" && typeof raw !== "number") {
      continue;
    }
    if (typeof raw === "number" && !Number.isFinite(raw)) {
      continue;
    }
    const allowed =
      REACT_NAMES[name] !== undefined ||
      (name === "role" && !control) ||
      (NAMED.test(name) &&
        !OWNED[name] &&
        !(control && (name === "aria-labelledby" || name === "aria-disabled")));
    if (allowed) {
      out[REACT_NAMES[name] ?? name] = String(raw);
    }
  }
  return out;
}

/** The element a node draws as, and the error an unknown tag or input type reports. */
function resolveTag(node: TspNodeRecord): { element: string; error?: string } {
  const tag = typeof node.p.tag === "string" ? node.p.tag : "div";
  if (tag === "input") {
    const type = node.p.type;
    return {
      element: "div",
      error:
        typeof type === "string" ? `unknown el tag input type ${type}` : "unknown el tag input",
    };
  }
  const element = TAGS[tag];
  return element ? { element } : { element: "div", error: `unknown el tag ${tag}` };
}

function labelId(sf: string, id: string): string {
  return `${tspScopeName(sf)}-${id.replace(/[^A-Za-z0-9_-]/g, "_")}`;
}

/** Controls flip only while their surface is open and its program listens. */
function inert(ctx: SurfaceContextValue): boolean {
  return ctx.session === null || ctx.doc.meta.closed || ctx.doc.open.listen === false;
}

/** Flips `control` as a click does and sends its `change`. */
function clickControl(ctx: SurfaceContextValue, control: TspNodeRecord): void {
  const flips = inert(ctx) ? [] : clickFlips(ctx.doc, control);
  if (flips.length === 0) {
    return;
  }
  for (const { node, value } of flips) {
    ctx.doc.setViewState(flipSlot(node), FLIP_FIELD, { value, base: node.p.checked === true });
  }
  const name = controlName(control);
  const values = formValues(ctx.doc, control.id);
  ctx.emit({
    ev: "change",
    id: control.id,
    ...(name ? { name } : {}),
    value: controlValue(control),
    checked: isChecked(ctx.doc, control),
    ...(values ? { values } : {}),
  });
}

/** Raises action `act` from `node`, with its form's `values`. */
function fire(
  ctx: SurfaceContextValue,
  node: TspNodeRecord,
  act: string,
  element: HTMLElement,
  extra: { mods?: string[]; checked?: boolean } = {},
): void {
  const values = formValues(ctx.doc, node.id);
  const withValues = values ? { values } : {};
  if (act === "select" || act === "activate") {
    ctx.emit({ ev: act, id: node.id, item: node.id, ...withValues });
    return;
  }
  const text = element.textContent ?? "";
  if (act === "copy" && text) {
    void navigator.clipboard?.writeText(text);
    return;
  }
  const eq = act.indexOf("=");
  ctx.emit({
    ev: "action",
    id: node.id,
    ...(eq > 0 ? { act: act.slice(0, eq), value: act.slice(eq + 1) } : { act }),
    ...(extra.mods && extra.mods.length > 0 ? { mods: extra.mods } : {}),
    ...(extra.checked !== undefined ? { checked: extra.checked } : {}),
    ...withValues,
  });
}

function actionsOf(node: TspNodeRecord): TspActions | undefined {
  const actions = node.p.actions;
  return actions && typeof actions === "object" && !Array.isArray(actions)
    ? (actions as TspActions)
    : undefined;
}

function hasSelection(): boolean {
  return Boolean(window.getSelection()?.toString());
}

/** Pointer handlers of an element's `actions`, carrying its form's `values`. */
function actionHandlers(
  ctx: SurfaceContextValue,
  node: TspNodeRecord,
  root: RootProps,
): Partial<RootProps> {
  const actions = actionsOf(node);
  const handlers: Partial<RootProps> = {};
  const click = actions?.click;
  if (click) {
    handlers.onClick = (event) => {
      if (event.defaultPrevented || hasSelection()) {
        return;
      }
      event.stopPropagation();
      fire(ctx, node, click, event.currentTarget, { mods: eventMods(event) });
    };
  }
  const dblclick = actions?.dblclick;
  if (dblclick) {
    // A double click on an element with `dblclick` selects no word.
    handlers.onMouseDown = (event) => {
      if (event.detail > 1) {
        event.preventDefault();
      }
    };
    handlers.onDoubleClick = (event) => {
      event.stopPropagation();
      fire(ctx, node, dblclick, event.currentTarget, { mods: eventMods(event) });
    };
  }
  const menu: readonly TspMenuEntry[] = [...(actions?.menu ?? []), ...(actions?.hold ?? [])];
  if (menu.length > 0) {
    handlers.onContextMenu = (event) => {
      event.preventDefault();
      event.stopPropagation();
      const element = event.currentTarget;
      openMenu(ctx.sf, menu, event.clientX, event.clientY, (entry) => {
        fire(ctx, node, entry.id, element, {
          ...(entry.checked === undefined ? {} : { checked: !entry.checked }),
        });
      });
    };
  }
  if (click || dblclick) {
    handlers.className = cx(root.className, !root.className.includes("sf-act") && "sf-act");
  }
  return handlers;
}

function useUnknownTagError(node: TspNodeRecord, error: string | undefined): void {
  const ctx = useSurface();
  useEffect(() => {
    if (error && !reported.has(node)) {
      reported.add(node);
      ctx.emit({ ev: "error", id: node.id, msg: error });
    }
  }, [ctx, node, error]);
}

function ElControl({ node, root, type }: KindViewProps & { type: ElControlType }): ReactNode {
  const ctx = useSurface();
  const { doc } = ctx;
  const slot = flipSlot(node);
  const subscribe = useCallback(
    (listener: () => void) => doc.subscribe(`view:${slot}`, listener),
    [doc, slot],
  );
  useSyncExternalStore(subscribe, () => doc.viewState.get(slot));
  const checked = isChecked(doc, node);
  const disabled = isDisabled(node);

  // A change of `checked` drops the flip for good; a radio the program checks drops its group's
  // flips too, so the others show their own `checked`.
  const prop = node.p.checked === true;
  const lastProp = useRef(prop);
  useEffect(() => {
    if (lastProp.current === prop) {
      return;
    }
    lastProp.current = prop;
    const dropped = type === "radio" && prop ? [node, ...radioGroup(doc, node)] : [node];
    for (const member of dropped) {
      doc.setViewState(flipSlot(member), FLIP_FIELD, undefined);
    }
  }, [doc, node, prop, type]);

  // `checked` on a span is no DOM property, so React would not draw it as an attribute.
  const element = useRef<HTMLElement | null>(null);
  useLayoutEffect(() => {
    element.current?.toggleAttribute("checked", checked);
  }, [checked]);
  const rootRef = root.ref;
  const ref = useCallback(
    (el: HTMLElement | null) => {
      element.current = el;
      rootRef(el);
    },
    [rootRef],
  );

  const label = typeof node.p.aria === "string" ? undefined : nearestLabel(doc, node);
  const classes = programClasses(node.p.class);
  return createElement("span", {
    ...root,
    ...programAttrs(node.p.attrs, true),
    ...actionHandlers(ctx, node, root),
    ref,
    className: cx(root.className, classes),
    role: type,
    "aria-checked": checked ? "true" : "false",
    "aria-disabled": disabled ? "true" : "false",
    "aria-labelledby": label ? labelId(ctx.sf, label.id) : undefined,
    disabled: disabled || undefined,
    onClick: (event: MouseEvent<HTMLElement>) => {
      event.stopPropagation();
      clickControl(ctx, node);
    },
  });
}

function ElView({ node, root }: KindViewProps): ReactNode {
  const ctx = useSurface();
  const type = controlType(node);
  const { element, error } = resolveTag(node);
  useUnknownTagError(node, type ? undefined : error);
  if (type) {
    return <ElControl node={node} root={root} type={type} />;
  }
  const p = node.p;
  const tag = typeof p.tag === "string" ? p.tag : "div";
  const empty = tag === "hr" || tag === "input";
  const text = !empty && typeof p.text === "string" && p.text !== "" ? p.text : null;
  const handlers = actionHandlers(ctx, node, root);
  const props: Record<string, unknown> = {
    ...root,
    ...programAttrs(p.attrs, false),
    ...handlers,
    className: cx(handlers.className ?? root.className, programClasses(p.class)),
  };
  if (tag === "button") {
    props.type = "button";
  }
  if (isLabel(node)) {
    props.id = labelId(ctx.sf, node.id);
    const first = firstControl(ctx.doc, node);
    if (first && !isDisabled(first)) {
      props.style = { ...root.style, cursor: "pointer" };
    }
    const own = handlers.onClick;
    props.onClick = (event: MouseEvent<HTMLElement>) => {
      const control = firstControl(ctx.doc, node);
      if (control && !hasSelection()) {
        clickControl(ctx, control);
      }
      own?.(event);
    };
  }
  return empty
    ? createElement(element, props)
    : createElement(element, props, text, <Children node={node} />);
}

export const EL_VIEWS: Record<string, KindView> = { el: ElView };
