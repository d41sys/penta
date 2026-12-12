/**
 * The `menu` kind: a button that opens a dropdown of commands
 * (https://docs.stencil.so/tern/elements/lists.html#menu). The program owns `open` and each
 * row's `checked`; a pointer change shows at once and holds until the program sends a value
 * that differs from the last one drawn.
 */

import { type ReactNode, useEffect, useRef, useState } from "react";
import { Pressable } from "../../components/ui";
import { useSurface, useSurfaceMeta, useViewState } from "../view/context";
import { cx, type KindViewProps, str } from "../view/node";
import { IconGlyph, keyCap } from "./icons";
import { labelFromId } from "./listModel";

interface MenuRow {
  id: string;
  label: string;
  icon?: string;
  keys?: string;
  detail?: string;
  checked?: boolean;
  radio?: string;
  disabled?: string | true;
  danger: boolean;
  items?: readonly MenuEntry[];
}

type MenuEntry =
  | { type: "sep"; key: string }
  | { type: "head"; key: string; text: string }
  | { type: "row"; key: string; row: MenuRow };

/** A local value shown over the program's `base`, until the program sends something else. */
interface Held<T> {
  value: T;
  base: unknown;
}

function parseEntries(items: unknown): MenuEntry[] {
  if (!Array.isArray(items)) return [];
  const entries: MenuEntry[] = [];
  let previous = "start";
  for (const raw of items) {
    let entry: MenuEntry | undefined;
    if (raw === "-") {
      entry = { type: "sep", key: `sep:${previous}` };
    } else if (typeof raw === "string") {
      entry = {
        type: "row",
        key: `row:${raw}`,
        row: { id: raw, label: labelFromId(raw), danger: false },
      };
    } else if (
      raw &&
      typeof raw === "object" &&
      "header" in raw &&
      typeof raw.header === "string"
    ) {
      entry = { type: "head", key: `head:${raw.header}`, text: raw.header };
    } else if (raw && typeof raw === "object" && "id" in raw && typeof raw.id === "string") {
      const fields: Record<string, unknown> = { ...raw };
      if (fields.hidden === true) continue;
      const keys = Array.isArray(fields.keys)
        ? fields.keys
        : typeof fields.keys === "string"
          ? [fields.keys]
          : [];
      const disabled = fields.disabled;
      entry = {
        type: "row",
        key: `row:${raw.id}`,
        row: {
          id: raw.id,
          label: str(fields.label) ?? labelFromId(raw.id),
          icon: str(fields.icon),
          keys:
            keys
              .filter((key): key is string => typeof key === "string")
              .map((key) => keyCap(key).cap)
              .join("") || undefined,
          detail: str(fields.detail),
          checked: typeof fields.checked === "boolean" ? fields.checked : undefined,
          radio: str(fields.radio),
          disabled: disabled === true ? true : typeof disabled === "string" ? disabled : undefined,
          danger: fields.danger === true,
          items: Array.isArray(fields.items) ? parseEntries(fields.items) : undefined,
        },
      };
    }
    if (entry) {
      entries.push(entry);
      previous = entry.key;
    }
  }
  return entries;
}

/** Ids of the submenu rows on the way to row `id` (the row itself included when it has one). */
function pathTo(entries: readonly MenuEntry[], id: string): string[] | undefined {
  for (const entry of entries) {
    if (entry.type !== "row") continue;
    const { row } = entry;
    if (row.id === id) return row.items ? [row.id] : [];
    const inner = row.items ? pathTo(row.items, id) : undefined;
    if (inner) return [row.id, ...inner];
  }
  return undefined;
}

/** Every row of `entries`, submenus included. */
function allRows(entries: readonly MenuEntry[]): MenuRow[] {
  return entries.flatMap((entry) =>
    entry.type === "row" ? [entry.row, ...(entry.row.items ? allRows(entry.row.items) : [])] : [],
  );
}

interface MenuPopProps {
  entries: readonly MenuEntry[];
  variant: string;
  align?: string;
  sub: boolean;
  active: string | undefined;
  openPath: readonly string[];
  setOpenPath: (path: string[]) => void;
  depth: number;
  checkedOf: (row: MenuRow) => boolean | undefined;
  choose: (row: MenuRow) => void;
}

function MenuPop(props: MenuPopProps): ReactNode {
  const { entries, depth, openPath } = props;
  const marks = entries.some(
    (entry) => entry.type === "row" && (entry.row.icon || entry.row.checked !== undefined),
  );
  return (
    <div
      className={cx("sf-menu-pop", marks && "marks", props.sub && "sf-menu-subpop")}
      role="menu"
      data-variant={props.variant}
      data-align={props.sub ? undefined : props.align}
    >
      {entries.map((entry) => {
        if (entry.type === "sep") {
          return <hr key={entry.key} className="sf-menu-sep" />;
        }
        if (entry.type === "head") {
          return (
            <div key={entry.key} className="sf-menu-head" role="presentation">
              {entry.text}
            </div>
          );
        }
        const { row } = entry;
        const checked = props.checkedOf(row);
        const isOpen = !!row.items && openPath[depth] === row.id;
        const roleProps =
          checked === undefined
            ? { role: "menuitem" }
            : { role: row.radio ? "menuitemradio" : "menuitemcheckbox", "aria-checked": checked };
        const lead =
          checked &&
          (row.radio ? (
            <i className="sf-menu-dot" />
          ) : (
            <i className="sf-menu-check">
              <IconGlyph name="check" />
            </i>
          ));
        const button = (
          <Pressable
            key={entry.key}
            tabIndex={-1}
            className={cx(
              "sf-menu-item",
              props.active === row.id && "active",
              checked && "on",
              row.disabled && "dis",
              row.danger && "danger",
              row.detail && "rich",
              row.items && "sub",
              isOpen && "open",
            )}
            {...roleProps}
            aria-disabled={row.disabled ? true : undefined}
            aria-haspopup={row.items ? "menu" : undefined}
            aria-expanded={row.items ? isOpen : undefined}
            data-act={row.id}
            title={typeof row.disabled === "string" ? row.disabled : undefined}
            onMouseEnter={() => {
              if (!row.disabled) {
                props.setOpenPath([...openPath.slice(0, depth), ...(row.items ? [row.id] : [])]);
              }
            }}
            onClick={(event) => {
              event.stopPropagation();
              if (row.disabled) return;
              if (row.items) {
                props.setOpenPath([...openPath.slice(0, depth), row.id]);
              } else {
                props.choose(row);
              }
            }}
          >
            <span className="sf-menu-lead" aria-hidden="true">
              {lead || (row.icon ? <IconGlyph name={row.icon} /> : null)}
            </span>
            <span className="sf-menu-text">
              <span className="sf-menu-label">{row.label}</span>
              {row.detail ? <span className="sf-menu-detail">{row.detail}</span> : null}
            </span>
            {row.keys ? (
              <span className="sf-menu-keys" aria-hidden="true">
                {row.keys}
              </span>
            ) : null}
            {row.items ? (
              <span className="sf-menu-more" aria-hidden="true">
                <IconGlyph name="chev-r" />
              </span>
            ) : null}
          </Pressable>
        );
        return isOpen && row.items ? (
          <div key={entry.key} className="sf-menu-subwrap">
            {button}
            <MenuPop {...props} entries={row.items} sub depth={depth + 1} />
          </div>
        ) : (
          button
        );
      })}
    </div>
  );
}

export function MenuView({ node, root }: KindViewProps): ReactNode {
  const ctx = useSurface();
  const meta = useSurfaceMeta(ctx.doc);
  const p = node.p;
  const elementRef = useRef<HTMLElement | null>(null);
  const entries = parseEntries(p.items);
  const [heldOpen, setHeldOpen] = useViewState<Held<boolean> | null>(node, "open", null);
  const [heldChecks, setHeldChecks] = useViewState<Record<string, Held<boolean>>>(
    node,
    "checks",
    {},
  );
  const [hoverPath, setHoverPath] = useState<string[] | null>(null);
  const live = ctx.session !== null && !meta.closed && ctx.doc.open.listen !== false;
  const disabled = p.disabled === true || typeof p.disabled === "string";
  const open =
    !disabled && (heldOpen && heldOpen.base === p.open ? heldOpen.value : p.open === true);
  const active = str(p.active);
  const openPath = hoverPath ?? (active ? (pathTo(entries, active) ?? []) : []);

  const checkedOf = (row: MenuRow): boolean | undefined => {
    if (row.checked === undefined && row.radio === undefined) return undefined;
    const held = heldChecks[row.id];
    return held && held.base === row.checked ? held.value : row.checked === true;
  };

  const setOpen = (next: boolean) => {
    if (!live) return;
    setHeldOpen({ value: next, base: p.open });
    setHoverPath(null);
    ctx.emit({ ev: "toggle", id: node.id, open: next });
  };
  const setOpenRef = useRef(setOpen);
  setOpenRef.current = setOpen;

  // A press outside closes it.
  useEffect(() => {
    if (!open) return undefined;
    const onPointerDown = (event: PointerEvent) => {
      const element = elementRef.current;
      if (element && event.target instanceof Node && !element.contains(event.target)) {
        setOpenRef.current(false);
      }
    };
    document.addEventListener("pointerdown", onPointerDown, true);
    return () => document.removeEventListener("pointerdown", onPointerDown, true);
  }, [open]);

  const choose = (row: MenuRow) => {
    if (!live) return;
    const was = checkedOf(row);
    if (was === undefined) {
      ctx.emit({ ev: "action", id: node.id, act: row.id });
    } else {
      const next = row.radio ? true : !was;
      const checks = { ...heldChecks, [row.id]: { value: next, base: row.checked } };
      if (row.radio) {
        for (const other of allRows(entries)) {
          if (other.radio === row.radio && other.id !== row.id) {
            checks[other.id] = { value: false, base: other.checked };
          }
        }
      }
      setHeldChecks(checks);
      ctx.emit({ ev: "action", id: node.id, act: row.id, checked: next });
    }
    setOpen(false);
  };

  const text = str(p.text);
  const icon = str(p.icon);
  const variant = p.trigger === "quiet" || p.trigger === "primary" ? p.trigger : "default";
  const label = text ? undefined : (str(p.title) ?? "Menu");
  const rootRef = root.ref;
  return (
    <div
      {...root}
      ref={(element) => {
        elementRef.current = element;
        rootRef(element);
      }}
      className={cx(root.className, open && "open")}
      title={undefined}
    >
      <Pressable
        tabIndex={-1}
        className={cx("sf-menu-trigger sf-button", !text && !icon && "square")}
        data-variant={variant}
        data-size={p.size === "sm" ? "sm" : "md"}
        aria-haspopup="menu"
        aria-expanded={open}
        aria-label={label}
        title={typeof p.disabled === "string" ? p.disabled : str(p.title)}
        disabled={disabled}
        onClick={(event) => {
          event.stopPropagation();
          setOpen(!open);
        }}
      >
        {icon || !text ? (
          <span className="sf-btn-ic" aria-hidden="true">
            <IconGlyph name={icon ?? "more"} />
          </span>
        ) : null}
        {text ? <span className="sf-btn-label">{text}</span> : null}
        {p.caret === true ? (
          <span className="sf-menu-caret" aria-hidden="true">
            <IconGlyph name="chev" />
          </span>
        ) : null}
      </Pressable>
      {open ? (
        <MenuPop
          entries={entries}
          variant={p.variant === "dense" ? "dense" : "default"}
          align={p.align === "end" ? "end" : "start"}
          sub={false}
          active={active}
          openPath={openPath}
          setOpenPath={setHoverPath}
          depth={0}
          checkedOf={checkedOf}
          choose={choose}
        />
      ) : null}
    </div>
  );
}
