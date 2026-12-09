/**
 * `prefs`: a program's settings page or sheet, drawn from its data; the program owns every value
 * and every key. https://docs.stencil.so/tern/elements/work.html#prefs
 */

import {
  type CSSProperties,
  type DragEvent,
  type MouseEvent,
  type ReactNode,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
} from "react";
import type { TspDocument, TspNodeRecord } from "../document";
import type { TspNodeEvent } from "../protocol";
import { useSurface, useTspSettings } from "../view/context";
import { cx, type KindViewProps, NodeView, num, str } from "../view/node";
import { IconGlyph, keyCap } from "./icons";
import { keyed } from "./workShared";

interface Option {
  value: string;
  label?: string;
  detail?: string;
}

type Control =
  | { k: "switch"; on?: boolean }
  | { k: "choice"; value?: string; options?: Option[]; style?: string; mono?: boolean }
  | {
      k: "number";
      value?: number;
      min?: number;
      max?: number;
      step?: number;
      unit?: string;
      labels?: Record<string, string>;
    }
  | { k: "text"; value?: string; placeholder?: string; secret?: boolean; mono?: boolean }
  | { k: "keys"; keys?: string[][] }
  | { k: "multi"; values?: string[]; options?: Option[]; ordered?: boolean }
  | { k: "action"; act?: string; label?: string };

interface Row {
  id: string;
  label?: string;
  hint?: string;
  warning?: string;
  disabled?: string;
  changed?: boolean;
  defaultLabel?: string;
  control?: Control;
}

interface Section {
  id?: string;
  title?: string;
  page?: string;
  rows: Row[];
}

interface Page {
  id: string;
  label?: string;
  group?: string;
  icon?: string;
  disabled?: string;
  changed?: number;
}

interface Editing {
  row: string;
  option?: string;
  draft?: string;
  cursor?: number;
}

type Emit = (event: TspNodeEvent) => void;

function isObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function list<T>(value: unknown, keep: (entry: Record<string, unknown>) => boolean): T[] {
  return Array.isArray(value)
    ? (value.filter((entry) => isObject(entry) && keep(entry)) as T[])
    : [];
}

const hasId = (entry: Record<string, unknown>) => typeof entry.id === "string";

function sectionsOf(value: unknown): Section[] {
  return list<Record<string, unknown>>(value, () => true).map((section) => ({
    id: str(section.id),
    title: str(section.title),
    page: str(section.page),
    rows: list<Row>(section.rows, hasId),
  }));
}

function optionsOf(value: unknown): Option[] {
  return list<Option>(value, (entry) => typeof entry.value === "string");
}

function optionLabel(option: Option | undefined, fallback: string): string {
  return option?.label ?? option?.value ?? fallback;
}

/** Where a child of the page goes: its `slot`, else omp's role, else a picker to the editor. */
function slotOf(child: TspNodeRecord | undefined): string {
  if (!child) {
    return "extra";
  }
  const slot = str(child.p.slot);
  if (slot) {
    return slot === "editor" || slot === "search" || slot.startsWith("section:") ? slot : "extra";
  }
  switch (child.p.role) {
    case "omp.prefs.preview.status":
      return "section:status-line";
    case "omp.prefs.editor":
      return "editor";
    case "omp.prefs.search":
      return "search";
  }
  return child.k === "picker" ? "editor" : "extra";
}

/** The region (`main`, `dock`, `layer`) the node sits in. */
function regionOf(doc: TspDocument, node: TspNodeRecord): string {
  let at: TspNodeRecord | undefined = node;
  while (at?.parent && at.parent !== doc.id) {
    at = doc.get(at.parent);
  }
  return at?.id ?? "main";
}

/** Text with the query's words wrapped in `<mark>`. */
function Marked({ text, words }: { text: string; words: readonly string[] }): ReactNode {
  if (words.length === 0) {
    return text;
  }
  const pattern = new RegExp(
    `(${words.map((word) => word.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|")})`,
    "gi",
  );
  return keyed(
    text.split(pattern).map((part, index) => ({ part, hit: index % 2 === 1 })),
    (entry) => entry.part,
  ).map(({ key, item: { part, hit } }) => (hit ? <mark key={key}>{part}</mark> : part));
}

/** A value the page shows at once while the program's answer is on its way; a new prop wins. */
function useOptimistic<T>(prop: T): [T, (next: T) => void] {
  const [local, setLocal] = useState<{ prop: T; value: T } | null>(null);
  const same = local !== null && JSON.stringify(local.prop) === JSON.stringify(prop);
  return [same && local ? local.value : prop, (next) => setLocal({ prop, value: next })];
}

/** The next stepper value: the next `labels` key, else `value ± step` within `min`/`max`. */
function stepValue(
  control: Extract<Control, { k: "number" }>,
  value: number,
  dir: 1 | -1,
): number | undefined {
  if (isObject(control.labels)) {
    const keys = Object.keys(control.labels)
      .map(Number)
      .filter(Number.isFinite)
      .sort((a, b) => a - b);
    return dir > 0 ? keys.find((key) => key > value) : keys.reverse().find((key) => key < value);
  }
  const step = num(control.step) && (control.step ?? 0) > 0 ? (control.step ?? 1) : 1;
  let next = value + dir * step;
  const min = num(control.min);
  const max = num(control.max);
  if (min !== undefined) next = Math.max(min, next);
  if (max !== undefined) next = Math.min(max, next);
  return next === value ? undefined : next;
}

function Switch({
  on,
  small,
  onFlip,
}: {
  on: boolean;
  small?: boolean;
  onFlip: () => void;
}): ReactNode {
  return (
    <button
      type="button"
      tabIndex={-1}
      className={cx("pf-sw", on && "on", small && "sm")}
      role="switch"
      aria-checked={on}
      onClick={(event) => {
        event.stopPropagation();
        onFlip();
      }}
    >
      <i className="knob" />
    </button>
  );
}

function ChoiceMenu({
  row,
  options,
  value,
  editing,
  emit,
  id,
  onPick,
}: {
  row: string;
  options: readonly Option[];
  value: string;
  editing: Editing;
  emit: Emit;
  id: string;
  onPick: (value: string) => void;
}): ReactNode {
  const pointed = useRef<string | null>(null);
  const menuRef = useRef<HTMLDivElement | null>(null);
  const highlighted = editing.option ?? value;
  useLayoutEffect(() => {
    const menu = menuRef.current;
    const sel = menu?.querySelector<HTMLElement>(`.mi[data-v="${CSS.escape(highlighted)}"]`);
    if (menu && sel) {
      const top = sel.offsetTop;
      if (top < menu.scrollTop || top + sel.offsetHeight > menu.scrollTop + menu.clientHeight) {
        menu.scrollTop = top - (menu.clientHeight - sel.offsetHeight) / 2;
      }
    }
  }, [highlighted]);
  return (
    <div ref={menuRef} className="pf-menu" role="listbox">
      {editing.draft !== undefined ? (
        <div className="pf-filter">
          <IconGlyph name="search" />
          <span className="pre">
            {editing.draft.slice(0, editing.cursor ?? editing.draft.length)}
          </span>
          <span className="pf-caret" />
          <span className="post">
            {editing.draft.slice(editing.cursor ?? editing.draft.length)}
          </span>
        </div>
      ) : null}
      {options.map((option) => (
        <button
          key={option.value}
          type="button"
          tabIndex={-1}
          role="option"
          data-v={option.value}
          aria-selected={option.value === highlighted}
          className={cx(
            "mi",
            option.value === value && "cur",
            option.value === highlighted && "sel",
            option.detail && "two",
          )}
          onPointerEnter={() => {
            if (pointed.current !== option.value) {
              pointed.current = option.value;
              emit({ ev: "select", id, item: `${row}=${option.value}` });
            }
          }}
          onClick={(event) => {
            event.stopPropagation();
            onPick(option.value);
          }}
        >
          <span className="pf-check">
            {option.value === value ? <IconGlyph name="check" /> : null}
          </span>
          <span className="pf-ml">
            <span className="t">{optionLabel(option, option.value)}</span>
            {option.detail ? <span className="d">{option.detail}</span> : null}
          </span>
        </button>
      ))}
    </div>
  );
}

function Choice({
  row,
  control,
  editing,
  emit,
  id,
  enabled,
}: {
  row: Row;
  control: Extract<Control, { k: "choice" }>;
  editing: Editing | undefined;
  emit: Emit;
  id: string;
  enabled: boolean;
}): ReactNode {
  const options = optionsOf(control.options);
  const [value, setValue] = useOptimistic(str(control.value) ?? "");
  const popRef = useRef<HTMLDivElement | null>(null);
  const open = editing?.row === row.id && enabled;
  const labels = options.reduce((sum, option) => sum + optionLabel(option, "").length, 0);
  const segmented =
    control.style === "segmented" ||
    ((control.style ?? "auto") === "auto" &&
      options.length >= 2 &&
      options.length <= 4 &&
      labels <= 28);
  const pick = (next: string) => {
    if (!enabled) return;
    setValue(next);
    emit({ ev: "change", id, item: row.id, value: next });
  };

  useEffect(() => {
    if (!open) {
      return undefined;
    }
    const onDown = (event: PointerEvent) => {
      if (event.target instanceof Node && !popRef.current?.contains(event.target)) {
        emit({ ev: "action", id, act: "close", value: row.id });
      }
    };
    document.addEventListener("pointerdown", onDown, true);
    return () => document.removeEventListener("pointerdown", onDown, true);
  }, [open, emit, id, row.id]);

  if (segmented) {
    return (
      <div className={cx("pf-seg", control.mono && "mono")}>
        {options.map((option) => (
          <button
            key={option.value}
            type="button"
            tabIndex={-1}
            aria-pressed={option.value === value}
            className={cx(option.value === value && "on")}
            title={option.detail}
            onClick={(event) => {
              event.stopPropagation();
              pick(option.value);
            }}
          >
            {optionLabel(option, option.value)}
          </button>
        ))}
      </div>
    );
  }
  const current = options.find((option) => option.value === value);
  return (
    <div ref={popRef} className={cx("pf-pop", open && "open")}>
      <button
        type="button"
        tabIndex={-1}
        className={cx("pf-pick", control.mono && "mono")}
        aria-haspopup="listbox"
        aria-expanded={open}
        onClick={(event) => {
          event.stopPropagation();
          if (!enabled) return;
          emit(
            open
              ? { ev: "action", id, act: "close", value: row.id }
              : { ev: "activate", id, item: row.id },
          );
        }}
      >
        <span className="v">{optionLabel(current, value)}</span>
        <IconGlyph name="chev" />
      </button>
      {open && editing ? (
        <ChoiceMenu
          row={row.id}
          options={options}
          value={value}
          editing={editing}
          emit={emit}
          id={id}
          onPick={pick}
        />
      ) : null}
    </div>
  );
}

function Multi({
  row,
  control,
  editing,
  emit,
  id,
  enabled,
}: {
  row: Row;
  control: Extract<Control, { k: "multi" }>;
  editing: Editing | undefined;
  emit: Emit;
  id: string;
  enabled: boolean;
}): ReactNode {
  const options = optionsOf(control.options);
  const propValues = Array.isArray(control.values)
    ? control.values.filter((value): value is string => typeof value === "string")
    : [];
  const [values, setValues] = useOptimistic(propValues);
  const [drag, setDrag] = useState<string | null>(null);
  const sel = editing?.row === row.id ? editing.option : undefined;
  const send = (next: string[]) => {
    if (!enabled) return;
    setValues(next);
    emit({ ev: "change", id, item: row.id, value: next });
  };

  if (!control.ordered) {
    return (
      <div className="pf-chips">
        {options.map((option) => {
          const on = values.includes(option.value);
          return (
            <button
              key={option.value}
              type="button"
              tabIndex={-1}
              className={cx("pf-chip", on && "on", sel === option.value && "sel")}
              aria-pressed={on}
              title={option.detail}
              onClick={(event) => {
                event.stopPropagation();
                const next = on
                  ? values.filter((value) => value !== option.value)
                  : [...values, option.value];
                send(options.map((entry) => entry.value).filter((value) => next.includes(value)));
              }}
            >
              {optionLabel(option, option.value)}
            </button>
          );
        })}
      </div>
    );
  }

  const byValue = new Map(options.map((option) => [option.value, option]));
  const order = [
    ...values.filter((value) => byValue.has(value)),
    ...options.map((option) => option.value).filter((value) => !values.includes(value)),
  ];
  const onDrop = (event: DragEvent<HTMLLIElement>, target: string) => {
    event.preventDefault();
    const moved = drag;
    setDrag(null);
    if (!moved || moved === target) return;
    const box = event.currentTarget.getBoundingClientRect();
    const after = event.clientY > box.top + box.height / 2;
    const enabledList = values.filter((value) => value !== moved);
    const at = enabledList.indexOf(target);
    const next = [...enabledList];
    next.splice(at < 0 ? next.length : at + (after ? 1 : 0), 0, moved);
    send(next);
  };
  return (
    <ul className="pf-order">
      {order.map((value) => {
        const on = values.includes(value);
        return (
          <li
            key={value}
            className={cx("pf-oi", on && "on", sel === value && "sel", drag === value && "drag")}
            onDragOver={(event) => {
              if (drag) event.preventDefault();
            }}
            onDrop={(event) => onDrop(event, value)}
            onDragStart={(event) => {
              event.dataTransfer.effectAllowed = "move";
              event.dataTransfer.setData("text/plain", value);
              setDrag(value);
            }}
            onDragEnd={() => setDrag(null)}
          >
            <span className="pf-grip" draggable={enabled}>
              <IconGlyph name="grip" />
            </span>
            <span className="n">{on ? values.indexOf(value) + 1 : ""}</span>
            <span className="label">{optionLabel(byValue.get(value), value)}</span>
            <Switch
              small
              on={on}
              onFlip={() =>
                send(on ? values.filter((entry) => entry !== value) : [...values, value])
              }
            />
          </li>
        );
      })}
    </ul>
  );
}

function ControlView({
  row,
  editing,
  emit,
  id,
}: {
  row: Row;
  editing: Editing | undefined;
  emit: Emit;
  id: string;
}): ReactNode {
  const control = row.control;
  const enabled = !row.disabled;
  const [on, setOn] = useOptimistic(control?.k === "switch" && control.on === true);
  const [number, setNumber] = useOptimistic(
    control?.k === "number" ? (num(control.value) ?? 0) : 0,
  );
  if (!control) {
    return null;
  }
  switch (control.k) {
    case "switch":
      return (
        <Switch
          on={on}
          onFlip={() => {
            if (!enabled) return;
            setOn(!on);
            emit({ ev: "change", id, item: row.id, value: !on });
          }}
        />
      );
    case "choice":
      return (
        <Choice
          row={row}
          control={control}
          editing={editing}
          emit={emit}
          id={id}
          enabled={enabled}
        />
      );
    case "number": {
      const down = stepValue(control, number, -1);
      const up = stepValue(control, number, 1);
      const label = isObject(control.labels) ? str(control.labels[String(number)]) : undefined;
      const step = (next: number | undefined) => {
        if (!enabled || next === undefined) return;
        setNumber(next);
        emit({ ev: "change", id, item: row.id, value: next });
      };
      return (
        <div className="pf-step">
          <button
            type="button"
            tabIndex={-1}
            aria-label="Decrease"
            disabled={down === undefined}
            onClick={(event) => {
              event.stopPropagation();
              step(down);
            }}
          >
            −
          </button>
          <span className="v">{label ?? `${number}${control.unit ? ` ${control.unit}` : ""}`}</span>
          <button
            type="button"
            tabIndex={-1}
            aria-label="Increase"
            disabled={up === undefined}
            onClick={(event) => {
              event.stopPropagation();
              step(up);
            }}
          >
            +
          </button>
        </div>
      );
    }
    case "text": {
      const editingThis = editing?.row === row.id;
      const value = str(control.value) ?? "";
      const draft = editing?.draft ?? value;
      const cursor = Math.max(0, Math.min(draft.length, editing?.cursor ?? draft.length));
      const shown = (text: string) => (control.secret ? "•".repeat([...text].length) : text);
      return (
        <button
          type="button"
          tabIndex={-1}
          className={cx(
            "pf-in",
            control.mono && "mono",
            editingThis && "editing",
            control.secret && "secret",
          )}
          onClick={(event) => {
            event.stopPropagation();
            if (enabled) emit({ ev: "activate", id, item: row.id });
          }}
        >
          {editingThis ? (
            <span className="v">
              {shown(draft.slice(0, cursor))}
              <span className="pf-caret" />
              {shown(draft.slice(cursor))}
            </span>
          ) : value ? (
            <span className="v">{shown(value)}</span>
          ) : (
            <span className="ph">{control.placeholder ?? "Not set"}</span>
          )}
        </button>
      );
    }
    case "keys":
      return keyed(Array.isArray(control.keys) ? control.keys : [], String).map(
        ({ key: chordKey, item: chord }) => (
          <span key={chordKey} className="pf-chord">
            {keyed(Array.isArray(chord) ? chord : [], String).map(({ key: capKey, item: key }) => (
              <span key={capKey} className="kbd">
                {keyCap(String(key)).cap}
              </span>
            ))}
          </span>
        ),
      );
    case "multi":
      return (
        <Multi
          row={row}
          control={control}
          editing={editing}
          emit={emit}
          id={id}
          enabled={enabled}
        />
      );
    case "action":
      return (
        <button
          type="button"
          tabIndex={-1}
          className="pf-act"
          onClick={(event) => {
            event.stopPropagation();
            if (enabled) emit({ ev: "action", id, act: control.act ?? "edit", value: row.id });
          }}
        >
          {control.label ?? "Edit…"}
        </button>
      );
    default:
      return null;
  }
}

function RowView({
  row,
  editing,
  focus,
  words,
  emit,
  id,
}: {
  row: Row;
  editing: Editing | undefined;
  focus: string | undefined;
  words: readonly string[];
  emit: Emit;
  id: string;
}): ReactNode {
  const kind = row.control?.k;
  const resettable = row.changed === true && !row.disabled && kind !== "action" && kind !== "keys";
  return (
    <div
      className={cx(
        "pf-row",
        row.changed && "changed",
        row.warning && "warn",
        row.disabled && "off",
        editing?.row === row.id && "editing",
        kind === "multi" && "stack",
        kind === "keys" && "pf-key",
        focus === row.id && "focus",
      )}
      data-row={row.id}
      title={row.disabled}
    >
      <span
        className="pf-dot"
        title={
          row.changed
            ? row.defaultLabel
              ? `Changed from default: ${row.defaultLabel}`
              : "Changed from default"
            : undefined
        }
      />
      <div className="pf-lbl">
        <div className="t">
          {row.warning ? <IconGlyph name="warn" className="pf-warn" /> : null}
          <Marked text={row.label ?? row.id} words={words} />
        </div>
        {row.hint ? (
          <div className="h">
            <Marked text={row.hint} words={words} />
          </div>
        ) : null}
        {row.warning ? <div className="h pf-warn">{row.warning}</div> : null}
        {row.disabled ? <div className="h pf-why">{row.disabled}</div> : null}
      </div>
      <div className="pf-ctl">
        {resettable ? (
          <button
            type="button"
            tabIndex={-1}
            className="pf-reset"
            onClick={(event) => {
              event.stopPropagation();
              emit({ ev: "change", id, item: row.id, value: null });
            }}
          >
            Reset
          </button>
        ) : null}
        <ControlView row={row} editing={editing} emit={emit} id={id} />
      </div>
    </div>
  );
}

function SectionView({
  section,
  previews,
  editing,
  focus,
  words,
  emit,
  id,
}: {
  section: Section;
  previews: readonly string[];
  editing: Editing | undefined;
  focus: string | undefined;
  words: readonly string[];
  emit: Emit;
  id: string;
}): ReactNode {
  return (
    <section
      className={cx("pf-sec", section.id !== undefined && focus === section.id && "focus")}
      data-sec={section.id}
    >
      {section.title ? <h2 className="pf-sec-t">{section.title}</h2> : null}
      {section.rows.length > 0 ? (
        <div className="pf-rows">
          {section.rows.map((row) => (
            <RowView
              key={row.id}
              row={row}
              editing={editing}
              focus={focus}
              words={words}
              emit={emit}
              id={id}
            />
          ))}
        </div>
      ) : null}
      {previews.length > 0 ? (
        <div className="pf-preview">
          {previews.map((child) => (
            <NodeView key={child} id={child} />
          ))}
        </div>
      ) : null}
    </section>
  );
}

/** Starts each new page or query at the top, then keeps the program's focus (a row or a section) in view. */
function useFocusScroll(
  scroller: { current: HTMLDivElement | null },
  focus: string | undefined,
  docKey: string,
): void {
  const shown = useRef<string | null>(null);
  useLayoutEffect(() => {
    const box = scroller.current;
    if (!box) {
      return;
    }
    if (shown.current !== docKey) {
      shown.current = docKey;
      box.scrollTop = 0;
    }
    if (!focus) {
      return;
    }
    const escaped = CSS.escape(focus);
    const row = box.querySelector<HTMLElement>(`[data-row="${escaped}"]`);
    const target = row ?? box.querySelector<HTMLElement>(`[data-sec="${escaped}"]`);
    if (!target) {
      return;
    }
    const outer = box.getBoundingClientRect();
    const inner = target.getBoundingClientRect();
    if (!row) {
      box.scrollTop += inner.top - outer.top - 12;
    } else if (inner.top < outer.top) {
      box.scrollTop += inner.top - outer.top - 12;
    } else if (inner.bottom > outer.bottom) {
      box.scrollTop += inner.bottom - outer.bottom + 12;
    }
  }, [scroller, focus, docKey]);
}

type Placement = "page" | "beside" | "overlay";

export function PrefsView({ node, root }: KindViewProps): ReactNode {
  const ctx = useSurface();
  const settings = useTspSettings();
  const p = node.p;
  const id = node.id;
  const emit = ctx.emit;
  const title = str(p.title) ?? "Settings";
  const pages = list<Page>(p.pages, hasId);
  const pageId = str(p.page) ?? "";
  const pageIndex = pages.findIndex((page) => page.id === pageId);
  const page = pages[pageIndex];
  const query = (str(p.query) ?? "").trim();
  const searching = query !== "";
  const words = searching ? query.split(/\s+/) : [];
  const focus = str(p.focus);
  const editing: Editing | undefined =
    isObject(p.editing) && typeof p.editing.row === "string"
      ? {
          row: p.editing.row,
          option: str(p.editing.option),
          draft: str(p.editing.draft),
          cursor: num(p.editing.cursor),
        }
      : undefined;
  const sections = sectionsOf(p.sections);

  const slots = new Map<string, string[]>();
  for (const child of node.c) {
    const slot = slotOf(ctx.doc.get(child));
    slots.set(slot, [...(slots.get(slot) ?? []), child]);
  }
  const previewsOf = (section: Section) =>
    section.id ? (slots.get(`section:${section.id}`) ?? []) : [];
  const shown = sections.filter(
    (section) => section.rows.length > 0 || previewsOf(section).length > 0,
  );
  const searchChild = slots.get("search")?.[0];
  const editors = slots.get("editor") ?? [];
  const extras = slots.get("extra") ?? [];

  const region = regionOf(ctx.doc, node);
  const placement: Placement =
    region === "layer" ? (settings.prefsPlacement === "beside" ? "beside" : "overlay") : "page";

  const pfRef = useRef<HTMLElement | null>(null);
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const [rail, setRail] = useState(false);
  const [aside, setAside] = useState<number | null>(null);
  const [hostHeight, setHostHeight] = useState<number | null>(null);
  const docKey = `${pageId}\u0000${query}`;

  useLayoutEffect(() => {
    const element = pfRef.current;
    if (!element) {
      return undefined;
    }
    const observer = new ResizeObserver(() => setRail(element.clientWidth < 760));
    observer.observe(element);
    return () => observer.disconnect();
  }, []);

  // The page fills the region's host: its height is the main scroller's.
  useLayoutEffect(() => {
    const host = placement === "page" ? pfRef.current?.closest<HTMLElement>(".sf-main") : null;
    if (!host) {
      setHostHeight(null);
      return undefined;
    }
    const measure = () => {
      const pad = host.firstElementChild ? getComputedStyle(host.firstElementChild) : null;
      const inset = pad
        ? Number.parseFloat(pad.paddingTop) + Number.parseFloat(pad.paddingBottom)
        : 0;
      setHostHeight(Math.max(240, host.clientHeight - inset));
    };
    const observer = new ResizeObserver(measure);
    observer.observe(host);
    measure();
    return () => observer.disconnect();
  }, [placement]);

  // Docked beside the transcript: the sheet takes its width from the pane and the program lays out in the rest.
  const session = ctx.session;
  const prefsWidth = settings.prefsWidth;
  useLayoutEffect(() => {
    const surface =
      placement === "beside" ? pfRef.current?.closest<HTMLElement>(".sf-surface") : null;
    if (!surface) {
      setAside(null);
      return undefined;
    }
    const measure = () => {
      const width = Math.round(Math.min(prefsWidth, surface.clientWidth * 0.6));
      setAside(width);
      surface.style.setProperty("--sf-aside", `${width}px`);
      session?.setAsideWidth(width);
    };
    const observer = new ResizeObserver(measure);
    observer.observe(surface);
    measure();
    return () => {
      observer.disconnect();
      surface.style.removeProperty("--sf-aside");
      session?.setAsideWidth(null);
    };
  }, [placement, prefsWidth, session]);

  useFocusScroll(scrollRef, focus, docKey);

  const openPage = (target: Page | undefined) => {
    if (target && !target.disabled) {
      emit({ ev: "action", id, act: "page", value: target.id });
    }
  };
  const close = () => emit({ ev: "action", id, act: "close" });

  const groups: { heading?: string; pages: Page[] }[] = [];
  for (const entry of pages) {
    const last = groups[groups.length - 1];
    if (last && last.heading === entry.group) {
      last.pages.push(entry);
    } else {
      groups.push({ heading: entry.group, pages: [entry] });
    }
  }

  const sectionViews = (entries: readonly Section[]) =>
    entries.map((section, index) => (
      <SectionView
        key={section.id ?? `#${index}`}
        section={section}
        previews={previewsOf(section)}
        editing={editing}
        focus={focus}
        words={words}
        emit={emit}
        id={id}
      />
    ));

  let body: ReactNode;
  if (searching) {
    const parts: { page: string; sections: Section[] }[] = [];
    for (const section of shown) {
      const key = section.page ?? "";
      const last = parts[parts.length - 1];
      if (last && last.page === key) last.sections.push(section);
      else parts.push({ page: key, sections: [section] });
    }
    body =
      parts.length === 0 ? (
        <div className="pf-none">No settings match “{query}”</div>
      ) : (
        keyed(parts, (part) => part.page ?? "").map(({ key, item: part }) => {
          const target = pages.find((entry) => entry.id === part.page);
          return (
            <div key={key} className="pf-part">
              {part.page ? (
                <button
                  type="button"
                  tabIndex={-1}
                  className={cx("pf-part-h", target?.disabled && "off")}
                  title={target?.disabled}
                  onClick={() => openPage(target)}
                >
                  <IconGlyph name={target?.icon ?? "sliders"} />
                  <span>{target?.label ?? part.page}</span>
                </button>
              ) : null}
              <div className="pf-part-b">{sectionViews(part.sections)}</div>
            </div>
          );
        })
      );
  } else {
    body = sections.some((section) => section.rows.length > 0) ? (
      sectionViews(shown)
    ) : (
      <div className="pf-none">Nothing to set here</div>
    );
  }

  const sheet = placement === "beside";
  const caret = num(p.cursor);
  const pfStyle = {
    ...(aside !== null ? { "--tv-aside": `${aside}px` } : {}),
    ...(hostHeight !== null ? { height: `${hostHeight}px` } : {}),
  } as CSSProperties;

  const pf = (
    <section
      ref={pfRef}
      className={cx("pf", "on", placement, (rail || sheet) && "rail", sheet && "sheet")}
      aria-label={title}
      style={pfStyle}
    >
      <nav className="pf-nav">
        <div className="pf-brand">
          <span className="pf-mark" />
          <span className="pf-brand-t">{title}</span>
          {sheet ? (
            <button
              type="button"
              tabIndex={-1}
              className="icon-btn pf-close"
              aria-label="Close"
              onClick={close}
            >
              <IconGlyph name="x" />
            </button>
          ) : null}
        </div>
        <div className={cx("pf-search", searchChild && "has-field")}>
          <IconGlyph name="search" />
          {searchChild ? (
            <div className="pf-field">
              <NodeView id={searchChild} />
            </div>
          ) : (
            <span className={cx("q", !query && caret === undefined && "ph")}>
              {caret === undefined ? (
                query || "Search settings"
              ) : (
                <>
                  <span className="pre">{(str(p.query) ?? "").slice(0, caret)}</span>
                  <span className="pf-caret" />
                  <span className="post">{(str(p.query) ?? "").slice(caret)}</span>
                </>
              )}
            </span>
          )}
        </div>
        <div className="pf-groups">
          {keyed(groups, (group) => group.heading ?? "").map(({ key, item: group }) => (
            <div key={key} className="nav-group pf-group">
              {group.heading ? <div className="nav-head">{group.heading}</div> : null}
              <div className="pf-items">
                {group.pages.map((entry) => (
                  <button
                    key={entry.id}
                    type="button"
                    tabIndex={-1}
                    className={cx(
                      "nav-row",
                      entry.id === pageId && !searching && "on",
                      entry.disabled && "off",
                    )}
                    data-v={entry.id}
                    title={
                      entry.disabled ?? (rail || sheet ? (entry.label ?? entry.id) : undefined)
                    }
                    aria-current={entry.id === pageId ? "page" : undefined}
                    onClick={() => openPage(entry)}
                  >
                    <IconGlyph name={entry.icon ?? "sliders"} />
                    <span className="lbl">{entry.label ?? entry.id}</span>
                    {entry.changed && entry.changed > 0 ? (
                      <span
                        className="meta pf-changed"
                        title={`${entry.changed} changed from default`}
                      >
                        {entry.changed}
                      </span>
                    ) : null}
                  </button>
                ))}
              </div>
            </div>
          ))}
        </div>
      </nav>
      <div ref={scrollRef} className="pf-scroll">
        <div key={docKey} className="pf-doc arrive">
          <header className={cx("pf-head", searching && "pf-found")}>
            <div className="pf-eyebrow mono">
              {searching
                ? "Search"
                : page
                  ? `${String(pageIndex + 1).padStart(2, "0")} · ${page.label ?? page.id}`
                  : title}
            </div>
            <h1 className="pf-title">
              {searching ? `Results for “${query}”` : (page?.label ?? page?.id ?? title)}
            </h1>
            {!searching && str(p.lead) ? <p className="pf-lead">{str(p.lead)}</p> : null}
          </header>
          {body}
          {extras.length > 0 ? (
            <div className="pf-extra">
              {extras.map((child) => (
                <NodeView key={child} id={child} />
              ))}
            </div>
          ) : null}
        </div>
      </div>
      {sheet ? null : (
        <div className="pf-top">
          <button type="button" tabIndex={-1} className="btn sm quiet" onClick={close}>
            <span className="kbd">esc</span>Close
          </button>
        </div>
      )}
      <div className={cx("pf-editor", editors.length > 0 && "on")}>
        {editors.map((child) => (
          <NodeView key={child} id={child} />
        ))}
      </div>
    </section>
  );

  // A click on the backdrop closes; a click on a row (not on its control) selects it.
  const rootClick = root.onClick;
  const rootProps = {
    ...root,
    title: undefined,
    onClick: (event: MouseEvent<HTMLElement>) => {
      const target = event.target instanceof Element ? event.target : null;
      if (target?.classList.contains("pf-backdrop")) {
        close();
        return;
      }
      const row = target?.closest<HTMLElement>(".pf-row[data-row]")?.dataset.row;
      if (row) {
        emit({ ev: "select", id, item: row });
      }
      rootClick?.(event);
    },
  };

  return (
    <div {...rootProps} className={cx(root.className, `pf-${placement}`)}>
      {placement === "overlay" ? <div className="pf-backdrop">{pf}</div> : pf}
    </div>
  );
}
