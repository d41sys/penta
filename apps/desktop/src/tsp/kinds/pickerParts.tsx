/**
 * The picker's props as typed records and its row parts (lead, label, tags, facts), shared by the
 * sheet in `picker.tsx`. Wire data is read defensively: malformed entries are skipped.
 */

import { type CSSProperties, type MouseEvent, type ReactNode, useEffect, useState } from "react";
import { Pressable } from "../../components/ui";
import { TSP_TONES } from "../protocol";
import { useBlob } from "../view/context";
import { cx, num, str } from "../view/node";
import { plainText, Spans, spanStyle } from "../view/spans";
import { IconGlyph, iconGlyph, keyCap } from "./icons";
import {
  COLUMN_WIDTHS,
  type ColumnFormat,
  compactNumber,
  formatElapsed,
  initials,
  type PickerItem,
  type PickerLayout,
  seedHue,
  type TextRange,
} from "./listModel";
import { Marked } from "./marked";

export type Fields = Readonly<Record<string, unknown>>;

export function fields(value: unknown): Fields | undefined {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Fields)
    : undefined;
}

/** The records of an array prop, malformed entries dropped. */
export function records(value: unknown): Fields[] {
  return Array.isArray(value) ? value.map(fields).filter((entry) => entry !== undefined) : [];
}

function tone(value: unknown): string | undefined {
  return typeof value === "string" && TSP_TONES.has(value) ? value : undefined;
}

/** `true` or a reason string; anything else is not disabled. */
export function reason(value: unknown): string | true | undefined {
  return value === true ? true : typeof value === "string" ? value : undefined;
}

/** Key names as their joined keycaps (`⇧⏎`). */
function keyText(keys: readonly string[]): string {
  return keys.map((key) => keyCap(key).cap).join("");
}

function strings(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((entry) => typeof entry === "string") : [];
}

export interface PickerColumn {
  id: string;
  head: string;
  format: ColumnFormat;
  priority: number;
  min: number | undefined;
}

export function parseColumns(value: unknown): PickerColumn[] {
  return records(value)
    .filter((column) => typeof column.id === "string")
    .slice(0, 8)
    .map((column) => {
      const format = str(column.format) ?? "text";
      return {
        id: String(column.id),
        head: str(column.head) ?? "",
        format: format in COLUMN_WIDTHS ? (format as ColumnFormat) : "text",
        priority: num(column.priority) ?? 100,
        min: num(column.min),
      };
    });
}

export interface PickerAction {
  id: string;
  label: string;
  keys: string[];
  primary: boolean;
  end: boolean;
  danger: boolean;
  on: boolean;
  head: boolean;
  icon: string | undefined;
  disabled: string | true | undefined;
}

export function parseActions(value: unknown): PickerAction[] {
  return records(value)
    .filter((action) => typeof action.id === "string")
    .map((action) => ({
      id: String(action.id),
      label: str(action.label) ?? String(action.id),
      keys: strings(action.keys),
      primary: action.primary === true,
      end: action.end === true,
      danger: action.danger === true,
      on: action.on === true,
      head: action.head === true,
      icon: str(action.icon),
      disabled: reason(action.disabled),
    }));
}

/** Whether an action answers Escape (what the backdrop and the head's esc send). */
export function isEscape(action: PickerAction): boolean {
  return action.keys.some((key) => key === "esc" || key === "escape");
}

/** A button's tooltip: its label, then its keys (`Select  ⏎`). */
export function actionTitle(action: PickerAction): string {
  const why = typeof action.disabled === "string" ? `\n${action.disabled}` : "";
  return `${action.keys.length > 0 ? `${action.label}  ${keyText(action.keys)}` : action.label}${why}`;
}

export interface PickerScope {
  id: string;
  label: unknown;
  group: string | undefined;
  mark: Fields | undefined;
  icon: string | undefined;
  dot: string | undefined;
  count: number | undefined;
  disabled: string | true | undefined;
}

export function parseScopes(value: unknown): PickerScope[] {
  return records(value)
    .filter((scope) => typeof scope.id === "string")
    .map((scope) => ({
      id: String(scope.id),
      label: scope.label,
      group: str(scope.group),
      mark: fields(scope.mark),
      icon: str(scope.icon),
      dot: tone(scope.dot),
      count: num(scope.count),
      disabled: reason(scope.disabled),
    }));
}

/** An avatar: the blob picture, else the icon Penta has, else initials on a seeded gradient. */
function Mark({ mark, className }: { mark: Fields; className?: string }): ReactNode {
  const text = str(mark.text) ?? "";
  const blob = useBlob(str(mark.blob));
  const glyph = iconGlyph(mark.icon);
  if (blob) {
    return (
      <span className={cx("pk-mark logo", className)}>
        <img src={blob.url} alt="" />
      </span>
    );
  }
  if (glyph) {
    return (
      <span className={cx("pk-mark logo", className)} aria-hidden="true">
        <span className="ico">{glyph}</span>
      </span>
    );
  }
  const hue = seedHue(str(mark.seed) ?? text);
  return (
    <span
      className={cx("pk-mark", className)}
      style={{ "--pk-hue": String(hue) } as CSSProperties}
      aria-hidden="true"
    >
      {initials(text)}
    </span>
  );
}

/** The scope's lead (mark, icon or dot) — also a scope bar button's face. */
export function ScopeLead({ scope }: { scope: PickerScope }): ReactNode {
  if (scope.mark) return <Mark mark={scope.mark} />;
  if (scope.icon) return <IconGlyph name={scope.icon} />;
  if (scope.dot) return <span className="pk-dot" data-tone={scope.dot} />;
  return <span className="pk-initial">{plainText(scope.label).charAt(0).toUpperCase()}</span>;
}

/** Re-renders every second while `on`, for elapsed facts. */
export function useSecondTick(on: boolean): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!on) return undefined;
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [on]);
  return now;
}

function Lead({ item, layout }: { item: PickerItem; layout: PickerLayout }): ReactNode {
  const mark = fields(item.mark);
  const icon = str(item.icon);
  const dot = tone(item.dot);
  if (layout === "timeline") {
    const node = str(item.node) ?? "assistant";
    return (
      <span className="pk-lead">
        <span className={`pk-node n-${node}`}>
          {node === "tool" ? <IconGlyph name={icon ?? item.role ?? "tools"} /> : null}
        </span>
      </span>
    );
  }
  const visual = mark ? (
    <Mark mark={mark} />
  ) : icon || iconGlyph(item.role) ? (
    <IconGlyph name={icon ?? item.role} />
  ) : null;
  return (
    <span className="pk-lead">
      {visual}
      {dot && (!visual || layout !== "tree") ? (
        <span className={cx("pk-dot", visual && "corner")} data-tone={dot} />
      ) : null}
    </span>
  );
}

/** A mono label holding a `/` splits into a dim dir (truncating first) and its name. */
function Label({ item, hits }: { item: PickerItem; hits: readonly TextRange[] }): ReactNode {
  const label = item.label;
  const mono = item.mono === true;
  if (mono && typeof label === "string" && label.includes("/")) {
    const cut = label.lastIndexOf("/") + 1;
    const shifted = hits.map(([from, to]): TextRange => [from - cut, to - cut]);
    return (
      <span className="pk-label mono path">
        <span className="dir">
          <Marked text={label.slice(0, cut)} ranges={hits} />
        </span>
        <span className="name">
          <Marked text={label.slice(cut)} ranges={shifted} />
        </span>
      </span>
    );
  }
  return (
    <span className={cx("pk-label", mono && "mono")}>
      <Marked text={label} ranges={hits} />
    </span>
  );
}

function Tags({ item }: { item: PickerItem }): ReactNode {
  const badges = records(item.badges).filter((badge) => typeof badge.text === "string");
  const chips = records(item.chips).filter((chip) => typeof chip.text === "string");
  if (badges.length === 0 && chips.length === 0) return null;
  const rest = badges.slice(3);
  return (
    <span className="pk-tags">
      {badges.slice(0, 3).map((badge) => (
        <span
          key={`${String(badge.text)}:${String(badge.tone)}`}
          className="pk-badge"
          data-tone={tone(badge.tone)}
          title={str(badge.title)}
        >
          {String(badge.text)}
        </span>
      ))}
      {rest.length > 0 ? (
        <span className="pk-badge more" title={rest.map((badge) => String(badge.text)).join("\n")}>
          +{rest.length}
        </span>
      ) : null}
      {chips.map((chip) => (
        <span
          key={String(chip.text)}
          className={cx("pk-chip", chip.on === true && "on", chip.auto === true && "auto")}
        >
          {typeof chip.dot === "string" ? <ChipDot token={chip.dot} /> : null}
          {String(chip.text)}
        </span>
      ))}
    </span>
  );
}

/** A role or strip chip's dot; `token` is a span style naming its color. */
export function ChipDot({ token }: { token: string }) {
  const { className, style } = spanStyle(token);
  return <span className={cx("pk-chip-dot", className)} style={style} />;
}

export interface FactColumn extends PickerColumn {
  /** Its drawn width in px; 0 when hidden. */
  width: number;
  index: number;
}

function Fact({
  value,
  column,
  title,
  since,
  now,
}: {
  value: unknown;
  column: FactColumn;
  title: string | undefined;
  since: number;
  now: number;
}): ReactNode {
  let body: ReactNode;
  if (typeof value === "number") {
    if (column.format === "bar") {
      const fill = Math.max(0, Math.min(1, value));
      body = (
        <span className="pk-meter" title={`${Math.round(fill * 100)}%`}>
          <i style={{ width: `${fill * 100}%` }} />
        </span>
      );
    } else if (column.format === "elapsed") {
      body = formatElapsed(value + Math.max(0, now - since));
    } else {
      body = compactNumber(value);
    }
  } else {
    body = <Spans text={value} />;
  }
  const whole = typeof value === "number" ? undefined : plainText(value);
  return (
    <span
      className={`pk-fact c${column.index} f-${column.format}`}
      style={{ width: column.width }}
      title={column.format === "bar" ? title : whole || undefined}
    >
      {body}
    </span>
  );
}

export interface RowProps {
  item: PickerItem;
  layout: PickerLayout;
  columns: readonly FactColumn[];
  hits: readonly TextRange[];
  selected: boolean;
  current: boolean;
  hasCurrent: boolean;
  top: number;
  height: number;
  arrival: { name: string; delay: number } | undefined;
  /** When each `elapsed` fact's value arrived, for the running timer. */
  since: number;
  now: number;
  onClick: (event: MouseEvent<HTMLElement>) => void;
}

export function PickerRow(props: RowProps): ReactNode {
  const { item, layout } = props;
  const disabled = reason(item.disabled);
  const depth = layout === "tree" ? Math.max(0, Math.floor(num(item.depth) ?? 0)) : 0;
  const facts = fields(item.facts) ?? {};
  const title = str(item.title) ?? (typeof disabled === "string" ? disabled : undefined);
  const detail = item.detail !== undefined && plainText(item.detail) !== "";
  const node = str(item.node);
  return (
    <Pressable
      tabIndex={-1}
      onClick={props.onClick}
      className={cx(
        "pk-row",
        props.selected && "sel",
        props.current && "cur",
        disabled && "off",
        props.arrival?.name,
      )}
      role="option"
      id={`pk-${item.id}`}
      aria-selected={props.selected}
      aria-disabled={disabled ? true : undefined}
      data-pk="row"
      data-v={item.id}
      data-tone={tone(item.tone)}
      data-node={layout === "timeline" ? (node ?? "assistant") : node}
      title={title}
      style={{
        top: props.top,
        height: props.height,
        ...(props.arrival ? { animationDelay: `${props.arrival.delay}ms` } : {}),
      }}
    >
      {layout === "tree" ? (
        <span className={cx("pk-guides", item.dot === "accent" && "lit")} aria-hidden="true">
          {Array.from({ length: depth }, (_, level) => `g${level}`).map((key) => (
            <span key={key} className="pk-g" />
          ))}
          <span
            className={cx(
              "pk-chev",
              item.open === true && "open",
              item.open === undefined && "leaf",
            )}
          >
            {item.open === undefined ? null : <IconGlyph name="chev-r" />}
          </span>
        </span>
      ) : null}
      <Lead item={item} layout={layout} />
      <span className="pk-txt">
        <span className="pk-l1">
          <Label item={item} hits={props.hits} />
          <Tags item={item} />
          {detail && layout !== "cards" ? (
            <span className="pk-detail">
              <span className="t">
                <Spans text={item.detail} />
              </span>
            </span>
          ) : null}
        </span>
        {detail && layout === "cards" ? (
          <span className="pk-l2 pk-detail">
            <span className="t">
              <Spans text={item.detail} />
            </span>
          </span>
        ) : null}
      </span>
      {props.columns.some((column) => column.width > 0) ? (
        <span className="pk-facts">
          {props.columns.map((column) =>
            column.width > 0 ? (
              <Fact
                key={column.id}
                value={facts[column.id]}
                column={column}
                title={str(item.title)}
                since={props.since}
                now={props.now}
              />
            ) : null,
          )}
        </span>
      ) : null}
      {props.hasCurrent ? (
        <span className="pk-cur" aria-hidden="true">
          {props.current ? <IconGlyph name="check" /> : null}
        </span>
      ) : null}
    </Pressable>
  );
}

/** Column heads, laid out as the facts are. */
export function ColumnHeads({ columns }: { columns: readonly FactColumn[] }): ReactNode {
  return (
    <span className="pk-facts heads">
      {columns.map((column) =>
        column.width > 0 ? (
          <span
            key={column.id}
            className={`pk-fact c${column.index} f-${column.format}`}
            style={{ width: column.width }}
          >
            {column.head}
          </span>
        ) : null,
      )}
    </span>
  );
}
