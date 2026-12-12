/**
 * Tern Surface Protocol (TSP) v1 shapes Penta's terminal speaks. The normative spec is
 * https://docs.stencil.so/tern/protocol/; omp (MIT, packages/wire/src/tsp.ts) is the producer
 * these mirror. A program writes `ESC _ tsp;<verb>;<params>;<body> ESC \` on the pty and Penta
 * answers on the pty's input side with `r` replies and `e` events.
 */

export const TSP_VERSION = 1;
/** Largest message body Penta takes in one APC string before the program chunks it. */
export const TSP_APC_LIMIT = 65_536;
/** Frames a program may have unacknowledged. */
export const TSP_CREDITS = 2;

/** The v1 vocabulary omp sends. */
export const TSP_KINDS = [
  "col",
  "row",
  "card",
  "section",
  "rule",
  "spacer",
  "text",
  "md",
  "code",
  "diff",
  "ansi",
  "math",
  "image",
  "media",
  "web",
  "attachment",
  "kv",
  "table",
  "tree",
  "json",
  "badge",
  "kbd",
  "icon",
  "spinner",
  "shimmer",
  "elapsed",
  "progress",
  "rate",
  "list",
  "item",
  "tabs",
  "editor",
  "input",
  "button",
  "buttons",
  "menu",
  "doc",
  "status",
  "seg",
  "overlay",
  "toast",
  "rows",
  "picker",
  "prefs",
  "tool",
  "checklist",
  "agent",
  "chart",
  "meter",
  "effort",
  "shell",
  "el",
] as const;

/** Kinds whose `text` prop the `text` and `splice` ops address (omp's list plus the spec's `el`). */
export const TSP_TEXT_KINDS: ReadonlySet<string> = new Set([
  "text",
  "md",
  "code",
  "ansi",
  "math",
  "editor",
  "input",
  "shimmer",
  "doc",
  "el",
]);

/** A node as it travels in an `add` op. */
export interface TspWireNode {
  id: string;
  k: string;
  p?: Record<string, unknown>;
  c?: TspWireNode[];
}

/** An id-less node, as in a `hovercard`. */
export interface TspPropNode {
  k: string;
  p?: Record<string, unknown>;
  c?: TspPropNode[];
}

export type TspScrollBy = "line-up" | "line-down" | "page-up" | "page-down" | "start" | "end";

export type TspOp =
  | readonly ["add", string, string, string | null, TspWireNode]
  | readonly ["set", string, Record<string, unknown>]
  | readonly ["text", string, "append" | "replace", string]
  | readonly ["splice", string, number, number, string]
  | readonly ["move", string, string, string | null]
  | readonly ["del", string]
  | readonly ["settle", string]
  | readonly ["focus", string | null]
  | readonly ["reveal", string, "start" | "end" | "nearest"]
  | readonly ["scroll", string, TspScrollBy]
  | readonly ["suspend"]
  | readonly ["resume"];

export type TspSurfaceMode = "inline" | "screen" | "flow";

/** Verb `o`. */
export interface TspOpen {
  id: string;
  mode?: TspSurfaceMode;
  title?: string;
  role?: string;
  adopt?: boolean;
  listen?: boolean;
  closable?: boolean;
  chat?: boolean;
  font?: string;
}

/** Semantic colour of a node's chrome. */
export type TspTone =
  | "neutral"
  | "accent"
  | "info"
  | "success"
  | "warning"
  | "error"
  | "pending"
  | "muted"
  | "user";

export const TSP_TONES: ReadonlySet<string> = new Set([
  "neutral",
  "accent",
  "info",
  "success",
  "warning",
  "error",
  "pending",
  "muted",
  "user",
]);

/** One styled run of text. */
export interface TspSpan {
  t: string;
  s?: string;
  fg?: string;
  fx?: "shimmer" | "pulse" | "none";
  href?: string;
  from?: number;
  to?: number;
  status?: string;
  title?: string;
  hovercard?: TspPropNode;
  /** The sources this run cites (`text` citations). */
  cite?: TspCiteSource | readonly TspCiteSource[];
}

/** A source a span cites. */
export interface TspCiteSource {
  href: string;
  title?: string;
  n?: number;
  site?: string;
  snippet?: string;
}

export type TspText = string | readonly TspSpan[];

/** A context-menu entry of `actions.menu`. */
export type TspMenuEntry =
  | string
  | { header: string }
  | {
      id: string;
      label?: string;
      icon?: string;
      detail?: string;
      keys?: readonly string[];
      checked?: boolean;
      radio?: boolean;
      disabled?: boolean | string;
      danger?: boolean;
      hidden?: boolean;
      items?: readonly TspMenuEntry[];
    };

/** What pointer gestures on a node do (the common `actions` prop). */
export interface TspActions {
  click?: string;
  dblclick?: string;
  menu?: readonly TspMenuEntry[];
  hold?: readonly TspMenuEntry[];
  outside?: string;
  swipe?: { left?: string; right?: string; up?: string; down?: string };
}

/** Size bound: `"40ch"`, `"10lines"`, or a fraction of the available extent. */
export type TspExtent = string | number;

/** Verb `e`: terminal → program events. */
export type TspEvent =
  | { ev: "ack"; sf: string; s: number }
  | { ev: "resize"; sf?: string; cols: number; cell?: { w: number; h: number }; visible?: boolean }
  | { ev: "theme"; dark: boolean }
  | { ev: "motion"; reduce: boolean }
  | { ev: "features"; features: readonly string[] }
  | { ev: "visible"; sf?: string; visible: boolean }
  | { ev: "toggle"; sf: string; id: string; key?: string; collapsed: boolean }
  | { ev: "toggle"; sf: string; id: string; open: boolean; item?: string }
  | { ev: "select"; sf: string; id: string; item: string; values?: Record<string, unknown> }
  | { ev: "activate"; sf: string; id: string; item: string; values?: Record<string, unknown> }
  | { ev: "range"; sf: string; id: string; from: number; to: number }
  | {
      ev: "action";
      sf: string;
      id: string;
      act: string;
      value?: unknown;
      item?: string;
      mods?: readonly string[];
      checked?: boolean;
      values?: Record<string, unknown>;
    }
  | {
      ev: "change";
      sf: string;
      id: string;
      item?: string;
      value?: unknown;
      text?: string;
      checked?: boolean;
      name?: string;
      values?: Record<string, unknown>;
    }
  | { ev: "comment"; sf: string; id: string; quote: string; at: number; note: string }
  | { ev: "comment"; sf: string; id: string; comment: string; note: string }
  | { ev: "uncomment"; sf: string; id: string; comment: string }
  | { ev: "editing"; sf: string; id: string; on: boolean }
  | {
      ev: "edit";
      sf: string;
      id: string;
      from: number;
      to: number;
      text: string;
      cursor: number;
      len: number;
    }
  | { ev: "undo"; sf: string; id: string }
  | { ev: "send"; sf: string; id: string; text: string }
  | { ev: "focus"; sf: string; id: string }
  | { ev: "error"; sf?: string; s?: number; op?: number; sheet?: string; msg: string }
  /** From a view: an `el` with an unknown tag. */
  | { ev: "error"; sf: string; id: string; msg: string }
  | { ev: "gone"; sf?: string; ids: readonly string[] };

/** An event a node view raises: the session adds the surface id. */
export type TspNodeEvent = TspEvent extends infer E
  ? E extends { sf: string; id: string }
    ? Omit<E, "sf">
    : never
  : never;
