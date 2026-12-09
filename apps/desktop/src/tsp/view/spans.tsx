/**
 * Styled text runs (`TspSpan[]`), per https://docs.stencil.so/tern/elements/text.html#spans.
 * Each style token becomes a `sf-t-<token>` class; a token that names an omp theme key colours the
 * run with `--omp-<key>` (a `…Bg` key sets the background) and also draws as the semantic token it
 * maps to, following omp's precedence: a foreground key wins over a tone, a tone over a background
 * key. Paths split into their directory and name, key ids draw as keycaps, Private-Use glyphs draw
 * as icons, and cited runs get citation markers.
 */

import type { CSSProperties, MouseEvent, ReactNode } from "react";
import { openExternal, safeHref } from "../../lib/externalLinks";
import type { TspCiteSource, TspPropNode, TspSpan, TspText } from "../protocol";
import ompDark from "../theme/omp/dark.json";
import { useSurface } from "./context";
import { cx } from "./node";
import { openHovercard } from "./popups";

const THEME_KEYS = new Set(Object.keys(ompDark.colors));
const TONE_TOKENS = new Set([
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
const TOKEN = /^[A-Za-z][\w-]*$/;
const HEX = /^#(?:[0-9a-f]{3}|[0-9a-f]{6}|[0-9a-f]{8})$/i;

/** omp theme keys that draw as a semantic token (besides their own colour). */
const PROGRAM_TOKENS: Readonly<Record<string, string>> = {
  borderAccent: "accent",
  customMessageLabel: "accent",
  mdListBullet: "accent",
  statusLineModel: "accent",
  syntaxFunction: "accent",
  thinkingMedium: "accent",
  borderMuted: "dim",
  statusLineSep: "dim",
  thinkingOff: "dim",
  border: "muted",
  mdCodeBlockBorder: "muted",
  mdHr: "muted",
  mdLinkUrl: "muted",
  mdQuote: "muted",
  mdQuoteBorder: "muted",
  statusLineOutput: "muted",
  statusLineSpend: "muted",
  statusLineUntracked: "muted",
  syntaxComment: "muted",
  syntaxOperator: "muted",
  syntaxPunctuation: "muted",
  thinkingText: "muted",
  thinkingMinimal: "muted",
  toolDiffContext: "muted",
  thinkingXhigh: "error",
  thinkingMax: "error",
  toolDiffRemoved: "error",
  statusLineCost: "success",
  statusLineGitClean: "success",
  statusLineStaged: "success",
  syntaxString: "success",
  bashMode: "warning",
  statusLineDirty: "warning",
  statusLineGitDirty: "warning",
  thinkingHigh: "warning",
  pythonMode: "info",
  statusLineContext: "info",
  statusLineSubagents: "info",
  syntaxKeyword: "info",
  syntaxType: "info",
  thinkingLow: "info",
  mdCode: "code",
  mdCodeBlock: "code",
  mdHeading: "strong",
  toolTitle: "strong",
  mdLink: "link",
  statusLinePath: "path",
  syntaxNumber: "num",
  toolDiffAdded: "ins",
};

/** The semantic tokens of a style string, each once (theme keys mapped). */
function semanticTokens(s: string | undefined): string[] {
  const tokens = new Set<string>();
  for (const token of (s ?? "").split(/\s+/)) {
    if (TOKEN.test(token)) {
      tokens.add(PROGRAM_TOKENS[token] ?? token);
    }
  }
  return [...tokens];
}

/** Classes and inline colours for a space-separated style string. */
export function spanStyle(
  s: string | undefined,
  fg?: string,
): { className: string; style?: CSSProperties } {
  const tokens = (s ?? "").split(/\s+/).filter((token) => TOKEN.test(token));
  const style: CSSProperties = {};
  let colored = false;
  for (const token of tokens) {
    if (THEME_KEYS.has(token) && !token.endsWith("Bg")) {
      style.color = `var(--omp-${token})`;
      colored = true;
      break;
    }
  }
  if (!colored && !tokens.some((token) => TONE_TOKENS.has(token))) {
    const bg = tokens.find((token) => THEME_KEYS.has(token) && token.endsWith("Bg"));
    if (bg) {
      style.backgroundColor = `var(--omp-${bg})`;
    }
  }
  if (fg && HEX.test(fg)) {
    style.color = fg;
  }
  return {
    className: cx("sf-span", ...semanticTokens(s).map((token) => `sf-t-${token}`)),
    ...(Object.keys(style).length > 0 ? { style } : {}),
  };
}

/** Private-Use codepoints (Nerd Font icons): the BMP area and planes 15 and 16. */
const PUA = /[\uE000-\uF8FF]|[\u{F0000}-\u{10FFFF}]/u;
const PUA_SPLIT = /([\uE000-\uF8FF]|[\u{F0000}-\u{10FFFF}])/u;

function hasToken(s: string | undefined, token: string): boolean {
  return semanticTokens(s).includes(token);
}

/** Splits Private-Use glyphs out of runs without `icon` into their own `icon` runs. */
export function splitIcons(spans: readonly TspSpan[]): TspSpan[] {
  const out: TspSpan[] = [];
  for (const span of spans) {
    if (!PUA.test(span.t) || hasToken(span.s, "icon") || span.href || span.cite) {
      out.push(span);
      continue;
    }
    for (const part of span.t.split(PUA_SPLIT)) {
      if (!part) continue;
      out.push(
        PUA.test(part)
          ? { ...span, t: part, s: span.s ? `${span.s} icon` : "icon" }
          : { ...span, t: part },
      );
    }
  }
  return out;
}

/** A span list from a `TspText`-like value: strings become unstyled runs, junk is dropped. */
export function toSpans(text: unknown): TspSpan[] {
  if (typeof text === "string") {
    return text ? [{ t: text }] : [];
  }
  if (!Array.isArray(text)) {
    return [];
  }
  const spans: TspSpan[] = [];
  for (const item of text as unknown[]) {
    if (typeof item === "string") {
      spans.push({ t: item });
    } else if (item && typeof (item as TspSpan).t === "string") {
      spans.push(item as TspSpan);
    }
  }
  return spans;
}

// --- Keycaps ---------------------------------------------------------------------------------

const MAC = typeof navigator !== "undefined" && /Mac|iPhone|iPad/.test(navigator.platform);
const KEY_ID = /^[a-z0-9]+(?:\+[a-z0-9]+)*$|^[a-z0-9]+(?:\+[a-z0-9]+)*\+[^\sa-z0-9]$/i;
const MAC_KEYS: Readonly<Record<string, string>> = {
  ctrl: "⌃",
  control: "⌃",
  alt: "⌥",
  opt: "⌥",
  option: "⌥",
  shift: "⇧",
  cmd: "⌘",
  meta: "⌘",
  super: "⌘",
  enter: "↩",
  return: "↩",
  esc: "⎋",
  escape: "⎋",
  tab: "⇥",
  backspace: "⌫",
  delete: "⌦",
  del: "⌦",
  up: "↑",
  down: "↓",
  left: "←",
  right: "→",
  pageup: "⇞",
  pagedown: "⇟",
  home: "↖",
  end: "↘",
  space: "Space",
};
const PC_KEYS: Readonly<Record<string, string>> = {
  ctrl: "Ctrl",
  control: "Ctrl",
  alt: "Alt",
  opt: "Alt",
  option: "Alt",
  shift: "Shift",
  cmd: "Win",
  meta: "Win",
  super: "Win",
  esc: "Esc",
  escape: "Esc",
  return: "Enter",
  pageup: "PgUp",
  pagedown: "PgDn",
  del: "Del",
};

/** A key id (`ctrl+r`, `shift+enter`) as its platform keycap (`⌃R`), or null for other text. */
function keycap(id: string, mac = MAC): string | null {
  if (!KEY_ID.test(id)) {
    return null;
  }
  const names = mac ? MAC_KEYS : PC_KEYS;
  const parts = id.split(/\+(?=.)/).map((part) => {
    const lower = part.toLowerCase();
    const named = names[lower];
    if (named) return named;
    return part.length === 1 || /^f\d{1,2}$/i.test(part)
      ? part.toUpperCase()
      : part.charAt(0).toUpperCase() + part.slice(1);
  });
  return parts.join(mac ? "" : "+");
}

// --- Paths -----------------------------------------------------------------------------------

const POSITION = /(?::\d+(?:[:-]\d+)?|#L\d+(?:-L?\d+)?)$/;

/** A path's directory (through its last `/`), file name and position suffix (`:12`, `#L3`). */
function splitPath(text: string): { dir: string; name: string; ln: string } {
  const ln = POSITION.exec(text)?.[0] ?? "";
  const path = text.slice(0, text.length - ln.length);
  const slash = path.lastIndexOf("/");
  return { dir: path.slice(0, slash + 1), name: path.slice(slash + 1), ln };
}

/** A path's text: the quiet directory, the name and the quiet position. */
export function PathText({ text }: { text: string }): ReactNode {
  const { dir, name, ln } = splitPath(text);
  return (
    <>
      {dir ? <span className="dir">{dir}</span> : null}
      {name}
      {ln ? <span className="ln">{ln}</span> : null}
    </>
  );
}

// --- Links -----------------------------------------------------------------------------------

/** The tooltip of a link: its address and how to open it. */
export function linkTitle(href: string): string {
  return `${href}  ${MAC ? "⌘" : "Ctrl"}-click to open`;
}

/** Opens a link on ⌘-click (Ctrl-click), as Tern's default "Open links with" does. */
export function onLinkClick(event: MouseEvent<HTMLElement>, href: string): void {
  event.preventDefault();
  if ((MAC ? event.metaKey : event.ctrlKey) && !event.shiftKey) {
    event.stopPropagation();
    openExternal(href);
  }
}

// --- Citations -------------------------------------------------------------------------------

export type CiteLook = "chip" | "pill" | "note";

/** A span's sources whose `href` is a link Penta may open, rewritten to its sanitized form. */
export function citeSources(span: TspSpan): TspCiteSource[] {
  const cite = span.cite;
  const list = (Array.isArray(cite) ? cite : cite ? [cite] : []) as TspCiteSource[];
  return list.flatMap((source) => {
    const href = source ? safeHref(source.href) : undefined;
    return href ? [{ ...source, href }] : [];
  });
}

/**
 * Numbers sources by `href` in order of first appearance; a source's own `n` wins, and the rest
 * take the next number no source claims.
 */
export function numberSources(spans: readonly TspSpan[]): Map<string, number> {
  const numbers = new Map<string, number>();
  const taken = new Set<number>();
  const all = spans.flatMap(citeSources);
  for (const source of all) {
    if (
      typeof source.n === "number" &&
      Number.isInteger(source.n) &&
      source.n >= 1 &&
      !numbers.has(source.href)
    ) {
      numbers.set(source.href, source.n);
      taken.add(source.n);
    }
  }
  let next = 1;
  for (const source of all) {
    if (numbers.has(source.href)) continue;
    while (taken.has(next)) next += 1;
    numbers.set(source.href, next);
    taken.add(next);
  }
  return numbers;
}

/** The name a pill shows: the source's `site`, else its host without `www.`. */
export function siteOf(source: TspCiteSource): string {
  if (source.site) return source.site;
  try {
    return new URL(source.href).host.replace(/^www\./, "");
  } catch {
    return source.href;
  }
}

function sourceCard(sources: readonly TspCiteSource[]): TspPropNode {
  return {
    k: "col",
    p: { gap: "sm", role: "sf-cite-card" },
    c: sources.map((source) => ({
      k: "col",
      c: [
        { k: "text", p: { spans: [{ t: source.title || siteOf(source), s: "strong" }] } },
        { k: "text", p: { spans: [{ t: source.href, s: "dim" }], truncate: "middle" } },
        ...(source.snippet
          ? [{ k: "text", p: { spans: [{ t: source.snippet, s: "muted" }], lines: 2 } }]
          : []),
      ],
    })),
  };
}

/** Opens a source on a plain click (not ⇧, not ending a text selection). */
function openSource(event: MouseEvent<HTMLElement>, href: string): void {
  event.preventDefault();
  event.stopPropagation();
  if (event.shiftKey || window.getSelection()?.toString()) return;
  openExternal(href);
}

function Cited({
  span,
  look,
  numbers,
  children,
}: {
  span: TspSpan;
  look: CiteLook;
  numbers: Map<string, number>;
  children: ReactNode;
}): ReactNode {
  const { sf } = useSurface();
  const sources = citeSources(span);
  const first = sources[0];
  if (!first) {
    return children;
  }
  const card = (event: { currentTarget: HTMLElement }, list: readonly TspCiteSource[]) =>
    openHovercard(sf, sourceCard(list), event.currentTarget);
  const copy = sources.map((source) => `[${numbers.get(source.href)}]`).join("");
  let marker: ReactNode;
  if (look === "pill") {
    marker = (
      <a
        className="pill"
        href={first.href}
        data-href={first.href}
        aria-label={`Source: ${siteOf(first)}`}
        onClick={(event) => openSource(event, first.href)}
        onMouseEnter={(event) => card(event, sources)}
      >
        <span className="dot" data-c={(numbers.get(first.href) ?? 1) % 6} />
        <span className="site">{siteOf(first)}</span>
        {sources.length > 1 ? <span className="more">+{sources.length - 1}</span> : null}
      </a>
    );
  } else {
    marker = sources.map((source) => {
      const n = numbers.get(source.href);
      return (
        <a
          key={source.href}
          className="n"
          href={source.href}
          data-href={source.href}
          aria-label={`Source ${n}: ${source.title || siteOf(source)}`}
          onClick={(event) => openSource(event, source.href)}
          onMouseEnter={look === "chip" ? (event) => card(event, [source]) : undefined}
        >
          {n}
        </a>
      );
    });
  }
  return (
    <span className="sf-cite" data-href={first.href}>
      {children && look === "note" ? (
        <a
          className="run"
          href={first.href}
          onClick={(event) => openSource(event, first.href)}
          onMouseEnter={(event) => card(event, sources)}
        >
          {children}
        </a>
      ) : children ? (
        <span className="run">{children}</span>
      ) : null}
      <span className="mk">
        <span className="cp">{copy}</span>
        {marker}
      </span>
    </span>
  );
}

// --- Runs ------------------------------------------------------------------------------------

function SpanBody({ span }: { span: TspSpan }): ReactNode {
  const s = span.s;
  if (span.t && hasToken(s, "path") && span.t.includes("/")) {
    return <PathText text={span.t} />;
  }
  return span.t;
}

/** One styled run. `gap` marks an icon run followed directly by text. */
export function SpanRun({ span, gap = false }: { span: TspSpan; gap?: boolean }): ReactNode {
  const { sf } = useSurface();
  const href = safeHref(span.href);
  const plain =
    !span.s && !span.fg && !href && !span.title && !span.status && !span.hovercard && !span.fx;
  if (plain || span.t === "") {
    return span.t;
  }
  const { className, style } = spanStyle(span.s, span.fg);
  const icon = hasToken(span.s, "icon");
  const key = hasToken(span.s, "key") ? keycap(span.t) : null;
  const hovercard = span.hovercard as TspPropNode | undefined;
  const common = {
    className: cx(
      className,
      href && "sf-link",
      icon && gap && "gap",
      span.fx && span.fx !== "none" && `sf-fx-${span.fx}`,
    ),
    style,
    title: href ? linkTitle(href) : key ? span.t : span.title,
    "aria-hidden": icon ? true : undefined,
    "data-status": span.status,
    onMouseEnter: hovercard
      ? (event: { currentTarget: HTMLElement }) => openHovercard(sf, hovercard, event.currentTarget)
      : undefined,
  };
  const body = key ?? <SpanBody span={span} />;
  if (href) {
    return (
      <a
        {...common}
        href={href}
        data-href={href}
        rel="noopener noreferrer"
        onClick={(event) => onLinkClick(event, href)}
      >
        {body}
      </a>
    );
  }
  return <span {...common}>{body}</span>;
}

/** A `TspText` value: a plain string or styled runs. `cite` picks how cited runs look. */
export function Spans({ text, cite = "chip" }: { text: unknown; cite?: CiteLook }): ReactNode {
  if (typeof text === "string" && !PUA.test(text)) {
    return text;
  }
  const spans = splitIcons(toSpans(text));
  if (spans.length === 0) {
    return null;
  }
  const numbers = spans.some((span) => span.cite) ? numberSources(spans) : new Map();
  // Runs have no ids; their character offset is a stable key while earlier runs keep their text.
  let offset = 0;
  return spans.map((span, at) => {
    const start = offset;
    offset += span.t.length;
    const next = spans.slice(at + 1).find((other) => other.t !== "");
    const gap = next !== undefined && !/^\s/.test(next.t);
    const key = `${start}:${span.t.length}`;
    return span.cite ? (
      <Cited key={key} span={span} look={cite} numbers={numbers}>
        {span.t ? <SpanRun span={span} gap={gap} /> : null}
      </Cited>
    ) : (
      <SpanRun key={key} span={span} gap={gap} />
    );
  });
}

/** The plain text of a `TspText` value. */
export function plainText(text: TspText | unknown): string {
  return toSpans(text)
    .map((span) => span.t)
    .join("");
}

/** A node's text: its `spans` when set, else its `text`. */
export function nodeText(p: Readonly<Record<string, unknown>>): unknown {
  return Array.isArray(p.spans) ? p.spans : p.text;
}
