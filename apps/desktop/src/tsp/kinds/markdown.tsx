/**
 * `md` (https://docs.stencil.so/tern/elements/text.html#md): Markdown in omp's dialect drawn as
 * kit's Markdown DOM, one `div.md` per top-level block. Blocks are parsed incrementally
 * (`parseBlocks`) and each block view is memoized on its own source, so a streamed append redraws
 * only the tail. Prose runs through the span path: marks (ranged by source offsets or literal),
 * fleet chips, file paths and icon glyphs.
 */

import type {
  Blockquote,
  Definition,
  List,
  ListItem,
  Nodes,
  Paragraph,
  PhrasingContent,
  RootContent,
  Table,
  Text,
} from "mdast";
import { type MouseEvent, memo, type ReactNode, useEffect, useMemo, useRef, useState } from "react";
import { safeHref } from "../../lib/externalLinks";
import type { TspSpan } from "../protocol";
import { useSurface, useTspSettings, useViewState } from "../view/context";
import { cx, emitAction, type KindViewProps, str } from "../view/node";
import { openHovercard } from "../view/popups";
import { linkTitle, onLinkClick, PathText, SpanRun, splitIcons } from "../view/spans";
import { HlText } from "./code";
import { grammarFor, type HlRun, highlightLines } from "./highlight";
import { TexMath } from "./math";
import {
  bracketMath,
  calloutOf,
  displayMath,
  HEX_COLOR,
  isPath,
  type MdBlock,
  type MdParse,
  markRuns,
  parseBlocks,
  pathRuns,
  Slugger,
} from "./mdparse";

/** What every element of one block renders with. */
interface Render {
  /** The block's source and its first offset in the whole source. */
  src: string;
  origin: number;
  /** Offsets of the block's nodes count from here. */
  base: number;
  marks: readonly TspSpan[] | undefined;
  math: boolean;
  defs: ReadonlyMap<string, Definition>;
  ids: readonly string[];
  headingAt: { n: number };
  fleet: (id: string) => void;
  icons: boolean;
  headShown: boolean;
}

function sourceOf(node: Nodes, r: Render): { text: string; start: number } | undefined {
  const position = node.position;
  if (!position || position.start.offset === undefined || position.end.offset === undefined) {
    return undefined;
  }
  const start = r.base + position.start.offset;
  return {
    text: r.src.slice(start - r.origin, r.base + position.end.offset - r.origin),
    start,
  };
}

/** The plain text of a node (heading slugs, alt text). */
function textOf(node: Nodes): string {
  if ("value" in node && typeof node.value === "string") return node.value;
  if ("children" in node) return (node.children as Nodes[]).map(textOf).join("");
  return "";
}

// --- Prose -----------------------------------------------------------------------------------

const FLEET = /^(agent|job):\/\/(.+)$/;
const STATUS_GLYPHS: Readonly<Record<string, string>> = {
  failed: "✕",
  queued: "○",
  running: "◐",
  done: "✓",
  stopped: "■",
};

function FleetChip({ mark, id, r }: { mark: TspSpan; id: string; r: Render }): ReactNode {
  const { sf } = useSurface();
  const status = mark.status && STATUS_GLYPHS[mark.status] ? mark.status : undefined;
  const hovercard = mark.hovercard;
  return (
    <button
      type="button"
      tabIndex={-1}
      className="sf-fleet"
      data-status={status}
      title={mark.title}
      onClick={(event) => {
        event.stopPropagation();
        r.fleet(id);
      }}
      onMouseEnter={
        hovercard ? (event) => openHovercard(sf, hovercard, event.currentTarget) : undefined
      }
    >
      {status ? <span className="st">{STATUS_GLYPHS[status]}</span> : null}
      {mark.t}
    </button>
  );
}

/**
 * Plain prose at character offset `at`: file paths, icon glyphs and line breaks (each line
 * ending is one, as omp draws Markdown). Keys are offsets, stable while earlier text is.
 */
function plainProse(text: string, at: number, out: ReactNode[]): void {
  let offset = at;
  for (const run of pathRuns(text)) {
    if (run.path) {
      out.push(
        <span key={`p${offset}`} className="sf-span sf-t-path">
          <PathText text={run.t} />
        </span>,
      );
      offset += run.t.length;
      continue;
    }
    for (const line of run.t.split(/(?<=\n)/)) {
      const body = line.endsWith("\n") ? line.slice(0, -1) : line;
      for (const span of splitIcons([{ t: body }])) {
        out.push(span.s ? <SpanRun key={`i${offset}`} span={span} /> : span.t);
        offset += span.t.length;
      }
      if (body !== line) {
        out.push(
          <span key={`b${offset}`} className="br">
            {"\n"}
          </span>,
        );
        offset += 1;
      }
    }
  }
}

function TextNode({ node, r }: { node: Text; r: Render }): ReactNode {
  const source = sourceOf(node, r);
  const out: ReactNode[] = [];
  let offset = 0;
  if (r.math && source?.text.includes("\\(")) {
    const parts = bracketMath(source.text);
    if (parts) {
      for (const part of parts) {
        if (part.math) out.push(<TexMath key={`m${offset}`} tex={part.t} />);
        else plainProse(part.t, offset, out);
        offset += part.t.length + 1;
      }
      return out;
    }
  }
  for (const run of markRuns(node.value, source?.text ?? node.value, source?.start ?? 0, r.marks)) {
    if (!run.mark) {
      plainProse(run.t, offset, out);
    } else {
      const fleet = run.mark.href ? FLEET.exec(run.mark.href) : null;
      const mark = { ...run.mark, t: run.t };
      out.push(
        fleet ? (
          <FleetChip key={`k${offset}`} mark={mark} id={fleet[2] ?? ""} r={r} />
        ) : (
          <SpanRun key={`k${offset}`} span={mark} />
        ),
      );
    }
    offset += run.t.length;
  }
  return out;
}

function scrollToHeading(event: MouseEvent<HTMLElement>, fragment: string): void {
  event.preventDefault();
  event.stopPropagation();
  const scope = event.currentTarget.closest(".sf-surface") ?? document;
  scope.querySelector(`[id="h-${CSS.escape(decodeURIComponent(fragment))}"]`)?.scrollIntoView({
    block: "start",
    behavior: "smooth",
  });
}

function Link({
  url,
  title,
  r,
  content,
}: {
  url: string;
  title?: string | null;
  r: Render;
  content: PhrasingContent[];
}): ReactNode {
  const body = <Inlines nodes={content} r={{ ...r, marks: undefined }} />;
  if (url.startsWith("#") && url.length > 1) {
    return (
      <a
        className="sf-link"
        data-href={url}
        href={url}
        onClick={(event) => scrollToHeading(event, url.slice(1))}
      >
        {body}
      </a>
    );
  }
  const href = safeHref(url);
  if (!href) {
    return (
      <span className="sf-t-link" title={title ?? url}>
        {body}
      </span>
    );
  }
  return (
    <a
      className="sf-link"
      data-href={href}
      href={href}
      title={linkTitle(href)}
      rel="noopener noreferrer"
      onClick={(event) => onLinkClick(event, href)}
    >
      {body}
    </a>
  );
}

function ImageIcon(): ReactNode {
  return (
    <svg className="ico" viewBox="0 0 16 16" aria-hidden="true">
      <rect
        x="2"
        y="3"
        width="12"
        height="10"
        rx="1.5"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.2"
      />
      <circle cx="6" cy="6.5" r="1.2" fill="currentColor" />
      <path
        d="m3 12 3.5-3.5 2.5 2.5 2-2 2.5 2.5"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.2"
      />
    </svg>
  );
}

/** An image: drawn when its source is a `data:` URI (the only kind the CSP lets in), else its chip. */
function Image({
  url,
  alt,
  title,
}: {
  url: string;
  alt: string;
  title?: string | null;
}): ReactNode {
  if (/^data:image\/(?:png|jpe?g|gif|webp|svg\+xml|avif|bmp);/i.test(url)) {
    return <img className="md-img" src={url} alt={alt} title={title ?? undefined} />;
  }
  return (
    <span className="md-img-alt" title={url}>
      <ImageIcon />
      {alt || url}
    </span>
  );
}

function InlineCode({ value }: { value: string }): ReactNode {
  if (isPath(value)) {
    return (
      <code className="sf-span sf-t-path">
        <PathText text={value} />
      </code>
    );
  }
  if (HEX_COLOR.test(value)) {
    return (
      <>
        <span className="chip swatch" style={{ background: value }} aria-hidden="true" />
        <code>{value}</code>
      </>
    );
  }
  return <code>{value}</code>;
}

function Inline({ node, r }: { node: PhrasingContent; r: Render }): ReactNode {
  switch (node.type) {
    case "text":
      return <TextNode node={node} r={r} />;
    case "emphasis":
      return (
        <em>
          <Inlines nodes={node.children} r={r} />
        </em>
      );
    case "strong":
      return (
        <strong>
          <Inlines nodes={node.children} r={r} />
        </strong>
      );
    case "delete":
      return (
        <del>
          <Inlines nodes={node.children} r={r} />
        </del>
      );
    case "inlineCode":
      return <InlineCode value={node.value} />;
    case "break":
      return <span className="br">{"\n"}</span>;
    case "link":
      return <Link url={node.url} title={node.title} r={r} content={node.children} />;
    case "linkReference": {
      const def = r.defs.get(node.identifier);
      return def ? (
        <Link url={def.url} title={def.title} r={r} content={node.children} />
      ) : (
        <Inlines nodes={node.children} r={r} />
      );
    }
    case "image":
      return <Image url={node.url} alt={node.alt ?? ""} title={node.title} />;
    case "imageReference": {
      const def = r.defs.get(node.identifier);
      return <Image url={def?.url ?? ""} alt={node.alt ?? ""} title={def?.title} />;
    }
    case "inlineMath":
      return <TexMath tex={node.value} />;
    case "footnoteReference":
      return (
        <sup className="fn-ref">
          <a
            className="sf-link"
            href={`#fn-${node.identifier}`}
            onClick={(event) => event.preventDefault()}
          >
            {node.label ?? node.identifier}
          </a>
        </sup>
      );
    case "html":
      return node.value;
    default:
      return null;
  }
}

function Inlines({ nodes, r }: { nodes: readonly PhrasingContent[]; r: Render }): ReactNode {
  return nodes.map((child) => (
    <Inline key={`${child.type}@${child.position?.start.offset ?? ""}`} node={child} r={r} />
  ));
}

// --- Blocks ----------------------------------------------------------------------------------

function CopyIcon(): ReactNode {
  return (
    <svg className="ico" viewBox="0 0 16 16" aria-hidden="true">
      <rect
        x="5"
        y="5"
        width="8.5"
        height="8.5"
        rx="1.5"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.2"
      />
      <path
        d="M3 10.5V3.5A1 1 0 0 1 4 2.5h6.5"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.2"
      />
    </svg>
  );
}

function CheckIcon(): ReactNode {
  return (
    <svg className="ico" viewBox="0 0 16 16" aria-hidden="true">
      <path d="m3.5 8.5 3 3 6-7" fill="none" stroke="currentColor" strokeWidth="1.4" />
    </svg>
  );
}

/** A fenced code block: a head (language, Copy) over highlighted lines. */
function CodeFence({
  lang,
  value,
  r,
}: {
  lang: string | null | undefined;
  value: string;
  r: Render;
}): ReactNode {
  const settings = useTspSettings();
  const [copied, setCopied] = useState(false);
  const label = (lang ?? "").trim().split(/\s/)[0]?.toLowerCase() || "text";
  const lines = useMemo(() => highlightLines(value, grammarFor(label)), [value, label]);
  useEffect(() => {
    if (!copied) return undefined;
    const timer = window.setTimeout(() => setCopied(false), 1400);
    return () => window.clearTimeout(timer);
  }, [copied]);
  const copy = (event: MouseEvent<HTMLButtonElement>) => {
    event.stopPropagation();
    void navigator.clipboard?.writeText(value).then(() => setCopied(true));
  };
  const copyLabel = copied ? "Copied" : "Copy";
  return (
    <div
      className={cx(
        "code",
        r.icons && "head-icons",
        r.headShown && "head-shown",
        settings.wrapCode && "wrap",
      )}
      data-lang={label}
    >
      <div className="code-head">
        <span>{label}</span>
        <button
          type="button"
          className={cx("btn sm quiet code-copy", r.icons && "code-icon", copied && "copied")}
          title={r.icons ? copyLabel : undefined}
          aria-label={copyLabel}
          onClick={copy}
        >
          {r.icons ? copied ? <CheckIcon /> : <CopyIcon /> : copyLabel}
        </button>
      </div>
      <pre>
        <code>{fenceLines(lines)}</code>
      </pre>
    </div>
  );
}

/** A fence's lines, one span each, keyed by their offset in the code. */
function fenceLines(lines: readonly HlRun[][]): ReactNode[] {
  const out: ReactNode[] = [];
  let offset = 0;
  for (const runs of lines) {
    const last = out.length === lines.length - 1;
    out.push(
      <span key={offset}>
        <HlText runs={runs} />
        {last ? null : "\n"}
      </span>,
    );
    for (const run of runs) offset += run.t.length;
    offset += 1;
  }
  return out;
}

const CALLOUT_WARN = new Set(["warning", "caution"]);

function CalloutIcon({ kind }: { kind: string }): ReactNode {
  return CALLOUT_WARN.has(kind) ? (
    <svg className="co-ic" viewBox="0 0 16 16" aria-hidden="true">
      <path
        d="M8 2.2 14.2 13H1.8z"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.3"
        strokeLinejoin="round"
      />
      <path
        d="M8 6.3v3.4M8 11.2v.3"
        stroke="currentColor"
        strokeWidth="1.4"
        strokeLinecap="round"
      />
    </svg>
  ) : (
    <svg className="co-ic" viewBox="0 0 16 16" aria-hidden="true">
      <circle cx="8" cy="8" r="6" fill="none" stroke="currentColor" strokeWidth="1.3" />
      <path d="M8 7.2v4M8 4.8v.3" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
    </svg>
  );
}

function Quote({ node, r }: { node: Blockquote; r: Render }): ReactNode {
  const first = node.children[0];
  const lead = first?.type === "paragraph" ? first.children[0] : undefined;
  const callout = lead?.type === "text" ? calloutOf(lead.value) : undefined;
  if (!callout || first?.type !== "paragraph" || lead?.type !== "text") {
    return (
      <blockquote>
        <Blocks nodes={node.children} r={r} />
      </blockquote>
    );
  }
  const rest = lead.value.slice(callout.length);
  const start = lead.position?.start;
  const shifted =
    start?.offset !== undefined
      ? lead.position && {
          ...lead.position,
          start: { ...start, offset: start.offset + callout.length },
        }
      : undefined;
  const children: PhrasingContent[] = rest
    ? [
        { ...lead, value: rest, ...(shifted ? { position: shifted } : {}) },
        ...first.children.slice(1),
      ]
    : first.children.slice(1);
  const body: RootContent[] =
    children.length > 0
      ? [{ ...first, children }, ...node.children.slice(1)]
      : node.children.slice(1);
  return (
    <div className={cx("callout", callout.kind)}>
      <CalloutIcon kind={callout.kind} />
      <div className="co-body">
        <Blocks nodes={body} r={r} />
      </div>
    </div>
  );
}

function Item({ node, r, tight }: { node: ListItem; r: Render; tight: boolean }): ReactNode {
  const checked = node.checked;
  const content = node.children.map((child) =>
    tight && child.type === "paragraph" ? (
      <div key={`t@${child.position?.start.offset ?? ""}`} className="li-t">
        <Inlines nodes={child.children} r={r} />
      </div>
    ) : (
      <Block key={`${child.type}@${child.position?.start.offset ?? ""}`} node={child} r={r} />
    ),
  );
  if (typeof checked !== "boolean") {
    return <li>{content}</li>;
  }
  return (
    <li className={cx("task", checked && "done")}>
      <input
        type="checkbox"
        className={cx("cb", checked && "on")}
        checked={checked}
        readOnly
        disabled
        tabIndex={-1}
      />
      <div className="task-body">{content}</div>
    </li>
  );
}

function ListBlock({ node, r }: { node: List; r: Render }): ReactNode {
  const tasks = node.children.some((item) => typeof item.checked === "boolean");
  const tight = node.spread !== true && node.children.every((item) => item.spread !== true);
  const items = node.children.map((item) => (
    <Item key={`li@${item.position?.start.offset ?? ""}`} node={item} r={r} tight={tight} />
  ));
  return node.ordered ? (
    <ol start={node.start ?? undefined}>{items}</ol>
  ) : (
    <ul className={tasks ? "tasks" : undefined}>{items}</ul>
  );
}

const SEVERITY = /^(high|medium|low)$/i;

function TableBlock({ node, r }: { node: Table; r: Render }): ReactNode {
  const [head, ...body] = node.children;
  const align = node.align ?? [];
  const cells = (row: Table["children"][number], Tag: "th" | "td") =>
    row.children.map((cell, at) => {
      const text = textOf(cell).trim();
      const severity = Tag === "td" && SEVERITY.test(text) ? text.toLowerCase() : undefined;
      return (
        <Tag
          key={`c@${cell.position?.start.offset ?? at}`}
          style={align[at] ? { textAlign: align[at] ?? undefined } : undefined}
        >
          {severity ? (
            <span className={cx("sev", severity)}>
              <i />
              {text}
            </span>
          ) : (
            <Inlines nodes={cell.children} r={r} />
          )}
        </Tag>
      );
    });
  return (
    <div className="tbl">
      <table>
        {head ? (
          <thead>
            <tr>{cells(head, "th")}</tr>
          </thead>
        ) : null}
        <tbody>
          {body.map((row) => (
            <tr key={`r@${row.position?.start.offset ?? ""}`}>{cells(row, "td")}</tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function ParagraphBlock({ node, r }: { node: Paragraph; r: Render }): ReactNode {
  if (r.math) {
    const source = sourceOf(node, r);
    const tex = source ? displayMath(source.text) : undefined;
    if (tex !== undefined) {
      return <TexMath tex={tex} display />;
    }
  }
  return (
    <p>
      <Inlines nodes={node.children} r={r} />
    </p>
  );
}

function Block({ node, r }: { node: RootContent; r: Render }): ReactNode {
  switch (node.type) {
    case "paragraph":
      return <ParagraphBlock node={node} r={r} />;
    case "heading": {
      const id = r.ids[r.headingAt.n];
      r.headingAt.n += 1;
      const body = <Inlines nodes={node.children} r={r} />;
      switch (node.depth) {
        case 1:
          return <h1 id={id}>{body}</h1>;
        case 2:
          return <h2 id={id}>{body}</h2>;
        case 3:
          return <h3 id={id}>{body}</h3>;
        case 4:
          return <h4 id={id}>{body}</h4>;
        default:
          return (
            <h4 id={id} className={`h${node.depth}`}>
              {body}
            </h4>
          );
      }
    }
    case "thematicBreak":
      return <hr />;
    case "blockquote":
      return <Quote node={node} r={r} />;
    case "list":
      return <ListBlock node={node} r={r} />;
    case "code":
      return <CodeFence lang={node.lang} value={node.value} r={r} />;
    case "math":
      return <TexMath tex={node.value} display />;
    case "table":
      return <TableBlock node={node} r={r} />;
    case "html":
      return <div className="md-html">{node.value}</div>;
    case "footnoteDefinition":
      return (
        <div className="footnote" id={`fn-${node.identifier}`}>
          <sup>{node.label ?? node.identifier}</sup>
          <Blocks nodes={node.children} r={r} />
        </div>
      );
    case "definition":
      return null;
    default:
      return null;
  }
}

function Blocks({ nodes, r }: { nodes: readonly RootContent[]; r: Render }): ReactNode {
  return nodes.map((child) => (
    <Block key={`${child.type}@${child.position?.start.offset ?? ""}`} node={child} r={r} />
  ));
}

interface BlockProps {
  block: MdBlock;
  /** The block's source (compared by value, so a kept block skips its redraw). */
  src: string;
  streaming: boolean;
  marks: readonly TspSpan[] | undefined;
  math: boolean;
  defs: ReadonlyMap<string, Definition>;
  /** The block's heading ids, joined by NUL. */
  ids: string;
  fleet: (id: string) => void;
  icons: boolean;
  headShown: boolean;
  /** Replaces the block's node (a thought step's "Still " stripped). */
  node?: RootContent;
}

const BlockView = memo(function BlockView(props: BlockProps): ReactNode {
  const { block } = props;
  const r: Render = {
    src: props.src,
    origin: block.from,
    base: block.base,
    marks: props.marks,
    math: props.math,
    defs: props.defs,
    ids: props.ids ? props.ids.split("\0") : [],
    headingAt: { n: 0 },
    fleet: props.fleet,
    icons: props.icons,
    headShown: props.headShown,
  };
  return (
    <div
      className={cx("md", props.streaming && "streaming")}
      data-from={block.from}
      data-to={block.to}
    >
      <Block node={props.node ?? block.node} r={r} />
    </div>
  );
});

const NO_DEFS: ReadonlyMap<string, Definition> = new Map();

function collect(node: Nodes, type: "heading" | "definition", out: Nodes[]): void {
  if (node.type === type) out.push(node);
  if ("children" in node && node.type !== "heading") {
    for (const child of node.children as Nodes[]) collect(child, type, out);
  }
}

/** Parses `text`, re-using the blocks the last parse shares with it. */
function useBlocks(text: string, math: boolean): MdParse {
  const prev = useRef<MdParse | undefined>(undefined);
  const parsed = useMemo(() => parseBlocks(text, math, prev.current), [text, math]);
  prev.current = parsed;
  return parsed;
}

/** Heading ids of every block (GitHub slugs, repeats numbered) and the link definitions. */
function useDocumentIndex(blocks: readonly MdBlock[]): {
  ids: Map<MdBlock, string>;
  defs: ReadonlyMap<string, Definition>;
} {
  return useMemo(() => {
    const slugger = new Slugger();
    const ids = new Map<MdBlock, string>();
    const defs = new Map<string, Definition>();
    for (const block of blocks) {
      const headings: Nodes[] = [];
      collect(block.node, "heading", headings);
      if (headings.length > 0)
        ids.set(block, headings.map((h) => slugger.slug(textOf(h))).join("\0"));
      const found: Nodes[] = [];
      collect(block.node, "definition", found);
      for (const def of found) {
        if (def.type === "definition") defs.set(def.identifier, def);
      }
    }
    return { ids, defs: defs.size > 0 ? defs : NO_DEFS };
  }, [blocks]);
}

interface MdBodyProps {
  text: string;
  stream?: boolean;
  marks?: readonly TspSpan[];
  /** A thought's text: `$` stays text. */
  noMath?: boolean;
  /** A fleet chip's click (`agent://<id>` / `job://<id>` marks). */
  onFleet?: (id: string) => void;
  icons?: boolean;
  headShown?: boolean;
}

/** The `div.md` blocks of a Markdown source (no `.sf-md` wrapper). Blocks carry `data-from`/`data-to` source offsets. */
export function MdBody({
  text,
  stream = false,
  marks,
  noMath = false,
  onFleet,
  icons = false,
  headShown = false,
}: MdBodyProps): ReactNode {
  const { blocks } = useBlocks(text, !noMath);
  const { ids, defs } = useDocumentIndex(blocks);
  const fleetRef = useRef(onFleet);
  fleetRef.current = onFleet;
  const [fleet] = useState(() => (id: string) => fleetRef.current?.(id));
  return blocks.map((block, at) => (
    <BlockView
      key={block.from}
      block={block}
      src={text.slice(block.from, block.to)}
      streaming={stream && at === blocks.length - 1}
      marks={marks}
      math={!noMath}
      defs={defs}
      ids={ids.get(block) ?? ""}
      fleet={fleet}
      icons={icons}
      headShown={headShown}
    />
  ));
}

// --- Thought rail ----------------------------------------------------------------------------

interface Step {
  key: number;
  head?: MdBlock;
  /** The head's node, "Still " stripped. */
  headNode?: RootContent;
  title: string;
  body: MdBlock[];
  repeats: number;
}

const STILL = /^Still\s+/;

/** A paragraph's node with a leading "Still " removed and the next letter capitalized. */
function withoutStill(node: RootContent): RootContent {
  if (node.type !== "paragraph") return node;
  const [first, ...rest] = node.children;
  if (first?.type !== "text" || !STILL.test(first.value)) return node;
  const value = first.value.replace(STILL, "");
  return {
    ...node,
    children: [{ ...first, value: value.charAt(0).toUpperCase() + value.slice(1) }, ...rest],
  };
}

/** A step's identity for repeats: its text up to the closing `.` or `…`, without "Still ". */
function stepTitle(node: RootContent): string {
  return textOf(node)
    .replace(STILL, "")
    .replace(/[.…]+\s*$/, "")
    .trim()
    .toLowerCase();
}

function isBoldTitle(node: RootContent): boolean {
  return (
    node.type === "paragraph" && node.children.length === 1 && node.children[0]?.type === "strong"
  );
}

/** Groups a thought's blocks into steps: a bold paragraph opens one; other paragraphs are steps; lists, code and tables join the step before. */
function thoughtSteps(blocks: readonly MdBlock[]): Step[] {
  const steps: Step[] = [];
  let open: Step | undefined;
  for (const block of blocks) {
    const node = block.node;
    if (
      node.type === "paragraph" &&
      (isBoldTitle(node) || !open?.head || !isBoldTitle(open.head.node))
    ) {
      const title = stepTitle(node);
      const last = steps[steps.length - 1];
      if (last && last.title === title && title !== "") {
        last.repeats += 1;
        open = last;
        continue;
      }
      open = {
        key: block.from,
        head: block,
        headNode: withoutStill(node),
        title,
        body: [],
        repeats: 1,
      };
      steps.push(open);
      continue;
    }
    if (!open) {
      open = { key: block.from, title: "", body: [], repeats: 1 };
      steps.push(open);
    }
    open.body.push(block);
  }
  return steps;
}

function ThoughtRail({
  node,
  root,
  text,
  stream,
}: KindViewProps & { text: string; stream: boolean }): ReactNode {
  const { blocks } = useBlocks(text, false);
  const { ids, defs } = useDocumentIndex(blocks);
  const steps = thoughtSteps(blocks);
  const [toggled, setToggled] = useViewState<Record<number, boolean>>(node, "steps", {});
  const [settled, setSettled] = useState(!stream);
  useEffect(() => {
    if (stream) {
      setSettled(false);
      return undefined;
    }
    const timer = window.setTimeout(() => setSettled(true), 800);
    return () => window.clearTimeout(timer);
  }, [stream]);
  const noFleet = () => {};
  const view = (block: MdBlock, streaming: boolean, replaced?: RootContent) => (
    <BlockView
      key={block.from}
      block={block}
      src={text.slice(block.from, block.to)}
      streaming={streaming}
      marks={undefined}
      math={false}
      defs={defs}
      ids={ids.get(block) ?? ""}
      fleet={noFleet}
      icons={false}
      headShown={false}
      node={replaced}
    />
  );
  const lastBlock = blocks[blocks.length - 1];
  return (
    <div {...root} className={cx(root.className, "sf-rail")}>
      {steps.map((step, at) => {
        const newest = at === steps.length - 1;
        const open = toggled[step.key] ?? (!settled || newest);
        const toggle = () => setToggled({ ...toggled, [step.key]: !open });
        return (
          <div key={step.key} className={cx("sf-step", open && "sf-step-open")}>
            {step.head ? (
              <button
                type="button"
                className="sf-step-head"
                tabIndex={-1}
                aria-expanded={open}
                onClick={toggle}
              >
                {view(step.head, stream && step.head === lastBlock, step.headNode)}
                {step.repeats > 1 ? (
                  <span className={cx("sf-step-rep", stream && newest && "spin")}>
                    {step.repeats}
                  </span>
                ) : null}
              </button>
            ) : null}
            {step.body.length > 0 ? (
              <div className="sf-step-body">
                {step.body.map((block) => view(block, stream && block === lastBlock))}
              </div>
            ) : null}
          </div>
        );
      })}
    </div>
  );
}

/** Whether `md` sits right under a thought (a `chatPart = "thought"` section or omp's `omp.thinking…`). */
function useUnderThought(parentId: string | null): boolean {
  const { doc } = useSurface();
  const parent = parentId ? doc.get(parentId) : undefined;
  const role = str(parent?.p.role);
  return parent?.p.chatPart === "thought" || (role?.startsWith("omp.thinking") ?? false);
}

export function MdView({ node, root }: KindViewProps): ReactNode {
  const p = node.p;
  const ctx = useSurface();
  const text = str(p.text) ?? "";
  const stream = p.stream === true;
  const thought = useUnderThought(node.parent);
  const marks = Array.isArray(p.marks) ? (p.marks as TspSpan[]) : undefined;
  if (thought) {
    return <ThoughtRail node={node} root={root} text={text} stream={stream} />;
  }
  const head = p.head === "always";
  return (
    <div {...root}>
      <MdBody
        text={text}
        stream={stream}
        marks={marks}
        onFleet={(id) => emitAction(ctx, node.id, `fleet.thread=${id}`)}
        icons={p.icons === true}
        headShown={head}
      />
    </div>
  );
}
