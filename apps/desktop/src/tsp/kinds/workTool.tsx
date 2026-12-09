/** `tool`: one step of work, https://docs.stencil.so/tern/elements/work.html#tool */

import {
  type MouseEvent,
  type ReactNode,
  useCallback,
  useLayoutEffect,
  useRef,
  useState,
  useSyncExternalStore,
} from "react";
import type { TspNodeRecord } from "../document";
import type { TspSpan } from "../protocol";
import { type SurfaceContextValue, useSurface, useViewState } from "../view/context";
import type { KindViewProps } from "../view/node";
import { Children, cx, emitAction, eventMods, num, safeHref, str } from "../view/node";
import { plainText, Spans } from "../view/spans";
import { IconGlyph, keyCap } from "./icons";
import { ToolFoldContext } from "./workFold";
import { Badges, formatDuration, formatLive, keyed, useCountUp, useToggle } from "./workShared";

const STATUSES = new Set(["pending", "running", "done", "error", "cancelled", "ask"]);

/** Tool name → icon, after Tern's `omp.tool.<name>` table. */
const TOOL_ICONS: Readonly<Record<string, string>> = {
  bash: "terminal",
  shell: "terminal",
  read: "doc",
  edit: "pen",
  write: "file-plus",
  grep: "search",
  glob: "search",
  search: "search",
  find: "sparkle",
  ls: "folder",
  web: "globe",
  fetch: "globe",
  browser: "globe",
  web_search: "globe",
  todo: "list-checks",
  todo_write: "list-checks",
  task: "users",
  eval: "code",
  python: "code",
  lsp: "braces",
  proc: "activity",
};

/** The icon of a tool name: the table, else the plug. */
export function toolIcon(name: unknown): string {
  return (typeof name === "string" && TOOL_ICONS[name]) || "plug";
}

const APPROVED: Readonly<Record<string, { label: string; tone: "ok" | "bad" }>> = {
  once: { label: "Allowed once", tone: "ok" },
  session: { label: "Allowed this session", tone: "ok" },
  always: { label: "Always allowed", tone: "ok" },
  denied: { label: "Denied", tone: "bad" },
};

const DEFAULT_SCOPES = [
  { id: "once", label: "Only this time" },
  { id: "session", label: "For this session" },
  { id: "always", label: "Always" },
];

interface Run {
  cls?: string;
  text: string;
}

/** A shell line as runs: program words, flags, quoted strings, variables and operators. */
function commandRuns(line: string): Run[] {
  const runs: Run[] = [];
  const push = (text: string, cls?: string) => {
    const last = runs[runs.length - 1];
    if (!cls && last && !last.cls) {
      last.text += text;
    } else {
      runs.push(cls ? { cls, text } : { text });
    }
  };
  let expectCommand = true;
  let redirect = false;
  let at = 0;
  while (at < line.length) {
    const rest = line.slice(at);
    const match =
      /^\s+/.exec(rest) ??
      /^(?:\|\||&&|;;|\d?>>?(?:&\d)?|&>|<<?|\||;|&)/.exec(rest) ??
      /^(?:"(?:\\.|[^"\\])*"?|'[^']*'?)/.exec(rest) ??
      /^\$(?:\{[^}]*\}?|\(|\w+|[?!#@*$0-9-])/.exec(rest) ??
      /^[^\s|&;<>'"$]+/.exec(rest);
    const text = match ? match[0] : (rest[0] ?? "");
    at += text.length;
    const first = text[0] ?? "";
    if (/\s/.test(first)) {
      push(text);
    } else if (/^[|&;<>]|^\d[<>]/.test(text)) {
      push(text, "op");
      redirect = /[<>]/.test(text);
      expectCommand = !redirect;
    } else if (first === '"' || first === "'") {
      push(text, "str");
      expectCommand = false;
    } else if (first === "$") {
      push(text, "var");
      expectCommand = false;
    } else if (redirect) {
      push(text);
      redirect = false;
    } else if (expectCommand && /^\w+=/.test(text)) {
      push(text, "var");
    } else if (expectCommand) {
      push(text, "cmd");
      expectCommand = false;
    } else if (first === "-") {
      push(text, "flag");
    } else {
      push(text);
    }
  }
  return runs;
}

function Target({ target, kind }: { target: unknown; kind: string }): ReactNode {
  if (Array.isArray(target)) {
    return <Spans text={target as TspSpan[]} />;
  }
  if (typeof target !== "string") {
    return null;
  }
  switch (kind) {
    case "command":
      return keyed(commandRuns(target.replace(/[\r\n]+/g, " ")), (run) => run.text).map(
        ({ key, item: run }) =>
          run.cls ? (
            <span key={key} className={run.cls}>
              {run.text}
            </span>
          ) : (
            run.text
          ),
      );
    case "path": {
      const match = /^(.*\/)?([^/]*?)(:\d+(?:-\d+)?)?$/.exec(target);
      return (
        <>
          {match?.[1] ? <span className="dir">{match[1]}</span> : null}
          <span className="name">{match ? match[2] : target}</span>
          {match?.[3] ? <span className="ln">{match[3]}</span> : null}
        </>
      );
    }
    case "pattern":
    case "query":
      return (
        <>
          <span className="q">“</span>
          {target}
          <span className="q">”</span>
        </>
      );
    default:
      return target;
  }
}

/** One `meta` entry; in a plain string `+N` reads as added and `-N`/`−N` as removed. */
function Meta({ value }: { value: unknown }): ReactNode {
  if (typeof value !== "string") {
    return (
      <span className="sf-tool-meta">
        <Spans text={value as TspSpan[]} />
      </span>
    );
  }
  return (
    <span className="sf-tool-meta">
      {keyed(
        value
          .split(/(?<![\w])([+][\d,]+|[-−][\d,]+)(?![\w])/)
          .map((text, index) => ({ text, delta: index % 2 === 1 })),
        (part) => part.text,
      ).map(({ key, item: { text: part, delta } }) =>
        delta ? (
          <span key={key} className={part[0] === "+" ? "add" : "del"}>
            {part}
          </span>
        ) : (
          part
        ),
      )}
    </span>
  );
}

interface ChildShape {
  id: string;
  k: string;
  hidden: boolean;
}

/** The kinds and visibility of the node's children, re-rendering when any of them changes. */
function useChildShapes(node: TspNodeRecord): ChildShape[] {
  const { doc } = useSurface();
  const ids = node.c;
  const subscribe = useCallback(
    (listener: () => void) => {
      const offs = ids.map((id) => doc.subscribe(id, listener));
      return () => {
        for (const off of offs) off();
      };
    },
    [doc, ids],
  );
  const signature = useSyncExternalStore(subscribe, () =>
    ids
      .map((id) => {
        const child = doc.get(id);
        return `${id}\u0001${child?.k ?? ""}\u0001${child?.p.hidden === true ? 1 : 0}`;
      })
      .join("\u0002"),
  );
  return signature
    ? signature.split("\u0002").map((entry) => {
        const [id = "", k = "", hidden] = entry.split("\u0001");
        return { id, k, hidden: hidden === "1" };
      })
    : [];
}

/** Divider classes of the body's children: a hairline where the kind changes, gaps between code runs. */
function bodyClasses(children: readonly ChildShape[]): Map<string, string> {
  const classes = new Map<string, string>();
  const visible = children.filter((child) => !child.hidden && child.k);
  visible.forEach((child, index) => {
    const prev = visible[index - 1];
    const next = visible[index + 1];
    if (child.k === "text" && prev?.k === "code" && next?.k === "code") {
      classes.set(child.id, "sf-tool-gap");
      classes.set(prev.id, cx(classes.get(prev.id), "sf-tool-cont"));
      return;
    }
    if (prev && prev.k !== child.k && !classes.get(prev.id)?.includes("sf-tool-gap")) {
      classes.set(child.id, cx(classes.get(child.id), "sf-tool-hr"));
    }
  });
  return classes;
}

type Preview = { lines: number } | { tail: number } | "children" | undefined;

function previewOf(value: unknown): Preview {
  if (value === "children") {
    return "children";
  }
  if (value && typeof value === "object") {
    const tail = "tail" in value ? num(value.tail) : undefined;
    if (tail !== undefined && tail > 0) {
      return { tail };
    }
    const lines = "lines" in value ? num(value.lines) : undefined;
    if (lines !== undefined && lines > 0) {
      return { lines };
    }
  }
  return undefined;
}

/** The clamp of a folded body: its height and the drawn lines it hides, measured from the body. */
function useClamp(
  body: { current: HTMLDivElement | null },
  lines: number | undefined,
): { px: number; hidden: number } | null {
  const [clamp, setClamp] = useState<{ px: number; hidden: number } | null>(null);
  useLayoutEffect(() => {
    const element = body.current;
    if (!element || lines === undefined) {
      setClamp(null);
      return undefined;
    }
    const measure = () => {
      const style = getComputedStyle(element);
      const lh = Number.parseFloat(style.lineHeight) || 19.5;
      const top = Number.parseFloat(style.paddingTop);
      const shown = Math.round(lines * lh);
      const content = element.scrollHeight - top - Number.parseFloat(style.paddingBottom);
      const next =
        content > shown + 1
          ? { px: shown + top, hidden: Math.max(1, Math.round((content - shown) / lh)) }
          : null;
      setClamp((prev) => (prev?.px === next?.px && prev?.hidden === next?.hidden ? prev : next));
    };
    const observer = new ResizeObserver(measure);
    const observeChildren = () => {
      observer.disconnect();
      for (const child of element.children) {
        observer.observe(child);
      }
      measure();
    };
    const mutations = new MutationObserver(observeChildren);
    mutations.observe(element, { childList: true });
    observeChildren();
    return () => {
      mutations.disconnect();
      observer.disconnect();
    };
  }, [body, lines]);
  return clamp;
}

function copyText(text: string): void {
  void navigator.clipboard?.writeText(text);
}

interface AskProps {
  text?: string;
  allow?: string;
  deny?: string;
  always?: string | false;
  scopes?: { id: string; label?: string }[];
  scope?: string;
}

function askOf(value: unknown): AskProps {
  return value && typeof value === "object" ? (value as AskProps) : {};
}

function AskButton({
  label,
  variant,
  enter,
  onClick,
}: {
  label: string;
  variant: "quiet" | "primary" | "secondary";
  enter?: boolean;
  onClick: () => void;
}): ReactNode {
  return (
    <button
      type="button"
      className="sf-button sf-tool-ask-btn"
      data-variant={variant}
      tabIndex={-1}
      onClick={(event) => {
        event.stopPropagation();
        onClick();
      }}
    >
      <span className="sf-btn-label">{label}</span>
      {enter ? (
        <span className="sf-kbd">
          <span className="kbd">⏎</span>
        </span>
      ) : null}
    </button>
  );
}

/** The approval panel of a tool waiting for the person (`status = "ask"`). */
function AskPanel({
  node,
  look,
  ctx,
}: {
  node: TspNodeRecord;
  look: string;
  ctx: SurfaceContextValue;
}): ReactNode {
  const ask = askOf(node.p.ask);
  const scopes =
    Array.isArray(ask.scopes) && ask.scopes.length > 0
      ? ask.scopes.filter((scope) => typeof scope?.id === "string")
      : DEFAULT_SCOPES;
  const propScope = typeof ask.scope === "string" ? ask.scope : undefined;
  const [picked, setPicked] = useViewState<{ prop: string | undefined; id: string } | null>(
    node,
    "scope",
    null,
  );
  const scope =
    picked && picked.prop === propScope
      ? picked.id
      : (propScope ?? (look === "scopes" ? scopes[0]?.id : undefined));
  const answer = (act: "allow" | "deny" | "always") => {
    ctx.emit({ ev: "action", id: node.id, act, ...(scope !== undefined ? { value: scope } : {}) });
  };
  const allow = typeof ask.allow === "string" ? ask.allow : "Allow";
  const deny = typeof ask.deny === "string" ? ask.deny : "Deny";
  const always =
    ask.always === false ? null : typeof ask.always === "string" ? ask.always : "Always";
  const text =
    typeof ask.text === "string"
      ? ask.text
      : look === "strip"
        ? "Allow this command?"
        : look === "scopes"
          ? "Allow this?"
          : undefined;

  if (look === "strip") {
    return (
      <div className="sf-tool-ask strip">
        <IconGlyph name="shield-alert" className="sf-tool-ask-ic" />
        <span className="sf-tool-ask-text">{text}</span>
        <span className="sf-tool-sp" />
        <AskButton label={deny} variant="quiet" onClick={() => answer("deny")} />
        <AskButton label={allow} variant="primary" onClick={() => answer("allow")} />
      </div>
    );
  }
  return (
    <div className={cx("sf-tool-ask", look)}>
      {text ? <div className="sf-tool-ask-text">{text}</div> : null}
      {look === "scopes" ? (
        <div className="sf-tool-scopes">
          {scopes.map((entry) => (
            <button
              key={entry.id}
              type="button"
              tabIndex={-1}
              className={cx("sf-tool-scope", entry.id === scope && "on")}
              aria-pressed={entry.id === scope}
              onClick={(event) => {
                event.stopPropagation();
                if (!ctx.doc.meta.closed) {
                  setPicked({ prop: propScope, id: entry.id });
                }
              }}
            >
              <i className="radio" />
              <span className="label">{entry.label ?? entry.id}</span>
            </button>
          ))}
        </div>
      ) : null}
      <div className="sf-tool-ask-foot">
        {look === "card" ? (
          <AskButton label={deny} variant="quiet" onClick={() => answer("deny")} />
        ) : null}
        <span className="sf-tool-sp" />
        {look !== "card" ? (
          <AskButton label={deny} variant="quiet" onClick={() => answer("deny")} />
        ) : null}
        {look === "card" && always ? (
          <AskButton label={always} variant="secondary" onClick={() => answer("always")} />
        ) : null}
        <AskButton label={allow} variant="primary" enter onClick={() => answer("allow")} />
      </div>
    </div>
  );
}

interface HeadAction {
  id: string;
  label?: string;
  keys?: string[];
}

function actionsOf(value: unknown): HeadAction[] {
  return Array.isArray(value)
    ? value.filter((entry): entry is HeadAction => typeof entry?.id === "string")
    : [];
}

export function ToolView({ node, root }: KindViewProps): ReactNode {
  const ctx = useSurface();
  const p = node.p;
  const status = typeof p.status === "string" && STATUSES.has(p.status) ? p.status : "pending";
  const collapsible = p.collapsible === true;
  const { folded, flip } = useToggle(node, collapsible);
  const preview = previewOf(p.preview);
  const lines =
    folded && preview && preview !== "children"
      ? "tail" in preview
        ? preview.tail
        : preview.lines
      : undefined;
  const tail = folded && typeof preview === "object" && "tail" in preview;
  const children = useChildShapes(node);
  const bodyRef = useRef<HTMLDivElement | null>(null);
  const clamp = useClamp(bodyRef, lines);
  const classes = bodyClasses(children);

  const live = (status === "running" || status === "pending") && !node.settled;
  const age = num(p.age);
  const took = num(p.took);
  const counted = useCountUp(age, live);
  const elapsed = live ? counted : (took ?? age);
  const fast = !live && elapsed !== undefined && elapsed < 1000;

  const targetKind = str(p.targetKind) ?? "text";
  const command =
    str(p.command) ??
    (targetKind === "command" && typeof p.target === "string" ? p.target : undefined);
  const href = safeHref(p.href);
  const exit = num(p.exit);
  const approved = typeof p.approved === "string" ? APPROVED[p.approved] : undefined;
  const look = p.confirm === "strip" || p.confirm === "scopes" ? p.confirm : "card";
  const asking = status === "ask";
  const metaList = Array.isArray(p.meta) ? p.meta : [];
  const actions = actionsOf(p.tools);

  const runAction = (act: string, event: MouseEvent) => {
    switch (act) {
      case "toggle":
        if (collapsible) {
          flip();
          return;
        }
        break;
      case "copy": {
        const shown = [...(bodyRef.current?.children ?? [])].map((child) => child.textContent);
        const text = href ?? command ?? (shown.join("\n") || undefined);
        if (text) {
          copyText(text);
          return;
        }
        break;
      }
      case "open":
        if (href) {
          window.open(href, "_blank", "noopener,noreferrer");
          return;
        }
        break;
      case "select":
      case "activate":
        ctx.emit({ ev: act, id: node.id, item: node.id });
        return;
    }
    emitAction(ctx, node.id, act, { mods: eventMods(event) });
  };

  // ⌘-click anywhere on the tool opens its link; a plain click on its own head flips the fold.
  const rootClick = root.onClick;
  const rootProps = {
    ...root,
    onClick: (event: MouseEvent<HTMLElement>) => {
      if (href && event.metaKey && !rootClick) {
        event.stopPropagation();
        window.open(href, "_blank", "noopener,noreferrer");
        return;
      }
      const head = event.target instanceof Element ? event.target.closest(".sf-tool-head") : null;
      if (
        collapsible &&
        head?.parentElement === event.currentTarget &&
        !event.metaKey &&
        !window.getSelection()?.toString()
      ) {
        flip();
      }
      rootClick?.(event);
    },
  };

  const fold = collapsible ? { folded, expand: () => flip(false) } : null;
  const moreButton =
    clamp && folded ? (
      <button
        type="button"
        tabIndex={-1}
        className="sf-tool-more"
        onClick={(event) => {
          event.stopPropagation();
          flip(false);
        }}
      >
        <span className="n">
          {clamp.hidden} {tail ? "earlier" : "more"} {clamp.hidden === 1 ? "line" : "lines"}
        </span>
        <span className="dot">·</span>Show all<span className="kbd">⌃O</span>
      </button>
    ) : null;

  const body =
    node.c.length > 0 ? (
      <div
        ref={bodyRef}
        className="sf-tool-body"
        style={clamp ? { maxHeight: "var(--sf-clamp)" } : undefined}
      >
        <ToolFoldContext.Provider value={fold}>
          <Children node={node} classOf={(id) => classes.get(id)} />
        </ToolFoldContext.Provider>
      </div>
    ) : null;

  return (
    <div
      {...rootProps}
      title={str(p.intent)}
      data-tk={targetKind}
      className={cx(
        root.className,
        p.frame === "inline" ? "inline" : "card",
        `st-${status}`,
        collapsible && "collapsible",
        folded && "collapsed",
        folded && !preview && "nopreview",
        clamp && "clamped",
        tail && "tail",
        folded && preview === "children" && "clamp-children",
        asking && `ask-${look}`,
      )}
      style={
        clamp ? ({ ...root.style, "--sf-clamp": `${clamp.px}px` } as typeof root.style) : root.style
      }
    >
      <i className="sf-tool-bar" />
      <div className="sf-tool-head">
        <span className="sf-tool-ic">
          <IconGlyph name={toolIcon(p.name)} />
        </span>
        <span className="sf-tool-line">
          <span className="sf-tool-title">
            <Spans text={p.title as string | TspSpan[] | undefined} />
          </span>
          {p.target !== undefined && p.target !== null && p.target !== "" ? (
            <span
              className={cx("sf-tool-target", targetKind)}
              title={href ? `Open ${href}` : undefined}
            >
              <Target target={p.target} kind={targetKind} />
            </span>
          ) : null}
          {keyed(metaList, (entry) => plainText(entry as string | TspSpan[])).map(
            ({ key, item: entry }) => (
              <Meta key={key} value={entry} />
            ),
          )}
          <Badges value={p.badges} />
          <span className="sf-tool-sp" />
          {p.note !== undefined && p.note !== null && p.note !== "" ? (
            <span className="sf-tool-note">
              <Spans text={p.note as string | TspSpan[]} />
            </span>
          ) : null}
          {exit !== undefined && exit !== 0 ? (
            <span className="sf-chip st-error sf-tool-exit">exit {exit}</span>
          ) : null}
          {asking && look === "card" ? (
            <span className="sf-tool-askchip">
              <i className="dot" />
              Needs your approval
            </span>
          ) : null}
          {approved ? (
            <span className="sf-tool-approved" data-tone={approved.tone}>
              <IconGlyph name={approved.tone === "ok" ? "check" : "x"} />
              {approved.label}
            </span>
          ) : null}
        </span>
        {elapsed !== undefined ? (
          <span className={cx("sf-tool-time", fast && "fast")} role="timer">
            {live ? formatLive(elapsed) : formatDuration(elapsed)}
          </span>
        ) : null}
        <span className="sf-tool-st">
          {status === "running" ? <i className="sf-tool-spin" /> : null}
          {status === "error" ? <IconGlyph name="x-circle" /> : null}
          {status === "cancelled" ? <IconGlyph name="slash-circle" /> : null}
        </span>
        {collapsible ? (
          <span className="sf-chev">
            <IconGlyph name="chev" />
          </span>
        ) : null}
        <button
          type="button"
          tabIndex={-1}
          className={cx("sf-tool-copy", !command && "sf-hidden")}
          title="Copy command"
          aria-label="Copy command"
          onClick={(event) => {
            event.stopPropagation();
            if (command) {
              copyText(command);
            }
          }}
        >
          <IconGlyph name="copy" />
        </button>
        {actions.length > 0 ? (
          <span className="sf-tool-acts">
            {actions.map((action) => (
              <button
                key={action.id}
                type="button"
                tabIndex={-1}
                className="sf-tool-act"
                onClick={(event) => {
                  event.stopPropagation();
                  runAction(action.id, event);
                }}
              >
                {action.label ?? action.id}
                {Array.isArray(action.keys) && action.keys.length > 0 ? (
                  <span className="kbd">
                    {action.keys
                      .filter((key): key is string => typeof key === "string")
                      .map((key) => keyCap(key).cap)
                      .join("")}
                  </span>
                ) : null}
              </button>
            ))}
          </span>
        ) : null}
      </div>
      {asking ? <AskPanel node={node} look={look} ctx={ctx} /> : null}
      {tail ? moreButton : null}
      {body}
      {tail ? null : moreButton}
    </div>
  );
}
