/** `agent`: one worker as a row, https://docs.stencil.so/tern/elements/work.html#agent */

import {
  type CSSProperties,
  type MouseEvent,
  type ReactNode,
  useEffect,
  useRef,
  useState,
} from "react";
import type { TspNodeRecord } from "../document";
import type { TspPropNode, TspSpan } from "../protocol";
import { useNode, useSurface } from "../view/context";
import { cx, type KindViewProps, NodeView, num, str } from "../view/node";
import { openHovercard } from "../view/popups";
import { plainText, Spans } from "../view/spans";
import { IconGlyph } from "./icons";
import {
  Badges,
  compactCount,
  formatDuration,
  formatLive,
  Ring,
  useCountUp,
  useToggle,
} from "./workShared";
import { toolIcon } from "./workTool";

const STATUSES = new Set(["pending", "running", "done", "failed", "aborted", "idle", "parked"]);

function objectOf(value: unknown): Record<string, unknown> | undefined {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

function Glyph({ status }: { status: string }): ReactNode {
  switch (status) {
    case "running":
      return <i className="live" />;
    case "done":
      return <IconGlyph name="check" />;
    case "failed":
      return <IconGlyph name="warn" />;
    case "aborted":
      return <IconGlyph name="stop" />;
    default:
      return <i className="hollow" />;
  }
}

/** The click action of a child node, for placing the thread's buttons. */
function clickOf(node: TspNodeRecord | undefined): string {
  const actions = objectOf(node?.p.actions);
  return typeof actions?.click === "string" ? actions.click : "";
}

/** A button that sends only on a second press within 3 s ("Kill? press again"). */
function Guarded({ id }: { id: string }): ReactNode {
  const [armed, setArmed] = useState(false);
  useEffect(() => {
    if (!armed) {
      return undefined;
    }
    const timer = window.setTimeout(() => setArmed(false), 3000);
    return () => window.clearTimeout(timer);
  }, [armed]);
  return (
    <span
      className={cx("sf-agent-kill", armed && "armed")}
      onClickCapture={(event: MouseEvent) => {
        if (!armed) {
          event.stopPropagation();
          event.preventDefault();
          setArmed(true);
        } else {
          setArmed(false);
        }
      }}
    >
      <NodeView id={id} />
      {armed ? <span className="sf-agent-confirm">Kill? press again</span> : null}
    </span>
  );
}

/** The thread's button row: the fold button moves to the head, a kill button goes last behind a second press. */
function ThreadActs({ id }: { id: string }): ReactNode {
  const node = useNode(id);
  const { doc } = useSurface();
  if (!node) {
    return null;
  }
  const rest = node.c.filter((child) => !clickOf(doc.get(child)).startsWith("agent.fold"));
  const kills = rest.filter((child) => clickOf(doc.get(child)).startsWith("tray.kill"));
  return (
    <div className="sf sf-row sf-agent-acts" data-id={node.id} data-role={str(node.p.role)}>
      {rest
        .filter((child) => !kills.includes(child))
        .map((child) => (
          <NodeView key={child} id={child} />
        ))}
      <span className="sf-sp" />
      {kills.map((child) => (
        <Guarded key={child} id={child} />
      ))}
    </div>
  );
}

export function AgentView({ node, root }: KindViewProps): ReactNode {
  const ctx = useSurface();
  const doc = ctx.doc;
  const p = node.p;
  const status = typeof p.status === "string" && STATUSES.has(p.status) ? p.status : "pending";
  const collapsible = p.collapsible === true;
  const { folded, flip } = useToggle(node, collapsible);
  const open = p.open === true;
  const live = (status === "running" || status === "pending") && !node.settled;
  const running = status === "running" && !node.settled;

  const stats = objectOf(p.stats);
  const statAge = num(stats?.age);
  const statCount = useCountUp(statAge, live);
  const time = stats ? (live ? statCount : (num(stats.took) ?? statAge)) : undefined;
  const tools = num(stats?.tools);
  const requests = num(stats?.requests);
  const done = num(stats?.done);
  const rawContext = num(stats?.context);
  const context =
    rawContext === undefined ? undefined : rawContext > 1 ? rawContext / 100 : rawContext;
  const tokens = num(stats?.tokens);
  const cost = num(stats?.cost);
  const contextLabel =
    str(stats?.contextLabel) ??
    (context !== undefined ? `${Math.round(context * 100)}% context` : "");

  const tool = objectOf(p.tool);
  const toolCount = useCountUp(num(tool?.age), running);
  const retry = objectOf(p.retry);
  const retryAge = useCountUp(num(retry?.age) ?? 0, retry !== undefined && !node.settled);

  const model = str(p.model);
  const thinking = str(p.thinking)?.replace(/[^\w-]/g, "");
  const depth = Math.max(0, Math.min(6, Math.round(num(p.depth) ?? 0)));
  const task = p.task as string | TspSpan[] | undefined;
  const hovercard =
    p.hovercard && typeof p.hovercard === "object" ? (p.hovercard as TspPropNode) : undefined;

  const rowRef = useRef<HTMLDivElement | null>(null);
  const reveal = num(p.reveal);
  const seenReveal = useRef(reveal);
  useEffect(() => {
    if (reveal !== seenReveal.current) {
      seenReveal.current = reveal;
      rowRef.current?.scrollIntoView({ block: "nearest" });
    }
  }, [reveal]);

  // The hovercard opens over this agent's own row only, and a plain click there flips the fold;
  // child agents handle their own rows.
  const { onMouseEnter: _rootHover, ...rootRest } = root;
  const rootClick = rootRest.onClick;
  const ownRow = (event: MouseEvent<HTMLElement>) => {
    const row =
      event.target instanceof Element ? event.target.closest<HTMLElement>(".sf-agent-row") : null;
    return row?.parentElement === event.currentTarget ? row : null;
  };
  const rootProps = {
    ...rootRest,
    onMouseOver: (event: MouseEvent<HTMLElement>) => {
      const row = ownRow(event);
      const from = event.relatedTarget;
      if (hovercard && row && !(from instanceof Node && row.contains(from))) {
        openHovercard(ctx.sf, hovercard, row);
      }
    },
    onClick: (event: MouseEvent<HTMLElement>) => {
      if (collapsible && ownRow(event) && !event.metaKey && !window.getSelection()?.toString()) {
        flip();
      }
      rootClick?.(event);
    },
  };

  const children = node.c;
  const actsId = open
    ? children.find((child) => doc.get(child)?.p.role === "omp.agent.acts")
    : undefined;
  const foldButtons = actsId
    ? (doc.get(actsId)?.c ?? []).filter((child) => clickOf(doc.get(child)).startsWith("agent.fold"))
    : [];

  let now: ReactNode = null;
  if (retry) {
    const attempt = num(retry.attempt) ?? 1;
    const max = num(retry.max) ?? 1;
    const left = Math.max(0, (num(retry.delay) ?? 0) - (retryAge ?? 0));
    now = (
      <div className="sf-agent-now">
        <span className="retry" title={str(retry.error)}>
          ↻ retry {attempt}/{max} in {formatLive(left + 999)}
        </span>
      </div>
    );
  } else if (running && tool) {
    const intent = tool.intent as string | TspSpan[] | undefined;
    now = (
      <div className="sf-agent-now">
        <span className="ic">
          <IconGlyph name={toolIcon(tool.name)} />
        </span>
        <span className="tn">{str(tool.name)}</span>
        {intent !== undefined ? (
          <span className={cx("intent", typeof intent === "string" && "sf-fx-shimmer")}>
            <Spans text={intent} />
          </span>
        ) : null}
        {toolCount !== undefined ? <span className="time">{formatLive(toolCount)}</span> : null}
      </div>
    );
  }

  return (
    <div
      {...rootProps}
      className={cx(
        root.className,
        `st-${status}`,
        collapsible && "collapsible",
        folded && "collapsed",
        open && "open",
      )}
      style={{ ...root.style, "--sf-depth": String(depth) } as CSSProperties}
    >
      <div ref={rowRef} className="sf-agent-row">
        {open ? <span className="sf-agent-state">{status}</span> : null}
        <span className="sf-agent-g">
          <Glyph status={status} />
        </span>
        <span className="sf-agent-name">{str(p.name)}</span>
        {str(p.agent) ? <span className="sf-badge">{str(p.agent)}</span> : null}
        <Badges value={p.badges} />
        {task !== undefined ? (
          <span className="sf-agent-task" title={hovercard ? undefined : plainText(task)}>
            <Spans text={task} />
          </span>
        ) : null}
        <span className="sf-sp" />
        <span className="sf-agent-stats">
          {model ? (
            <span className="model" title={model}>
              {thinking ? (
                <i
                  className="dot"
                  style={{
                    background: `var(--sf-c-${thinking}, var(--omp-${thinking}, var(--accent)))`,
                  }}
                />
              ) : null}
              {model.slice(model.lastIndexOf("/") + 1)}
            </span>
          ) : null}
          {tools !== undefined && tools > 0 ? (
            <span className="tools">
              <IconGlyph name="wrench" />
              {tools}
            </span>
          ) : null}
          {requests !== undefined && requests > 0 ? (
            <span className="req">{requests} req</span>
          ) : null}
          {done !== undefined && status === "running" ? (
            <span className="done">
              <Ring fraction={done} />
              {Math.round(Math.max(0, Math.min(1, done)) * 100)}%
            </span>
          ) : null}
          {context !== undefined ? (
            <span
              className={cx("sf-agent-meter", context >= 0.9 ? "bad" : context >= 0.75 && "warn")}
              title={contextLabel}
              role="img"
              aria-label={contextLabel}
            >
              <i
                className="fill"
                style={{ width: `${Math.max(0, Math.min(1, context)) * 100}%` }}
              />
            </span>
          ) : tokens !== undefined ? (
            <span className="tok">{compactCount(tokens)}</span>
          ) : null}
          {cost !== undefined && cost > 0 ? (
            <span className="cost">{cost < 0.01 ? "<$0.01" : `$${cost.toFixed(2)}`}</span>
          ) : null}
          {time !== undefined ? (
            <span className="time" role="timer">
              {live ? formatLive(time) : formatDuration(time)}
            </span>
          ) : null}
        </span>
        {foldButtons.map((child) => (
          <NodeView key={child} id={child} />
        ))}
      </div>
      {now}
      {children.length > 0 && !folded ? (
        <div className="sf-agent-kids">
          {children.map((child) =>
            child === actsId ? (
              <ThreadActs key={child} id={child} />
            ) : (
              <NodeView key={child} id={child} />
            ),
          )}
        </div>
      ) : null}
    </div>
  );
}
