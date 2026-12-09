/** `checklist`: a phased todo list, https://docs.stencil.so/tern/elements/work.html#checklist */

import { type ReactNode, useRef } from "react";
import type { TspNodeRecord } from "../document";
import type { TspSpan } from "../protocol";
import { useSurface, useViewState } from "../view/context";
import { cx, type KindViewProps } from "../view/node";
import { plainText, Spans } from "../view/spans";
import { IconGlyph } from "./icons";
import { keyed, Ring } from "./workShared";

type ItemStatus = "pending" | "active" | "done" | "dropped" | "blocked";
const ITEM_STATUSES: Readonly<Record<string, ItemStatus>> = {
  pending: "pending",
  active: "active",
  done: "done",
  dropped: "dropped",
  blocked: "blocked",
};

interface Item {
  id: string;
  text: string | TspSpan[];
  status: ItemStatus;
  note?: string | TspSpan[];
}

interface Phase {
  id: string;
  title?: string | TspSpan[];
  items: Item[];
  collapsed?: boolean;
}

function textOf(value: unknown): string | TspSpan[] | undefined {
  return typeof value === "string" || Array.isArray(value)
    ? (value as string | TspSpan[])
    : undefined;
}

/** The `phases` prop, items without an id skipped and unknown statuses read as `pending`. */
function phasesOf(value: unknown): Phase[] {
  if (!Array.isArray(value)) {
    return [];
  }
  return value
    .filter(
      (phase): phase is Record<string, unknown> => Boolean(phase) && typeof phase === "object",
    )
    .map((phase) => ({
      id: typeof phase.id === "string" ? phase.id : "",
      title: textOf(phase.title),
      collapsed: typeof phase.collapsed === "boolean" ? phase.collapsed : undefined,
      items: (Array.isArray(phase.items) ? phase.items : [])
        .filter(
          (item): item is Record<string, unknown> =>
            Boolean(item) && typeof item === "object" && typeof item.id === "string",
        )
        .map((item) => ({
          id: item.id as string,
          text: textOf(item.text) ?? "",
          status: ITEM_STATUSES[String(item.status)] ?? "pending",
          note: textOf(item.note),
        })),
    }));
}

const closed = (item: Item) => item.status === "done" || item.status === "dropped";

/**
 * Items that turned `done` since the last draw, once: computed when the `phases` prop changes and kept for
 * redraws of the same phases, so the check animates once.
 */
function useFresh(raw: unknown, phases: readonly Phase[]): ReadonlySet<string> {
  const memo = useRef<{ raw: unknown; done: Set<string> | null; fresh: Set<string> }>({
    raw: undefined,
    done: null,
    fresh: new Set(),
  });
  if (memo.current.raw !== raw) {
    const done = new Set(
      phases.flatMap((phase) =>
        phase.items.filter((item) => item.status === "done").map((item) => item.id),
      ),
    );
    const before = memo.current.done;
    memo.current = {
      raw,
      done,
      fresh: before ? new Set([...done].filter((id) => !before.has(id))) : new Set(),
    };
  }
  return memo.current.fresh;
}

function ItemGlyph({ status }: { status: ItemStatus }): ReactNode {
  switch (status) {
    case "done":
      return <IconGlyph name="check" />;
    case "dropped":
      return <IconGlyph name="minus" />;
    case "blocked":
      return <IconGlyph name="warn" />;
    case "active":
      return <i className="dot" />;
    default:
      return <i className="ring" />;
  }
}

function Items({
  items,
  fresh,
}: {
  items: readonly Item[];
  fresh: ReadonlySet<string>;
}): ReactNode {
  return (
    <div className="sf-ck-items">
      {items.map((item) => (
        <div
          key={item.id}
          className={cx("sf-ck-item", `st-${item.status}`, fresh.has(item.id) && "fresh")}
        >
          <span className={cx("sf-ck-g", item.status === "active" && "dot")}>
            <ItemGlyph status={item.status} />
          </span>
          <span className="sf-ck-t">
            <Spans text={item.text} />
          </span>
          {item.note !== undefined ? (
            <div className="sf-ck-note">
              <Spans text={item.note} />
            </div>
          ) : null}
        </div>
      ))}
    </div>
  );
}

function PhaseView({
  node,
  phase,
  single,
  fresh,
}: {
  node: TspNodeRecord;
  phase: Phase;
  single: boolean;
  fresh: ReadonlySet<string>;
}): ReactNode {
  const done = phase.items.filter(closed).length;
  const total = phase.items.length;
  const complete = total > 0 && done === total;
  const initial = phase.collapsed ?? complete;
  const [state, setState] = useViewState<{ prop: boolean; folded: boolean } | null>(
    node,
    `phase:${phase.id}`,
    null,
  );
  const folded = state && state.prop === initial ? state.folded : initial;
  if (single && phase.title === undefined) {
    return (
      <div className={cx("sf-ck-phase", complete && "done")}>
        <Items items={phase.items} fresh={fresh} />
      </div>
    );
  }
  return (
    <div className={cx("sf-ck-phase", complete && "done", folded && "folded")}>
      <button
        type="button"
        tabIndex={-1}
        className="sf-ck-ph"
        aria-expanded={!folded}
        onClick={() => setState({ prop: initial, folded: !folded })}
      >
        <Ring fraction={total > 0 ? done / total : 0} />
        <span className="t">
          <Spans text={phase.title} />
        </span>
        <span className="n">
          {done}/{total}
        </span>
      </button>
      {folded ? null : <Items items={phase.items} fresh={fresh} />}
    </div>
  );
}

function FullList({
  node,
  phases,
  fresh,
}: {
  node: TspNodeRecord;
  phases: readonly Phase[];
  fresh: ReadonlySet<string>;
}): ReactNode {
  return keyed(phases, (phase) => phase.id).map(({ key, item: phase }) => (
    <PhaseView key={key} node={node} phase={phase} single={phases.length === 1} fresh={fresh} />
  ));
}

export function ChecklistView({ node, root }: KindViewProps): ReactNode {
  const ctx = useSurface();
  const mode = node.p.mode === "hud" || node.p.mode === "reminder" ? node.p.mode : "full";
  const phases = phasesOf(node.p.phases);
  const fresh = useFresh(node.p.phases, phases);
  const [isOpen, setOpen] = useViewState(node, "open", false);
  const items = phases.flatMap((phase) => phase.items);
  const done = items.filter(closed).length;
  const label = `Todos, ${done} of ${items.length} done`;

  if (mode === "hud") {
    const current =
      items.find((item) => item.status === "active") ??
      items.find((item) => item.status === "pending");
    const text = current
      ? current.text
      : items.length > 0 && done === items.length
        ? "All done"
        : "Todos";
    return (
      <div {...root} className={cx(root.className, "hud", isOpen && "open")}>
        <button
          type="button"
          tabIndex={-1}
          className="sf-ck-pill"
          aria-expanded={isOpen}
          aria-label={label}
          onClick={(event) => {
            event.stopPropagation();
            setOpen(!isOpen);
            ctx.emit({ ev: "activate", id: node.id, item: "hud" });
          }}
        >
          <Ring fraction={items.length > 0 ? done / items.length : 0} />
          <span className="t" title={plainText(text)}>
            <Spans text={text} />
          </span>
          <span className="n">
            {done}/{items.length}
          </span>
        </button>
        <div className={cx("sf-ck-pop", !isOpen && "sf-hidden")}>
          <FullList node={node} phases={phases} fresh={fresh} />
        </div>
      </div>
    );
  }

  if (mode === "reminder") {
    const left = items.filter((item) => !closed(item));
    return (
      <div {...root} className={cx(root.className, "reminder", isOpen && "open")}>
        <button
          type="button"
          tabIndex={-1}
          className="sf-ck-rh"
          aria-expanded={isOpen}
          onClick={(event) => {
            event.stopPropagation();
            setOpen(!isOpen);
          }}
        >
          <span className="ic">
            <IconGlyph name="warn" />
          </span>
          <span className="t">
            {left.length} {left.length === 1 ? "todo" : "todos"} still open
          </span>
          {node.p.note !== undefined ? (
            <span className="n">
              <Spans text={textOf(node.p.note)} />
            </span>
          ) : null}
          <span className="sf-chev">
            <IconGlyph name="chev" />
          </span>
        </button>
        {isOpen ? <Items items={left} fresh={fresh} /> : null}
      </div>
    );
  }

  return (
    <section {...root} className={cx(root.className, "full")} aria-label={label}>
      <FullList node={node} phases={phases} fresh={fresh} />
    </section>
  );
}
