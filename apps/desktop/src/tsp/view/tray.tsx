/**
 * omp's agents tray (feature `tray`): the dock `col` with role `omp.tray` is a row of cards joined to
 * the top of the composer, one per subagent or background job. The program sends the cards' words
 * and order; Penta draws them, their status shapes, the lane under them (a segment per card, the
 * counts per state, Tape), the closer look and the cards' menus, and reports what the user does as
 * actions on the tray node (https://docs.stencil.so/tern/protocol/surfaces.html#tray).
 */

import { UsersGroupRoundedIcon } from "@solar-icons/react/linear";
import {
  type ReactNode,
  useCallback,
  useEffect,
  useRef,
  useState,
  useSyncExternalStore,
} from "react";
import type { TspDocument, TspNodeRecord } from "../document";
import type { TspMenuEntry } from "../protocol";
import { type SurfaceContextValue, useNode, useSurface } from "./context";
import { cx, emitAction, type KindViewProps, NodeView, num, str } from "./node";
import { openMenu } from "./popups";

type TrayStatus = "failed" | "queued" | "running" | "done" | "stopped";

const STATUS_ORDER: readonly TrayStatus[] = ["failed", "running", "queued", "done", "stopped"];

/** Each state's shape: color adds meaning, the shape carries it alone. */
const SHAPES: Readonly<Record<TrayStatus, string>> = {
  failed: "▲",
  queued: "○",
  running: "●",
  done: "✓",
  stopped: "■",
};

function statusOf(record: TspNodeRecord | undefined): TrayStatus {
  const status = str(record?.p.status);
  return status && status in SHAPES ? (status as TrayStatus) : "queued";
}

/** How many items a card stands for: the done card counts its finished agents. */
function weightOf(record: TspNodeRecord): number {
  return record.p.item === "done" ? Math.max(1, num(record.p.count) ?? 1) : 1;
}

/** How long a second Kill press may follow the first. */
const KILL_WINDOW = 3000;

/** The composer's viewing header: the agent shown and the way back to the main session. */
interface Viewing {
  agent: string;
  exitId: string | undefined;
  exitAct: string | undefined;
}

function findViewing(doc: TspDocument): string {
  const stack = ["dock"];
  let focus: TspNodeRecord | undefined;
  for (let id = stack.pop(); id !== undefined && !focus; id = stack.pop()) {
    const record = doc.get(id);
    if (!record || record.p.hidden === true) {
      continue;
    }
    if (record.p.role === "omp.composer.focus") {
      focus = record;
    }
    stack.push(...record.c);
  }
  if (!focus) {
    return "";
  }
  let agent = "";
  let exitId: string | undefined;
  let exitAct: string | undefined;
  for (const id of focus.c) {
    const child = doc.get(id);
    if (child?.p.role === "omp.composer.agent") {
      agent = str(child.p.text) ?? "";
    } else if (child?.p.role === "omp.composer.exit") {
      exitId = child.id;
      const actions = child.p.actions as { click?: unknown } | undefined;
      exitAct = str(actions?.click);
    }
  }
  return JSON.stringify({ agent, exitId, exitAct } satisfies Viewing);
}

/** The viewing header, re-read each frame (a stable string, so an unchanged header renders nothing). */
function useViewing(doc: TspDocument): Viewing | undefined {
  const subscribe = useCallback((listener: () => void) => doc.subscribeMeta(listener), [doc]);
  const raw = useSyncExternalStore(subscribe, () => findViewing(doc));
  return raw ? (JSON.parse(raw) as Viewing) : undefined;
}

function cardMenu(card: TspNodeRecord, ref: string): TspMenuEntry[] {
  const job = card.p.item === "job";
  const status = statusOf(card);
  const own = (card.p.actions as { menu?: readonly TspMenuEntry[] } | undefined)?.menu ?? [];
  const done = card.p.item === "done";
  const groups: TspMenuEntry[][] = [
    done ? [] : [{ id: `tray.open=${ref}`, label: job ? "Open" : "Open chat", keys: ["enter"] }],
    [...own],
    !done && (status === "done" || status === "failed" || status === "stopped")
      ? [{ id: `tray.dismiss=${ref}`, label: "Dismiss" }]
      : [],
  ];
  return groups
    .filter((group) => group.length > 0)
    .flatMap((group, index) => (index === 0 ? group : ["-" as const, ...group]));
}

function TrayCard({
  id,
  ctx,
  trayId,
  peeked,
  selected,
  viewed,
  killArmed,
  onSelect,
  onKill,
}: {
  id: string;
  ctx: SurfaceContextValue;
  trayId: string;
  peeked: boolean;
  selected: boolean;
  viewed: boolean;
  killArmed: boolean;
  onSelect: (ref: string) => void;
  onKill: (ref: string) => void;
}): ReactNode {
  const card = useNode(id);
  if (!card) {
    return null;
  }
  const ref = str(card.p.ref) ?? id;
  const status = statusOf(card);
  const waiting = card.p.waiting === true && status === "running";
  const word = waiting ? "waiting" : status;
  return (
    <div
      className={cx(
        "sf sf-col sf-tray-card",
        `st-${status}`,
        waiting && "waiting",
        selected && "selected",
        peeked && "peeked",
        viewed && "viewed",
        card.p.item === "done" && "done-card",
      )}
      data-id={card.id}
      data-role={str(card.p.role)}
      data-tone={str(card.p.tone)}
      data-ref={ref}
      role="option"
      tabIndex={-1}
      aria-selected={selected}
      aria-label={str(card.p.aria)}
      title={str(card.p.title)}
      onMouseDown={(event) => event.preventDefault()}
      onClick={(event) => {
        event.stopPropagation();
        onSelect(ref);
        if (card.p.look === false) {
          emitAction(ctx, trayId, `tray.open=${ref}`);
        } else {
          emitAction(ctx, trayId, `tray.peek=${peeked ? "" : ref}`);
        }
      }}
      onKeyDown={(event) => {
        if (event.key === "Enter") {
          event.stopPropagation();
          emitAction(ctx, trayId, `tray.open=${ref}`);
        }
      }}
      onDoubleClick={(event) => {
        event.stopPropagation();
        emitAction(ctx, trayId, `tray.open=${ref}`);
      }}
      onContextMenu={(event) => {
        event.preventDefault();
        event.stopPropagation();
        onSelect(ref);
        const entries = cardMenu(card, ref);
        if (entries.length === 0) {
          return;
        }
        openMenu(ctx.sf, entries, event.clientX, event.clientY, (entry) => {
          if (entry.id.startsWith("tray.kill=")) {
            onKill(ref);
          } else {
            emitAction(ctx, trayId, entry.id);
          }
        });
      }}
    >
      <div className="sf-tray-state">
        <span className="sf-tray-shape" aria-hidden="true">
          {SHAPES[status]}
        </span>
        <span className="sf-tray-word">{word}</span>
      </div>
      {card.c.map((child) => (
        <NodeView key={child} id={child} />
      ))}
      {killArmed ? (
        <button
          type="button"
          tabIndex={-1}
          className="sf-chat-btn sf-tray-kill"
          onMouseDown={(event) => event.preventDefault()}
          onClick={(event) => {
            event.stopPropagation();
            onKill(ref);
          }}
        >
          Kill? Press again
        </button>
      ) : null}
    </div>
  );
}

/** The lane under the cards: a segment per card in its state's color, the counts, and Tape. */
function TrayLane({
  cards,
  onTape,
}: {
  cards: readonly TspNodeRecord[];
  onTape: () => void;
}): ReactNode {
  const counts = new Map<TrayStatus, number>();
  for (const card of cards) {
    const status = statusOf(card);
    counts.set(status, (counts.get(status) ?? 0) + weightOf(card));
  }
  return (
    <div className="sf-deco sf-tray-lane">
      <div className="sf-tray-bar" aria-hidden="true">
        {cards.map((card) => (
          <span
            key={card.id}
            className={cx("sf-tray-seg", `st-${statusOf(card)}`)}
            style={{ flexGrow: weightOf(card) }}
          />
        ))}
      </div>
      <div className="sf-tray-counts">
        {STATUS_ORDER.filter((status) => counts.has(status)).map((status) => (
          <span key={status} className={cx("sf-tray-count", `st-${status}`)}>
            <span className="sf-tray-shape">{SHAPES[status]}</span>
            {counts.get(status)} {status}
          </span>
        ))}
      </div>
      <button
        type="button"
        tabIndex={-1}
        className="sf-tray-tape"
        title="Work Tape"
        onMouseDown={(event) => event.preventDefault()}
        onClick={(event) => {
          event.stopPropagation();
          onTape();
        }}
      >
        Tape
      </button>
    </div>
  );
}

export function TrayView({ node, root }: KindViewProps): ReactNode {
  const ctx = useSurface();
  const { doc } = ctx;
  const viewing = useViewing(doc);
  const peekRef = str(node.p.peek);
  const quiet = node.p.quiet === true;
  const focus = num(node.p.focus);
  const [selected, setSelected] = useState<string | undefined>(undefined);
  const [summoned, setSummoned] = useState(false);
  const [kill, setKill] = useState<{ ref: string; at: number } | null>(null);
  const lastFocus = useRef(focus);
  // The lane reads every card's state: draw again when a card changes, not only the tray.
  const subscribe = useCallback((listener: () => void) => doc.subscribeMeta(listener), [doc]);
  useSyncExternalStore(subscribe, () =>
    node.c.map((id) => `${str(doc.get(id)?.p.status)}:${num(doc.get(id)?.p.count)}`).join(" "),
  );

  const cards: TspNodeRecord[] = [];
  let peekId: string | undefined;
  for (const id of node.c) {
    const child = doc.get(id);
    if (child?.p.role === "omp.tray.card") {
      cards.push(child);
    } else if (child?.p.role === "omp.tray.peek") {
      peekId = child.id;
    }
  }

  // A bump of `focus` (not its first value) brings the cards in, on the viewed agent's card.
  useEffect(() => {
    const before = lastFocus.current;
    lastFocus.current = focus;
    if (focus !== undefined && before !== undefined && focus !== before) {
      setSummoned(true);
      setSelected(viewing?.agent || undefined);
    }
  }, [focus, viewing?.agent]);

  useEffect(() => {
    if (!kill) {
      return undefined;
    }
    const timer = window.setTimeout(() => setKill(null), KILL_WINDOW - (Date.now() - kill.at));
    return () => window.clearTimeout(timer);
  }, [kill]);

  const onKill = (ref: string) => {
    if (kill && kill.ref === ref && Date.now() - kill.at < KILL_WINDOW) {
      setKill(null);
      emitAction(ctx, node.id, `tray.kill=${ref}`);
    } else {
      setKill({ ref, at: Date.now() });
    }
  };

  // Summoned cards go back to dots once the pointer leaves the tray, but not for its own menu
  // or while a kill waits for its second press.
  const trayEl = useRef<HTMLElement | null>(null);
  const rootRef = root.ref;
  const ref = useCallback(
    (element: HTMLElement | null) => {
      rootRef(element);
      trayEl.current = element;
    },
    [rootRef],
  );
  useEffect(() => {
    const element = trayEl.current;
    if (!element || !quiet || !summoned || kill) {
      return undefined;
    }
    const leave = (event: MouseEvent) => {
      if (!(event.relatedTarget instanceof Element && event.relatedTarget.closest(".sf-popup"))) {
        setSummoned(false);
      }
    };
    element.addEventListener("mouseleave", leave);
    return () => element.removeEventListener("mouseleave", leave);
  }, [quiet, summoned, kill]);

  const showCards = !quiet || summoned || viewing !== undefined || peekId !== undefined;
  const running = cards.filter((card) => statusOf(card) === "running").length;
  const agents = cards.reduce((sum, card) => sum + (card.p.item === "job" ? 0 : weightOf(card)), 0);

  return (
    <div
      {...root}
      ref={ref}
      className={cx(root.className, "sf-tray", quiet && "quiet", showCards ? "open" : "dots")}
    >
      {peekId && showCards ? (
        <div className="sf-tray-look">
          <NodeView id={peekId} />
        </div>
      ) : null}
      {showCards ? (
        <>
          <div className="sf-tray-cards" role="listbox" aria-label="Agents and jobs">
            {viewing ? (
              <button
                type="button"
                tabIndex={-1}
                className="sf-chat-btn sf-tray-main"
                title="Back to the main session"
                onMouseDown={(event) => event.preventDefault()}
                onClick={(event) => {
                  event.stopPropagation();
                  if (viewing.exitId && viewing.exitAct) {
                    emitAction(ctx, viewing.exitId, viewing.exitAct);
                  }
                }}
              >
                MAIN
              </button>
            ) : null}
            {cards.map((card) => {
              const ref = str(card.p.ref) ?? card.id;
              return (
                <TrayCard
                  key={card.id}
                  id={card.id}
                  ctx={ctx}
                  trayId={node.id}
                  peeked={peekRef === ref}
                  selected={selected === ref}
                  viewed={viewing?.agent === ref}
                  killArmed={kill?.ref === ref}
                  onSelect={setSelected}
                  onKill={onKill}
                />
              );
            })}
          </div>
          <TrayLane cards={cards} onTape={() => emitAction(ctx, node.id, "fleet.tape=on")} />
        </>
      ) : (
        <div className="sf-deco sf-tray-dots">
          {cards.map((card) => (
            <button
              type="button"
              tabIndex={-1}
              key={card.id}
              className={cx("sf-chat-btn sf-tray-dot", `st-${statusOf(card)}`)}
              title={str(card.p.aria)}
              onMouseDown={(event) => event.preventDefault()}
              onClick={(event) => {
                event.stopPropagation();
                setSummoned(true);
                setSelected(str(card.p.ref));
              }}
            >
              {SHAPES[statusOf(card)]}
            </button>
          ))}
        </div>
      )}
      <button
        type="button"
        tabIndex={-1}
        className="sf-tray-chip"
        title="Agents"
        onMouseDown={(event) => event.preventDefault()}
        onClick={(event) => {
          event.stopPropagation();
          emitAction(ctx, node.id, "agents.open");
        }}
      >
        <UsersGroupRoundedIcon size={14} />
        <span>
          {agents} {agents === 1 ? "agent" : "agents"}
          {running > 0 ? ` · ${running} running` : ""}
        </span>
      </button>
    </div>
  );
}
