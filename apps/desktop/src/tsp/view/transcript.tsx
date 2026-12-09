/**
 * The `main` region: the transcript, with Penta's chat presentation of omp's blocks.
 *
 * Chat parts (https://docs.stencil.so/tern/protocol/documents.html#chat-capabilities) come from a
 * node's `chatPart`, else from omp's roles. With Fold work on, a turn's steps (tool calls,
 * thought-only replies and what joins them) fold under one "Worked for …" head with a line per step
 * (https://docs.stencil.so/tern/elements/work.html#tool); thoughts open flush with the answer or
 * fold to "Thought for 5s" rows by the Fold thinking setting.
 */

import {
  AltArrowDownIcon,
  AltArrowRightIcon,
  BrainIcon,
  CheckIcon,
  CodeIcon,
  CopyIcon,
  DocumentTextIcon,
  FolderOpenIcon,
  GlobalIcon,
  ListCheckIcon,
  MagnifierIcon,
  PenIcon,
  StarIcon,
  UsersGroupRoundedIcon,
  WidgetIcon,
} from "@solar-icons/react/linear";
import {
  createContext,
  type MouseEvent,
  memo,
  type ReactNode,
  useCallback,
  useContext,
  useLayoutEffect,
  useRef,
  useState,
  useSyncExternalStore,
} from "react";
import type { TspDocument, TspNodeRecord } from "../document";
import { useNode, useSurface, useTspSettings, useViewState } from "./context";
import { cx, type KindView, type KindViewProps, NodeView, num, str } from "./node";
import { nodeText, plainText, Spans } from "./spans";
import { TrayView } from "./tray";
import "../styles/omp.css";

/** A node's part in a chat transcript (`chatPart`), as Tern's chat behaviours read it. */
export type ChatPart =
  | "prompt"
  | "reply"
  | "thought"
  | "note"
  | "working"
  | "hud"
  | "queue"
  | "welcome"
  | "notice";

const CHAT_PARTS: Readonly<Record<string, true>> = {
  prompt: true,
  reply: true,
  thought: true,
  note: true,
  working: true,
  hud: true,
  queue: true,
  welcome: true,
  notice: true,
};

/** omp's roles that supply a part when `chatPart` is absent. */
const ROLE_PARTS: Readonly<Record<string, ChatPart>> = {
  "omp.user": "prompt",
  "omp.user.synthetic": "prompt",
  "omp.assistant": "reply",
  "omp.assistant.rewound": "reply",
  "omp.thinking": "thought",
  "omp.thinking.live": "thought",
  "omp.tool.spotlight": "note",
  "omp.working": "working",
  "omp.hud": "hud",
  "omp.queue": "queue",
  "omp.welcome": "welcome",
  "omp.status-block": "notice",
};

type Props = Readonly<Record<string, unknown>>;

/** The node's chat part: its own `chatPart` decides alone; without one, omp's role. */
export function chatPartOf(p: Props): ChatPart | undefined {
  if (p.chatPart !== undefined) {
    return typeof p.chatPart === "string" && CHAT_PARTS[p.chatPart]
      ? (p.chatPart as ChatPart)
      : undefined;
  }
  const role = typeof p.role === "string" ? p.role : undefined;
  if (!role) {
    return undefined;
  }
  return ROLE_PARTS[role] ?? (role.startsWith("omp.notice.") ? "notice" : undefined);
}

/** A thought that still streams: its `live`, else omp's live role. */
export function isLiveThought(p: Props): boolean {
  return p.live === undefined ? p.role === "omp.thinking.live" : p.live === true;
}

function isThought(record: TspNodeRecord): boolean {
  return record.k === "section" && chatPartOf(record.p) === "thought";
}

/** Views Penta draws for a role or part instead of the kind's own (thoughts, omp's tray). */
export function chatView(node: TspNodeRecord): KindView | undefined {
  if (isThought(node)) {
    return ThoughtView;
  }
  if (node.k === "col" && node.p.role === "omp.tray") {
    return TrayView;
  }
  return undefined;
}

/** `850ms`, `12.3s`, `4m 05s`. */
function formatSpan(ms: number): string {
  if (ms < 1000) {
    return `${Math.max(0, Math.round(ms))}ms`;
  }
  const seconds = ms / 1000;
  if (seconds < 60) {
    return `${seconds.toFixed(1)}s`;
  }
  const whole = Math.round(seconds);
  return `${Math.floor(whole / 60)}m ${String(whole % 60).padStart(2, "0")}s`;
}

/** `3s`, `1m 20s`: a thought's length as its head says it. */
function formatThought(ms: number): string {
  const whole = Math.max(1, Math.round(ms / 1000));
  return whole < 60 ? `${whole}s` : `${Math.floor(whole / 60)}m ${whole % 60}s`;
}

// ---------------------------------------------------------------------------------------------
// The work fold: a pure plan of main's children.

/** One step of a run: its line, and the blocks it folds. */
interface WorkStep {
  /** The block the line stands for; for the thoughts opening the answer, the first thought. */
  id: string;
  kind: "tool" | "thought";
  /** Blocks of `main` the step folds: its own, then those that joined it. */
  blocks: string[];
  /** The step is the thoughts opening the reply that ends the run (they stay in that reply). */
  inner: boolean;
  label: string;
  /** The command or target drawn beside the label. */
  detail?: string;
  /** The tool's name, which picks its icon. */
  tool?: string;
  status?: string;
  access?: string;
  took?: number;
  /** The tool's command, for the line's tooltip. */
  command?: string;
  added: number;
  removed: number;
  /** Spotlight notes folded into the step. */
  stars: number;
}

interface WorkRun {
  kind: "run";
  /** The run's first block: its identity. */
  key: string;
  steps: WorkStep[];
  /** Toasts among the run's blocks: they show over the view, not in the fold. */
  toasts: string[];
  /** Replies holding only the gallery of what the turn's reads showed. */
  shots: string[];
  /** The agent still works on it: its last step shows whole and the head shimmers. */
  live: boolean;
  /** How long the run took, when its blocks say. */
  took?: number;
  added: number;
  removed: number;
}

type TranscriptItem = { kind: "block"; id: string } | WorkRun;

interface TranscriptPlan {
  items: TranscriptItem[];
  /** Thoughts opening an answer that fold into the run before it → the step standing for them. */
  folded: ReadonlyMap<string, string>;
}

type Lookup = (id: string) => TspNodeRecord | undefined;

type BlockClass = "tool" | "thought" | "join" | "toast" | "shots" | "end";

function visibleChildren(record: TspNodeRecord, get: Lookup): TspNodeRecord[] {
  const out: TspNodeRecord[] = [];
  for (const id of record.c) {
    const child = get(id);
    if (child && child.p.hidden !== true) {
      out.push(child);
    }
  }
  return out;
}

function isReply(record: TspNodeRecord): boolean {
  return (record.k === "col" || record.k === "message") && chatPartOf(record.p) === "reply";
}

function classify(record: TspNodeRecord, get: Lookup): BlockClass {
  const p = record.p;
  if (p.hidden === true) {
    return "join";
  }
  if (record.k === "toast") {
    return "toast";
  }
  const part = chatPartOf(p);
  if (part === "note" || part === "notice" || p.role === "omp.turn.usage") {
    return "join";
  }
  if (record.k === "tool" || (record.k === "card" && str(p.role)?.startsWith("omp.tool."))) {
    return "tool";
  }
  if (isReply(record)) {
    const kids = visibleChildren(record, get);
    if (kids.length === 0) {
      return "join";
    }
    if (kids.every(isThought)) {
      return "thought";
    }
    if (kids.every((kid) => kid.p.role === "omp.reads")) {
      return "shots";
    }
  }
  return "end";
}

function textOf(value: unknown): string | undefined {
  const text = value === undefined ? "" : plainText(value);
  return text.trim() === "" ? undefined : text;
}

/** The `+N` and `−N` a tool's `meta` reads. */
function diffStat(meta: unknown): { added: number; removed: number } {
  const parts = Array.isArray(meta) ? meta : meta === undefined ? [] : [meta];
  let added = 0;
  let removed = 0;
  for (const part of parts) {
    const text = plainText(part);
    added += Number(/(?:^|\s)\+(\d+)\b/.exec(text)?.[1] ?? 0);
    removed += Number(/(?:^|\s)[−-](\d+)\b/.exec(text)?.[1] ?? 0);
  }
  return { added, removed };
}

function thoughtTook(thoughts: readonly TspNodeRecord[]): number | undefined {
  let sum: number | undefined;
  for (const thought of thoughts) {
    const took = num(thought.p.took);
    if (took !== undefined) {
      sum = (sum ?? 0) + took;
    }
  }
  return sum;
}

function toolStep(record: TspNodeRecord): WorkStep {
  const p = record.p;
  const intent = textOf(p.intent);
  const command = str(p.command);
  const stat = diffStat(p.meta);
  return {
    id: record.id,
    kind: "tool",
    blocks: [record.id],
    inner: false,
    label: intent ?? textOf(p.title) ?? str(p.name) ?? "Tool",
    detail: intent ? undefined : (command ?? textOf(p.target)),
    tool: str(p.name) ?? str(p.role)?.slice("omp.tool.".length),
    status: str(p.status),
    access: str(p.access),
    took: num(p.took),
    command,
    ...stat,
    stars: 0,
  };
}

function thoughtStep(id: string, thoughts: readonly TspNodeRecord[], inner: boolean): WorkStep {
  const took = thoughtTook(thoughts);
  return {
    id,
    kind: "thought",
    blocks: inner ? [] : [id],
    inner,
    label: took === undefined ? "Thought" : `Thought for ${formatThought(took)}`,
    took,
    added: 0,
    removed: 0,
    stars: 0,
  };
}

/** When a block ended, on the program's clock: its `at` plus its own `took` (a reply's thoughts'). */
function endOf(record: TspNodeRecord, get: Lookup): number | undefined {
  const at = num(record.p.at);
  if (at === undefined) {
    return undefined;
  }
  const took = isReply(record)
    ? thoughtTook(visibleChildren(record, get).filter(isThought))
    : num(record.p.took);
  return at + (took ?? 0);
}

/**
 * Groups `main`'s children into runs of work. A step is a tool, or a reply holding only thoughts;
 * notes, notices, hidden nodes, empty replies and usage lines join the step before them; a toast
 * neither ends a run nor folds with it; anything else ends it. Ported from Tern's documented fold.
 */
function planTranscript(ids: readonly string[], get: Lookup, working: boolean): TranscriptPlan {
  const items: TranscriptItem[] = [];
  const folded = new Map<string, string>();
  let run: WorkRun | null = null;
  // The current run's blocks in order, and their records.
  let order: string[] = [];
  let records: TspNodeRecord[] = [];
  let previous: BlockClass | null = null;

  const close = (end: TspNodeRecord | undefined): void => {
    const current = run;
    run = null;
    previous = null;
    if (!current) {
      return;
    }
    if (end && isReply(end) && end.p.interrupted === true) {
      // An interrupted reply answers nothing: the work before it stays open.
      for (const id of order) {
        items.push({ kind: "block", id });
      }
      return;
    }
    let answerAt: number | undefined;
    let closing: TspNodeRecord[] = [];
    if (end && isReply(end)) {
      const kids = visibleChildren(end, get);
      const answer = kids.findIndex((kid) => !isThought(kid));
      closing = (answer < 0 ? kids : kids.slice(0, answer)).filter((kid) => !isLiveThought(kid.p));
      const first = closing[0];
      if (first && answer >= 0) {
        current.steps.push(thoughtStep(first.id, closing, true));
        for (const thought of closing) {
          folded.set(thought.id, first.id);
        }
      } else {
        closing = [];
      }
      answerAt = num(end.p.at);
    }
    const last = current.steps.at(-1);
    current.live =
      working &&
      (end === undefined ||
        (isReply(end) &&
          !end.settled &&
          !end.c.some((id) => get(id)?.p.role === "omp.turn.usage"))) &&
      last?.status !== "cancelled" &&
      !records.some((record) => record.p.role === "omp.turn.usage");

    let start: number | undefined;
    let finish: number | undefined;
    for (const record of records) {
      const at = num(record.p.at);
      if (at !== undefined && (start === undefined || at < start)) {
        start = at;
      }
      const ended = endOf(record, get);
      if (ended !== undefined && (finish === undefined || ended > finish)) {
        finish = ended;
      }
    }
    if (answerAt !== undefined && (finish === undefined || answerAt > finish)) {
      finish = answerAt;
    }
    const closingTook = thoughtTook(closing) ?? 0;
    if (start !== undefined && finish !== undefined) {
      current.took = finish - start + closingTook;
    } else {
      const sum = current.steps.reduce((total, step) => total + (step.took ?? 0), 0);
      current.took = sum > 0 ? sum : undefined;
    }
    for (const step of current.steps) {
      current.added += step.added;
      current.removed += step.removed;
    }
    items.push(current);
  };

  for (const id of ids) {
    const record = get(id);
    if (!record) {
      continue;
    }
    const kind = classify(record, get);
    if (kind === "end") {
      close(record);
      items.push({ kind: "block", id });
      continue;
    }
    if (!run) {
      if (kind !== "tool" && kind !== "thought") {
        items.push({ kind: "block", id });
        continue;
      }
      run = {
        kind: "run",
        key: id,
        steps: [],
        toasts: [],
        shots: [],
        live: false,
        added: 0,
        removed: 0,
      };
      order = [];
      records = [];
    }
    order.push(id);
    records.push(record);
    const step = run.steps.at(-1);
    switch (kind) {
      case "tool":
        run.steps.push(toolStep(record));
        previous = kind;
        break;
      case "thought":
        if (step && previous === "thought") {
          step.blocks.push(id);
          const took = thoughtTook(visibleChildren(record, get));
          if (took !== undefined) {
            step.took = (step.took ?? 0) + took;
            step.label = `Thought for ${formatThought(step.took)}`;
          }
        } else {
          run.steps.push(thoughtStep(id, visibleChildren(record, get), false));
        }
        previous = kind;
        break;
      case "toast":
        run.toasts.push(id);
        break;
      case "shots":
        run.shots.push(id);
        break;
      case "join":
        step?.blocks.push(id);
        if (step && chatPartOf(record.p) === "note") {
          step.stars += 1;
        }
        break;
    }
  }
  close(undefined);
  return { items, folded };
}

/** Whether the dock shows the row saying a turn runs. */
function dockWorking(doc: TspDocument): boolean {
  const stack = ["dock"];
  for (let id = stack.pop(); id !== undefined; id = stack.pop()) {
    const record = doc.get(id);
    if (!record || record.p.hidden === true) {
      continue;
    }
    if (chatPartOf(record.p) === "working") {
      return true;
    }
    stack.push(...record.c);
  }
  return false;
}

const PLAIN: TranscriptPlan = { items: [], folded: new Map() };

/** The plan of `main`, kept the same object while a frame leaves it unchanged. */
function useTranscriptPlan(doc: TspDocument, fold: boolean): TranscriptPlan {
  const cache = useRef<{ seq: number; fold: boolean; sig: string; plan: TranscriptPlan } | null>(
    null,
  );
  const subscribe = useCallback((listener: () => void) => doc.subscribeMeta(listener), [doc]);
  const snapshot = useCallback((): TranscriptPlan => {
    const seq = doc.meta.seq;
    const held = cache.current;
    if (held && held.seq === seq && held.fold === fold) {
      return held.plan;
    }
    const ids = doc.get("main")?.c ?? [];
    const get = (id: string) => doc.get(id);
    const plan = fold
      ? planTranscript(ids, get, dockWorking(doc))
      : { items: ids.map((id) => ({ kind: "block" as const, id })), folded: PLAIN.folded };
    const sig = JSON.stringify([plan.items, [...plan.folded]]);
    const next = held && held.sig === sig && held.fold === fold ? held.plan : plan;
    cache.current = { seq, fold, sig, plan: next };
    return next;
  }, [doc, fold]);
  return useSyncExternalStore(subscribe, snapshot);
}

/** Thoughts folded into the run before their reply → the step standing for them. */
const WorkFoldContext = createContext<ReadonlyMap<string, string>>(PLAIN.folded);

/** View state outside any node (a run, a step), kept on the document like `useViewState`'s. */
function useSlot<T>(slot: string, name: string, initial: T): [T, (next: T) => void] {
  const { doc } = useSurface();
  const subscribe = useCallback(
    (listener: () => void) => doc.subscribe(`view:${slot}`, listener),
    [doc, slot],
  );
  const value = useSyncExternalStore(subscribe, () => doc.viewState.get(slot)?.[name]);
  const set = useCallback((next: T) => doc.setViewState(slot, name, next), [doc, slot, name]);
  return [value === undefined ? initial : (value as T), set];
}

const Block = memo(function Block({ id }: { id: string }): ReactNode {
  return <NodeView id={id} />;
});

type IconComponent = typeof BrainIcon;

const TOOL_ICONS: Readonly<Record<string, IconComponent>> = {
  bash: CodeIcon,
  shell: CodeIcon,
  exec: CodeIcon,
  python: CodeIcon,
  read: DocumentTextIcon,
  edit: PenIcon,
  write: PenIcon,
  patch: PenIcon,
  grep: MagnifierIcon,
  glob: MagnifierIcon,
  search: MagnifierIcon,
  find: MagnifierIcon,
  ls: FolderOpenIcon,
  web: GlobalIcon,
  fetch: GlobalIcon,
  browser: GlobalIcon,
  web_search: GlobalIcon,
  todo: ListCheckIcon,
  todo_write: ListCheckIcon,
  task: UsersGroupRoundedIcon,
  agent: UsersGroupRoundedIcon,
};

function stepIcon(step: WorkStep): IconComponent {
  return step.kind === "thought" ? BrainIcon : (TOOL_ICONS[step.tool ?? ""] ?? WidgetIcon);
}

function StepIcon({ step }: { step: WorkStep }): ReactNode {
  const Icon = stepIcon(step);
  const access = step.access === "write" || step.access === "execute" ? step.access : undefined;
  return (
    <span
      className={cx("sf-work-icon", access && `acc-${access}`)}
      title={
        access === "write"
          ? "Wrote files"
          : access === "execute"
            ? "Ran an outside program"
            : undefined
      }
    >
      <Icon size={14} />
    </span>
  );
}

function DiffStat({ added, removed }: { added: number; removed: number }): ReactNode {
  if (added === 0 && removed === 0) {
    return null;
  }
  return (
    <span className="sf-work-diff">
      {added > 0 ? <span className="sf-t-ins">+{added}</span> : null}
      {removed > 0 ? <span className="sf-t-del-n">−{removed}</span> : null}
    </span>
  );
}

function StepLine({ step, now }: { step: WorkStep; now: boolean }): ReactNode {
  const [open, setOpen] = useSlot(`work:${step.id}`, "open", false);
  if (now) {
    return (
      <div className="sf-work-step sf-work-now">
        {step.blocks.map((id) => (
          <Block key={id} id={id} />
        ))}
      </div>
    );
  }
  const hover = [step.command, step.took === undefined ? undefined : formatSpan(step.took)]
    .filter(Boolean)
    .join(" · ");
  const toggle = (event: MouseEvent) => {
    event.stopPropagation();
    setOpen(!open);
  };
  return (
    <div className={cx("sf-work-step", open && "sf-work-open")}>
      <button
        type="button"
        tabIndex={-1}
        className={cx("sf-deco sf-chat-btn sf-work-line", step.status && `st-${step.status}`)}
        aria-expanded={open}
        title={hover || undefined}
        onMouseDown={(event) => event.preventDefault()}
        onClick={toggle}
      >
        <StepIcon step={step} />
        <span className="sf-work-label">{step.label}</span>
        {step.detail ? <span className="sf-work-detail">{step.detail}</span> : null}
        <DiffStat added={step.added} removed={step.removed} />
        {step.stars > 0 ? (
          <span className="sf-work-star">
            <StarIcon size={12} />
            {step.stars > 1 ? step.stars : null}
          </span>
        ) : null}
        <span className="sf-work-chev">
          <AltArrowRightIcon size={12} />
        </span>
      </button>
      {open && !step.inner ? (
        <div className="sf-work-body">
          {step.blocks.map((id) => (
            <Block key={id} id={id} />
          ))}
        </div>
      ) : null}
    </div>
  );
}

/** Lines a run shows before its head is opened. */
const RUN_LINES = 5;

function WorkRunView({ run }: { run: WorkRun }): ReactNode {
  const [all, setAll] = useSlot(`work:${run.key}`, "all", false);
  const hidden = all ? [] : run.steps.slice(0, Math.max(0, run.steps.length - RUN_LINES));
  const shown = run.steps.slice(hidden.length);
  // The icons of the tools before the shown lines, each once, at most four.
  const earlier = new Map<IconComponent, string>();
  for (const step of hidden) {
    const icon = stepIcon(step);
    if (!earlier.has(icon) && earlier.size < 4) {
      earlier.set(icon, step.kind === "thought" ? "thought" : (step.tool ?? step.id));
    }
  }
  // The head turns red only when the run's last call failed, not for a failure it recovered from.
  const lastTool = run.steps.filter((step) => step.kind === "tool").at(-1);
  const failed = lastTool?.status === "error";
  const count = `${run.steps.length} ${run.steps.length === 1 ? "step" : "steps"}`;
  return (
    <>
      <div className={cx("sf-deco sf-work-run", run.live && "live", all && "all")}>
        {run.shots.length > 0 ? (
          <div className="sf-deco sf-work-shots">
            {run.shots.map((id) => (
              <Block key={id} id={id} />
            ))}
          </div>
        ) : null}
        <button
          type="button"
          tabIndex={-1}
          className={cx("sf-deco sf-chat-btn sf-work-head", failed && "failed")}
          aria-expanded={all}
          onMouseDown={(event) => event.preventDefault()}
          onClick={(event) => {
            event.stopPropagation();
            setAll(!all);
          }}
        >
          <span className="sf-work-chev">
            <AltArrowRightIcon size={12} />
          </span>
          {run.live ? (
            <span className="sf-work-title sf-fx-shimmer">Working</span>
          ) : (
            <span className="sf-work-title">
              {run.took === undefined ? "Worked" : `Worked for ${formatSpan(run.took)}`}
            </span>
          )}
          <span className="sf-work-count">{count}</span>
          <DiffStat added={run.added} removed={run.removed} />
          {hidden.length > 0 ? (
            <span className="sf-work-earlier" title={`${hidden.length} earlier steps`}>
              {[...earlier].map(([Icon, name]) => (
                <Icon key={name} size={12} />
              ))}
              <span>+{hidden.length}</span>
            </span>
          ) : null}
        </button>
        <div className="sf-work-lines">
          {shown.map((step, index) => (
            <StepLine
              key={step.id}
              step={step}
              now={run.live && index === shown.length - 1 && !step.inner}
            />
          ))}
        </div>
      </div>
      {run.toasts.map((id) => (
        <Block key={id} id={id} />
      ))}
    </>
  );
}

function Transcript(): ReactNode {
  const { doc } = useSurface();
  const main = useNode("main");
  const settings = useTspSettings();
  const plan = useTranscriptPlan(doc, settings.foldWork);
  if (!main) {
    return null;
  }
  return (
    <WorkFoldContext.Provider value={plan.folded}>
      <div className="sf sf-col sf-transcript" data-id="main" data-role={str(main.p.role)}>
        {plan.items.map((item) =>
          item.kind === "block" ? (
            <Block key={item.id} id={item.id} />
          ) : (
            <WorkRunView key={`run:${item.key}`} run={item} />
          ),
        )}
      </div>
    </WorkFoldContext.Provider>
  );
}

// ---------------------------------------------------------------------------------------------
// Thoughts.

interface Chain {
  leader: string;
  members: readonly TspNodeRecord[];
}

/** The chain of consecutive finished thoughts in `parent` that `id` belongs to. */
function chainOf(parent: TspNodeRecord | undefined, id: string, doc: TspDocument): Chain | null {
  if (!parent) {
    return null;
  }
  let chain: TspNodeRecord[] = [];
  for (const childId of parent.c) {
    const child = doc.get(childId);
    if (!child || child.p.hidden === true) {
      continue;
    }
    if (isThought(child) && !isLiveThought(child.p)) {
      chain.push(child);
      continue;
    }
    if (chain.some((member) => member.id === id)) {
      break;
    }
    chain = [];
  }
  const first = chain[0];
  return first && chain.some((member) => member.id === id)
    ? { leader: first.id, members: chain }
    : null;
}

/** A thought's text without its head: an `md`'s source, else each child's plain text. */
function thoughtText(node: TspNodeRecord, doc: TspDocument): string {
  const head = str(node.p.head);
  return node.c
    .filter((id) => id !== head)
    .map((id) => {
      const child = doc.get(id);
      return child ? plainText(nodeText(child.p)) : "";
    })
    .filter(Boolean)
    .join("\n\n");
}

function CopyThought({ text }: { text: () => string }): ReactNode {
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      tabIndex={-1}
      className="sf-thought-copy"
      title="Copy thought"
      aria-label="Copy thought"
      onMouseDown={(event) => event.preventDefault()}
      onClick={(event) => {
        event.stopPropagation();
        void navigator.clipboard.writeText(text()).then(() => {
          setCopied(true);
          window.setTimeout(() => setCopied(false), 1200);
        });
      }}
    >
      {copied ? <CheckIcon size={12} /> : <CopyIcon size={12} />}
    </button>
  );
}

/**
 * A thought (`section` with chat part `thought`). With Fold thinking off, finished thoughts stay
 * open and flush with the answer; on, each folds to its "Thought for 5s" head over a preview of
 * `--sf-thought-lines` lines. Consecutive finished thoughts of one reply chain into one disclosure.
 */
function ThoughtView({ node, root }: KindViewProps): ReactNode {
  const { doc, emit } = useSurface();
  const settings = useTspSettings();
  const folded = useContext(WorkFoldContext);
  const step = folded.get(node.id);
  const [stepOpen] = useSlot(`work:${step ?? ""}`, "open", false);
  const parent = useNode(node.parent ?? "");
  const live = isLiveThought(node.p);
  const chain = live ? null : chainOf(parent, node.id, doc);
  const leader = (chain && doc.get(chain.leader)) || node;
  const [choice, setChoice] = useViewState<{ at: unknown; collapsed: boolean } | null>(
    leader,
    "thought.fold",
    null,
  );
  const head = str(node.p.head);
  const headId = head && node.c.includes(head) ? head : undefined;
  const body = node.c.filter((id) => id !== headId);

  if (step && !stepOpen) {
    return <div {...root} className={cx(root.className, "sf-thought", "sf-folded")} />;
  }

  const fold = settings.foldThinking;
  const programCollapsed = leader.p.collapsed;
  // The user's last click wins until the program changes `collapsed` again.
  const collapsed = !fold
    ? live && node.p.collapsed === true
    : choice && choice.at === programCollapsed
      ? choice.collapsed
      : live
        ? programCollapsed === true
        : programCollapsed !== false;
  const member = chain !== null && chain.leader !== node.id;
  const interactive = fold;

  const toggle = () => {
    const next = !collapsed;
    setChoice({ at: programCollapsed, collapsed: next });
    const key = str(leader.p.key);
    emit({ ev: "toggle", id: leader.id, collapsed: next, ...(key ? { key } : {}) });
  };

  if (member && fold && collapsed) {
    return <div {...root} className={cx(root.className, "sf-thought", "sf-folded")} />;
  }

  const took = chain ? thoughtTook(chain.members) : undefined;
  const text = () =>
    (chain ? chain.members : [node]).map((member) => thoughtText(member, doc)).join("\n\n");

  const label = (
    <>
      <span className="sf-head">
        {headId ? <NodeView id={headId} /> : <Spans text={node.p.head} />}
      </span>
      {chain && chain.members.length > 1 ? (
        <span className="sf-deco sf-thought-sum">
          {chain.members.length} thoughts
          {took === undefined ? "" : ` · ${formatThought(took)}`}
        </span>
      ) : null}
    </>
  );
  return (
    <div
      {...root}
      className={cx(
        root.className,
        "sf-thought",
        interactive && "collapsible",
        collapsed && "collapsed",
        member && "sf-thought-link",
        live && "live",
      )}
    >
      {member ? null : (
        <div className="sf-section-head">
          {interactive ? (
            <button
              type="button"
              tabIndex={-1}
              className="sf-chat-btn sf-thought-toggle"
              aria-expanded={!collapsed}
              onMouseDown={(event) => event.preventDefault()}
              onClick={(event) => {
                event.stopPropagation();
                toggle();
              }}
            >
              <span className="sf-chev" aria-hidden="true">
                <AltArrowDownIcon size={12} />
              </span>
              {label}
            </button>
          ) : (
            <span className="sf-thought-toggle">
              <span className="sf-thought-mark" aria-hidden="true">
                <BrainIcon size={13} />
              </span>
              {label}
            </span>
          )}
          {live ? null : <CopyThought text={text} />}
        </div>
      )}
      {collapsed && !fold ? null : (
        <div className={cx("sf-section-body", collapsed && "sf-thought-preview")}>
          {body.map((id) => (
            <NodeView key={id} id={id} />
          ))}
        </div>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------------------------
// The region.

/**
 * The transcript region. It follows its end while the user has not scrolled up, the way a chat
 * stays pinned to the newest turn.
 */
export function MainRegion({
  scrollerRef,
}: {
  scrollerRef: { current: HTMLDivElement | null };
}): ReactNode {
  const pinned = useRef(true);
  const contentRef = useRef<HTMLDivElement | null>(null);
  useLayoutEffect(() => {
    const scroller = scrollerRef.current;
    const content = contentRef.current;
    if (!scroller || !content) {
      return undefined;
    }
    const stick = () => {
      if (pinned.current) {
        scroller.scrollTop = scroller.scrollHeight;
      }
    };
    const onScroll = () => {
      pinned.current = scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight < 24;
    };
    const observer = new ResizeObserver(stick);
    observer.observe(content);
    observer.observe(scroller);
    scroller.addEventListener("scroll", onScroll, { passive: true });
    stick();
    return () => {
      observer.disconnect();
      scroller.removeEventListener("scroll", onScroll);
    };
  }, [scrollerRef]);
  return (
    <div ref={scrollerRef} className="sf-region sf-main">
      <div ref={contentRef} className="sf-main-content">
        <Transcript />
      </div>
    </div>
  );
}
