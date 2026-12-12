/**
 * A surface's document as Penta holds it: a tree of immutable node records that the program
 * edits with frame ops. Views subscribe per node, so a frame re-renders only what it touched.
 * Op semantics follow https://docs.stencil.so/tern/protocol/operations.html and omp's reference
 * terminal (MIT, packages/tui/test/native/fake-tern.ts).
 */

import {
  TSP_KINDS,
  TSP_TEXT_KINDS,
  type TspOp,
  type TspOpen,
  type TspScrollBy,
  type TspSurfaceMode,
  type TspWireNode,
} from "./protocol";

const KINDS: ReadonlySet<string> = new Set(TSP_KINDS);
const MAX_DEPTH = 64;

export interface TspNodeRecord {
  readonly id: string;
  readonly k: string;
  readonly p: Readonly<Record<string, unknown>>;
  readonly c: readonly string[];
  readonly parent: string | null;
  /** The program settled this node: its animation stops and its text is final. */
  readonly settled: boolean;
}

/** A one-shot request a view carries out (scroll a node into view, page a region). */
export type TspViewRequest =
  | { seq: number; type: "reveal"; id: string; where: "start" | "end" | "nearest" }
  | { seq: number; type: "scroll"; id: string; by: TspScrollBy };

/** Surface-level state outside the tree. */
export interface TspSurfaceMeta {
  readonly mode: TspSurfaceMode;
  readonly title: string;
  readonly role: string;
  readonly font: string | undefined;
  readonly closed: boolean;
  readonly suspended: boolean;
  readonly focus: string | null;
  readonly requests: readonly TspViewRequest[];
  /** Highest frame sequence number applied. */
  readonly seq: number;
}

export interface TspOpError {
  op: number;
  msg: string;
}

type Listener = () => void;

export class TspDocument {
  readonly id: string;
  #open: TspOpen;
  #nodes = new Map<string, TspNodeRecord>();
  #listeners = new Map<string, Set<Listener>>();
  #metaListeners = new Set<Listener>();
  #dirty = new Set<string>();
  #metaDirty = false;
  #meta: TspSurfaceMeta;
  #requestSeq = 0;
  /** View state the program does not own (a card the user collapsed), by node `key` or id. */
  readonly viewState = new Map<string, Readonly<Record<string, unknown>>>();

  constructor(open: TspOpen) {
    this.id = open.id;
    this.#open = open;
    this.#nodes.set(open.id, {
      id: open.id,
      k: "col",
      p: {},
      c: [],
      parent: null,
      settled: false,
    });
    this.#meta = {
      mode: open.mode ?? "inline",
      title: open.title ?? "",
      role: open.role ?? "",
      font: open.font,
      closed: false,
      suspended: false,
      focus: null,
      requests: [],
      seq: 0,
    };
  }

  get(id: string): TspNodeRecord | undefined {
    return this.#nodes.get(id);
  }

  get size(): number {
    return this.#nodes.size;
  }

  get meta(): TspSurfaceMeta {
    return this.#meta;
  }

  /** The region node (`main`, `dock`, `layer`) when the program has added it. */
  region(name: string): TspNodeRecord | undefined {
    const node = this.#nodes.get(name);
    return node?.parent === this.id ? node : undefined;
  }

  subscribe(id: string, listener: Listener): () => void {
    let set = this.#listeners.get(id);
    if (!set) {
      set = new Set();
      this.#listeners.set(id, set);
    }
    set.add(listener);
    return () => {
      set.delete(listener);
      if (set.size === 0) {
        this.#listeners.delete(id);
      }
    };
  }

  subscribeMeta(listener: Listener): () => void {
    this.#metaListeners.add(listener);
    return () => {
      this.#metaListeners.delete(listener);
    };
  }

  /** Applies one frame's ops in order; a rejected op is skipped and reported. */
  applyFrame(seq: number, ops: readonly TspOp[]): TspOpError[] {
    const errors: TspOpError[] = [];
    ops.forEach((op, index) => {
      const msg = Array.isArray(op) ? this.#apply(op) : "op is not an array";
      if (msg) {
        errors.push({ op: index, msg });
      }
    });
    this.#setMeta({ seq: Math.max(this.#meta.seq, seq) });
    this.#flush();
    return errors;
  }

  /** `x`: with `keep`, only `main` stays (the transcript); otherwise the surface is gone. */
  close(): void {
    for (const region of ["dock", "layer"]) {
      if (this.region(region)) {
        this.#detach(region);
      }
    }
    this.#setMeta({ closed: true, focus: null });
    this.#flush();
  }

  /** The `o` the surface was opened (or last adopted) with. */
  get open(): TspOpen {
    return this.#open;
  }

  /** An adopting `o` reopens a kept surface: the same document, editable again, its `title`, `role`, `listen` and `font` replaced when given. */
  reopen(open: TspOpen): void {
    this.#open = { ...this.#open, ...open, mode: this.#meta.mode, adopt: undefined };
    this.#setMeta({
      closed: false,
      suspended: false,
      title: open.title ?? this.#meta.title,
      role: open.role ?? this.#meta.role,
      font: open.font ?? this.#meta.font,
    });
    this.#flush();
  }

  /** Sets one field of a node's view state and re-renders the views reading it. */
  setViewState(slot: string, name: string, value: unknown): void {
    const current = this.viewState.get(slot);
    if (current?.[name] === value) {
      return;
    }
    this.viewState.set(slot, { ...current, [name]: value });
    const set = this.#listeners.get(`view:${slot}`);
    if (set) {
      for (const listener of [...set]) {
        listener();
      }
    }
  }

  /** Drops a view request once the view has carried it out. */
  consumeRequest(seq: number): void {
    const requests = this.#meta.requests.filter((request) => request.seq !== seq);
    if (requests.length !== this.#meta.requests.length) {
      this.#meta = { ...this.#meta, requests };
    }
  }

  #setMeta(patch: Partial<TspSurfaceMeta>): void {
    this.#meta = { ...this.#meta, ...patch };
    this.#metaDirty = true;
  }

  #replace(record: TspNodeRecord): void {
    this.#nodes.set(record.id, record);
    this.#dirty.add(record.id);
  }

  #flush(): void {
    const dirty = [...this.#dirty];
    this.#dirty.clear();
    for (const id of dirty) {
      const set = this.#listeners.get(id);
      if (set) {
        for (const listener of [...set]) {
          listener();
        }
      }
    }
    if (this.#metaDirty) {
      this.#metaDirty = false;
      for (const listener of [...this.#metaListeners]) {
        listener();
      }
    }
  }

  #depth(id: string): number {
    let depth = 0;
    for (let node = this.#nodes.get(id); node?.parent; node = this.#nodes.get(node.parent)) {
      depth += 1;
    }
    return depth;
  }

  #validate(node: TspWireNode, depth: number, seen: Set<string>): string | undefined {
    if (!node || typeof node.id !== "string" || typeof node.k !== "string") {
      return "node needs a string id and k";
    }
    if (!KINDS.has(node.k)) {
      return `unknown kind ${node.k}`;
    }
    if (this.#nodes.has(node.id) || seen.has(node.id)) {
      return `duplicate id ${node.id}`;
    }
    if (depth > MAX_DEPTH) {
      return `deeper than ${MAX_DEPTH}`;
    }
    seen.add(node.id);
    for (const child of node.c ?? []) {
      const error = this.#validate(child, depth + 1, seen);
      if (error) {
        return error;
      }
    }
    return undefined;
  }

  #mount(node: TspWireNode, parent: string): void {
    const children = node.c ?? [];
    for (const child of children) {
      this.#mount(child, node.id);
    }
    this.#replace({
      id: node.id,
      k: node.k,
      p: node.p ? { ...node.p } : {},
      c: children.map((child) => child.id),
      parent,
      settled: false,
    });
  }

  #remove(id: string): void {
    const node = this.#nodes.get(id);
    if (!node) {
      return;
    }
    for (const child of node.c) {
      this.#remove(child);
    }
    this.#nodes.delete(id);
    this.#dirty.add(id);
    this.viewState.delete(id);
    if (this.#meta.focus === id) {
      this.#setMeta({ focus: null });
    }
  }

  /** Unlinks `id` from its parent and removes its subtree. */
  #detach(id: string): void {
    const node = this.#nodes.get(id);
    const parent = node?.parent ? this.#nodes.get(node.parent) : undefined;
    if (parent) {
      this.#replace({ ...parent, c: parent.c.filter((child) => child !== id) });
    }
    this.#remove(id);
  }

  #insertInto(parentId: string, id: string, before: string | null): string | undefined {
    const parent = this.#nodes.get(parentId);
    if (!parent) {
      return `no parent ${parentId}`;
    }
    const children = [...parent.c];
    if (before === null) {
      children.push(id);
    } else {
      const at = children.indexOf(before);
      if (at < 0) {
        return `before ${before} is not a child of ${parentId}`;
      }
      children.splice(at, 0, id);
    }
    this.#replace({ ...parent, c: children });
    return undefined;
  }

  #textNode(id: string): TspNodeRecord | string {
    const node = this.#nodes.get(id);
    if (!node) {
      return `no node ${id}`;
    }
    if (!TSP_TEXT_KINDS.has(node.k)) {
      return `${node.k} has no text`;
    }
    return node;
  }

  #apply(op: TspOp): string | undefined {
    switch (op[0]) {
      case "add": {
        const [, id, parentId, before, node] = op;
        const parent = this.#nodes.get(parentId);
        if (!parent) {
          return `no parent ${parentId}`;
        }
        if (node?.id !== id) {
          return "id does not match the node";
        }
        if (before !== null && !parent.c.includes(before)) {
          return `before ${before} is not a child of ${parentId}`;
        }
        const error = this.#validate(node, this.#depth(parentId) + 1, new Set());
        if (error) {
          return error;
        }
        this.#mount(node, parentId);
        return this.#insertInto(parentId, id, before);
      }
      case "set": {
        const node = this.#nodes.get(op[1]);
        if (!node) {
          return `no node ${op[1]}`;
        }
        const props: Record<string, unknown> = { ...node.p };
        for (const [name, value] of Object.entries(op[2] ?? {})) {
          if (value === null) {
            delete props[name];
          } else {
            props[name] = value;
          }
        }
        this.#replace({ ...node, p: props });
        return undefined;
      }
      case "text": {
        const node = this.#textNode(op[1]);
        if (typeof node === "string") {
          return node;
        }
        const current = typeof node.p.text === "string" ? node.p.text : "";
        const text = op[2] === "append" ? current + op[3] : op[3];
        this.#replace({ ...node, p: { ...node.p, text } });
        return undefined;
      }
      case "splice": {
        const node = this.#textNode(op[1]);
        if (typeof node === "string") {
          return node;
        }
        const current = typeof node.p.text === "string" ? node.p.text : "";
        const [, , at, del, insert] = op;
        if (at < 0 || del < 0 || at + del > current.length) {
          return `splice ${at}+${del} outside text of length ${current.length}`;
        }
        const text = current.slice(0, at) + insert + current.slice(at + del);
        this.#replace({ ...node, p: { ...node.p, text } });
        return undefined;
      }
      case "move": {
        const [, id, parentId, before] = op;
        const node = this.#nodes.get(id);
        const parent = this.#nodes.get(parentId);
        if (!node || !parent || node.parent === null) {
          return `no node ${id} or parent ${parentId}`;
        }
        for (
          let at: TspNodeRecord | undefined = parent;
          at;
          at = at.parent ? this.#nodes.get(at.parent) : undefined
        ) {
          if (at.id === id) {
            return "cannot move a node into its own subtree";
          }
        }
        if (before === id) {
          return "cannot move a node before itself";
        }
        const old = this.#nodes.get(node.parent);
        if (old) {
          this.#replace({ ...old, c: old.c.filter((child) => child !== id) });
        }
        const error = this.#insertInto(parentId, id, before);
        if (error) {
          // Put it back where it was rather than leave it unlinked.
          if (old) {
            this.#replace(old);
          }
          return error;
        }
        this.#replace({ ...node, parent: parentId });
        return undefined;
      }
      case "del": {
        const node = this.#nodes.get(op[1]);
        if (!node || node.parent === null) {
          return `no node ${op[1]}`;
        }
        this.#detach(op[1]);
        return undefined;
      }
      case "settle": {
        const node = this.#nodes.get(op[1]);
        if (!node) {
          return `no node ${op[1]}`;
        }
        if (!node.settled) {
          this.#replace({ ...node, settled: true });
        }
        return undefined;
      }
      case "focus":
        if (op[1] !== null && !this.#nodes.has(op[1])) {
          return `no node ${op[1]}`;
        }
        this.#setMeta({ focus: op[1] });
        return undefined;
      case "reveal":
        if (!this.#nodes.has(op[1])) {
          return `no node ${op[1]}`;
        }
        this.#request({ seq: 0, type: "reveal", id: op[1], where: op[2] });
        return undefined;
      case "scroll":
        if (!this.#nodes.has(op[1])) {
          return `no node ${op[1]}`;
        }
        this.#request({ seq: 0, type: "scroll", id: op[1], by: op[2] });
        return undefined;
      case "suspend":
        this.#setMeta({ suspended: true });
        return undefined;
      case "resume":
        this.#setMeta({ suspended: false });
        return undefined;
      default:
        return `unknown op ${String((op as readonly unknown[])[0])}`;
    }
  }

  #request(request: TspViewRequest): void {
    this.#requestSeq += 1;
    this.#setMeta({ requests: [...this.#meta.requests, { ...request, seq: this.#requestSeq }] });
  }
}
