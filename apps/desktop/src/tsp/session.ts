/**
 * One terminal's TSP session: it answers the program's hello, keeps the documents of the surfaces
 * the program opens, acknowledges drawn frames and sends the user's input back as events.
 * See https://docs.stencil.so/tern/protocol/handshake.html and .../surfaces.html.
 */

import { encodeTsp, TspChunkJoiner, type TspMessage, TspOutputSplitter } from "./apc";
import { TspDocument } from "./document";
import {
  TSP_APC_LIMIT,
  TSP_CREDITS,
  TSP_KINDS,
  TSP_VERSION,
  type TspEvent,
  type TspNodeEvent,
  type TspOp,
  type TspOpen,
} from "./protocol";
import { sanitizeProgramCss } from "./stylesheet";

/** Features Penta implements; each changes what the program sends. */
const TSP_FEATURES = [
  "blobs",
  "settle",
  "scroll",
  "styles",
  "dock",
  "adopt",
  "window",
  "tray",
  "aside",
  "annotate",
] as const;

/** What the session needs from the terminal it lives in. */
export interface TspTerminalEnv {
  /** Writes to the pty's input, in order with every other write to it. */
  write(data: string): Promise<void>;
  cols(): number;
  /** Cell size in CSS pixels, null before the terminal has measured it. */
  cell(): { w: number; h: number } | null;
  /** Terminal font size in CSS pixels. */
  fontSize(): number;
  dark(): boolean;
  reduceMotion(): boolean;
  /** False when the setting turns native surfaces off: the program then draws rows. */
  enabled(): boolean;
}

/**
 * The grid rows inline and flow surfaces anchor at
 * (https://docs.stencil.so/tern/protocol/surfaces.html#anchoring-in-the-grid). Each call resolves
 * once the grid has taken it, so later output lands after it.
 */
export interface TspGridAnchors {
  /** Ends the cursor's row if it holds anything, makes it surface `sf`'s anchor, moves below. */
  anchor(sf: string): Promise<void>;
  /** Drops `sf`'s anchor; `undo` puts the cursor back where the program found it, if nothing was written below. */
  release(sf: string, undo: boolean): Promise<void>;
  /** Resolves once the views have drawn the blocks anchored in the grid and reserved their rows. */
  settle(): Promise<void>;
}

export interface TspBlob {
  mime: string;
  /** A `data:` URL: the CSP allows images only from `'self'` and `data:`. */
  url: string;
  bytes: number;
}

export interface TspSessionSnapshot {
  /** Open surfaces and closed ones kept on screen, oldest first. */
  readonly surfaces: readonly TspDocument[];
  /** Program stylesheets by surface id, sanitized and joined. */
  readonly sheets: ReadonlyMap<string, string>;
  readonly program: string | null;
  /** What the program's hello said it handles (`edit`, `undo`, `send`); empty without a program. */
  readonly programFeatures: readonly string[];
}

const MAX_SHEET_BYTES = 256 * 1024;
const MAX_BLOB_BYTES = 64 * 1024 * 1024;
/** Verified blobs kept at once; the least recently used go first past it. */
const MAX_BLOB_STORE_BYTES = 256 * 1024 * 1024;
/** Fewest columns a docked sheet leaves the program. */
const MIN_ASIDE_COLS = 20;

export class TspSession {
  readonly #env: TspTerminalEnv;
  readonly #splitter = new TspOutputSplitter();
  readonly #joiner = new TspChunkJoiner();
  readonly #docs = new Map<string, TspDocument>();
  readonly #sheets = new Map<string, Map<string, string>>();
  /** Verified blobs by sha256, least recently used first. */
  readonly #blobs = new Map<string, TspBlob>();
  #blobBytes = 0;
  readonly #blobListeners = new Set<() => void>();
  readonly #listeners = new Set<() => void>();
  readonly #acks = new Map<string, number>();
  #ackScheduled = false;
  /**
   * The program that said hello on the pty (its `app`), else null. Nothing is written to the pty
   * and no surface opens without one: a stray APC string in `cat` output must never make Penta
   * type into the shell or draw over it.
   */
  #program: string | null = null;
  #programFeatures: readonly string[] = [];
  #snapshot: TspSessionSnapshot = {
    surfaces: [],
    sheets: new Map(),
    program: null,
    programFeatures: [],
  };
  /** True while replaying scrollback: documents rebuild, but nothing answers the program. */
  #replaying = false;
  #lastResize = "";
  #lastDark: boolean | null = null;
  /** Width in CSS px a docked sheet (the `aside` feature) takes from the pane, or null. */
  #aside: number | null = null;
  #grid: TspGridAnchors | null = null;
  /** An anchored block changed since the grid last settled: grid output waits for its rows. */
  #unsettled = false;

  constructor(env: TspTerminalEnv) {
    this.#env = env;
  }

  /**
   * Splits pty output: TSP messages go to the documents, the rest to `writeText` (the grid), in
   * stream order. A hello reply is written to the pty before any later text reaches the grid, so
   * it lands ahead of the terminal's answer to the DA1 that follows the hello.
   */
  async ingest(chunk: string, writeText: (text: string) => void, replay = false): Promise<void> {
    this.#replaying = replay;
    try {
      for (const piece of this.#splitter.feed(chunk)) {
        if (piece.kind === "text") {
          if (this.#unsettled && this.#grid) {
            this.#unsettled = false;
            await this.#grid.settle();
          }
          const prompt = piece.data.indexOf("\x1b]133;A");
          if (prompt < 0) {
            writeText(piece.data);
            continue;
          }
          // The prompt's discards (and an anchor row undone) apply to the grid as it was before it.
          if (prompt > 0) {
            writeText(piece.data.slice(0, prompt));
          }
          await this.#atPrompt();
          writeText(piece.data.slice(prompt));
        } else {
          const pending = this.#receive(piece.message);
          if (pending) {
            await pending;
          }
        }
      }
    } finally {
      this.#replaying = false;
    }
  }

  /** Connects the grid that anchors inline and flow surfaces (null: no grid, nothing anchors). */
  setGrid(grid: TspGridAnchors | null): void {
    this.#grid = grid;
  }

  /**
   * Surface `sf`'s anchor row left the grid (scrolled out of the scrollback, erased, cleared):
   * the surface goes with it, and a listening program hears `gone`.
   */
  anchorLost(sf: string): void {
    const doc = this.#docs.get(sf);
    if (!doc || doc.meta.mode === "screen") {
      return;
    }
    if (!doc.meta.closed) {
      this.#send({ ev: "gone", sf, ids: [sf] });
    }
    this.#discard(sf);
    this.#publish();
  }

  subscribe(listener: () => void): () => void {
    this.#listeners.add(listener);
    return () => {
      this.#listeners.delete(listener);
    };
  }

  snapshot(): TspSessionSnapshot {
    return this.#snapshot;
  }

  document(id: string): TspDocument | undefined {
    return this.#docs.get(id);
  }

  blob(id: string): TspBlob | undefined {
    const blob = this.#blobs.get(id);
    if (blob) {
      this.#blobs.delete(id);
      this.#blobs.set(id, blob);
    }
    return blob;
  }

  subscribeBlobs(listener: () => void): () => void {
    this.#blobListeners.add(listener);
    return () => {
      this.#blobListeners.delete(listener);
    };
  }

  /** Sends a node's event for surface `sf`, unless that surface is closed. */
  emit(sf: string, event: TspNodeEvent): void {
    const doc = this.#docs.get(sf);
    if (!doc || doc.meta.closed) {
      return;
    }
    this.#send({ ...event, sf } as TspEvent);
  }

  /** The view drew frame `s` of surface `sf`: acknowledge it (cumulatively, once per paint). */
  drawn(sf: string, s: number): void {
    if (s > (this.#acks.get(sf) ?? 0)) {
      this.#acks.set(sf, s);
    }
    if (this.#ackScheduled) {
      return;
    }
    this.#ackScheduled = true;
    queueMicrotask(() => {
      this.#ackScheduled = false;
      for (const [id, seq] of this.#acks) {
        if (this.#docs.get(id)?.meta.closed === false) {
          this.#send({ ev: "ack", sf: id, s: seq });
        }
      }
      this.#acks.clear();
    });
  }

  /** The pane's geometry changed: tell a live program its new width and cell size. */
  resized(): void {
    if (!this.#program) {
      return;
    }
    const cols = this.#cols();
    const cell = this.#env.cell();
    const key = `${cols}:${cell?.w}:${cell?.h}`;
    if (key === this.#lastResize) {
      return;
    }
    this.#lastResize = key;
    const sf = this.#viewSurface();
    this.#send({ ev: "resize", ...(sf ? { sf } : {}), cols, ...(cell ? { cell } : {}) });
    this.#publish();
  }

  /**
   * A sheet docks beside the transcript (`aside`): the program is told the columns left over,
   * `px` CSS pixels fewer than the pane's; null gives the pane's whole width back.
   */
  setAsideWidth(px: number | null): void {
    this.#aside = px !== null && px > 0 ? px : null;
    this.resized();
  }

  /** Columns the program lays out in: the pane's, less a docked sheet's. */
  #cols(): number {
    const cols = this.#env.cols();
    const cell = this.#env.cell();
    if (this.#aside === null || !cell || cell.w <= 0) {
      return cols;
    }
    return Math.max(MIN_ASIDE_COLS, cols - Math.ceil(this.#aside / cell.w));
  }

  /** The terminal grid's metrics, which surfaces size grid-aligned lengths with. */
  grid(): { cell: { w: number; h: number } | null; fontSize: number } {
    return { cell: this.#env.cell(), fontSize: this.#env.fontSize() };
  }

  /** The app theme changed between light and dark. */
  themeChanged(): void {
    const dark = this.#env.dark();
    if (!this.#program || dark === this.#lastDark) {
      return;
    }
    this.#lastDark = dark;
    this.#send({ ev: "theme", dark });
  }

  /** The pane was shown or hidden. */
  visibilityChanged(visible: boolean): void {
    if (this.#program && this.#live()) {
      const sf = this.#viewSurface();
      this.#send({ ev: "visible", ...(sf ? { sf } : {}), visible });
    }
  }

  /** The terminal's pty went away: drop every surface. */
  dispose(): void {
    this.#docs.clear();
    this.#sheets.clear();
    this.#blobs.clear();
    this.#blobBytes = 0;
    this.#program = null;
    this.#programFeatures = [];
    this.#publish();
  }

  /**
   * Whether a program is attached or a surface is still open: only then does the pane watch for
   * the shell taking its terminal back.
   */
  attached(): boolean {
    return this.#program !== null || this.#live();
  }

  /**
   * The program left without closing its surfaces (killed, crashed, stopped by ^Z) or without
   * saying so, and the shell holds the terminal again: clean up as a shell prompt mark would.
   */
  programGone(): Promise<void> {
    return this.#atPrompt();
  }

  #live(): boolean {
    for (const doc of this.#docs.values()) {
      if (!doc.meta.closed) {
        return true;
      }
    }
    return false;
  }

  #send(event: TspEvent): void {
    if (this.#replaying || this.#program === null || !this.#env.enabled()) {
      return;
    }
    // A surface opened with `listen:false` hears nothing about itself.
    if ("sf" in event && event.sf && this.#docs.get(event.sf)?.open.listen === false) {
      return;
    }
    void this.#env.write(encodeTsp("e", event));
  }

  /** The live surface view events go to: a screen surface over the rest, else the newest live one. */
  #viewSurface(): string | undefined {
    let found: TspDocument | undefined;
    for (const doc of this.#docs.values()) {
      if (!doc.meta.closed && (found?.meta.mode !== "screen" || doc.meta.mode === "screen")) {
        found = doc;
      }
    }
    return found?.id;
  }

  /** Forgets surface `sf` (its document and stylesheets); its anchor is the caller's. */
  #discard(sf: string): void {
    this.#docs.delete(sf);
    this.#sheets.delete(sf);
    this.#acks.delete(sf);
  }

  #error(msg: string, extra: { sf?: string; s?: number; op?: number; sheet?: string } = {}): void {
    this.#send({ ev: "error", ...extra, msg });
  }

  #publish(): void {
    const sheets = new Map<string, string>();
    for (const [sf, named] of this.#sheets) {
      sheets.set(sf, [...named.values()].join("\n"));
    }
    this.#snapshot = {
      surfaces: [...this.#docs.values()],
      sheets,
      program: this.#program,
      programFeatures: this.#programFeatures,
    };
    for (const listener of [...this.#listeners]) {
      listener();
    }
  }

  /**
   * A shell prompt (OSC 133;A): the program is gone. Inline and screen surfaces go, kept ones
   * too, an inline anchor row undone when nothing was written below it; flow surfaces are
   * command output and stay, closed.
   */
  async #atPrompt(): Promise<void> {
    // The program is gone: it is forgotten, and nothing more is sent until one says hello or opens.
    this.#program = null;
    this.#programFeatures = [];
    this.#lastDark = null;
    this.#lastResize = "";
    const undone: Promise<void>[] = [];
    for (const [id, doc] of [...this.#docs]) {
      if (doc.meta.mode === "flow") {
        if (!doc.meta.closed) {
          doc.close();
        }
        continue;
      }
      this.#discard(id);
      if (doc.meta.mode === "inline" && this.#grid) {
        undone.push(this.#grid.release(id, true));
      }
    }
    this.#publish();
    await Promise.all(undone);
  }

  #receive(raw: TspMessage): Promise<void> | undefined {
    if (!this.#env.enabled()) {
      return undefined;
    }
    const { message, error } = this.#joiner.feed(raw);
    if (error) {
      this.#error(error);
    }
    if (!message) {
      return undefined;
    }
    if (message.verb === "b") {
      return this.#receiveBlob(message);
    }
    let body: unknown;
    try {
      body = JSON.parse(message.body);
    } catch {
      this.#error(`unparsable ${message.verb} body`);
      return undefined;
    }
    if (!body || typeof body !== "object") {
      this.#error(`${message.verb} body is not an object`);
      return undefined;
    }
    const value = body as Record<string, unknown>;
    switch (message.verb) {
      case "q":
        return this.#query(value);
      case "o":
        return this.#open(value as unknown as TspOpen);
      case "f":
        this.#frame(value);
        return undefined;
      case "x":
        return this.#close(value);
      case "s":
        this.#stylesheet(value);
        return undefined;
      default:
        // An unknown verb is for a newer protocol: ignored, with no reply.
        return undefined;
    }
  }

  #query(body: Record<string, unknown>): Promise<void> | undefined {
    if (body.q === "hello") {
      const versions = Array.isArray(body.v) ? body.v : [];
      if (!versions.includes(TSP_VERSION)) {
        return undefined;
      }
      this.#program = typeof body.app === "string" ? body.app : "program";
      this.#programFeatures = Array.isArray(body.features)
        ? body.features.filter((feature): feature is string => typeof feature === "string")
        : [];
      const cell = this.#env.cell();
      const dark = this.#env.dark();
      this.#lastDark = dark;
      this.#lastResize = "";
      this.#publish();
      if (this.#replaying) {
        return undefined;
      }
      const reply = {
        r: "hello",
        v: TSP_VERSION,
        term: "penta",
        kinds: TSP_KINDS,
        features: TSP_FEATURES,
        apc: TSP_APC_LIMIT,
        credits: TSP_CREDITS,
        cols: this.#cols(),
        ...(cell ? { cell } : {}),
        dark,
        reduceMotion: this.#env.reduceMotion(),
        hour12: prefersTwelveHourClock(),
      };
      return this.#env.write(encodeTsp("r", reply));
    }
    if (body.q === "blobs") {
      const ids = Array.isArray(body.ids)
        ? body.ids.filter((id): id is string => typeof id === "string")
        : [];
      if (this.#replaying || this.#program === null) {
        return undefined;
      }
      return this.#env.write(
        encodeTsp("r", { r: "blobs", have: ids.filter((id) => this.#blobs.has(id)) }),
      );
    }
    // An unknown query gets no reply, so a program can probe for newer ones.
    return undefined;
  }

  #open(open: TspOpen): Promise<void> | undefined {
    if (typeof open.id !== "string" || !open.id) {
      this.#error("o needs an id");
      return undefined;
    }
    const mode = open.adopt ? "inline" : (open.mode ?? "inline");
    if (mode !== "inline" && mode !== "screen" && mode !== "flow") {
      this.#error(`unknown mode ${String(mode)}`);
      return undefined;
    }
    // A replay is Penta's own record, and its ring buffer may have lost the hello off the front.
    if (this.#program === null && !this.#replaying) {
      return undefined;
    }
    const existing = this.#docs.get(open.id);
    if (open.adopt) {
      // Adopting the live surface does nothing; a kept inline one reopens with its document.
      if (existing && !existing.meta.closed) {
        return undefined;
      }
      if (existing?.meta.mode !== "inline") {
        if (open.listen !== false) {
          this.#send({ ev: "gone", ids: [open.id] });
        }
        return undefined;
      }
      this.#replaceLive("inline");
      existing.reopen(open);
      this.#docs.delete(open.id);
      this.#docs.set(open.id, existing);
      this.#publish();
      this.resized();
      return undefined;
    }
    const released =
      existing && existing.meta.mode !== "screen" ? this.#grid?.release(open.id, false) : undefined;
    this.#replaceLive(mode);
    this.#discard(open.id);
    this.#docs.set(open.id, new TspDocument({ ...open, mode }));
    this.#publish();
    this.resized();
    const grid = this.#grid;
    if (mode === "screen" || !grid) {
      return released;
    }
    return released ? released.then(() => grid.anchor(open.id)) : grid.anchor(open.id);
  }

  /**
   * A new `o` of `mode` replaces the live surface of that mode: an inline or flow one closes as
   * if kept, a screen one is discarded. A new inline `o` also discards any screen surface.
   */
  #replaceLive(mode: "inline" | "screen" | "flow"): void {
    for (const [id, doc] of [...this.#docs]) {
      if (doc.meta.closed) {
        continue;
      }
      if (doc.meta.mode === "screen" && mode !== "flow") {
        this.#discard(id);
      } else if (doc.meta.mode === mode && mode !== "screen") {
        doc.close();
        this.#noteAnchored(doc);
      }
    }
  }

  #frame(body: Record<string, unknown>): void {
    const sf = body.sf;
    const seq = body.s;
    const ops = body.ops;
    if (typeof sf !== "string" || typeof seq !== "number" || !Array.isArray(ops)) {
      this.#error("f needs sf, s and ops");
      return;
    }
    const doc = this.#docs.get(sf);
    if (!doc || doc.meta.closed) {
      this.#error(`unknown surface ${sf}`, { sf, s: seq });
      return;
    }
    for (const { op, msg } of doc.applyFrame(seq, ops as TspOp[])) {
      this.#error(msg, { sf, s: seq, op });
    }
    this.#noteAnchored(doc);
    // Views ack after they paint; a surface nothing shows is acknowledged on apply. A replayed
    // frame is history: nothing about it goes back to the program.
    const hidden = typeof document !== "undefined" && document.visibilityState === "hidden";
    if (!this.#replaying && (doc.meta.suspended || hidden)) {
      this.drawn(sf, seq);
    }
  }

  /** A surface drawn as a block in the grid (flow, or a kept or suspended inline one) changed. */
  #noteAnchored(doc: TspDocument): void {
    const { mode, closed, suspended } = doc.meta;
    if (mode === "flow" || (mode === "inline" && (closed || suspended))) {
      this.#unsettled = true;
    }
  }

  #close(body: Record<string, unknown>): Promise<void> | undefined {
    const id = body.id;
    if (typeof id !== "string") {
      this.#error("x needs an id");
      return undefined;
    }
    const doc = this.#docs.get(id);
    if (!doc) {
      return undefined;
    }
    this.#acks.delete(id);
    // `keep` (the default) leaves an inline or flow surface's `main` at its anchor.
    if (body.keep !== false && doc.meta.mode !== "screen") {
      doc.close();
      this.#noteAnchored(doc);
      this.#publish();
      return undefined;
    }
    this.#discard(id);
    this.#publish();
    return doc.meta.mode === "screen"
      ? undefined
      : this.#grid?.release(id, doc.meta.mode === "inline");
  }

  #stylesheet(body: Record<string, unknown>): void {
    const { sf, name, css } = body;
    if (typeof sf !== "string" || typeof name !== "string" || typeof css !== "string") {
      this.#error("s needs sf, name and css");
      return;
    }
    if (!this.#docs.has(sf)) {
      this.#error(`unknown surface ${sf}`, { sf });
      return;
    }
    const named = new Map(this.#sheets.get(sf));
    if (css === "") {
      named.delete(name);
    } else {
      const { css: clean, dropped } = sanitizeProgramCss(css, sf);
      named.set(name, clean);
      if (dropped.length > 0) {
        this.#error(`dropped ${dropped.join(", ")}`, { sf, sheet: name });
      }
    }
    let total = 0;
    for (const text of named.values()) {
      total += text.length;
    }
    if (total > MAX_SHEET_BYTES) {
      this.#error(`stylesheets of ${sf} exceed ${MAX_SHEET_BYTES} bytes`, { sf, sheet: name });
      return;
    }
    this.#sheets.set(sf, named);
    this.#publish();
  }

  async #receiveBlob(message: TspMessage): Promise<void> {
    const { id, mime } = message.params;
    if (!id || !mime || !/^[\w.+-]+\/[\w.+-]+$/.test(mime)) {
      this.#error("b needs id and mime");
      return;
    }
    let bytes: Uint8Array<ArrayBuffer>;
    try {
      const binary = atob(message.body.replace(/\s+/g, ""));
      bytes = new Uint8Array(binary.length);
      for (let at = 0; at < binary.length; at += 1) {
        bytes[at] = binary.charCodeAt(at);
      }
    } catch {
      this.#error(`blob ${id} is not base64`);
      return;
    }
    if (bytes.length > MAX_BLOB_BYTES) {
      this.#error(`blob ${id} exceeds ${MAX_BLOB_BYTES} bytes`);
      return;
    }
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
    const hash = Array.from(digest, (byte) => byte.toString(16).padStart(2, "0")).join("");
    if (hash !== id.toLowerCase()) {
      this.#error(`blob ${id} does not match its bytes (sha256 ${hash})`);
      return;
    }
    if (this.#blobs.has(hash)) {
      return;
    }
    this.#blobs.set(hash, {
      mime,
      url: `data:${mime};base64,${message.body}`,
      bytes: bytes.length,
    });
    this.#blobBytes += bytes.length;
    for (const [old, blob] of this.#blobs) {
      if (this.#blobBytes <= MAX_BLOB_STORE_BYTES || old === hash) {
        break;
      }
      this.#blobs.delete(old);
      this.#blobBytes -= blob.bytes;
    }
    for (const listener of [...this.#blobListeners]) {
      listener();
    }
  }
}

function prefersTwelveHourClock(): boolean {
  const cycle = new Intl.DateTimeFormat(undefined, { hour: "numeric" }).resolvedOptions().hourCycle;
  return cycle === "h11" || cycle === "h12";
}
