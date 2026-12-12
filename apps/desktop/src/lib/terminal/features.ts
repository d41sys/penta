import type { Terminal } from "@xterm/xterm";
import type { AppearanceConfig } from "../appearance";
import type { ThemeMode } from "../types";
import { nativeCompletion } from "./completion";
import { cursorEffects } from "./cursorEffects";
import { attachOutputFold } from "./fold";
import { ioFeature } from "./ioFeature";
import { overscroll } from "./overscroll";
import { nativePromptFeature } from "./prompt/feature";
import type { ShellIntegration } from "./shellIntegration";

/** What a terminal feature works with: one terminal, pooled (with a pty) or a Settings preview. */
export interface TerminalContext {
  /** The pty session, or null for a preview terminal that has none. */
  readonly sessionId: string | null;
  readonly term: Terminal;
  /** The terminal's host element: xterm.js's `.xterm` lives inside it; overlays go here. */
  readonly hostEl: HTMLDivElement;
  readonly shell: ShellIntegration;
  appearance(): AppearanceConfig;
  theme(): ThemeMode;
  /** Writes input to the pty in order with typed keys; does nothing for a preview. */
  write(data: string): void;
  /**
   * True while a reattached terminal re-reads its earlier output: escape codes in it already
   * acted once, so side effects (clipboard, notifications, replies, popovers) must not repeat.
   */
  replaying(): boolean;
  /**
   * The per-session nonce the shell's completion script echoes in `6973;complete` payloads,
   * so other programs' output cannot forge one; null until the pty answered, or without one.
   */
  completionToken(): string | null;
}

/** One behaviour attached to every terminal, following appearance changes until disposed. */
export interface TerminalFeature {
  /** The appearance or theme changed; read them again from the context. */
  appearanceChanged?(): void;
  dispose(): void;
}

export type TerminalFeatureFactory = (ctx: TerminalContext) => TerminalFeature;

/** Every feature a terminal gets, attached in this order when it is created. */
export const TERMINAL_FEATURES: readonly TerminalFeatureFactory[] = [
  attachOutputFold,
  ioFeature,
  nativeCompletion,
  nativePromptFeature,
  cursorEffects,
  overscroll,
];
