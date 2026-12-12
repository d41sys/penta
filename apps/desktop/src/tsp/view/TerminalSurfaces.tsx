/**
 * Program surfaces over a terminal pane (https://docs.stencil.so/tern/protocol/surfaces.html).
 * A live `inline` surface owns the pane (the grid stays underneath, untouched) and a live `screen`
 * surface covers it, the inline one kept whole below. `flow` surfaces, and inline ones kept after
 * close or suspended, draw as blocks anchored at their grid row: they scroll with the scrollback
 * and the grid's output flows around them. Keys keep flowing to the program through the terminal,
 * which stays focused except while the user holds a text selection in a surface.
 */

import {
  type KeyboardEvent,
  type ReactNode,
  useCallback,
  useEffect,
  useLayoutEffect,
  useRef,
  useSyncExternalStore,
  type WheelEvent,
} from "react";
import { pasteIntoTerminal } from "../../lib/terminal/ioFeature";
import {
  attachTerminalAnchors,
  focusTerminal,
  forwardKeyToTerminal,
  reserveTerminalAnchorRows,
  scrollTerminalLines,
  subscribeTerminalAnchors,
  type TerminalAnchorLayout,
  terminalAnchorLayout,
  terminalTspSession,
  writeTerminalInput,
} from "../../lib/terminalPool";
import type { TspDocument } from "../document";
import type { TspSession, TspSessionSnapshot } from "../session";
import { SurfaceView } from "./SurfaceView";
import "../styles/surfaces.css";

function useSnapshot(session: TspSession) {
  return useSyncExternalStore(
    useCallback((listener: () => void) => session.subscribe(listener), [session]),
    () => session.snapshot(),
  );
}

/**
 * Re-renders when a surface closes, suspends or resumes: those change its document's meta, not
 * the session's snapshot.
 */
function useSurfaceStates(surfaces: readonly TspDocument[]): void {
  const subscribe = useCallback(
    (listener: () => void) => {
      const offs = surfaces.map((doc) => doc.subscribeMeta(listener));
      return () => {
        for (const off of offs) {
          off();
        }
      };
    },
    [surfaces],
  );
  useSyncExternalStore(subscribe, () =>
    surfaces.map((doc) => `${doc.meta.mode}:${doc.meta.closed}:${doc.meta.suspended}`).join(","),
  );
}

/**
 * Whether an event happened in a view that takes real DOM focus (form controls of `el`, the image
 * annotator, a `doc` being edited): those keep the keyboard instead of handing it to the program.
 */
function keepsFocus(target: EventTarget | null): boolean {
  return (
    target instanceof Element &&
    target.closest("[data-keeps-focus], input, textarea, select, [contenteditable]") !== null
  );
}

function hasSelection(): boolean {
  const selection = window.getSelection();
  return Boolean(selection && !selection.isCollapsed && selection.toString());
}

/** Whether `doc` draws as a block at its grid row rather than over the pane. */
function anchored(doc: TspDocument): boolean {
  const { mode, closed, suspended } = doc.meta;
  return mode === "flow" || (mode === "inline" && (closed || suspended));
}

interface PaneProps {
  sessionId: string;
  session: TspSession;
  snapshot: TspSessionSnapshot;
}

/** Handlers shared by everything a surface draws in the pane. */
function usePaneHandlers(sessionId: string) {
  const focus = useCallback(() => focusTerminal(sessionId), [sessionId]);
  const write = useCallback((data: string) => writeTerminalInput(sessionId, data), [sessionId]);
  const onPointerUp = useCallback(
    (event: { target: EventTarget | null }) => {
      // A click hands the keyboard back to the program; a drag that selected text keeps it.
      if (!keepsFocus(event.target) && !hasSelection()) {
        focusTerminal(sessionId);
      }
    },
    [sessionId],
  );
  return { focus, write, onPointerUp };
}

/** One anchored block: its surface at its natural height, reserving grid rows for it. */
function AnchoredBlock({
  sessionId,
  session,
  doc,
  sheet,
  row,
  rows,
  cellHeight,
}: {
  sessionId: string;
  session: TspSession;
  doc: TspDocument;
  sheet: string | undefined;
  row: number;
  rows: number;
  cellHeight: number;
}): ReactNode {
  const { focus, write } = usePaneHandlers(sessionId);
  const contentRef = useRef<HTMLDivElement | null>(null);
  useLayoutEffect(() => {
    const content = contentRef.current;
    if (!content) {
      return undefined;
    }
    const measure = () => {
      const height = content.getBoundingClientRect().height;
      reserveTerminalAnchorRows(sessionId, doc.id, Math.max(1, Math.ceil(height / cellHeight)));
    };
    const observer = new ResizeObserver(measure);
    observer.observe(content);
    measure();
    return () => observer.disconnect();
  }, [sessionId, doc.id, cellHeight]);
  return (
    <div
      className="tsp-anchored"
      data-sf={doc.id}
      style={{ top: row * cellHeight, height: rows * cellHeight }}
    >
      <div ref={contentRef} className="tsp-anchored-content">
        <SurfaceView
          doc={doc}
          session={session}
          sheet={sheet}
          focusTerminal={focus}
          writeInput={write}
        />
      </div>
    </div>
  );
}

function AnchoredBlocks({
  sessionId,
  session,
  snapshot,
  docs,
}: PaneProps & { docs: readonly TspDocument[] }): ReactNode {
  const { onPointerUp } = usePaneHandlers(sessionId);
  const layout: TerminalAnchorLayout | null = useSyncExternalStore(
    useCallback(
      (listener: () => void) => subscribeTerminalAnchors(sessionId, listener),
      [sessionId],
    ),
    () => terminalAnchorLayout(sessionId),
  );
  if (!layout || layout.hidden) {
    return null;
  }
  const onWheel = (event: WheelEvent<HTMLDivElement>) => {
    // The blocks sit in the scrollback: a wheel over them scrolls the grid.
    const lines = event.deltaY / layout.cellHeight;
    scrollTerminalLines(sessionId, lines > 0 ? Math.ceil(lines) : Math.floor(lines));
  };
  return (
    <div
      className="tsp-anchors"
      style={{ top: layout.top, left: layout.left, width: layout.width, height: layout.height }}
      onWheel={onWheel}
      onPointerUp={onPointerUp}
    >
      {docs.map((doc) => {
        const at = layout.anchors.get(doc.id);
        return at ? (
          <AnchoredBlock
            key={doc.id}
            sessionId={sessionId}
            session={session}
            doc={doc}
            sheet={snapshot.sheets.get(doc.id)}
            row={at.row}
            rows={at.rows}
            cellHeight={layout.cellHeight}
          />
        ) : null;
      })}
    </div>
  );
}

/** A pane-covering layer: the live inline surface, or a screen surface over it. */
function Cover({
  sessionId,
  session,
  snapshot,
  docs,
  screen,
}: PaneProps & { docs: readonly TspDocument[]; screen: boolean }): ReactNode {
  const { focus, write, onPointerUp } = usePaneHandlers(sessionId);
  const onKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    if (keepsFocus(event.target)) {
      return;
    }
    if (event.metaKey && (event.key === "c" || event.key === "a")) {
      return;
    }
    if (["Shift", "Alt", "Control", "Meta", "CapsLock"].includes(event.key)) {
      return;
    }
    window.getSelection()?.removeAllRanges();
    forwardKeyToTerminal(sessionId, event.nativeEvent);
  };
  return (
    <div
      className={screen ? "tsp-overlay tsp-screen" : "tsp-overlay"}
      role="application"
      aria-label={snapshot.program ? `${snapshot.program} surface` : "Program surface"}
      tabIndex={-1}
      onPointerUp={onPointerUp}
      onKeyDown={onKeyDown}
      onPaste={(event) => {
        if (keepsFocus(event.target)) {
          return;
        }
        event.preventDefault();
        pasteIntoTerminal(sessionId, event.clipboardData.getData("text/plain"));
      }}
    >
      {docs.map((doc) => (
        <SurfaceView
          key={doc.id}
          doc={doc}
          session={session}
          sheet={snapshot.sheets.get(doc.id)}
          focusTerminal={focus}
          writeInput={write}
        />
      ))}
    </div>
  );
}

function Surfaces({ sessionId, session }: { sessionId: string; session: TspSession }): ReactNode {
  const snapshot = useSnapshot(session);
  useSurfaceStates(snapshot.surfaces);
  useEffect(() => attachTerminalAnchors(sessionId), [sessionId]);
  const open = snapshot.surfaces.filter((doc) => !doc.meta.closed && !doc.meta.suspended);
  const inline = open.filter((doc) => doc.meta.mode === "inline");
  const screens = open.filter((doc) => doc.meta.mode === "screen");
  const blocks = snapshot.surfaces.filter(anchored);
  const live = inline.length > 0 || screens.length > 0;

  useEffect(() => {
    if (live) {
      focusTerminal(sessionId);
    }
  }, [live, sessionId]);

  const pane = { sessionId, session, snapshot };
  return (
    <>
      {blocks.length > 0 ? <AnchoredBlocks {...pane} docs={blocks} /> : null}
      {inline.length > 0 ? <Cover {...pane} docs={inline} screen={false} /> : null}
      {screens.length > 0 ? <Cover {...pane} docs={screens} screen /> : null}
    </>
  );
}

/** Draws the TSP surfaces of terminal `sessionId` over its grid. */
export function TerminalSurfaces({ sessionId }: { sessionId: string }): ReactNode {
  const session = terminalTspSession(sessionId);
  return session ? <Surfaces sessionId={sessionId} session={session} /> : null;
}
