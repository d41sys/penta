import {
  type ReactNode,
  type PointerEvent as ReactPointerEvent,
  useCallback,
  useEffect,
  useRef,
  useState,
} from "react";
import type { PaneHeaders } from "../lib/appearance";
import {
  applyDrop,
  type DragSource,
  type DropTarget,
  dropPreviewBox,
  dropZoneAt,
} from "../lib/splitTree";
import type { LeafPane, PaneKind, SplitNode, WorkspaceTab } from "../lib/types";
import { CloseIcon, PANE_ICONS } from "./PentaIcons";
import { TerminalPaneHeader } from "./TerminalPaneHeader";
import { IconButton } from "./ui";

interface Props {
  node: SplitNode;
  leafCount: number;
  focusedPaneId: string;
  /** When terminal panes wear a header (Settings → Pane headers). */
  paneHeaders: PaneHeaders;
  onFocusPane: (paneId: string) => void;
  onResizeSplit: (splitId: string, ratio: number) => void;
  onClosePane: (paneId: string) => void;
  onContextMenuPane?: (pane: LeafPane, e: React.MouseEvent) => void;
  /** A press on a pane's header, which may start dragging the pane to a new place. */
  onPaneHeaderPointerDown: (paneId: string, e: ReactPointerEvent<HTMLElement>) => void;
  renderLeaf: (pane: LeafPane, focused: boolean) => ReactNode;
}

function renderBlockIcon(kind: PaneKind): ReactNode {
  const Icon = PANE_ICONS[kind];
  return <Icon size={15} className="tern-pane-icon" />;
}

export function SplitTree({
  node,
  leafCount,
  focusedPaneId,
  paneHeaders,
  onFocusPane,
  onResizeSplit,
  onClosePane,
  onContextMenuPane,
  onPaneHeaderPointerDown,
  renderLeaf,
}: Props) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const [dragging, setDragging] = useState(false);

  useEffect(() => {
    if (!dragging || node.type !== "split") {
      return;
    }
    const splitId = node.id;
    const dir = node.direction;
    const onMove = (e: MouseEvent) => {
      const rect = containerRef.current?.getBoundingClientRect();
      if (!rect) {
        return;
      }
      const ratio =
        dir === "horizontal"
          ? (e.clientX - rect.left) / rect.width
          : (e.clientY - rect.top) / rect.height;
      onResizeSplit(splitId, ratio);
    };
    const onUp = () => setDragging(false);
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
    return () => {
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    };
  }, [dragging, node, onResizeSplit]);

  if (node.type === "leaf") {
    const { pane } = node;
    const focused = pane.id === focusedPaneId;
    const isTerminal = pane.kind === "terminal";
    const terminalHeader =
      isTerminal && (paneHeaders === "always" || (paneHeaders === "splits" && leafCount > 1));

    return (
      <section
        aria-label={pane.title}
        data-pane-id={pane.id}
        tabIndex={-1}
        className={`tern-tile ${isTerminal ? "tern-tile-term" : "tern-has-pane-bar"} ${focused ? "focused" : ""}`}
        onMouseDown={() => onFocusPane(pane.id)}
        onPointerDown={(e) => {
          if (e.target instanceof Element && e.target.closest(".tern-pane-bar")) {
            onPaneHeaderPointerDown(pane.id, e);
          }
        }}
        onContextMenu={(e) => {
          onFocusPane(pane.id);
          onContextMenuPane?.(pane, e);
        }}
      >
        {/* Terminal tiles wear a header only as Pane headers says; other blocks always have one */}
        {terminalHeader && (
          <TerminalPaneHeader
            sessionId={pane.id}
            title={pane.title}
            closable={leafCount > 1}
            onClose={() => onClosePane(pane.id)}
          />
        )}
        {!isTerminal && (
          <div className="tern-pane-bar">
            <span className="tern-pane-title">
              {renderBlockIcon(pane.kind)}
              <span>{pane.title}</span>
            </span>

            <div className="wb-toolbar-group">
              {leafCount > 1 && (
                <IconButton
                  aria-label={`Close ${pane.title}`}
                  title="Close pane (⌘W)"
                  onClick={(e) => {
                    e.stopPropagation();
                    onClosePane(pane.id);
                  }}
                  icon={<CloseIcon size={13} />}
                />
              )}
            </div>
          </div>
        )}

        <div className="tern-tile-body">{renderLeaf(pane, focused)}</div>
      </section>
    );
  }

  const isHorizontal = node.direction === "horizontal";
  const pct = Math.round(node.ratio * 100);

  return (
    <div ref={containerRef} className={`tern-split ${isHorizontal ? "horizontal" : "vertical"}`}>
      <div
        className="tern-split-branch"
        style={isHorizontal ? { width: `${pct}%` } : { height: `${pct}%` }}
      >
        <SplitTree
          key={nodeKey(node.first)}
          node={node.first}
          leafCount={leafCount}
          focusedPaneId={focusedPaneId}
          paneHeaders={paneHeaders}
          onFocusPane={onFocusPane}
          onResizeSplit={onResizeSplit}
          onClosePane={onClosePane}
          onContextMenuPane={onContextMenuPane}
          onPaneHeaderPointerDown={onPaneHeaderPointerDown}
          renderLeaf={renderLeaf}
        />
      </div>

      <hr
        aria-label="Resize split pane"
        aria-valuenow={pct}
        aria-valuemin={20}
        aria-valuemax={80}
        tabIndex={0}
        className={`wb-gutter ${isHorizontal ? "col" : "row"} ${dragging ? "dragging" : ""}`}
        onMouseDown={() => setDragging(true)}
        onDoubleClick={() => onResizeSplit(node.id, 0.5)}
        onKeyDown={(e) => {
          if (isHorizontal && e.key === "ArrowLeft") {
            onResizeSplit(node.id, node.ratio - 0.04);
          } else if (isHorizontal && e.key === "ArrowRight") {
            onResizeSplit(node.id, node.ratio + 0.04);
          } else if (!isHorizontal && e.key === "ArrowUp") {
            onResizeSplit(node.id, node.ratio - 0.04);
          } else if (!isHorizontal && e.key === "ArrowDown") {
            onResizeSplit(node.id, node.ratio + 0.04);
          }
        }}
      />

      <div className="tern-split-branch flex-rest">
        <SplitTree
          key={nodeKey(node.second)}
          node={node.second}
          leafCount={leafCount}
          focusedPaneId={focusedPaneId}
          paneHeaders={paneHeaders}
          onFocusPane={onFocusPane}
          onResizeSplit={onResizeSplit}
          onClosePane={onClosePane}
          onContextMenuPane={onContextMenuPane}
          onPaneHeaderPointerDown={onPaneHeaderPointerDown}
          renderLeaf={renderLeaf}
        />
      </div>
    </div>
  );
}

/**
 * Who a branch shows: its pane, or its split. Keying children by it makes React unmount a closed
 * pane's tile instead of reusing that element (and its finished close animation) for the sibling
 * that moves into its place.
 */
function nodeKey(node: Props["node"]): string {
  return node.type === "leaf" ? node.pane.id : node.id;
}

interface Box {
  left: number;
  top: number;
  width: number;
  height: number;
}

interface PaneDragOptions {
  tabs: readonly WorkspaceTab[];
  activeTabId: string;
  /** Hovering a tab while dragging shows it, so a pane or tab can be dropped into it. */
  onShowTab: (tabId: string) => void;
  onDrop: (source: DragSource, target: DropTarget) => void;
}

/** How far the pointer travels before a press on a header becomes a drag (a click stays a click). */
const DRAG_THRESHOLD_PX = 5;
/** How long a dragged pane hovers a tab before that tab shows. */
const SPRING_TAB_MS = 450;

/**
 * Drag a pane by its header, or a tab by its tab, Tern's way: onto another pane's edge to put it
 * beside that pane, onto a pane's middle to swap the two, onto the tab bar to give a pane its own
 * tab. Returns `start` for the press and the drop preview to draw.
 */
export function usePaneDrag(options: PaneDragOptions) {
  const live = useRef(options);
  live.current = options;
  const [preview, setPreview] = useState<Box | null>(null);

  const start = useCallback((source: DragSource, e: ReactPointerEvent<HTMLElement>) => {
    if (
      e.button !== 0 ||
      !(e.target instanceof Element) ||
      e.target.closest("button, input, textarea, select, a")
    ) {
      return;
    }
    const handle = e.currentTarget;
    const { pointerId, clientX: x0, clientY: y0 } = e;
    let dragging = false;
    let target: DropTarget | null = null;
    let springTab: string | null = null;
    let springTimer = 0;
    // A press on a header never starts a text selection that the drag would sweep along.
    const noSelect = (ev: Event) => ev.preventDefault();

    const aim = (x: number, y: number) => {
      const hit = document.elementFromPoint(x, y);
      const tabEl = hit?.closest<HTMLElement>("[data-tab-id]") ?? null;
      const hoverTab = tabEl?.dataset.tabId ?? null;
      if (hoverTab !== springTab) {
        window.clearTimeout(springTimer);
        springTab = hoverTab;
        if (hoverTab && hoverTab !== live.current.activeTabId) {
          springTimer = window.setTimeout(() => live.current.onShowTab(hoverTab), SPRING_TAB_MS);
        }
      }
      const tile = hit?.closest<HTMLElement>("[data-pane-id]");
      const tabId = tile?.closest<HTMLElement>("[data-tab-canvas]")?.dataset.tabCanvas;
      const paneId = tile?.dataset.paneId;
      let next: DropTarget | null = null;
      let box: Box | null = null;
      if (tile && tabId && paneId) {
        const rect = tile.getBoundingClientRect();
        const sameTab = tabId === source.tabId && source.paneId !== undefined;
        const zone = dropZoneAt(rect, x, y, sameTab);
        next = { kind: "pane", tabId, paneId, zone };
        const part = dropPreviewBox(zone);
        box = {
          left: rect.left + (rect.width * part.left) / 100,
          top: rect.top + (rect.height * part.top) / 100,
          width: (rect.width * part.width) / 100,
          height: (rect.height * part.height) / 100,
        };
      } else if (!tabEl && hit?.closest(".tern-tabbar, .tern-side-tabs")) {
        next = { kind: "new-tab" };
        const strip = document.querySelector(".tern-tab-strip")?.getBoundingClientRect();
        box = strip
          ? { left: strip.right, top: strip.top, width: 120, height: strip.height }
          : null;
      }
      if (next && !applyDrop(live.current.tabs, source, next, "")) {
        next = null;
        box = null;
      }
      target = next;
      setPreview(box);
    };

    const onMove = (ev: PointerEvent) => {
      if (ev.pointerId !== pointerId) return;
      if (!dragging) {
        if (Math.hypot(ev.clientX - x0, ev.clientY - y0) < DRAG_THRESHOLD_PX) return;
        dragging = true;
        handle.setPointerCapture(pointerId);
        document.body.classList.add("tern-pane-dragging");
        // A press that turned into a drag selects nothing on its way.
        window.getSelection()?.removeAllRanges();
      }
      aim(ev.clientX, ev.clientY);
    };
    const finish = (commit: boolean) => {
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
      window.removeEventListener("pointercancel", onCancel);
      window.removeEventListener("keydown", onKey, true);
      document.removeEventListener("selectstart", noSelect, true);
      window.clearTimeout(springTimer);
      setPreview(null);
      if (!dragging) return;
      window.getSelection()?.removeAllRanges();
      document.body.classList.remove("tern-pane-dragging");
      if (handle.hasPointerCapture(pointerId)) handle.releasePointerCapture(pointerId);
      // The release ends a drag, not a click on the tab or header under it.
      const swallow = (ev: MouseEvent) => ev.stopPropagation();
      window.addEventListener("click", swallow, { capture: true, once: true });
      window.setTimeout(() => window.removeEventListener("click", swallow, true), 0);
      if (commit && target) live.current.onDrop(source, target);
    };
    const onUp = (ev: PointerEvent) => ev.pointerId === pointerId && finish(true);
    const onCancel = (ev: PointerEvent) => ev.pointerId === pointerId && finish(false);
    const onKey = (ev: KeyboardEvent) => {
      if (ev.key === "Escape" && dragging) {
        ev.preventDefault();
        ev.stopPropagation();
        finish(false);
      }
    };
    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", onUp);
    window.addEventListener("pointercancel", onCancel);
    window.addEventListener("keydown", onKey, true);
    document.addEventListener("selectstart", noSelect, true);
  }, []);

  return { start, preview };
}

/** Where the dragged pane will land: a soft tint over that part of the target. */
export function PaneDropPreview({ box }: { box: Box | null }) {
  if (!box) return null;
  return (
    <div
      aria-hidden="true"
      className="tern-drop-preview"
      style={{ left: box.left, top: box.top, width: box.width, height: box.height }}
    />
  );
}
