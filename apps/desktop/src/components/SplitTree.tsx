import { type ReactNode, useEffect, useRef, useState } from "react";
import type { PaneHeaders } from "../lib/appearance";
import type { LeafPane, PaneKind, SplitNode } from "../lib/types";
import { CloseIcon, PANE_ICONS } from "./PentaIcons";
import { TerminalPaneHeader } from "./TerminalPaneHeader";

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
  renderLeaf: (pane: LeafPane, focused: boolean) => ReactNode;
}

function renderBlockIcon(kind: PaneKind): ReactNode {
  const Icon = PANE_ICONS[kind];
  if (!Icon) {
    return null;
  }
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
                <button
                  type="button"
                  className="wb-term-icon-btn"
                  aria-label={`Close ${pane.title}`}
                  title="Close pane (⌘W)"
                  onClick={(e) => {
                    e.stopPropagation();
                    onClosePane(pane.id);
                  }}
                >
                  <CloseIcon size={13} />
                </button>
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
