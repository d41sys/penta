import { Columns2, Radio, Rows2, Trash2, X } from "lucide-react";
import { type ReactNode, useEffect, useRef, useState } from "react";
import { clearTerminal, sendLineToTerminal } from "../lib/terminalPool";
import type { LeafPane, SplitNode } from "../lib/types";

interface Props {
  node: SplitNode;
  leafCount: number;
  focusedPaneId: string;
  proxyAddr: string | null;
  onFocusPane: (paneId: string) => void;
  onResizeSplit: (splitId: string, ratio: number) => void;
  onSplitPane: (paneId: string, direction: "horizontal" | "vertical") => void;
  onClosePane: (paneId: string) => void;
  renderLeaf: (pane: LeafPane, focused: boolean) => ReactNode;
}

export function SplitTree({
  node,
  leafCount,
  focusedPaneId,
  proxyAddr,
  onFocusPane,
  onResizeSplit,
  onSplitPane,
  onClosePane,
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
    const showHeader = leafCount > 1;
    const isTerminal = pane.kind === "terminal";

    return (
      <section
        aria-label={pane.title}
        className={`tern-tile ${isTerminal ? "tern-tile-term" : ""} ${focused && leafCount > 1 ? "focused" : ""}`}
        onMouseDown={() => onFocusPane(pane.id)}
      >
        {showHeader && (
          <div className="tern-pane-bar">
            <span className="tern-pane-title">
              {isTerminal && <span className="wb-dot ok" />}
              <span>{pane.title}</span>
            </span>

            <div className="wb-toolbar-group">
              {isTerminal && proxyAddr && (
                <button
                  type="button"
                  className="wb-term-icon-btn"
                  style={{ width: "auto", paddingInline: 6, gap: 4, fontSize: 10 }}
                  title={`Export HTTP_PROXY=http://${proxyAddr}`}
                  onClick={(e) => {
                    e.stopPropagation();
                    sendLineToTerminal(
                      pane.id,
                      `export HTTP_PROXY="http://${proxyAddr}" HTTPS_PROXY="http://${proxyAddr}"`,
                    );
                  }}
                >
                  <Radio size={10} />
                  <span>proxy</span>
                </button>
              )}
              {isTerminal && (
                <button
                  type="button"
                  className="wb-term-icon-btn"
                  aria-label={`Clear ${pane.title}`}
                  title="Clear terminal"
                  onClick={(e) => {
                    e.stopPropagation();
                    clearTerminal(pane.id);
                  }}
                >
                  <Trash2 size={11} />
                </button>
              )}
              <button
                type="button"
                className="wb-term-icon-btn"
                aria-label={`Split ${pane.title} right`}
                title="Split right (⌘D)"
                onClick={(e) => {
                  e.stopPropagation();
                  onSplitPane(pane.id, "horizontal");
                }}
              >
                <Columns2 size={11} />
              </button>
              <button
                type="button"
                className="wb-term-icon-btn"
                aria-label={`Split ${pane.title} down`}
                title="Split down (⌘⇧D)"
                onClick={(e) => {
                  e.stopPropagation();
                  onSplitPane(pane.id, "vertical");
                }}
              >
                <Rows2 size={11} />
              </button>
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
                <X size={12} />
              </button>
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
          node={node.first}
          leafCount={leafCount}
          focusedPaneId={focusedPaneId}
          proxyAddr={proxyAddr}
          onFocusPane={onFocusPane}
          onResizeSplit={onResizeSplit}
          onSplitPane={onSplitPane}
          onClosePane={onClosePane}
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
          node={node.second}
          leafCount={leafCount}
          focusedPaneId={focusedPaneId}
          proxyAddr={proxyAddr}
          onFocusPane={onFocusPane}
          onResizeSplit={onResizeSplit}
          onSplitPane={onSplitPane}
          onClosePane={onClosePane}
          renderLeaf={renderLeaf}
        />
      </div>
    </div>
  );
}
