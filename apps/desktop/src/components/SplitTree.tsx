import { Trash2, X } from "lucide-react";
import { type ReactNode, useEffect, useRef, useState } from "react";
import { clearTerminal, sendLineToTerminal } from "../lib/terminalPool";
import type { LeafPane, PaneKind, SplitNode } from "../lib/types";
import { PANE_ICONS, ProxyPulseIcon, SplitDownIcon, SplitRightIcon } from "./PentaIcons";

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

function renderBlockIcon(kind: PaneKind): ReactNode {
  const Icon = PANE_ICONS[kind];
  if (!Icon) {
    return null;
  }
  return <Icon size={15} strokeWidth={1.6} className="tern-pane-icon" />;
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
    const isTerminal = pane.kind === "terminal";

    return (
      <section
        aria-label={pane.title}
        className={`tern-tile ${isTerminal ? "tern-tile-term" : "tern-has-pane-bar"} ${focused ? "focused" : ""}`}
        onMouseDown={() => onFocusPane(pane.id)}
      >
        {/* Terminal tiles stay 100% headerless like Tern; subtle corner controls appear on hover */}
        {isTerminal ? (
          <div className="tern-term-hover-bar">
            {proxyAddr && (
              <button
                type="button"
                className="wb-term-icon-btn"
                style={{
                  width: "auto",
                  paddingInline: "var(--space-xs)",
                  gap: "var(--space-2xs)",
                  fontSize: "var(--text-2xs)",
                }}
                title={`Export HTTP_PROXY=http://${proxyAddr}`}
                onClick={(e) => {
                  e.stopPropagation();
                  sendLineToTerminal(
                    pane.id,
                    `export HTTP_PROXY="http://${proxyAddr}" HTTPS_PROXY="http://${proxyAddr}"`,
                  );
                }}
              >
                <ProxyPulseIcon size={12} strokeWidth={1.6} />
                <span>Proxy</span>
              </button>
            )}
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
              <Trash2 size={12} strokeWidth={1.5} />
            </button>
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
              <SplitRightIcon size={13} strokeWidth={1.6} />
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
              <SplitDownIcon size={13} strokeWidth={1.6} />
            </button>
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
                <X size={13} strokeWidth={1.5} />
              </button>
            )}
          </div>
        ) : (
          /* Non-terminal blocks get Tern's unified 37px header with cyan block icon */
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
                  <X size={13} strokeWidth={1.4} />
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
