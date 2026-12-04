import { useVirtualizer } from "@tanstack/react-virtual";
import { useRef, useState } from "react";
import type { TrafficExchangeItem } from "../lib/types";

interface Props {
  exchanges: TrafficExchangeItem[];
}

export function TrafficPane({ exchanges }: Props) {
  const [selectedId, setSelectedId] = useState<number>(exchanges[0]?.id ?? 0);
  const parentRef = useRef<HTMLDivElement | null>(null);
  const virtualizer = useVirtualizer({
    count: exchanges.length,
    getScrollElement: () => parentRef.current,
    estimateSize: () => 34,
    overscan: 5,
  });

  const selected = exchanges.find((e) => e.id === selectedId) ?? exchanges[0];

  return (
    <div
      style={{
        display: "grid",
        gridTemplateRows: "220px 1fr",
        gap: "0.75rem",
        height: "100%",
      }}
    >
      <div
        style={{
          background: "#ffffff",
          border: "1px solid var(--penta-rule)",
          borderRadius: "6px",
          display: "flex",
          flexDirection: "column",
          overflow: "hidden",
        }}
      >
        <div
          style={{
            padding: "0.45rem 0.75rem",
            background: "var(--penta-paper-2)",
            borderBottom: "1px solid var(--penta-rule)",
            fontWeight: 600,
            fontSize: "12px",
          }}
        >
          MITM Proxy Traffic ({exchanges.length} captured)
        </div>
        <div ref={parentRef} style={{ flex: 1, overflow: "auto" }}>
          <div style={{ height: `${virtualizer.getTotalSize()}px`, position: "relative" }}>
            {virtualizer.getVirtualItems().map((row) => {
              const item = exchanges[row.index];
              if (!item) {
                return null;
              }
              const active = item.id === selected?.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setSelectedId(item.id)}
                  style={{
                    position: "absolute",
                    top: 0,
                    left: 0,
                    width: "100%",
                    height: `${row.size}px`,
                    transform: `translateY(${row.start}px)`,
                    display: "grid",
                    gridTemplateColumns: "48px 56px 56px 1fr",
                    alignItems: "center",
                    textAlign: "left",
                    padding: "0 0.75rem",
                    border: "none",
                    borderBottom: "1px solid var(--penta-rule)",
                    background: active ? "var(--penta-accent-tint)" : "#ffffff",
                    fontFamily: "var(--penta-mono)",
                    fontSize: "11px",
                    cursor: "pointer",
                  }}
                >
                  <span style={{ color: "var(--penta-soft)" }}>#{item.id}</span>
                  <span style={{ color: "var(--penta-accent)", fontWeight: 600 }}>
                    {item.method}
                  </span>
                  <span>{item.statusCode}</span>
                  <span
                    style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
                  >
                    {item.host}
                    {item.path}
                  </span>
                </button>
              );
            })}
          </div>
        </div>
      </div>

      <div
        style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "0.75rem", minHeight: 0 }}
      >
        <div
          style={{
            background: "#ffffff",
            border: "1px solid var(--penta-rule)",
            borderRadius: "6px",
            padding: "0.75rem",
            overflow: "auto",
          }}
        >
          <div className="penta-pill" style={{ marginBottom: "0.5rem" }}>
            Raw Request
          </div>
          <pre
            style={{ fontFamily: "var(--penta-mono)", fontSize: "11px", whiteSpace: "pre-wrap" }}
          >
            {selected?.requestRaw ?? "No exchange selected"}
          </pre>
        </div>
        <div
          style={{
            background: "#ffffff",
            border: "1px solid var(--penta-rule)",
            borderRadius: "6px",
            padding: "0.75rem",
            overflow: "auto",
          }}
        >
          <div className="penta-pill penta-pill-accent" style={{ marginBottom: "0.5rem" }}>
            Raw Response
          </div>
          <pre
            style={{ fontFamily: "var(--penta-mono)", fontSize: "11px", whiteSpace: "pre-wrap" }}
          >
            {selected?.responseRaw ?? "No exchange selected"}
          </pre>
        </div>
      </div>
    </div>
  );
}
