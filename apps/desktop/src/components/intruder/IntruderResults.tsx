import { useEffect, useMemo, useState } from "react";
import {
  filterRows,
  type GrepSettings,
  type IntruderRow,
  isFlagged,
  type ResultSortKey,
  rowsToCsv,
  sortRows,
} from "../../lib/intruder";
import { findTraffic } from "../../lib/ipc";
import { trafficMessage } from "../../lib/messageActions";
import type { TrafficEntry } from "../../lib/types";
import { useMessageActions } from "../MessageContextMenu";
import { RuneBadge } from "../RunePrimitives";
import { HttpMessageView } from "../traffic/HttpMessageView";
import { Check } from "./fields";

const SORT_COLUMNS: Array<{ key: ResultSortKey; label: string }> = [
  { key: "index", label: "#" },
  { key: "payload", label: "Payload" },
  { key: "status", label: "Status" },
  { key: "length", label: "Length" },
  { key: "time", label: "Time" },
];

function downloadText(name: string, text: string, type: string) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  URL.revokeObjectURL(url);
}

export function IntruderResults({ rows, grep }: { rows: IntruderRow[]; grep: GrepSettings }) {
  const { bind } = useMessageActions();
  const [sortKey, setSortKey] = useState<ResultSortKey>("index");
  const [descending, setDescending] = useState(false);
  const [text, setText] = useState("");
  const [onlyFlagged, setOnlyFlagged] = useState(false);
  const [selected, setSelected] = useState<number | null>(null);
  const [exchange, setExchange] = useState<TrafficEntry | null>(null);

  const visible = useMemo(
    () => sortRows(filterRows(rows, { text, onlyFlagged }), sortKey, descending),
    [rows, text, onlyFlagged, sortKey, descending],
  );
  const selectedRow = rows.find((row) => row.index === selected) ?? null;
  const trafficId = selectedRow?.traffic_id ?? null;

  useEffect(() => {
    setExchange(null);
    if (trafficId === null) return;
    let active = true;
    void findTraffic(trafficId).then((entry) => {
      if (active) setExchange(entry);
    });
    return () => {
      active = false;
    };
  }, [trafficId]);

  const sortBy = (key: ResultSortKey) => {
    setDescending(key === sortKey ? !descending : false);
    setSortKey(key);
  };

  return (
    <div className="wb-split-v" style={{ gridTemplateRows: "minmax(160px, 55%) minmax(0, 1fr)" }}>
      <div className="wb-pane">
        <div className="wb-toolbar">
          <div className="wb-toolbar-group" style={{ flex: 1 }}>
            <input
              aria-label="Filter results"
              className="wb-input"
              style={{ flex: 1, minWidth: 160 }}
              placeholder="Filter by status, payload, URL, extract…"
              value={text}
              onChange={(e) => setText(e.target.value)}
            />
            <Check label="Flagged only" checked={onlyFlagged} onChange={setOnlyFlagged} />
            <span className="wb-muted">
              {visible.length} / {rows.length}
            </span>
            <button
              type="button"
              className="wb-btn wb-btn-xs"
              disabled={rows.length === 0}
              onClick={() =>
                downloadText("intruder-results.csv", rowsToCsv(visible, grep), "text/csv")
              }
            >
              Export CSV
            </button>
          </div>
        </div>
        <div className="wb-scroll">
          <table className="wb-table">
            <thead>
              <tr>
                {SORT_COLUMNS.map((col) => (
                  <th
                    key={col.key}
                    aria-sort={
                      sortKey === col.key ? (descending ? "descending" : "ascending") : "none"
                    }
                  >
                    <button
                      type="button"
                      className="wb-btn wb-btn-ghost wb-btn-xs"
                      onClick={() => sortBy(col.key)}
                    >
                      {col.label}
                      {sortKey === col.key ? (descending ? " ▼" : " ▲") : ""}
                    </button>
                  </th>
                ))}
                <th>Signal</th>
                {grep.match_terms.map((term) => (
                  <th key={`m-${term}`} title={`Grep match: ${term}`}>
                    {term}
                  </th>
                ))}
                {grep.extract.map((rule) => (
                  <th key={`x-${rule.name}-${rule.pattern}`} title={rule.pattern}>
                    {rule.name || rule.pattern}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {visible.map((row) => {
                const evidence = row.traffic_id ? trafficMessage(row.traffic_id, "response") : null;
                return (
                  <tr
                    key={row.index}
                    className={row.index === selected ? "selected" : undefined}
                    aria-selected={row.index === selected}
                    onClick={() => setSelected(row.index)}
                    {...bind(evidence)}
                  >
                    <td className="mono">{row.index === 0 ? "base" : row.index}</td>
                    <td className="mono" style={{ fontWeight: 600 }} title={row.url}>
                      {row.index === 0 ? "(baseline)" : row.payloads.join(", ")}
                    </td>
                    <td className="mono">{row.status_code ?? "ERR"}</td>
                    <td className="mono">{row.response_bytes}</td>
                    <td className="mono">{row.duration_ms}ms</td>
                    <td>
                      {row.error ? (
                        <RuneBadge variant="danger">
                          {row.status_code ? "error" : "blocked"}
                        </RuneBadge>
                      ) : row.anomaly ? (
                        <RuneBadge variant="warn">anomaly</RuneBadge>
                      ) : null}
                      {row.reflected && <RuneBadge variant="accent">reflected</RuneBadge>}
                      {!isFlagged(row) && <RuneBadge variant="neutral">normal</RuneBadge>}
                    </td>
                    {grep.match_terms.map((term, i) => (
                      <td key={`m-${term}`} className="mono">
                        {row.matches[i] ? "✓" : ""}
                      </td>
                    ))}
                    {grep.extract.map((rule, i) => (
                      <td key={`x-${rule.name}-${rule.pattern}`} className="mono">
                        {row.extracts[i] ?? ""}
                      </td>
                    ))}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
      <div className="wb-split-h">
        {selectedRow?.error && !trafficId ? (
          <div className="wb-empty">
            <span>{selectedRow.error}</span>
          </div>
        ) : (
          <>
            <HttpMessageView
              raw={exchange?.requestRaw}
              mode="raw"
              emptyText="Select a result to see the request."
              selection={trafficId ? trafficMessage(trafficId, "request") : undefined}
            />
            <HttpMessageView
              raw={exchange?.responseRaw}
              mode="raw"
              emptyText="Select a result to see the response."
              selection={trafficId ? trafficMessage(trafficId, "response") : undefined}
            />
          </>
        )}
      </div>
    </div>
  );
}
