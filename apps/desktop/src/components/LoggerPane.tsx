import { useEffect, useMemo, useState } from "react";
import {
  columnsStorageKey,
  DEFAULT_LOGGER_COLUMNS,
  DEFAULT_SORT,
  defaultHistoryFilter,
  FILTER_TOOLS,
  filterExpressionError,
  HISTORY_COLUMNS,
  loadColumns,
  normalizeColumns,
  type SortColumn,
  type TrafficSort,
  toggleIn,
  toNativeQuery,
} from "../lib/historyFilter";
import { findTraffic } from "../lib/ipc";
import { trafficMessage } from "../lib/messageActions";
import type { TrafficExchangeItem, TrafficTool } from "../lib/types";
import { MessageMenuButton } from "./MessageContextMenu";
import { FilterExpressionBar } from "./traffic/FilterExpressionBar";
import { HttpMessageView, type InspectorMode } from "./traffic/HttpMessageView";
import { TrafficGrid, useTrafficQuery } from "./traffic/TrafficGrid";

const NO_ROWS: never[] = [];

function readStorage(): Storage | null {
  return typeof window !== "undefined" && window.localStorage ? window.localStorage : null;
}

/** Every request from every tool as it is recorded, newest first. */
export function LoggerPane({
  isTabActive,
  workspaceName = "",
}: {
  isTabActive: boolean;
  /** Saved filter expressions are kept per workspace. */
  workspaceName?: string;
}) {
  const [tools, setTools] = useState<TrafficTool[]>([]);
  const [expression, setExpression] = useState("");
  const [sort, setSort] = useState<TrafficSort>(DEFAULT_SORT);
  const [columns, setColumns] = useState<SortColumn[]>(() =>
    loadColumns(readStorage(), "logger", DEFAULT_LOGGER_COLUMNS),
  );
  const [showColumns, setShowColumns] = useState(false);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [detail, setDetail] = useState<TrafficExchangeItem | null>(null);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [reqMode, setReqMode] = useState<InspectorMode>("pretty");
  const [resMode, setResMode] = useState<InspectorMode>("pretty");

  const query = useMemo(
    () => toNativeQuery({ ...defaultHistoryFilter(), tools, expression }),
    [tools, expression],
  );
  const { rows, total, error, loadMore } = useTrafficQuery(query, sort, NO_ROWS);
  const expressionError = filterExpressionError(error);
  const queryError = expressionError ? null : error;
  const selectedRow = rows.find((r) => r.record.id === selectedId) ?? rows[0] ?? null;
  const selectedRowId = selectedRow?.record.id ?? null;
  // A pending row finishes in place: re-read its detail when its state changes.
  const selectedState = selectedRow?.record.state;

  useEffect(() => {
    if (selectedRowId === null || !selectedState) return;
    let active = true;
    void findTraffic(selectedRowId)
      .then((item) => {
        if (!active) return;
        setDetail(item);
        setDetailError(null);
      })
      .catch((err) => {
        if (active) setDetailError(`Failed to load #${selectedRowId}: ${String(err)}`);
      });
    return () => {
      active = false;
    };
  }, [selectedRowId, selectedState]);

  const shown = detail?.id === selectedRowId ? detail : null;
  const setColumnsPersisted = (next: SortColumn[]) => {
    const normalized = normalizeColumns(next, DEFAULT_LOGGER_COLUMNS);
    setColumns(normalized);
    readStorage()?.setItem(columnsStorageKey("logger"), JSON.stringify(normalized));
  };

  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div
        className="wb-toolbar"
        style={{
          flexWrap: "wrap",
          height: "auto",
          minHeight: "var(--toolbar-h)",
          padding: "6px var(--space-md)",
          rowGap: 6,
        }}
      >
        <div className="wb-toolbar-group" style={{ flexWrap: "wrap", gap: "var(--space-xs)" }}>
          <span style={{ color: "var(--ink-muted)" }}>Tool</span>
          <button
            type="button"
            className={`pro-chip ${tools.length === 0 ? "active" : ""}`}
            aria-pressed={tools.length === 0}
            onClick={() => setTools([])}
          >
            All
          </button>
          {FILTER_TOOLS.map((t) => (
            <button
              key={t}
              type="button"
              className={`pro-chip ${tools.includes(t) ? "active" : ""}`}
              aria-pressed={tools.includes(t)}
              style={{ textTransform: "capitalize" }}
              onClick={() => setTools((prev) => toggleIn(prev, t))}
            >
              {t}
            </button>
          ))}
          <button
            type="button"
            className={`pro-chip ${showColumns ? "active" : ""}`}
            aria-pressed={showColumns}
            onClick={() => setShowColumns((v) => !v)}
          >
            Columns
          </button>
        </div>
        <span
          className="mono"
          style={{ marginLeft: "auto", fontSize: "var(--text-2xs)", color: "var(--ink-muted)" }}
        >
          {rows.length} / {total}
        </span>
        <FilterExpressionBar
          value={expression}
          onApply={setExpression}
          error={expressionError}
          workspaceName={workspaceName}
        />
        {showColumns && (
          <fieldset
            className="wb-toolbar-group"
            aria-label="Logger columns"
            style={{
              border: 0,
              margin: 0,
              padding: 0,
              minWidth: 0,
              width: "100%",
              flexWrap: "wrap",
              gap: "var(--space-xs)",
            }}
          >
            {HISTORY_COLUMNS.map((c) => (
              <button
                key={c.id}
                type="button"
                className={`pro-chip ${columns.includes(c.id) ? "active" : ""}`}
                aria-pressed={columns.includes(c.id)}
                onClick={() => setColumnsPersisted(toggleIn(columns, c.id))}
              >
                {c.label}
              </button>
            ))}
          </fieldset>
        )}
      </div>

      {(queryError || detailError) && (
        <div className="wb-empty" role="alert" style={{ flex: "none", padding: "6px" }}>
          <span>{queryError ? `Traffic query failed: ${queryError}` : detailError}</span>
        </div>
      )}

      {rows.length === 0 && (expression || tools.length > 0) ? (
        <div className="wb-empty">
          <strong>No requests match the filter</strong>
        </div>
      ) : rows.length === 0 ? (
        <div className="wb-empty">
          <strong>No requests logged yet</strong>
          <span>
            Requests from the proxy, Repeater, Intruder, scanners and other tools appear here as
            they are recorded.
          </span>
        </div>
      ) : (
        <div className="wb-split-v">
          <div className="wb-pane wb-pane-bottom-border">
            <TrafficGrid
              rows={rows}
              total={total}
              columns={columns}
              sort={sort}
              onSortChange={setSort}
              selectedId={selectedRowId}
              onSelect={setSelectedId}
              onNearEnd={loadMore}
              isTabActive={isTabActive}
              ariaLabel="Logged requests from every tool"
            />
          </div>
          <div className="wb-split-h">
            {(["request", "response"] as const).map((side) => {
              const mode = side === "request" ? reqMode : resMode;
              const setMode = side === "request" ? setReqMode : setResMode;
              const selection = selectedRowId !== null ? trafficMessage(selectedRowId, side) : null;
              return (
                <div
                  key={side}
                  className={`wb-pane ${side === "request" ? "wb-pane-right-border" : ""}`}
                >
                  <div className="wb-pane-header wb-message-header">
                    <div className="wb-toolbar-group">
                      <span style={{ textTransform: "capitalize" }}>{side}</span>
                      {selection && <MessageMenuButton selection={selection} />}
                    </div>
                    <div className="wb-toolbar-group">
                      {(["pretty", "headers", "raw", "hex"] as const).map((m) => (
                        <button
                          key={m}
                          type="button"
                          className={`wb-seg-btn ${mode === m ? "active" : ""}`}
                          onClick={() => setMode(m)}
                        >
                          {m}
                        </button>
                      ))}
                    </div>
                  </div>
                  <HttpMessageView
                    selection={selection ?? undefined}
                    raw={side === "request" ? shown?.requestRaw : shown?.responseRaw}
                    mode={mode}
                    emptyText={`Select a request to inspect its ${side}.`}
                  />
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
