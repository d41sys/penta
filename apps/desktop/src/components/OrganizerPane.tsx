import { useCallback, useEffect, useMemo, useState } from "react";
import type { MessageSelection, MessageSide } from "../lib/messageActions";
import {
  activeCollection,
  clearCollection,
  createCollection,
  DEFAULT_COLLECTION_ID,
  deleteCollection,
  deleteItems,
  getItem,
  listCollections,
  listItems,
  moveItems,
  nextSort,
  ORGANIZER_LABEL,
  ORGANIZER_STATUSES,
  ORGANIZER_TOOLS,
  type OrganizerCollection,
  type OrganizerItem,
  type OrganizerItemDetail,
  type OrganizerSort,
  type OrganizerSortColumn,
  type OrganizerStatus,
  onOrganizerChanged,
  renameCollection,
  setActiveCollection,
  sortItems,
  splitItemUrl,
  updateItem,
} from "../lib/organizer";
import {
  parseRawRequest,
  parseRawResponse,
  type RawRequest,
  type RawResponse,
} from "../lib/rawHttp";
import { MessageMenuButton } from "./MessageContextMenu";
import { RefreshIcon, TrashBinMinimalisticIcon } from "./PentaIcons";
import { RuneBadge } from "./RunePrimitives";
import { HttpMessageView } from "./traffic/HttpMessageView";

/** Pause after typing in the search box before the item list reloads. */
const SEARCH_DEBOUNCE_MS = 250;

interface Props {
  onNotify: (text: string, tone?: "info" | "error") => void;
}

const COLUMNS: Array<{ id: OrganizerSortColumn; label: string }> = [
  { id: "time", label: "Time" },
  { id: "tool", label: "Tool" },
  { id: "method", label: "Method" },
  { id: "host", label: "Host" },
  { id: "path", label: "Path" },
  { id: "status_code", label: "Status" },
  { id: "length", label: "Length" },
  { id: "status", label: "Item status" },
  { id: "notes", label: "Notes" },
];

const STATUS_VARIANT: Record<OrganizerStatus, "accent" | "info" | "warn" | "ok" | "subtle"> = {
  new: "accent",
  in_progress: "info",
  postponed: "warn",
  done: "ok",
  ignored: "subtle",
};

function formatTime(ms: number): string {
  return new Date(ms).toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

/** Stored text that no longer parses still opens; sinks then get the raw text only. */
function parseOr<T>(parse: () => T, fallback: T): T {
  try {
    return parse();
  } catch {
    return fallback;
  }
}

function messageSelection(detail: OrganizerItemDetail, side: MessageSide): MessageSelection {
  const { item, request_raw, response_raw } = detail;
  const { headers, body } = parseOr<Pick<RawRequest, "headers" | "body">>(
    () => parseRawRequest(request_raw),
    { headers: {}, body: "" },
  );
  const response: RawResponse | undefined = response_raw
    ? parseOr<RawResponse | undefined>(() => parseRawResponse(response_raw), undefined)
    : undefined;
  return {
    ref: {
      kind: "raw",
      request: { method: item.method, url: item.url, headers, body },
      response,
      label: ORGANIZER_LABEL,
    },
    side,
    rawText: side === "request" ? request_raw : (response_raw ?? undefined),
  };
}

export function OrganizerPane({ onNotify }: Props) {
  const [collections, setCollections] = useState<OrganizerCollection[]>([]);
  const [collectionId, setCollectionId] = useState(() => activeCollection().id);
  const [items, setItems] = useState<OrganizerItem[]>([]);
  const [statuses, setStatuses] = useState<OrganizerStatus[]>([]);
  const [tool, setTool] = useState("");
  const [search, setSearch] = useState("");
  const [query, setQuery] = useState("");
  const [sort, setSort] = useState<OrganizerSort>({ column: "time", descending: true });
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [detail, setDetail] = useState<OrganizerItemDetail | null>(null);
  const [newName, setNewName] = useState("");
  const [renaming, setRenaming] = useState<string | null>(null);
  const [confirming, setConfirming] = useState<"clear" | "delete" | null>(null);
  const [version, setVersion] = useState(0);

  const fail = useCallback((error: unknown) => onNotify(String(error), "error"), [onNotify]);
  const reload = useCallback(() => setVersion((v) => v + 1), []);

  useEffect(() => onOrganizerChanged(reload), [reload]);

  useEffect(() => {
    const timer = window.setTimeout(() => setQuery(search), SEARCH_DEBOUNCE_MS);
    return () => window.clearTimeout(timer);
  }, [search]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: `version` forces a reload.
  useEffect(() => {
    let active = true;
    listCollections()
      .then((next) => {
        if (!active) return;
        setCollections(next);
        if (next.length > 0 && !next.some(({ id }) => id === collectionId)) {
          setCollectionId(DEFAULT_COLLECTION_ID);
        }
      })
      .catch(fail);
    return () => {
      active = false;
    };
  }, [collectionId, fail, version]);

  const current = collections.find(({ id }) => id === collectionId);

  useEffect(() => {
    if (current) setActiveCollection(current);
  }, [current]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: `version` forces a reload.
  useEffect(() => {
    let active = true;
    listItems({
      collection_id: collectionId,
      statuses,
      tools: tool ? [tool] : [],
      text: query,
    })
      .then((next) => {
        if (active) setItems(next);
      })
      .catch(fail);
    return () => {
      active = false;
    };
  }, [collectionId, fail, query, statuses, tool, version]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: `version` refreshes the detail too.
  useEffect(() => {
    if (selectedId === null) {
      setDetail(null);
      return;
    }
    let active = true;
    getItem(selectedId)
      .then((next) => {
        if (!active) return;
        setDetail(next);
      })
      .catch((error) => {
        if (!active) return;
        setDetail(null);
        fail(error);
      });
    return () => {
      active = false;
    };
  }, [fail, selectedId, version]);

  const sorted = useMemo(() => sortItems(items, sort), [items, sort]);

  const run = (action: () => Promise<unknown>, notice?: string) => {
    action()
      .then(() => {
        if (notice) onNotify(notice);
        reload();
      })
      .catch(fail);
  };

  const selectCollection = (id: number) => {
    setCollectionId(id);
    setSelectedId(null);
    setRenaming(null);
    setConfirming(null);
  };

  const addCollection = () => {
    const name = newName.trim();
    if (!name) return;
    createCollection(name)
      .then((created) => {
        setNewName("");
        selectCollection(created.id);
        reload();
      })
      .catch(fail);
  };

  const isDefault = collectionId === DEFAULT_COLLECTION_ID;

  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div className="wb-split-h" style={{ flex: 1, minHeight: 0, display: "flex" }}>
        <nav
          className="wb-pane wb-pane-right-border"
          style={{ flex: "0 0 220px", minWidth: 0, overflow: "auto" }}
          aria-label="Organizer collections"
        >
          <div className="wb-toolbar">
            <div className="wb-toolbar-group" style={{ flex: 1 }}>
              <input
                className="wb-input"
                style={{ flex: 1, minWidth: 0 }}
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") addCollection();
                }}
                placeholder="New collection"
                aria-label="New collection name"
              />
              <button
                type="button"
                className="wb-btn wb-btn-xs"
                disabled={!newName.trim()}
                onClick={addCollection}
              >
                Add
              </button>
            </div>
          </div>
          <ul className="wb-stack" style={{ listStyle: "none", margin: 0, padding: 4 }}>
            {collections.map((collection) => (
              <li key={collection.id}>
                <button
                  type="button"
                  className={`wb-btn wb-btn-ghost ${collection.id === collectionId ? "active" : ""}`}
                  aria-current={collection.id === collectionId}
                  style={{ width: "100%", justifyContent: "space-between", display: "flex" }}
                  onClick={() => selectCollection(collection.id)}
                >
                  <span style={{ overflow: "hidden", textOverflow: "ellipsis" }}>
                    {collection.name}
                  </span>
                  <RuneBadge variant="subtle" mono>
                    {collection.item_count}
                  </RuneBadge>
                </button>
              </li>
            ))}
          </ul>
          {current && (
            <div className="wb-stack" style={{ padding: 8, gap: 6 }}>
              {renaming === null ? (
                <button
                  type="button"
                  className="wb-btn wb-btn-xs"
                  onClick={() => setRenaming(current.name)}
                >
                  Rename
                </button>
              ) : (
                <div className="wb-row-wrap">
                  <input
                    className="wb-input"
                    style={{ flex: 1, minWidth: 0 }}
                    value={renaming}
                    onChange={(e) => setRenaming(e.target.value)}
                    aria-label="Collection name"
                  />
                  <button
                    type="button"
                    className="wb-btn wb-btn-xs wb-btn-primary"
                    disabled={!renaming.trim()}
                    onClick={() => {
                      run(() => renameCollection(current.id, renaming));
                      setRenaming(null);
                    }}
                  >
                    Save
                  </button>
                </div>
              )}
              <button
                type="button"
                className="wb-btn wb-btn-xs wb-btn-danger"
                disabled={current.item_count === 0}
                onClick={() => {
                  if (confirming !== "clear") return setConfirming("clear");
                  setConfirming(null);
                  setSelectedId(null);
                  run(() => clearCollection(current.id), `Cleared ${current.name}`);
                }}
              >
                {confirming === "clear"
                  ? `Delete all ${current.item_count} items?`
                  : "Clear collection"}
              </button>
              {!isDefault && (
                <button
                  type="button"
                  className="wb-btn wb-btn-xs wb-btn-danger"
                  onClick={() => {
                    if (confirming !== "delete") return setConfirming("delete");
                    run(
                      () => deleteCollection(current.id),
                      `Deleted ${current.name}; its items moved to Default`,
                    );
                    selectCollection(DEFAULT_COLLECTION_ID);
                  }}
                >
                  {confirming === "delete" ? "Confirm delete" : "Delete collection"}
                </button>
              )}
              {!isDefault && (
                <span className="wb-muted" style={{ fontSize: "var(--text-xs)" }}>
                  Deleting a collection moves its items to Default.
                </span>
              )}
              <span className="wb-muted" style={{ fontSize: "var(--text-xs)" }}>
                "Send to Organizer" stashes into the selected collection.
              </span>
            </div>
          )}
        </nav>

        <div className="wb-split-v" style={{ flex: 1, minWidth: 0, display: "flex" }}>
          <div className="wb-toolbar">
            <div className="wb-toolbar-group" style={{ flex: 1 }}>
              <input
                className="wb-input mono"
                style={{ flex: 1, minWidth: 160 }}
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search method, URL or notes"
                aria-label="Search Organizer items"
              />
              <select
                className="wb-input"
                value={tool}
                onChange={(e) => setTool(e.target.value)}
                aria-label="Filter by tool"
              >
                <option value="">All tools</option>
                {ORGANIZER_TOOLS.map((name) => (
                  <option key={name} value={name}>
                    {name}
                  </option>
                ))}
              </select>
            </div>
            <fieldset className="wb-toolbar-group" aria-label="Filter by item status">
              {ORGANIZER_STATUSES.map(({ id, label }) => (
                <button
                  key={id}
                  type="button"
                  className={`wb-seg-btn ${statuses.includes(id) ? "active" : ""}`}
                  aria-pressed={statuses.includes(id)}
                  onClick={() =>
                    setStatuses((prev) =>
                      prev.includes(id) ? prev.filter((s) => s !== id) : [...prev, id],
                    )
                  }
                >
                  {label}
                </button>
              ))}
              <button
                type="button"
                className="wb-term-icon-btn"
                aria-label="Reload Organizer"
                title="Reload Organizer"
                onClick={reload}
              >
                <RefreshIcon size={14} />
              </button>
            </fieldset>
          </div>

          <div className="wb-scroll" style={{ flex: "1 1 40%", minHeight: 0, overflow: "auto" }}>
            {sorted.length === 0 ? (
              <div className="wb-empty">
                {items.length === 0 && !query && statuses.length === 0 && !tool
                  ? 'No items yet. Right-click any request and choose "Send to Organizer".'
                  : "No items match the filters."}
              </div>
            ) : (
              <table className="wb-table" aria-label="Organizer items">
                <thead>
                  <tr>
                    {COLUMNS.map((column) => (
                      <th
                        key={column.id}
                        aria-sort={
                          sort.column === column.id
                            ? sort.descending
                              ? "descending"
                              : "ascending"
                            : undefined
                        }
                      >
                        <button
                          type="button"
                          className="wb-btn wb-btn-ghost wb-btn-xs"
                          onClick={() => setSort((prev) => nextSort(prev, column.id))}
                        >
                          {column.label}
                          {sort.column === column.id ? (sort.descending ? " ▼" : " ▲") : ""}
                        </button>
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {sorted.map((item) => {
                    const { host, path } = splitItemUrl(item.url);
                    return (
                      <tr
                        key={item.id}
                        tabIndex={0}
                        aria-selected={item.id === selectedId}
                        className={item.id === selectedId ? "selected" : undefined}
                        onClick={() => setSelectedId(item.id)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter") setSelectedId(item.id);
                        }}
                      >
                        <td className="mono">{formatTime(item.created_ms)}</td>
                        <td>{item.tool}</td>
                        <td className="mono">{item.method}</td>
                        <td className="mono">{host}</td>
                        <td className="mono" style={{ overflowWrap: "anywhere" }}>
                          {path}
                        </td>
                        <td className="mono">{item.status_code ?? "—"}</td>
                        <td className="mono">{item.response_len ?? "—"}</td>
                        <td>
                          <RuneBadge variant={STATUS_VARIANT[item.status]}>
                            {ORGANIZER_STATUSES.find(({ id }) => id === item.status)?.label}
                          </RuneBadge>
                        </td>
                        <td
                          style={{
                            maxWidth: 240,
                            overflow: "hidden",
                            textOverflow: "ellipsis",
                            whiteSpace: "nowrap",
                          }}
                          title={item.notes}
                        >
                          {item.notes}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </div>

          {detail ? (
            <OrganizerDetail
              key={detail.item.id}
              detail={detail}
              collections={collections}
              onSaveNotes={(notes) =>
                run(() => updateItem(detail.item.id, { notes }), "Notes saved")
              }
              onStatus={(status) => run(() => updateItem(detail.item.id, { status }))}
              onMove={(target) =>
                run(
                  () => moveItems([detail.item.id], target),
                  `Moved to ${collections.find(({ id }) => id === target)?.name ?? "collection"}`,
                )
              }
              onDelete={() => {
                setSelectedId(null);
                run(() => deleteItems([detail.item.id]), "Item deleted");
              }}
            />
          ) : (
            <div className="wb-empty" style={{ flex: "1 1 50%" }}>
              Select an item to inspect it, edit its notes and status, or send it on.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

function OrganizerDetail({
  detail,
  collections,
  onSaveNotes,
  onStatus,
  onMove,
  onDelete,
}: {
  detail: OrganizerItemDetail;
  collections: OrganizerCollection[];
  onSaveNotes: (notes: string) => void;
  onStatus: (status: OrganizerStatus) => void;
  onMove: (collectionId: number) => void;
  onDelete: () => void;
}) {
  const { item } = detail;
  const [notes, setNotes] = useState(item.notes);
  const request = useMemo(() => messageSelection(detail, "request"), [detail]);
  const response = useMemo(
    () => (detail.response_raw ? messageSelection(detail, "response") : undefined),
    [detail],
  );
  return (
    <div className="wb-pane" style={{ flex: "1 1 50%", minHeight: 0, display: "flex" }}>
      <div className="wb-toolbar">
        <div className="wb-toolbar-group" style={{ flex: 1, minWidth: 0 }}>
          <span className="mono" style={{ overflowWrap: "anywhere" }}>
            {item.method} {item.url}
          </span>
          {item.source_traffic_id !== null && (
            <RuneBadge variant="subtle" mono>
              from #{item.source_traffic_id}
            </RuneBadge>
          )}
        </div>
        <div className="wb-toolbar-group">
          <select
            className="wb-input"
            value={item.status}
            onChange={(e) => onStatus(e.target.value as OrganizerStatus)}
            aria-label="Item status"
          >
            {ORGANIZER_STATUSES.map(({ id, label }) => (
              <option key={id} value={id}>
                {label}
              </option>
            ))}
          </select>
          <select
            className="wb-input"
            value={item.collection_id}
            onChange={(e) => onMove(Number(e.target.value))}
            aria-label="Move to collection"
          >
            {collections.map((collection) => (
              <option key={collection.id} value={collection.id}>
                {collection.name}
              </option>
            ))}
          </select>
          <button
            type="button"
            className="wb-term-icon-btn"
            aria-label="Delete item"
            title="Delete item"
            onClick={onDelete}
          >
            <TrashBinMinimalisticIcon size={14} />
          </button>
        </div>
      </div>
      <div className="wb-field" style={{ padding: "0 var(--space-md)" }}>
        <textarea
          className="wb-input"
          rows={2}
          value={notes}
          onChange={(e) => setNotes(e.target.value)}
          onBlur={() => {
            if (notes !== item.notes) onSaveNotes(notes);
          }}
          placeholder="Notes (saved when you leave the field)"
          aria-label="Item notes"
        />
      </div>
      <div className="wb-split-h" style={{ flex: 1, minHeight: 0, display: "flex" }}>
        <div className="wb-pane" style={{ flex: 1, minWidth: 0 }}>
          <div className="wb-toolbar">
            <span className="wb-toolbar-group">Request</span>
            <MessageMenuButton selection={request} />
          </div>
          <HttpMessageView
            raw={detail.request_raw}
            mode="raw"
            emptyText="No request stored."
            selection={request}
          />
        </div>
        <div className="wb-pane" style={{ flex: 1, minWidth: 0 }}>
          <div className="wb-toolbar">
            <span className="wb-toolbar-group">Response</span>
            {response && <MessageMenuButton selection={response} />}
          </div>
          <HttpMessageView
            raw={detail.response_raw}
            mode="raw"
            emptyText="No response was stashed with this item."
            selection={response}
          />
        </div>
      </div>
    </div>
  );
}
