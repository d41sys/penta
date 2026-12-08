import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { UiLocale } from "../../lib/appearance";
import {
  columnsStorageKey,
  DEFAULT_HISTORY_COLUMNS,
  DEFAULT_SORT,
  defaultHistoryFilter,
  deletePreset,
  describeFilter,
  FILTER_TOOLS,
  type FilterPreset,
  HISTORY_COLUMNS,
  type HistoryFilter,
  loadColumns,
  loadPresets,
  MIME_CLASSES,
  normalizeColumns,
  parseExtensionList,
  type SortColumn,
  STATUS_CLASSES,
  savePreset,
  type TrafficSort,
  toggleIn,
  toNativeQuery,
} from "../../lib/historyFilter";
import { type I18nKey, tr } from "../../lib/i18n";
import { findTraffic, invokeNative } from "../../lib/ipc";
import { requestFromExchange, trafficMessage } from "../../lib/messageActions";
import type { SnippetLang, TrafficAnnotationItem, TrafficExchangeItem } from "../../lib/types";
import { MessageMenuButton, useMessageActions } from "../MessageContextMenu";
import {
  ArrowRightUpIcon,
  CopyIcon,
  DownloadMinimalisticIcon,
  MagnifierIcon,
  TrashBinMinimalisticIcon,
} from "../PentaIcons";
import { ProSelect } from "../ProSelect";
import { RuneBadge } from "../RunePrimitives";
import { SlidingSeg } from "../SlidingSeg";
import { HttpMessageView, type InspectorMode } from "./HttpMessageView";
import { exchangeToRow, TrafficGrid, useTrafficQuery } from "./TrafficGrid";
import {
  buildRepeaterSnippetFallback,
  CODE_SNIPPET_OPTIONS,
  type NoticeTone,
  runPaneLoad,
  type TrafficNotice,
  TrafficNoticeBanner,
} from "./trafficShared";

interface HistoryPaneProps {
  isTabActive: boolean;
  /** Recently loaded exchanges: browser-preview rows and a detail cache for selected rows. */
  exchanges: TrafficExchangeItem[];
  onRefreshTraffic: () => void;
  locale?: UiLocale;
  /** Saved filter presets are kept per workspace. */
  workspaceName?: string;
  /** HTTPQL expression to apply once (e.g. from the Site Map), then consumed. */
  querySeed?: string | null;
  onConsumeQuerySeed?: () => void;
}

export type AnnotationColor = "accent" | "danger" | "warn" | "ok" | "info";

export const ANNOTATION_COLORS: ReadonlyArray<{ value: AnnotationColor; labelKey: I18nKey }> = [
  { value: "accent", labelKey: "traffic.color.accent" },
  { value: "danger", labelKey: "traffic.color.danger" },
  { value: "warn", labelKey: "traffic.color.warn" },
  { value: "ok", labelKey: "traffic.color.ok" },
  { value: "info", labelKey: "traffic.color.info" },
];

export function normalizeAnnotationColor(raw: string | undefined): AnnotationColor {
  switch (raw) {
    case "danger":
    case "warn":
    case "ok":
    case "info":
    case "accent":
      return raw;
    default:
      return "accent";
  }
}

export function resolveHistoryFilterShortcut(
  event: { key: string; metaKey?: boolean; ctrlKey?: boolean; altKey?: boolean },
  hasFilterQuery: boolean,
): "focus_filter" | "clear_filter" | "none" {
  if ((event.metaKey || event.ctrlKey) && !event.altKey && event.key.toLowerCase() === "f") {
    return "focus_filter";
  }
  if (event.key === "Escape" && hasFilterQuery) {
    return "clear_filter";
  }
  return "none";
}

const STATIC_EXTENSIONS = "png jpg jpeg gif svg ico css js woff woff2 ttf map";
const WRITE_METHODS = ["POST", "PUT", "PATCH", "DELETE"];
const SEARCH_DEBOUNCE_MS = 200;
const FIELDSET_RESET = { border: 0, margin: 0, padding: 0, minWidth: 0 } as const;

function readStorage(): Storage | null {
  return typeof window !== "undefined" && window.localStorage ? window.localStorage : null;
}

export function HistoryPane({
  isTabActive,
  exchanges,
  onRefreshTraffic,
  locale = "en",
  workspaceName = "",
  querySeed = null,
  onConsumeQuerySeed,
}: HistoryPaneProps) {
  const { run } = useMessageActions();
  const [searchMode, setSearchMode] = useState<"text" | "httpql">("text");
  const [httpql, setHttpql] = useState("");
  const [httpqlIds, setHttpqlIds] = useState<number[] | null>(null);
  const [filter, setFilter] = useState<HistoryFilter>(defaultHistoryFilter);
  const [debouncedFilter, setDebouncedFilter] = useState<HistoryFilter>(filter);
  const [sort, setSort] = useState<TrafficSort>(DEFAULT_SORT);
  const [columns, setColumns] = useState<SortColumn[]>(() =>
    loadColumns(readStorage(), "history", DEFAULT_HISTORY_COLUMNS),
  );
  const [panel, setPanel] = useState<"none" | "filter" | "columns">("none");
  const [presets, setPresets] = useState<FilterPreset[]>([]);
  const [presetName, setPresetName] = useState("");
  const [snippetLang, setSnippetLang] = useState<SnippetLang>("curl");
  const [annotations, setAnnotations] = useState<Record<number, TrafficAnnotationItem>>({});
  const [annColor, setAnnColor] = useState<AnnotationColor>("accent");
  const [annTagsText, setAnnTagsText] = useState("");
  const [annNoteText, setAnnNoteText] = useState("");
  const [purgeHost, setPurgeHost] = useState("");
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [fetchedDetail, setFetchedDetail] = useState<TrafficExchangeItem | null>(null);
  const [reqMode, setReqMode] = useState<InspectorMode>("pretty");
  const [resMode, setResMode] = useState<InspectorMode>("pretty");
  const [notice, setNotice] = useState<TrafficNotice | null>(null);
  const searchSeqRef = useRef(0);
  const historyFilterInputRef = useRef<HTMLInputElement | null>(null);

  const showNotice = useCallback((text: string, tone: NoticeTone = "info") => {
    setNotice({ text, tone });
  }, []);

  useEffect(() => {
    const timer = window.setTimeout(() => setDebouncedFilter(filter), SEARCH_DEBOUNCE_MS);
    return () => window.clearTimeout(timer);
  }, [filter]);

  useEffect(() => {
    const storage = readStorage();
    setPresets(storage ? loadPresets(storage, workspaceName) : []);
  }, [workspaceName]);

  const nativeQuery = useMemo(
    () =>
      toNativeQuery(debouncedFilter, searchMode === "httpql" && httpql.trim() ? httpqlIds : null),
    [debouncedFilter, searchMode, httpql, httpqlIds],
  );
  const fallbackRows = useMemo(() => exchanges.map(exchangeToRow), [exchanges]);
  const { rows, total, error, loadMore, refresh } = useTrafficQuery(
    nativeQuery,
    sort,
    fallbackRows,
  );

  useEffect(() => {
    if (error) setNotice({ text: `Traffic query failed: ${error}`, tone: "warn" });
  }, [error]);

  const selectedRow = rows.find((r) => r.record.id === selectedId) ?? rows[0] ?? null;
  const selectedRowId = selectedRow?.record.id ?? null;
  const cachedDetail = exchanges.find((e) => e.id === selectedRowId) ?? null;
  const selected =
    cachedDetail ?? (fetchedDetail?.id === selectedRowId ? fetchedDetail : null) ?? null;
  const historyRequestSelection = selectedRowId !== null ? trafficMessage(selectedRowId) : null;
  const historyResponseSelection =
    selectedRowId !== null && (selectedRow?.record.status_code ?? 0) > 0
      ? trafficMessage(selectedRowId, "response")
      : null;
  const historyPreferredSelection = historyResponseSelection ?? historyRequestSelection;

  useEffect(() => {
    if (selectedRowId === null || cachedDetail) return;
    let active = true;
    void findTraffic(selectedRowId)
      .then((detail) => {
        if (active) setFetchedDetail(detail);
      })
      .catch((err) => {
        if (active)
          setNotice({ text: `Failed to load #${selectedRowId}: ${String(err)}`, tone: "warn" });
      });
    return () => {
      active = false;
    };
  }, [selectedRowId, cachedDetail]);

  useEffect(() => {
    if (selectedRowId === null) {
      setAnnColor("accent");
      setAnnTagsText("");
      setAnnNoteText("");
      return;
    }
    const existing = annotations[selectedRowId];
    setAnnColor(normalizeAnnotationColor(existing?.color));
    setAnnTagsText(existing ? existing.tags.join(", ") : "");
    setAnnNoteText(existing?.note ?? "");
  }, [selectedRowId, annotations]);

  useEffect(
    () =>
      runPaneLoad(async (isActive) => {
        const list = await invokeNative<TrafficAnnotationItem[]>("list_traffic_annotations_cmd");
        if (isActive() && list) {
          const map: Record<number, TrafficAnnotationItem> = {};
          for (const r of list) {
            map[r.traffic_id] = r;
          }
          setAnnotations(map);
        }
      }, setNotice),
    [],
  );

  const applyHttpql = useCallback((q: string) => {
    setHttpql(q);
    const seq = ++searchSeqRef.current;
    if (!q.trim()) {
      setHttpqlIds(null);
      return;
    }
    void invokeNative<number[]>("search_traffic_httpql_cmd", { query: q, limit: 10_000 })
      .then((ids) => {
        if (seq === searchSeqRef.current && ids) setHttpqlIds(ids);
      })
      .catch(() => {
        // Keep the previous result while the HTTPQL expression is incomplete.
      });
  }, []);

  useEffect(() => {
    if (querySeed === null) return;
    setSearchMode("httpql");
    applyHttpql(querySeed);
    onConsumeQuerySeed?.();
  }, [querySeed, applyHttpql, onConsumeQuerySeed]);

  const searchText = searchMode === "httpql" ? httpql : filter.search;
  const updateFilter = (patch: Partial<HistoryFilter>) => setFilter((f) => ({ ...f, ...patch }));
  const clearSearch = () => {
    if (searchMode === "httpql") applyHttpql("");
    else updateFilter({ search: "" });
  };

  useEffect(() => {
    if (!isTabActive) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.defaultPrevented) return;
      const target = e.target as HTMLElement | null;
      const isEditableTarget =
        target !== null &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.tagName === "SELECT" ||
          target.isContentEditable);
      const shortcut = resolveHistoryFilterShortcut(e, searchText.length > 0);
      if (shortcut === "focus_filter") {
        e.preventDefault();
        historyFilterInputRef.current?.focus();
        historyFilterInputRef.current?.select();
      } else if (
        shortcut === "clear_filter" &&
        (!isEditableTarget || target === historyFilterInputRef.current)
      ) {
        e.preventDefault();
        if (searchMode === "httpql") {
          searchSeqRef.current += 1;
          setHttpql("");
          setHttpqlIds(null);
        } else {
          setFilter((f) => ({ ...f, search: "" }));
        }
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [isTabActive, searchText, searchMode]);

  const setColumnsPersisted = (next: SortColumn[]) => {
    const normalized = normalizeColumns(next);
    setColumns(normalized);
    readStorage()?.setItem(columnsStorageKey("history"), JSON.stringify(normalized));
  };

  const handleSavePreset = () => {
    const name = presetName.trim();
    const storage = readStorage();
    if (!name || !storage) return;
    setPresets(savePreset(storage, workspaceName, presets, { name, filter }));
    showNotice(`Saved filter "${name}".`, "info");
  };

  const handleDeletePreset = () => {
    const name = presetName.trim();
    const storage = readStorage();
    if (!name || !storage) return;
    setPresets(deletePreset(storage, workspaceName, presets, name));
    setPresetName("");
  };

  const handleExportHar = async () => {
    try {
      const har = await invokeNative<string>("export_traffic_har_json", { limit: 500 });
      if (har) {
        if (typeof navigator !== "undefined" && navigator.clipboard) {
          try {
            await navigator.clipboard.writeText(har);
          } catch (clipErr) {
            showNotice(`HAR generated, but clipboard write failed: ${String(clipErr)}`, "warn");
            return;
          }
        }
        showNotice(
          `Copied HAR 1.2 (${new TextEncoder().encode(har).byteLength} bytes) to clipboard.`,
          "info",
        );
      } else {
        showNotice("HAR 1.2 export runs inside Penta.app.", "info");
      }
    } catch (err) {
      showNotice(`HAR export failed: ${String(err)}`, "danger");
    }
  };

  const handleSaveAnnotation = async (overrides?: {
    bookmarked?: boolean;
    color?: AnnotationColor;
  }) => {
    if (selectedRowId === null) {
      return;
    }
    const cur = annotations[selectedRowId];
    const next: TrafficAnnotationItem = {
      traffic_id: selectedRowId,
      color: overrides?.color ?? annColor,
      bookmarked: overrides?.bookmarked ?? cur?.bookmarked ?? false,
      tags: annTagsText
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean),
      note: annNoteText.trim(),
      updated_at_ms: Date.now(),
    };
    try {
      const saved = await invokeNative<TrafficAnnotationItem>("upsert_traffic_annotation_cmd", {
        trafficId: next.traffic_id,
        color: next.color,
        bookmarked: next.bookmarked,
        tags: next.tags,
        note: next.note,
      });
      setAnnotations((prev) => ({ ...prev, [selectedRowId]: saved ?? next }));
      void refresh();
      if (overrides?.bookmarked !== undefined) {
        showNotice(
          next.bookmarked
            ? `Bookmarked exchange #${selectedRowId} (${next.color}).`
            : `Removed bookmark on #${selectedRowId}.`,
          "info",
        );
      } else {
        showNotice(`Saved ${next.color} annotation on exchange #${selectedRowId}.`, "info");
      }
    } catch (err) {
      showNotice(`Failed to save annotation: ${String(err)}`, "danger");
    }
  };

  const handlePurge = async (host: string | null) => {
    try {
      const deleted = await invokeNative<number>("purge_traffic_cmd", { host });
      showNotice(
        host
          ? `Purged ${deleted ?? 0} traffic exchange(s) for host "${host}".`
          : `Purged ${deleted ?? total} traffic exchange(s).`,
        "info",
      );
      if (host) setPurgeHost("");
      onRefreshTraffic();
      void refresh();
    } catch (err) {
      showNotice(
        host
          ? `Failed to purge traffic for "${host}": ${String(err)}`
          : `Failed to purge traffic: ${String(err)}`,
        "danger",
      );
    }
  };

  const filterSummary = describeFilter(filter);
  const hideStatic =
    parseExtensionList(filter.hideExtensions).join(" ") ===
    parseExtensionList(STATIC_EXTENSIONS).join(" ");
  const writeOnly = filter.methods.join(",") === WRITE_METHODS.join(",");
  const nothingCaptured =
    total === 0 && rows.length === 0 && filterSummary.length === 0 && !httpql.trim();

  const chip = (active: boolean, label: string, onClick: () => void, title?: string) => (
    <button
      key={label}
      type="button"
      className={`pro-chip ${active ? "active" : ""}`}
      title={title}
      aria-pressed={active}
      onClick={onClick}
    >
      {label}
    </button>
  );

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
        <div
          className="wb-toolbar-group"
          style={{ width: "100%", justifyContent: "space-between", flexWrap: "wrap", rowGap: 6 }}
        >
          <div className="wb-toolbar-group" style={{ flex: 1, minWidth: 260 }}>
            <SlidingSeg activeKey={searchMode}>
              <button
                type="button"
                className={`wb-seg-btn ${searchMode === "text" ? "active" : ""}`}
                onClick={() => setSearchMode("text")}
              >
                Text
              </button>
              <button
                type="button"
                className={`wb-seg-btn ${searchMode === "httpql" ? "active" : ""}`}
                onClick={() => setSearchMode("httpql")}
              >
                HTTPQL
              </button>
            </SlidingSeg>
            <MagnifierIcon size={14} style={{ color: "var(--ink-muted)", flexShrink: 0 }} />
            <input
              ref={historyFilterInputRef}
              aria-label="Search traffic text or HTTPQL"
              title={tr(locale, "traffic.filterShortcutHint")}
              value={searchText}
              onChange={(e) => {
                if (searchMode === "httpql") applyHttpql(e.target.value);
                else updateFilter({ search: e.target.value });
              }}
              placeholder={
                searchMode === "httpql"
                  ? "req.method=POST AND resp.code>=400"
                  : tr(locale, "history.search")
              }
              className="wb-input mono"
              style={{ flex: 1, maxWidth: 360 }}
            />
            {searchText && (
              <button type="button" className="wb-btn wb-btn-xs" onClick={clearSearch}>
                ✕
              </button>
            )}
            <span
              className="mono"
              style={{
                fontSize: "var(--text-2xs)",
                color: "var(--ink-muted)",
                whiteSpace: "nowrap",
              }}
            >
              {tr(locale, "traffic.filterShortcutHint")}
            </span>
          </div>
          <div
            className="wb-toolbar-group"
            style={{ gap: "var(--space-xs)", flexShrink: 0, flexWrap: "wrap" }}
          >
            {STATUS_CLASSES.slice(1).map((c) =>
              chip(filter.statusClasses.includes(c), `${c}xx`, () =>
                updateFilter({ statusClasses: toggleIn(filter.statusClasses, c) }),
              ),
            )}
            {chip(writeOnly, "POST/PUT", () =>
              updateFilter({ methods: writeOnly ? [] : [...WRITE_METHODS] }),
            )}
            {chip(
              hideStatic,
              tr(locale, "traffic.hideStatic"),
              () => updateFilter({ hideExtensions: hideStatic ? "" : STATIC_EXTENSIONS }),
              "Hide static asset requests (png, svg, css, js, fonts)",
            )}
            {chip(panel === "filter", tr(locale, "history.filter"), () =>
              setPanel((p) => (p === "filter" ? "none" : "filter")),
            )}
            {chip(panel === "columns", tr(locale, "history.columns"), () =>
              setPanel((p) => (p === "columns" ? "none" : "columns")),
            )}
          </div>
        </div>

        {panel === "filter" && (
          <fieldset
            className="wb-toolbar-group"
            aria-label={tr(locale, "history.filter")}
            style={{
              ...FIELDSET_RESET,
              width: "100%",
              flexDirection: "column",
              alignItems: "stretch",
              gap: 6,
            }}
          >
            <div className="wb-toolbar-group" style={{ flexWrap: "wrap", gap: "var(--space-xs)" }}>
              {chip(filter.inScopeOnly, tr(locale, "history.inScopeOnly"), () =>
                updateFilter({ inScopeOnly: !filter.inScopeOnly }),
              )}
              {chip(filter.hideWithoutResponse, tr(locale, "history.hideNoResponse"), () =>
                updateFilter({ hideWithoutResponse: !filter.hideWithoutResponse }),
              )}
              {chip(filter.onlyWithParams, tr(locale, "history.onlyParams"), () =>
                updateFilter({ onlyWithParams: !filter.onlyWithParams }),
              )}
              {chip(filter.hasNote, tr(locale, "history.hasNote"), () =>
                updateFilter({ hasNote: !filter.hasNote }),
              )}
            </div>
            <div className="wb-toolbar-group" style={{ flexWrap: "wrap", gap: "var(--space-xs)" }}>
              <span style={{ color: "var(--ink-muted)" }}>{tr(locale, "history.status")}</span>
              {STATUS_CLASSES.map((c) =>
                chip(filter.statusClasses.includes(c), `${c}xx`, () =>
                  updateFilter({ statusClasses: toggleIn(filter.statusClasses, c) }),
                ),
              )}
              <span style={{ color: "var(--ink-muted)" }}>{tr(locale, "history.mime")}</span>
              {MIME_CLASSES.map((m) =>
                chip(filter.mimeClasses.includes(m), m, () =>
                  updateFilter({ mimeClasses: toggleIn(filter.mimeClasses, m) }),
                ),
              )}
            </div>
            <div className="wb-toolbar-group" style={{ flexWrap: "wrap", gap: "var(--space-xs)" }}>
              <span style={{ color: "var(--ink-muted)" }}>{tr(locale, "history.tool")}</span>
              {FILTER_TOOLS.map((t) =>
                chip(filter.tools.includes(t), t, () =>
                  updateFilter({ tools: toggleIn(filter.tools, t) }),
                ),
              )}
              <span style={{ color: "var(--ink-muted)" }}>{tr(locale, "history.color")}</span>
              {ANNOTATION_COLORS.map((c) =>
                chip(filter.colors.includes(c.value), tr(locale, c.labelKey), () =>
                  updateFilter({ colors: toggleIn(filter.colors, c.value) }),
                ),
              )}
            </div>
            <div className="wb-toolbar-group" style={{ flexWrap: "wrap", gap: "var(--space-xs)" }}>
              <input
                aria-label={tr(locale, "history.showExt")}
                className="wb-input mono"
                style={{ width: 170 }}
                value={filter.showExtensions}
                onChange={(e) => updateFilter({ showExtensions: e.target.value })}
                placeholder={`${tr(locale, "history.showExt")}: html, php`}
              />
              <input
                aria-label={tr(locale, "history.hideExt")}
                className="wb-input mono"
                style={{ width: 200 }}
                value={filter.hideExtensions}
                onChange={(e) => updateFilter({ hideExtensions: e.target.value })}
                placeholder={`${tr(locale, "history.hideExt")}: png, css`}
              />
              {chip(filter.searchRegex, tr(locale, "history.regex"), () =>
                updateFilter({ searchRegex: !filter.searchRegex }),
              )}
              {chip(filter.searchCaseSensitive, tr(locale, "history.caseSensitive"), () =>
                updateFilter({ searchCaseSensitive: !filter.searchCaseSensitive }),
              )}
              {chip(filter.searchNegate, tr(locale, "history.negate"), () =>
                updateFilter({ searchNegate: !filter.searchNegate }),
              )}
            </div>
            <div className="wb-toolbar-group" style={{ flexWrap: "wrap", gap: "var(--space-xs)" }}>
              <ProSelect
                ariaLabel={tr(locale, "history.presets")}
                value=""
                options={[
                  { value: "", label: `${tr(locale, "history.presets")}…` },
                  ...presets.map((p) => ({ value: p.name, label: p.name })),
                ]}
                onChange={(name) => {
                  const preset = presets.find((p) => p.name === name);
                  if (preset) {
                    setFilter(preset.filter);
                    setPresetName(preset.name);
                  }
                }}
              />
              <input
                aria-label={tr(locale, "history.presetName")}
                className="wb-input"
                style={{ width: 150 }}
                value={presetName}
                onChange={(e) => setPresetName(e.target.value)}
                placeholder={tr(locale, "history.presetName")}
              />
              <button
                type="button"
                className="wb-btn wb-btn-xs"
                disabled={!presetName.trim()}
                onClick={handleSavePreset}
              >
                {tr(locale, "history.savePreset")}
              </button>
              <button
                type="button"
                className="wb-btn wb-btn-xs"
                disabled={!presets.some((p) => p.name === presetName.trim())}
                onClick={handleDeletePreset}
              >
                {tr(locale, "history.deletePreset")}
              </button>
              <button
                type="button"
                className="wb-btn wb-btn-xs"
                disabled={filterSummary.length === 0}
                onClick={() => setFilter(defaultHistoryFilter())}
              >
                {tr(locale, "history.resetFilter")}
              </button>
            </div>
          </fieldset>
        )}

        {panel === "columns" && (
          <fieldset
            className="wb-toolbar-group"
            aria-label={tr(locale, "history.columns")}
            style={{ ...FIELDSET_RESET, width: "100%", flexWrap: "wrap", gap: "var(--space-xs)" }}
          >
            {HISTORY_COLUMNS.map((c) =>
              chip(columns.includes(c.id), c.label, () =>
                setColumnsPersisted(toggleIn(columns, c.id)),
              ),
            )}
          </fieldset>
        )}

        {filterSummary.length > 0 && (
          <div
            className="wb-toolbar-group"
            style={{ width: "100%", gap: "var(--space-xs)", fontSize: "var(--text-2xs)" }}
          >
            <span style={{ color: "var(--ink-muted)" }}>{tr(locale, "history.filter")}:</span>
            <span className="mono">{filterSummary.join(" · ")}</span>
            <button
              type="button"
              className="wb-btn wb-btn-xs"
              onClick={() => setFilter(defaultHistoryFilter())}
            >
              {tr(locale, "history.resetFilter")}
            </button>
          </div>
        )}

        <div className="wb-toolbar-group" style={{ width: "100%", flexWrap: "wrap", rowGap: 6 }}>
          <ProSelect
            ariaLabel="Code snippet language"
            value={snippetLang}
            options={CODE_SNIPPET_OPTIONS.map((o) => ({ value: o.value, label: o.label }))}
            onChange={(v) => setSnippetLang(v as SnippetLang)}
          />
          <button
            type="button"
            className="wb-btn"
            disabled={!selected}
            onClick={async () => {
              if (!selected) {
                return;
              }
              if (snippetLang === "curl") {
                run("copy_curl", trafficMessage(selected.id));
                return;
              }
              try {
                const { method, url, headers, body } = requestFromExchange(selected);
                const code = await invokeNative<string>("generate_request_snippet_cmd", {
                  method,
                  url,
                  headers,
                  bodyUtf8: body,
                  lang: snippetLang,
                  redactAuth: true,
                });
                const text =
                  code ?? buildRepeaterSnippetFallback(method, url, headers, body, snippetLang);
                if (typeof navigator !== "undefined" && navigator.clipboard) {
                  await navigator.clipboard.writeText(text);
                }
                showNotice(`Copied ${snippetLang} snippet (auth headers redacted).`, "info");
              } catch (err) {
                showNotice(`Failed to copy ${snippetLang} snippet: ${String(err)}`, "danger");
              }
            }}
          >
            <CopyIcon size={14} />
            {tr(locale, "traffic.copyCode")}
          </button>
          <button
            type="button"
            className="wb-btn"
            disabled={selectedRowId === null}
            onClick={() => {
              if (selectedRowId === null) {
                return;
              }
              void handleSaveAnnotation({ bookmarked: !annotations[selectedRowId]?.bookmarked });
            }}
          >
            {selectedRowId !== null && annotations[selectedRowId]?.bookmarked
              ? tr(locale, "traffic.bookmarked")
              : tr(locale, "traffic.bookmark")}
          </button>
          <button
            type="button"
            className="wb-btn"
            disabled={!historyRequestSelection}
            onClick={() => run("repeater", historyRequestSelection)}
          >
            <ArrowRightUpIcon size={14} />
            {tr(locale, "traffic.sendToRepeater")}
          </button>
          <button
            type="button"
            className="wb-btn"
            disabled={!historyRequestSelection}
            onClick={() => run("intruder", historyRequestSelection)}
          >
            {tr(locale, "traffic.sendToIntruder")}
          </button>
          <button
            type="button"
            className="wb-btn"
            disabled={!historyPreferredSelection}
            onClick={() => run("decoder", historyPreferredSelection)}
          >
            Decoder
          </button>
          <button
            type="button"
            className="wb-btn"
            disabled={!historyPreferredSelection}
            onClick={() => run("comparer", historyPreferredSelection)}
          >
            Comparer
          </button>
          <button
            type="button"
            className="wb-btn"
            disabled={total === 0}
            onClick={() => void handleExportHar()}
          >
            <DownloadMinimalisticIcon size={14} />
            HAR
          </button>
          <input
            aria-label={tr(locale, "traffic.purgeHostPlaceholder")}
            className="wb-input mono"
            style={{ width: 170 }}
            value={purgeHost}
            onChange={(e) => setPurgeHost(e.target.value)}
            placeholder={selectedRow?.record.host ?? tr(locale, "traffic.purgeHostPlaceholder")}
          />
          <button
            type="button"
            className="wb-btn"
            disabled={total === 0 || !purgeHost.trim()}
            onClick={() => void handlePurge(purgeHost.trim())}
          >
            <TrashBinMinimalisticIcon size={13} />
            {tr(locale, "traffic.purgeHost")}
          </button>
          <button
            type="button"
            className="wb-btn"
            disabled={total === 0}
            onClick={() => void handlePurge(null)}
          >
            <TrashBinMinimalisticIcon size={13} />
            {tr(locale, "traffic.purgeAll")}
          </button>
          <span
            className="mono"
            style={{ marginLeft: "auto", fontSize: "var(--text-2xs)", color: "var(--ink-muted)" }}
          >
            {rows.length} / {total}
          </span>
        </div>
      </div>

      <TrafficNoticeBanner notice={notice} onDismiss={() => setNotice(null)} />

      {nothingCaptured ? (
        <div className="wb-empty">
          <strong>{tr(locale, "traffic.emptyHistory")}</strong>
          <span>Open a testing browser from Intercept, or send a request from Repeater.</span>
        </div>
      ) : (
        <div className="wb-split-v">
          <div className="wb-pane wb-pane-bottom-border">
            {rows.length === 0 ? (
              <div className="wb-empty">
                <span>{tr(locale, "history.noMatches")}</span>
              </div>
            ) : (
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
                ariaLabel="HTTP traffic exchanges"
              />
            )}
          </div>

          <div className="wb-split-h">
            <div className="wb-pane wb-pane-right-border">
              {selectedRowId !== null && (
                <div
                  className="wb-toolbar-group"
                  style={{
                    padding: "4px var(--space-sm)",
                    borderBottom: "1px solid var(--border-subtle)",
                    flexWrap: "wrap",
                    gap: "var(--space-xs)",
                  }}
                >
                  <ProSelect
                    ariaLabel={tr(locale, "traffic.colorTag")}
                    value={annColor}
                    options={ANNOTATION_COLORS.map((c) => ({
                      value: c.value,
                      label: tr(locale, c.labelKey),
                    }))}
                    onChange={(nextColor) => {
                      setAnnColor(nextColor);
                      void handleSaveAnnotation({ color: nextColor });
                    }}
                  />
                  <input
                    aria-label="Exchange tags"
                    className="wb-input mono"
                    style={{ width: 150 }}
                    value={annTagsText}
                    onChange={(e) => setAnnTagsText(e.target.value)}
                    placeholder="tags: authz, idor"
                  />
                  <input
                    aria-label="Exchange annotation note"
                    className="wb-input"
                    style={{ flex: 1, minWidth: 140 }}
                    value={annNoteText}
                    onChange={(e) => setAnnNoteText(e.target.value)}
                    placeholder="Operator note on this exchange..."
                  />
                  <button
                    type="button"
                    className="wb-btn wb-btn-xs"
                    onClick={() => void handleSaveAnnotation()}
                  >
                    {tr(locale, "traffic.saveAnnotation")}
                  </button>
                </div>
              )}
              <div className="wb-pane-header wb-message-header">
                <div className="wb-toolbar-group">
                  <span>{tr(locale, "traffic.request")}</span>
                  {selectedRowId !== null && (
                    <span
                      className="mono"
                      style={{ fontSize: "var(--text-2xs)", color: "var(--ink-muted)" }}
                    >
                      #{selectedRowId}
                    </span>
                  )}
                  {historyRequestSelection && (
                    <MessageMenuButton selection={historyRequestSelection} />
                  )}
                </div>
                <SlidingSeg activeKey={reqMode}>
                  {(["pretty", "headers", "raw", "hex"] as const).map((m) => (
                    <button
                      key={m}
                      type="button"
                      className={`wb-seg-btn ${reqMode === m ? "active" : ""}`}
                      onClick={() => setReqMode(m)}
                    >
                      {tr(locale, `traffic.mode.${m}`)}
                    </button>
                  ))}
                </SlidingSeg>
              </div>
              <HttpMessageView
                selection={historyRequestSelection ?? undefined}
                raw={selected?.requestRaw}
                mode={reqMode}
                emptyText="Select an exchange to inspect its request."
                locale={locale}
              />
            </div>

            <div className="wb-pane">
              <div className="wb-pane-header wb-message-header">
                <div className="wb-toolbar-group">
                  <span>{tr(locale, "traffic.response")}</span>
                  {selectedRow && (
                    <RuneBadge
                      variant={
                        selectedRow.record.status_code >= 500
                          ? "danger"
                          : selectedRow.record.status_code >= 400
                            ? "warn"
                            : selectedRow.record.status_code >= 300
                              ? "info"
                              : "ok"
                      }
                      mono
                    >
                      HTTP {selectedRow.record.status_code}
                    </RuneBadge>
                  )}
                  {historyResponseSelection && (
                    <MessageMenuButton selection={historyResponseSelection} />
                  )}
                </div>
                <SlidingSeg activeKey={resMode}>
                  {(["pretty", "headers", "raw", "hex"] as const).map((m) => (
                    <button
                      key={m}
                      type="button"
                      className={`wb-seg-btn ${resMode === m ? "active" : ""}`}
                      onClick={() => setResMode(m)}
                    >
                      {tr(locale, `traffic.mode.${m}`)}
                    </button>
                  ))}
                </SlidingSeg>
              </div>
              <HttpMessageView
                selection={historyResponseSelection ?? undefined}
                raw={selected?.responseRaw}
                mode={resMode}
                emptyText="Select an exchange to inspect its response."
                locale={locale}
              />
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
