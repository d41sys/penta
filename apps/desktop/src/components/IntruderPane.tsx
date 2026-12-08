import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { UiLocale } from "../lib/appearance";
import { type I18nKey, tr } from "../lib/i18n";
import {
  addMarker,
  autoMarkers,
  buildAttack,
  clampInt,
  clearMarkers,
  defaultDraft,
  draftFromRequest,
  type EditablePayloadSet,
  type IntruderAttackEvent,
  type IntruderAttackMode,
  type IntruderAttackStatus,
  type IntruderDraft,
  type IntruderPreview,
  type IntruderRow,
  MAX_ATTACK_CONCURRENCY,
  MAX_ATTACK_REQUESTS,
  markerCount,
  mergeRows,
  newPayloadSet,
  parseDraft,
} from "../lib/intruder";
import { invokeNative, isTauriRuntime, listenNative } from "../lib/ipc";
import type { RawRequest } from "../lib/rawHttp";
import { Check, LinesField, NumField, TextField } from "./intruder/fields";
import { IntruderResults } from "./intruder/IntruderResults";
import { PayloadSetEditor } from "./intruder/PayloadSetEditor";
import { PlayIcon } from "./PentaIcons";
import { RuneBadge, RuneCallout } from "./RunePrimitives";
import { SlidingSeg } from "./SlidingSeg";

export type { IntruderAttackMode } from "../lib/intruder";

export const INTRUDER_MODES: ReadonlyArray<{
  value: IntruderAttackMode;
  labelKey: I18nKey;
  descKey: I18nKey;
}> = [
  { value: "sniper", labelKey: "intruder.mode.sniper", descKey: "intruder.mode.sniper.desc" },
  {
    value: "battering_ram",
    labelKey: "intruder.mode.battering_ram",
    descKey: "intruder.mode.battering_ram.desc",
  },
  {
    value: "pitchfork",
    labelKey: "intruder.mode.pitchfork",
    descKey: "intruder.mode.pitchfork.desc",
  },
  {
    value: "cluster_bomb",
    labelKey: "intruder.mode.cluster_bomb",
    descKey: "intruder.mode.cluster_bomb.desc",
  },
];

type IntruderTab = "positions" | "payloads" | "settings" | "results";

const TABS: Array<{ key: IntruderTab; label: string }> = [
  { key: "positions", label: "Positions" },
  { key: "payloads", label: "Payloads" },
  { key: "settings", label: "Settings" },
  { key: "results", label: "Results" },
];

interface Props {
  defaultTargetUrl: string;
  seed?: RawRequest | null;
  onConsumeSeed?: () => void;
  onRefreshTraffic?: () => void;
  locale?: UiLocale;
  initialMode?: IntruderAttackMode;
}

/** Number of payload sets a mode uses for `positions` marked positions. */
export function setCountFor(mode: IntruderAttackMode, positions: number): number {
  return mode === "sniper" || mode === "battering_ram" ? 1 : Math.max(1, positions);
}

export function IntruderPane({
  defaultTargetUrl,
  seed,
  onConsumeSeed,
  onRefreshTraffic,
  locale = "en",
  initialMode = "sniper",
}: Props) {
  const [draft, setDraft] = useState<IntruderDraft>(() => ({
    ...defaultDraft(defaultTargetUrl),
    mode: initialMode,
  }));
  const [tab, setTab] = useState<IntruderTab>("positions");
  const [activeSet, setActiveSet] = useState(0);
  const [presets, setPresets] = useState<Record<string, string[]>>({});
  const [preview, setPreview] = useState<IntruderPreview | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [attackId, setAttackId] = useState<number | null>(null);
  const [status, setStatus] = useState<IntruderAttackStatus | null>(null);
  const [rows, setRows] = useState<IntruderRow[]>([]);
  const [resultGrep, setResultGrep] = useState(draft.grep);
  const editorRef = useRef<HTMLTextAreaElement>(null);
  // Events can arrive before start_intruder_attack resolves; the ref is set first.
  const attackIdRef = useRef<number | null>(null);
  const refreshRef = useRef(onRefreshTraffic);
  refreshRef.current = onRefreshTraffic;

  const update = useCallback((patch: Partial<IntruderDraft>) => {
    setDraft((current) => ({ ...current, ...patch }));
  }, []);

  useEffect(() => {
    let active = true;
    void invokeNative<Record<string, string[]>>("list_intruder_presets_cmd")
      .then((loaded) => {
        if (active && loaded) setPresets(loaded);
      })
      .catch((err: unknown) => {
        if (active) setNotice(`Failed to load payload presets: ${String(err)}`);
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (!seed) return;
    setDraft((current) => draftFromRequest(current, seed));
    setTab("positions");
    onConsumeSeed?.();
  }, [seed, onConsumeSeed]);

  const positions = markerCount(draft.raw);
  const setCount = setCountFor(draft.mode, positions);

  // Keep one payload set per position the mode needs.
  useEffect(() => {
    if (draft.sets.length >= setCount) return;
    setDraft((current) => ({
      ...current,
      sets: [
        ...current.sets,
        ...Array.from({ length: setCount - current.sets.length }, () => newPayloadSet()),
      ],
    }));
  }, [draft.sets.length, setCount]);

  const built = useMemo(() => {
    try {
      return { attack: buildAttack(draft), error: null };
    } catch (err) {
      return { attack: null, error: err instanceof Error ? err.message : String(err) };
    }
  }, [draft]);

  useEffect(() => {
    if (!built.attack) {
      setPreview(null);
      return;
    }
    const attack = built.attack;
    let active = true;
    const timer = window.setTimeout(() => {
      void invokeNative<IntruderPreview>("preview_intruder_attack_cmd", { attack })
        .then((result) => {
          if (active) setPreview(result);
        })
        .catch((err: unknown) => {
          if (active)
            setPreview({
              positions: [],
              payload_counts: [],
              planned_requests: 0,
              error: String(err),
            });
        });
    }, 250);
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [built.attack]);

  useEffect(() => {
    let unlisten: (() => void) | undefined;
    let disposed = false;
    void listenNative<IntruderAttackEvent>("penta://intruder", (event) => {
      if (event.attack_id !== attackIdRef.current) return;
      if (event.kind === "row") {
        setRows((current) => mergeRows(current, [event.row]));
      } else {
        setStatus(event.stopped ? "stopped" : "finished");
        refreshRef.current?.();
      }
    }).then((stop) => {
      if (disposed) stop();
      else unlisten = stop;
    });
    return () => {
      disposed = true;
      unlisten?.();
    };
  }, []);

  const running = status === "running" || status === "paused";

  const start = async () => {
    if (!built.attack) {
      setNotice(built.error);
      return;
    }
    if (!isTauriRuntime()) {
      setNotice("Attacks run in the Penta desktop app; this preview cannot send requests.");
      return;
    }
    setNotice(null);
    setRows([]);
    setResultGrep(built.attack.grep);
    try {
      const id = await invokeNative<number>("start_intruder_attack", { attack: built.attack });
      if (id !== null) {
        attackIdRef.current = id;
        setAttackId(id);
        setStatus("running");
        setTab("results");
        // Rows (or the end) may have been emitted before the id was known.
        const snapshot = await invokeNative<{ status: IntruderAttackStatus; rows: IntruderRow[] }>(
          "get_intruder_attack",
          { attackId: id },
        );
        if (snapshot && attackIdRef.current === id) {
          setRows((current) => mergeRows(current, snapshot.rows));
          if (snapshot.status !== "running") setStatus(snapshot.status);
        }
      }
    } catch (err) {
      setNotice(`Attack failed to start: ${String(err)}`);
    }
  };

  const control = async (action: "pause" | "resume" | "stop") => {
    if (attackId === null) return;
    try {
      const next = await invokeNative<IntruderAttackStatus>("control_intruder_attack", {
        attackId,
        action,
      });
      if (next) setStatus(next);
    } catch (err) {
      setNotice(String(err));
    }
  };

  const markSelection = () => {
    const editor = editorRef.current;
    if (!editor) return;
    update({ raw: addMarker(draft.raw, editor.selectionStart, editor.selectionEnd) });
  };

  const saveConfig = () => {
    const url = URL.createObjectURL(
      new Blob([JSON.stringify(draft, null, 2)], { type: "application/json" }),
    );
    const link = document.createElement("a");
    link.href = url;
    link.download = "intruder-config.json";
    link.click();
    URL.revokeObjectURL(url);
  };

  const loadConfig = async (file: File) => {
    try {
      setDraft(parseDraft(await file.text()));
      setActiveSet(0);
    } catch (err) {
      setNotice(err instanceof Error ? err.message : String(err));
    }
  };

  const modeMeta = INTRUDER_MODES.find((m) => m.value === draft.mode) ?? INTRUDER_MODES[0];
  const planned = preview?.planned_requests ?? 0;
  const sent = rows.filter((row) => row.index > 0).length;
  const currentSet: EditablePayloadSet | undefined = draft.sets[Math.min(activeSet, setCount - 1)];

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
        <div className="wb-toolbar-group" style={{ flex: 1, flexWrap: "wrap", rowGap: 6 }}>
          <input
            aria-label="Intruder target"
            className="wb-input mono"
            style={{ width: 240 }}
            value={draft.target}
            onChange={(e) => update({ target: e.target.value })}
            placeholder="https://target.example"
          />
          <SlidingSeg activeKey={draft.mode}>
            {INTRUDER_MODES.map((m) => (
              <button
                key={m.value}
                type="button"
                data-mode={m.value}
                aria-pressed={draft.mode === m.value}
                className={`wb-seg-btn ${draft.mode === m.value ? "active" : ""}`}
                title={tr(locale, m.descKey)}
                onClick={() => update({ mode: m.value })}
              >
                {tr(locale, m.labelKey)}
              </button>
            ))}
          </SlidingSeg>
          {running ? (
            <>
              {status === "paused" ? (
                <button type="button" className="wb-btn" onClick={() => void control("resume")}>
                  Resume
                </button>
              ) : (
                <button type="button" className="wb-btn" onClick={() => void control("pause")}>
                  Pause
                </button>
              )}
              <button
                type="button"
                className="wb-btn wb-btn-danger"
                onClick={() => void control("stop")}
              >
                Stop
              </button>
            </>
          ) : (
            <button
              type="button"
              className="wb-btn wb-btn-primary"
              disabled={!built.attack}
              title={built.error ?? undefined}
              onClick={() => void start()}
            >
              <PlayIcon size={13} />
              {tr(locale, "intruder.run")}
            </button>
          )}
          <button type="button" className="wb-btn wb-btn-xs" onClick={saveConfig}>
            Save config
          </button>
          <label className="wb-btn wb-btn-xs">
            Load config…
            <input
              type="file"
              accept=".json,application/json"
              hidden
              onChange={(event) => {
                const file = event.currentTarget.files?.[0];
                event.currentTarget.value = "";
                if (file) void loadConfig(file);
              }}
            />
          </label>
        </div>
      </div>

      <div
        className="wb-toolbar-group"
        style={{
          padding: "4px var(--space-md)",
          borderBottom: "1px solid var(--border-subtle)",
          fontSize: "var(--text-xs)",
          color: "var(--ink-secondary)",
          flexWrap: "wrap",
        }}
      >
        <SlidingSeg activeKey={tab}>
          {TABS.map((t) => (
            <button
              key={t.key}
              type="button"
              aria-pressed={tab === t.key}
              className={`wb-seg-btn ${tab === t.key ? "active" : ""}`}
              onClick={() => setTab(t.key)}
            >
              {t.label}
              {t.key === "results" && rows.length > 0 ? ` (${rows.length})` : ""}
            </button>
          ))}
        </SlidingSeg>
        <RuneBadge variant="accent" mono>
          {positions} position{positions === 1 ? "" : "s"}
        </RuneBadge>
        <RuneBadge variant="neutral" mono>
          {preview ? `${planned} request${planned === 1 ? "" : "s"}` : "—"}
        </RuneBadge>
        {status && (
          <RuneBadge
            variant={status === "running" ? "accent" : status === "paused" ? "warn" : "neutral"}
          >
            {status} · {sent}/{planned}
          </RuneBadge>
        )}
        {modeMeta && <span>{tr(locale, modeMeta.descKey)}</span>}
      </div>

      {(notice || built.error || preview?.error) && (
        <div style={{ padding: "var(--space-xs) var(--space-md) 0" }}>
          <RuneCallout
            tone="warn"
            description={notice ?? built.error ?? preview?.error ?? ""}
            onDismiss={notice ? () => setNotice(null) : undefined}
          />
        </div>
      )}

      {tab === "positions" && (
        <div
          className="wb-stack"
          style={{ flex: 1, minHeight: 0, padding: "var(--space-sm) var(--space-md)" }}
        >
          <div className="wb-row-wrap">
            <button type="button" className="wb-btn wb-btn-xs" onClick={markSelection}>
              Add §
            </button>
            <button
              type="button"
              className="wb-btn wb-btn-xs"
              onClick={() => update({ raw: clearMarkers(draft.raw) })}
            >
              Clear §
            </button>
            <button
              type="button"
              className="wb-btn wb-btn-xs"
              onClick={() => update({ raw: autoMarkers(draft.raw) })}
            >
              Auto §
            </button>
            <span className="wb-muted">
              Select text and press Add § to mark a position. Content-Length and Host are set per
              request.
            </span>
          </div>
          <textarea
            ref={editorRef}
            aria-label="Intruder request template"
            className="wb-textarea mono"
            style={{ flex: 1, minHeight: 200, resize: "none" }}
            spellCheck={false}
            value={draft.raw}
            onChange={(e) => update({ raw: e.target.value })}
          />
          {preview && preview.positions.length > 0 && (
            <div className="wb-row-wrap">
              {preview.positions.map((value, i) => (
                // biome-ignore lint/suspicious/noArrayIndexKey: positions are ordinal
                <RuneBadge key={i} variant="neutral" mono>
                  §{i + 1} {value || "(empty)"}
                </RuneBadge>
              ))}
            </div>
          )}
        </div>
      )}

      {tab === "payloads" && currentSet && (
        <div className="wb-scroll" style={{ padding: "var(--space-sm) var(--space-md)" }}>
          <div className="wb-row-wrap" style={{ marginBottom: "var(--space-xs)" }}>
            {Array.from({ length: setCount }, (_, i) => (
              <button
                // biome-ignore lint/suspicious/noArrayIndexKey: payload sets are ordinal
                key={i}
                type="button"
                aria-pressed={Math.min(activeSet, setCount - 1) === i}
                className={`wb-btn wb-btn-xs ${Math.min(activeSet, setCount - 1) === i ? "wb-btn-primary" : ""}`}
                onClick={() => setActiveSet(i)}
              >
                Set {i + 1}
                {preview?.payload_counts[i] !== undefined ? ` · ${preview.payload_counts[i]}` : ""}
              </button>
            ))}
            <span className="wb-muted">
              {setCount === 1
                ? "One payload set feeds every position."
                : "Each position takes payloads from its own set."}
            </span>
          </div>
          <PayloadSetEditor
            set={currentSet}
            presets={presets}
            onChange={(next) =>
              update({
                sets: draft.sets.map((s, i) =>
                  i === Math.min(activeSet, setCount - 1) ? next : s,
                ),
              })
            }
          />
        </div>
      )}

      {tab === "settings" && (
        <div className="wb-scroll wb-stack" style={{ padding: "var(--space-sm) var(--space-md)" }}>
          <div className="wb-card-title">Requests</div>
          <div className="wb-row-wrap">
            <NumField
              label={`Max requests (≤ ${MAX_ATTACK_REQUESTS})`}
              value={draft.maxRequests}
              min={1}
              max={MAX_ATTACK_REQUESTS}
              width={100}
              onChange={(n) => update({ maxRequests: clampInt(n, 1, MAX_ATTACK_REQUESTS, 500) })}
            />
            <Check
              label="Send the unmodified base request first"
              checked={draft.sendBaseline}
              onChange={(sendBaseline) => update({ sendBaseline })}
            />
          </div>
          <div className="wb-card-title">Resource pool</div>
          <div className="wb-row-wrap">
            <NumField
              label={`Concurrent requests (≤ ${MAX_ATTACK_CONCURRENCY})`}
              value={draft.pool.concurrency}
              min={1}
              max={MAX_ATTACK_CONCURRENCY}
              onChange={(n) =>
                update({
                  pool: { ...draft.pool, concurrency: clampInt(n, 1, MAX_ATTACK_CONCURRENCY, 1) },
                })
              }
            />
            <NumField
              label="Delay (ms)"
              value={draft.pool.delay_ms}
              min={0}
              onChange={(n) =>
                update({ pool: { ...draft.pool, delay_ms: clampInt(n, 0, 600_000, 0) } })
              }
            />
            <NumField
              label="Random extra delay (ms)"
              value={draft.pool.jitter_ms}
              min={0}
              onChange={(n) =>
                update({ pool: { ...draft.pool, jitter_ms: clampInt(n, 0, 600_000, 0) } })
              }
            />
            <NumField
              label="Retries on network error"
              value={draft.pool.retries}
              min={0}
              max={5}
              onChange={(n) => update({ pool: { ...draft.pool, retries: clampInt(n, 0, 5, 0) } })}
            />
            <TextField
              label="Slow down on status"
              value={draft.pool.throttle_statuses.join(", ")}
              width={120}
              onChange={(text) =>
                update({
                  pool: {
                    ...draft.pool,
                    throttle_statuses: text
                      .split(/[\s,]+/)
                      .map(Number)
                      .filter((n) => Number.isInteger(n) && n >= 100 && n <= 599),
                  },
                })
              }
            />
          </div>
          <span className="wb-muted">
            The workspace noise profile and scope still apply to every request.
          </span>

          <div className="wb-card-title">Grep – match</div>
          <div className="wb-row-wrap" style={{ alignItems: "flex-start" }}>
            <LinesField
              label="Flag responses containing (one per line)"
              lines={draft.grep.match_terms}
              rows={4}
              onChange={(match_terms) => update({ grep: { ...draft.grep, match_terms } })}
            />
            <div className="wb-stack">
              <Check
                label="Regex"
                checked={draft.grep.match_regex}
                onChange={(match_regex) => update({ grep: { ...draft.grep, match_regex } })}
              />
              <Check
                label="Case sensitive"
                checked={draft.grep.case_sensitive}
                onChange={(case_sensitive) => update({ grep: { ...draft.grep, case_sensitive } })}
              />
              <Check
                label="Search headers"
                checked={draft.grep.include_headers}
                onChange={(include_headers) => update({ grep: { ...draft.grep, include_headers } })}
              />
              <Check
                label="Pause on first match"
                checked={draft.grep.pause_on_match}
                onChange={(pause_on_match) => update({ grep: { ...draft.grep, pause_on_match } })}
              />
            </div>
          </div>

          <div className="wb-card-title">Grep – extract</div>
          {draft.grep.extract.map((rule, index) => (
            // biome-ignore lint/suspicious/noArrayIndexKey: extract rules are ordinal
            <div key={index} className="wb-row-wrap">
              <TextField
                label="Column"
                value={rule.name}
                width={120}
                onChange={(name) =>
                  update({
                    grep: {
                      ...draft.grep,
                      extract: draft.grep.extract.map((r, i) => (i === index ? { ...r, name } : r)),
                    },
                  })
                }
              />
              <TextField
                label="Regex (first group is shown)"
                value={rule.pattern}
                onChange={(pattern) =>
                  update({
                    grep: {
                      ...draft.grep,
                      extract: draft.grep.extract.map((r, i) =>
                        i === index ? { ...r, pattern } : r,
                      ),
                    },
                  })
                }
              />
              <button
                type="button"
                className="wb-btn wb-btn-xs wb-btn-danger"
                aria-label="Remove extract rule"
                onClick={() =>
                  update({
                    grep: {
                      ...draft.grep,
                      extract: draft.grep.extract.filter((_, i) => i !== index),
                    },
                  })
                }
              >
                ×
              </button>
            </div>
          ))}
          <div className="wb-row-wrap">
            <button
              type="button"
              className="wb-btn wb-btn-xs"
              onClick={() =>
                update({
                  grep: {
                    ...draft.grep,
                    extract: [...draft.grep.extract, { name: "", pattern: "" }],
                  },
                })
              }
            >
              Add extract column
            </button>
          </div>

          <div className="wb-card-title">Grep – payloads</div>
          <Check
            label="Flag responses that reflect the payload"
            checked={draft.grep.flag_reflected}
            onChange={(flag_reflected) => update({ grep: { ...draft.grep, flag_reflected } })}
          />
        </div>
      )}

      {tab === "results" &&
        (rows.length === 0 && !running ? (
          <div className="wb-empty">
            <strong>{tr(locale, "intruder.emptyTitle")}</strong>
            <span>{tr(locale, "intruder.emptyDesc")}</span>
          </div>
        ) : (
          <IntruderResults rows={rows} grep={resultGrep} />
        ))}
    </div>
  );
}
