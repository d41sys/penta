import { useEffect, useMemo, useState } from "react";
import {
  AUTHZ_EVENT,
  type AuthzEvent,
  type AuthzForm,
  type AuthzResult,
  type AuthzRunSummary,
  type AuthzSort,
  type AuthzVerdict,
  clearAuthzResults,
  DEFAULT_SESSION_HEADERS,
  defaultAuthzSettings,
  filterResults,
  formFromSettings,
  getAuthzSettings,
  identityColumns,
  listAuthzResults,
  listAuthzRuns,
  MAX_RESULTS,
  parseLines,
  saveAuthzSettings,
  settingsFromForm,
  startAuthzRun,
  stopAuthzRun,
  upsertRun,
  VAULT_ROLES,
  verdictCounts,
} from "../lib/authz";
import { findTraffic, invokeNative, listenNative } from "../lib/ipc";
import { trafficMessage } from "../lib/messageActions";
import type { TrafficEntry, VaultRoleItem } from "../lib/types";
import { Check, NumField } from "./intruder/fields";
import { useMessageActions } from "./MessageContextMenu";
import { RuneBadge } from "./RunePrimitives";
import { HttpMessageView } from "./traffic/HttpMessageView";

const VERDICT_LABEL: Record<AuthzVerdict, string> = {
  bypassed: "Bypassed",
  enforced: "Enforced",
  uncertain: "Uncertain",
};
const VERDICT_VARIANT: Record<AuthzVerdict, "danger" | "ok" | "warn"> = {
  bypassed: "danger",
  enforced: "ok",
  uncertain: "warn",
};
const RUN_VARIANT: Record<AuthzRunSummary["state"], "accent" | "ok" | "neutral"> = {
  running: "accent",
  finished: "ok",
  stopped: "neutral",
};
const VERDICTS: AuthzVerdict[] = ["bypassed", "uncertain", "enforced"];

export function AuthzPane() {
  const [saved, setSaved] = useState(defaultAuthzSettings);
  const [form, setForm] = useState<AuthzForm>(() => formFromSettings(defaultAuthzSettings()));
  const [storedRoles, setStoredRoles] = useState<string[]>([]);
  const [showSettings, setShowSettings] = useState(true);
  const [runs, setRuns] = useState<AuthzRunSummary[]>([]);
  const [results, setResults] = useState<AuthzResult[]>([]);
  const [limit, setLimit] = useState(50);
  const [hostsText, setHostsText] = useState("");
  const [verdict, setVerdict] = useState<AuthzVerdict | "all">("all");
  const [filterText, setFilterText] = useState("");
  const [sort, setSort] = useState<AuthzSort>("newest");
  const [selected, setSelected] = useState<{ result: AuthzResult; identity: string } | null>(null);
  const [message, setMessage] = useState<{ text: string; tone: "danger" | "ok" } | null>(null);

  useEffect(() => {
    let active = true;
    void Promise.all([
      getAuthzSettings(),
      listAuthzRuns(),
      listAuthzResults(),
      invokeNative<VaultRoleItem[]>("list_vault_roles"),
    ]).then(([settings, runList, resultList, roles]) => {
      if (!active) return;
      if (settings) {
        setSaved(settings);
        setForm(formFromSettings(settings));
        // Nothing configured yet: open on the settings; otherwise lead with the results.
        setShowSettings(
          settings.config.identities.length === 0 &&
            settings.vaultRoles.length === 0 &&
            !settings.config.testUnauthenticated,
        );
      }
      if (runList) setRuns(runList);
      if (resultList) setResults(resultList);
      if (roles) setStoredRoles(roles.map(({ role }) => role));
    });
    let unlisten: (() => void) | null = null;
    void listenNative<AuthzEvent>(AUTHZ_EVENT, (event) => {
      if (event.kind === "run") setRuns((prev) => upsertRun(prev, event.run));
      else if (event.kind === "result")
        setResults((prev) => [event.result, ...prev].slice(0, MAX_RESULTS));
      else {
        setResults([]);
        setSelected(null);
      }
    }).then((dispose) => {
      if (active) unlisten = dispose;
      else dispose();
    });
    return () => {
      active = false;
      unlisten?.();
    };
  }, []);

  const columns = useMemo(() => identityColumns(results), [results]);
  const counts = useMemo(() => verdictCounts(results), [results]);
  const visible = useMemo(
    () => filterResults(results, verdict, filterText, sort),
    [results, verdict, filterText, sort],
  );
  const running = runs.filter(({ state }) => state === "running");
  const latestRun = runs.reduce<AuthzRunSummary | null>(
    (latest, run) => (latest === null || run.startedAtMs > latest.startedAtMs ? run : latest),
    null,
  );
  const configured =
    saved.config.identities.length > 0 ||
    saved.vaultRoles.length > 0 ||
    saved.config.testUnauthenticated;

  const save = async () => {
    const { settings, errors } = settingsFromForm(form);
    if (errors.length > 0) {
      setMessage({ text: errors.join(" "), tone: "danger" });
      return;
    }
    try {
      const stored = await saveAuthzSettings(settings);
      if (stored === null) {
        setMessage({ text: "Authorization checks run in the desktop app.", tone: "danger" });
        return;
      }
      setSaved(stored);
      setForm(formFromSettings(stored));
      setMessage({ text: "Settings saved.", tone: "ok" });
    } catch (err) {
      setMessage({ text: String(err), tone: "danger" });
    }
  };

  const checkHistory = async () => {
    setMessage(null);
    try {
      const runId = await startAuthzRun({
        trafficIds: [],
        hosts: hostsText
          .split(/[\s,]+/)
          .map((host) => host.trim())
          .filter(Boolean),
        limit,
      });
      if (runId === null)
        setMessage({ text: "Authorization checks run in the desktop app.", tone: "danger" });
    } catch (err) {
      setMessage({ text: String(err), tone: "danger" });
    }
  };

  const clear = async () => {
    try {
      await clearAuthzResults();
      setResults([]);
      setSelected(null);
    } catch (err) {
      setMessage({ text: String(err), tone: "danger" });
    }
  };

  return (
    <div className="wb-pane">
      <div className="wb-toolbar">
        <div className="wb-toolbar-group">
          <button
            type="button"
            className="wb-btn wb-btn-primary"
            disabled={!configured}
            title={configured ? undefined : "Save at least one identity first."}
            onClick={() => void checkHistory()}
          >
            Check history
          </button>
          <NumField label="Newest" value={limit} min={1} max={5000} onChange={setLimit} />
          <label className="wb-field">
            Hosts
            <input
              className="wb-input mono"
              style={{ width: 160 }}
              placeholder="All in scope"
              value={hostsText}
              onChange={(e) => setHostsText(e.target.value)}
            />
          </label>
          {running.map((run) => (
            <span key={run.id} className="wb-row-wrap">
              <progress
                max={Math.max(run.total, 1)}
                value={run.done}
                style={{ width: 70 }}
                aria-label={`Run ${run.id} progress`}
              />
              <span className="mono">
                {run.done}/{run.total}
              </span>
              <button
                type="button"
                className="wb-btn wb-btn-xs wb-btn-danger"
                onClick={() => void stopAuthzRun(run.id)}
              >
                Stop
              </button>
            </span>
          ))}
          {running.length === 0 && latestRun && (
            <span className="wb-row-wrap">
              <RuneBadge variant={RUN_VARIANT[latestRun.state]}>{latestRun.state}</RuneBadge>
              <span className="wb-muted">
                {latestRun.tested} of {latestRun.total} replayed
              </span>
            </span>
          )}
          <RuneBadge variant={saved.live ? "accent" : "subtle"}>
            Live {saved.live ? "on" : "off"}
          </RuneBadge>
        </div>
        <div className="wb-toolbar-group" style={{ flex: 1 }}>
          <input
            aria-label="Filter results"
            className="wb-input"
            style={{ flex: 1, minWidth: 140 }}
            placeholder="Filter by method, URL or identity…"
            value={filterText}
            onChange={(e) => setFilterText(e.target.value)}
          />
          <select
            aria-label="Verdict filter"
            className="wb-input"
            value={verdict}
            onChange={(e) => setVerdict(e.target.value as typeof verdict)}
          >
            <option value="all">All verdicts</option>
            {VERDICTS.map((v) => (
              <option key={v} value={v}>
                {VERDICT_LABEL[v]} ({counts[v]})
              </option>
            ))}
          </select>
          <select
            aria-label="Sort results"
            className="wb-input"
            value={sort}
            onChange={(e) => setSort(e.target.value as AuthzSort)}
          >
            <option value="newest">Newest</option>
            <option value="verdict">Most serious</option>
            <option value="host">Host</option>
          </select>
          <button
            type="button"
            className="wb-btn wb-btn-xs"
            disabled={results.length === 0}
            onClick={() => void clear()}
          >
            Clear results
          </button>
          <button
            type="button"
            className="wb-btn wb-btn-xs"
            aria-pressed={showSettings}
            onClick={() => setShowSettings((on) => !on)}
          >
            {showSettings ? "Hide settings" : "Settings"}
          </button>
        </div>
      </div>
      {message && (
        <div className="wb-row-wrap" role="alert" style={{ padding: "4px 8px" }}>
          <RuneBadge variant={message.tone}>{message.tone === "ok" ? "saved" : "error"}</RuneBadge>
          <span>{message.text}</span>
        </div>
      )}
      <div
        className="wb-split-h"
        style={{
          gridTemplateColumns: showSettings
            ? "minmax(280px, 34%) minmax(0, 1fr)"
            : "minmax(0, 1fr)",
        }}
      >
        {showSettings && (
          <SettingsForm
            form={form}
            storedRoles={storedRoles}
            dirty={JSON.stringify(settingsFromForm(form).settings) !== JSON.stringify(saved)}
            onChange={setForm}
            onSave={() => void save()}
          />
        )}
        <div
          className="wb-split-v"
          style={{
            gridTemplateRows: selected ? "minmax(120px, 45%) minmax(0, 1fr)" : "minmax(0, 1fr)",
          }}
        >
          <ResultsTable
            results={visible}
            total={results.length}
            columns={columns}
            selected={selected}
            onSelect={(result, identity) => setSelected({ result, identity })}
          />
          {selected && (
            <ResultDetail
              key={`${selected.result.checkedAtMs}:${selected.result.url}`}
              result={selected.result}
              identity={selected.identity}
              onIdentity={(identity) => setSelected({ result: selected.result, identity })}
            />
          )}
        </div>
      </div>
    </div>
  );
}

function SettingsForm({
  form,
  storedRoles,
  dirty,
  onChange,
  onSave,
}: {
  form: AuthzForm;
  storedRoles: string[];
  dirty: boolean;
  onChange: (form: AuthzForm) => void;
  onSave: () => void;
}) {
  const set = (patch: Partial<AuthzForm>) => onChange({ ...form, ...patch });
  const setIdentity = (index: number, patch: Partial<AuthzForm["identities"][number]>) =>
    set({
      identities: form.identities.map((identity, at) =>
        at === index ? { ...identity, ...patch } : identity,
      ),
    });

  return (
    <form
      className="wb-scroll wb-stack wb-pane-right-border"
      style={{ padding: 12 }}
      onSubmit={(e) => {
        e.preventDefault();
        onSave();
      }}
    >
      <div className="wb-card-title">Identities</div>
      <p className="wb-muted" style={{ margin: 0 }}>
        Each request is replayed with these session headers in place of the original ones. Paste the
        headers of another user's logged-in session, one per line.
      </p>
      {form.identities.map((identity, index) => (
        // Identities are edited in place and have no stable id; the position is the identity.
        // biome-ignore lint/suspicious/noArrayIndexKey: see above
        <fieldset key={index} className="wb-stack" style={{ padding: 8 }}>
          <div className="wb-row-wrap">
            <label className="wb-field" style={{ flex: 1 }}>
              Name
              <input
                className="wb-input"
                value={identity.name}
                placeholder="Low-privilege user"
                onChange={(e) => setIdentity(index, { name: e.target.value })}
              />
            </label>
            <button
              type="button"
              className="wb-btn wb-btn-xs wb-btn-ghost"
              aria-label={`Remove ${identity.name || "identity"}`}
              onClick={() => set({ identities: form.identities.filter((_, at) => at !== index) })}
            >
              Remove
            </button>
          </div>
          <label className="wb-field">
            Headers
            <textarea
              className="wb-textarea mono"
              rows={3}
              value={identity.headersText}
              placeholder={"Cookie: sid=...\nAuthorization: Bearer ..."}
              onChange={(e) => setIdentity(index, { headersText: e.target.value })}
            />
          </label>
        </fieldset>
      ))}
      <div>
        <button
          type="button"
          className="wb-btn wb-btn-xs"
          onClick={() => set({ identities: [...form.identities, { name: "", headersText: "" }] })}
        >
          Add identity
        </button>
      </div>
      <fieldset className="wb-stack" style={{ border: 0, padding: 0, gap: 2 }}>
        <legend className="wb-muted">Vault roles (secrets stay in the Vault)</legend>
        {VAULT_ROLES.map((role) => {
          const stored = storedRoles.includes(role);
          return (
            <Check
              key={role}
              label={
                <>
                  <span className="mono">{role}</span>
                  {!stored && <span className="wb-muted">no secret stored</span>}
                </>
              }
              checked={form.vaultRoles.includes(role)}
              onChange={(on) =>
                set({
                  vaultRoles: on
                    ? [...form.vaultRoles, role]
                    : form.vaultRoles.filter((r) => r !== role),
                })
              }
            />
          );
        })}
      </fieldset>
      <Check
        label="Also test without any session (unauthenticated)"
        checked={form.testUnauthenticated}
        onChange={(testUnauthenticated) => set({ testUnauthenticated })}
      />
      <label className="wb-field">
        Session headers to replace (one per line)
        <textarea
          className="wb-textarea mono"
          rows={2}
          value={form.sessionHeadersText}
          placeholder={DEFAULT_SESSION_HEADERS.join("\n")}
          onChange={(e) => set({ sessionHeadersText: e.target.value })}
        />
      </label>
      <label className="wb-field">
        Text that means access was refused (one per line)
        <textarea
          className="wb-textarea mono"
          rows={3}
          value={form.markersText}
          placeholder={"Access denied\n/login"}
          onChange={(e) => set({ markersText: e.target.value })}
        />
        <span className="wb-muted">
          {parseLines(form.markersText).length} marker(s) · matched in the response body or redirect
          location, ignoring case
        </span>
      </label>
      <label className="wb-field">
        Similarity threshold
        <input
          type="number"
          className="wb-input mono"
          style={{ width: 80 }}
          min={0}
          max={1}
          step={0.05}
          value={Number.isFinite(form.similarityThreshold) ? form.similarityThreshold : ""}
          onChange={(e) => set({ similarityThreshold: Number(e.target.value) })}
        />
        <span className="wb-muted">
          A replay at least this similar to the original response counts as Bypassed.
        </span>
      </label>
      <Check
        label="Replay POST, PUT, PATCH and DELETE requests too"
        checked={form.includeUnsafeMethods}
        onChange={(includeUnsafeMethods) => set({ includeUnsafeMethods })}
      />
      {form.includeUnsafeMethods && (
        <div className="wb-row-wrap" role="alert">
          <RuneBadge variant="warn">warning</RuneBadge>
          <span>
            Replaying these requests can create, change or delete data on the target as the other
            identities.
          </span>
        </div>
      )}
      <Check
        label="Check new proxied requests automatically"
        checked={form.live}
        onChange={(live) => set({ live })}
      />
      <div className="wb-row-wrap">
        <button type="submit" className="wb-btn wb-btn-primary" disabled={!dirty}>
          Save settings
        </button>
        {dirty && <span className="wb-muted">Unsaved changes</span>}
      </div>
    </form>
  );
}

function ResultsTable({
  results,
  total,
  columns,
  selected,
  onSelect,
}: {
  results: AuthzResult[];
  total: number;
  columns: string[];
  selected: { result: AuthzResult; identity: string } | null;
  onSelect: (result: AuthzResult, identity: string) => void;
}) {
  const { bind } = useMessageActions();
  if (results.length === 0) {
    return (
      <div className="wb-empty">
        {total === 0 ? (
          <>
            <span>No authorization checks yet.</span>
            <span className="wb-muted">
              Add an identity with another user's session headers, save, then turn on Live or press
              Check history. Each request is replayed as that user and compared with the original
              response.
            </span>
          </>
        ) : (
          <span>No results match the filter.</span>
        )}
      </div>
    );
  }
  return (
    <div className="wb-scroll">
      <table className="wb-table">
        <thead>
          <tr>
            <th>Method</th>
            <th>URL</th>
            <th>Original</th>
            {columns.map((name) => (
              <th key={name}>{name}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {results.map((result) => {
            const isSelected = selected?.result === result;
            return (
              <tr
                key={`${result.checkedAtMs}:${result.originalTrafficId}:${result.url}`}
                className={isSelected ? "selected" : undefined}
                aria-selected={isSelected}
                onClick={() =>
                  onSelect(
                    result,
                    isSelected && selected
                      ? selected.identity
                      : (result.variants[0]?.identity ?? ""),
                  )
                }
                {...bind(
                  result.originalTrafficId !== null
                    ? trafficMessage(result.originalTrafficId)
                    : null,
                )}
              >
                <td className="mono">{result.method}</td>
                <td className="mono" title={result.url}>
                  {result.url}
                </td>
                <td className="mono">
                  {result.originalStatus} · {result.originalLength} B
                </td>
                {columns.map((name) => {
                  const variant = result.variants.find(({ identity }) => identity === name);
                  if (!variant)
                    return (
                      <td key={name} className="wb-muted">
                        –
                      </td>
                    );
                  return (
                    <td key={name}>
                      <button
                        type="button"
                        className="wb-btn wb-btn-xs wb-btn-ghost wb-row-wrap"
                        title={`Compare the original with the ${name} replay`}
                        onClick={(e) => {
                          e.stopPropagation();
                          onSelect(result, name);
                        }}
                      >
                        <RuneBadge variant={VERDICT_VARIANT[variant.verdict]}>
                          {VERDICT_LABEL[variant.verdict]}
                        </RuneBadge>
                        <span className="mono wb-muted">
                          {variant.status} · {variant.length} B ·{" "}
                          {Math.round(variant.similarity * 100)}%
                        </span>
                      </button>
                    </td>
                  );
                })}
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function useExchange(id: number | null): TrafficEntry | null {
  const [exchange, setExchange] = useState<TrafficEntry | null>(null);
  useEffect(() => {
    setExchange(null);
    if (id === null) return;
    let active = true;
    void findTraffic(id).then((entry) => {
      if (active) setExchange(entry);
    });
    return () => {
      active = false;
    };
  }, [id]);
  return exchange;
}

function ResultDetail({
  result,
  identity,
  onIdentity,
}: {
  result: AuthzResult;
  identity: string;
  onIdentity: (identity: string) => void;
}) {
  const variant = result.variants.find((v) => v.identity === identity) ?? null;
  const original = useExchange(result.originalTrafficId);
  const replay = useExchange(variant?.trafficId ?? null);

  return (
    <div className="wb-split-v" style={{ gridTemplateRows: "auto minmax(0, 1fr)" }}>
      <div className="wb-row-wrap" style={{ padding: "4px 8px" }}>
        <span className="wb-muted">Compare original with</span>
        {result.variants.map((v) => (
          <button
            key={v.identity}
            type="button"
            className={`wb-btn wb-btn-xs${v.identity === identity ? " wb-btn-primary" : ""}`}
            aria-pressed={v.identity === identity}
            onClick={() => onIdentity(v.identity)}
          >
            {v.identity}
          </button>
        ))}
        {variant && (
          <RuneBadge variant={VERDICT_VARIANT[variant.verdict]}>
            {VERDICT_LABEL[variant.verdict]} · {Math.round(variant.similarity * 100)}% similar
          </RuneBadge>
        )}
      </div>
      <div className="wb-split-h">
        <ExchangeColumn title="Original" trafficId={result.originalTrafficId} exchange={original} />
        <ExchangeColumn
          title={variant ? `As ${variant.identity}` : "No replay"}
          trafficId={variant?.trafficId ?? null}
          exchange={replay}
        />
      </div>
    </div>
  );
}

function ExchangeColumn({
  title,
  trafficId,
  exchange,
}: {
  title: string;
  trafficId: number | null;
  exchange: TrafficEntry | null;
}) {
  return (
    <div
      className="wb-split-v wb-pane-right-border"
      style={{ gridTemplateRows: "auto minmax(0, 1fr) minmax(0, 1fr)" }}
    >
      <div className="wb-card-title" style={{ padding: "4px 8px" }}>
        {title}
        {trafficId !== null && <span className="wb-muted mono"> #{trafficId}</span>}
      </div>
      <HttpMessageView
        raw={exchange?.requestRaw}
        mode="raw"
        emptyText={trafficId === null ? "Not recorded in history." : "No request recorded."}
        selection={trafficId !== null ? trafficMessage(trafficId, "request") : undefined}
      />
      <HttpMessageView
        raw={exchange?.responseRaw}
        mode="raw"
        emptyText={trafficId === null ? "Not recorded in history." : "No response recorded."}
        selection={trafficId !== null ? trafficMessage(trafficId, "response") : undefined}
      />
    </div>
  );
}
