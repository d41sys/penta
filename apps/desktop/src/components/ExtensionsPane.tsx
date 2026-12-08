import { useCallback, useEffect, useMemo, useState } from "react";
import {
  type BenchRequestDraft,
  benchDraftFrom,
  type CheckMatch,
  type CheckRunSummary,
  CUSTOM_CHECK_EVENT,
  clearCheckResults,
  currentScriptTarget,
  deleteScript,
  getSampleActiveCheck,
  isActiveTemplate,
  listCheckHosts,
  listCheckResults,
  listCheckRuns,
  listScripts,
  runScript,
  SAMPLE_SCRIPT,
  SCRIPT_TARGET_EVENT,
  type ScriptMessage,
  type ScriptRecord,
  saveScript,
  startCheckRun,
  stopCheckRun,
} from "../lib/extensions";
import { invokeNative, isTauriRuntime, listenNative } from "../lib/ipc";
import { trafficMessage } from "../lib/messageActions";
import { historyQueryForNode } from "../lib/siteMap";
import type { AuditTemplateItem } from "../lib/types";
import { ActiveCheckBench } from "./checks/ActiveCheckBench";
import { MessageMenuButton } from "./MessageContextMenu";
import { RuneBadge } from "./RunePrimitives";

interface Props {
  onNotify: (text: string, tone?: "info" | "error") => void;
  onOpenHistory: (query: string) => void;
}

type Tab = "scripts" | "checks";

export function ExtensionsPane({ onNotify, onOpenHistory }: Props) {
  const [tab, setTab] = useState<Tab>("scripts");
  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div className="wb-toolbar">
        <div className="wb-toolbar-group" role="tablist" aria-label="Extensions">
          {(
            [
              ["scripts", "Luau scripts"],
              ["checks", "Custom checks"],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={tab === id}
              className={`wb-btn wb-btn-xs ${tab === id ? "wb-btn-primary" : "wb-btn-ghost"}`}
              onClick={() => setTab(id)}
            >
              {label}
            </button>
          ))}
        </div>
        {!isTauriRuntime() && (
          <span className="wb-muted">Scripts and checks run in Penta.app.</span>
        )}
      </div>
      {tab === "scripts" ? (
        <ScriptsTab onNotify={onNotify} />
      ) : (
        <ChecksTab onNotify={onNotify} onOpenHistory={onOpenHistory} />
      )}
    </div>
  );
}

function ScriptsTab({ onNotify }: Pick<Props, "onNotify">) {
  const [scripts, setScripts] = useState<ScriptRecord[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [name, setName] = useState("New script");
  const [source, setSource] = useState(SAMPLE_SCRIPT);
  const [target, setTarget] = useState<ScriptMessage | null>(currentScriptTarget);
  const [output, setOutput] = useState<{ text: string; failed: boolean; ms?: number } | null>(null);
  const [running, setRunning] = useState(false);

  const reload = useCallback(async () => {
    try {
      setScripts(await listScripts());
    } catch (err) {
      onNotify(String(err), "error");
    }
  }, [onNotify]);

  useEffect(() => {
    void reload();
  }, [reload]);

  useEffect(() => {
    const onTarget = (event: Event) => {
      setTarget((event as CustomEvent<ScriptMessage>).detail);
      setOutput(null);
    };
    window.addEventListener(SCRIPT_TARGET_EVENT, onTarget);
    return () => window.removeEventListener(SCRIPT_TARGET_EVENT, onTarget);
  }, []);

  const select = (script: ScriptRecord | null) => {
    setSelectedId(script?.id ?? null);
    setName(script?.name ?? "New script");
    setSource(script?.source ?? SAMPLE_SCRIPT);
    setOutput(null);
  };

  const selected = scripts.find((s) => s.id === selectedId) ?? null;
  const dirty = selected ? selected.name !== name || selected.source !== source : true;

  const save = async (asCopy = false) => {
    try {
      const saved = await saveScript(
        asCopy ? null : selectedId,
        asCopy ? `${name} copy` : name,
        source,
      );
      await reload();
      select(saved);
      onNotify(`Saved script “${saved.name}”`);
    } catch (err) {
      onNotify(String(err), "error");
    }
  };

  const remove = async () => {
    if (!selected) return;
    await deleteScript(selected.id);
    await reload();
    select(null);
    onNotify(`Deleted script “${selected.name}”`);
  };

  const run = async () => {
    if (!target) return;
    setRunning(true);
    try {
      const result = await runScript(source, target);
      setOutput({
        text:
          typeof result.output === "string"
            ? result.output
            : JSON.stringify(result.output, null, 2),
        failed: false,
        ms: result.durationMs,
      });
    } catch (err) {
      setOutput({ text: String(err), failed: true });
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="wb-split-h" style={{ flex: 1, minHeight: 0 }}>
      <div className="wb-stack" style={{ width: 220, flexShrink: 0, minHeight: 0 }}>
        <div className="wb-toolbar">
          <button type="button" className="wb-btn wb-btn-xs" onClick={() => select(null)}>
            New script
          </button>
        </div>
        <div className="wb-scroll" style={{ flex: 1 }}>
          {scripts.length === 0 ? (
            <div className="wb-empty">No saved scripts yet.</div>
          ) : (
            <ul style={{ listStyle: "none", margin: 0, padding: 0 }}>
              {scripts.map((script) => (
                <li key={script.id}>
                  <button
                    type="button"
                    className={`wb-btn wb-btn-ghost ${script.id === selectedId ? "wb-btn-primary" : ""}`}
                    style={{ width: "100%", justifyContent: "flex-start" }}
                    aria-current={script.id === selectedId}
                    onClick={() => select(script)}
                  >
                    {script.name}
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
      <div className="wb-stack" style={{ flex: 1, minWidth: 0, minHeight: 0 }}>
        <div className="wb-toolbar">
          <div className="wb-toolbar-group" style={{ flex: 1 }}>
            <input
              className="wb-input"
              aria-label="Script name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              style={{ flex: 1, minWidth: 120 }}
            />
            <button
              type="button"
              className="wb-btn wb-btn-xs wb-btn-primary"
              disabled={!dirty || !name.trim()}
              onClick={() => void save()}
            >
              Save
            </button>
            <button
              type="button"
              className="wb-btn wb-btn-xs"
              disabled={!selected}
              onClick={() => void save(true)}
            >
              Duplicate
            </button>
            <button
              type="button"
              className="wb-btn wb-btn-xs wb-btn-danger"
              disabled={!selected}
              onClick={() => void remove()}
            >
              Delete
            </button>
          </div>
        </div>
        <textarea
          className="wb-input mono"
          aria-label="Luau source"
          spellCheck={false}
          value={source}
          onChange={(e) => setSource(e.target.value)}
          style={{ flex: 1, minHeight: 160, resize: "none", fontFamily: "var(--font-mono)" }}
        />
        <div className="wb-toolbar">
          <div className="wb-toolbar-group" style={{ flex: 1, minWidth: 0 }}>
            <span className="wb-muted" style={{ whiteSpace: "nowrap" }}>
              Message:
            </span>
            <span
              className="mono"
              style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
              title={target?.label}
            >
              {target
                ? target.label
                : "None. Right-click a request in History or Repeater and choose Run script…"}
            </span>
          </div>
          <button
            type="button"
            className="wb-btn wb-btn-xs wb-btn-primary"
            disabled={!target || running}
            onClick={() => void run()}
          >
            {running ? "Running…" : "Run"}
          </button>
        </div>
        <pre
          className="wb-scroll mono"
          aria-live="polite"
          style={{
            margin: 0,
            minHeight: 80,
            maxHeight: "35%",
            padding: "var(--space-sm)",
            color: output?.failed ? "var(--danger)" : undefined,
            whiteSpace: "pre-wrap",
          }}
        >
          {output
            ? `${output.text}${output.ms !== undefined ? `\n\n(${output.ms} ms)` : ""}`
            : "Output appears here. Scripts run sandboxed and cannot send requests."}
        </pre>
      </div>
    </div>
  );
}

const DEFAULT_LIMIT = 1000;

function ChecksTab({ onNotify, onOpenHistory }: Props) {
  const [templates, setTemplates] = useState<AuditTemplateItem[]>([]);
  const [chosen, setChosen] = useState<Set<string>>(new Set());
  const [editing, setEditing] = useState<{ yaml: string; id: string | null } | null>(null);
  const [hosts, setHosts] = useState<string[]>([]);
  const [chosenHosts, setChosenHosts] = useState<Set<string>>(new Set());
  const [limit, setLimit] = useState(DEFAULT_LIMIT);
  const [runs, setRuns] = useState<CheckRunSummary[]>([]);
  const [results, setResults] = useState<CheckMatch[]>([]);
  const [benchSeed, setBenchSeed] = useState<BenchRequestDraft | null>(() => {
    const target = currentScriptTarget();
    return target ? benchDraftFrom(target) : null;
  });

  const reloadTemplates = useCallback(async () => {
    setTemplates((await invokeNative<AuditTemplateItem[]>("list_audit_templates_cmd")) ?? []);
  }, []);

  const reloadResults = useCallback(async () => {
    const [nextRuns, nextResults] = await Promise.all([listCheckRuns(), listCheckResults(null)]);
    setRuns(nextRuns);
    setResults(nextResults);
  }, []);

  useEffect(() => {
    void reloadTemplates();
    void reloadResults();
    void listCheckHosts().then(setHosts);
  }, [reloadTemplates, reloadResults]);

  useEffect(() => {
    const onTarget = (event: Event) => {
      const draft = benchDraftFrom((event as CustomEvent<ScriptMessage>).detail);
      if (draft) setBenchSeed(draft);
    };
    window.addEventListener(SCRIPT_TARGET_EVENT, onTarget);
    return () => window.removeEventListener(SCRIPT_TARGET_EVENT, onTarget);
  }, []);

  useEffect(() => {
    let unlisten: (() => void) | undefined;
    let active = true;
    void listenNative<CheckRunSummary>(CUSTOM_CHECK_EVENT, (summary) => {
      setRuns((prev) => [summary, ...prev.filter((r) => r.id !== summary.id)]);
      if (summary.state !== "running") void reloadResults();
    }).then((fn) => {
      if (active) unlisten = fn;
      else fn();
    });
    return () => {
      active = false;
      unlisten?.();
    };
  }, [reloadResults]);

  const toggle = (set: Set<string>, value: string) => {
    const next = new Set(set);
    if (!next.delete(value)) next.add(value);
    return next;
  };

  const start = async () => {
    try {
      const summary = await startCheckRun({
        templateIds: [...chosen],
        hosts: [...chosenHosts],
        limit,
      });
      setRuns((prev) => [summary, ...prev.filter((r) => r.id !== summary.id)]);
    } catch (err) {
      onNotify(String(err), "error");
    }
  };

  const saveTemplate = async () => {
    if (!editing) return;
    try {
      await invokeNative("upsert_audit_template_cmd", { yamlText: editing.yaml, enabled: true });
      setEditing(null);
      await reloadTemplates();
    } catch (err) {
      onNotify(String(err), "error");
    }
  };

  const clear = async (runId: number | null) => {
    const removed = await clearCheckResults(runId);
    await reloadResults();
    onNotify(`Removed ${removed} result${removed === 1 ? "" : "s"}`);
  };

  const running = runs.find((r) => r.state === "running");
  const templateName = useMemo(
    () => new Map(templates.map((t) => [t.id, t.name] as const)),
    [templates],
  );
  const activeIds = useMemo(
    () => new Set(templates.filter((t) => isActiveTemplate(t.yaml_text)).map((t) => t.id)),
    [templates],
  );
  const chosenActive = [...chosen].filter((id) => activeIds.has(id)).length;

  return (
    <div className="wb-split-h" style={{ flex: 1, minHeight: 0 }}>
      <div className="wb-stack wb-scroll" style={{ width: 300, flexShrink: 0, minHeight: 0 }}>
        <fieldset className="wb-field" style={{ border: 0, margin: 0 }}>
          <legend>Checks</legend>
          {templates.length === 0 && <div className="wb-muted">No YAML checks saved yet.</div>}
          {templates.map((tpl) => (
            <div key={tpl.id} className="wb-row-wrap" style={{ alignItems: "center" }}>
              <label style={{ display: "flex", gap: 6, flex: 1, minWidth: 0 }}>
                <input
                  type="checkbox"
                  checked={chosen.has(tpl.id)}
                  onChange={() => setChosen((prev) => toggle(prev, tpl.id))}
                />
                <span style={{ overflow: "hidden", textOverflow: "ellipsis" }}>{tpl.name}</span>
              </label>
              {activeIds.has(tpl.id) && (
                <RuneBadge variant="accent" mono>
                  Active
                </RuneBadge>
              )}
              <RuneBadge>{tpl.severity}</RuneBadge>
              <button
                type="button"
                className="wb-btn wb-btn-xs wb-btn-ghost"
                onClick={() => setEditing({ yaml: tpl.yaml_text, id: tpl.id })}
              >
                Edit
              </button>
              <button
                type="button"
                className="wb-btn wb-btn-xs wb-btn-ghost"
                aria-label={`Delete ${tpl.name}`}
                onClick={() =>
                  void invokeNative("delete_audit_template_cmd", { id: tpl.id }).then(
                    reloadTemplates,
                  )
                }
              >
                ×
              </button>
            </div>
          ))}
          <div className="wb-toolbar-group">
            <button
              type="button"
              className="wb-btn wb-btn-xs"
              onClick={() =>
                void invokeNative<string>("get_sample_audit_template_cmd").then((yaml) =>
                  setEditing({ yaml: yaml ?? "", id: null }),
                )
              }
            >
              New check
            </button>
            <button
              type="button"
              className="wb-btn wb-btn-xs"
              onClick={() =>
                void getSampleActiveCheck().then(
                  (yaml) => setEditing({ yaml, id: null }),
                  (err) => onNotify(String(err), "error"),
                )
              }
            >
              Insert active sample
            </button>
          </div>
        </fieldset>
        <fieldset className="wb-field" style={{ border: 0, margin: 0 }}>
          <legend>Hosts (none selected = all)</legend>
          {hosts.length === 0 && <div className="wb-muted">No saved traffic.</div>}
          {hosts.map((host) => (
            <label key={host} style={{ display: "flex", gap: 6 }}>
              <input
                type="checkbox"
                checked={chosenHosts.has(host)}
                onChange={() => setChosenHosts((prev) => toggle(prev, host))}
              />
              <span className="mono">{host}</span>
            </label>
          ))}
        </fieldset>
        <label className="wb-field">
          <span>Newest exchanges to check</span>
          <input
            type="number"
            className="wb-input"
            min={1}
            max={20000}
            value={limit}
            onChange={(e) => setLimit(Math.max(1, Math.min(20000, Number(e.target.value) || 1)))}
          />
        </label>
        <div className="wb-toolbar-group">
          <button
            type="button"
            className="wb-btn wb-btn-primary"
            disabled={chosen.size === 0 || Boolean(running)}
            onClick={() => void start()}
          >
            Run over history
          </button>
          {running && (
            <button
              type="button"
              className="wb-btn wb-btn-danger"
              onClick={() => void stopCheckRun(running.id)}
            >
              Stop
            </button>
          )}
        </div>
        <p className="wb-muted">
          Checks read saved responses only; nothing is sent. Active checks are skipped here: they
          run in every audit scan, and the test bench tries one on a single request.
        </p>
        {chosenActive > 0 && (
          <p className="wb-muted" aria-live="polite">
            {chosenActive} selected active check{chosenActive === 1 ? "" : "s"} will be skipped.
          </p>
        )}
      </div>
      <div className="wb-stack" style={{ flex: 1, minWidth: 0, minHeight: 0 }}>
        {editing ? (
          <>
            <textarea
              className="wb-input mono"
              aria-label="Check YAML"
              spellCheck={false}
              value={editing.yaml}
              onChange={(e) => setEditing({ ...editing, yaml: e.target.value })}
              style={{ flex: 1, resize: "none", fontFamily: "var(--font-mono)" }}
            />
            {isActiveTemplate(editing.yaml) && (
              <div className="wb-scroll" style={{ maxHeight: "55%", padding: "var(--space-sm)" }}>
                <ActiveCheckBench yamlText={editing.yaml} seed={benchSeed} />
              </div>
            )}
            <div className="wb-toolbar">
              <button
                type="button"
                className="wb-btn wb-btn-xs wb-btn-primary"
                onClick={() => void saveTemplate()}
              >
                Save check
              </button>
              <button
                type="button"
                className="wb-btn wb-btn-xs wb-btn-ghost"
                onClick={() => setEditing(null)}
              >
                Cancel
              </button>
            </div>
          </>
        ) : (
          <>
            <div className="wb-toolbar">
              <div className="wb-toolbar-group" style={{ flex: 1 }}>
                {runs.slice(0, 3).map((run) => (
                  <span key={run.id} className="wb-muted" aria-live="polite">
                    Run {new Date(run.startedAtMs).toLocaleTimeString()}: {run.state}
                    {" · "}
                    <progress max={Math.max(run.total, 1)} value={run.done} /> {run.done}/
                    {run.total} · {run.matches} match{run.matches === 1 ? "" : "es"}
                    {run.error ? ` · ${run.error}` : ""}
                  </span>
                ))}
              </div>
              <button
                type="button"
                className="wb-btn wb-btn-xs wb-btn-danger"
                disabled={results.length === 0}
                onClick={() => void clear(null)}
              >
                Clear results
              </button>
            </div>
            <div className="wb-scroll" style={{ flex: 1 }}>
              {results.length === 0 ? (
                <div className="wb-empty">Run checks to list matching exchanges here.</div>
              ) : (
                <table className="wb-table">
                  <thead>
                    <tr>
                      <th>#</th>
                      <th>Check</th>
                      <th>Severity</th>
                      <th>Request</th>
                      <th>Status</th>
                      <th>Evidence</th>
                      <th aria-label="Actions" />
                    </tr>
                  </thead>
                  <tbody>
                    {results.map((m) => (
                      <tr key={`${m.runId}-${m.templateId}-${m.trafficId}`}>
                        <td className="mono">
                          <button
                            type="button"
                            className="wb-btn wb-btn-xs wb-btn-ghost"
                            title="Show in HTTP History"
                            onClick={() =>
                              onOpenHistory(historyQueryForNode({ hostPort: m.host, path: m.path }))
                            }
                          >
                            {m.trafficId}
                          </button>
                        </td>
                        <td>{templateName.get(m.templateId) ?? m.templateName}</td>
                        <td>
                          <RuneBadge>{m.severity}</RuneBadge>
                        </td>
                        <td className="mono">
                          {m.method} {m.host}
                          {m.path}
                        </td>
                        <td className="mono">{m.statusCode}</td>
                        <td>{m.evidence}</td>
                        <td>
                          <MessageMenuButton selection={trafficMessage(m.trafficId, "response")} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          </>
        )}
      </div>
    </div>
  );
}
