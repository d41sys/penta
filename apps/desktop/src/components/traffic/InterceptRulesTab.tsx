import { useCallback, useEffect, useState } from "react";
import {
  describeRule,
  draftFromRule,
  EMPTY_RULE_DRAFT,
  type InterceptDecision,
  type InterceptRule,
  type InterceptRuleDraft,
  type InterceptState,
  moveRule,
  type QuickExclusion,
  ruleFromDraft,
  STATIC_FILES_RULE_ID,
  withStaticFilesRule,
} from "../../lib/interceptRules";
import { invokeNative } from "../../lib/ipc";
import { buildTrafficUrl } from "../../lib/rawHttp";
import {
  AddIcon,
  AltArrowDownIcon,
  ArrowUpIcon,
  CheckIcon,
  CloseIcon,
  TrashBinMinimalisticIcon,
} from "../PentaIcons";
import { ProSelect } from "../ProSelect";
import { RuneSwitch } from "../RunePrimitives";
import { methodClass, type ShowNotice } from "./trafficShared";

const EMPTY_STATE: InterceptState = {
  proxy_running: false,
  enabled: false,
  requests_enabled: false,
  responses_enabled: false,
  in_scope_only: true,
  rules: [],
  history: [],
  queue_full_forwarded: 0,
};

/**
 * Native intercept settings: phase switches, ordered rules, quick exclusions, bulk actions and
 * decision history. `refreshKey` changes whenever the app refreshes the queue or the master
 * switch, so the state follows every forward, drop or toggle.
 */
export interface InterceptSettings {
  state: InterceptState;
  setPhaseEnabled: (phase: "request" | "response", enabled: boolean) => Promise<void>;
  setInScopeOnly: (enabled: boolean) => Promise<void>;
  saveRules: (rules: InterceptRule[]) => Promise<void>;
  quickExclude: (id: number, kind: QuickExclusion) => Promise<void>;
  resolveAll: (drop: boolean) => Promise<void>;
  clearHistory: () => Promise<void>;
}

export function useInterceptSettings(
  refreshKey: unknown,
  showNotice: ShowNotice,
): InterceptSettings {
  const [state, setState] = useState<InterceptState>(EMPTY_STATE);

  const reload = useCallback(async () => {
    try {
      const next = await invokeNative<InterceptState>("get_intercept_state");
      if (next) setState(next);
    } catch (err) {
      showNotice(String(err), "danger");
    }
  }, [showNotice]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: refreshKey only signals that the queue changed
  useEffect(() => {
    void reload();
  }, [reload, refreshKey]);

  const run = async (work: () => Promise<unknown>) => {
    try {
      await work();
    } catch (err) {
      showNotice(String(err), "danger");
    }
    await reload();
  };

  return {
    state,
    setPhaseEnabled: (phase: "request" | "response", enabled: boolean) =>
      run(() => invokeNative("set_intercept_phase_enabled", { phase, enabled })),
    setInScopeOnly: (enabled: boolean) =>
      run(() => invokeNative("set_intercept_in_scope_only", { enabled })),
    saveRules: (rules: InterceptRule[]) =>
      run(() => invokeNative("set_intercept_rules", { rules })),
    quickExclude: (id: number, kind: QuickExclusion) =>
      run(async () => {
        const rule = await invokeNative<InterceptRule>("add_intercept_quick_exclusion", {
          id,
          kind,
        });
        if (rule) showNotice(`Added exclude rule: ${describeRule(rule)}.`);
      }),
    resolveAll: (drop: boolean) =>
      run(async () => {
        const count = await invokeNative<number>("resolve_all_intercepts", { drop });
        if (count !== null)
          showNotice(`${drop ? "Dropped" : "Forwarded"} ${count} held message(s).`);
      }),
    clearHistory: () => run(() => invokeNative("clear_intercept_history")),
  };
}

function RuleForm({
  draft,
  onChange,
}: {
  draft: InterceptRuleDraft;
  onChange: (draft: InterceptRuleDraft) => void;
}) {
  const set = <K extends keyof InterceptRuleDraft>(key: K, value: InterceptRuleDraft[K]) =>
    onChange({ ...draft, [key]: value });
  const responseFields = draft.appliesTo !== "request";
  return (
    <div
      style={{
        display: "grid",
        gridTemplateColumns: "repeat(auto-fit, minmax(140px, 1fr))",
        gap: "var(--space-xs)",
      }}
    >
      <ProSelect
        ariaLabel="Rule action"
        value={draft.action}
        options={[
          { value: "include", label: "Hold (include)" },
          { value: "exclude", label: "Pass (exclude)" },
        ]}
        onChange={(v) => set("action", v)}
      />
      <ProSelect
        ariaLabel="Rule applies to"
        value={draft.appliesTo}
        options={[
          { value: "both", label: "Requests and responses" },
          { value: "request", label: "Requests" },
          { value: "response", label: "Responses" },
        ]}
        onChange={(v) => set("appliesTo", v)}
      />
      <input
        aria-label="Host regex"
        className="wb-input mono"
        value={draft.hostRegex}
        onChange={(e) => set("hostRegex", e.target.value)}
        placeholder="Host regex"
      />
      <input
        aria-label="Methods"
        className="wb-input mono"
        value={draft.methods}
        onChange={(e) => set("methods", e.target.value)}
        placeholder="Methods: GET, POST"
      />
      <input
        aria-label="Path regex"
        className="wb-input mono"
        value={draft.pathRegex}
        onChange={(e) => set("pathRegex", e.target.value)}
        placeholder="Path regex: ^/api"
      />
      <input
        aria-label="File extensions"
        className="wb-input mono"
        value={draft.extensions}
        onChange={(e) => set("extensions", e.target.value)}
        placeholder="Extensions: png, css"
      />
      <ProSelect
        ariaLabel="Request parameters"
        value={draft.hasParams}
        options={[
          { value: "any", label: "Parameters: any" },
          { value: "yes", label: "Has parameters" },
          { value: "no", label: "No parameters" },
        ]}
        onChange={(v) => set("hasParams", v)}
      />
      {responseFields && (
        <>
          <input
            aria-label="Response content type regex"
            className="wb-input mono"
            value={draft.contentTypeRegex}
            onChange={(e) => set("contentTypeRegex", e.target.value)}
            placeholder="Content type: json"
          />
          <input
            aria-label="Response status codes"
            className="wb-input mono"
            value={draft.statusCodes}
            onChange={(e) => set("statusCodes", e.target.value)}
            placeholder="Status: 302, 4xx, 500-599"
          />
          <ProSelect
            ariaLabel="Request was intercepted"
            value={draft.requestIntercepted}
            options={[
              { value: "any", label: "Request held: any" },
              { value: "yes", label: "Request was intercepted" },
              { value: "no", label: "Request was not intercepted" },
            ]}
            onChange={(v) => set("requestIntercepted", v)}
          />
        </>
      )}
      <label className="wb-row-wrap" style={{ fontSize: "var(--text-xs)" }}>
        <input
          type="checkbox"
          checked={draft.onlyInScope}
          onChange={(e) => set("onlyInScope", e.target.checked)}
        />
        Only in scope
      </label>
    </div>
  );
}

export function InterceptRulesTab({ settings }: { settings: InterceptSettings }) {
  const { rules } = settings.state;
  const [draft, setDraft] = useState<InterceptRuleDraft>(EMPTY_RULE_DRAFT);
  const [editingId, setEditingId] = useState<string | null>(null);

  const submit = () => {
    const next = editingId
      ? rules.map((r) => (r.id === editingId ? ruleFromDraft(draft, r.id, r.enabled) : r))
      : [...rules, ruleFromDraft(draft, crypto.randomUUID())];
    void settings.saveRules(next);
    setEditingId(null);
    setDraft(EMPTY_RULE_DRAFT);
  };

  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div
        style={{
          padding: "var(--space-sm) var(--space-md)",
          borderBottom: "1px solid var(--border-subtle)",
          display: "flex",
          flexDirection: "column",
          gap: "var(--space-xs)",
        }}
      >
        <span className="pro-row-hint">
          Rules run top to bottom; the first enabled match decides. With no match, a message is held
          unless an include rule exists for its phase.
        </span>
        <RuleForm draft={draft} onChange={setDraft} />
        <div className="wb-toolbar-group">
          <button type="button" className="wb-btn wb-btn-primary" onClick={submit}>
            {editingId ? <CheckIcon size={13} /> : <AddIcon size={13} />}
            {editingId ? "Save rule" : "Add rule"}
          </button>
          {editingId && (
            <button
              type="button"
              className="wb-btn"
              onClick={() => {
                setEditingId(null);
                setDraft(EMPTY_RULE_DRAFT);
              }}
            >
              <CloseIcon size={13} />
              Cancel
            </button>
          )}
          {!rules.some((r) => r.id === STATIC_FILES_RULE_ID) && (
            <button
              type="button"
              className="wb-btn"
              title="Put the default rule that passes images, fonts, scripts, styles and media back on top"
              onClick={() => void settings.saveRules(withStaticFilesRule(rules))}
            >
              <AddIcon size={13} />
              Restore static-files rule
            </button>
          )}
        </div>
      </div>

      {rules.length === 0 ? (
        <div className="wb-empty">
          <strong>No intercept rules</strong>
          <span>Every proxied message pauses while its phase is switched on.</span>
        </div>
      ) : (
        <div className="wb-scroll">
          <table className="wb-table">
            <thead>
              <tr>
                <th>#</th>
                <th>On</th>
                <th>Action</th>
                <th>Applies to</th>
                <th>Match</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {rules.map((rule, index) => (
                <tr key={rule.id} style={{ opacity: rule.enabled ? 1 : 0.55 }}>
                  <td className="mono">{index + 1}</td>
                  <td>
                    <RuneSwitch
                      checked={rule.enabled}
                      ariaLabel={`Enable rule ${index + 1}`}
                      onToggle={() =>
                        void settings.saveRules(
                          rules.map((r) => (r.id === rule.id ? { ...r, enabled: !r.enabled } : r)),
                        )
                      }
                    />
                  </td>
                  <td>{rule.action === "include" ? "Hold" : "Pass"}</td>
                  <td>{rule.applies_to}</td>
                  <td className="mono">{describeRule(rule)}</td>
                  <td>
                    <div className="wb-toolbar-group">
                      <button
                        type="button"
                        className="wb-btn wb-btn-xs wb-btn-ghost"
                        aria-label={`Move rule ${index + 1} up`}
                        disabled={index === 0}
                        onClick={() => void settings.saveRules(moveRule(rules, index, -1))}
                      >
                        <ArrowUpIcon size={13} />
                      </button>
                      <button
                        type="button"
                        className="wb-btn wb-btn-xs wb-btn-ghost"
                        aria-label={`Move rule ${index + 1} down`}
                        disabled={index === rules.length - 1}
                        onClick={() => void settings.saveRules(moveRule(rules, index, 1))}
                      >
                        <AltArrowDownIcon size={13} />
                      </button>
                      <button
                        type="button"
                        className="wb-btn wb-btn-xs"
                        onClick={() => {
                          setEditingId(rule.id);
                          setDraft(draftFromRule(rule));
                        }}
                      >
                        Edit
                      </button>
                      <button
                        type="button"
                        className="wb-btn wb-btn-xs wb-btn-ghost"
                        aria-label={`Delete rule ${index + 1}`}
                        onClick={() => {
                          if (editingId === rule.id) {
                            setEditingId(null);
                            setDraft(EMPTY_RULE_DRAFT);
                          }
                          void settings.saveRules(rules.filter((r) => r.id !== rule.id));
                        }}
                      >
                        <TrashBinMinimalisticIcon size={13} />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

const OUTCOME_LABEL: Record<InterceptDecision["outcome"], string> = {
  forwarded: "Forwarded",
  edited: "Edited",
  dropped: "Dropped",
  client_gone: "Client gone",
};

const REASON_LABEL: Record<string, string> = {
  queue_full: "queue full",
  timeout: "timed out",
  intercept_off: "intercept switched off",
  intercept_disabled: "phase switched off",
  rules_changed: "rules changed",
  client_gone: "client disconnected",
};

export function InterceptHistoryTab({ settings }: { settings: InterceptSettings }) {
  const { history } = settings.state;
  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div
        className="wb-toolbar-group"
        style={{ padding: "var(--space-xs) var(--space-md)", justifyContent: "space-between" }}
      >
        <span className="pro-row-hint">Most recent first, for this proxy session.</span>
        <button
          type="button"
          className="wb-btn wb-btn-xs"
          disabled={history.length === 0}
          onClick={() => void settings.clearHistory()}
        >
          Clear
        </button>
      </div>
      {history.length === 0 ? (
        <div className="wb-empty">
          <strong>No decisions yet</strong>
          <span>Forwarded, edited and dropped messages appear here.</span>
        </div>
      ) : (
        <div className="wb-scroll">
          <table className="wb-table">
            <thead>
              <tr>
                <th>Time</th>
                <th>Decision</th>
                <th>Phase</th>
                <th>Method</th>
                <th>URL</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {history.map((d) => (
                <tr key={`${d.intercept_id}:${d.timestamp_ms}`}>
                  <td className="mono">{new Date(d.timestamp_ms).toLocaleTimeString()}</td>
                  <td>
                    {OUTCOME_LABEL[d.outcome]}
                    {d.automatic_reason && (
                      <span className="pro-row-hint">
                        {" "}
                        (auto: {REASON_LABEL[d.automatic_reason] ?? d.automatic_reason})
                      </span>
                    )}
                  </td>
                  <td>{d.phase}</td>
                  <td className={`mono ${methodClass(d.method)}`}>{d.method}</td>
                  <td className="mono" style={{ overflowWrap: "anywhere" }}>
                    {buildTrafficUrl({ host: d.host, path: d.path })}
                  </td>
                  <td className="mono">{d.status_code ?? ""}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
