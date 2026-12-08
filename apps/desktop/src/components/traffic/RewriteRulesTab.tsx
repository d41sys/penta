import { useEffect, useRef, useState } from "react";
import { invokeNative } from "../../lib/ipc";
import {
  REWRITE_BUILTIN_VARIABLES,
  type RewriteVariableRow,
  validateRewriteVariables,
} from "../../lib/rewriteVariables";
import type { RewriteRuleItem } from "../../lib/types";
import { AddIcon, TrashBinMinimalisticIcon } from "../PentaIcons";
import { ProSelect } from "../ProSelect";
import type { ShowNotice } from "./trafficShared";

type VariableDraft = RewriteVariableRow & { key: number };

/** Workspace variables usable as `{{name}}` in header values and regex replacements. */
function RewriteVariablesSection({
  showNotice,
  onNamesChange,
}: {
  showNotice: ShowNotice;
  onNamesChange: (names: string[]) => void;
}) {
  const [rows, setRows] = useState<VariableDraft[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [dirty, setDirty] = useState(false);
  const nextKey = useRef(0);

  useEffect(() => {
    let active = true;
    void invokeNative<Record<string, string>>("get_rewrite_variables")
      .then((vars) => {
        if (!active || !vars) return;
        setRows(
          Object.entries(vars).map(([name, value]) => ({ key: nextKey.current++, name, value })),
        );
        onNamesChange(Object.keys(vars));
      })
      .catch((err) => {
        if (active) setError(`Failed to load variables: ${String(err)}`);
      });
    return () => {
      active = false;
    };
  }, [onNamesChange]);

  const edit = (next: VariableDraft[]) => {
    setRows(next);
    setDirty(true);
    setError(null);
  };

  const handleSave = async () => {
    const result = validateRewriteVariables(
      rows.map((r) => ({ name: r.name.trim(), value: r.value })),
    );
    if (!result.ok) {
      setError(result.error);
      return;
    }
    try {
      await invokeNative("set_rewrite_variables", { variables: result.variables });
      setDirty(false);
      onNamesChange(Object.keys(result.variables));
      showNotice(`Saved ${rows.length} rewrite variable${rows.length === 1 ? "" : "s"}.`, "info");
    } catch (err) {
      setError(String(err));
    }
  };

  return (
    <section
      aria-label="Rewrite variables"
      style={{
        padding: "var(--space-sm) var(--space-md)",
        borderBottom: "1px solid var(--border-subtle)",
        display: "flex",
        flexDirection: "column",
        gap: "var(--space-xs)",
      }}
    >
      <div className="wb-toolbar-group" style={{ justifyContent: "space-between" }}>
        <strong>Variables</strong>
        <div className="wb-toolbar-group" style={{ gap: "var(--space-xs)" }}>
          <button
            type="button"
            className="wb-btn wb-btn-xs"
            onClick={() => edit([...rows, { key: nextKey.current++, name: "", value: "" }])}
          >
            <AddIcon size={13} />
            Add variable
          </button>
          <button
            type="button"
            className="wb-btn wb-btn-xs wb-btn-primary"
            disabled={!dirty}
            onClick={() => void handleSave()}
          >
            Save variables
          </button>
        </div>
      </div>
      {rows.length > 0 && (
        <table className="wb-table">
          <thead>
            <tr>
              <th>Name</th>
              <th>Value</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr key={row.key}>
                <td>
                  <input
                    aria-label="Variable name"
                    className="wb-input mono"
                    style={{ width: "100%" }}
                    value={row.name}
                    placeholder="api_key"
                    onChange={(e) =>
                      edit(
                        rows.map((r) => (r.key === row.key ? { ...r, name: e.target.value } : r)),
                      )
                    }
                  />
                </td>
                <td>
                  <input
                    aria-label={`Value of ${row.name || "variable"}`}
                    className="wb-input mono"
                    style={{ width: "100%" }}
                    value={row.value}
                    onChange={(e) =>
                      edit(
                        rows.map((r) => (r.key === row.key ? { ...r, value: e.target.value } : r)),
                      )
                    }
                  />
                </td>
                <td>
                  <button
                    type="button"
                    className="wb-btn wb-btn-xs wb-btn-ghost"
                    aria-label={`Remove variable ${row.name}`}
                    onClick={() => edit(rows.filter((r) => r.key !== row.key))}
                  >
                    <TrashBinMinimalisticIcon size={13} />
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {error && (
        <span role="alert" style={{ fontSize: "var(--text-2xs)", color: "var(--danger)" }}>
          {error}
        </span>
      )}
    </section>
  );
}

/** Rule draft state, owned by InterceptPane so it survives switching sub-tabs. */
export function useRewriteRuleForm() {
  const [ruleName, setRuleName] = useState("Add audit header");
  const [rulePhase, setRulePhase] = useState<"request" | "response">("request");
  const [rulePathRegex, setRulePathRegex] = useState("/api/.*");
  const [ruleActionKind, setRuleActionKind] = useState<"set_header" | "replace_body_regex">(
    "set_header",
  );
  const [ruleKeyOrPattern, setRuleKeyOrPattern] = useState("X-Penta-Audit");
  const [ruleValOrRepl, setRuleValOrRepl] = useState("authorized-test");
  return {
    ruleName,
    setRuleName,
    rulePhase,
    setRulePhase,
    rulePathRegex,
    setRulePathRegex,
    ruleActionKind,
    setRuleActionKind,
    ruleKeyOrPattern,
    setRuleKeyOrPattern,
    ruleValOrRepl,
    setRuleValOrRepl,
  };
}

export function RewriteRulesTab({
  ruleName,
  setRuleName,
  rulePhase,
  setRulePhase,
  rulePathRegex,
  setRulePathRegex,
  ruleActionKind,
  setRuleActionKind,
  ruleKeyOrPattern,
  setRuleKeyOrPattern,
  ruleValOrRepl,
  setRuleValOrRepl,
  rewriteRules,
  onUpsertRewriteRule,
  onDeleteRewriteRule,
  showNotice,
}: ReturnType<typeof useRewriteRuleForm> & {
  rewriteRules: RewriteRuleItem[];
  onUpsertRewriteRule: (rule: RewriteRuleItem) => void;
  onDeleteRewriteRule: (id: string) => void;
  showNotice: ShowNotice;
}) {
  const handleAddRule = () => {
    if (!ruleName.trim() || !ruleKeyOrPattern.trim()) {
      return;
    }
    const id = `rule-${Date.now()}`;
    const action =
      ruleActionKind === "set_header"
        ? ({ kind: "set_header", name: ruleKeyOrPattern.trim(), value: ruleValOrRepl } as const)
        : ({
            kind: "replace_body_regex",
            pattern: ruleKeyOrPattern.trim(),
            replacement: ruleValOrRepl,
          } as const);
    onUpsertRewriteRule({
      id,
      name: ruleName.trim(),
      enabled: true,
      priority: (rewriteRules.length + 1) * 10,
      phase: rulePhase,
      matcher: { path_regex: rulePathRegex.trim() || undefined },
      actions: [action],
    });
    showNotice(`Saved rewrite rule "${ruleName.trim()}".`, "info");
  };

  const [variableNames, setVariableNames] = useState<string[]>([]);
  const placeholders = [...variableNames, ...REWRITE_BUILTIN_VARIABLES]
    .map((n) => `{{${n}}}`)
    .join(" ");

  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <RewriteVariablesSection showNotice={showNotice} onNamesChange={setVariableNames} />
      <div
        style={{
          padding: "var(--space-sm) var(--space-md)",
          borderBottom: "1px solid var(--border-subtle)",
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(128px, 1fr))",
          gap: "var(--space-xs)",
        }}
      >
        <input
          aria-label="Rewrite rule name"
          className="wb-input"
          value={ruleName}
          onChange={(e) => setRuleName(e.target.value)}
          placeholder="Rule name"
        />
        <ProSelect
          ariaLabel="Rewrite phase"
          value={rulePhase}
          options={[
            { value: "request", label: "Request" },
            { value: "response", label: "Response" },
          ]}
          onChange={setRulePhase}
        />
        <input
          aria-label="Path regex matcher"
          className="wb-input mono"
          value={rulePathRegex}
          onChange={(e) => setRulePathRegex(e.target.value)}
          placeholder="/api/.*"
        />
        <ProSelect
          ariaLabel="Rewrite action kind"
          value={ruleActionKind}
          options={[
            { value: "set_header", label: "Set header" },
            { value: "replace_body_regex", label: "Replace body" },
          ]}
          onChange={setRuleActionKind}
        />
        <input
          aria-label="Header name or regex pattern"
          className="wb-input mono"
          value={ruleKeyOrPattern}
          onChange={(e) => setRuleKeyOrPattern(e.target.value)}
          placeholder="Header / regex"
        />
        <input
          aria-label="Header value or replacement"
          className="wb-input mono"
          value={ruleValOrRepl}
          onChange={(e) => setRuleValOrRepl(e.target.value)}
          placeholder="Value"
        />
        <button type="button" className="wb-btn wb-btn-primary" onClick={handleAddRule}>
          <AddIcon size={14} />
          Add
        </button>
      </div>
      <div
        className="mono"
        style={{
          padding: "4px var(--space-md)",
          borderBottom: "1px solid var(--border-subtle)",
          fontSize: "var(--text-2xs)",
          color: "var(--ink-muted)",
        }}
      >
        Value / replacement placeholders: {placeholders}. Unknown names stay literal.
      </div>

      {rewriteRules.length === 0 ? (
        <div className="wb-empty">
          <strong>No rewrite rules</strong>
          <span>Add a rule above to rewrite headers or bodies in flight through the proxy.</span>
        </div>
      ) : (
        <div className="wb-scroll">
          <table className="wb-table">
            <thead>
              <tr>
                <th>Rule</th>
                <th>Phase</th>
                <th>Path match</th>
                <th>Action</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {rewriteRules.map((rule) => (
                <tr key={rule.id}>
                  <td style={{ fontWeight: 500 }}>{rule.name}</td>
                  <td>{rule.phase}</td>
                  <td className="mono">{rule.matcher.path_regex ?? "any"}</td>
                  <td className="mono">{JSON.stringify(rule.actions)}</td>
                  <td>
                    <button
                      type="button"
                      className="wb-btn wb-btn-xs wb-btn-ghost"
                      aria-label={`Delete rule ${rule.name}`}
                      onClick={() => onDeleteRewriteRule(rule.id)}
                    >
                      <TrashBinMinimalisticIcon size={13} />
                    </button>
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
