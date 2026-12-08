import { useState } from "react";
import type { RewriteRuleItem } from "../../lib/types";
import { AddIcon, TrashBinMinimalisticIcon } from "../PentaIcons";
import { ProSelect } from "../ProSelect";
import type { ShowNotice } from "./trafficShared";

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

  return (
    <div className="wb-pane" style={{ flex: 1 }}>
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
