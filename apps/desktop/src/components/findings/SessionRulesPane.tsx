import { useEffect, useState } from "react";
import { invokeNative, isTauriRuntime } from "../../lib/ipc";
import { RuneBadge, RuneCallout } from "../RunePrimitives";

/** Mirrors `penta_proxy::session_rules` (serde shapes). */
export type SessionRuleTool = "scanner" | "intruder" | "repeater" | "sequencer";

export type TokenExtractor =
  | { kind: "set_cookie_only" }
  | { kind: "json_pointer"; pointer: string; header_name: string; value_prefix: string }
  | {
      kind: "prefix_suffix";
      prefix: string;
      suffix: string;
      header_name: string;
      value_prefix: string;
    };

export interface LoginStep {
  method: string;
  url: string;
  headers: Array<[string, string]>;
  body: string;
  extractor: TokenExtractor;
}

export type SessionAction =
  | { kind: "use_cookie_jar" }
  | { kind: "set_header"; name: string; value: string }
  | { kind: "set_cookie"; name: string; value: string }
  | {
      kind: "login_macro";
      steps: LoginStep[];
      check: { invalid_statuses: number[]; invalid_body_regex: string };
    };

export interface SessionRule {
  id: string;
  name: string;
  enabled: boolean;
  tools: SessionRuleTool[];
  url_scope: string;
  actions: SessionAction[];
}

const TOOLS: SessionRuleTool[] = ["scanner", "intruder", "repeater", "sequencer"];

const ACTION_LABELS: Record<SessionAction["kind"], string> = {
  use_cookie_jar: "Use cookie jar",
  set_header: "Set header",
  set_cookie: "Set cookie",
  login_macro: "Login macro",
};

function newAction(kind: SessionAction["kind"]): SessionAction {
  switch (kind) {
    case "use_cookie_jar":
      return { kind };
    case "set_header":
    case "set_cookie":
      return { kind, name: "", value: "" };
    case "login_macro":
      return {
        kind,
        steps: [newStep()],
        check: { invalid_statuses: [401, 403], invalid_body_regex: "" },
      };
  }
}

function newStep(): LoginStep {
  return {
    method: "POST",
    url: "",
    headers: [["Content-Type", "application/json"]],
    body: "",
    extractor: { kind: "set_cookie_only" },
  };
}

function headersToText(headers: Array<[string, string]>): string {
  return headers.map(([k, v]) => `${k}: ${v}`).join("\n");
}

function textToHeaders(text: string): Array<[string, string]> {
  return text
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line.includes(":"))
    .map((line) => {
      const at = line.indexOf(":");
      return [line.slice(0, at).trim(), line.slice(at + 1).trim()] as [string, string];
    });
}

function TextField({
  label,
  value,
  onChange,
  placeholder,
  mono = true,
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  placeholder?: string;
  mono?: boolean;
}) {
  return (
    <label className="wb-field" style={{ flex: 1, minWidth: 140 }}>
      <span className="wb-muted" style={{ fontSize: "var(--text-xs)" }}>
        {label}
      </span>
      <input
        className={`wb-input ${mono ? "mono" : ""}`}
        value={value}
        placeholder={placeholder}
        onChange={(e) => onChange(e.target.value)}
      />
    </label>
  );
}

function ExtractorEditor({
  value,
  onChange,
}: {
  value: TokenExtractor;
  onChange: (v: TokenExtractor) => void;
}) {
  const header = value.kind === "set_cookie_only" ? "Authorization" : value.header_name;
  const prefix = value.kind === "set_cookie_only" ? "Bearer " : value.value_prefix;
  return (
    <div className="wb-row-wrap" style={{ gap: "var(--space-xs)", alignItems: "flex-end" }}>
      <label className="wb-field">
        <span className="wb-muted" style={{ fontSize: "var(--text-xs)" }}>
          Token from response
        </span>
        <select
          className="wb-input"
          value={value.kind}
          onChange={(e) => {
            const kind = e.target.value as TokenExtractor["kind"];
            onChange(
              kind === "set_cookie_only"
                ? { kind }
                : kind === "json_pointer"
                  ? { kind, pointer: "/token", header_name: header, value_prefix: prefix }
                  : { kind, prefix: "", suffix: "", header_name: header, value_prefix: prefix },
            );
          }}
        >
          <option value="set_cookie_only">Cookies only (Set-Cookie)</option>
          <option value="json_pointer">JSON pointer</option>
          <option value="prefix_suffix">Text between delimiters</option>
        </select>
      </label>
      {value.kind === "json_pointer" && (
        <TextField
          label="JSON pointer"
          value={value.pointer}
          placeholder="/access_token"
          onChange={(pointer) => onChange({ ...value, pointer })}
        />
      )}
      {value.kind === "prefix_suffix" && (
        <>
          <TextField
            label="Starts after"
            value={value.prefix}
            onChange={(p) => onChange({ ...value, prefix: p })}
          />
          <TextField
            label="Ends before"
            value={value.suffix}
            onChange={(suffix) => onChange({ ...value, suffix })}
          />
        </>
      )}
      {value.kind !== "set_cookie_only" && (
        <>
          <TextField
            label="Send in header"
            value={value.header_name}
            onChange={(header_name) => onChange({ ...value, header_name })}
          />
          <TextField
            label="Value prefix"
            value={value.value_prefix}
            onChange={(value_prefix) => onChange({ ...value, value_prefix })}
          />
        </>
      )}
    </div>
  );
}

function ActionEditor({
  action,
  onChange,
}: {
  action: SessionAction;
  onChange: (a: SessionAction) => void;
}) {
  switch (action.kind) {
    case "use_cookie_jar":
      return (
        <span className="wb-muted" style={{ fontSize: "var(--text-xs)" }}>
          Adds the latest cookies that recorded responses from the request's host set.
        </span>
      );
    case "set_header":
    case "set_cookie":
      return (
        <div className="wb-row-wrap" style={{ gap: "var(--space-xs)" }}>
          <TextField
            label={action.kind === "set_header" ? "Header" : "Cookie"}
            value={action.name}
            onChange={(name) => onChange({ ...action, name })}
          />
          <TextField
            label="Value"
            value={action.value}
            onChange={(value) => onChange({ ...action, value })}
          />
        </div>
      );
    case "login_macro":
      return (
        <div className="wb-stack" style={{ gap: "var(--space-xs)" }}>
          <div className="wb-row-wrap" style={{ gap: "var(--space-xs)" }}>
            <TextField
              label="Session lost when status is (comma-separated)"
              value={action.check.invalid_statuses.join(", ")}
              onChange={(text) =>
                onChange({
                  ...action,
                  check: {
                    ...action.check,
                    invalid_statuses: text
                      .split(",")
                      .map((s) => Number.parseInt(s.trim(), 10))
                      .filter((n) => Number.isInteger(n) && n >= 100 && n <= 599),
                  },
                })
              }
            />
            <TextField
              label="…or the body matches regex"
              value={action.check.invalid_body_regex}
              placeholder="Please log in|session expired"
              onChange={(invalid_body_regex) =>
                onChange({ ...action, check: { ...action.check, invalid_body_regex } })
              }
            />
          </div>
          {action.steps.map((step, idx) => {
            const setStep = (patch: Partial<LoginStep>) =>
              onChange({
                ...action,
                steps: action.steps.map((s, i) => (i === idx ? { ...s, ...patch } : s)),
              });
            return (
              <div
                // biome-ignore lint/suspicious/noArrayIndexKey: steps are edited in place by position
                key={idx}
                className="pro-card wb-stack"
                style={{ padding: "var(--space-xs)", gap: "var(--space-xs)" }}
              >
                <div
                  className="wb-row-wrap"
                  style={{ gap: "var(--space-xs)", alignItems: "flex-end" }}
                >
                  <strong style={{ fontSize: "var(--text-xs)" }}>Step {idx + 1}</strong>
                  <label className="wb-field" style={{ width: 90 }}>
                    <span className="wb-muted" style={{ fontSize: "var(--text-xs)" }}>
                      Method
                    </span>
                    <input
                      className="wb-input mono"
                      value={step.method}
                      onChange={(e) => setStep({ method: e.target.value })}
                    />
                  </label>
                  <TextField
                    label="URL"
                    value={step.url}
                    placeholder="https://app.example/login"
                    onChange={(url) => setStep({ url })}
                  />
                  <button
                    type="button"
                    className="wb-btn wb-btn-xs wb-btn-ghost"
                    disabled={action.steps.length === 1}
                    onClick={() =>
                      onChange({ ...action, steps: action.steps.filter((_, i) => i !== idx) })
                    }
                  >
                    Remove step
                  </button>
                </div>
                <div className="wb-row-wrap" style={{ gap: "var(--space-xs)" }}>
                  <label className="wb-field" style={{ flex: 1 }}>
                    <span className="wb-muted" style={{ fontSize: "var(--text-xs)" }}>
                      Headers (one "Name: value" per line)
                    </span>
                    <textarea
                      className="wb-input mono"
                      rows={2}
                      defaultValue={headersToText(step.headers)}
                      onBlur={(e) => setStep({ headers: textToHeaders(e.target.value) })}
                    />
                  </label>
                  <label className="wb-field" style={{ flex: 1 }}>
                    <span className="wb-muted" style={{ fontSize: "var(--text-xs)" }}>
                      Body
                    </span>
                    <textarea
                      className="wb-input mono"
                      rows={2}
                      value={step.body}
                      onChange={(e) => setStep({ body: e.target.value })}
                    />
                  </label>
                </div>
                <ExtractorEditor
                  value={step.extractor}
                  onChange={(extractor) => setStep({ extractor })}
                />
              </div>
            );
          })}
          <div>
            <button
              type="button"
              className="wb-btn wb-btn-xs"
              disabled={action.steps.length >= 8}
              onClick={() => onChange({ ...action, steps: [...action.steps, newStep()] })}
            >
              Add step
            </button>
          </div>
        </div>
      );
  }
}

/** Workspace session handling rules, applied in order to scanner, intruder, repeater and
 * sequencer requests. */
export function SessionRulesPane() {
  const [rules, setRules] = useState<SessionRule[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [dirty, setDirty] = useState(false);
  const [notice, setNotice] = useState<{ tone: "ok" | "danger"; text: string } | null>(null);

  useEffect(() => {
    void invokeNative<SessionRule[]>("list_session_rules")
      .then((loaded) => {
        if (loaded) {
          setRules(loaded);
          setSelectedId(loaded[0]?.id ?? null);
        }
      })
      .catch((err) => setNotice({ tone: "danger", text: String(err) }));
  }, []);

  const selected = rules.find((r) => r.id === selectedId) ?? null;

  const update = (next: SessionRule[]) => {
    setRules(next);
    setDirty(true);
  };
  const patchSelected = (patch: Partial<SessionRule>) =>
    update(rules.map((r) => (r.id === selectedId ? { ...r, ...patch } : r)));

  const addRule = () => {
    const rule: SessionRule = {
      id: `rule-${Date.now()}`,
      name: `Rule ${rules.length + 1}`,
      enabled: true,
      tools: ["scanner", "intruder"],
      url_scope: "",
      actions: [{ kind: "use_cookie_jar" }],
    };
    update([...rules, rule]);
    setSelectedId(rule.id);
  };

  const move = (idx: number, delta: number) => {
    const target = idx + delta;
    if (target < 0 || target >= rules.length) return;
    const next = [...rules];
    const [rule] = next.splice(idx, 1);
    if (rule) next.splice(target, 0, rule);
    update(next);
  };

  const save = async () => {
    try {
      const saved = await invokeNative<SessionRule[]>("save_session_rules", { rules });
      if (saved === null) {
        setNotice({ tone: "danger", text: "Session rules are stored by the desktop app." });
        return;
      }
      setRules(saved);
      setDirty(false);
      setNotice({ tone: "ok", text: `Saved ${saved.length} session rule(s).` });
    } catch (err) {
      setNotice({ tone: "danger", text: String(err) });
    }
  };

  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div className="wb-toolbar">
        <div className="wb-toolbar-group">
          <strong style={{ fontSize: "var(--text-sm)" }}>Session handling rules</strong>
          <span className="wb-muted" style={{ fontSize: "var(--text-xs)" }}>
            Applied top to bottom before each matching request
          </span>
        </div>
        <div className="wb-toolbar-group">
          <button type="button" className="wb-btn" onClick={addRule}>
            Add rule
          </button>
          <button
            type="button"
            className="wb-btn wb-btn-primary"
            disabled={!dirty || !isTauriRuntime()}
            onClick={() => void save()}
          >
            Save
          </button>
        </div>
      </div>
      {notice && (
        <div style={{ padding: "var(--space-sm) var(--space-md) 0" }}>
          <RuneCallout
            tone={notice.tone}
            description={notice.text}
            onDismiss={() => setNotice(null)}
          />
        </div>
      )}
      {rules.length === 0 ? (
        <div className="wb-empty">
          <strong>No session handling rules</strong>
          <span>
            Rules keep scanner, intruder, repeater and sequencer requests logged in: add recorded
            cookies, set header or cookie values, or run a login macro when the session is lost.
          </span>
        </div>
      ) : (
        <div className="wb-split-master">
          <div className="wb-pane wb-pane-right-border">
            <div className="wb-scroll">
              <table className="wb-table">
                <thead>
                  <tr>
                    <th>#</th>
                    <th>On</th>
                    <th>Rule</th>
                    <th>Tools</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {rules.map((rule, idx) => (
                    <tr
                      key={rule.id}
                      className={rule.id === selectedId ? "selected" : ""}
                      onClick={() => setSelectedId(rule.id)}
                    >
                      <td className="mono">{idx + 1}</td>
                      <td>
                        <input
                          type="checkbox"
                          aria-label={`Enable ${rule.name}`}
                          checked={rule.enabled}
                          onClick={(e) => e.stopPropagation()}
                          onChange={(e) =>
                            update(
                              rules.map((r) =>
                                r.id === rule.id ? { ...r, enabled: e.target.checked } : r,
                              ),
                            )
                          }
                        />
                      </td>
                      <td>{rule.name}</td>
                      <td className="mono" style={{ fontSize: "var(--text-xs)" }}>
                        {rule.tools.join(", ")}
                      </td>
                      <td style={{ whiteSpace: "nowrap" }}>
                        <button
                          type="button"
                          className="wb-btn wb-btn-xs wb-btn-ghost"
                          aria-label="Move up"
                          disabled={idx === 0}
                          onClick={(e) => {
                            e.stopPropagation();
                            move(idx, -1);
                          }}
                        >
                          ↑
                        </button>
                        <button
                          type="button"
                          className="wb-btn wb-btn-xs wb-btn-ghost"
                          aria-label="Move down"
                          disabled={idx === rules.length - 1}
                          onClick={(e) => {
                            e.stopPropagation();
                            move(idx, 1);
                          }}
                        >
                          ↓
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
          <div className="wb-pane">
            {selected ? (
              <div
                className="wb-scroll wb-stack"
                style={{ padding: "var(--space-md)", gap: "var(--space-sm)" }}
              >
                <div
                  className="wb-row-wrap"
                  style={{ gap: "var(--space-xs)", alignItems: "flex-end" }}
                >
                  <TextField
                    label="Name"
                    mono={false}
                    value={selected.name}
                    onChange={(name) => patchSelected({ name })}
                  />
                  <button
                    type="button"
                    className="wb-btn wb-btn-danger"
                    onClick={() => {
                      update(rules.filter((r) => r.id !== selected.id));
                      setSelectedId(null);
                    }}
                  >
                    Delete rule
                  </button>
                </div>
                <div className="wb-row-wrap" style={{ gap: "var(--space-sm)" }}>
                  <span className="wb-muted" style={{ fontSize: "var(--text-xs)" }}>
                    Tools
                  </span>
                  {TOOLS.map((tool) => (
                    <label key={tool} style={{ fontSize: "var(--text-xs)" }}>
                      <input
                        type="checkbox"
                        checked={selected.tools.includes(tool)}
                        onChange={(e) =>
                          patchSelected({
                            tools: e.target.checked
                              ? [...selected.tools, tool]
                              : selected.tools.filter((t) => t !== tool),
                          })
                        }
                      />{" "}
                      {tool}
                    </label>
                  ))}
                </div>
                <TextField
                  label="URL scope (regex on the full URL; empty = every URL)"
                  value={selected.url_scope}
                  placeholder="^https://app\.example/"
                  onChange={(url_scope) => patchSelected({ url_scope })}
                />
                <strong style={{ fontSize: "var(--text-xs)" }}>Actions, in order</strong>
                {selected.actions.map((action, idx) => (
                  <div
                    // biome-ignore lint/suspicious/noArrayIndexKey: actions are edited in place by position
                    key={idx}
                    className="pro-card wb-stack"
                    style={{ padding: "var(--space-sm)", gap: "var(--space-xs)" }}
                  >
                    <div className="wb-toolbar-group" style={{ justifyContent: "space-between" }}>
                      <RuneBadge variant="subtle">{ACTION_LABELS[action.kind]}</RuneBadge>
                      <button
                        type="button"
                        className="wb-btn wb-btn-xs wb-btn-ghost"
                        onClick={() =>
                          patchSelected({
                            actions: selected.actions.filter((_, i) => i !== idx),
                          })
                        }
                      >
                        Remove
                      </button>
                    </div>
                    <ActionEditor
                      action={action}
                      onChange={(next) =>
                        patchSelected({
                          actions: selected.actions.map((a, i) => (i === idx ? next : a)),
                        })
                      }
                    />
                  </div>
                ))}
                <div className="wb-row-wrap" style={{ gap: "var(--space-xs)" }}>
                  {(Object.keys(ACTION_LABELS) as SessionAction["kind"][]).map((kind) => (
                    <button
                      key={kind}
                      type="button"
                      className="wb-btn wb-btn-xs"
                      onClick={() =>
                        patchSelected({ actions: [...selected.actions, newAction(kind)] })
                      }
                    >
                      + {ACTION_LABELS[kind]}
                    </button>
                  ))}
                </div>
              </div>
            ) : (
              <div className="wb-empty">
                <span>Select a rule to edit it.</span>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
