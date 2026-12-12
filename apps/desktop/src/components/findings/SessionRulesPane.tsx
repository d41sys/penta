import { useEffect, useState } from "react";
import { invokeNative, isTauriRuntime } from "../../lib/ipc";
import { notify } from "../../lib/notify";
import { RuneBadge } from "../RunePrimitives";
import {
  Button,
  Checkbox,
  Field,
  Select,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeaderCell,
  TableRow,
  TextArea,
  TextInput,
} from "../ui";

/** Mirrors `penta_proxy::session_rules` (serde shapes). */
type SessionRuleTool = "scanner" | "intruder" | "repeater" | "sequencer";

type TokenExtractor =
  | { kind: "set_cookie_only" }
  | { kind: "json_pointer"; pointer: string; header_name: string; value_prefix: string }
  | {
      kind: "prefix_suffix";
      prefix: string;
      suffix: string;
      header_name: string;
      value_prefix: string;
    };

interface LoginStep {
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
    <Field label={label} style={{ flex: 1, minWidth: 140 }}>
      {(control) => (
        <TextInput
          {...control}
          mono={mono}
          value={value}
          placeholder={placeholder}
          onChange={(e) => onChange(e.target.value)}
        />
      )}
    </Field>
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
      <div className="wb-field">
        <span className="wb-field-label">Token from response</span>
        <Select
          label="Token from response"
          value={value.kind}
          options={[
            { value: "set_cookie_only", label: "Cookies only (Set-Cookie)" },
            { value: "json_pointer", label: "JSON pointer" },
            { value: "prefix_suffix", label: "Text between delimiters" },
          ]}
          onChange={(kind) => {
            onChange(
              kind === "set_cookie_only"
                ? { kind }
                : kind === "json_pointer"
                  ? { kind, pointer: "/token", header_name: header, value_prefix: prefix }
                  : { kind, prefix: "", suffix: "", header_name: header, value_prefix: prefix },
            );
          }}
        />
      </div>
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
                  <Field
                    label={`<span className="wb-muted" style={{ fontSize: "var(--text-xs)" }}> Method </span>`}
                    style={{ width: 90 }}
                  >
                    {(control) => (
                      <TextInput
                        {...control}
                        mono
                        value={step.method}
                        onChange={(e) => setStep({ method: e.target.value })}
                      />
                    )}
                  </Field>
                  <TextField
                    label="URL"
                    value={step.url}
                    placeholder="https://app.example/login"
                    onChange={(url) => setStep({ url })}
                  />
                  <Button
                    size="sm"
                    variant="ghost"
                    disabled={action.steps.length === 1}
                    onClick={() =>
                      onChange({ ...action, steps: action.steps.filter((_, i) => i !== idx) })
                    }
                  >
                    Remove step
                  </Button>
                </div>
                <div className="wb-row-wrap" style={{ gap: "var(--space-xs)" }}>
                  <Field label='Headers (one "Name: value" per line)' style={{ flex: 1 }}>
                    {(control) => (
                      <TextArea
                        {...control}
                        rows={2}
                        defaultValue={headersToText(step.headers)}
                        onBlur={(e) => setStep({ headers: textToHeaders(e.target.value) })}
                      />
                    )}
                  </Field>
                  <Field label="Body" style={{ flex: 1 }}>
                    {(control) => (
                      <TextArea
                        {...control}
                        rows={2}
                        value={step.body}
                        onChange={(e) => setStep({ body: e.target.value })}
                      />
                    )}
                  </Field>
                </div>
                <ExtractorEditor
                  value={step.extractor}
                  onChange={(extractor) => setStep({ extractor })}
                />
              </div>
            );
          })}
          <div>
            <Button
              size="sm"
              disabled={action.steps.length >= 8}
              onClick={() => onChange({ ...action, steps: [...action.steps, newStep()] })}
            >
              Add step
            </Button>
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

  useEffect(() => {
    void invokeNative<SessionRule[]>("list_session_rules")
      .then((loaded) => {
        if (loaded) {
          setRules(loaded);
          setSelectedId(loaded[0]?.id ?? null);
        }
      })
      .catch((err) => notify(String(err), "error"));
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
        notify("Session rules are stored by the desktop app.", "error");
        return;
      }
      setRules(saved);
      setDirty(false);
      notify(`Saved ${saved.length} session rule(s).`, "info");
    } catch (err) {
      notify(String(err), "error");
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
          <Button onClick={addRule}>Add rule</Button>
          <Button
            variant="primary"
            disabled={!dirty || !isTauriRuntime()}
            onClick={() => void save()}
          >
            Save
          </Button>
        </div>
      </div>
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
              <Table>
                <TableHead>
                  <TableRow>
                    <TableHeaderCell>#</TableHeaderCell>
                    <TableHeaderCell>On</TableHeaderCell>
                    <TableHeaderCell>Rule</TableHeaderCell>
                    <TableHeaderCell>Tools</TableHeaderCell>
                    <TableHeaderCell />
                  </TableRow>
                </TableHead>
                <TableBody>
                  {rules.map((rule, idx) => (
                    <TableRow
                      key={rule.id}
                      className={rule.id === selectedId ? "selected" : ""}
                      onClick={() => setSelectedId(rule.id)}
                    >
                      <TableCell className="mono">{idx + 1}</TableCell>
                      <TableCell>
                        <Checkbox
                          aria-label={`Enable ${rule.name}`}
                          checked={rule.enabled}
                          isolate
                          onChange={(enabled) =>
                            update(rules.map((r) => (r.id === rule.id ? { ...r, enabled } : r)))
                          }
                        />
                      </TableCell>
                      <TableCell>{rule.name}</TableCell>
                      <TableCell className="mono" style={{ fontSize: "var(--text-xs)" }}>
                        {rule.tools.join(", ")}
                      </TableCell>
                      <TableCell style={{ whiteSpace: "nowrap" }}>
                        <Button
                          size="sm"
                          variant="ghost"
                          aria-label="Move up"
                          disabled={idx === 0}
                          onClick={(e) => {
                            e.stopPropagation();
                            move(idx, -1);
                          }}
                        >
                          ↑
                        </Button>
                        <Button
                          size="sm"
                          variant="ghost"
                          aria-label="Move down"
                          disabled={idx === rules.length - 1}
                          onClick={(e) => {
                            e.stopPropagation();
                            move(idx, 1);
                          }}
                        >
                          ↓
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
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
                  <Button
                    variant="danger"
                    onClick={() => {
                      update(rules.filter((r) => r.id !== selected.id));
                      setSelectedId(null);
                    }}
                  >
                    Delete rule
                  </Button>
                </div>
                <div className="wb-row-wrap" style={{ gap: "var(--space-sm)" }}>
                  <span className="wb-muted" style={{ fontSize: "var(--text-xs)" }}>
                    Tools
                  </span>
                  {TOOLS.map((tool) => (
                    <Checkbox
                      key={tool}
                      checked={selected.tools.includes(tool)}
                      onChange={(on) =>
                        patchSelected({
                          tools: on
                            ? [...selected.tools, tool]
                            : selected.tools.filter((t) => t !== tool),
                        })
                      }
                    >
                      {tool}
                    </Checkbox>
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
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() =>
                          patchSelected({
                            actions: selected.actions.filter((_, i) => i !== idx),
                          })
                        }
                      >
                        Remove
                      </Button>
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
                    <Button
                      size="sm"
                      key={kind}
                      onClick={() =>
                        patchSelected({ actions: [...selected.actions, newAction(kind)] })
                      }
                    >
                      + {ACTION_LABELS[kind]}
                    </Button>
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
