import { useEffect, useId, useRef, useState } from "react";
import { invokeNative } from "../../lib/ipc";
import {
  describeRewriteAction,
  describeRewriteMatcher,
  draftFromRule,
  EMPTY_REWRITE_DRAFT,
  isPatternKind,
  moveRewriteRule,
  REWRITE_ACTION_KINDS,
  type RewriteActionKind,
  type RewriteRuleDraft,
  ruleFromDraft,
  sortRewriteRules,
} from "../../lib/rewriteRules";
import {
  REWRITE_BUILTIN_VARIABLES,
  type RewriteVariableRow,
  validateRewriteVariables,
} from "../../lib/rewriteVariables";
import type { RewriteRuleItem } from "../../lib/types";
import { AddIcon, CloseIcon, TrashBinMinimalisticIcon } from "../PentaIcons";
import { ProSelect } from "../ProSelect";
import { RuneCallout } from "../RunePrimitives";
import {
  Button,
  Checkbox,
  Field,
  IconButton,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeaderCell,
  TableRow,
  TextInput,
} from "../ui";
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
          <Button
            size="sm"
            onClick={() => edit([...rows, { key: nextKey.current++, name: "", value: "" }])}
          >
            <AddIcon size={13} />
            Add variable
          </Button>
          <Button size="sm" variant="primary" disabled={!dirty} onClick={() => void handleSave()}>
            Save variables
          </Button>
        </div>
      </div>
      {rows.length > 0 && (
        <Table>
          <TableHead>
            <TableRow>
              <TableHeaderCell>Name</TableHeaderCell>
              <TableHeaderCell>Value</TableHeaderCell>
              <TableHeaderCell />
            </TableRow>
          </TableHead>
          <TableBody>
            {rows.map((row) => (
              <TableRow key={row.key}>
                <TableCell>
                  <TextInput
                    mono
                    aria-label="Variable name"
                    style={{ width: "100%" }}
                    value={row.name}
                    placeholder="api_key"
                    onChange={(e) =>
                      edit(
                        rows.map((r) => (r.key === row.key ? { ...r, name: e.target.value } : r)),
                      )
                    }
                  />
                </TableCell>
                <TableCell>
                  <TextInput
                    mono
                    aria-label={`Value of ${row.name || "variable"}`}
                    style={{ width: "100%" }}
                    value={row.value}
                    onChange={(e) =>
                      edit(
                        rows.map((r) => (r.key === row.key ? { ...r, value: e.target.value } : r)),
                      )
                    }
                  />
                </TableCell>
                <TableCell>
                  <Button
                    size="sm"
                    variant="ghost"
                    aria-label={`Remove variable ${row.name}`}
                    onClick={() => edit(rows.filter((r) => r.key !== row.key))}
                  >
                    <TrashBinMinimalisticIcon size={13} />
                  </Button>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
      {error && (
        <span role="alert" style={{ fontSize: "var(--text-2xs)", color: "var(--danger)" }}>
          {error}
        </span>
      )}
    </section>
  );
}

/** Rule editor state, owned by InterceptPane so an open dialog survives switching sub-tabs. */
export function useRewriteRuleForm() {
  const [editorDraft, setEditorDraft] = useState<RewriteRuleDraft | null>(null);
  return { editorDraft, setEditorDraft };
}

function RewriteRuleDialog({
  draft,
  setDraft,
  rules,
  placeholders,
  onSave,
}: {
  draft: RewriteRuleDraft;
  setDraft: (draft: RewriteRuleDraft | null) => void;
  rules: RewriteRuleItem[];
  placeholders: string;
  onSave: (rule: RewriteRuleItem) => void;
}) {
  const titleId = useId();
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const update = (patch: Partial<RewriteRuleDraft>) => setDraft({ ...draft, ...patch });
  const close = () => setDraft(null);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        setDraft(null);
      }
    };
    window.addEventListener("keydown", onKeyDown, true);
    return () => window.removeEventListener("keydown", onKeyDown, true);
  }, [setDraft]);

  const save = async () => {
    let rule: RewriteRuleItem;
    try {
      rule = ruleFromDraft(draft, rules, `rule-${Date.now()}`);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      return;
    }
    setSaving(true);
    try {
      await invokeNative("validate_rewrite_rule_draft", { rule });
    } catch (e) {
      setError(String(e));
      setSaving(false);
      return;
    }
    setSaving(false);
    onSave(rule);
    setDraft(null);
  };

  const pattern = isPatternKind(draft.kind);
  const targetLabel = pattern ? (draft.literal ? "Match text" : "Match regex") : "Header name";
  const valueLabel =
    draft.kind === "set_status"
      ? "Status code"
      : pattern
        ? "Replace with (empty removes)"
        : "Header value";
  const hint: Partial<Record<RewriteActionKind, string>> = {
    replace_header_regex:
      "Runs over each header line as 'Name: value', repeats included. An empty result removes the line.",
    replace_first_line:
      "Runs over 'METHOD /path HTTP/1.1' for requests and 'HTTP/1.1 200 OK' for responses.",
    replace_path_regex: "Runs over the path and query of the request.",
    replace_body_regex: "Runs over text bodies; compressed responses are unpacked first.",
  };

  return (
    <div
      className="wb-modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby={titleId}
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) close();
      }}
    >
      <div className="wb-modal" style={{ width: "min(640px, 100%)", maxHeight: "86vh" }}>
        <div className="rune-dialog-head">
          <h2 id={titleId} style={{ fontSize: "var(--text-md)", fontWeight: 600, margin: 0 }}>
            {draft.id ? "Edit match & replace rule" : "Add match & replace rule"}
          </h2>
          <IconButton
            icon={<CloseIcon size={14} />}
            aria-label="Close rule editor"
            onClick={close}
          />
        </div>
        <div
          style={{
            display: "grid",
            gridTemplateColumns: "140px 1fr",
            alignItems: "center",
            gap: "var(--space-xs) var(--space-sm)",
            padding: "var(--space-md)",
            overflow: "auto",
          }}
        >
          <Field label="Name" style={{ display: "contents" }}>
            {(control) => (
              <TextInput
                {...control}
                value={draft.name}
                onChange={(e) => update({ name: e.target.value })}
              />
            )}
          </Field>
          <span>Enabled</span>
          <Checkbox checked={draft.enabled} onChange={(enabled) => update({ enabled })}>
            Apply this rule
          </Checkbox>
          <span>Phase</span>
          <ProSelect
            ariaLabel="Rewrite phase"
            value={draft.phase}
            options={[
              { value: "request", label: "Request" },
              { value: "response", label: "Response" },
              { value: "both", label: "Both" },
            ]}
            onChange={(phase) => update({ phase })}
          />
          <Field label="Host regex" style={{ display: "contents" }}>
            {(control) => (
              <TextInput
                {...control}
                mono
                value={draft.hostRegex}
                placeholder="any host"
                onChange={(e) => update({ hostRegex: e.target.value })}
              />
            )}
          </Field>
          <Field label="Method" style={{ display: "contents" }}>
            {(control) => (
              <TextInput
                {...control}
                mono
                value={draft.method}
                placeholder="any method"
                onChange={(e) => update({ method: e.target.value })}
              />
            )}
          </Field>
          <Field label="Path regex" style={{ display: "contents" }}>
            {(control) => (
              <TextInput
                {...control}
                mono
                value={draft.pathRegex}
                placeholder="any path"
                onChange={(e) => update({ pathRegex: e.target.value })}
              />
            )}
          </Field>
          <Field label="Response status" style={{ display: "contents" }}>
            {(control) => (
              <TextInput
                {...control}
                mono
                value={draft.statusCode}
                placeholder="any status (responses only)"
                onChange={(e) => update({ statusCode: e.target.value })}
              />
            )}
          </Field>
          <span>Action</span>
          <ProSelect
            ariaLabel="Rewrite action kind"
            value={draft.kind}
            options={REWRITE_ACTION_KINDS.map(({ kind, label }) => ({ value: kind, label }))}
            onChange={(kind) => update({ kind })}
          />
          {draft.kind !== "set_status" && (
            <Field label={targetLabel} style={{ display: "contents" }}>
              {(control) => (
                <TextInput
                  {...control}
                  mono
                  value={draft.target}
                  onChange={(e) => update({ target: e.target.value })}
                />
              )}
            </Field>
          )}
          {draft.kind !== "remove_header" && (
            <Field label={valueLabel} style={{ display: "contents" }}>
              {(control) => (
                <TextInput
                  {...control}
                  mono
                  value={draft.value}
                  onChange={(e) => update({ value: e.target.value })}
                />
              )}
            </Field>
          )}
          {pattern && (
            <>
              <span>Match mode</span>
              <Checkbox checked={draft.literal} onChange={(literal) => update({ literal })}>
                Literal text (no regex, no $1 groups)
              </Checkbox>
            </>
          )}
        </div>
        <div
          className="mono"
          style={{
            padding: "0 var(--space-md)",
            fontSize: "var(--text-2xs)",
            color: "var(--ink-muted)",
          }}
        >
          {hint[draft.kind] ?? ""} Placeholders: {placeholders}.
        </div>
        <div
          style={{
            display: "flex",
            flexDirection: "column",
            gap: "var(--space-sm)",
            padding: "var(--space-md)",
          }}
        >
          {error && <RuneCallout tone="danger" title="Rule not saved" description={error} />}
          <div className="wb-toolbar-group" style={{ justifyContent: "flex-end" }}>
            <Button onClick={close}>Cancel</Button>
            <Button variant="primary" disabled={saving} onClick={() => void save()}>
              Save rule
            </Button>
          </div>
        </div>
      </div>
    </div>
  );
}

export function RewriteRulesTab({
  editorDraft,
  setEditorDraft,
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
  const [variableNames, setVariableNames] = useState<string[]>([]);
  const [problems, setProblems] = useState<string[]>([]);
  const placeholders = [...variableNames, ...REWRITE_BUILTIN_VARIABLES]
    .map((n) => `{{${n}}}`)
    .join(" ");
  const ordered = sortRewriteRules(rewriteRules);

  useEffect(() => {
    if (rewriteRules.length === 0) {
      setProblems([]);
      return;
    }
    invokeNative<string[]>("rewrite_rule_problems")
      .then((list) => setProblems(list ?? []))
      .catch((e) => setProblems([String(e)]));
  }, [rewriteRules]);

  const move = (id: string, direction: -1 | 1) => {
    for (const changed of moveRewriteRule(rewriteRules, id, direction)) {
      onUpsertRewriteRule(changed);
    }
  };

  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <RewriteVariablesSection showNotice={showNotice} onNamesChange={setVariableNames} />
      <div
        className="wb-toolbar-group"
        style={{
          padding: "var(--space-sm) var(--space-md)",
          borderBottom: "1px solid var(--border-subtle)",
          justifyContent: "space-between",
        }}
      >
        <span style={{ fontSize: "var(--text-xs)", color: "var(--ink-muted)" }}>
          Rules run top to bottom on every proxied message they match.
        </span>
        <Button variant="primary" onClick={() => setEditorDraft({ ...EMPTY_REWRITE_DRAFT })}>
          <AddIcon size={14} />
          Add rule
        </Button>
      </div>
      {problems.length > 0 && (
        <div style={{ padding: "var(--space-sm) var(--space-md)" }}>
          <RuneCallout
            tone="warn"
            title="Some saved rules are not applied"
            description={
              <ul style={{ margin: 0, paddingLeft: "var(--space-md)" }}>
                {problems.map((p) => (
                  <li key={p}>{p}</li>
                ))}
              </ul>
            }
          />
        </div>
      )}

      {ordered.length === 0 ? (
        <div className="wb-empty">
          <strong>No match & replace rules</strong>
          <span>
            Add a rule to rewrite headers, the first line, the path or the body in flight.
          </span>
        </div>
      ) : (
        <div className="wb-scroll">
          <Table>
            <TableHead>
              <TableRow>
                <TableHeaderCell>On</TableHeaderCell>
                <TableHeaderCell>Rule</TableHeaderCell>
                <TableHeaderCell>Phase</TableHeaderCell>
                <TableHeaderCell>Match</TableHeaderCell>
                <TableHeaderCell>Action</TableHeaderCell>
                <TableHeaderCell />
              </TableRow>
            </TableHead>
            <TableBody>
              {ordered.map((rule, index) => (
                <TableRow key={rule.id}>
                  <TableCell>
                    <Checkbox
                      aria-label={`Enable rule ${rule.name}`}
                      checked={rule.enabled}
                      onChange={(enabled) => onUpsertRewriteRule({ ...rule, enabled })}
                    />
                  </TableCell>
                  <TableCell style={{ fontWeight: 500 }}>{rule.name}</TableCell>
                  <TableCell>{rule.phase}</TableCell>
                  <TableCell className="mono">{describeRewriteMatcher(rule.matcher)}</TableCell>
                  <TableCell className="mono">
                    {rule.actions.map(describeRewriteAction).join("; ")}
                  </TableCell>
                  <TableCell style={{ whiteSpace: "nowrap" }}>
                    <Button
                      size="sm"
                      variant="ghost"
                      aria-label={`Move rule ${rule.name} up`}
                      disabled={index === 0}
                      onClick={() => move(rule.id, -1)}
                    >
                      ↑
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      aria-label={`Move rule ${rule.name} down`}
                      disabled={index === ordered.length - 1}
                      onClick={() => move(rule.id, 1)}
                    >
                      ↓
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      aria-label={`Edit rule ${rule.name}`}
                      onClick={() => setEditorDraft(draftFromRule(rule))}
                    >
                      Edit
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      aria-label={`Delete rule ${rule.name}`}
                      onClick={() => onDeleteRewriteRule(rule.id)}
                    >
                      <TrashBinMinimalisticIcon size={13} />
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
      {editorDraft && (
        <RewriteRuleDialog
          draft={editorDraft}
          setDraft={setEditorDraft}
          rules={rewriteRules}
          placeholders={placeholders}
          onSave={(rule) => {
            onUpsertRewriteRule(rule);
            showNotice(`Saved match & replace rule "${rule.name}".`, "info");
          }}
        />
      )}
    </div>
  );
}
