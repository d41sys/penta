import { useEffect, useMemo, useRef, useState } from "react";
import type { UiLocale } from "../lib/appearance";
import { tr } from "../lib/i18n";
import { invokeNative } from "../lib/ipc";
import type { ApprovalRuleItem, PendingApproval } from "../lib/types";
import { CodeViewer } from "./CodeViewer";
import { CloseIcon, ShieldCheckIcon, ShieldWarningIcon } from "./PentaIcons";
import { RuneBadge, RuneCallout } from "./RunePrimitives";

interface Props {
  approval: PendingApproval | null;
  locale?: UiLocale;
  onApprove: () => void;
  onDeny: () => void;
  onAlwaysAllowSaved?: (prefix: string) => void;
}

export type AlwaysAllowPrefixResult =
  | { eligible: true; prefix: string; binary: string; reason: null }
  | { eligible: false; prefix: null; binary: string | null; reason: string };

interface AlwaysAllowCheckPayload {
  eligible: boolean;
  prefix?: string | null;
  reason?: string | null;
}

/**
 * Mirrors Rust `crates/penta-policy/src/approval_rules.rs::ALWAYS_ALLOW_DENYLIST`
 * so the UI provides immediate fail-closed feedback even before the native check resolves.
 */
export const ALWAYS_ALLOW_DENYLIST: ReadonlySet<string> = new Set([
  "sh",
  "bash",
  "zsh",
  "dash",
  "fish",
  "pwsh",
  "powershell",
  "cmd",
  "cmd.exe",
  "python",
  "python3",
  "perl",
  "ruby",
  "node",
  "deno",
  "bun",
  "php",
  "lua",
  "env",
  "sudo",
  "su",
  "doas",
  "xargs",
  "find",
  "chmod",
  "chown",
  "rm",
  "dd",
  "mkfs",
  "sqlmap",
  "msfconsole",
  "msfvenom",
  "hydra",
  "medusa",
  "nmap",
  "masscan",
  "docker",
  "podman",
  "kubectl",
  "ssh",
  "scp",
  "nc",
  "ncat",
  "socat",
]);

const COMPOUND_SHELL_RE = /[|&;><`\r\n]|\$\(/;

function tokenizeSimpleArgv(command: string): string[] | null {
  const tokens: string[] = [];
  let current = "";
  let quote: "'" | '"' | null = null;
  let escaping = false;

  for (let i = 0; i < command.length; i++) {
    const ch = command[i] ?? "";
    if (escaping) {
      current += ch;
      escaping = false;
      continue;
    }
    if (ch === "\\" && quote !== "'") {
      escaping = true;
      continue;
    }
    if (quote !== null) {
      if (ch === quote) {
        quote = null;
      } else {
        current += ch;
      }
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }
    if (/\s/.test(ch)) {
      if (current.length > 0) {
        tokens.push(current);
        current = "";
      }
      continue;
    }
    current += ch;
  }

  if (quote !== null || escaping) {
    return null;
  }
  if (current.length > 0) {
    tokens.push(current);
  }
  return tokens;
}

export function extractSafeCommandPrefix(cmd: string): AlwaysAllowPrefixResult {
  const trimmed = cmd.trim();
  if (!trimmed) {
    return {
      eligible: false,
      prefix: null,
      binary: null,
      reason: "Command is empty.",
    };
  }
  if (COMPOUND_SHELL_RE.test(trimmed)) {
    return {
      eligible: false,
      prefix: null,
      binary: null,
      reason:
        "Compound shell syntax (pipelines, chains, redirects, or subshells) cannot be auto-allowed.",
    };
  }
  const tokens = tokenizeSimpleArgv(trimmed);
  if (!tokens || tokens.length === 0) {
    return {
      eligible: false,
      prefix: null,
      binary: null,
      reason: "Shell syntax could not be parsed safely (unclosed quote or escape).",
    };
  }
  const first = tokens[0] ?? "";
  if (first.startsWith("$") || first.includes("=")) {
    return {
      eligible: false,
      prefix: null,
      binary: null,
      reason: "Dynamic variable or inline environment prefixes cannot be auto-allowed.",
    };
  }
  const binary = first.split(/[\\/]/).pop()?.trim().toLowerCase() ?? "";
  if (!binary) {
    return {
      eligible: false,
      prefix: null,
      binary: null,
      reason: "Executable name could not be determined.",
    };
  }
  if (ALWAYS_ALLOW_DENYLIST.has(binary)) {
    return {
      eligible: false,
      prefix: null,
      binary,
      reason: `Binary '${binary}' is on the always-allow denylist and always requires explicit review.`,
    };
  }
  const prefix = tokens.slice(0, 2).join(" ");
  return {
    eligible: true,
    prefix,
    binary,
    reason: null,
  };
}

const FOCUSABLE_SELECTOR =
  'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

export function ApprovalModal({
  approval,
  locale = "en",
  onApprove,
  onDeny,
  onAlwaysAllowSaved,
}: Props) {
  const dialogRef = useRef<HTMLDivElement | null>(null);
  const cancelBtnRef = useRef<HTMLButtonElement | null>(null);
  const onDenyRef = useRef(onDeny);
  onDenyRef.current = onDeny;

  const isOpen = approval !== null;
  const commandPreview = approval?.commandPreview ?? "";
  const localPrefixCheck = useMemo(
    () => extractSafeCommandPrefix(commandPreview),
    [commandPreview],
  );
  const [nativePrefixCheck, setNativePrefixCheck] = useState<AlwaysAllowPrefixResult | null>(null);
  const [savingRule, setSavingRule] = useState(false);
  const [ruleError, setRuleError] = useState<string | null>(null);

  useEffect(() => {
    setNativePrefixCheck(null);
    setRuleError(null);
    setSavingRule(false);
    if (!isOpen || !commandPreview) {
      return;
    }
    let active = true;
    void (async () => {
      try {
        const res = await invokeNative<AlwaysAllowCheckPayload>("check_always_allow_prefix", {
          command: commandPreview,
        });
        if (!active || !res) {
          return;
        }
        if (res.eligible && res.prefix) {
          setNativePrefixCheck({
            eligible: true,
            prefix: res.prefix,
            binary: localPrefixCheck.binary ?? res.prefix.split(/\s+/)[0] ?? "",
            reason: null,
          });
        } else {
          setNativePrefixCheck({
            eligible: false,
            prefix: null,
            binary: localPrefixCheck.binary,
            reason:
              res.reason ??
              localPrefixCheck.reason ??
              "Command prefix is blocked by always-allow denylist.",
          });
        }
      } catch {
        // Keep conservative local evaluation if native check is unavailable.
      }
    })();
    return () => {
      active = false;
    };
  }, [isOpen, commandPreview, localPrefixCheck.binary, localPrefixCheck.reason]);

  useEffect(() => {
    if (!isOpen || typeof document === "undefined") {
      return;
    }
    const previousFocus =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;
    // Fail-closed: focus Cancel by default so accidental Enter/Space denies the intrusive action.
    cancelBtnRef.current?.focus();

    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onDenyRef.current();
        return;
      }
      if (e.key !== "Tab") {
        return;
      }
      const container = dialogRef.current;
      if (!container) {
        return;
      }
      const focusable = Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR));
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (!first || !last) {
        e.preventDefault();
        return;
      }
      const active = document.activeElement;
      if (e.shiftKey) {
        if (active === first || !container.contains(active)) {
          e.preventDefault();
          last.focus();
        }
      } else if (active === last || !container.contains(active)) {
        e.preventDefault();
        first.focus();
      }
    };

    window.addEventListener("keydown", handleKeyDown);
    return () => {
      window.removeEventListener("keydown", handleKeyDown);
      previousFocus?.focus();
    };
  }, [isOpen]);

  if (!approval) {
    return null;
  }

  // Fail-closed: if either local check or native check rejects, disallow always-allow.
  const effectiveCheck: AlwaysAllowPrefixResult =
    nativePrefixCheck && !nativePrefixCheck.eligible
      ? nativePrefixCheck
      : !localPrefixCheck.eligible
        ? localPrefixCheck
        : (nativePrefixCheck ?? localPrefixCheck);

  const handleAlwaysAllow = async () => {
    if (!effectiveCheck.eligible || savingRule) {
      return;
    }
    setSavingRule(true);
    setRuleError(null);
    const prefix = effectiveCheck.prefix;
    try {
      await invokeNative<ApprovalRuleItem>("upsert_approval_rule", {
        id: `apr-${Date.now()}`,
        name: `Always allow ${prefix}`,
        enabled: true,
        matchKind: "argv_prefix",
        pattern: prefix,
        action: "allow",
      });
      onAlwaysAllowSaved?.(prefix);
      onApprove();
    } catch (err) {
      setRuleError(String(err));
    } finally {
      setSavingRule(false);
    }
  };

  return (
    <div
      ref={dialogRef}
      className="wb-modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="approval-title"
      aria-describedby="approval-summary approval-reason"
    >
      <div className="wb-modal">
        <div className="rune-dialog-head">
          <div className="wb-toolbar-group">
            <ShieldWarningIcon size={17} style={{ color: "var(--sem-warn)" }} />
            <h2 id="approval-title" style={{ fontSize: "var(--text-md)", fontWeight: 600 }}>
              {tr(locale, "approval.title")}
            </h2>
          </div>
          <button
            type="button"
            className="wb-term-icon-btn"
            aria-label={tr(locale, "approval.closeDialog")}
            onClick={onDeny}
          >
            <CloseIcon size={14} />
          </button>
        </div>

        <div className="rune-dialog-body">
          <div
            id="approval-summary"
            className="wb-toolbar-group"
            style={{ justifyContent: "space-between" }}
          >
            <p style={{ fontSize: "var(--text-sm)", color: "var(--ink-primary)" }}>
              {approval.actionSummary}
            </p>
            <RuneBadge variant="warn">{approval.risk}</RuneBadge>
          </div>

          <CodeViewer
            code={approval.commandPreview}
            language="bash"
            label={tr(locale, "approval.commandPreview")}
            showLineNumbers={false}
          />

          <p
            id="approval-reason"
            style={{ fontSize: "var(--text-xs)", color: "var(--ink-secondary)" }}
          >
            {approval.reason}
          </p>

          {effectiveCheck.eligible ? (
            <div
              className="wb-toolbar-group"
              style={{
                fontSize: "var(--text-xs)",
                color: "var(--ink-secondary)",
                gap: "var(--space-xs)",
              }}
            >
              <ShieldCheckIcon size={14} style={{ color: "var(--sem-ok)", flexShrink: 0 }} />
              <span>{tr(locale, "approval.alwaysAllowReady")}</span>
              <code className="penta-inline-code">{effectiveCheck.prefix}</code>
            </div>
          ) : (
            <RuneCallout
              tone="warn"
              title={tr(locale, "approval.alwaysAllowBlockedTitle")}
              description={effectiveCheck.reason}
            />
          )}

          {ruleError && (
            <RuneCallout
              tone="danger"
              description={ruleError}
              onDismiss={() => setRuleError(null)}
            />
          )}
        </div>

        <div className="rune-dialog-footer" style={{ flexWrap: "wrap", gap: "var(--space-xs)" }}>
          <button ref={cancelBtnRef} type="button" className="wb-btn wb-btn-ghost" onClick={onDeny}>
            {tr(locale, "action.cancel")}
          </button>
          <button
            type="button"
            className="wb-btn"
            disabled={!effectiveCheck.eligible || savingRule}
            aria-label={
              effectiveCheck.eligible
                ? `${tr(locale, "approval.alwaysAllowPrefix")}: ${effectiveCheck.prefix}`
                : `${tr(locale, "approval.alwaysAllowPrefix")} (${effectiveCheck.reason})`
            }
            title={
              effectiveCheck.eligible
                ? `${tr(locale, "approval.alwaysAllowPrefix")}: ${effectiveCheck.prefix}`
                : effectiveCheck.reason
            }
            onClick={() => void handleAlwaysAllow()}
          >
            <ShieldCheckIcon size={13} />
            {savingRule
              ? tr(locale, "approval.savingRule")
              : effectiveCheck.eligible
                ? `${tr(locale, "approval.alwaysAllowPrefix")} (${effectiveCheck.prefix})`
                : tr(locale, "approval.alwaysAllowPrefix")}
          </button>
          <button type="button" className="wb-btn wb-btn-primary" onClick={onApprove}>
            {tr(locale, "approval.pasteToTerminal")}
          </button>
        </div>
      </div>
    </div>
  );
}
