import { CheckCircle2 } from "lucide-react";
import { useEffect, useState } from "react";
import { invokeNative } from "../lib/ipc";
import type { LlmConfig, VaultRoleItem } from "../lib/types";

interface Props {
  scopeHosts: string[];
  denyHosts: string[];
  allowLoopbackLab: boolean;
  vaultRoles: VaultRoleItem[];
  llmConfig: LlmConfig;
  workspaceDir: string;
  onSaveScope: (allow: string[], deny: string[], allowLoopback: boolean) => void;
  onStoreVaultRole: (role: string, headerName: string, secretValue: string) => void;
  onChangeLlmConfig: (cfg: LlmConfig) => void;
}

export function SettingsPane({
  scopeHosts,
  denyHosts,
  allowLoopbackLab,
  vaultRoles,
  llmConfig,
  workspaceDir,
  onSaveScope,
  onStoreVaultRole,
  onChangeLlmConfig,
}: Props) {
  const [allowText, setAllowText] = useState(scopeHosts.join(", "));
  const [denyText, setDenyText] = useState(denyHosts.join(", "));
  const [loopback, setLoopback] = useState(allowLoopbackLab);

  const [vaultRole, setVaultRole] = useState("user_a");
  const [vaultHeader, setVaultHeader] = useState("Authorization");
  const [vaultSecret, setVaultSecret] = useState("");
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  useEffect(() => {
    setAllowText(scopeHosts.join(", "));
    setDenyText(denyHosts.join(", "));
    setLoopback(allowLoopbackLab);
  }, [scopeHosts, denyHosts, allowLoopbackLab]);

  const handleSaveScopeClick = () => {
    const allow = allowText
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const deny = denyText
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    onSaveScope(allow, deny, loopback);
    setStatusMessage(`Scope updated (${allow.length} allowed, ${deny.length} denied).`);
  };

  const handleSealCredential = () => {
    if (!vaultSecret.trim()) {
      return;
    }
    onStoreVaultRole(vaultRole, vaultHeader.trim() || "Authorization", vaultSecret);
    setVaultSecret("");
    setStatusMessage(`Sealed ${vaultRole} credential with AES-256-GCM.`);
  };

  const handleIntegrityCheck = async () => {
    const res = await invokeNative<{ checked_blobs: number; missing_or_corrupt: string[] }>(
      "verify_workspace_integrity",
    );
    if (res) {
      setStatusMessage(
        res.missing_or_corrupt.length === 0
          ? `BLAKE3 integrity check passed (${res.checked_blobs} blobs verified).`
          : `Integrity mismatch on ${res.missing_or_corrupt.length} blob(s).`,
      );
    } else {
      setStatusMessage("BLAKE3 workspace integrity check runs inside Penta.app.");
    }
  };

  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div className="wb-toolbar">
        <span className="wb-toolbar-title">Settings</span>
        <button type="button" className="wb-btn" onClick={() => void handleIntegrityCheck()}>
          <CheckCircle2 size={12} />
          Verify BLAKE3 integrity
        </button>
      </div>

      {statusMessage && (
        <div className="wb-banner">
          <span>{statusMessage}</span>
          <button
            type="button"
            className="wb-btn wb-btn-xs wb-btn-ghost"
            onClick={() => setStatusMessage(null)}
          >
            Dismiss
          </button>
        </div>
      )}

      <div className="wb-settings-grid">
        <section className="wb-settings-cell">
          <h2 style={{ fontSize: "var(--text-md)", fontWeight: 600 }}>Scope allowlist</h2>
          <p style={{ fontSize: "var(--text-xs)", color: "var(--ink-muted)" }}>
            Empty allowlists fail closed. Private and cloud metadata IP ranges stay blocked.
          </p>
          <label className="wb-field">
            <span>Allowed hosts</span>
            <input
              className="wb-input mono"
              value={allowText}
              onChange={(e) => setAllowText(e.target.value)}
              placeholder="127.0.0.1:3000, *.target.local"
            />
          </label>
          <label className="wb-field">
            <span>Denied hosts</span>
            <input
              className="wb-input mono"
              value={denyText}
              onChange={(e) => setDenyText(e.target.value)}
              placeholder="prod.example.com"
            />
          </label>
          <label
            className="wb-toolbar-group"
            style={{ cursor: "pointer", fontSize: "var(--text-xs)" }}
          >
            <input
              type="checkbox"
              checked={loopback}
              onChange={(e) => setLoopback(e.target.checked)}
            />
            <span>
              Allow loopback target (<code className="penta-inline-code">127.0.0.1</code>)
            </span>
          </label>
          <div>
            <button type="button" className="wb-btn wb-btn-primary" onClick={handleSaveScopeClick}>
              Save scope
            </button>
          </div>
        </section>

        <section className="wb-settings-cell">
          <h2 style={{ fontSize: "var(--text-md)", fontWeight: 600 }}>Credential vault</h2>
          <p style={{ fontSize: "var(--text-xs)", color: "var(--ink-muted)" }}>
            Sealed in Rust with AES-256-GCM per-row AAD and injected at dial-time for Role Diff.
          </p>
          <div className="wb-toolbar-group">
            <select
              aria-label="Vault role"
              className="wb-select"
              value={vaultRole}
              onChange={(e) => setVaultRole(e.target.value)}
            >
              <option value="user_a">UserA</option>
              <option value="user_b">UserB</option>
              <option value="admin">Admin</option>
              <option value="anon">Anon</option>
            </select>
            <input
              aria-label="Vault header name"
              className="wb-input mono"
              style={{ flex: 1 }}
              value={vaultHeader}
              onChange={(e) => setVaultHeader(e.target.value)}
              placeholder="Authorization"
            />
          </div>
          <div className="wb-toolbar-group">
            <input
              aria-label="Vault secret token"
              type="password"
              className="wb-input mono"
              style={{ flex: 1 }}
              value={vaultSecret}
              onChange={(e) => setVaultSecret(e.target.value)}
              placeholder="Bearer token or Cookie value"
            />
            <button type="button" className="wb-btn wb-btn-primary" onClick={handleSealCredential}>
              Seal role
            </button>
          </div>
          <div className="wb-toolbar-group" style={{ flexWrap: "wrap" }}>
            {vaultRoles.length === 0 ? (
              <span style={{ fontSize: "var(--text-xs)", color: "var(--ink-muted)" }}>
                No roles sealed in this workspace.
              </span>
            ) : (
              vaultRoles.map((r) => (
                <span key={r.id} className="wb-pill accent mono">
                  {r.role} ({r.header_name})
                </span>
              ))
            )}
          </div>
        </section>

        <section className="wb-settings-cell">
          <h2 style={{ fontSize: "var(--text-md)", fontWeight: 600 }}>LLM provider</h2>
          <p style={{ fontSize: "var(--text-xs)", color: "var(--ink-muted)" }}>
            Used by the Autonomous Agent tool loop (Ollama local or OpenAI/Anthropic compatible).
          </p>
          <div className="wb-toolbar-group">
            <select
              aria-label="LLM Provider"
              className="wb-select"
              value={llmConfig.provider}
              onChange={(e) => {
                const p = e.target.value as LlmConfig["provider"];
                const defaults =
                  p === "anthropic"
                    ? {
                        baseUrl: "https://api.anthropic.com/v1/messages",
                        model: "claude-sonnet-4-20250514",
                      }
                    : p === "ollama"
                      ? {
                          baseUrl: "http://127.0.0.1:11434/v1/chat/completions",
                          model: "llama3.1",
                        }
                      : {
                          baseUrl: "https://api.openai.com/v1/chat/completions",
                          model: "gpt-4o",
                        };
                onChangeLlmConfig({ ...llmConfig, provider: p, ...defaults });
              }}
            >
              <option value="ollama">Ollama (local)</option>
              <option value="anthropic">Anthropic</option>
              <option value="openai">OpenAI compatible</option>
            </select>
            <input
              aria-label="LLM Model"
              className="wb-input mono"
              style={{ flex: 1 }}
              value={llmConfig.model}
              onChange={(e) => onChangeLlmConfig({ ...llmConfig, model: e.target.value })}
            />
          </div>
          <input
            aria-label="LLM Base URL"
            className="wb-input mono"
            value={llmConfig.baseUrl}
            onChange={(e) => onChangeLlmConfig({ ...llmConfig, baseUrl: e.target.value })}
          />
          <input
            aria-label="LLM API Key"
            type="password"
            className="wb-input mono"
            value={llmConfig.apiKey}
            onChange={(e) => onChangeLlmConfig({ ...llmConfig, apiKey: e.target.value })}
            placeholder="API key (blank for local Ollama)"
          />
        </section>

        <section className="wb-settings-cell">
          <h2 style={{ fontSize: "var(--text-md)", fontWeight: 600 }}>Workspace storage</h2>
          <p style={{ fontSize: "var(--text-xs)", color: "var(--ink-muted)" }}>
            SQLite WAL database, FTS5 traffic index, notes, and BLAKE3 content-addressed blobs are
            stored locally on disk.
          </p>
          <div className="wb-field">
            <span>Workspace directory</span>
            <code className="penta-inline-code" style={{ padding: "5px 8px", display: "block" }}>
              {workspaceDir}
            </code>
          </div>
        </section>
      </div>
    </div>
  );
}
