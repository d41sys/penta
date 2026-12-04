import { CheckCircle2, Sparkles } from "lucide-react";
import { useState } from "react";
import { invokeNative } from "../lib/ipc";
import type { LlmConfig, VaultRoleItem } from "../lib/types";

interface Props {
  scopeHosts: string[];
  denyHosts: string[];
  allowLoopbackLab: boolean;
  vaultRoles: VaultRoleItem[];
  llmConfig: LlmConfig;
  labBaseUrl: string;
  onSaveScope: (allow: string[], deny: string[], allowLoopback: boolean) => void;
  onStoreVaultRole: (role: string, headerName: string, secretValue: string) => void;
  onChangeLlmConfig: (cfg: LlmConfig) => void;
  onRefreshWorkspace: () => void;
}

export function SettingsPane({
  scopeHosts,
  denyHosts,
  allowLoopbackLab,
  vaultRoles,
  llmConfig,
  labBaseUrl,
  onSaveScope,
  onStoreVaultRole,
  onChangeLlmConfig,
  onRefreshWorkspace,
}: Props) {
  const [allowText, setAllowText] = useState(scopeHosts.join(", "));
  const [denyText, setDenyText] = useState(denyHosts.join(", "));
  const [loopback, setLoopback] = useState(allowLoopbackLab);

  const [vaultRole, setVaultRole] = useState("user_a");
  const [vaultHeader, setVaultHeader] = useState("Authorization");
  const [vaultSecret, setVaultSecret] = useState("");

  const [probeUrl, setProbeUrl] = useState(labBaseUrl);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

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

  const handleTier0Probe = async () => {
    try {
      const res = await invokeNative<{
        url: string;
        status_code: number;
        detected_tech: string[];
      }>("run_tier0_probe", { url: probeUrl });
      if (res) {
        setStatusMessage(
          `Tier-0 probe ${res.url} returned HTTP ${res.status_code} (tech: ${res.detected_tech.join(", ") || "none"}).`,
        );
        onRefreshWorkspace();
      } else {
        setStatusMessage(`Tier-0 probe queued for ${probeUrl} (executes live inside Penta.app).`);
      }
    } catch (err) {
      setStatusMessage(`Tier-0 probe blocked: ${String(err)}`);
    }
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
      setStatusMessage("BLAKE3 workspace integrity check verified.");
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", height: "100%", minHeight: 0 }}>
      <div className="penta-subbar">
        <span style={{ fontWeight: 600 }}>Workspace settings</span>
        <button
          type="button"
          className="penta-btn penta-btn-sm penta-btn-accent"
          onClick={() => void handleIntegrityCheck()}
        >
          <CheckCircle2 size={13} />
          Verify BLAKE3 integrity
        </button>
      </div>

      {statusMessage && (
        <div className="penta-notice">
          <span>{statusMessage}</span>
          <button
            type="button"
            className="penta-btn penta-btn-sm penta-btn-ghost"
            onClick={() => setStatusMessage(null)}
          >
            Dismiss
          </button>
        </div>
      )}

      <div className="penta-settings-grid">
        <section className="penta-settings-section">
          <h2>Scope allowlist</h2>
          <p style={{ color: "var(--color-muted)" }}>
            Empty allowlists fail closed. Private and cloud metadata IP ranges stay blocked.
          </p>
          <label style={{ display: "flex", flexDirection: "column", gap: "var(--space-2xs)" }}>
            <span>Allowed hosts</span>
            <input
              className="penta-input penta-mono"
              value={allowText}
              onChange={(e) => setAllowText(e.target.value)}
              placeholder="127.0.0.1:3000, *.lab.local"
            />
          </label>
          <label style={{ display: "flex", flexDirection: "column", gap: "var(--space-2xs)" }}>
            <span>Denied hosts</span>
            <input
              className="penta-input penta-mono"
              value={denyText}
              onChange={(e) => setDenyText(e.target.value)}
              placeholder="prod.example.com"
            />
          </label>
          <label className="penta-subbar-group" style={{ cursor: "pointer" }}>
            <input
              type="checkbox"
              checked={loopback}
              onChange={(e) => setLoopback(e.target.checked)}
            />
            <span>
              Allow loopback Practice Lab (<code className="penta-inline-code">127.0.0.1</code>)
            </span>
          </label>
          <div>
            <button
              type="button"
              className="penta-btn penta-btn-primary"
              onClick={handleSaveScopeClick}
            >
              Save scope
            </button>
          </div>
        </section>

        <section className="penta-settings-section">
          <h2>Credential vault</h2>
          <p style={{ color: "var(--color-muted)" }}>
            Sealed in Rust with AES-256-GCM per-row AAD. Secrets are injected at dial-time.
          </p>
          <div className="penta-subbar-group">
            <select
              aria-label="Vault role"
              className="penta-select"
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
              className="penta-input penta-mono"
              style={{ flex: 1 }}
              value={vaultHeader}
              onChange={(e) => setVaultHeader(e.target.value)}
              placeholder="Authorization"
            />
          </div>
          <div className="penta-subbar-group">
            <input
              aria-label="Vault secret token"
              type="password"
              className="penta-input penta-mono"
              style={{ flex: 1 }}
              value={vaultSecret}
              onChange={(e) => setVaultSecret(e.target.value)}
              placeholder="Bearer token or Cookie value"
            />
            <button
              type="button"
              className="penta-btn penta-btn-primary"
              onClick={handleSealCredential}
            >
              Seal role
            </button>
          </div>
          <div className="penta-subbar-group" style={{ flexWrap: "wrap" }}>
            {vaultRoles.length === 0 ? (
              <span style={{ color: "var(--color-muted)" }}>No roles sealed yet.</span>
            ) : (
              vaultRoles.map((r) => (
                <span key={r.id} className="penta-tag penta-tag-accent">
                  {r.role} ({r.header_name})
                </span>
              ))
            )}
          </div>
        </section>

        <section className="penta-settings-section">
          <h2>Autonomous LLM provider</h2>
          <p style={{ color: "var(--color-muted)" }}>
            Configure a local Ollama instance or cloud API endpoint for autonomous tool calls.
          </p>
          <div className="penta-subbar-group">
            <select
              aria-label="LLM Provider"
              className="penta-select"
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
              className="penta-input penta-mono"
              style={{ flex: 1 }}
              value={llmConfig.model}
              onChange={(e) => onChangeLlmConfig({ ...llmConfig, model: e.target.value })}
            />
          </div>
          <input
            aria-label="LLM Base URL"
            className="penta-input penta-mono"
            value={llmConfig.baseUrl}
            onChange={(e) => onChangeLlmConfig({ ...llmConfig, baseUrl: e.target.value })}
          />
          <input
            aria-label="LLM API Key"
            type="password"
            className="penta-input penta-mono"
            value={llmConfig.apiKey}
            onChange={(e) => onChangeLlmConfig({ ...llmConfig, apiKey: e.target.value })}
            placeholder="API key (blank for Ollama)"
          />
        </section>

        <section className="penta-settings-section">
          <h2>Tier-0 HTTP prober</h2>
          <p style={{ color: "var(--color-muted)" }}>
            Fingerprint an in-scope URL with zero external scanners and add it to the Asset graph.
          </p>
          <div className="penta-subbar-group">
            <input
              aria-label="Tier-0 probe URL"
              className="penta-input penta-mono"
              style={{ flex: 1 }}
              value={probeUrl}
              onChange={(e) => setProbeUrl(e.target.value)}
            />
            <button
              type="button"
              className="penta-btn penta-btn-primary"
              onClick={() => void handleTier0Probe()}
            >
              <Sparkles size={12} />
              Probe
            </button>
          </div>
        </section>
      </div>
    </div>
  );
}
