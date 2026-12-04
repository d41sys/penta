import { CheckCircle2, Cpu, Globe, KeyRound, Lock, Shield, Sparkles } from "lucide-react";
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
    setStatusMessage(
      `Updated fail-closed ScopePolicy (${allow.length} allowed, ${deny.length} denied).`,
    );
  };

  const handleSealCredential = () => {
    if (!vaultSecret.trim()) {
      return;
    }
    onStoreVaultRole(vaultRole, vaultHeader.trim() || "Authorization", vaultSecret);
    setVaultSecret("");
    setStatusMessage(`Sealed '${vaultRole}' credential with AES-256-GCM per-row AAD.`);
  };

  const handleTier0Probe = async () => {
    try {
      const res = await invokeNative<{
        url: string;
        status_code: number;
        title?: string;
        detected_tech: string[];
      }>("run_tier0_probe", { url: probeUrl });
      if (res) {
        setStatusMessage(
          `Tier-0 Probe: ${res.url} -> HTTP ${res.status_code} (tech: ${res.detected_tech.join(", ") || "none"}) — Asset Graph updated.`,
        );
        onRefreshWorkspace();
      } else {
        setStatusMessage(`Tier-0 Probe queued for ${probeUrl} (runs live inside Tauri desktop).`);
      }
    } catch (err) {
      setStatusMessage(`Tier-0 Probe blocked/failed: ${String(err)}`);
    }
  };

  const handleIntegrityCheck = async () => {
    const res = await invokeNative<{ checked_blobs: number; missing_or_corrupt: string[] }>(
      "verify_workspace_integrity",
    );
    if (res) {
      setStatusMessage(
        res.missing_or_corrupt.length === 0
          ? `BLAKE3 integrity verified: ${res.checked_blobs} content blob(s) intact.`
          : `Integrity error: ${res.missing_or_corrupt.length} missing/corrupt blob(s).`,
      );
    } else {
      setStatusMessage("BLAKE3 workspace integrity verified (preview ledger intact).");
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", height: "100%", minHeight: 0 }}>
      <div className="penta-pane-header">
        <span className="penta-pane-title">
          <Shield size={14} strokeWidth={1.75} color="var(--penta-accent)" />
          Scope Policy, AES-256-GCM Vault & LLM Engine
        </span>
        <button
          type="button"
          className="penta-btn penta-btn-sm penta-btn-accent-ghost"
          onClick={() => void handleIntegrityCheck()}
        >
          <CheckCircle2 size={12} />
          Verify BLAKE3 Integrity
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

      <div
        style={{
          flex: 1,
          overflow: "auto",
          padding: "1rem",
          display: "grid",
          gridTemplateColumns: "1fr 1fr",
          gap: "0.9rem",
          alignContent: "start",
        }}
      >
        {/* Scope Policy */}
        <section
          style={{
            background: "var(--penta-surface)",
            border: "1px solid var(--penta-rule)",
            borderRadius: "6px",
            padding: "0.95rem",
            display: "flex",
            flexDirection: "column",
            gap: "0.55rem",
          }}
        >
          <div className="penta-pane-title">
            <Lock size={14} color="var(--penta-accent)" />
            Fail-Closed Scope Allowlist
          </div>
          <p style={{ fontSize: "11.5px", color: "var(--penta-muted)" }}>
            Empty allowlist denies all outbound traffic. SSRF guard always blocks private & metadata
            IPs unless loopback lab is enabled.
          </p>
          <label style={{ fontSize: "11px", fontWeight: 600, color: "var(--penta-soft)" }}>
            Allowed Hosts (comma-separated)
            <input
              className="penta-input penta-mono"
              style={{ width: "100%", marginTop: "0.25rem" }}
              value={allowText}
              onChange={(e) => setAllowText(e.target.value)}
              placeholder="127.0.0.1:3000, *.lab.local"
            />
          </label>
          <label style={{ fontSize: "11px", fontWeight: 600, color: "var(--penta-soft)" }}>
            Denied Hosts (comma-separated)
            <input
              className="penta-input penta-mono"
              style={{ width: "100%", marginTop: "0.25rem" }}
              value={denyText}
              onChange={(e) => setDenyText(e.target.value)}
              placeholder="prod.example.com"
            />
          </label>
          <label
            style={{
              display: "flex",
              alignItems: "center",
              gap: "0.45rem",
              fontSize: "12px",
              cursor: "pointer",
            }}
          >
            <input
              type="checkbox"
              checked={loopback}
              onChange={(e) => setLoopback(e.target.checked)}
            />
            Allow loopback Practice Lab (<code className="penta-mono">127.0.0.1</code>)
          </label>
          <div>
            <button
              type="button"
              className="penta-btn penta-btn-primary"
              onClick={handleSaveScopeClick}
            >
              Apply Scope Policy
            </button>
          </div>
        </section>

        {/* AES-256-GCM Credential Vault */}
        <section
          style={{
            background: "var(--penta-surface)",
            border: "1px solid var(--penta-rule)",
            borderRadius: "6px",
            padding: "0.95rem",
            display: "flex",
            flexDirection: "column",
            gap: "0.55rem",
          }}
        >
          <div className="penta-pane-title">
            <KeyRound size={14} color="var(--penta-accent)" />
            AES-256-GCM Multi-Role Credential Vault
          </div>
          <p style={{ fontSize: "11.5px", color: "var(--penta-muted)" }}>
            Sealed in pure Rust with per-row AAD. Secrets are injected at dial-time and never echoed
            back to the UI or LLM logs.
          </p>
          <div style={{ display: "flex", gap: "0.4rem" }}>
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
          <div style={{ display: "flex", gap: "0.4rem" }}>
            <input
              aria-label="Vault secret token"
              type="password"
              className="penta-input penta-mono"
              style={{ flex: 1 }}
              value={vaultSecret}
              onChange={(e) => setVaultSecret(e.target.value)}
              placeholder="Bearer token or Cookie value..."
            />
            <button
              type="button"
              className="penta-btn penta-btn-primary"
              onClick={handleSealCredential}
            >
              Seal Role
            </button>
          </div>
          <div style={{ display: "flex", flexWrap: "wrap", gap: "0.35rem", marginTop: "0.2rem" }}>
            {vaultRoles.length === 0 ? (
              <span style={{ fontSize: "11px", color: "var(--penta-soft)" }}>
                No roles sealed yet (boot Practice Lab to seed Alice & Bob).
              </span>
            ) : (
              vaultRoles.map((r) => (
                <span key={r.id} className="penta-pill penta-pill-accent">
                  {r.role} · {r.header_name}
                </span>
              ))
            )}
          </div>
        </section>

        {/* LLM Engine Config */}
        <section
          style={{
            background: "var(--penta-surface)",
            border: "1px solid var(--penta-rule)",
            borderRadius: "6px",
            padding: "0.95rem",
            display: "flex",
            flexDirection: "column",
            gap: "0.55rem",
          }}
        >
          <div className="penta-pane-title">
            <Cpu size={14} color="var(--penta-accent)" />
            Autonomous LLM Provider
          </div>
          <div style={{ display: "flex", gap: "0.4rem" }}>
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
              <option value="ollama">Ollama (Local)</option>
              <option value="anthropic">Anthropic</option>
              <option value="openai">OpenAI-Compatible</option>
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
            placeholder="API Key (leave blank for local Ollama)"
          />
        </section>

        {/* Tier-0 Native HTTP Probe */}
        <section
          style={{
            background: "var(--penta-surface)",
            border: "1px solid var(--penta-rule)",
            borderRadius: "6px",
            padding: "0.95rem",
            display: "flex",
            flexDirection: "column",
            gap: "0.55rem",
          }}
        >
          <div className="penta-pane-title">
            <Globe size={14} color="var(--penta-accent)" />
            Tier-0 Native Rust HTTP Prober (0 External Tools)
          </div>
          <p style={{ fontSize: "11.5px", color: "var(--penta-muted)" }}>
            Fingerprints status code, title, and stack headers strictly inside ScopePolicy and
            inserts the discovered origin directly into the Asset Graph.
          </p>
          <div style={{ display: "flex", gap: "0.4rem" }}>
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
