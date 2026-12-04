import { useEffect, useState } from "react";
import { invokeNative } from "../lib/ipc";
import type { LlmConfig, VaultRoleItem } from "../lib/types";
import { FindingsBlockIcon, VaultLockIcon, VerifySealIcon } from "./PentaIcons";
import { ProSelect } from "./ProSelect";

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
  const [integrityStatus, setIntegrityStatus] = useState<string | null>(null);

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
      const msg =
        res.missing_or_corrupt.length === 0
          ? `Verified ${res.checked_blobs} blobs cleanly.`
          : `${res.missing_or_corrupt.length} blob mismatch(es) detected.`;
      setIntegrityStatus(msg);
      setStatusMessage(
        res.missing_or_corrupt.length === 0
          ? `BLAKE3 integrity check passed (${res.checked_blobs} blobs verified).`
          : `Integrity mismatch on ${res.missing_or_corrupt.length} blob(s).`,
      );
    } else {
      setIntegrityStatus("Desktop runtime required");
      setStatusMessage("BLAKE3 workspace integrity check runs inside Penta.app.");
    }
  };

  return (
    <div className="pro-settings-wrap">
      <div className="pro-settings-inner">
        {statusMessage && (
          <div
            className="wb-banner"
            style={{ borderRadius: 8, border: "1px solid var(--border-subtle)" }}
          >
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

        <section>
          <div className="pro-section-head">
            <h2 className="pro-section-title">Target Scope</h2>
            <p className="pro-section-desc">
              Empty allowlists fail closed. Private RFC-1918 and cloud metadata ranges stay blocked
              at DNS resolution time.
            </p>
          </div>
          <div className="pro-card">
            <div className="pro-row pro-row-stack">
              <div className="pro-row-meta">
                <label htmlFor="penta-scope-allow" className="pro-row-label">
                  Allowed hosts
                </label>
                <span className="pro-row-hint">
                  Comma-separated hosts, ports, or wildcards authorized for active testing.
                </span>
              </div>
              <input
                id="penta-scope-allow"
                className="wb-input mono"
                value={allowText}
                onChange={(e) => setAllowText(e.target.value)}
                placeholder="127.0.0.1:3000, *.target.local"
              />
            </div>

            <div className="pro-row pro-row-stack">
              <div className="pro-row-meta">
                <label htmlFor="penta-scope-deny" className="pro-row-label">
                  Denied hosts
                </label>
                <span className="pro-row-hint">
                  Explicit exclusions that always override allowlist rules.
                </span>
              </div>
              <input
                id="penta-scope-deny"
                className="wb-input mono"
                value={denyText}
                onChange={(e) => setDenyText(e.target.value)}
                placeholder="prod.example.com, billing.target.local"
              />
            </div>

            <div className="pro-row">
              <div className="pro-row-meta">
                <span className="pro-row-label">Allow loopback target</span>
                <span className="pro-row-hint">
                  Permit requests to <code className="penta-inline-code">127.0.0.1</code> for local
                  targets and the Practice Lab.
                </span>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={loopback}
                aria-label="Allow loopback target"
                className={`pro-switch ${loopback ? "checked" : ""}`}
                onClick={() => setLoopback((prev) => !prev)}
              >
                <span className="pro-switch-thumb" />
              </button>
            </div>

            <div className="pro-row-footer">
              <span className="pro-row-hint mono">
                <FindingsBlockIcon
                  size={13}
                  strokeWidth={1.6}
                  style={{ display: "inline", verticalAlign: "-2px", marginRight: 6 }}
                />
                {scopeHosts.length} allowed, {denyHosts.length} denied
              </span>
              <button
                type="button"
                className="wb-btn wb-btn-primary"
                onClick={handleSaveScopeClick}
              >
                Save scope
              </button>
            </div>
          </div>
        </section>

        <section>
          <div className="pro-section-head">
            <h2 className="pro-section-title">Credential Vault</h2>
            <p className="pro-section-desc">
              Sealed in Rust with AES-256-GCM per-row AAD and injected at dial time for Role Diff.
            </p>
          </div>
          <div className="pro-card">
            <div className="pro-row">
              <div className="pro-row-meta">
                <span className="pro-row-label">Role &amp; header</span>
                <span className="pro-row-hint">Identity slot and HTTP header name to inject.</span>
              </div>
              <div className="pro-row-control pro-row-control-fixed">
                <ProSelect
                  ariaLabel="Vault role"
                  value={vaultRole}
                  options={[
                    { value: "user_a", label: "UserA" },
                    { value: "user_b", label: "UserB" },
                    { value: "admin", label: "Admin" },
                    { value: "anon", label: "Anon" },
                  ]}
                  onChange={setVaultRole}
                />
                <input
                  aria-label="Vault header name"
                  className="wb-input mono"
                  style={{ flex: 1, minWidth: 0 }}
                  value={vaultHeader}
                  onChange={(e) => setVaultHeader(e.target.value)}
                  placeholder="Authorization"
                />
              </div>
            </div>

            <div className="pro-row">
              <div className="pro-row-meta">
                <span className="pro-row-label">Secret token</span>
                <span className="pro-row-hint">
                  Bearer token or Cookie value (never stored plaintext).
                </span>
              </div>
              <div className="pro-row-control pro-row-control-fixed">
                <input
                  aria-label="Vault secret token"
                  type="password"
                  className="wb-input mono"
                  style={{ flex: 1, minWidth: 0 }}
                  value={vaultSecret}
                  onChange={(e) => setVaultSecret(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") {
                      handleSealCredential();
                    }
                  }}
                  placeholder="Bearer eyJ…"
                />
                <button
                  type="button"
                  className="wb-btn wb-btn-primary"
                  disabled={!vaultSecret.trim()}
                  onClick={handleSealCredential}
                >
                  <VaultLockIcon size={12} strokeWidth={1.6} />
                  Seal role
                </button>
              </div>
            </div>

            <div className="pro-row">
              <span className="pro-row-label">Sealed roles</span>
              <div
                className="pro-row-control"
                style={{ flexWrap: "wrap", justifyContent: "flex-end" }}
              >
                {vaultRoles.length === 0 ? (
                  <span className="pro-row-hint">No roles sealed in this workspace</span>
                ) : (
                  vaultRoles.map((r) => (
                    <span key={r.id} className="wb-pill accent mono">
                      {r.role} ({r.header_name})
                    </span>
                  ))
                )}
              </div>
            </div>
          </div>
        </section>

        <section>
          <div className="pro-section-head">
            <h2 className="pro-section-title">Autonomous Agent</h2>
            <p className="pro-section-desc">
              LLM backend for the scoped tool-calling loop. Supports local Ollama or any
              OpenAI/Anthropic-compatible endpoint.
            </p>
          </div>
          <div className="pro-card">
            <div className="pro-row">
              <div className="pro-row-meta">
                <span className="pro-row-label">Provider &amp; model</span>
                <span className="pro-row-hint">Select runtime preset and model identifier.</span>
              </div>
              <div className="pro-row-control pro-row-control-fixed">
                <ProSelect
                  ariaLabel="LLM Provider"
                  value={llmConfig.provider}
                  options={[
                    { value: "ollama", label: "Ollama (local)" },
                    { value: "anthropic", label: "Anthropic" },
                    { value: "openai", label: "OpenAI compatible" },
                  ]}
                  onChange={(p) => {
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
                />
                <input
                  aria-label="LLM Model"
                  className="wb-input mono"
                  style={{ flex: 1, minWidth: 0 }}
                  value={llmConfig.model}
                  onChange={(e) => onChangeLlmConfig({ ...llmConfig, model: e.target.value })}
                />
              </div>
            </div>

            <div className="pro-row">
              <div className="pro-row-meta">
                <span className="pro-row-label">Endpoint URL</span>
                <span className="pro-row-hint">Chat completions or messages API endpoint.</span>
              </div>
              <input
                aria-label="LLM Base URL"
                className="wb-input mono pro-row-control-fixed"
                value={llmConfig.baseUrl}
                onChange={(e) => onChangeLlmConfig({ ...llmConfig, baseUrl: e.target.value })}
              />
            </div>

            <div className="pro-row">
              <div className="pro-row-meta">
                <span className="pro-row-label">API key</span>
                <span className="pro-row-hint">Optional for local Ollama instances.</span>
              </div>
              <input
                aria-label="LLM API Key"
                type="password"
                className="wb-input mono pro-row-control-fixed"
                value={llmConfig.apiKey}
                onChange={(e) => onChangeLlmConfig({ ...llmConfig, apiKey: e.target.value })}
                placeholder="Blank for local Ollama"
              />
            </div>
          </div>
        </section>

        <section>
          <div className="pro-section-head">
            <h2 className="pro-section-title">Workspace Storage</h2>
            <p className="pro-section-desc">
              SQLite WAL database, FTS5 traffic index, notes, and BLAKE3 content-addressed capture
              blobs stored on disk.
            </p>
          </div>
          <div className="pro-card">
            <div className="pro-row">
              <div className="pro-row-meta">
                <span className="pro-row-label">Directory</span>
                <span className="pro-row-hint">Local engagement workspace path.</span>
              </div>
              <code
                className="penta-inline-code"
                style={{ maxWidth: "60%", overflow: "hidden", textOverflow: "ellipsis" }}
              >
                {workspaceDir}
              </code>
            </div>

            <div className="pro-row">
              <div className="pro-row-meta">
                <span className="pro-row-label">BLAKE3 blob integrity</span>
                <span className="pro-row-hint">
                  {integrityStatus ??
                    "Verify all captured blobs against their cryptographic digests."}
                </span>
              </div>
              <button type="button" className="wb-btn" onClick={() => void handleIntegrityCheck()}>
                <VerifySealIcon size={13} strokeWidth={1.6} />
                Verify integrity
              </button>
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}
