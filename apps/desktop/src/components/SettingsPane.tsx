import { useEffect, useState } from "react";
import {
  ACCENT_PRESETS,
  type AppearanceConfig,
  type CornerStyle,
  type CursorShape,
  DEFAULT_APPEARANCE,
  type LayoutStyle,
  type LoaderStyle,
  type UiDensity,
} from "../lib/appearance";
import { invokeNative } from "../lib/ipc";
import type { LlmConfig, VaultRoleItem } from "../lib/types";
import { LockKeyholeIcon, RefreshIcon, ShieldCheckIcon, VerifiedCheckIcon } from "./PentaIcons";
import { PentaSpinner } from "./PentaSpinner";
import { ProSelect } from "./ProSelect";
import { RuneBadge, RuneCallout, RuneSwitch } from "./RunePrimitives";

const CURSOR_OPTIONS: Array<{ value: CursorShape; label: string }> = [
  { value: "block", label: "Block" },
  { value: "bar", label: "Bar" },
  { value: "underline", label: "Underline" },
];

interface Props {
  appearance: AppearanceConfig;
  onChangeAppearance: (next: AppearanceConfig) => void;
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
  appearance,
  onChangeAppearance,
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
          <RuneCallout
            tone="ok"
            description={statusMessage}
            onDismiss={() => setStatusMessage(null)}
          />
        )}

        <section>
          <div className="pro-section-head">
            <h2 className="pro-section-title">Appearance</h2>
            <p className="pro-section-desc">
              Customize window chrome, accent, spacing density, and live terminal rendering. Changes
              apply immediately and persist across restarts.
            </p>
          </div>
          <div className="pro-card">
            <div className="pro-row">
              <div className="pro-row-meta">
                <span className="pro-row-label">Theme</span>
                <span className="pro-row-hint">Dark Glass or warm Kami light surfaces.</span>
              </div>
              <div className="wb-seg">
                {(
                  [
                    { id: "dark", label: "Dark Glass" },
                    { id: "light", label: "Kami Light" },
                  ] as const
                ).map((t) => (
                  <button
                    key={t.id}
                    type="button"
                    className={`wb-seg-btn ${appearance.theme === t.id ? "active" : ""}`}
                    onClick={() => onChangeAppearance({ ...appearance, theme: t.id })}
                  >
                    {t.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="pro-row">
              <div className="pro-row-meta">
                <span className="pro-row-label">Accent color</span>
                <span className="pro-row-hint">Focus rings, block icons, and terminal cursor.</span>
              </div>
              <fieldset className="pro-swatch-row" aria-label="Accent color">
                {ACCENT_PRESETS.map((preset) => (
                  <button
                    key={preset.id}
                    type="button"
                    aria-pressed={appearance.accent === preset.id}
                    aria-label={preset.label}
                    title={preset.label}
                    className={`pro-swatch ${preset.id} ${appearance.accent === preset.id ? "active" : ""}`}
                    onClick={() => onChangeAppearance({ ...appearance, accent: preset.id })}
                  />
                ))}
              </fieldset>
            </div>

            <div className="pro-row">
              <div className="pro-row-meta">
                <span className="pro-row-label">Layout style</span>
                <span className="pro-row-hint">
                  Floating rounded islands or edge-to-edge flush panes.
                </span>
              </div>
              <div className="wb-seg">
                {(
                  [
                    { id: "islands", label: "Islands" },
                    { id: "flush", label: "Flush" },
                  ] as Array<{ id: LayoutStyle; label: string }>
                ).map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    className={`wb-seg-btn ${appearance.layout === item.id ? "active" : ""}`}
                    onClick={() => onChangeAppearance({ ...appearance, layout: item.id })}
                  >
                    {item.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="pro-row">
              <div className="pro-row-meta">
                <span className="pro-row-label">Density</span>
                <span className="pro-row-hint">Controls toolbar height and panel spacing.</span>
              </div>
              <div className="wb-seg">
                {(
                  [
                    { id: "compact", label: "Compact" },
                    { id: "default", label: "Default" },
                    { id: "comfortable", label: "Comfortable" },
                  ] as Array<{ id: UiDensity; label: string }>
                ).map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    className={`wb-seg-btn ${appearance.density === item.id ? "active" : ""}`}
                    onClick={() => onChangeAppearance({ ...appearance, density: item.id })}
                  >
                    {item.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="pro-row">
              <div className="pro-row-meta">
                <span className="pro-row-label">Corners</span>
                <span className="pro-row-hint">Corner radius for tiles, cards, and controls.</span>
              </div>
              <div className="wb-seg">
                {(
                  [
                    { id: "sharp", label: "Sharp" },
                    { id: "soft", label: "Soft" },
                    { id: "round", label: "Round" },
                  ] as Array<{ id: CornerStyle; label: string }>
                ).map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    className={`wb-seg-btn ${appearance.corners === item.id ? "active" : ""}`}
                    onClick={() => onChangeAppearance({ ...appearance, corners: item.id })}
                  >
                    {item.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="pro-row">
              <div className="pro-row-meta">
                <span className="pro-row-label">Terminal font size</span>
                <span className="pro-row-hint">
                  Geist Mono Variable cell size across all shells.
                </span>
              </div>
              <div className="pro-stepper">
                <button
                  type="button"
                  className="pro-stepper-btn"
                  aria-label="Decrease terminal font size"
                  disabled={appearance.termFontSize <= 11}
                  onClick={() =>
                    onChangeAppearance({
                      ...appearance,
                      termFontSize: Math.max(11, appearance.termFontSize - 1),
                    })
                  }
                >
                  −
                </button>
                <span className="pro-stepper-val">{appearance.termFontSize}px</span>
                <button
                  type="button"
                  className="pro-stepper-btn"
                  aria-label="Increase terminal font size"
                  disabled={appearance.termFontSize >= 18}
                  onClick={() =>
                    onChangeAppearance({
                      ...appearance,
                      termFontSize: Math.min(18, appearance.termFontSize + 1),
                    })
                  }
                >
                  +
                </button>
              </div>
            </div>

            <div className="pro-row">
              <div className="pro-row-meta">
                <span className="pro-row-label">Terminal cursor</span>
                <span className="pro-row-hint">
                  Cursor shape and blink behavior in live shells.
                </span>
              </div>
              <div className="pro-row-control">
                <ProSelect
                  ariaLabel="Terminal cursor shape"
                  value={appearance.cursorStyle}
                  options={CURSOR_OPTIONS}
                  onChange={(cursorStyle) => onChangeAppearance({ ...appearance, cursorStyle })}
                />
                <span className="pro-row-hint">Blink</span>
                <RuneSwitch
                  checked={appearance.cursorBlink}
                  ariaLabel="Blink terminal cursor"
                  onToggle={() =>
                    onChangeAppearance({ ...appearance, cursorBlink: !appearance.cursorBlink })
                  }
                />
              </div>
            </div>

            <div className="pro-row">
              <div className="pro-row-meta">
                <span className="pro-row-label">Activity spinner</span>
                <span className="pro-row-hint">
                  3D orbital loader used across Repeater, Agent, and live scans.
                </span>
              </div>
              <div className="pro-row-control">
                <span className="pro-spinner-preview">
                  <PentaSpinner variant={appearance.spinnerStyle} size={18} />
                </span>
                <div className="wb-seg">
                  {(
                    [
                      { id: "orbit", label: "Orbit 3D" },
                      { id: "dual-orbit", label: "Dual" },
                      { id: "triad", label: "Triad" },
                    ] as Array<{ id: LoaderStyle; label: string }>
                  ).map((item) => (
                    <button
                      key={item.id}
                      type="button"
                      className={`wb-seg-btn ${appearance.spinnerStyle === item.id ? "active" : ""}`}
                      onClick={() => onChangeAppearance({ ...appearance, spinnerStyle: item.id })}
                    >
                      {item.label}
                    </button>
                  ))}
                </div>
              </div>
            </div>

            <div className="pro-row">
              <div className="pro-row-meta">
                <span className="pro-row-label">Glass backdrop</span>
                <span className="pro-row-hint">
                  Subtle atmospheric window frame behind floating tiles.
                </span>
              </div>
              <RuneSwitch
                checked={appearance.glassBackdrop}
                ariaLabel="Toggle glass backdrop"
                onToggle={() =>
                  onChangeAppearance({ ...appearance, glassBackdrop: !appearance.glassBackdrop })
                }
              />
            </div>

            <div className="pro-row">
              <div className="pro-row-meta">
                <span className="pro-row-label">Privacy blur</span>
                <span className="pro-row-hint">
                  Blur target hostnames and request URLs for demos; hover to reveal.
                </span>
              </div>
              <RuneSwitch
                checked={appearance.privacyBlur}
                ariaLabel="Toggle privacy blur"
                onToggle={() =>
                  onChangeAppearance({ ...appearance, privacyBlur: !appearance.privacyBlur })
                }
              />
            </div>

            <div className="pro-row-footer">
              <span className="pro-footer-status mono">
                Geist Mono {appearance.termFontSize}px, {appearance.layout}
              </span>
              <button
                type="button"
                className="wb-btn wb-btn-ghost"
                onClick={() => onChangeAppearance(DEFAULT_APPEARANCE)}
              >
                <RefreshIcon size={13} />
                Reset defaults
              </button>
            </div>
          </div>
        </section>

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
              <RuneSwitch
                checked={loopback}
                ariaLabel="Allow loopback target"
                onToggle={() => setLoopback((prev) => !prev)}
              />
            </div>

            <div className="pro-row-footer">
              <span className="pro-footer-status mono">
                <ShieldCheckIcon size={14} />
                <span>
                  {scopeHosts.length} allowed, {denyHosts.length} denied
                </span>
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
                  <LockKeyholeIcon size={13} />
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
                    <RuneBadge key={r.id} variant="accent" mono>
                      {r.role} ({r.header_name})
                    </RuneBadge>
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
                <VerifiedCheckIcon size={14} />
                Verify integrity
              </button>
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}
