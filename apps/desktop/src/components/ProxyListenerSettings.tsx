import { useEffect, useRef, useState } from "react";
import { invokeNative } from "../lib/ipc";
import {
  DEFAULT_LISTENER_SETTINGS,
  formatProxyEndpoint,
  hostPatternError,
  isLoopbackBind,
  type ListenerSettings,
  type ListenerSettingsView,
  moveRule,
  type ProxyCaInfo,
  parseHostList,
  parsePort,
  parseProxyEndpoint,
  type RegeneratedCa,
  type UpstreamRuleKind,
  type UpstreamRuleSetting,
} from "../lib/proxyListener";
import {
  AddIcon,
  CopyIcon,
  DownloadMinimalisticIcon,
  TrashBinMinimalisticIcon,
} from "./PentaIcons";
import { ProSelect } from "./ProSelect";
import { RuneBadge, RuneCallout, RuneSwitch } from "./RunePrimitives";

type Tone = "ok" | "warn" | "danger" | "info";

interface Props {
  workspaceDir: string;
  onStatus: (text: string, tone?: Tone) => void;
}

const LOOPBACK = "127.0.0.1";
const ALL_INTERFACES = "0.0.0.0";

const KIND_OPTIONS: Array<{ value: UpstreamRuleKind; label: string }> = [
  { value: "direct", label: "Direct" },
  { value: "http", label: "HTTP proxy" },
  { value: "socks5", label: "SOCKS5 proxy" },
];

export function ProxyListenerSettings({ workspaceDir, onStatus }: Props) {
  const [view, setView] = useState<ListenerSettingsView | null>(null);
  const [draft, setDraft] = useState<ListenerSettings>(DEFAULT_LISTENER_SETTINGS);
  const [portText, setPortText] = useState(String(DEFAULT_LISTENER_SETTINGS.port));
  const [invisiblePortText, setInvisiblePortText] = useState(
    String(DEFAULT_LISTENER_SETTINGS.invisible_tls_port),
  );
  const [passthroughText, setPassthroughText] = useState("");
  const [endpoints, setEndpoints] = useState<Record<string, string>>({});
  const [passwords, setPasswords] = useState<Record<string, string>>({});
  const [confirmWideBind, setConfirmWideBind] = useState(false);
  const [saving, setSaving] = useState(false);
  const [ca, setCa] = useState<ProxyCaInfo | null>(null);
  const [exportFormat, setExportFormat] = useState<"pem" | "der">("der");
  const [exportPath, setExportPath] = useState(`${workspaceDir}/penta-proxy-ca.der`);
  const [confirmRegenerate, setConfirmRegenerate] = useState(false);
  const [regenerating, setRegenerating] = useState(false);
  const idSeq = useRef(1);

  const applyView = (next: ListenerSettingsView) => {
    setView(next);
    setDraft(next.settings);
    setPortText(String(next.settings.port));
    setInvisiblePortText(String(next.settings.invisible_tls_port));
    setPassthroughText(next.settings.tls_passthrough.join("\n"));
    setEndpoints(
      Object.fromEntries(next.settings.upstream_rules.map((r) => [r.id, formatProxyEndpoint(r)])),
    );
    setPasswords({});
  };

  // biome-ignore lint/correctness/useExhaustiveDependencies: load once per mount
  useEffect(() => {
    let active = true;
    void (async () => {
      try {
        const [settings, certificate] = await Promise.all([
          invokeNative<ListenerSettingsView>("get_proxy_listener_settings"),
          invokeNative<ProxyCaInfo>("get_proxy_ca"),
        ]);
        if (!active) {
          return;
        }
        if (settings) {
          applyView(settings);
        }
        setCa(certificate);
      } catch (err) {
        if (active) {
          onStatus(`Proxy listener settings failed to load: ${String(err)}`, "danger");
        }
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  const updateRule = (index: number, patch: Partial<UpstreamRuleSetting>) => {
    setDraft((prev) => ({
      ...prev,
      upstream_rules: prev.upstream_rules.map((r, i) => (i === index ? { ...r, ...patch } : r)),
    }));
  };

  const addRule = () => {
    const id = `ur-${Date.now()}-${idSeq.current++}`;
    setDraft((prev) => ({
      ...prev,
      upstream_rules: [
        ...prev.upstream_rules,
        {
          id,
          enabled: true,
          destination: "*",
          kind: "http",
          proxy_host: "",
          proxy_port: 0,
          username: "",
        },
      ],
    }));
    setEndpoints((prev) => ({ ...prev, [id]: "" }));
  };

  /** Build the settings to save, or report the first invalid field. */
  const collect = (): ListenerSettings | null => {
    const port = parsePort(portText);
    if (port === null) {
      onStatus("Port must be a number from 1 to 65535.", "danger");
      return null;
    }
    const invisibleTlsPort = parsePort(invisiblePortText);
    if (invisibleTlsPort === null) {
      onStatus("Invisible TLS target port must be a number from 1 to 65535.", "danger");
      return null;
    }
    const tlsPassthrough = parseHostList(passthroughText);
    for (const pattern of tlsPassthrough) {
      const err = hostPatternError(pattern);
      if (err) {
        onStatus(`TLS pass-through: ${err}`, "danger");
        return null;
      }
    }
    const rules: UpstreamRuleSetting[] = [];
    for (const rule of draft.upstream_rules) {
      const err = hostPatternError(rule.destination);
      if (err) {
        onStatus(`Upstream rule: ${err}`, "danger");
        return null;
      }
      if (rule.kind === "direct") {
        rules.push({ ...rule, proxy_host: "", proxy_port: 0, username: "" });
        continue;
      }
      const endpoint = parseProxyEndpoint(endpoints[rule.id] ?? "");
      if (!endpoint) {
        onStatus(`Upstream rule for ${rule.destination}: enter the proxy as host:port.`, "danger");
        return null;
      }
      rules.push({ ...rule, proxy_host: endpoint.host, proxy_port: endpoint.port });
    }
    return {
      ...draft,
      port,
      invisible_tls_port: invisibleTlsPort,
      tls_passthrough: tlsPassthrough,
      upstream_rules: rules,
    };
  };

  const save = async (confirmAllInterfaces: boolean) => {
    const settings = collect();
    if (!settings) {
      return;
    }
    const alreadyExposed = view ? !isLoopbackBind(view.settings.bind_address) : false;
    if (!isLoopbackBind(settings.bind_address) && !confirmAllInterfaces && !alreadyExposed) {
      setConfirmWideBind(true);
      return;
    }
    setConfirmWideBind(false);
    setSaving(true);
    try {
      const next = await invokeNative<ListenerSettingsView>("save_proxy_listener_settings", {
        settings,
        passwordUpdates: passwords,
        confirmAllInterfaces: confirmAllInterfaces || alreadyExposed,
      });
      if (next) {
        applyView(next);
        onStatus(
          next.restart_required
            ? "Saved. Stop and start the proxy to listen on the new address; pass-through and upstream rules already apply."
            : "Saved proxy listener settings.",
          next.restart_required ? "warn" : "ok",
        );
      }
    } catch (err) {
      onStatus(`Proxy listener settings not saved: ${String(err)}`, "danger");
    } finally {
      setSaving(false);
    }
  };

  const exportCa = async () => {
    try {
      const written = await invokeNative<string>("export_proxy_ca", {
        path: exportPath,
        format: exportFormat,
      });
      if (written) {
        onStatus(
          `Exported the CA certificate (${exportFormat.toUpperCase()}) to ${written}.`,
          "ok",
        );
      }
    } catch (err) {
      onStatus(`CA export failed: ${String(err)}`, "danger");
    }
  };

  const revealCa = async () => {
    try {
      await invokeNative("reveal_proxy_ca");
    } catch (err) {
      onStatus(`Could not show the CA certificate: ${String(err)}`, "danger");
    }
  };

  const regenerateCa = async () => {
    setConfirmRegenerate(false);
    setRegenerating(true);
    try {
      const result = await invokeNative<RegeneratedCa>("regenerate_proxy_ca");
      if (result) {
        setCa(result.ca);
        onStatus(
          result.proxy
            ? `New CA created and the proxy restarted on ${result.proxy.listen_addr}. Import the new certificate in every browser and device, and reopen the testing browser.`
            : "New CA created. Import the new certificate in every browser and device, and reopen the testing browser.",
          "warn",
        );
      }
    } catch (err) {
      onStatus(`CA regeneration failed: ${String(err)}`, "danger");
    } finally {
      setRegenerating(false);
    }
  };

  const bindOptions = [
    { value: LOOPBACK, label: "Loopback only (127.0.0.1)" },
    { value: ALL_INTERFACES, label: "All interfaces (0.0.0.0)" },
    ...([LOOPBACK, ALL_INTERFACES].includes(draft.bind_address)
      ? []
      : [{ value: draft.bind_address, label: draft.bind_address }]),
  ];

  return (
    <>
      <div className="pro-row pro-row-stack">
        <div className="pro-row-meta">
          <span className="pro-row-label">Proxy listener</span>
          <span className="pro-row-hint">
            {view?.running_addr
              ? `Running on ${view.running_addr}.`
              : "Used the next time the proxy or testing browser starts."}{" "}
            Keep it on loopback unless another device must send traffic through Penta.
          </span>
        </div>
        <div className="wb-toolbar-group" style={{ flexWrap: "wrap", gap: "var(--space-xs)" }}>
          <ProSelect
            ariaLabel="Proxy bind address"
            value={draft.bind_address}
            options={bindOptions}
            onChange={(v) => {
              setConfirmWideBind(false);
              setDraft((prev) => ({ ...prev, bind_address: v }));
            }}
          />
          <input
            aria-label="Proxy port"
            className="wb-input mono"
            style={{ width: 90 }}
            inputMode="numeric"
            value={portText}
            onChange={(e) => setPortText(e.target.value.trim())}
          />
          {!isLoopbackBind(draft.bind_address) && <RuneBadge variant="warn">network</RuneBadge>}
          {view?.restart_required && <RuneBadge variant="warn">restart to apply</RuneBadge>}
        </div>
        {confirmWideBind && (
          <RuneCallout
            tone="warn"
            title="Expose the proxy to the network?"
            description={`Any machine that can reach ${draft.bind_address}:${portText} can send traffic through Penta, including to out-of-scope hosts, and its in-scope traffic is recorded here.`}
            onDismiss={() => setConfirmWideBind(false)}
          >
            <div className="wb-toolbar-group">
              <button
                type="button"
                className="wb-btn wb-btn-danger"
                onClick={() => void save(true)}
              >
                Allow network access
              </button>
              <button type="button" className="wb-btn" onClick={() => setConfirmWideBind(false)}>
                Cancel
              </button>
            </div>
          </RuneCallout>
        )}
      </div>

      <div className="pro-row pro-row-stack">
        <div className="pro-row-meta">
          <span className="pro-row-label">TLS pass-through</span>
          <span className="pro-row-hint">
            HTTPS to these hosts is tunneled as-is: no interception and nothing recorded. One per
            line: host, *.domain, optionally with :port. Use it for pinned apps and hosts you must
            not decrypt.
          </span>
        </div>
        <textarea
          aria-label="TLS pass-through hosts"
          className="wb-input mono"
          rows={4}
          value={passthroughText}
          onChange={(e) => setPassthroughText(e.target.value)}
          placeholder={"*.bank.example\nupdates.vendor.example:443"}
        />
      </div>

      <div className="pro-row">
        <div className="pro-row-meta">
          <span className="pro-row-label">Invisible TLS target port</span>
          <span className="pro-row-hint">
            A client that sends TLS straight to the listener (no CONNECT, e.g. DNS or a firewall
            points it at Penta) is decrypted for the host it names in SNI and forwarded to this
            port. Clients without SNI are refused. Applies to new connections once saved.
          </span>
        </div>
        <input
          aria-label="Invisible TLS target port"
          className="wb-input mono"
          style={{ width: 90 }}
          inputMode="numeric"
          value={invisiblePortText}
          onChange={(e) => setInvisiblePortText(e.target.value.trim())}
        />
      </div>

      <div className="pro-row">
        <div className="pro-row-meta">
          <span className="pro-row-label">Verify upstream certificates</span>
          <span className="pro-row-hint">
            Off (default): self-signed, internal-CA, expired or wrong-name HTTPS targets are reached
            anyway, and the History item is tagged tls-unverified with the reason. On: such
            connections fail. Applies to the proxy, Repeater and the other tools once saved.
          </span>
        </div>
        <input
          type="checkbox"
          aria-label="Verify upstream certificates"
          checked={draft.verify_upstream_tls}
          onChange={(e) => setDraft((prev) => ({ ...prev, verify_upstream_tls: e.target.checked }))}
        />
      </div>

      <div className="pro-row pro-row-stack">
        <div className="pro-row-meta">
          <span className="pro-row-label">Upstream proxy rules</span>
          <span className="pro-row-hint">
            Checked top to bottom; the first rule matching the destination decides. Destinations no
            rule matches connect directly. Passwords are stored outside the workspace database and
            archives.
          </span>
        </div>
        {draft.upstream_rules.map((rule, index) => (
          <div
            key={rule.id}
            className="wb-toolbar-group"
            style={{ flexWrap: "wrap", gap: "var(--space-xs)" }}
          >
            <RuneSwitch
              checked={rule.enabled}
              ariaLabel={`Enable rule for ${rule.destination}`}
              onToggle={() => updateRule(index, { enabled: !rule.enabled })}
            />
            <input
              aria-label="Destination host pattern"
              className="wb-input mono"
              style={{ width: 160 }}
              value={rule.destination}
              onChange={(e) => updateRule(index, { destination: e.target.value })}
              placeholder="*.corp.example"
            />
            <ProSelect
              ariaLabel="Route"
              value={rule.kind}
              options={KIND_OPTIONS}
              onChange={(v) => updateRule(index, { kind: v })}
            />
            {rule.kind !== "direct" && (
              <>
                <input
                  aria-label="Upstream proxy host and port"
                  className="wb-input mono"
                  style={{ width: 170 }}
                  value={endpoints[rule.id] ?? ""}
                  onChange={(e) => setEndpoints((prev) => ({ ...prev, [rule.id]: e.target.value }))}
                  placeholder={rule.kind === "socks5" ? "127.0.0.1:9050" : "proxy.corp:3128"}
                />
                <input
                  aria-label="Upstream proxy username"
                  className="wb-input"
                  style={{ width: 110 }}
                  value={rule.username}
                  onChange={(e) => updateRule(index, { username: e.target.value })}
                  placeholder="user (optional)"
                />
                {rule.username.trim() && (
                  <input
                    aria-label="Upstream proxy password"
                    className="wb-input"
                    type="password"
                    style={{ width: 120 }}
                    value={passwords[rule.id] ?? ""}
                    onChange={(e) =>
                      setPasswords((prev) => ({ ...prev, [rule.id]: e.target.value }))
                    }
                    placeholder={
                      view?.passwords_set.includes(rule.id) ? "saved (unchanged)" : "password"
                    }
                  />
                )}
              </>
            )}
            <button
              type="button"
              className="wb-term-icon-btn"
              aria-label="Move rule up"
              disabled={index === 0}
              onClick={() =>
                setDraft((prev) => ({
                  ...prev,
                  upstream_rules: moveRule(prev.upstream_rules, index, -1),
                }))
              }
            >
              ↑
            </button>
            <button
              type="button"
              className="wb-term-icon-btn"
              aria-label="Move rule down"
              disabled={index === draft.upstream_rules.length - 1}
              onClick={() =>
                setDraft((prev) => ({
                  ...prev,
                  upstream_rules: moveRule(prev.upstream_rules, index, 1),
                }))
              }
            >
              ↓
            </button>
            <button
              type="button"
              className="wb-term-icon-btn"
              aria-label={`Delete rule for ${rule.destination}`}
              onClick={() =>
                setDraft((prev) => ({
                  ...prev,
                  upstream_rules: prev.upstream_rules.filter((_, i) => i !== index),
                }))
              }
            >
              <TrashBinMinimalisticIcon size={13} />
            </button>
          </div>
        ))}
        <div className="wb-toolbar-group">
          <button type="button" className="wb-btn" onClick={addRule}>
            <AddIcon size={13} />
            Add rule
          </button>
          <button
            type="button"
            className="wb-btn wb-btn-primary"
            disabled={saving}
            onClick={() => void save(false)}
          >
            {saving ? "Saving…" : "Save listener settings"}
          </button>
        </div>
      </div>

      <div className="pro-row pro-row-stack">
        <div className="pro-row-meta">
          <span className="pro-row-label">Proxy CA certificate</span>
          <span className="pro-row-hint">
            Browsers and devices must trust this certificate before Penta can intercept HTTPS. The
            same CA is used by every workspace. Through the proxy, open{" "}
            <code className="penta-inline-code">{ca?.download_url ?? "http://penta/"}</code> to
            download it on any device.
          </span>
        </div>
        {ca && (
          <div className="wb-toolbar-group" style={{ flexWrap: "wrap" }}>
            <RuneBadge variant="subtle">SHA-256</RuneBadge>
            <code className="penta-inline-code" style={{ wordBreak: "break-all" }}>
              {ca.fingerprint_sha256}
            </code>
            <button
              type="button"
              className="wb-term-icon-btn"
              aria-label="Copy CA fingerprint"
              onClick={() => void navigator.clipboard?.writeText(ca.fingerprint_sha256)}
            >
              <CopyIcon size={13} />
            </button>
          </div>
        )}
        <div className="wb-toolbar-group" style={{ flexWrap: "wrap", gap: "var(--space-xs)" }}>
          <input
            aria-label="CA export file path"
            className="wb-input mono"
            style={{ flex: 1, minWidth: 240 }}
            value={exportPath}
            onChange={(e) => setExportPath(e.target.value)}
          />
          <ProSelect
            ariaLabel="CA export format"
            value={exportFormat}
            options={[
              { value: "der", label: "DER (.der/.cer)" },
              { value: "pem", label: "PEM (.pem)" },
            ]}
            onChange={(v) => {
              setExportFormat(v);
              setExportPath((prev) => prev.replace(/\.(der|pem|cer|crt)$/i, `.${v}`));
            }}
          />
          <button
            type="button"
            className="wb-btn"
            disabled={!exportPath.trim()}
            onClick={() => void exportCa()}
          >
            <DownloadMinimalisticIcon size={13} />
            Export
          </button>
          <button type="button" className="wb-btn" onClick={() => void revealCa()}>
            Reveal certificate
          </button>
          <button
            type="button"
            className="wb-btn wb-btn-danger"
            disabled={regenerating}
            onClick={() => setConfirmRegenerate(true)}
          >
            {regenerating ? "Regenerating…" : "Regenerate CA"}
          </button>
        </div>
        {confirmRegenerate && (
          <RuneCallout
            tone="danger"
            title="Replace the proxy CA?"
            description="Every browser, OS trust store and device that trusts the current certificate will reject Penta's HTTPS interception until you import the new one. A running proxy restarts and drops queued intercepts; reopen the testing browser afterwards."
            onDismiss={() => setConfirmRegenerate(false)}
          >
            <div className="wb-toolbar-group">
              <button
                type="button"
                className="wb-btn wb-btn-danger"
                onClick={() => void regenerateCa()}
              >
                Regenerate
              </button>
              <button type="button" className="wb-btn" onClick={() => setConfirmRegenerate(false)}>
                Cancel
              </button>
            </div>
          </RuneCallout>
        )}
      </div>
    </>
  );
}
