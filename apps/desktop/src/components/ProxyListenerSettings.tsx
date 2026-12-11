import { useCallback, useEffect, useRef, useState } from "react";
import { invokeNative } from "../lib/ipc";
import { notify } from "../lib/notify";
import {
  DEFAULT_LISTENER_SETTINGS,
  formatProxyEndpoint,
  hostPatternError,
  isLoopbackBind,
  type ListenerSettings,
  type ListenerSettingsView,
  listenerStatus,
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
  ArrowDownIcon,
  ArrowUpIcon,
  CloseIcon,
  CopyIcon,
  DownloadMinimalisticIcon,
  SettingsIcon,
  TrashBinMinimalisticIcon,
} from "./PentaIcons";
import { RuneBadge, RuneCallout } from "./RunePrimitives";
import { Button, IconButton, Select, Switch, TextArea, TextInput } from "./ui";

interface Props {
  workspaceDir: string;
  /** Address of the running proxy as the app header shows it; null while stopped. */
  runningAddr: string | null;
}

const LOOPBACK = "127.0.0.1";
const ALL_INTERFACES = "0.0.0.0";

const KIND_OPTIONS: Array<{ value: UpstreamRuleKind; label: string }> = [
  { value: "direct", label: "Direct" },
  { value: "http", label: "HTTP proxy" },
  { value: "socks5", label: "SOCKS5 proxy" },
];

/** A field that failed validation: where it is shown, and why. */
interface FormError {
  where: "listener" | "advanced";
  text: string;
}

/**
 * Settings › Proxy: where the proxy listens and the CA browsers must trust. Pass-through,
 * invisible TLS, upstream verification, upstream proxies and CA export live under Advanced.
 */
export function ProxyListenerSettings({ workspaceDir, runningAddr }: Props) {
  const [view, setView] = useState<ListenerSettingsView | null>(null);
  const status = listenerStatus(view?.settings ?? null, runningAddr);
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
  const [formError, setFormError] = useState<FormError | null>(null);
  const [ca, setCa] = useState<ProxyCaInfo | null>(null);
  const [exportFormat, setExportFormat] = useState<"pem" | "der">("der");
  const [exportPath, setExportPath] = useState(`${workspaceDir}/penta-proxy-ca.der`);
  const [confirmRegenerate, setConfirmRegenerate] = useState(false);
  const [regenerating, setRegenerating] = useState(false);
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const advancedRef = useRef<HTMLDialogElement | null>(null);
  const idSeq = useRef(1);

  const applyView = useCallback((next: ListenerSettingsView) => {
    setView(next);
    setDraft(next.settings);
    setPortText(String(next.settings.port));
    setInvisiblePortText(String(next.settings.invisible_tls_port));
    setPassthroughText(next.settings.tls_passthrough.join("\n"));
    setEndpoints(
      Object.fromEntries(next.settings.upstream_rules.map((r) => [r.id, formatProxyEndpoint(r)])),
    );
    setPasswords({});
  }, []);

  useEffect(() => {
    let active = true;
    void Promise.all([
      invokeNative<ListenerSettingsView>("get_proxy_listener_settings"),
      invokeNative<ProxyCaInfo>("get_proxy_ca"),
    ])
      .then(([settings, certificate]) => {
        if (!active) {
          return;
        }
        if (settings) {
          applyView(settings);
        }
        setCa(certificate);
      })
      .catch((err: unknown) => {
        if (active) {
          notify(`Proxy listener settings failed to load: ${String(err)}`, "error");
        }
      });
    return () => {
      active = false;
    };
  }, [applyView]);

  useEffect(() => {
    const dialog = advancedRef.current;
    if (!dialog) {
      return;
    }
    if (advancedOpen && !dialog.open) {
      dialog.showModal();
      // The dialog itself takes focus, so the close button does not open with a focus ring.
      dialog.focus();
    } else if (!advancedOpen && dialog.open) {
      dialog.close();
    }
  }, [advancedOpen]);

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

  /** Build the settings to save, or the first invalid field. */
  const collect = (): ListenerSettings | FormError => {
    const port = parsePort(portText);
    if (port === null) {
      return { where: "listener", text: "Port must be a number from 1 to 65535." };
    }
    const invisibleTlsPort = parsePort(invisiblePortText);
    if (invisibleTlsPort === null) {
      return {
        where: "advanced",
        text: "Invisible TLS target port must be a number from 1 to 65535.",
      };
    }
    const tlsPassthrough = parseHostList(passthroughText);
    for (const pattern of tlsPassthrough) {
      const err = hostPatternError(pattern);
      if (err) {
        return { where: "advanced", text: `TLS pass-through: ${err}` };
      }
    }
    const rules: UpstreamRuleSetting[] = [];
    for (const rule of draft.upstream_rules) {
      const err = hostPatternError(rule.destination);
      if (err) {
        return { where: "advanced", text: `Upstream rule: ${err}` };
      }
      if (rule.kind === "direct") {
        rules.push({ ...rule, proxy_host: "", proxy_port: 0, username: "" });
        continue;
      }
      const endpoint = parseProxyEndpoint(endpoints[rule.id] ?? "");
      if (!endpoint) {
        return {
          where: "advanced",
          text: `Upstream rule for ${rule.destination}: enter the proxy as host:port.`,
        };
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
    if ("where" in settings) {
      setFormError(settings);
      return;
    }
    setFormError(null);
    const alreadyExposed = view ? !isLoopbackBind(view.settings.bind_address) : false;
    if (!isLoopbackBind(settings.bind_address) && !confirmAllInterfaces && !alreadyExposed) {
      setAdvancedOpen(false);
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
        notify(
          listenerStatus(next.settings, runningAddr).restartRequired
            ? "Saved. Stop and start the proxy to listen on the new address; pass-through and upstream rules already apply."
            : "Saved proxy settings.",
        );
      }
    } catch (err) {
      notify(`Proxy settings not saved: ${String(err)}`, "error");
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
        notify(`Exported the CA certificate (${exportFormat.toUpperCase()}) to ${written}.`);
      }
    } catch (err) {
      notify(`CA export failed: ${String(err)}`, "error");
    }
  };

  const revealCa = async () => {
    try {
      await invokeNative("reveal_proxy_ca");
    } catch (err) {
      notify(`Could not show the CA certificate: ${String(err)}`, "error");
    }
  };

  const regenerateCa = async () => {
    setConfirmRegenerate(false);
    setRegenerating(true);
    try {
      const result = await invokeNative<RegeneratedCa>("regenerate_proxy_ca");
      if (result) {
        setCa(result.ca);
        notify(
          result.proxy
            ? `New CA created and the proxy restarted on ${result.proxy.listen_addr}. Import the new certificate in every browser and device, and reopen the testing browser.`
            : "New CA created. Import the new certificate in every browser and device, and reopen the testing browser.",
          "error",
        );
      }
    } catch (err) {
      notify(`CA regeneration failed: ${String(err)}`, "error");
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
      <dialog
        ref={advancedRef}
        tabIndex={-1}
        className="wb-modal workspace-path-dialog"
        style={{ width: "min(720px, 100%)", maxHeight: "86vh" }}
        aria-labelledby="penta-proxy-advanced-title"
        onClose={() => setAdvancedOpen(false)}
      >
        <div className="rune-dialog-head">
          <h2 id="penta-proxy-advanced-title">Advanced proxy settings</h2>
          <IconButton
            icon={<CloseIcon size={14} />}
            aria-label="Close advanced proxy settings"
            onClick={() => setAdvancedOpen(false)}
          />
        </div>
        <div className="rune-dialog-body wb-scroll proxy-advanced-body">
          <div className="pro-row pro-row-stack">
            <div className="pro-row-meta">
              <span className="pro-row-label">TLS pass-through</span>
              <span className="pro-row-hint">
                HTTPS to these hosts is tunneled as-is: no interception and nothing recorded. One
                per line: host, *.domain, optionally with :port. Use it for pinned apps and hosts
                you must not decrypt.
              </span>
            </div>
            <TextArea
              aria-label="TLS pass-through hosts"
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
                A client that sends TLS straight to the listener (no CONNECT) is decrypted for the
                host it names in SNI and forwarded to this port. Clients without SNI are refused.
              </span>
            </div>
            <TextInput
              aria-label="Invisible TLS target port"
              mono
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
                Off (default): self-signed, internal-CA, expired or wrong-name HTTPS targets are
                reached anyway, and the History item is tagged tls-unverified. On: such connections
                fail. Applies to the proxy, Repeater and the other tools.
              </span>
            </div>
            <Switch
              label="Verify upstream certificates"
              checked={draft.verify_upstream_tls}
              onChange={(next) => setDraft((prev) => ({ ...prev, verify_upstream_tls: next }))}
            />
          </div>

          <div className="pro-row pro-row-stack">
            <div className="pro-row-meta">
              <span className="pro-row-label">Upstream proxy rules</span>
              <span className="pro-row-hint">
                Checked top to bottom; the first rule matching the destination decides. Destinations
                no rule matches connect directly. Passwords are stored outside the workspace
                database and archives.
              </span>
            </div>
            {draft.upstream_rules.length > 0 && (
              <div className="proxy-rules">
                {draft.upstream_rules.map((rule, index) => (
                  <div key={rule.id} className="proxy-rule">
                    <Switch
                      label={`Enable rule for ${rule.destination}`}
                      checked={rule.enabled}
                      onChange={(enabled) => updateRule(index, { enabled })}
                    />
                    <TextInput
                      aria-label="Destination host pattern"
                      mono
                      value={rule.destination}
                      onChange={(e) => updateRule(index, { destination: e.target.value })}
                      placeholder="*.corp.example"
                    />
                    <Select
                      label="Route"
                      value={rule.kind}
                      options={KIND_OPTIONS}
                      onChange={(kind) => updateRule(index, { kind })}
                    />
                    <div className="proxy-rule-actions">
                      <Button
                        variant="ghost"
                        icon={<ArrowUpIcon size={14} />}
                        aria-label="Move rule up"
                        disabled={index === 0}
                        onClick={() =>
                          setDraft((prev) => ({
                            ...prev,
                            upstream_rules: moveRule(prev.upstream_rules, index, -1),
                          }))
                        }
                      />
                      <Button
                        variant="ghost"
                        icon={<ArrowDownIcon size={14} />}
                        aria-label="Move rule down"
                        disabled={index === draft.upstream_rules.length - 1}
                        onClick={() =>
                          setDraft((prev) => ({
                            ...prev,
                            upstream_rules: moveRule(prev.upstream_rules, index, 1),
                          }))
                        }
                      />
                      <Button
                        variant="ghost"
                        icon={<TrashBinMinimalisticIcon size={14} />}
                        aria-label={`Delete rule for ${rule.destination}`}
                        onClick={() =>
                          setDraft((prev) => ({
                            ...prev,
                            upstream_rules: prev.upstream_rules.filter((_, i) => i !== index),
                          }))
                        }
                      />
                    </div>
                    {rule.kind !== "direct" && (
                      <div className="proxy-rule-upstream">
                        <TextInput
                          aria-label="Upstream proxy host and port"
                          mono
                          value={endpoints[rule.id] ?? ""}
                          onChange={(e) =>
                            setEndpoints((prev) => ({ ...prev, [rule.id]: e.target.value }))
                          }
                          placeholder={
                            rule.kind === "socks5" ? "127.0.0.1:9050" : "proxy.corp:3128"
                          }
                        />
                        <TextInput
                          aria-label="Upstream proxy username"
                          value={rule.username}
                          onChange={(e) => updateRule(index, { username: e.target.value })}
                          placeholder="user (optional)"
                        />
                        {rule.username.trim() && (
                          <TextInput
                            aria-label="Upstream proxy password"
                            type="password"
                            value={passwords[rule.id] ?? ""}
                            onChange={(e) =>
                              setPasswords((prev) => ({ ...prev, [rule.id]: e.target.value }))
                            }
                            placeholder={
                              view?.passwords_set.includes(rule.id)
                                ? "saved (unchanged)"
                                : "password"
                            }
                          />
                        )}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
            <div className="wb-toolbar-group">
              <Button size="sm" icon={<AddIcon size={13} />} onClick={addRule}>
                Add rule
              </Button>
            </div>
          </div>

          <div className="pro-row pro-row-stack">
            <div className="pro-row-meta">
              <span className="pro-row-label">Export CA certificate</span>
              <span className="pro-row-hint">
                Write the certificate to a file for a device or an OS trust store.
              </span>
            </div>
            <div className="wb-toolbar-group" style={{ flexWrap: "wrap", gap: "var(--space-xs)" }}>
              <TextInput
                aria-label="CA export file path"
                mono
                style={{ flex: 1, minWidth: 220 }}
                value={exportPath}
                onChange={(e) => setExportPath(e.target.value)}
              />
              <Select
                label="CA export format"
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
              <Button
                icon={<DownloadMinimalisticIcon size={14} />}
                disabled={!exportPath.trim()}
                onClick={() => void exportCa()}
              >
                Export
              </Button>
            </div>
          </div>

          <div className="pro-row pro-row-stack">
            <div className="pro-row-meta">
              <span className="pro-row-label">Regenerate CA</span>
              <span className="pro-row-hint">
                Replace the certificate every workspace uses, for example after it leaked.
              </span>
            </div>
            <div className="wb-toolbar-group">
              <Button
                variant="danger"
                busy={regenerating}
                onClick={() => setConfirmRegenerate(true)}
              >
                {regenerating ? "Regenerating…" : "Regenerate CA"}
              </Button>
            </div>
            {confirmRegenerate && (
              <RuneCallout
                tone="danger"
                title="Replace the proxy CA?"
                description="Every browser, OS trust store and device that trusts the current certificate will reject Penta's HTTPS interception until you import the new one. A running proxy restarts and drops queued intercepts; reopen the testing browser afterwards."
                onDismiss={() => setConfirmRegenerate(false)}
              >
                <div className="wb-toolbar-group">
                  <Button variant="danger" onClick={() => void regenerateCa()}>
                    Regenerate
                  </Button>
                  <Button onClick={() => setConfirmRegenerate(false)}>Cancel</Button>
                </div>
              </RuneCallout>
            )}
          </div>
        </div>
        <div className="rune-dialog-footer">
          {formError?.where === "advanced" && (
            <span className="wb-field-error" role="alert" style={{ marginRight: "auto" }}>
              {formError.text}
            </span>
          )}
          <Button onClick={() => setAdvancedOpen(false)}>Close</Button>
          <Button variant="primary" busy={saving} onClick={() => void save(false)}>
            {saving ? "Saving…" : "Save"}
          </Button>
        </div>
      </dialog>
      <div className="pro-row pro-row-stack">
        <div className="pro-row-meta">
          <span className="pro-row-label">Listener</span>
          <span className="pro-row-hint">
            {runningAddr
              ? `Running on ${runningAddr}.`
              : "Not running. Used the next time the proxy or testing browser starts."}{" "}
            Keep it on loopback unless another device must send traffic through Penta.
          </span>
        </div>
        <div className="wb-toolbar-group" style={{ flexWrap: "wrap", gap: "var(--space-xs)" }}>
          <Select
            label="Proxy bind address"
            value={draft.bind_address}
            options={bindOptions}
            onChange={(v) => {
              setConfirmWideBind(false);
              setDraft((prev) => ({ ...prev, bind_address: v }));
            }}
          />
          <TextInput
            aria-label="Proxy port"
            mono
            style={{ width: 90 }}
            inputMode="numeric"
            value={portText}
            onChange={(e) => setPortText(e.target.value.trim())}
          />
          <RuneBadge variant={status.running ? "ok" : "subtle"}>
            {status.running ? "running" : "stopped"}
          </RuneBadge>
          {!isLoopbackBind(draft.bind_address) && <RuneBadge variant="warn">network</RuneBadge>}
          {status.restartRequired && <RuneBadge variant="warn">restart to apply</RuneBadge>}
          <span style={{ flex: 1 }} />
          <Button
            variant="ghost"
            icon={<SettingsIcon size={14} />}
            onClick={() => setAdvancedOpen(true)}
          >
            Advanced…
          </Button>
          <Button variant="primary" busy={saving} onClick={() => void save(false)}>
            {saving ? "Saving…" : "Save"}
          </Button>
        </div>
        {formError?.where === "listener" && (
          <span className="wb-field-error" role="alert">
            {formError.text}
          </span>
        )}
        {confirmWideBind && (
          <RuneCallout
            tone="warn"
            title="Expose the proxy to the network?"
            description={`Any machine that can reach ${draft.bind_address}:${portText} can send traffic through Penta, including to out-of-scope hosts, and its in-scope traffic is recorded here.`}
            onDismiss={() => setConfirmWideBind(false)}
          >
            <div className="wb-toolbar-group">
              <Button variant="danger" onClick={() => void save(true)}>
                Allow network access
              </Button>
              <Button onClick={() => setConfirmWideBind(false)}>Cancel</Button>
            </div>
          </RuneCallout>
        )}
      </div>

      <div className="pro-row pro-row-stack">
        <div className="pro-row-meta">
          <span className="pro-row-label">CA certificate</span>
          <span className="pro-row-hint">
            Browsers and devices must trust this certificate before Penta can intercept HTTPS. The
            testing browser trusts it already. Through the proxy, open{" "}
            <code className="penta-inline-code">{ca?.download_url ?? "http://penta/"}</code> to
            download it on any device.
          </span>
        </div>
        <div className="wb-toolbar-group" style={{ flexWrap: "wrap", gap: "var(--space-xs)" }}>
          {ca && (
            <>
              <RuneBadge variant="subtle">SHA-256</RuneBadge>
              <code
                className="penta-inline-code"
                style={{ minWidth: 0, overflow: "hidden", textOverflow: "ellipsis" }}
                title={ca.fingerprint_sha256}
              >
                {ca.fingerprint_sha256}
              </code>
              <IconButton
                icon={<CopyIcon size={13} />}
                aria-label="Copy CA fingerprint"
                onClick={() => void navigator.clipboard?.writeText(ca.fingerprint_sha256)}
              />
            </>
          )}
          <span style={{ flex: 1 }} />
          <Button icon={<DownloadMinimalisticIcon size={14} />} onClick={() => void revealCa()}>
            Show certificate file
          </Button>
        </div>
      </div>
    </>
  );
}
