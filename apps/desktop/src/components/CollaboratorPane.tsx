import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  COLLABORATOR_INTERACTION_LIMIT,
  COLLABORATOR_POLL_MS,
  type CollaboratorSnapshot,
  type CollaboratorStatus,
  callbackHeaders,
  DEFAULT_COLLABORATOR_SETTINGS,
  dnsQueryType,
  filterInteractions,
  generatePayloads,
  isDnsInteraction,
  isLoopbackAddress,
  networkCallbackUrl,
  normalizePublicBase,
  parsePort,
  payloadCount,
} from "../lib/collaborator";
import { invokeNative, isTauriRuntime } from "../lib/ipc";
import { notify } from "../lib/notify";
import { CopyIcon } from "./PentaIcons";
import { RuneBadge, RuneCallout, RuneSwitch } from "./RunePrimitives";
import {
  Button,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeaderCell,
  TableRow,
  TextInput,
} from "./ui";

function formatTime(ms: number): string {
  return new Date(ms).toLocaleTimeString();
}

/** Penta's own callback catcher: listener, payload identifiers and recorded interactions. */
export function CollaboratorPane({ isTabActive }: { isTabActive: boolean }) {
  const native = isTauriRuntime();
  const [snapshot, setSnapshot] = useState<CollaboratorSnapshot | null>(null);
  const [bindAddress, setBindAddress] = useState(DEFAULT_COLLABORATOR_SETTINGS.bind_address);
  const [portText, setPortText] = useState(String(DEFAULT_COLLABORATOR_SETTINGS.port));
  const [publicBase, setPublicBase] = useState("");
  const [confirmNetwork, setConfirmNetwork] = useState(false);
  const [dnsBind, setDnsBind] = useState(DEFAULT_COLLABORATOR_SETTINGS.dns_bind_address);
  const [dnsPortText, setDnsPortText] = useState(String(DEFAULT_COLLABORATOR_SETTINGS.dns_port));
  const [dnsZone, setDnsZone] = useState("");
  const [dnsAnswerIp, setDnsAnswerIp] = useState("");
  const [confirmDnsNetwork, setConfirmDnsNetwork] = useState(false);
  const [countText, setCountText] = useState("1");
  const [autoPoll, setAutoPoll] = useState(true);
  const [filter, setFilter] = useState("");
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);
  // A poll that keeps failing toasts once, not every interval.
  const pollFailed = useRef(false);

  const applySettings = useCallback((status: CollaboratorStatus) => {
    setBindAddress(status.settings.bind_address);
    setPortText(String(status.settings.port));
    setPublicBase(status.settings.public_base_url);
    setDnsBind(status.settings.dns_bind_address);
    setDnsPortText(String(status.settings.dns_port));
    setDnsZone(status.settings.dns_zone);
    setDnsAnswerIp(status.settings.dns_answer_ip);
  }, []);

  const poll = useCallback(async () => {
    try {
      const next = await invokeNative<CollaboratorSnapshot>("collaborator_poll", {
        limit: COLLABORATOR_INTERACTION_LIMIT,
      });
      if (next) setSnapshot(next);
      pollFailed.current = false;
    } catch (err) {
      if (!pollFailed.current) notify(`Poll failed: ${String(err)}`, "error");
      pollFailed.current = true;
    }
  }, []);

  useEffect(() => {
    if (!native) return;
    let active = true;
    void invokeNative<CollaboratorSnapshot>("collaborator_poll", {
      limit: COLLABORATOR_INTERACTION_LIMIT,
    })
      .then((first) => {
        if (!active || !first) return;
        setSnapshot(first);
        applySettings(first.status);
      })
      .catch((err) => {
        if (active) notify(`Collaborator failed to load: ${String(err)}`, "error");
      });
    return () => {
      active = false;
    };
  }, [native, applySettings]);

  useEffect(() => {
    if (!native || !autoPoll || !isTabActive) return;
    const timer = window.setInterval(() => void poll(), COLLABORATOR_POLL_MS);
    return () => window.clearInterval(timer);
  }, [native, autoPoll, isTabActive, poll]);

  const status = snapshot?.status ?? null;
  const interactions = useMemo(
    () => filterInteractions(snapshot?.interactions ?? [], filter),
    [snapshot, filter],
  );
  const selected = interactions.find((i) => i.id === selectedId) ?? interactions[0] ?? null;
  const exposedUrl = status ? networkCallbackUrl(status) : null;

  const copy = (text: string, what: string) => {
    void navigator.clipboard
      .writeText(text)
      .then(() => notify(`Copied ${what}`))
      .catch((err) => notify(`Clipboard copy failed: ${String(err)}`, "error"));
  };

  const run = async (work: () => Promise<void>) => {
    setBusy(true);
    try {
      await work();
    } catch (err) {
      notify(String(err), "error");
    } finally {
      setBusy(false);
    }
  };

  const start = (allowNetwork: boolean) =>
    run(async () => {
      const port = parsePort(portText);
      if (port === null) throw new Error("Port must be a number from 1 to 65535.");
      const base = normalizePublicBase(publicBase);
      if (!base.ok) throw new Error(base.error);
      if (!isLoopbackAddress(bindAddress) && !allowNetwork) {
        setConfirmNetwork(true);
        return;
      }
      setConfirmNetwork(false);
      const next = await invokeNative<CollaboratorStatus>("collaborator_start", {
        bindAddress,
        port,
        allowNetwork,
        publicBaseUrl: base.value,
      });
      if (next) {
        applySettings(next);
        notify(`Listening on ${next.listen_addr ?? ""}`);
      }
      await poll();
    });

  const stop = () =>
    run(async () => {
      await invokeNative("collaborator_stop");
      notify("Listener stopped");
      await poll();
    });

  const startDns = (allowNetwork: boolean) =>
    run(async () => {
      const port = parsePort(dnsPortText);
      if (port === null) throw new Error("DNS port must be a number from 1 to 65535.");
      if (!dnsZone.trim()) throw new Error("Enter the DNS zone the catcher answers for.");
      if (!isLoopbackAddress(dnsBind) && !allowNetwork) {
        setConfirmDnsNetwork(true);
        return;
      }
      setConfirmDnsNetwork(false);
      const next = await invokeNative<CollaboratorStatus>("collaborator_dns_start", {
        bindAddress: dnsBind,
        port,
        zone: dnsZone,
        answerIp: dnsAnswerIp,
        allowNetwork,
      });
      if (next) {
        applySettings(next);
        notify(
          `DNS catcher listening on ${next.dns?.listen_addr ?? ""} for ${next.dns?.zone ?? ""}`,
        );
      }
      await poll();
    });

  const stopDns = () =>
    run(async () => {
      await invokeNative("collaborator_dns_stop");
      notify("DNS catcher stopped");
      await poll();
    });

  const savePublicBase = () =>
    run(async () => {
      const base = normalizePublicBase(publicBase);
      if (!base.ok) throw new Error(base.error);
      const next = await invokeNative<CollaboratorStatus>("collaborator_set_public_base", {
        publicBaseUrl: base.value,
      });
      if (next) applySettings(next);
      notify(
        base.value ? `Payloads now use ${base.value}/cb/…` : "Payloads use the listener address",
      );
      await poll();
    });

  const generate = (format: "url" | "dns") =>
    run(async () => {
      const created = await generatePayloads(payloadCount(countText));
      if (!created?.length) return;
      if (format === "dns") {
        const hosts = created.flatMap((p) => (p.dns_host ? [p.dns_host] : []));
        copy(hosts.join("\n"), `${hosts.length} DNS host(s)`);
      } else {
        copy(created.map((p) => p.url).join("\n"), `${created.length} payload URL(s)`);
      }
      await poll();
    });

  if (!native) {
    return (
      <div className="wb-pane">
        <div className="wb-empty">
          <strong>Collaborator unavailable</strong>
          <span>
            The callback catcher runs inside Penta.app. This browser preview has no listener, so
            nothing is recorded here.
          </span>
        </div>
      </div>
    );
  }

  const sideLabel = (label: string, hint: string) => (
    <div className="wb-stack" style={{ gap: 2 }}>
      <strong style={{ fontSize: "var(--text-sm)" }}>{label}</strong>
      <span className="wb-muted" style={{ fontSize: "var(--text-xs)" }}>
        {hint}
      </span>
    </div>
  );

  return (
    <div className="wb-pane">
      <div className="wb-toolbar" style={{ flexWrap: "wrap", gap: "var(--space-xs)" }}>
        <div className="wb-toolbar-group">
          {status?.running ? (
            <RuneBadge variant="ok">running</RuneBadge>
          ) : (
            <RuneBadge variant="subtle">stopped</RuneBadge>
          )}
          {status?.network_exposed && <RuneBadge variant="warn">network</RuneBadge>}
          <span className="mono wb-muted" style={{ fontSize: "var(--text-xs)" }}>
            {status?.running
              ? `${status.listen_addr ?? ""} · ${status.hits_total} hit(s) since start`
              : "Not listening"}
          </span>
        </div>
        <div className="wb-toolbar-group" style={{ flexWrap: "wrap" }}>
          <TextInput
            aria-label="Listener bind address"
            mono
            style={{ width: 130 }}
            value={bindAddress}
            onChange={(e) => {
              setConfirmNetwork(false);
              setBindAddress(e.target.value.trim());
            }}
            placeholder="127.0.0.1"
          />
          <TextInput
            aria-label="Listener port"
            mono
            style={{ width: 80 }}
            inputMode="numeric"
            value={portText}
            onChange={(e) => setPortText(e.target.value.trim())}
          />
          <Button variant="primary" disabled={busy} onClick={() => void start(false)}>
            {status?.running ? "Restart" : "Start"}
          </Button>
          {status?.running && (
            <Button variant="danger" disabled={busy} onClick={() => void stop()}>
              Stop
            </Button>
          )}
        </div>
      </div>

      <div className="wb-scroll" style={{ padding: "var(--space-md)" }}>
        <div className="wb-stack" style={{ gap: "var(--space-sm)" }}>
          {confirmNetwork && (
            <RuneCallout
              tone="warn"
              title="Expose the callback listener to the network?"
              description={`Any host that can reach ${bindAddress}:${portText} can write interaction records into this workspace. Only do this for authorized tests where the target must call back to this machine.`}
              onDismiss={() => setConfirmNetwork(false)}
            >
              <div className="wb-toolbar-group">
                <Button variant="danger" onClick={() => void start(true)}>
                  Allow network access
                </Button>
                <Button onClick={() => setConfirmNetwork(false)}>Cancel</Button>
              </div>
            </RuneCallout>
          )}
          {exposedUrl && (
            <RuneCallout
              tone="warn"
              title="Reachable from the network"
              description={`Remote targets can call ${exposedUrl}<identifier>`}
            />
          )}

          <div className="wb-row-wrap" style={{ alignItems: "center", gap: "var(--space-xs)" }}>
            {sideLabel(
              "Public base URL",
              "Optional. The tunnel or DNS name that forwards to the listener root; payloads become <base>/cb/<identifier>.",
            )}
            <TextInput
              aria-label="Public base URL"
              mono
              style={{ minWidth: 260, flex: 1 }}
              value={publicBase}
              onChange={(e) => setPublicBase(e.target.value)}
              placeholder="https://callbacks.example.test"
            />
            <Button disabled={busy} onClick={() => void savePublicBase()}>
              Save
            </Button>
          </div>
          <span className="wb-muted mono" style={{ fontSize: "var(--text-xs)" }}>
            Payload base: {status?.payload_base ?? ""}/
          </span>

          <div className="wb-row-wrap" style={{ alignItems: "center", gap: "var(--space-xs)" }}>
            {sideLabel(
              "DNS catcher",
              "Answers lookups for <identifier>.<zone> and records each one.",
            )}
            {status?.dns ? (
              <RuneBadge variant="ok">running</RuneBadge>
            ) : (
              <RuneBadge variant="subtle">stopped</RuneBadge>
            )}
            {status?.dns?.network_exposed && <RuneBadge variant="warn">network</RuneBadge>}
            <span className="mono wb-muted" style={{ fontSize: "var(--text-xs)" }}>
              {status?.dns
                ? `Listening on ${status.dns.listen_addr} for zone ${status.dns.zone} · ${status.dns.hits_total} lookup(s)`
                : "Not listening"}
            </span>
          </div>
          <div className="wb-row-wrap" style={{ alignItems: "center", gap: "var(--space-xs)" }}>
            <TextInput
              aria-label="DNS zone"
              mono
              style={{ minWidth: 200, flex: 1 }}
              value={dnsZone}
              onChange={(e) => setDnsZone(e.target.value.trim())}
              placeholder="oast.example.com"
            />
            <TextInput
              aria-label="DNS bind address"
              mono
              style={{ width: 130 }}
              value={dnsBind}
              onChange={(e) => {
                setConfirmDnsNetwork(false);
                setDnsBind(e.target.value.trim());
              }}
              placeholder="127.0.0.1"
            />
            <TextInput
              aria-label="DNS port"
              mono
              style={{ width: 80 }}
              inputMode="numeric"
              value={dnsPortText}
              onChange={(e) => setDnsPortText(e.target.value.trim())}
            />
            <TextInput
              aria-label="DNS answer IP"
              mono
              style={{ width: 130 }}
              value={dnsAnswerIp}
              onChange={(e) => setDnsAnswerIp(e.target.value.trim())}
              placeholder="auto"
            />
            <Button variant="primary" disabled={busy} onClick={() => void startDns(false)}>
              {status?.dns ? "Restart" : "Start"}
            </Button>
            {status?.dns && (
              <Button variant="danger" disabled={busy} onClick={() => void stopDns()}>
                Stop
              </Button>
            )}
          </div>
          <span className="wb-muted" style={{ fontSize: "var(--text-xs)" }}>
            For lookups from the internet, delegate the zone to this host (an NS record pointing
            here) and listen on UDP port 53, which needs elevated privileges. A loopback address
            with port 8853 is for local testing.
          </span>
          {confirmDnsNetwork && (
            <RuneCallout
              tone="warn"
              title="Expose the DNS catcher to the network?"
              description={`Any host that can reach ${dnsBind}:${dnsPortText} over UDP can write interaction records into this workspace. Only do this for authorized tests where the target must look up names served by this machine.`}
              onDismiss={() => setConfirmDnsNetwork(false)}
            >
              <div className="wb-toolbar-group">
                <Button variant="danger" onClick={() => void startDns(true)}>
                  Allow network access
                </Button>
                <Button onClick={() => setConfirmDnsNetwork(false)}>Cancel</Button>
              </div>
            </RuneCallout>
          )}

          <div className="wb-row-wrap" style={{ alignItems: "center", gap: "var(--space-xs)" }}>
            {sideLabel("Payloads", "Each identifier is unique; hits are attributed to it.")}
            <TextInput
              aria-label="Number of payloads"
              mono
              style={{ width: 60 }}
              inputMode="numeric"
              value={countText}
              onChange={(e) => setCountText(e.target.value)}
            />
            <Button variant="primary" disabled={busy} onClick={() => void generate("url")}>
              Generate and copy
            </Button>
            {status?.settings.dns_zone && (
              <Button disabled={busy} onClick={() => void generate("dns")}>
                Generate and copy DNS
              </Button>
            )}
            {(snapshot?.identifiers.length ?? 0) > 0 && (
              <Button
                variant="ghost"
                disabled={busy}
                onClick={() =>
                  void run(async () => {
                    await invokeNative("collaborator_forget_identifiers");
                    await poll();
                  })
                }
              >
                Forget all
              </Button>
            )}
          </div>
          {(snapshot?.identifiers.length ?? 0) > 0 && (
            <div style={{ maxHeight: 180, overflow: "auto" }}>
              <Table>
                <TableHead>
                  <TableRow>
                    <TableHeaderCell>Identifier</TableHeaderCell>
                    <TableHeaderCell>DNS host</TableHeaderCell>
                    <TableHeaderCell>Created</TableHeaderCell>
                    <TableHeaderCell>Hits</TableHeaderCell>
                    <TableHeaderCell>Last hit</TableHeaderCell>
                    <TableHeaderCell />
                  </TableRow>
                </TableHead>
                <TableBody>
                  {snapshot?.identifiers.map((row) => (
                    <TableRow key={row.identifier}>
                      <TableCell className="mono">{row.identifier}</TableCell>
                      <TableCell className="mono">{row.dns_host ?? ""}</TableCell>
                      <TableCell>{formatTime(row.created_at_ms)}</TableCell>
                      <TableCell>
                        {row.hits > 0 ? <RuneBadge variant="accent">{row.hits}</RuneBadge> : 0}
                      </TableCell>
                      <TableCell>{row.last_hit_ms ? formatTime(row.last_hit_ms) : ""}</TableCell>
                      <TableCell>
                        <div className="wb-toolbar-group">
                          <Button size="sm" onClick={() => copy(row.url, row.url)}>
                            <CopyIcon size={12} />
                            URL
                          </Button>
                          <Button size="sm" onClick={() => copy(row.identifier, row.identifier)}>
                            <CopyIcon size={12} />
                            ID
                          </Button>
                          {row.dns_host && (
                            <Button
                              size="sm"
                              onClick={() => copy(row.dns_host ?? "", row.dns_host ?? "")}
                            >
                              <CopyIcon size={12} />
                              DNS
                            </Button>
                          )}
                        </div>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          )}

          <div className="wb-row-wrap" style={{ alignItems: "center", gap: "var(--space-xs)" }}>
            {sideLabel(
              "Interactions",
              "Requests and DNS lookups the catchers received, newest first.",
            )}
            <RuneSwitch
              checked={autoPoll}
              ariaLabel="Poll automatically"
              onToggle={() => setAutoPoll((v) => !v)}
            />
            <span style={{ fontSize: "var(--text-xs)" }}>Auto-poll</span>
            <Button onClick={() => void poll()}>Poll now</Button>
            <Button
              variant="ghost"
              onClick={() =>
                void run(async () => {
                  await invokeNative("collaborator_clear_view");
                  setSelectedId(null);
                  await poll();
                })
              }
            >
              Clear view
            </Button>
            <TextInput
              aria-label="Filter interactions"
              style={{ width: 200 }}
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
              placeholder="Filter"
            />
          </div>

          {interactions.length === 0 ? (
            <div className="wb-empty">
              <strong>No interactions</strong>
              <span>
                {status?.running || status?.dns
                  ? "Requests to a payload URL and lookups of a payload host show up here."
                  : "Start the listener or the DNS catcher, then use a payload in the request you are testing."}
              </span>
            </div>
          ) : (
            <div className="wb-stack" style={{ gap: "var(--space-sm)" }}>
              <div style={{ maxHeight: 260, overflow: "auto" }}>
                <Table>
                  <TableHead>
                    <TableRow>
                      <TableHeaderCell>Time</TableHeaderCell>
                      <TableHeaderCell>Payload</TableHeaderCell>
                      <TableHeaderCell>Method</TableHeaderCell>
                      <TableHeaderCell>Path</TableHeaderCell>
                      <TableHeaderCell>Source</TableHeaderCell>
                    </TableRow>
                  </TableHead>
                  <TableBody>
                    {interactions.map((hit) => (
                      <TableRow
                        key={hit.id}
                        className={hit.id === selected?.id ? "selected" : undefined}
                        onClick={() => setSelectedId(hit.id)}
                        style={{ cursor: "pointer" }}
                      >
                        <TableCell>{formatTime(hit.timestamp_ms)}</TableCell>
                        <TableCell className="mono">
                          {hit.matched_identifier ?? <span className="wb-muted">{hit.token}</span>}
                        </TableCell>
                        <TableCell className="mono">{hit.method}</TableCell>
                        <TableCell className="mono">{hit.path}</TableCell>
                        <TableCell className="mono">{hit.remote_addr}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
              {selected && isDnsInteraction(selected) && (
                <div className="wb-stack" style={{ gap: "var(--space-xs)" }}>
                  <strong className="mono" style={{ fontSize: "var(--text-sm)" }}>
                    {selected.method} {selected.path}
                  </strong>
                  <Table>
                    <TableBody>
                      <TableRow>
                        <TableCell>Query type</TableCell>
                        <TableCell className="mono">{dnsQueryType(selected)}</TableCell>
                      </TableRow>
                      <TableRow>
                        <TableCell>Name</TableCell>
                        <TableCell className="mono" style={{ wordBreak: "break-all" }}>
                          {selected.path}
                        </TableCell>
                      </TableRow>
                      <TableRow>
                        <TableCell>Resolver</TableCell>
                        <TableCell className="mono">{selected.remote_addr}</TableCell>
                      </TableRow>
                      <TableRow>
                        <TableCell>Time</TableCell>
                        <TableCell>{new Date(selected.timestamp_ms).toLocaleString()}</TableCell>
                      </TableRow>
                      {selected.matched_identifier && (
                        <TableRow>
                          <TableCell>Payload</TableCell>
                          <TableCell className="mono">{selected.matched_identifier}</TableCell>
                        </TableRow>
                      )}
                    </TableBody>
                  </Table>
                </div>
              )}
              {selected && !isDnsInteraction(selected) && (
                <div className="wb-stack" style={{ gap: "var(--space-xs)" }}>
                  <strong className="mono" style={{ fontSize: "var(--text-sm)" }}>
                    {selected.method} {selected.path}
                  </strong>
                  <span className="wb-muted" style={{ fontSize: "var(--text-xs)" }}>
                    {new Date(selected.timestamp_ms).toLocaleString()} from {selected.remote_addr}
                    {selected.matched_identifier ? ` · payload ${selected.matched_identifier}` : ""}
                    {selected.label ? ` · canary ${selected.label}` : ""}
                  </span>
                  <Table>
                    <TableBody>
                      {callbackHeaders(selected.headers_json).map(([name, value]) => (
                        <TableRow key={name}>
                          <TableCell className="mono">{name}</TableCell>
                          <TableCell className="mono" style={{ wordBreak: "break-all" }}>
                            {value}
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                  <pre className="mono" style={{ whiteSpace: "pre-wrap", margin: 0 }}>
                    {selected.body_preview || "(empty body)"}
                  </pre>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
