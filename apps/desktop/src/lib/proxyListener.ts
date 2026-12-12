/** Proxy listener settings as stored by `get/save_proxy_listener_settings`. */
export type UpstreamRuleKind = "direct" | "http" | "socks5";

export interface UpstreamRuleSetting {
  id: string;
  enabled: boolean;
  /** `*`, `host` or `*.domain`, optionally with `:port`. */
  destination: string;
  kind: UpstreamRuleKind;
  proxy_host: string;
  proxy_port: number;
  username: string;
}

export interface ListenerSettings {
  bind_address: string;
  port: number;
  tls_passthrough: string[];
  upstream_rules: UpstreamRuleSetting[];
  /** Refuse upstream certificates that fail verification (off: accept and record the error). */
  verify_upstream_tls: boolean;
  /** Target port for TLS sent straight to the listener (invisible proxying; host from SNI). */
  invisible_tls_port: number;
}

export interface ListenerSettingsView {
  settings: ListenerSettings;
  /** Rule ids that already have a saved password. */
  passwords_set: string[];
}

export interface ProxyCaInfo {
  pem: string;
  path: string;
  fingerprint_sha256: string;
  /** Page the proxy serves itself to download the certificate (`http://penta/`). */
  download_url: string;
}

export interface RegeneratedCa {
  ca: ProxyCaInfo;
  proxy: { listen_addr: string; ca_pem: string } | null;
}

export const DEFAULT_LISTENER_SETTINGS: ListenerSettings = {
  bind_address: "127.0.0.1",
  port: 8788,
  tls_passthrough: [],
  upstream_rules: [],
  verify_upstream_tls: false,
  invisible_tls_port: 443,
};

/** A TCP port typed by the operator (1-65535), or null when it is not one. */
export function parsePort(text: string): number | null {
  const value = text.trim();
  if (!/^\d+$/.test(value)) {
    return null;
  }
  const port = Number(value);
  return port >= 1 && port <= 65535 ? port : null;
}

/** Split pasted text (lines, commas or spaces) into unique, lower-case host patterns. */
export function parseHostList(text: string): string[] {
  const seen = new Set<string>();
  for (const raw of text.split(/[\s,]+/)) {
    const entry = raw.trim().toLowerCase();
    if (entry) {
      seen.add(entry);
    }
  }
  return [...seen];
}

const HOST_CHARS = /^[a-z0-9._:-]+$/i;

/** Why `pattern` is not a valid destination pattern, or null when it is. */
export function hostPatternError(pattern: string): string | null {
  const value = pattern.trim();
  if (!value) {
    return "Enter a host, *.domain or *";
  }
  let host = value;
  let port: string | undefined;
  if (value.startsWith("[")) {
    const close = value.indexOf("]");
    if (close < 0) {
      return `${value}: missing ']'`;
    }
    host = value.slice(1, close);
    const rest = value.slice(close + 1);
    if (rest) {
      if (!rest.startsWith(":")) {
        return `${value}: unexpected text after ']'`;
      }
      port = rest.slice(1);
    }
  } else if (value.split(":").length === 2) {
    [host, port] = value.split(":") as [string, string];
  }
  if (port !== undefined) {
    const n = Number(port);
    if (!/^\d+$/.test(port) || n < 1 || n > 65535) {
      return `${value}: invalid port`;
    }
  }
  if (host === "*") {
    return null;
  }
  const bare = host.startsWith("*.") ? host.slice(2) : host;
  if (!bare || !HOST_CHARS.test(bare) || bare.startsWith(".") || bare.endsWith(".")) {
    return `${value}: use a host name, *.domain or *`;
  }
  return null;
}

/** Parse `host:port` (IPv6 in brackets) for an upstream proxy endpoint. */
export function parseProxyEndpoint(text: string): { host: string; port: number } | null {
  const value = text.trim();
  const match = /^\[([^\]]+)\]:(\d+)$/.exec(value) ?? /^([^:\s/@]+):(\d+)$/.exec(value);
  if (!match) {
    return null;
  }
  const port = Number(match[2]);
  if (port < 1 || port > 65535) {
    return null;
  }
  return { host: match[1] ?? "", port };
}

export function formatProxyEndpoint(rule: Pick<UpstreamRuleSetting, "proxy_host" | "proxy_port">) {
  if (!rule.proxy_host) {
    return "";
  }
  const host = rule.proxy_host.includes(":") ? `[${rule.proxy_host}]` : rule.proxy_host;
  return `${host}:${rule.proxy_port}`;
}

/** Whether binding to `address` keeps the proxy reachable from this machine only. */
export function isLoopbackBind(address: string): boolean {
  const value = address.trim().toLowerCase();
  return value === "::1" || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(value);
}

/**
 * The address clients use for a listener bound to `bind`:`port`, as the backend reports a running
 * proxy (`client_proxy_addr`): an unspecified bind becomes loopback, IPv6 goes in brackets.
 */
function clientAddr(bind: string, port: number): string {
  const value = bind.trim();
  const host = value === "0.0.0.0" ? "127.0.0.1" : value === "::" ? "::1" : value;
  return host.includes(":") ? `[${host}]:${port}` : `${host}:${port}`;
}

/**
 * Status line for the listener: `runningAddr` is the live proxy address the app header shows
 * (null when stopped); a running proxy on another address than the saved one needs a restart.
 */
export function listenerStatus(
  saved: Pick<ListenerSettings, "bind_address" | "port"> | null,
  runningAddr: string | null,
): { running: boolean; restartRequired: boolean } {
  return {
    running: runningAddr !== null,
    restartRequired:
      runningAddr !== null &&
      saved !== null &&
      clientAddr(saved.bind_address, saved.port) !== runningAddr,
  };
}

/** Move the rule at `index` by `delta` positions; out-of-range moves return the same list. */
export function moveRule<T>(rules: T[], index: number, delta: number): T[] {
  const target = index + delta;
  if (index < 0 || index >= rules.length || target < 0 || target >= rules.length) {
    return rules;
  }
  const next = [...rules];
  const [item] = next.splice(index, 1);
  next.splice(target, 0, item as T);
  return next;
}
