import { type RefObject, useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { LoaderStyle } from "../../lib/appearance";
import { base64ToBytes, bytesToBase64, textToBytes } from "../../lib/bytes";
import {
  interceptSummary,
  nextSelectedId,
  pathExtension,
  targetChangeError,
} from "../../lib/interceptRules";
import { invokeNative } from "../../lib/ipc";
import type { MessageSelection } from "../../lib/messageActions";
import {
  bodyTextUnedited,
  buildRawRequest,
  buildRawResponse,
  buildTrafficUrl,
  parseRawRequest,
  parseRawResponse,
} from "../../lib/rawHttp";
import type {
  InterceptResolution,
  PendingInterceptItem,
  RewriteRuleItem,
  WsFrameItem,
} from "../../lib/types";
import { useDirectionalSlide } from "../../lib/useFlipSlide";
import { useMessageActions } from "../MessageContextMenu";
import { ArrowRightUpIcon, CloseCircleIcon, CopyIcon, PlayIcon } from "../PentaIcons";
import { PentaSpinner } from "../PentaSpinner";
import { RuneCallout, RuneSwitch } from "../RunePrimitives";
import { SlidingSeg } from "../SlidingSeg";
import { HttpMessageView } from "./HttpMessageView";
import { InterceptHistoryTab, InterceptRulesTab, useInterceptSettings } from "./InterceptRulesTab";
import { LuauHooksTab, useLuauHooks } from "./LuauHooksTab";
import { RewriteRulesTab, useRewriteRuleForm } from "./RewriteRulesTab";
import { type NoticeTone, type TrafficNotice, TrafficNoticeBanner } from "./trafficShared";
import { useSseEvents, WebSocketsTab } from "./WebSocketsTab";

interface InterceptPaneProps {
  pendingIntercepts: PendingInterceptItem[];
  rewriteRules: RewriteRuleItem[];
  wsFrames: WsFrameItem[];
  interceptEnabled: boolean;
  proxyAddr: string | null;
  openingBrowser: boolean;
  onOpenBrowser: () => void;
  spinnerStyle: LoaderStyle;
  onToggleIntercept: (enabled: boolean) => void;
  onResolveIntercept: (id: number, resolution: InterceptResolution) => Promise<void> | void;
  /** Filled with the selected message's forward and drop while the queue shows it (shortcuts). */
  actionsRef?: RefObject<InterceptActions | null>;
  onUpsertRewriteRule: (rule: RewriteRuleItem) => void;
  onDeleteRewriteRule: (id: string) => void;
}

export interface InterceptActions {
  forward: () => Promise<void>;
  drop: () => Promise<void>;
}

/** `scheme://host:port/path`: the port is always shown, so the target is never ambiguous. */
function fullTarget(item: PendingInterceptItem): string {
  const host = /:\d+$/.test(item.host)
    ? item.host
    : `${item.host}:${item.scheme === "https" ? 443 : 80}`;
  return `${item.scheme}://${host}${item.path}`;
}

const phaseLabel = (item: PendingInterceptItem) =>
  item.phase === "request" ? "Request" : `Response ${item.status_code}`;

/** The editor for the one selected held message. Keyed by id, so a new message starts clean. */
function InterceptEditor({
  item,
  onResolve,
  onQuickExclude,
  actionsRef,
}: {
  item: PendingInterceptItem;
  onResolve: InterceptPaneProps["onResolveIntercept"];
  onQuickExclude: (id: number, kind: "host" | "extension") => Promise<void>;
  actionsRef?: InterceptPaneProps["actionsRef"];
}) {
  const { bind, run } = useMessageActions();
  const extension = pathExtension(item.path);
  const binary = item.body_text === null;
  const original = useMemo(() => {
    const content = { headers: item.headers, body: item.body_text ?? "" };
    return item.phase === "request"
      ? buildRawRequest({ ...content, method: item.method, path: item.path, hostPort: item.host })
      : buildRawResponse({ ...content, statusCode: item.status_code });
  }, [item]);
  const [draft, setDraft] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const raw = draft ?? original;

  /** Shown while typing: an edit that aims the request at another host cannot be forwarded. */
  const targetError = useMemo(() => {
    if (item.phase !== "request" || draft === null) return null;
    try {
      const { url, headers } = parseRawRequest(draft);
      return targetChangeError(item, { url, headers });
    } catch {
      return null;
    }
  }, [item, draft]);

  /** Edited body bytes (base64), or null to forward the held bytes unchanged. */
  const editedBody = (body: string): string | null => {
    if (binary) {
      if (body !== "") {
        throw new Error("This body is binary; edit only the start line and headers.");
      }
      return null;
    }
    return item.body_text !== null && bodyTextUnedited(body, item.body_text)
      ? null
      : bytesToBase64(textToBytes(body));
  };

  const resolve = async (action: "forward" | "drop", interceptResponse = false) => {
    setError("");
    setBusy(true);
    try {
      let resolution: InterceptResolution;
      if (action === "drop") {
        resolution = { action, reason: "Dropped by operator" };
      } else if (raw === original) {
        resolution = { action, intercept_response: interceptResponse };
      } else if (item.phase === "request") {
        if (targetError) throw new Error(targetError);
        const { method, path, url, headers, body } = parseRawRequest(raw);
        resolution = {
          action: "modify",
          method,
          path: url ?? path,
          headers,
          body_b64: editedBody(body),
          intercept_response: interceptResponse,
        };
      } else {
        const { statusCode, headers, body } = parseRawResponse(raw);
        resolution = {
          action: "modify",
          status_code: statusCode,
          headers,
          body_b64: editedBody(body),
        };
      }
      await onResolve(item.id, resolution);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  // Re-registered every render so the shortcuts forward the current draft.
  useEffect(() => {
    if (!actionsRef) return;
    actionsRef.current = { forward: () => resolve("forward"), drop: () => resolve("drop") };
    return () => {
      actionsRef.current = null;
    };
  });

  const selection = (): MessageSelection => {
    if (item.phase === "request" && draft !== null) {
      const { method, path, url, headers, body } = parseRawRequest(raw);
      const edited = editedBody(body);
      return {
        ref: {
          kind: "raw",
          request: {
            method,
            url: url ?? buildTrafficUrl({ host: item.host, path, scheme: item.scheme }),
            headers,
            body,
            bodyB64: edited ?? item.body_b64,
          },
        },
        side: "request",
        rawText: raw,
      };
    }
    return { ref: { kind: "intercept", id: item.id }, side: item.phase, rawText: raw };
  };

  return (
    <div
      {...bind(selection)}
      style={{
        flex: 1,
        minWidth: 0,
        padding: "var(--space-sm) var(--space-md)",
        display: "flex",
        flexDirection: "column",
        gap: "var(--space-xs)",
        overflow: "auto",
      }}
    >
      <div className="wb-toolbar-group" style={{ flexWrap: "wrap", gap: "var(--space-xs)" }}>
        <span className="pro-row-hint">{phaseLabel(item)}</span>
        <span className="mono" style={{ fontWeight: 600, overflowWrap: "anywhere" }}>
          {item.method} {fullTarget(item)}
        </span>
        {item.http_version ? (
          <span className="mono pro-row-hint" title="HTTP version">
            {item.http_version}
          </span>
        ) : null}
      </div>
      <div className="wb-toolbar-group" style={{ flexWrap: "wrap" }}>
        <button
          type="button"
          className="wb-btn wb-btn-primary"
          disabled={busy || targetError !== null}
          onClick={() => void resolve("forward")}
        >
          <PlayIcon size={13} />
          Forward
        </button>
        {item.phase === "request" && (
          <button
            type="button"
            className="wb-btn"
            disabled={busy || targetError !== null}
            title="Forward, then hold the response to this request even when Responses is off"
            onClick={() => void resolve("forward", true)}
          >
            <PlayIcon size={13} />
            Forward and intercept response
          </button>
        )}
        <button
          type="button"
          className="wb-btn wb-btn-danger"
          disabled={busy}
          title="The client gets a 502 page from Penta Intercept; History marks it dropped"
          onClick={() => void resolve("drop")}
        >
          <CloseCircleIcon size={13} />
          Drop
        </button>
        {item.phase === "request" && (
          <button
            type="button"
            className="wb-btn"
            disabled={busy}
            onClick={() => run("repeater", selection)}
          >
            <ArrowRightUpIcon size={13} />
            Send to Repeater
          </button>
        )}
        <button
          type="button"
          className="wb-btn"
          disabled={busy}
          title="Add an exclude rule for this host and forward"
          onClick={() => void onQuickExclude(item.id, "host")}
        >
          Don't intercept this host
        </button>
        {extension && (
          <button
            type="button"
            className="wb-btn"
            disabled={busy}
            title={`Add an exclude rule for .${extension} files and forward`}
            onClick={() => void onQuickExclude(item.id, "extension")}
          >
            Don't intercept .{extension}
          </button>
        )}
      </div>
      <textarea
        aria-label={`Raw intercepted ${item.phase} ${item.id}`}
        className="wb-textarea mono"
        style={{ flex: 1, minHeight: 200 }}
        spellCheck={false}
        value={raw}
        onChange={(e) => {
          setDraft(e.target.value);
          setError("");
        }}
      />
      {targetError && <RuneCallout tone="danger" description={targetError} />}
      {binary && (
        <>
          <span className="wb-muted" role="status">
            Binary body, {base64ToBytes(item.body_b64).length} bytes. Edit only the start line and
            headers; the bytes are forwarded unchanged.
          </span>
          <HttpMessageView raw={raw} bodyB64={item.body_b64} mode="hex" emptyText="" />
        </>
      )}
      {error && error !== targetError && <RuneCallout tone="danger" description={error} />}
    </div>
  );
}

export function InterceptPane({
  pendingIntercepts,
  rewriteRules,
  wsFrames,
  interceptEnabled,
  proxyAddr,
  openingBrowser,
  onOpenBrowser,
  spinnerStyle,
  onToggleIntercept,
  onResolveIntercept,
  actionsRef,
  onUpsertRewriteRule,
  onDeleteRewriteRule,
}: InterceptPaneProps) {
  const [interceptTab, setInterceptTab] = useState<
    "queue" | "rules" | "history" | "rewrite" | "ws" | "luau"
  >("queue");
  const [caCertificate, setCaCertificate] = useState<{ pem: string; path: string } | null>(null);
  const [notice, setNotice] = useState<TrafficNotice | null>(null);

  const showNotice = useCallback((text: string, tone: NoticeTone = "info") => {
    setNotice({ text, tone });
  }, []);

  // Reload on every queue change and on the master switch, which App flips.
  const refreshKey = useMemo(
    () => [pendingIntercepts, interceptEnabled],
    [pendingIntercepts, interceptEnabled],
  );
  const settings = useInterceptSettings(refreshKey, showNotice);
  const requestsEnabled = settings.state.requests_enabled;
  const responsesEnabled = settings.state.responses_enabled;
  const inScopeOnly = settings.state.in_scope_only;
  const queueFull = settings.state.queue_full_forwarded;
  const [queueFullSeen, setQueueFullSeen] = useState(0);

  // Forwarding or dropping the selected message moves the selection to the next held one.
  const heldIds = pendingIntercepts.map((item) => item.id);
  const previousIds = useRef<number[]>([]);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const shownId = nextSelectedId(previousIds.current, heldIds, selectedId);
  const shown = pendingIntercepts.find((item) => item.id === shownId) ?? null;
  useEffect(() => {
    previousIds.current = heldIds;
    if (shownId !== selectedId) setSelectedId(shownId);
  });
  const rewriteForm = useRewriteRuleForm();
  const sseEvents = useSseEvents(interceptTab === "ws", setNotice);
  const luau = useLuauHooks(interceptTab === "luau", setNotice);
  const interceptBodyRef = useRef<HTMLDivElement | null>(null);

  useDirectionalSlide(
    interceptBodyRef,
    interceptTab,
    ["queue", "rules", "history", "rewrite", "ws", "luau"],
    30,
    250,
  );

  const handleGetCa = async () => {
    try {
      const certificate = await invokeNative<{ pem: string; path: string }>("get_proxy_ca");
      if (certificate) {
        setCaCertificate(certificate);
      } else {
        showNotice("The proxy CA is available inside Penta.app.");
      }
    } catch (err) {
      showNotice(String(err), "danger");
    }
  };

  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div className="wb-toolbar">
        <SlidingSeg activeKey={interceptTab}>
          <button
            type="button"
            className={`wb-seg-btn ${interceptTab === "queue" ? "active" : ""}`}
            onClick={() => setInterceptTab("queue")}
          >
            Intercept queue ({pendingIntercepts.length})
          </button>
          <button
            type="button"
            className={`wb-seg-btn ${interceptTab === "rules" ? "active" : ""}`}
            onClick={() => setInterceptTab("rules")}
          >
            Intercept rules ({settings.state.rules.length})
          </button>
          <button
            type="button"
            className={`wb-seg-btn ${interceptTab === "history" ? "active" : ""}`}
            onClick={() => setInterceptTab("history")}
          >
            History ({settings.state.history.length})
          </button>
          <button
            type="button"
            className={`wb-seg-btn ${interceptTab === "rewrite" ? "active" : ""}`}
            onClick={() => setInterceptTab("rewrite")}
          >
            Rewrite rules ({rewriteRules.length})
          </button>
          <button
            type="button"
            className={`wb-seg-btn ${interceptTab === "ws" ? "active" : ""}`}
            onClick={() => setInterceptTab("ws")}
          >
            WebSockets ({wsFrames.length})
          </button>
          <button
            type="button"
            className={`wb-seg-btn ${interceptTab === "luau" ? "active" : ""}`}
            onClick={() => setInterceptTab("luau")}
          >
            Luau Hooks
          </button>
        </SlidingSeg>

        <div className="wb-toolbar-group" style={{ flexWrap: "wrap" }}>
          <button
            type="button"
            className="wb-btn wb-btn-primary"
            disabled={openingBrowser}
            onClick={onOpenBrowser}
          >
            {openingBrowser && (
              <PentaSpinner variant={spinnerStyle} size={13} label="Opening browser" />
            )}
            Open browser
          </button>
          <button type="button" className="wb-btn" onClick={() => void handleGetCa()}>
            CA certificate
          </button>
          <span className="pro-row-hint" role="status">
            {proxyAddr ? `Proxy listening on ${proxyAddr}` : "Proxy off"}
          </span>
        </div>

        <div className="wb-toolbar-group">
          <span
            style={{
              fontSize: "var(--text-xs)",
              color: inScopeOnly ? "var(--ink-bright)" : "var(--ink-muted)",
            }}
          >
            In scope only
          </span>
          <RuneSwitch
            checked={inScopeOnly}
            ariaLabel="Intercept only in-scope messages"
            onToggle={() => void settings.setInScopeOnly(!inScopeOnly)}
          />
          <span className="pro-row-hint" role="status">
            {interceptSummary(interceptEnabled, {
              requests: requestsEnabled,
              responses: responsesEnabled,
            })}
          </span>
          <RuneSwitch
            checked={interceptEnabled}
            ariaLabel="Intercept on / off"
            onToggle={() => onToggleIntercept(!interceptEnabled)}
          />
          <span
            style={{
              fontSize: "var(--text-xs)",
              color: requestsEnabled ? "var(--ink-bright)" : "var(--ink-muted)",
            }}
          >
            Requests
          </span>
          <RuneSwitch
            checked={requestsEnabled}
            ariaLabel="Hold requests while intercept is on"
            onToggle={() => void settings.setPhaseEnabled("request", !requestsEnabled)}
          />
          <span
            style={{
              fontSize: "var(--text-xs)",
              color: responsesEnabled ? "var(--ink-bright)" : "var(--ink-muted)",
            }}
          >
            Responses
          </span>
          <RuneSwitch
            checked={responsesEnabled}
            ariaLabel="Hold responses while intercept is on"
            onToggle={() => void settings.setPhaseEnabled("response", !responsesEnabled)}
          />
        </div>
      </div>

      <TrafficNoticeBanner notice={notice} onDismiss={() => setNotice(null)} />

      {queueFull > queueFullSeen && (
        <div style={{ padding: "var(--space-sm) var(--space-md) 0" }}>
          <RuneCallout
            tone="warn"
            title="Intercept queue full"
            description={`${queueFull - queueFullSeen} message(s) were forwarded without holding because the queue was full. Forward or drop held messages to make room.`}
            onDismiss={() => setQueueFullSeen(queueFull)}
          />
        </div>
      )}

      {caCertificate && (
        <div style={{ padding: "var(--space-sm) var(--space-md) 0" }}>
          <RuneCallout
            title="Proxy CA certificate"
            description={
              <>
                <code className="penta-inline-code" style={{ overflowWrap: "anywhere" }}>
                  {caCertificate.path}
                </code>
                <div>
                  Only needed for browsers Penta did not open: import this file as a trusted
                  root/authority.
                </div>
              </>
            }
            onDismiss={() => setCaCertificate(null)}
          >
            <button
              type="button"
              className="wb-btn wb-btn-xs"
              onClick={async () => {
                try {
                  await navigator.clipboard.writeText(caCertificate.pem);
                  showNotice("Copied CA certificate PEM.");
                } catch (err) {
                  showNotice(`Clipboard copy failed: ${String(err)}`, "warn");
                }
              }}
            >
              <CopyIcon size={13} />
              Copy PEM
            </button>
          </RuneCallout>
        </div>
      )}

      <div ref={interceptBodyRef} className="wb-pane" style={{ flex: 1 }}>
        {interceptTab === "queue" &&
          (pendingIntercepts.length === 0 ? (
            <div className="wb-empty">
              <strong>
                {interceptEnabled ? "Waiting for matching messages" : "Intercept is off"}
              </strong>
              <span>
                {interceptEnabled
                  ? "Proxied requests and responses that match your intercept rules pause here so you can inspect, edit, forward, or drop them."
                  : "Turn Intercept on, then browse in the browser opened with Open browser. Requests and Responses choose what it holds."}
              </span>
            </div>
          ) : (
            <div style={{ flex: 1, display: "flex", minHeight: 0 }}>
              <div
                className="wb-scroll"
                style={{
                  width: 300,
                  flexShrink: 0,
                  borderRight: "1px solid var(--border-subtle)",
                  padding: "var(--space-sm)",
                }}
              >
                <div className="wb-toolbar-group" style={{ marginBottom: "var(--space-sm)" }}>
                  <button
                    type="button"
                    className="wb-btn wb-btn-primary"
                    onClick={() => void settings.resolveAll(false)}
                  >
                    <PlayIcon size={13} />
                    Forward all
                  </button>
                  <button
                    type="button"
                    className="wb-btn wb-btn-danger"
                    onClick={() => void settings.resolveAll(true)}
                  >
                    <CloseCircleIcon size={13} />
                    Drop all
                  </button>
                </div>
                <div role="listbox" aria-label="Held messages">
                  {pendingIntercepts.map((item) => (
                    <button
                      key={item.id}
                      type="button"
                      role="option"
                      aria-selected={item.id === shownId}
                      className="wb-muted"
                      style={{
                        display: "block",
                        width: "100%",
                        textAlign: "left",
                        padding: "var(--space-xs)",
                        border: "none",
                        borderRadius: 4,
                        background: item.id === shownId ? "var(--bg-active)" : "transparent",
                        color: "inherit",
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                      }}
                      title={`${phaseLabel(item)} ${item.method} ${fullTarget(item)}`}
                      onClick={() => setSelectedId(item.id)}
                    >
                      <span className="wb-muted">#{item.id} </span>
                      <span className="mono">
                        {item.phase === "request" ? item.method : item.status_code} {item.host}
                        {item.path}
                      </span>
                    </button>
                  ))}
                </div>
              </div>
              {shown && (
                <InterceptEditor
                  key={shown.id}
                  item={shown}
                  onResolve={onResolveIntercept}
                  onQuickExclude={settings.quickExclude}
                  actionsRef={actionsRef}
                />
              )}
            </div>
          ))}

        {interceptTab === "rules" && <InterceptRulesTab settings={settings} />}

        {interceptTab === "history" && <InterceptHistoryTab settings={settings} />}

        {interceptTab === "rewrite" && (
          <RewriteRulesTab
            {...rewriteForm}
            rewriteRules={rewriteRules}
            onUpsertRewriteRule={onUpsertRewriteRule}
            onDeleteRewriteRule={onDeleteRewriteRule}
            showNotice={showNotice}
          />
        )}

        {interceptTab === "ws" && <WebSocketsTab wsFrames={wsFrames} sseEvents={sseEvents} />}

        {interceptTab === "luau" && <LuauHooksTab {...luau} showNotice={showNotice} />}
      </div>
    </div>
  );
}
