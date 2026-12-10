import { useCallback, useMemo, useRef, useState } from "react";
import type { LoaderStyle } from "../../lib/appearance";
import { base64ToBytes, bytesToBase64, textToBytes } from "../../lib/bytes";
import { pathExtension } from "../../lib/interceptRules";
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
  onUpsertRewriteRule: (rule: RewriteRuleItem) => void;
  onDeleteRewriteRule: (id: string) => void;
}

function InterceptQueueItem({
  item,
  onResolve,
  onQuickExclude,
}: {
  item: PendingInterceptItem;
  onResolve: InterceptPaneProps["onResolveIntercept"];
  onQuickExclude: (id: number, kind: "host" | "extension") => Promise<void>;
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

  const resolve = async (action: "forward" | "drop") => {
    setError("");
    setBusy(true);
    try {
      let resolution: InterceptResolution;
      if (action === "drop") {
        resolution = { action, status_code: 499, reason: "Dropped by operator" };
      } else if (raw === original) {
        resolution = { action };
      } else if (item.phase === "request") {
        const { method, path, headers, body } = parseRawRequest(raw);
        resolution = { action: "modify", method, path, headers, body_b64: editedBody(body) };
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
      className="pro-card"
      style={{
        marginBottom: "var(--space-sm)",
        padding: "var(--space-sm)",
        display: "flex",
        flexDirection: "column",
        gap: "var(--space-xs)",
      }}
    >
      <div
        className="wb-toolbar-group"
        style={{ justifyContent: "space-between", flexWrap: "wrap" }}
      >
        <span className="mono" style={{ fontWeight: 600 }}>
          #{item.id} [{item.phase}] {item.method} {item.scheme}://{item.host}
          {item.path}
        </span>
        <div className="wb-toolbar-group" style={{ flexWrap: "wrap" }}>
          <button
            type="button"
            className="wb-btn wb-btn-primary"
            disabled={busy}
            onClick={() => void resolve("forward")}
          >
            <PlayIcon size={13} />
            Forward
          </button>
          <button
            type="button"
            className="wb-btn wb-btn-danger"
            disabled={busy}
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
      </div>
      <textarea
        aria-label={`Raw intercepted ${item.phase} ${item.id}`}
        className="wb-textarea"
        rows={8}
        spellCheck={false}
        value={raw}
        onChange={(e) => {
          setDraft(e.target.value);
          setError("");
        }}
      />
      {binary && (
        <>
          <span className="wb-muted" role="status">
            Binary body, {base64ToBytes(item.body_b64).length} bytes. Edit only the start line and
            headers; the bytes are forwarded unchanged.
          </span>
          <HttpMessageView raw={raw} bodyB64={item.body_b64} mode="hex" emptyText="" />
        </>
      )}
      {error && <RuneCallout tone="danger" description={error} />}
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

  const settings = useInterceptSettings(pendingIntercepts, showNotice);
  const responsesEnabled = settings.state.responses_enabled;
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
              color: interceptEnabled ? "var(--ink-bright)" : "var(--ink-muted)",
            }}
          >
            Requests
          </span>
          <RuneSwitch
            checked={interceptEnabled}
            ariaLabel="Toggle live request intercept"
            onToggle={() => onToggleIntercept(!interceptEnabled)}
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
            ariaLabel="Toggle live response intercept"
            onToggle={() => void settings.setResponsesEnabled(!responsesEnabled)}
          />
        </div>
      </div>

      <TrafficNoticeBanner notice={notice} onDismiss={() => setNotice(null)} />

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
                {interceptEnabled || responsesEnabled
                  ? "Waiting for matching messages"
                  : "Intercept is off"}
              </strong>
              <span>
                {interceptEnabled || responsesEnabled
                  ? "Proxied requests and responses that match your intercept rules pause here so you can inspect, edit, forward, or drop them."
                  : "Turn on Requests or Responses, then browse in the browser opened with Open browser."}
              </span>
            </div>
          ) : (
            <div className="wb-scroll" style={{ padding: "var(--space-md)" }}>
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
              {pendingIntercepts.map((item) => (
                <InterceptQueueItem
                  key={`${item.id}:${item.phase}`}
                  item={item}
                  onResolve={onResolveIntercept}
                  onQuickExclude={settings.quickExclude}
                />
              ))}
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
