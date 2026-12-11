import {
  type KeyboardEvent,
  type RefObject,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { base64ToBytes, bytesToBase64, textToBytes } from "../../lib/bytes";
import {
  heldClock,
  nextSelectedId,
  pathExtension,
  steppedSelection,
  targetChangeError,
} from "../../lib/interceptRules";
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
import { ArrowRightUpIcon, CloseCircleIcon, PlayIcon } from "../PentaIcons";
import { RuneBadge } from "../RunePrimitives";
import { Button, SegmentedControl, Switch, TextArea } from "../ui";
import { HttpMessageView } from "./HttpMessageView";
import { InterceptHistoryTab, InterceptRulesTab, useInterceptSettings } from "./InterceptRulesTab";
import { LuauHooksTab, useLuauHooks } from "./LuauHooksTab";
import { RewriteRulesTab, useRewriteRuleForm } from "./RewriteRulesTab";
import { toast } from "./trafficShared";
import { useSseEvents, WebSocketsTab } from "./WebSocketsTab";

interface InterceptPaneProps {
  pendingIntercepts: PendingInterceptItem[];
  rewriteRules: RewriteRuleItem[];
  wsFrames: WsFrameItem[];
  interceptEnabled: boolean;
  proxyAddr: string | null;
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

type InterceptTab = "queue" | "rules" | "history" | "rewrite" | "ws" | "luau";
const TAB_ORDER: InterceptTab[] = ["queue", "rules", "history", "rewrite", "ws", "luau"];

/** `scheme://host:port/path`: the port is always shown, so the target is never ambiguous. */
function fullTarget(item: PendingInterceptItem): string {
  const host = /:\d+$/.test(item.host)
    ? item.host
    : `${item.host}:${item.scheme === "https" ? 443 : 80}`;
  return `${item.scheme}://${host}${item.path}`;
}

const optionId = (id: number) => `intercept-held-${id}`;

/** The editor for the one selected held message. Keyed by id, so a new message starts clean. */
function InterceptEditor({
  item,
  draft,
  onDraft,
  onResolve,
  onQuickExclude,
  actionsRef,
}: {
  item: PendingInterceptItem;
  /** Edits kept while another message was on show; null when unedited. */
  draft: string | null;
  onDraft: (id: number, text: string | null) => void;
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
  const sentRequest = useMemo(() => {
    if (item.phase !== "response" || !item.request) return null;
    const { headers, body_text, body_b64, was_held } = item.request;
    return {
      raw: buildRawRequest({
        headers,
        body: body_text ?? "",
        method: item.method,
        path: item.path,
        hostPort: item.host,
      }),
      bodyB64: body_b64,
      wasHeld: was_held,
    };
  }, [item]);
  const [busy, setBusy] = useState(false);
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
      toast(err instanceof Error ? err.message : String(err), "danger");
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

  const editor = (
    <div className="icp-editor-text">
      <TextArea
        aria-label={`Raw intercepted ${item.phase} ${item.id}`}
        className="mono"
        spellCheck={false}
        value={raw}
        onChange={(e) => onDraft(item.id, e.target.value === original ? null : e.target.value)}
      />
      {targetError && (
        <span className="icp-field-error" role="alert">
          {targetError}
        </span>
      )}
      {binary && (
        <>
          <span className="pro-row-hint">
            Binary body, {base64ToBytes(item.body_b64).length} bytes. Edit only the start line and
            headers; the bytes are forwarded unchanged.
          </span>
          <HttpMessageView raw={raw} bodyB64={item.body_b64} mode="hex" emptyText="" />
        </>
      )}
    </div>
  );

  return (
    <div {...bind(selection)} className="icp-editor">
      <div className="icp-editor-bar">
        <div className="icp-editor-actions">
          <Button
            variant="primary"
            icon={<PlayIcon size={14} />}
            disabled={busy || targetError !== null}
            onClick={() => void resolve("forward")}
          >
            Forward
          </Button>
          {item.phase === "request" && (
            <Button
              disabled={busy || targetError !== null}
              title="Forward, then hold the response to this request even when Responses is off"
              onClick={() => void resolve("forward", true)}
            >
              Forward, hold response
            </Button>
          )}
          <Button
            variant="danger"
            icon={<CloseCircleIcon size={14} />}
            disabled={busy}
            title="The client gets a 502 page from Penta Intercept; History marks it dropped"
            onClick={() => void resolve("drop")}
          >
            Drop
          </Button>
        </div>
        <div className="icp-editor-actions">
          {item.phase === "request" && (
            <Button
              variant="ghost"
              icon={<ArrowRightUpIcon size={14} />}
              disabled={busy}
              onClick={() => run("repeater", selection)}
            >
              Repeater
            </Button>
          )}
          <Button
            variant="ghost"
            disabled={busy}
            title="Add an exclude rule for this host and forward"
            onClick={() => void onQuickExclude(item.id, "host")}
          >
            Skip this host
          </Button>
          {extension && (
            <Button
              variant="ghost"
              disabled={busy}
              title={`Add an exclude rule for .${extension} files and forward`}
              onClick={() => void onQuickExclude(item.id, "extension")}
            >
              Skip .{extension}
            </Button>
          )}
        </div>
      </div>
      <div className="icp-editor-target mono" title={fullTarget(item)}>
        <span className="icp-target-method">{item.method}</span> {fullTarget(item)}
        {item.http_version && <span className="pro-row-hint"> {item.http_version}</span>}
      </div>
      {sentRequest ? (
        <div className="icp-pair">
          <section className="icp-pair-side" aria-label={`Request answered by ${item.id}`}>
            <div className="icp-pair-label">
              Request sent
              {sentRequest.wasHeld && <RuneBadge variant="subtle">held by you</RuneBadge>}
            </div>
            <HttpMessageView
              raw={sentRequest.raw}
              bodyB64={sentRequest.bodyB64}
              mode="raw"
              emptyText=""
              selection={{
                ref: { kind: "intercept", id: item.id },
                side: "request",
                rawText: sentRequest.raw,
              }}
            />
          </section>
          <section className="icp-pair-side" aria-label={`Held response ${item.id}`}>
            <div className="icp-pair-label">Response, editable</div>
            {editor}
          </section>
        </div>
      ) : (
        editor
      )}
    </div>
  );
}

/** Every held message, oldest first, with keyboard selection. */
function HeldList({
  items,
  selectedId,
  onSelect,
  onResolveAll,
}: {
  items: PendingInterceptItem[];
  selectedId: number | null;
  onSelect: (id: number) => void;
  onResolveAll: (drop: boolean) => void;
}) {
  const ids = items.map((item) => item.id);
  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    const next = steppedSelection(ids, selectedId, e.key);
    if (next === null) return;
    e.preventDefault();
    onSelect(next);
  };

  useEffect(() => {
    if (selectedId !== null) {
      document.getElementById(optionId(selectedId))?.scrollIntoView({ block: "nearest" });
    }
  }, [selectedId]);

  return (
    <div className="icp-queue">
      <div className="icp-queue-bar">
        <span className="pro-row-hint" role="status">
          {items.length} held
        </span>
        <div className="icp-editor-actions">
          <Button variant="ghost" size="sm" onClick={() => onResolveAll(false)}>
            Forward all
          </Button>
          <Button variant="ghost" size="sm" onClick={() => onResolveAll(true)}>
            Drop all
          </Button>
        </div>
      </div>
      <div className="icp-row icp-row-head" aria-hidden="true">
        <span>#</span>
        <span>Time</span>
        <span>Phase</span>
        <span>Method</span>
        <span>Host</span>
        <span>Path</span>
      </div>
      <div
        role="listbox"
        aria-label="Held messages"
        tabIndex={0}
        aria-activedescendant={selectedId === null ? undefined : optionId(selectedId)}
        className="icp-list"
        onKeyDown={onKeyDown}
      >
        {items.map((item) => (
          <div
            key={item.id}
            id={optionId(item.id)}
            role="option"
            tabIndex={-1}
            aria-selected={item.id === selectedId}
            className={`icp-row ${item.id === selectedId ? "selected" : ""}`}
            title={`${item.method} ${fullTarget(item)}`}
            onClick={() => onSelect(item.id)}
            onKeyDown={onKeyDown}
          >
            <span className="mono pro-row-hint">{item.id}</span>
            <span className="mono pro-row-hint">{heldClock(item.held_at_ms)}</span>
            <span className={`icp-phase ${item.phase}`}>
              {item.phase === "request" ? "Request" : `Response ${item.status_code}`}
            </span>
            <span className="mono">{item.method}</span>
            <span className="mono icp-cell">{item.host}</span>
            <span className="mono icp-cell">{item.path}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

export function InterceptPane({
  pendingIntercepts,
  rewriteRules,
  wsFrames,
  interceptEnabled,
  proxyAddr,
  onToggleIntercept,
  onResolveIntercept,
  actionsRef,
  onUpsertRewriteRule,
  onDeleteRewriteRule,
}: InterceptPaneProps) {
  const [interceptTab, setInterceptTab] = useState<InterceptTab>("queue");

  // Reload on every queue change and on the master switch, which App flips.
  const refreshKey = useMemo(
    () => [pendingIntercepts, interceptEnabled],
    [pendingIntercepts, interceptEnabled],
  );
  const settings = useInterceptSettings(refreshKey, toast);
  const requestsEnabled = settings.state.requests_enabled;
  const responsesEnabled = settings.state.responses_enabled;
  const inScopeOnly = settings.state.in_scope_only;
  const queueFull = settings.state.queue_full_forwarded;

  // Messages passed unheld because the queue was full: one toast per new batch.
  const queueFullSeen = useRef(queueFull);
  useEffect(() => {
    if (queueFull > queueFullSeen.current) {
      toast(
        `Intercept queue full: ${queueFull - queueFullSeen.current} message(s) passed without holding. Forward or drop held messages to make room.`,
        "warn",
      );
    }
    queueFullSeen.current = queueFull;
  }, [queueFull]);

  // Forwarding or dropping the selected message moves the selection to the next held one; new
  // arrivals never move it.
  const heldIds = pendingIntercepts.map((item) => item.id);
  const previousIds = useRef<number[]>([]);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const shownId = nextSelectedId(previousIds.current, heldIds, selectedId);
  const shown = pendingIntercepts.find((item) => item.id === shownId) ?? null;
  useEffect(() => {
    previousIds.current = heldIds;
    if (shownId !== selectedId) setSelectedId(shownId);
  });

  // Edits survive switching to another held message, until it is forwarded or dropped.
  const [drafts, setDrafts] = useState<ReadonlyMap<number, string>>(new Map());
  const setDraft = useCallback((id: number, text: string | null) => {
    setDrafts((prev) => {
      const next = new Map(prev);
      if (text === null) next.delete(id);
      else next.set(id, text);
      return next;
    });
  }, []);
  const heldKey = heldIds.join(",");
  useEffect(() => {
    const held = new Set(heldKey.split(",").map(Number));
    setDrafts((prev) => {
      if ([...prev.keys()].every((id) => held.has(id))) return prev;
      return new Map([...prev].filter(([id]) => held.has(id)));
    });
  }, [heldKey]);

  const rewriteForm = useRewriteRuleForm();
  const sseEvents = useSseEvents(interceptTab === "ws", toast);
  const luau = useLuauHooks(interceptTab === "luau", toast);
  const interceptBodyRef = useRef<HTMLDivElement | null>(null);

  useDirectionalSlide(interceptBodyRef, interceptTab, TAB_ORDER, 30, 250);

  const tabs: { key: InterceptTab; label: string; count?: number }[] = [
    { key: "queue", label: "Queue", count: pendingIntercepts.length },
    { key: "rules", label: "Rules", count: settings.state.rules.length },
    { key: "history", label: "History", count: settings.state.history.length },
    { key: "rewrite", label: "Rewrite", count: rewriteRules.length },
    { key: "ws", label: "WebSockets", count: wsFrames.length },
    { key: "luau", label: "Luau hooks" },
  ];

  return (
    <div className="wb-pane icp-pane">
      <div className="icp-toolbar">
        <SegmentedControl
          label="Intercept view"
          className="icp-tabs"
          value={interceptTab}
          options={tabs.map(({ key, label, count }) => ({
            value: key,
            label: (
              <>
                {label}
                {count ? <span className="icp-tab-count">{count}</span> : null}
              </>
            ),
          }))}
          onChange={setInterceptTab}
        />

        <div className="icp-controls">
          <div
            className={`icp-master ${interceptEnabled ? "on" : ""}`}
            title={interceptEnabled ? "Intercept on" : "Intercept off"}
          >
            <Switch label="Intercept" checked={interceptEnabled} onChange={onToggleIntercept} />
            <span className="icp-master-label" aria-hidden="true">
              {interceptEnabled ? "Intercept on" : "Intercept off"}
            </span>
          </div>
          <fieldset
            className="icp-phases"
            aria-label="Messages to hold"
            title={interceptEnabled ? undefined : "Applies once Intercept is on"}
          >
            <Button
              size="sm"
              variant="ghost"
              aria-pressed={requestsEnabled}
              onClick={() => void settings.setPhaseEnabled("request", !requestsEnabled)}
            >
              Requests
            </Button>
            <Button
              size="sm"
              variant="ghost"
              aria-pressed={responsesEnabled}
              onClick={() => void settings.setPhaseEnabled("response", !responsesEnabled)}
            >
              Responses
            </Button>
          </fieldset>
          <div className={`icp-master ${inScopeOnly ? "on" : ""}`} title="In scope only">
            <Switch
              label="In scope only"
              checked={inScopeOnly}
              onChange={(next) => void settings.setInScopeOnly(next)}
            />
            <span className="icp-master-label" aria-hidden="true">
              In scope only
            </span>
          </div>
        </div>
      </div>

      <div ref={interceptBodyRef} className="wb-pane icp-body">
        {interceptTab === "queue" &&
          (pendingIntercepts.length === 0 ? (
            <div className="wb-empty">
              <strong>
                {!proxyAddr
                  ? "Proxy is off"
                  : interceptEnabled
                    ? "Waiting for matching messages"
                    : "Intercept is off"}
              </strong>
              <span>
                {!proxyAddr
                  ? "Start the proxy from the header, then turn Intercept on to hold messages here."
                  : interceptEnabled
                    ? "Requests and responses that match your rules stack here, oldest first, until you forward or drop them."
                    : "Turn Intercept on, then browse through the proxy. Requests and Responses choose what it holds."}
              </span>
            </div>
          ) : (
            <>
              <HeldList
                items={pendingIntercepts}
                selectedId={shownId}
                onSelect={setSelectedId}
                onResolveAll={(drop) => void settings.resolveAll(drop)}
              />
              {shown && (
                <InterceptEditor
                  key={shown.id}
                  item={shown}
                  draft={drafts.get(shown.id) ?? null}
                  onDraft={setDraft}
                  onResolve={onResolveIntercept}
                  onQuickExclude={settings.quickExclude}
                  actionsRef={actionsRef}
                />
              )}
            </>
          ))}

        {interceptTab === "rules" && <InterceptRulesTab settings={settings} />}

        {interceptTab === "history" && <InterceptHistoryTab settings={settings} />}

        {interceptTab === "rewrite" && (
          <RewriteRulesTab
            {...rewriteForm}
            rewriteRules={rewriteRules}
            onUpsertRewriteRule={onUpsertRewriteRule}
            onDeleteRewriteRule={onDeleteRewriteRule}
            showNotice={toast}
          />
        )}

        {interceptTab === "ws" && <WebSocketsTab wsFrames={wsFrames} sseEvents={sseEvents} />}

        {interceptTab === "luau" && <LuauHooksTab {...luau} showNotice={toast} />}
      </div>
    </div>
  );
}
