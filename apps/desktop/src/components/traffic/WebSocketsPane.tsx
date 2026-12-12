import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { invokeNative, isTauriRuntime, listenNative } from "../../lib/ipc";
import { trafficMessage } from "../../lib/messageActions";
import { notify } from "../../lib/notify";
import {
  DIRECTION_ARROW,
  DIRECTION_LABEL,
  formatBytes,
  formatClock,
  formatHeaderLines,
  formatHexDump,
  hexError,
  hexToText,
  moveItem,
  parseHeaderLines,
  spacedHex,
  textToHex,
  type WsConnectionItem,
  type WsDirection,
  type WsFrameDetailItem,
  type WsFrameRecordItem,
  type WsHeldFrameItem,
  type WsInterceptStateItem,
  type WsPayloadInput,
  type WsPayloadMode,
  type WsRepeaterOpenedItem,
  type WsRepeaterTemplateItem,
  type WsRewriteRuleItem,
} from "../../lib/websockets";
import { useMessageActions } from "../MessageContextMenu";
import { RuneBadge, RuneCallout, RuneSwitch } from "../RunePrimitives";
import {
  Button,
  SegmentedControl,
  Select,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeaderCell,
  TableRow,
  TextArea,
  TextInput,
} from "../ui";
import { appendNewerById } from "./historyLive";

type WsTab = "history" | "intercept" | "rules" | "repeater";

const TABS: Array<{ key: WsTab; label: string }> = [
  { key: "history", label: "History" },
  { key: "intercept", label: "Intercept" },
  { key: "rules", label: "Match & replace" },
  { key: "repeater", label: "Repeater" },
];

const WS_EVENT_KINDS: Record<string, true> = {
  web_socket_frame_captured: true,
  traffic_intercept_paused: true,
  traffic_intercept_resolved: true,
};

/**
 * Reports a load that reruns on every WebSocket event once per failure streak: the first
 * failure toasts, later ones stay quiet until a load succeeds again.
 */
export function failureStreak(report: (message: string) => void) {
  let failing = false;
  return {
    ok() {
      failing = false;
    },
    fail(err: unknown) {
      if (!failing) report(String(err));
      failing = true;
    },
  };
}

const useFailureStreak = () => useState(() => failureStreak((m) => notify(m, "error")))[0];

/** Calls `onChange` (debounced) whenever the backend reports WebSocket activity. */
function useWsActivity(onChange: () => void) {
  const latest = useRef(onChange);
  latest.current = onChange;
  useEffect(() => {
    let timer: number | undefined;
    let unlisten: (() => void) | undefined;
    let active = true;
    void listenNative<{ kind?: string }>("penta://event", (ev) => {
      if (!ev?.kind || !WS_EVENT_KINDS[ev.kind]) return;
      timer ??= window.setTimeout(() => {
        timer = undefined;
        latest.current();
      }, 200);
    }).then((stop) => {
      if (active) unlisten = stop;
      else stop();
    });
    return () => {
      active = false;
      window.clearTimeout(timer);
      unlisten?.();
    };
  }, []);
}

function PayloadEditor({
  mode,
  value,
  onModeChange,
  onChange,
  label,
  rows = 8,
}: {
  mode: WsPayloadMode;
  value: string;
  onModeChange: (mode: WsPayloadMode, value: string) => void;
  onChange: (value: string) => void;
  label: string;
  rows?: number;
}) {
  const switchMode = (next: WsPayloadMode) => {
    if (next === mode) return;
    if (next === "hex") {
      onModeChange("hex", spacedHex(textToHex(value)));
      return;
    }
    const text = hexToText(value);
    if (text !== null) onModeChange("text", text);
  };
  const error = mode === "hex" ? hexError(value) : null;
  const textBlocked = mode === "hex" && hexToText(value) === null;
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "var(--space-xs)", flex: 1 }}>
      <SegmentedControl
        label="Payload encoding"
        value={mode}
        options={[
          {
            value: "text",
            label: "Text",
            disabled: textBlocked,
            title: textBlocked ? "These bytes are not valid UTF-8 text" : undefined,
          },
          { value: "hex", label: "Hex" },
        ]}
        onChange={switchMode}
      />
      <TextArea
        className="mono"
        aria-label={label}
        rows={rows}
        style={{ flex: 1 }}
        value={value}
        onChange={(e) => onChange(e.target.value)}
      />
      {error && (
        <span style={{ color: "var(--sem-err)", fontSize: "var(--text-xs)" }}>{error}</span>
      )}
    </div>
  );
}

function FramesTable({
  frames,
  selectedId,
  onSelect,
}: {
  frames: WsFrameRecordItem[];
  selectedId: number | null;
  onSelect: (id: number) => void;
}) {
  return (
    <Table aria-label="WebSocket frames">
      <TableHead>
        <TableRow>
          <TableHeaderCell style={{ width: 28 }} />
          <TableHeaderCell>Type</TableHeaderCell>
          <TableHeaderCell>Length</TableHeaderCell>
          <TableHeaderCell>Time</TableHeaderCell>
          <TableHeaderCell>Payload</TableHeaderCell>
        </TableRow>
      </TableHead>
      <TableBody>
        {frames.map((f) => (
          <TableRow
            key={f.id}
            className={f.id === selectedId ? "selected" : ""}
            onClick={() => onSelect(f.id)}
          >
            <TableCell title={DIRECTION_LABEL[f.direction]}>
              {DIRECTION_ARROW[f.direction]}
            </TableCell>
            <TableCell className="mono">
              {f.opcode}
              {f.edited && (
                <>
                  {" "}
                  <RuneBadge variant="warn">edited</RuneBadge>
                </>
              )}
            </TableCell>
            <TableCell className="mono">{formatBytes(f.payload_len)}</TableCell>
            <TableCell className="mono">{formatClock(f.timestamp_ms)}</TableCell>
            <TableCell className="mono" style={{ whiteSpace: "nowrap", overflow: "hidden" }}>
              {f.payload_preview}
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}

function FrameDetail({ frameId }: { frameId: number | null }) {
  const [detail, setDetail] = useState<WsFrameDetailItem | null>(null);
  const [view, setView] = useState<WsPayloadMode>("text");
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setDetail(null);
    setError(null);
    if (frameId === null) return;
    let active = true;
    invokeNative<WsFrameDetailItem>("get_ws_frame_detail", { frameId })
      .then((res) => {
        if (!active || !res) return;
        setDetail(res);
        setView(res.payload?.text === null ? "hex" : "text");
      })
      .catch((err: unknown) => active && setError(String(err)));
    return () => {
      active = false;
    };
  }, [frameId]);

  if (frameId === null) {
    return (
      <div className="wb-empty">
        <span>Select a frame to see its payload.</span>
      </div>
    );
  }
  if (error) return <RuneCallout tone="danger" description={error} />;
  if (!detail) return null;
  const payload = detail.payload;
  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div className="wb-toolbar">
        <div className="wb-toolbar-group">
          <SegmentedControl
            label="Frame view"
            value={view}
            options={[
              { value: "text", label: "Text" },
              { value: "hex", label: "Hex" },
            ]}
            onChange={setView}
          />
          <span className="mono" style={{ fontSize: "var(--text-xs)" }}>
            {DIRECTION_LABEL[detail.frame.direction]} · {detail.frame.opcode} ·{" "}
            {formatBytes(detail.frame.payload_len)}
          </span>
        </div>
      </div>
      <div className="wb-scroll">
        {!payload ? (
          <RuneCallout tone="warn" description="The payload of this frame is no longer stored." />
        ) : (
          <pre className="mono" style={{ margin: 0, padding: "var(--space-sm) var(--space-md)" }}>
            {view === "hex"
              ? formatHexDump(payload.hex)
              : (payload.text ?? "Binary payload: switch to Hex to view it.")}
          </pre>
        )}
      </div>
    </div>
  );
}

/** Frames fetched per request; the list pages further as the operator scrolls. */
const FRAME_PAGE = 500;
/** Distance from the bottom (px) at which the next page loads. */
const FRAME_PAGE_MARGIN = 200;

function HistoryTab({ onOpenRepeater }: { onOpenRepeater: (connectionId: number) => void }) {
  const { bind } = useMessageActions();
  const [connections, setConnections] = useState<WsConnectionItem[]>([]);
  const [selectedConn, setSelectedConn] = useState<number | null>(null);
  const [frames, setFrames] = useState<WsFrameRecordItem[]>([]);
  const [selectedFrame, setSelectedFrame] = useState<number | null>(null);
  const connRef = useRef<number | null>(null);
  const framesRef = useRef<WsFrameRecordItem[]>([]);
  /** True once a fetch returned fewer frames than asked: new frames then arrive by tailing. */
  const exhaustedRef = useRef(false);
  /** Connection whose frames are being fetched; a switch to another connection is never blocked. */
  const busyRef = useRef<number | null>(null);
  const tailPendingRef = useRef(false);
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const stickRef = useRef(true);

  const connectionsLoad = useFailureStreak();
  const framesLoad = useFailureStreak();
  const loadConnections = useCallback(async () => {
    try {
      const res = await invokeNative<WsConnectionItem[]>("list_ws_connections", { limit: 500 });
      if (res) setConnections(res);
      connectionsLoad.ok();
    } catch (err) {
      connectionsLoad.fail(err);
    }
  }, [connectionsLoad]);

  /** `page` fetches one page after the last loaded frame; `tail` drains every newer frame. */
  const loadFrames = useCallback(
    async (mode: "page" | "tail") => {
      const conn = connRef.current;
      if (conn === null) return;
      if (mode === "tail" && !exhaustedRef.current) return; // paging reaches them
      if (busyRef.current === conn) {
        if (mode === "tail") tailPendingRef.current = true;
        return;
      }
      busyRef.current = conn;
      try {
        for (;;) {
          const prev = framesRef.current;
          const batch = await invokeNative<WsFrameRecordItem[]>("list_ws_connection_frames", {
            connectionId: conn,
            afterId: prev.at(-1)?.id ?? null,
            limit: FRAME_PAGE,
          });
          if (!batch || connRef.current !== conn) return;
          exhaustedRef.current = batch.length < FRAME_PAGE;
          const next = appendNewerById(prev, batch);
          framesRef.current = next;
          setFrames(next);
          if (mode === "page" || exhaustedRef.current) break;
        }
        framesLoad.ok();
      } catch (err) {
        framesLoad.fail(err);
      } finally {
        if (busyRef.current === conn) busyRef.current = null;
      }
      if (tailPendingRef.current && connRef.current === conn) {
        tailPendingRef.current = false;
        void loadFrames("tail");
      }
    },
    [framesLoad],
  );

  useEffect(() => {
    void loadConnections();
  }, [loadConnections]);

  useEffect(() => {
    connRef.current = selectedConn;
    framesRef.current = [];
    exhaustedRef.current = false;
    tailPendingRef.current = false;
    stickRef.current = true;
    setFrames([]);
    void loadFrames("page");
  }, [selectedConn, loadFrames]);

  useWsActivity(() => {
    void loadConnections();
    void loadFrames("tail");
  });

  // Keep the newest frame in view while tailing, and fetch the next page when the end shows.
  useLayoutEffect(() => {
    const el = scrollRef.current;
    if (!el || frames.length === 0) return;
    if (exhaustedRef.current) {
      if (stickRef.current) el.scrollTop = el.scrollHeight;
    } else if (el.scrollHeight - el.scrollTop - el.clientHeight < FRAME_PAGE_MARGIN) {
      void loadFrames("page");
    }
  }, [frames, loadFrames]);

  const onFramesScroll = () => {
    const el = scrollRef.current;
    if (!el) return;
    const nearEnd = el.scrollHeight - el.scrollTop - el.clientHeight < FRAME_PAGE_MARGIN;
    stickRef.current = nearEnd;
    if (nearEnd && !exhaustedRef.current) void loadFrames("page");
  };

  const selectConnection = (id: number) => {
    setSelectedConn(id);
    setSelectedFrame(null);
  };

  return (
    <div className="wb-split-v">
      <div className="wb-pane">
        {connections.length === 0 ? (
          <div className="wb-empty">
            <strong>No WebSocket connections yet</strong>
            <span>Connections opened through the proxy or the Repeater are listed here.</span>
          </div>
        ) : (
          <div className="wb-scroll">
            <Table aria-label="WebSocket connections">
              <TableHead>
                <TableRow>
                  <TableHeaderCell>#</TableHeaderCell>
                  <TableHeaderCell>URL</TableHeaderCell>
                  <TableHeaderCell>Source</TableHeaderCell>
                  <TableHeaderCell>Opened</TableHeaderCell>
                  <TableHeaderCell>Closed</TableHeaderCell>
                  <TableHeaderCell title="Frames client → server">→</TableHeaderCell>
                  <TableHeaderCell title="Frames server → client">←</TableHeaderCell>
                  <TableHeaderCell>Handshake</TableHeaderCell>
                  <TableHeaderCell />
                </TableRow>
              </TableHead>
              <TableBody>
                {connections.map((c) => (
                  <TableRow
                    key={c.id}
                    className={c.id === selectedConn ? "selected" : ""}
                    onClick={() => selectConnection(c.id)}
                    {...bind(c.traffic_id !== null ? trafficMessage(c.traffic_id) : null)}
                  >
                    <TableCell className="mono">{c.id}</TableCell>
                    <TableCell className="mono">{c.url}</TableCell>
                    <TableCell>
                      {c.tool === "repeater" ? (
                        <RuneBadge variant="info">
                          Repeater{c.source_connection_id ? ` of #${c.source_connection_id}` : ""}
                        </RuneBadge>
                      ) : (
                        <RuneBadge variant="neutral">Proxy</RuneBadge>
                      )}
                    </TableCell>
                    <TableCell className="mono">{formatClock(c.opened_ms)}</TableCell>
                    <TableCell className="mono">
                      {c.closed_ms === null ? (
                        <RuneBadge variant="ok">open</RuneBadge>
                      ) : (
                        formatClock(c.closed_ms)
                      )}
                    </TableCell>
                    <TableCell className="mono">{c.frames_to_server}</TableCell>
                    <TableCell className="mono">{c.frames_to_client}</TableCell>
                    <TableCell
                      className="mono"
                      title={
                        c.traffic_id !== null
                          ? "Right-click for actions on the handshake request"
                          : undefined
                      }
                    >
                      {c.traffic_id !== null ? `traffic #${c.traffic_id}` : "—"}
                    </TableCell>
                    <TableCell>
                      <Button
                        variant="ghost"
                        onClick={(e) => {
                          e.stopPropagation();
                          onOpenRepeater(c.id);
                        }}
                      >
                        Repeater
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        )}
      </div>
      <div className="wb-split-h">
        <div className="wb-pane">
          {selectedConn === null ? (
            <div className="wb-empty">
              <span>Select a connection to list its frames.</span>
            </div>
          ) : (
            <div className="wb-scroll" ref={scrollRef} onScroll={onFramesScroll}>
              <FramesTable frames={frames} selectedId={selectedFrame} onSelect={setSelectedFrame} />
            </div>
          )}
        </div>
        <FrameDetail frameId={selectedFrame} />
      </div>
    </div>
  );
}

function HeldFrameEditor({
  frame,
  onDone,
  onError,
}: {
  frame: WsHeldFrameItem;
  onDone: () => void;
  onError: (message: string) => void;
}) {
  const binary = frame.payload.text === null;
  const [mode, setMode] = useState<WsPayloadMode>(binary ? "hex" : "text");
  const [value, setValue] = useState(
    binary ? spacedHex(frame.payload.hex) : (frame.payload.text ?? ""),
  );
  const original = binary ? spacedHex(frame.payload.hex) : (frame.payload.text ?? "");
  const invalid = mode === "hex" && hexError(value) !== null;

  const act = async (command: string, args: Record<string, unknown>) => {
    try {
      await invokeNative(command, args);
      onDone();
    } catch (err) {
      onError(String(err));
    }
  };
  const forward = () => {
    const unchanged = mode === (binary ? "hex" : "text") && value === original;
    const payload: WsPayloadInput | null = unchanged ? null : { kind: mode, value };
    void act("forward_ws_frame", { id: frame.id, payload });
  };

  return (
    <div className="wb-pane" style={{ flex: 1, padding: "var(--space-sm) var(--space-md)" }}>
      <div className="mono" style={{ fontSize: "var(--text-xs)", marginBottom: "var(--space-xs)" }}>
        {DIRECTION_LABEL[frame.direction]} · {frame.opcode} · {frame.url}
      </div>
      <PayloadEditor
        label="Held frame payload"
        mode={mode}
        value={value}
        onChange={setValue}
        onModeChange={(m, v) => {
          setMode(m);
          setValue(v);
        }}
      />
      <div className="wb-toolbar-group" style={{ marginTop: "var(--space-sm)" }}>
        <Button variant="primary" disabled={invalid} onClick={forward}>
          Forward
        </Button>
        <Button variant="danger" onClick={() => void act("drop_ws_frame", { id: frame.id })}>
          Drop
        </Button>
      </div>
    </div>
  );
}

function InterceptTab() {
  const [state, setState] = useState<WsInterceptStateItem | null>(null);
  const [selected, setSelected] = useState<number | null>(null);

  const stateLoad = useFailureStreak();
  const reload = useCallback(async () => {
    try {
      const res = await invokeNative<WsInterceptStateItem>("get_ws_intercept_state");
      if (res) setState(res);
      stateLoad.ok();
    } catch (err) {
      stateLoad.fail(err);
    }
  }, [stateLoad]);
  useEffect(() => {
    void reload();
  }, [reload]);
  useWsActivity(() => void reload());

  const toggle = async (direction: WsDirection, enabled: boolean) => {
    try {
      const res = await invokeNative<WsInterceptStateItem>("set_ws_intercept", {
        direction,
        enabled,
      });
      if (res) setState(res);
    } catch (err) {
      notify(String(err), "error");
    }
  };
  const forwardAll = async () => {
    try {
      await invokeNative("forward_all_ws_frames");
      await reload();
    } catch (err) {
      notify(String(err), "error");
    }
  };

  const held = state?.held ?? [];
  const current = held.find((f) => f.id === selected) ?? held[0] ?? null;

  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div className="wb-toolbar">
        <div className="wb-toolbar-group">
          {(["client_to_server", "server_to_client"] as const).map((dir) => {
            const on = dir === "client_to_server" ? state?.to_server : state?.to_client;
            return (
              <span key={dir} className="wb-toolbar-group">
                <span style={{ fontSize: "var(--text-xs)" }}>{DIRECTION_LABEL[dir]}</span>
                <RuneSwitch
                  checked={Boolean(on)}
                  ariaLabel={`Hold ${DIRECTION_LABEL[dir]} frames`}
                  onToggle={() => void toggle(dir, !on)}
                />
              </span>
            );
          })}
        </div>
        <div className="wb-toolbar-group">
          <RuneBadge variant={held.length ? "warn" : "neutral"} mono>
            {held.length} held
          </RuneBadge>
          <Button disabled={held.length === 0} onClick={() => void forwardAll()}>
            Forward all
          </Button>
        </div>
      </div>
      {state && !state.proxy_running && (
        <RuneCallout tone="info" description="Start the proxy to hold WebSocket frames." />
      )}
      {held.length === 0 ? (
        <div className="wb-empty">
          <strong>No frames held</strong>
          <span>
            Turn on a direction above. Whole text and binary messages then wait here until you
            forward, edit or drop them. Fragmented and compressed messages pass through.
          </span>
        </div>
      ) : (
        <div className="wb-split-master">
          <div className="wb-scroll">
            <Table aria-label="Held WebSocket frames">
              <TableHead>
                <TableRow>
                  <TableHeaderCell style={{ width: 28 }} />
                  <TableHeaderCell>Type</TableHeaderCell>
                  <TableHeaderCell>Held</TableHeaderCell>
                  <TableHeaderCell>URL</TableHeaderCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {held.map((f) => (
                  <TableRow
                    key={f.id}
                    className={f.id === current?.id ? "selected" : ""}
                    onClick={() => setSelected(f.id)}
                  >
                    <TableCell title={DIRECTION_LABEL[f.direction]}>
                      {DIRECTION_ARROW[f.direction]}
                    </TableCell>
                    <TableCell className="mono">{f.opcode}</TableCell>
                    <TableCell className="mono">{formatClock(f.held_at_ms)}</TableCell>
                    <TableCell className="mono">{f.url}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
          {current && (
            <HeldFrameEditor
              key={current.id}
              frame={current}
              onDone={() => void reload()}
              onError={(message) => notify(message, "error")}
            />
          )}
        </div>
      )}
    </div>
  );
}

function RulesTab() {
  const [rules, setRules] = useState<WsRewriteRuleItem[]>([]);
  const [dirty, setDirty] = useState(false);

  useEffect(() => {
    invokeNative<WsRewriteRuleItem[]>("get_ws_rewrite_rules")
      .then((res) => res && setRules(res))
      .catch((err: unknown) => notify(String(err), "error"));
  }, []);

  const edit = (next: WsRewriteRuleItem[]) => {
    setRules(next);
    setDirty(true);
  };
  const patch = (index: number, change: Partial<WsRewriteRuleItem>) =>
    edit(rules.map((r, i) => (i === index ? { ...r, ...change } : r)));
  const save = async () => {
    try {
      await invokeNative("set_ws_rewrite_rules", { rules });
      setDirty(false);
      notify("Rules saved and applied to new frames.", "info");
    } catch (err) {
      notify(String(err), "error");
    }
  };

  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div className="wb-toolbar">
        <div className="wb-toolbar-group">
          <span style={{ fontSize: "var(--text-xs)" }}>
            Rules run top to bottom on whole text and binary messages.
          </span>
        </div>
        <div className="wb-toolbar-group">
          <Button
            onClick={() =>
              edit([
                ...rules,
                {
                  id: `ws-rule-${Date.now().toString(36)}`,
                  enabled: true,
                  direction: "client_to_server",
                  kind: "literal",
                  pattern: "",
                  replacement: "",
                  comment: "",
                },
              ])
            }
          >
            Add rule
          </Button>
          <Button
            variant="primary"
            disabled={!dirty || !isTauriRuntime()}
            onClick={() => void save()}
          >
            Save
          </Button>
        </div>
      </div>
      {rules.length === 0 ? (
        <div className="wb-empty">
          <strong>No match & replace rules</strong>
          <span>Add a rule to rewrite WebSocket payloads as they pass through the proxy.</span>
        </div>
      ) : (
        <div className="wb-scroll">
          <Table aria-label="WebSocket match and replace rules">
            <TableHead>
              <TableRow>
                <TableHeaderCell>On</TableHeaderCell>
                <TableHeaderCell>Direction</TableHeaderCell>
                <TableHeaderCell>Match</TableHeaderCell>
                <TableHeaderCell>Pattern</TableHeaderCell>
                <TableHeaderCell>Replacement</TableHeaderCell>
                <TableHeaderCell>Note</TableHeaderCell>
                <TableHeaderCell />
              </TableRow>
            </TableHead>
            <TableBody>
              {rules.map((rule, index) => (
                <TableRow key={rule.id}>
                  <TableCell>
                    <RuneSwitch
                      checked={rule.enabled}
                      ariaLabel="Rule enabled"
                      onToggle={() => patch(index, { enabled: !rule.enabled })}
                    />
                  </TableCell>
                  <TableCell>
                    <Select
                      label="Rule direction"
                      value={rule.direction}
                      options={[
                        { value: "client_to_server", label: "Client → server" },
                        { value: "server_to_client", label: "Server → client" },
                        { value: "both", label: "Both" },
                      ]}
                      onChange={(direction) => patch(index, { direction })}
                    />
                  </TableCell>
                  <TableCell>
                    <Select
                      label="Match type"
                      value={rule.kind}
                      options={[
                        { value: "literal", label: "Literal" },
                        { value: "regex", label: "Regex" },
                      ]}
                      onChange={(kind) => patch(index, { kind })}
                    />
                  </TableCell>
                  <TableCell>
                    <TextInput
                      mono
                      aria-label="Pattern"
                      value={rule.pattern}
                      onChange={(e) => patch(index, { pattern: e.target.value })}
                    />
                  </TableCell>
                  <TableCell>
                    <TextInput
                      mono
                      aria-label="Replacement"
                      placeholder={rule.kind === "regex" ? "$1 inserts group 1" : ""}
                      value={rule.replacement}
                      onChange={(e) => patch(index, { replacement: e.target.value })}
                    />
                  </TableCell>
                  <TableCell>
                    <TextInput
                      aria-label="Note"
                      value={rule.comment}
                      onChange={(e) => patch(index, { comment: e.target.value })}
                    />
                  </TableCell>
                  <TableCell style={{ whiteSpace: "nowrap" }}>
                    <Button
                      variant="ghost"
                      aria-label="Move rule up"
                      disabled={index === 0}
                      onClick={() => edit(moveItem(rules, index, -1))}
                    >
                      ↑
                    </Button>
                    <Button
                      variant="ghost"
                      aria-label="Move rule down"
                      disabled={index === rules.length - 1}
                      onClick={() => edit(moveItem(rules, index, 1))}
                    >
                      ↓
                    </Button>
                    <Button
                      variant="ghost"
                      aria-label="Delete rule"
                      onClick={() => edit(rules.filter((_, i) => i !== index))}
                    >
                      ✕
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
    </div>
  );
}

interface RepeaterSeed {
  sourceConnectionId: number;
  url: string;
  headers: string;
}

function RepeaterTab({ seed }: { seed: RepeaterSeed | null }) {
  const [url, setUrl] = useState(seed?.url ?? "");
  const [headers, setHeaders] = useState(seed?.headers ?? "");
  const [sourceId, setSourceId] = useState<number | null>(seed?.sourceConnectionId ?? null);
  const [session, setSession] = useState<WsRepeaterOpenedItem | null>(null);
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [frames, setFrames] = useState<WsFrameRecordItem[]>([]);
  const [selectedFrame, setSelectedFrame] = useState<number | null>(null);
  const [mode, setMode] = useState<WsPayloadMode>("text");
  const [message, setMessage] = useState("");

  useEffect(() => {
    if (!seed) return;
    setUrl(seed.url);
    setHeaders(seed.headers);
    setSourceId(seed.sourceConnectionId);
  }, [seed]);

  const parsedHeaders = useMemo(() => parseHeaderLines(headers), [headers]);

  const reload = useCallback(async () => {
    if (!session) return;
    try {
      const [fr, openIds] = await Promise.all([
        invokeNative<WsFrameRecordItem[]>("list_ws_connection_frames", {
          connectionId: session.connection_id,
          afterId: null,
          limit: 2000,
        }),
        invokeNative<number[]>("list_ws_repeater_sessions"),
      ]);
      if (fr) setFrames(fr);
      if (openIds) setOpen(openIds.includes(session.connection_id));
    } catch (err) {
      notify(String(err), "error");
    }
  }, [session]);
  useEffect(() => {
    void reload();
  }, [reload]);
  useWsActivity(() => void reload());

  const connect = async () => {
    setBusy(true);
    try {
      if (session && open) {
        await invokeNative("close_ws_repeater_session", { connectionId: session.connection_id });
      }
      const res = await invokeNative<WsRepeaterOpenedItem>("open_ws_repeater_session", {
        url,
        headers: parsedHeaders.headers,
        sourceConnectionId: sourceId,
      });
      if (res) {
        setSession(res);
        setOpen(true);
        setFrames([]);
        setSelectedFrame(null);
      }
    } catch (err) {
      notify(String(err), "error");
    } finally {
      setBusy(false);
    }
  };
  const send = async () => {
    if (!session) return;
    try {
      await invokeNative("send_ws_repeater_frame", {
        connectionId: session.connection_id,
        opcode: mode === "text" ? "text" : "binary",
        payload: { kind: mode, value: message },
      });
      await reload();
    } catch (err) {
      notify(String(err), "error");
      await reload();
    }
  };
  const close = async () => {
    if (!session) return;
    await invokeNative("close_ws_repeater_session", { connectionId: session.connection_id });
    setOpen(false);
    await reload();
  };

  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div className="wb-toolbar">
        <div className="wb-toolbar-group" style={{ flex: 1 }}>
          <TextInput
            mono
            aria-label="WebSocket URL"
            style={{ flex: 1 }}
            placeholder="wss://app.example/socket"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
          />
          <Button
            variant="primary"
            disabled={busy || !url.trim() || parsedHeaders.error !== null || !isTauriRuntime()}
            onClick={() => void connect()}
          >
            {session && open ? "Reconnect" : "Connect"}
          </Button>
          {session && open && <Button onClick={() => void close()}>Close</Button>}
          {session && (
            <RuneBadge variant={open ? "ok" : "neutral"} mono>
              #{session.connection_id} {open ? `open (HTTP ${session.handshake_status})` : "closed"}
            </RuneBadge>
          )}
        </div>
      </div>
      <div className="wb-split-h">
        <div className="wb-pane" style={{ padding: "var(--space-sm) var(--space-md)" }}>
          <span style={{ fontSize: "var(--text-xs)" }}>
            Handshake headers (Name: value). Host, key and version are set for you.
            {sourceId !== null && ` Reused from connection #${sourceId}.`}
          </span>
          <TextArea
            className="mono"
            aria-label="Handshake headers"
            rows={4}
            value={headers}
            onChange={(e) => setHeaders(e.target.value)}
          />
          {parsedHeaders.error && (
            <span style={{ color: "var(--sem-err)", fontSize: "var(--text-xs)" }}>
              {parsedHeaders.error}
            </span>
          )}
          <PayloadEditor
            label="Message to send"
            mode={mode}
            value={message}
            rows={6}
            onChange={setMessage}
            onModeChange={(m, v) => {
              setMode(m);
              setMessage(v);
            }}
          />
          <div className="wb-toolbar-group" style={{ marginTop: "var(--space-sm)" }}>
            <Button
              variant="primary"
              disabled={!session || !open || (mode === "hex" && hexError(message) !== null)}
              onClick={() => void send()}
            >
              Send {mode === "text" ? "text" : "binary"} message
            </Button>
          </div>
        </div>
        <div className="wb-split-v">
          <div className="wb-scroll">
            {frames.length === 0 ? (
              <div className="wb-empty">
                <span>Sent and received frames of this connection appear here.</span>
              </div>
            ) : (
              <FramesTable frames={frames} selectedId={selectedFrame} onSelect={setSelectedFrame} />
            )}
          </div>
          <FrameDetail frameId={selectedFrame} />
        </div>
      </div>
    </div>
  );
}

export function WebSocketsPane() {
  const [tab, setTab] = useState<WsTab>("history");
  const [repeaterSeed, setRepeaterSeed] = useState<RepeaterSeed | null>(null);

  const openRepeater = async (connectionId: number) => {
    try {
      const template = await invokeNative<WsRepeaterTemplateItem>("ws_repeater_template", {
        connectionId,
      });
      if (!template) return;
      setRepeaterSeed({
        sourceConnectionId: connectionId,
        url: template.url,
        headers: formatHeaderLines(template.headers),
      });
      setTab("repeater");
    } catch (err) {
      notify(String(err), "error");
    }
  };

  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div className="wb-toolbar">
        <div className="wb-toolbar-group">
          <SegmentedControl
            label="WebSockets view"
            value={tab}
            options={TABS.map((t) => ({ value: t.key, label: t.label }))}
            onChange={setTab}
          />
        </div>
      </div>
      {tab === "history" && <HistoryTab onOpenRepeater={(id) => void openRepeater(id)} />}
      {tab === "intercept" && <InterceptTab />}
      {tab === "rules" && <RulesTab />}
      {/* Kept mounted so an open Repeater session survives tab switches. */}
      <div style={{ display: tab === "repeater" ? "contents" : "none" }}>
        <RepeaterTab seed={repeaterSeed} />
      </div>
    </div>
  );
}
