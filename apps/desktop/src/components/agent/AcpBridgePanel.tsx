import { type ReactNode, useCallback, useEffect, useRef, useState } from "react";
import {
  type AcpBridgeEvent,
  type AcpItem,
  type AcpPermissionEvent,
  type AcpSessionView,
  permissionOption,
  reduceAcpUpdate,
} from "../../lib/acpBridge";
import { type AcpAgentConfig, loadAgentSettings } from "../../lib/agentSettings";
import type { LoaderStyle } from "../../lib/appearance";
import { invokeNative, listenNative } from "../../lib/ipc";
import { MarkdownView } from "../../lib/markdown";
import { notify } from "../../lib/notify";
import type { PendingApproval } from "../../lib/types";
import { ApprovalModal } from "../ApprovalModal";
import { AddIcon, ArrowUpIcon, BoltIcon, BotIcon, CheckIcon, CloseCircleIcon } from "../PentaIcons";
import { PentaSpinner } from "../PentaSpinner";
import { RuneBadge } from "../RunePrimitives";
import { Button, Pressable, Select, TextArea } from "../ui";

type BridgeStatus = "idle" | "starting" | "ready" | "running";

const STARTER_PROMPTS: Array<{ label: string; prompt: string }> = [
  {
    label: "Run scoped recon plan",
    prompt:
      "Draft and execute a passive reconnaissance plan against the allowed scope and log verified observations.",
  },
  {
    label: "Verify latest finding",
    prompt:
      "Reproduce the highest-severity candidate finding with a minimal curl PoC and confirm impact.",
  },
  {
    label: "Summarize engagement",
    prompt:
      "Synthesize captured traffic, graph assets, and verified findings into a concise triage brief.",
  },
];

/** Tool kinds ACP marks as only looking; everything else changes something. */
const PASSIVE_TOOL_KINDS: Record<string, true> = {
  read: true,
  search: true,
  think: true,
  fetch: true,
};

function errorText(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

/** What approving does when the agent offers no one-time allow. */
function approvalNote(request: AcpPermissionEvent): string {
  const allow = permissionOption(request, true);
  if (!allow) {
    return " The agent offers no way to allow this; approving cancels it.";
  }
  return allow.kind === "allow_always"
    ? ` The agent offers no one-time allow: approving picks "${allow.name}", so it stops asking for this kind of tool.`
    : "";
}

function toPendingApproval(agentName: string, request: AcpPermissionEvent): PendingApproval {
  return {
    pluginId: `acp:${agentName}`,
    actionSummary: `${agentName}: ${request.title}`,
    commandPreview: request.command ?? request.title,
    risk: PASSIVE_TOOL_KINDS[request.tool_kind]
      ? "passive"
      : request.tool_kind === "execute" || request.tool_kind === "delete"
        ? "intrusive"
        : "active",
    reason: request.reason + approvalNote(request),
  };
}

interface Props {
  /** Shown (the ACP Bridge tab); hidden panels keep their session and transcript. */
  active: boolean;
  spinnerStyle: LoaderStyle;
  onSendToTerminal: (cmd: string) => void;
  onRecordApproval: (item: PendingApproval, decision: "approved" | "denied") => void;
  /** Rendered beside the conversation (the /btw drawer). */
  children?: ReactNode;
}

/** Chat with an ACP agent (omp, Claude Code, Codex, Copilot, Gemini) over stdio JSON-RPC. */
export function AcpBridgePanel({
  active,
  spinnerStyle,
  onSendToTerminal,
  onRecordApproval,
  children,
}: Props) {
  const [agents, setAgents] = useState<AcpAgentConfig[]>([]);
  const [agentId, setAgentId] = useState("");
  const [session, setSession] = useState<AcpSessionView | null>(null);
  const [status, setStatus] = useState<BridgeStatus>("idle");
  const [items, setItems] = useState<AcpItem[]>([]);
  const [objective, setObjective] = useState("");
  const [permissions, setPermissions] = useState<AcpPermissionEvent[]>([]);
  const [elapsedSec, setElapsedSec] = useState(0);
  const generationRef = useRef(0);
  const nextIdRef = useRef(1);
  const threadScrollRef = useRef<HTMLDivElement | null>(null);
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);

  const nextId = useCallback(() => `acp-${nextIdRef.current++}`, []);
  const pushNotice = useCallback(
    (text: string, tone: "info" | "error") =>
      setItems((prev) => [...prev, { kind: "notice", id: nextId(), text, tone }]),
    [nextId],
  );

  const agent = agents.find((a) => a.id === agentId) ?? null;
  const agentName = session?.agent_name ?? agent?.name ?? "ACP agent";

  // Reload the configured agents each time the tab is shown: Settings may have changed them.
  useEffect(() => {
    if (!active) {
      return;
    }
    void loadAgentSettings()
      .then((view) => {
        if (!view) {
          return;
        }
        setAgents(view.settings.acp_agents);
        setAgentId((current) =>
          view.settings.acp_agents.some((a) => a.id === current)
            ? current
            : view.settings.default_acp_agent || (view.settings.acp_agents[0]?.id ?? ""),
        );
      })
      .catch((err: unknown) => notify(`Could not load ACP agents: ${errorText(err)}`, "error"));
  }, [active]);

  useEffect(() => {
    let disposed = false;
    let unlisten: (() => void) | null = null;
    void listenNative<AcpBridgeEvent>("penta://acp", (event) => {
      // Events of a stopped session arrive late; a starting one is newer than any seen.
      if (event.generation < generationRef.current) {
        return;
      }
      switch (event.kind) {
        case "update":
          setItems((prev) => reduceAcpUpdate(prev, event.update, nextId));
          break;
        case "permission":
          setPermissions((prev) => [...prev, event]);
          break;
        case "auto_decision":
          pushNotice(
            `${event.allowed ? "Allowed" : "Blocked"} ${event.title}: ${event.reason}`,
            event.allowed ? "info" : "error",
          );
          break;
        case "closed":
          setSession(null);
          setStatus("idle");
          setPermissions([]);
          if (event.reason) {
            pushNotice(`Agent stopped: ${event.reason}`, "error");
          }
          break;
      }
    }).then((fn) => {
      if (disposed) {
        fn();
      } else {
        unlisten = fn;
      }
    });
    return () => {
      disposed = true;
      unlisten?.();
    };
  }, [nextId, pushNotice]);

  useEffect(() => {
    if (status !== "running") {
      setElapsedSec(0);
      return;
    }
    const started = Date.now();
    const timer = window.setInterval(
      () => setElapsedSec(Math.floor((Date.now() - started) / 1000)),
      500,
    );
    return () => window.clearInterval(timer);
  }, [status]);

  // Follow the transcript as it grows.
  useEffect(() => {
    const thread = threadScrollRef.current;
    if (thread && (items.length > 0 || status !== "idle")) {
      thread.scrollTop = thread.scrollHeight;
    }
  }, [items, status]);

  // Fit the composer to its text, up to 160px.
  useEffect(() => {
    const composer = textareaRef.current;
    if (composer && composer.value === objective) {
      composer.style.height = "auto";
      composer.style.height = `${Math.min(160, Math.max(44, composer.scrollHeight))}px`;
    }
  }, [objective]);

  const startSession = async (): Promise<AcpSessionView | null> => {
    if (!agentId) {
      notify("Add an ACP agent in Settings › Agent & AI first.", "error");
      return null;
    }
    setStatus("starting");
    try {
      const started = await invokeNative<AcpSessionView>("acp_start", { agentId });
      if (!started) {
        notify("The ACP Bridge runs inside the Penta desktop app.", "error");
        setStatus("idle");
        return null;
      }
      generationRef.current = started.generation;
      setSession(started);
      setStatus("ready");
      if (!started.proxy_url) {
        pushNotice(
          "Penta's proxy is off: this agent's own web traffic is not recorded. Start the proxy, then start the agent again.",
          "info",
        );
      }
      return started;
    } catch (err) {
      setStatus("idle");
      notify(errorText(err), "error");
      return null;
    }
  };

  const send = async (overridePrompt?: string) => {
    const prompt = (overridePrompt ?? objective).trim();
    if (!prompt || status === "running" || status === "starting") {
      return;
    }
    setObjective("");
    setItems((prev) => [...prev, { kind: "user", id: nextId(), text: prompt }]);
    if (!session && !(await startSession())) {
      return;
    }
    setStatus("running");
    try {
      const stopReason = await invokeNative<string>("acp_prompt", { text: prompt });
      if (stopReason && stopReason !== "end_turn") {
        pushNotice(
          stopReason === "cancelled" ? "Turn cancelled." : `Turn ended: ${stopReason}.`,
          "info",
        );
      }
    } catch (err) {
      pushNotice(errorText(err), "error");
    } finally {
      setStatus((current) => (current === "running" ? "ready" : current));
    }
  };

  const stop = async () => {
    await invokeNative("acp_stop").catch((err: unknown) => notify(errorText(err), "error"));
    setSession(null);
    setStatus("idle");
    setPermissions([]);
  };

  const newThread = async () => {
    setItems([]);
    if (session) {
      await startSession();
    }
  };

  const changeAgent = (next: string) => {
    setAgentId(next);
    if (session) {
      void stop();
      setItems([]);
    }
  };

  const changeModel = (model: string) => {
    void invokeNative("acp_set_model", { model })
      .then(() =>
        setSession((current) => (current ? { ...current, current_model: model } : current)),
      )
      .catch((err: unknown) => notify(errorText(err), "error"));
  };

  const answerPermission = (allow: boolean) => {
    const request = permissions[0];
    if (!request) {
      return;
    }
    setPermissions((prev) => prev.slice(1));
    const option = permissionOption(request, allow);
    const approved = allow && option !== null;
    onRecordApproval(toPendingApproval(agentName, request), approved ? "approved" : "denied");
    void invokeNative("acp_respond_permission", {
      key: request.key,
      optionId: option?.optionId ?? null,
    }).catch((err: unknown) => notify(errorText(err), "error"));
  };

  const busy = status === "running" || status === "starting";
  const isEmpty = items.length === 0 && !busy;
  const pendingApproval = permissions[0] ? toPendingApproval(agentName, permissions[0]) : null;

  const composer = (
    <div className="codex-composer">
      <TextArea
        ref={textareaRef}
        rows={2}
        aria-label="Message to the ACP agent"
        className="codex-textarea"
        value={objective}
        onChange={(e) => setObjective(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === "Enter" && !e.shiftKey) {
            e.preventDefault();
            void send();
          }
        }}
        placeholder={agent ? `Ask ${agentName} to run scoped checks…` : "No ACP agent set up"}
      />
      <div className="codex-composer-bar">
        <div className="codex-composer-meta">
          {agents.length > 0 && (
            <Select
              label="ACP agent"
              value={agentId}
              options={agents.map((a) => ({ value: a.id, label: a.name }))}
              onChange={changeAgent}
            />
          )}
          {session && session.models.length > 0 && (
            <Select
              label="Model"
              value={session.current_model ?? ""}
              options={session.models.map((m) => ({ value: m.id, label: m.name }))}
              onChange={changeModel}
            />
          )}
          <span className="codex-scope-hint">Scope-gated</span>
        </div>
        <div className="codex-composer-actions">
          <span className="codex-key-hint">Shift+↵ newline</span>
          {status === "running" ? (
            <Pressable
              aria-label="Stop the turn"
              title="Stop the turn"
              className="codex-send-btn"
              onClick={() =>
                void invokeNative("acp_cancel").catch((err: unknown) =>
                  notify(errorText(err), "error"),
                )
              }
            >
              <CloseCircleIcon size={15} />
            </Pressable>
          ) : (
            <Pressable
              aria-label={status === "starting" ? "Starting agent" : "Send message"}
              title="Send (Enter)"
              className={`codex-send-btn ${status === "starting" ? "busy" : ""}`}
              aria-busy={status === "starting"}
              disabled={status === "starting" || !objective.trim() || !agent}
              onClick={() => void send()}
            >
              {status === "starting" ? (
                <PentaSpinner variant={spinnerStyle} size={14} label="Starting agent" />
              ) : (
                <ArrowUpIcon size={15} />
              )}
            </Pressable>
          )}
        </div>
      </div>
    </div>
  );

  return (
    <div className="codex-chat-workspace" style={active ? undefined : { display: "none" }}>
      <div className="codex-chat-shell">
        {(session || items.length > 0) && (
          <div className="wb-toolbar">
            <span className="codex-agent-id">
              <BotIcon size={14} className="tern-pane-icon" />
              <span>{agentName}</span>
              <RuneBadge variant={session ? "ok" : "subtle"}>
                {status === "starting" ? "Starting" : session ? "Connected" : "Stopped"}
              </RuneBadge>
            </span>
            <span className="wb-toolbar-group">
              <Button
                size="sm"
                variant="ghost"
                icon={<AddIcon size={13} />}
                disabled={busy}
                onClick={() => void newThread()}
              >
                New thread
              </Button>
              {session && (
                <Button
                  size="sm"
                  variant="ghost"
                  icon={<CloseCircleIcon size={13} />}
                  onClick={() => void stop()}
                >
                  Stop agent
                </Button>
              )}
            </span>
          </div>
        )}
        {isEmpty ? (
          <div className="codex-hero-wrap">
            <div className="codex-hero">
              <div className="codex-hero-head">
                <span className="codex-hero-badge" aria-hidden="true">
                  <BotIcon size={18} />
                </span>
                <h2 className="codex-hero-title">{`${agentName} bridge`}</h2>
                <p className="codex-hero-sub">
                  {agents.length === 0
                    ? "No ACP agent is set up. Add omp, Claude Code, Codex, Copilot or Gemini in Settings › Agent & AI."
                    : "Runs your local ACP agent in this folder. Tool calls it asks permission for are checked against scope and your approval rules; its web traffic goes through Penta's proxy when the proxy runs, where in-scope requests are recorded; the proxy does not block its out-of-scope requests."}
                </p>
              </div>
              {composer}
              <div className="codex-starters">
                {STARTER_PROMPTS.map((item) => (
                  <Pressable
                    key={item.label}
                    className="codex-starter-btn"
                    onClick={() => {
                      setObjective(item.prompt);
                      textareaRef.current?.focus();
                    }}
                  >
                    <BoltIcon size={13} className="tern-pane-icon" />
                    <span>{item.label}</span>
                  </Pressable>
                ))}
              </div>
            </div>
          </div>
        ) : (
          <>
            <div ref={threadScrollRef} className="wb-scroll codex-thread-scroll">
              <div className="codex-thread-inner">
                {items.map((item) => (
                  <AcpTranscriptItem
                    key={item.id}
                    item={item}
                    agentName={agentName}
                    onSendToTerminal={onSendToTerminal}
                  />
                ))}
                {busy && (
                  <div className="codex-turn codex-turn-thinking">
                    <PentaSpinner
                      variant={
                        spinnerStyle === "neural" || spinnerStyle === "matrix"
                          ? spinnerStyle
                          : "neural"
                      }
                      size={16}
                      label="Agent working"
                    />
                    <span className="codex-thinking-label">
                      {status === "starting" ? "Starting" : "Working"}
                      {elapsedSec > 0 ? ` · ${elapsedSec}s` : ""}
                    </span>
                    {permissions.length > 0 && (
                      <span className="codex-thinking-sub">Waiting for your approval</span>
                    )}
                  </div>
                )}
              </div>
            </div>
            <div className="codex-composer-dock">{composer}</div>
          </>
        )}
      </div>
      {children}
      <ApprovalModal
        approval={active ? pendingApproval : null}
        onApprove={() => answerPermission(true)}
        onDeny={() => answerPermission(false)}
      />
    </div>
  );
}

const TOOL_STATUS_BADGE = {
  pending: { variant: "subtle", label: "Waiting" },
  in_progress: { variant: "info", label: "Running" },
  completed: { variant: "ok", label: "Done" },
  failed: { variant: "danger", label: "Failed" },
} as const;

function AcpTranscriptItem({
  item,
  agentName,
  onSendToTerminal,
}: {
  item: AcpItem;
  agentName: string;
  onSendToTerminal: (cmd: string) => void;
}) {
  switch (item.kind) {
    case "user":
      return (
        <div className="codex-turn codex-turn-user">
          <div className="codex-user-bubble">{item.text}</div>
        </div>
      );
    case "notice":
      return (
        <div
          className="codex-turn codex-turn-system"
          style={item.tone === "error" ? { color: "var(--danger)" } : undefined}
        >
          <span>{item.text}</span>
        </div>
      );
    case "thought":
      return (
        <div className="codex-turn codex-turn-system">
          <span>{item.text.length > 600 ? `…${item.text.slice(-600)}` : item.text}</span>
        </div>
      );
    case "tool": {
      const badge = TOOL_STATUS_BADGE[item.status];
      return (
        <div className="codex-tool-stack">
          <div className="pro-tool-head">
            <span className="wb-toolbar-group">
              <BoltIcon size={13} className="tern-pane-icon" />
              <span className="mono">{item.toolKind}</span>
              <span style={{ color: "var(--ink-secondary)" }}>{item.title}</span>
            </span>
            <RuneBadge variant={badge.variant}>{badge.label}</RuneBadge>
          </div>
        </div>
      );
    }
    case "plan":
      return (
        <div className="codex-turn codex-turn-system">
          <ul style={{ margin: 0, paddingLeft: "var(--space-md)" }}>
            {item.entries.map((entry) => (
              <li key={entry.content}>
                {entry.status === "completed" && <CheckIcon size={11} aria-hidden="true" />}{" "}
                {entry.content}
              </li>
            ))}
          </ul>
        </div>
      );
    case "agent":
      return (
        <article className="codex-turn codex-turn-agent">
          <div className="codex-agent-head">
            <span className="codex-agent-id">
              <BotIcon size={14} className="tern-pane-icon" />
              <span>{agentName}</span>
            </span>
          </div>
          <div className="codex-agent-body">
            <MarkdownView markdown={item.text} onPasteCode={onSendToTerminal} />
          </div>
        </article>
      );
  }
}
