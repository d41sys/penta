import {
  BranchingPathsUpIcon,
  ClockCircleIcon,
  FolderIcon,
  ListIcon,
  PlayIcon,
  ProgrammingIcon,
  Routing2Icon,
  RulerIcon,
} from "@solar-icons/react/linear";
import { type ReactNode, useEffect, useState } from "react";
import { invokeNative, isTauriRuntime } from "../lib/ipc";
import {
  subscribeTerminalLiveState,
  type TerminalLiveState,
  terminalLiveState,
} from "../lib/terminalPool";
import {
  commandProgram,
  formatClock,
  formatDuration,
  formatExit,
  formatLines,
  formatSize,
  gitInfo,
  promptNumber,
  promptText,
  shortPath,
  tildePath,
  type WidgetBarSettings,
  type WidgetId,
  type WidgetTone,
  widgetBarShown,
  widgetKeys,
} from "../lib/widgets";
import "./WidgetBar.css";

interface Props {
  settings: WidgetBarSettings;
  /** The focused pane's terminal session, or null when the focused pane isn't a terminal. */
  sessionId: string | null;
  proxyAddr: string | null;
}

/** How often the pty is asked what runs in its foreground, only while a command runs. */
const FOREGROUND_POLL_MS = 1000;
const ICON_SIZE = 12;

function sameLiveState(a: TerminalLiveState | null, b: TerminalLiveState | null): boolean {
  if (a === null || b === null) {
    return a === b;
  }
  return (
    a.phase === b.phase &&
    a.cwd === b.cwd &&
    a.promptData === b.promptData &&
    a.lastExit === b.lastExit &&
    a.cols === b.cols &&
    a.rows === b.rows &&
    a.lines === b.lines &&
    a.command === b.command &&
    a.startedAt === b.startedAt &&
    a.durationMs === b.durationMs
  );
}

/** `sessionId`'s live terminal state while `active`, following its changes; null otherwise. */
function useLiveState(sessionId: string | null, active: boolean): TerminalLiveState | null {
  const [state, setState] = useState<TerminalLiveState | null>(null);
  useEffect(() => {
    if (!active || sessionId === null) {
      setState(null);
      return;
    }
    const read = () => {
      const next = terminalLiveState(sessionId);
      setState((prev) => (sameLiveState(prev, next) ? prev : next));
    };
    read();
    return subscribeTerminalLiveState(sessionId, read);
  }, [sessionId, active]);
  return state;
}

/**
 * While a command runs in `sessionId` (and `active`), the program in its pty's foreground and
 * the current time, refreshed once a second; idle, nothing runs and nothing is polled.
 */
function useForeground(
  sessionId: string | null,
  running: boolean,
  active: boolean,
): { program: string | null; now: number } {
  const [program, setProgram] = useState<string | null>(null);
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    setProgram(null);
    if (!active || !running || sessionId === null) {
      return;
    }
    let live = true;
    const poll = () => {
      setNow(Date.now());
      if (!isTauriRuntime()) {
        return;
      }
      void invokeNative<string | null>("pty_foreground_process", { sessionId })
        .then((name) => {
          if (live) setProgram(name ?? null);
        })
        .catch(() => {});
    };
    poll();
    const timer = setInterval(poll, FOREGROUND_POLL_MS);
    return () => {
      live = false;
      clearInterval(timer);
    };
  }, [sessionId, running, active]);
  return { program, now };
}

/** The local time while `active`, updated on each minute. */
function useClock(active: boolean): Date {
  const [date, setDate] = useState(() => new Date());
  useEffect(() => {
    if (!active) {
      return;
    }
    let timer = 0;
    const tick = () => {
      const now = new Date();
      setDate(now);
      timer = window.setTimeout(tick, 60_000 - (now.getTime() % 60_000) + 50);
    };
    tick();
    return () => window.clearTimeout(timer);
  }, [active]);
  return date;
}

function Widget({
  id,
  icon,
  tone,
  title,
  onClick,
  children,
}: {
  id: WidgetId;
  icon?: ReactNode;
  tone?: WidgetTone;
  title: string;
  onClick?: () => void;
  children: ReactNode;
}) {
  const body = (
    <>
      {icon && (
        <span className="wg-ico" aria-hidden="true">
          {icon}
        </span>
      )}
      <span className="wg-v">{children}</span>
    </>
  );
  return onClick ? (
    <button
      type="button"
      className="wg"
      data-widget={id}
      data-tone={tone}
      title={title}
      onClick={onClick}
    >
      {body}
    </button>
  ) : (
    <span className="wg" data-widget={id} data-tone={tone} title={title}>
      {body}
    </span>
  );
}

/** The widget bar along the window's foot: the user's widgets, for the focused terminal pane. */
export function WidgetBar({ settings, sessionId, proxyAddr }: Props) {
  const shown = widgetBarShown(settings);
  const { ids } = settings;
  const followsPane =
    shown && ids.some((id) => id !== "proxy" && id !== "clock" && id !== "spacer");
  const live = useLiveState(sessionId, followsPane);
  const running = live?.phase === "running";
  const { program, now } = useForeground(sessionId, running, shown && ids.includes("run"));
  const clock = useClock(shown && ids.includes("clock"));
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!copied) return;
    const timer = window.setTimeout(() => setCopied(false), 1200);
    return () => window.clearTimeout(timer);
  }, [copied]);

  if (!shown) {
    return null;
  }

  const keys = widgetKeys(ids);
  const user = promptText(live?.promptData ?? null, "user");
  const render = (id: WidgetId, key: string): ReactNode => {
    if (id === "spacer") {
      return <span key={key} className="wg-spacer" aria-hidden="true" />;
    }
    if (id === "clock") {
      return (
        <Widget
          key={key}
          id={id}
          icon={<ClockCircleIcon size={ICON_SIZE} />}
          title={clock.toString()}
        >
          {formatClock(clock)}
        </Widget>
      );
    }
    if (id === "proxy") {
      return (
        <Widget
          key={key}
          id={id}
          icon={<Routing2Icon size={ICON_SIZE} />}
          tone={proxyAddr ? "ok" : undefined}
          title={proxyAddr ? `Proxy listening on ${proxyAddr}` : "Proxy is off"}
        >
          {proxyAddr ?? "Proxy off"}
        </Widget>
      );
    }
    if (!live) {
      return null;
    }
    switch (id) {
      case "cwd": {
        const cwd = live.cwd ?? promptText(live.promptData, "cwd");
        if (!cwd) return null;
        const path = tildePath(cwd, user);
        return (
          <Widget
            key={key}
            id={id}
            icon={<FolderIcon size={ICON_SIZE} />}
            title={copied ? "Copied" : `${cwd}\nClick to copy the path`}
            onClick={() => {
              void navigator.clipboard?.writeText(cwd).then(
                () => setCopied(true),
                () => {},
              );
            }}
          >
            {shortPath(path)}
          </Widget>
        );
      }
      case "git": {
        const git = gitInfo(live.promptData);
        if (!git) return null;
        return (
          <Widget
            key={key}
            id={id}
            icon={<BranchingPathsUpIcon size={ICON_SIZE} />}
            tone={git.dirty ? "run" : undefined}
            title={git.dirty ? `${git.branch}, with uncommitted changes` : git.branch}
          >
            {git.dirty ? `${git.branch} ●` : git.branch}
          </Widget>
        );
      }
      case "run": {
        if (running) {
          const name = program ?? (live.command ? commandProgram(live.command) : "");
          const took = live.startedAt === null ? null : formatDuration(now - live.startedAt);
          return (
            <Widget
              key={key}
              id={id}
              icon={<PlayIcon size={ICON_SIZE} />}
              tone="run"
              title={`Running ${live.command ?? (name || "a command")}${took ? ` for ${took}` : ""}`}
            >
              {[name || "running", took].filter(Boolean).join(" · ")}
            </Widget>
          );
        }
        if (!live.command) return null;
        const exit = formatExit(live.lastExit, live.durationMs);
        return (
          <Widget
            key={key}
            id={id}
            icon={<PlayIcon size={ICON_SIZE} />}
            tone={exit?.tone}
            title={exit ? `${live.command}\n${exit.title}` : live.command}
          >
            {live.command}
          </Widget>
        );
      }
      case "status": {
        // Before a command finished, the prompt's own `status` says nothing about one.
        const exit = formatExit(
          live.lastExit,
          live.durationMs ?? promptNumber(live.promptData, "duration_ms"),
        );
        if (!exit) return null;
        return (
          <Widget key={key} id={id} tone={exit.tone} title={exit.title}>
            {exit.text}
          </Widget>
        );
      }
      case "lines":
        return (
          <Widget
            key={key}
            id={id}
            icon={<ListIcon size={ICON_SIZE} />}
            title="Lines of scrollback"
          >
            {formatLines(live.lines)}
          </Widget>
        );
      case "size":
        return (
          <Widget
            key={key}
            id={id}
            icon={<RulerIcon size={ICON_SIZE} />}
            title={`${live.cols} columns, ${live.rows} rows`}
          >
            {formatSize(live.cols, live.rows)}
          </Widget>
        );
      case "venv": {
        const venv = promptText(live.promptData, "venv");
        if (!venv) return null;
        return (
          <Widget
            key={key}
            id={id}
            icon={<ProgrammingIcon size={ICON_SIZE} />}
            title={`Python environment ${venv}`}
          >
            {venv}
          </Widget>
        );
      }
      default:
        return null;
    }
  };

  return (
    <section id="widgetbar" className="wg-bar" data-look={settings.look} aria-label="Widget bar">
      {ids.map((id, index) => render(id, keys[index] ?? id))}
    </section>
  );
}
