import { useEffect, useState } from "react";
import { subscribeTerminalLiveState, terminalLiveState } from "../lib/terminalPool";
import { gitInfo, promptText, shortPath, tildePath } from "../lib/widgets";
import { CloseIcon, PANE_ICONS } from "./PentaIcons";

interface Props {
  sessionId: string;
  title: string;
  /** Offers the close button (the tab has other panes). */
  closable: boolean;
  onClose: () => void;
}

interface Where {
  /** The folder as shown (home as `~`, long paths cut); null until the shell reports it. */
  folder: string | null;
  fullFolder: string | null;
  branch: string | null;
  dirty: boolean;
}

function readWhere(sessionId: string): Where {
  const live = terminalLiveState(sessionId);
  const cwd = live ? (live.cwd ?? promptText(live.promptData, "cwd")) : null;
  const git = live ? gitInfo(live.promptData) : null;
  return {
    folder: cwd ? shortPath(tildePath(cwd, promptText(live?.promptData ?? null, "user"))) : null,
    fullFolder: cwd,
    branch: git?.branch ?? null,
    dirty: git?.dirty === true,
  };
}

/** A terminal pane's header (Settings → Pane headers): its title, folder and git branch. */
export function TerminalPaneHeader({ sessionId, title, closable, onClose }: Props) {
  const [where, setWhere] = useState<Where>(() => readWhere(sessionId));

  useEffect(() => {
    let unsubscribe = () => {};
    const read = () => {
      const next = readWhere(sessionId);
      setWhere((prev) =>
        prev.folder === next.folder &&
        prev.fullFolder === next.fullFolder &&
        prev.branch === next.branch &&
        prev.dirty === next.dirty
          ? prev
          : next,
      );
    };
    // The pane's terminal joins the pool in the tile body's mount effect, after this one.
    const frame = requestAnimationFrame(() => {
      read();
      unsubscribe = subscribeTerminalLiveState(sessionId, read);
    });
    return () => {
      cancelAnimationFrame(frame);
      unsubscribe();
    };
  }, [sessionId]);

  const Icon = PANE_ICONS.terminal;
  return (
    <div className="tern-pane-bar tern-term-header">
      <span className="tern-pane-title">
        {Icon && <Icon size={13} className="tern-pane-icon" />}
        <span className="tern-term-header-title">{title}</span>
        {where.folder && (
          <span className="tern-term-header-meta" title={where.fullFolder ?? undefined}>
            {where.folder}
          </span>
        )}
        {where.branch && (
          <span
            className="tern-term-header-meta"
            title={where.dirty ? `${where.branch}, with uncommitted changes` : where.branch}
          >
            {where.dirty ? `${where.branch} ●` : where.branch}
          </span>
        )}
      </span>
      {closable && (
        <button
          type="button"
          className="wb-term-icon-btn"
          aria-label={`Close ${title}`}
          title="Close pane (⌘W)"
          onClick={(e) => {
            e.stopPropagation();
            onClose();
          }}
        >
          <CloseIcon size={12} />
        </button>
      )}
    </div>
  );
}
