import { useEffect, useRef, useState } from "react";
import { fitTerminal, focusTerminal, getOrCreateTerminal } from "../lib/terminalPool";
import { TerminalSurfaces } from "../tsp/view/TerminalSurfaces";

interface Props {
  sessionId: string;
  activeTab: boolean;
  focused: boolean;
}

/**
 * Re-attaches a persistent pooled xterm.js instance directly into this tile.
 * Splitting, un-splitting, or switching tabs NEVER disposes or resets the shell.
 */
export function TerminalPane({ sessionId, activeTab, focused }: Props) {
  const mountRef = useRef<HTMLDivElement | null>(null);
  // The pooled terminal exists once the mount effect has run; the surfaces render over it then.
  const [ready, setReady] = useState(false);

  useEffect(() => {
    const mount = mountRef.current;
    if (!mount) {
      return;
    }
    const entry = getOrCreateTerminal(sessionId);
    if (entry.hostEl.parentElement !== mount) {
      mount.appendChild(entry.hostEl);
    }
    setReady(true);

    let rafId = 0;
    const scheduleFit = () => {
      if (rafId) {
        cancelAnimationFrame(rafId);
      }
      rafId = requestAnimationFrame(() => fitTerminal(sessionId));
    };

    scheduleFit();
    const ro = typeof ResizeObserver !== "undefined" ? new ResizeObserver(scheduleFit) : null;
    ro?.observe(mount);

    return () => {
      if (rafId) {
        cancelAnimationFrame(rafId);
      }
      ro?.disconnect();
    };
  }, [sessionId]);

  useEffect(() => {
    if (activeTab) {
      const id = requestAnimationFrame(() => {
        fitTerminal(sessionId);
        if (focused) {
          focusTerminal(sessionId);
        }
      });
      return () => cancelAnimationFrame(id);
    }
    return undefined;
  }, [activeTab, focused, sessionId]);

  return (
    <div className="tern-term-stack" data-focused={focused}>
      <section
        ref={mountRef}
        aria-label={`Terminal session ${sessionId}`}
        className="tern-term-host"
      />
      {ready ? <TerminalSurfaces sessionId={sessionId} /> : null}
    </div>
  );
}
