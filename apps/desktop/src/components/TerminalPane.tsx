import { useEffect, useRef } from "react";
import { fitTerminal, focusTerminal, getOrCreateTerminal } from "../lib/terminalPool";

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

  useEffect(() => {
    const mount = mountRef.current;
    if (!mount) {
      return;
    }
    const entry = getOrCreateTerminal(sessionId);
    mount.appendChild(entry.hostEl);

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

  return <div ref={mountRef} className="tern-term-host" />;
}
