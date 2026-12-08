import { useEffect, useId } from "react";
import type { PaneKind } from "../lib/types";
import { CloseIcon, InfoCircleIcon } from "./PentaIcons";

const SEEN_KEY = "penta-discover-seen-v1";

/** True until the operator has closed the guide once on this installation. */
export function shouldShowDiscoverOnLaunch(): boolean {
  try {
    return window.localStorage.getItem(SEEN_KEY) === null;
  } catch {
    return false;
  }
}

function markDiscoverSeen(): void {
  try {
    window.localStorage.setItem(SEEN_KEY, String(Date.now()));
  } catch {
    // Without storage the guide simply shows again next launch.
  }
}

interface Props {
  open: boolean;
  onClose: () => void;
  proxyAddr: string | null;
  onStartProxy: () => void;
  onOpenBrowser: () => void;
  onOpenPane: (kind: PaneKind) => void;
  onOpenScope: () => void;
  onOpenShortcuts: () => void;
}

interface Step {
  title: string;
  body: string;
  actions: Array<{ label: string; run: () => void; primary?: boolean; disabled?: boolean }>;
  done?: boolean;
}

/** First-run walkthrough of the capture → test → scan loop; each step does its own action. */
export function DiscoverGuide({
  open,
  onClose,
  proxyAddr,
  onStartProxy,
  onOpenBrowser,
  onOpenPane,
  onOpenScope,
  onOpenShortcuts,
}: Props) {
  const titleId = useId();

  const close = () => {
    markDiscoverSeen();
    onClose();
  };

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        markDiscoverSeen();
        onClose();
      }
    };
    window.addEventListener("keydown", onKey, true);
    return () => window.removeEventListener("keydown", onKey, true);
  }, [open, onClose]);

  if (!open) return null;

  // Each action closes the guide only when it moves the operator to another view.
  const go = (run: () => void) => () => {
    close();
    run();
  };

  const steps: Step[] = [
    {
      title: "Start the proxy",
      body: proxyAddr
        ? `The intercepting proxy is listening on ${proxyAddr}.`
        : "Penta records traffic through a local intercepting proxy on 127.0.0.1.",
      done: Boolean(proxyAddr),
      actions: [
        { label: "Start proxy", run: onStartProxy, primary: true, disabled: Boolean(proxyAddr) },
      ],
    },
    {
      title: "Open the testing browser",
      body: "A separate browser profile already set to use the proxy and trust Penta's certificate, so your everyday browser stays untouched.",
      actions: [{ label: "Open testing browser", run: onOpenBrowser, primary: true }],
    },
    {
      title: "Capture traffic",
      body: "Browse the app you are testing. Every request appears in HTTP History; pause requests in Intercept to change them before they go out.",
      actions: [
        { label: "Open HTTP History", run: go(() => onOpenPane("history")), primary: true },
        { label: "Open Intercept", run: go(() => onOpenPane("intercept")) },
      ],
    },
    {
      title: "Send a request to Repeater or Intruder",
      body: "Right-click a request (or press Cmd/Ctrl+R) to send it to Repeater, edit and resend it, or to Intruder to try many payloads.",
      actions: [
        { label: "Open Repeater", run: go(() => onOpenPane("repeater")), primary: true },
        { label: "Open Intruder", run: go(() => onOpenPane("intruder")) },
      ],
    },
    {
      title: "Set the scope",
      body: "List the hosts you are allowed to test. Active tools only send to hosts in scope.",
      actions: [
        { label: "Edit scope", run: go(onOpenScope), primary: true },
        { label: "Open Site Map", run: go(() => onOpenPane("sitemap")) },
      ],
    },
    {
      title: "Run a scan",
      body: "Crawl and audit in-scope targets from Scans. Issues land in Findings for triage.",
      actions: [
        { label: "Open Scans", run: go(() => onOpenPane("scans")), primary: true },
        { label: "Open Findings", run: go(() => onOpenPane("findings")) },
      ],
    },
  ];

  return (
    <div
      className="wb-modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby={titleId}
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) close();
      }}
    >
      <div className="wb-modal" style={{ width: "min(640px, 100%)", maxHeight: "86vh" }}>
        <div className="rune-dialog-head">
          <div className="wb-toolbar-group">
            <InfoCircleIcon size={16} aria-hidden="true" style={{ color: "var(--accent)" }} />
            <h2 id={titleId} style={{ fontSize: "var(--text-md)", fontWeight: 600, margin: 0 }}>
              Discover Penta
            </h2>
          </div>
          <button
            type="button"
            className="wb-term-icon-btn"
            aria-label="Close guide"
            onClick={close}
          >
            <CloseIcon size={14} aria-hidden="true" />
          </button>
        </div>
        <div className="rune-dialog-body wb-scroll" style={{ gap: "var(--space-sm)" }}>
          <ol
            style={{
              margin: 0,
              paddingLeft: "1.4em",
              display: "flex",
              flexDirection: "column",
              gap: 12,
            }}
          >
            {steps.map((step) => (
              <li key={step.title}>
                <div style={{ fontWeight: 600 }}>
                  {step.title}
                  {step.done && <span className="wb-muted"> · done</span>}
                </div>
                <p className="wb-muted" style={{ margin: "2px 0 6px" }}>
                  {step.body}
                </p>
                <div className="wb-row-wrap" style={{ gap: 6 }}>
                  {step.actions.map((action) => (
                    <button
                      key={action.label}
                      type="button"
                      className={`wb-btn wb-btn-xs ${action.primary ? "wb-btn-primary" : ""}`}
                      disabled={action.disabled}
                      onClick={action.run}
                    >
                      {action.label}
                    </button>
                  ))}
                </div>
              </li>
            ))}
          </ol>
        </div>
        <div className="rune-dialog-footer" style={{ justifyContent: "space-between" }}>
          <button type="button" className="wb-btn wb-btn-ghost" onClick={go(onOpenShortcuts)}>
            Keyboard shortcuts
          </button>
          <span className="wb-muted">Reopen this guide from the command palette (Cmd/Ctrl+K).</span>
          <button type="button" className="wb-btn" onClick={close}>
            Done
          </button>
        </div>
      </div>
    </div>
  );
}
