import { useEffect, useRef } from "react";
import {
  BellIcon,
  CheckIcon,
  CloseIcon,
  InfoCircleIcon,
  ShieldWarningIcon,
  VerifiedCheckIcon,
} from "./PentaIcons";

export interface AppNotification {
  id: string;
  title: string;
  detail?: string;
  tone: "info" | "ok" | "warn" | "error";
  timestamp: number;
  read: boolean;
}

interface Props {
  open: boolean;
  notifications: AppNotification[];
  onClose: () => void;
  onMarkAllRead: () => void;
  onClearAll: () => void;
}

/**
 * Format a millisecond epoch timestamp relative to `now` (defaults to `Date.now()`).
 */
export function formatRelativeTime(ts: number, now = Date.now()): string {
  const sec = Math.max(0, Math.floor((now - ts) / 1000));
  if (sec < 10) {
    return "just now";
  }
  if (sec < 60) {
    return `${sec}s ago`;
  }
  const min = Math.floor(sec / 60);
  if (min < 60) {
    return `${min}m ago`;
  }
  const hr = Math.floor(min / 60);
  if (hr < 24) {
    return `${hr}h ago`;
  }
  const days = Math.floor(hr / 24);
  return `${days}d ago`;
}

export function NotificationCenter({
  open,
  notifications,
  onClose,
  onMarkAllRead,
  onClearAll,
}: Props) {
  const panelRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!open) {
      return;
    }
    const onDown = (e: MouseEvent) => {
      const target = e.target;
      if (
        panelRef.current &&
        target instanceof Element &&
        !panelRef.current.contains(target) &&
        !target.closest('[data-notif-trigger="true"]')
      ) {
        onClose();
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
      }
    };
    window.addEventListener("mousedown", onDown, true);
    window.addEventListener("keydown", onKey, true);
    return () => {
      window.removeEventListener("mousedown", onDown, true);
      window.removeEventListener("keydown", onKey, true);
    };
  }, [open, onClose]);

  if (!open) {
    return null;
  }

  const unreadCount = notifications.filter((n) => !n.read).length;
  const now = Date.now();

  return (
    <div ref={panelRef} role="dialog" aria-label="Notifications" className="tern-notif-popover">
      <div className="tern-notif-head">
        <span className="wb-toolbar-group">
          <BellIcon size={14} className="tern-pane-icon" aria-hidden="true" />
          <span className="tern-notif-title">Notifications</span>
          {unreadCount > 0 && <span className="tern-notif-count">{unreadCount}</span>}
        </span>

        <div className="wb-toolbar-group">
          {unreadCount > 0 && (
            <button type="button" className="wb-btn wb-btn-xs wb-btn-ghost" onClick={onMarkAllRead}>
              <CheckIcon size={12} aria-hidden="true" />
              Mark read
            </button>
          )}
          {notifications.length > 0 && (
            <button type="button" className="wb-btn wb-btn-xs wb-btn-ghost" onClick={onClearAll}>
              Clear
            </button>
          )}
          <button
            type="button"
            className="wb-term-icon-btn"
            aria-label="Close notifications"
            onClick={onClose}
          >
            <CloseIcon size={13} aria-hidden="true" />
          </button>
        </div>
      </div>

      <div
        className="tern-notif-list"
        role="log"
        aria-live="polite"
        aria-relevant="additions text"
        aria-label="Notification feed"
      >
        {notifications.length === 0 ? (
          <div className="tern-notif-empty">
            <BellIcon size={18} aria-hidden="true" />
            <span>No notifications yet</span>
          </div>
        ) : (
          notifications.map((n) => (
            <div key={n.id} className={`tern-notif-item ${n.read ? "" : "unread"} ${n.tone}`}>
              <span className="tern-notif-icon" aria-hidden="true">
                {n.tone === "error" || n.tone === "warn" ? (
                  <ShieldWarningIcon size={14} />
                ) : n.tone === "ok" ? (
                  <VerifiedCheckIcon size={14} />
                ) : (
                  <InfoCircleIcon size={14} />
                )}
              </span>
              <div className="tern-notif-body">
                <div className="tern-notif-row">
                  <span className="tern-notif-msg">{n.title}</span>
                  <span className="tern-notif-time">{formatRelativeTime(n.timestamp, now)}</span>
                </div>
                {n.detail && <div className="tern-notif-detail">{n.detail}</div>}
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
}
