import type { ReactNode } from "react";
import { CloseIcon, InfoCircleIcon, ShieldWarningIcon, VerifiedCheckIcon } from "./PentaIcons";

/**
 * Rune Keybind (`crates/rune-kit/src/containers/keybind.rs`):
 * splits shortcut chords like "⌘⇧D" into individual crisp keycaps.
 */
function splitShortcut(shortcut: string): string[] {
  const mods = new Set(["⌘", "⇧", "⌥", "⌃"]);
  const out: string[] = [];
  let buf = "";
  for (const ch of shortcut) {
    if (mods.has(ch)) {
      if (buf) {
        out.push(buf);
        buf = "";
      }
      out.push(ch);
    } else {
      buf += ch;
    }
  }
  if (buf) {
    out.push(buf);
  }
  return out;
}

export function RuneKeybind({
  shortcut,
  variant = "neutral",
}: {
  shortcut: string;
  variant?: "neutral" | "ghost";
}) {
  const keys = splitShortcut(shortcut);
  return (
    <span className={`rune-keybind ${variant}`}>
      {keys.map((k, idx) => (
        // biome-ignore lint/suspicious/noArrayIndexKey: static chord keycaps
        <kbd key={`${k}-${idx}`} className="rune-keycap">
          {k}
        </kbd>
      ))}
    </span>
  );
}

/**
 * Rune Badge (`crates/rune-kit/src/containers/badge.rs`):
 * compact status pill with 0.5px hairline border and polite status role.
 */
export function RuneBadge({
  children,
  variant = "neutral",
  mono = false,
}: {
  children: ReactNode;
  variant?: "neutral" | "accent" | "subtle" | "ok" | "warn" | "danger" | "info";
  mono?: boolean;
}) {
  return <span className={`rune-badge ${variant} ${mono ? "mono" : ""}`}>{children}</span>;
}

/**
 * Rune Switch (`crates/rune-kit/src/controls/switch.rs`):
 * tactile capsule track with elevated knob that subtly expands on hover/press.
 */
export function RuneSwitch({
  checked,
  ariaLabel,
  onToggle,
}: {
  checked: boolean;
  ariaLabel: string;
  onToggle: () => void;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={ariaLabel}
      className={`pro-switch ${checked ? "checked" : ""}`}
      onClick={onToggle}
    >
      <span className="pro-switch-thumb" />
    </button>
  );
}

/**
 * Rune Callout Card (`crates/rune-kit/src/containers/card.rs`):
 * 2px vertical rounded accent rule + leading Solar icon + body + optional dismiss/action.
 */
export function RuneCallout({
  tone = "info",
  title,
  description,
  onDismiss,
  children,
}: {
  tone?: "info" | "ok" | "warn" | "danger";
  title?: string;
  description?: ReactNode;
  onDismiss?: () => void;
  children?: ReactNode;
}) {
  const Icon =
    tone === "ok"
      ? VerifiedCheckIcon
      : tone === "warn" || tone === "danger"
        ? ShieldWarningIcon
        : InfoCircleIcon;

  return (
    <div className={`rune-callout ${tone}`} role="status">
      <span className="rune-callout-rule" aria-hidden="true" />
      <div className="rune-callout-body">
        <div className="rune-callout-head">
          <div className="rune-callout-title-row">
            <Icon size={15} className="rune-callout-icon" aria-hidden="true" />
            {title && <span className="rune-callout-title">{title}</span>}
            {!title && description && <span className="rune-callout-desc">{description}</span>}
          </div>
          {onDismiss && (
            <button
              type="button"
              className="wb-term-icon-btn"
              aria-label="Dismiss notice"
              onClick={onDismiss}
            >
              <CloseIcon size={13} />
            </button>
          )}
        </div>
        {title && description && <div className="rune-callout-desc">{description}</div>}
        {children}
      </div>
    </div>
  );
}

/**
 * Rune Toast (`crates/rune-kit/src/overlays/toast/mod.rs`):
 * 320px floating notification with Solar status glyph, title, and dismiss button.
 */
export function RuneToast({
  text,
  tone = "info",
  onClose,
}: {
  text: string;
  tone?: "info" | "error";
  onClose: () => void;
}) {
  const Icon = tone === "error" ? ShieldWarningIcon : VerifiedCheckIcon;
  return (
    <div
      role="status"
      aria-live="polite"
      className={`tern-toast ${tone === "error" ? "error" : ""}`}
    >
      <Icon size={16} className="tern-toast-icon" aria-hidden="true" />
      <span className="tern-toast-text">{text}</span>
      <button
        type="button"
        className="wb-term-icon-btn"
        aria-label="Close notification"
        onClick={onClose}
      >
        <CloseIcon size={13} />
      </button>
    </div>
  );
}
