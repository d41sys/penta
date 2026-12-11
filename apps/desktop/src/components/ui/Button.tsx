import type { ButtonHTMLAttributes, ReactNode, Ref } from "react";

type ButtonVariant = "primary" | "secondary" | "ghost" | "danger";

const VARIANT_CLASS: Record<ButtonVariant, string> = {
  primary: " wb-btn-primary",
  secondary: "",
  ghost: " wb-btn-ghost",
  danger: " wb-btn-danger",
};

type ButtonProps = Omit<ButtonHTMLAttributes<HTMLButtonElement>, "type" | "children"> & {
  /** `secondary` (the default) is a neutral tone; `primary` the one call to action per surface. */
  variant?: ButtonVariant;
  /** `md` is the shared control height (`--control-h`); `sm` the dense-toolbar height. */
  size?: "md" | "sm";
  type?: "button" | "submit" | "reset";
  /** Leading glyph (a `PentaIcons` icon at 14px for `md`, 13px for `sm`). */
  icon?: ReactNode;
  /** Disables the button and shows the progress cursor while an action runs. */
  busy?: boolean;
  ref?: Ref<HTMLButtonElement>;
} & (
    | { children: NonNullable<ReactNode> }
    /** Icon-only: square at the control height; the label is the accessible name. */
    | { children?: undefined; icon: ReactNode; "aria-label": string }
  );

/**
 * The app's button: tone only, never outlined, one height with every other inline control.
 *
 * @example
 * <Button variant="primary" onClick={save}>Save scope</Button>
 * <Button size="sm" icon={<CopyIcon size={13} />}>Copy</Button>
 * <Button variant="ghost" icon={<CloseIcon size={14} />} aria-label="Clear filter" onClick={clear} />
 */
export function Button({
  variant = "secondary",
  size = "md",
  type = "button",
  icon,
  busy = false,
  className,
  disabled,
  children,
  ...rest
}: ButtonProps) {
  const classes = `wb-btn${VARIANT_CLASS[variant]}${size === "sm" ? " wb-btn-xs" : ""}${
    children === undefined ? " wb-btn-icon" : ""
  }${busy ? " busy" : ""}${className ? ` ${className}` : ""}`;
  return (
    <button
      {...rest}
      title={rest.title ?? (children === undefined ? rest["aria-label"] : undefined)}
      type={type}
      className={classes}
      disabled={disabled || busy}
      aria-busy={busy || undefined}
    >
      {icon}
      {children}
    </button>
  );
}
