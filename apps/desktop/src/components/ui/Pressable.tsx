import type { ButtonHTMLAttributes, ReactNode, Ref } from "react";

type NativeButtonProps = Omit<ButtonHTMLAttributes<HTMLButtonElement>, "type"> & {
  type?: "button" | "submit" | "reset";
  ref?: Ref<HTMLButtonElement>;
};

/**
 * A button with no styling of its own, for a clickable surface whose look comes from its own
 * class: grid rows, sort headers, stat cards, custom tabs. Everything passes through; it only
 * defaults `type` to "button". Reach for `Button`, `IconButton` or `Chip` first.
 *
 * @example
 * <Pressable className="wb-stat-card" onClick={() => setFilter("5xx")}>…</Pressable>
 * <Pressable ref={rowRef} role="option" aria-selected={sel} className="wb-http-row" onMouseDown={pick}>…</Pressable>
 */
export function Pressable({ type = "button", ...rest }: NativeButtonProps) {
  return <button {...rest} type={type} />;
}

/**
 * Small borderless icon button for pane chrome (headers, tool strips): 24px, tinted on hover.
 * The label is the accessible name and, unless `title` says otherwise, the tooltip.
 *
 * @example
 * <IconButton icon={<CloseIcon size={14} />} aria-label="Close pane" onClick={close} />
 */
export function IconButton({
  icon,
  className,
  title,
  ...rest
}: Omit<NativeButtonProps, "children"> & { icon: ReactNode; "aria-label": string }) {
  return (
    <button
      {...rest}
      type={rest.type ?? "button"}
      title={title ?? rest["aria-label"]}
      className={className ? `wb-term-icon-btn ${className}` : "wb-term-icon-btn"}
    >
      {icon}
    </button>
  );
}

/**
 * Toggle chip: a filter or option that is on or off (`pressed`). `filter` (default) is the
 * compact square chip of filter bars (inside `SlidingChips` its tone glides between chips);
 * `pill` the rounded chip that takes the accent when on.
 *
 * @example
 * <Chip pressed={hideStatic} onClick={() => setHideStatic((v) => !v)}>Hide static</Chip>
 * <Chip variant="pill" pressed={suite === s.id} onClick={() => setSuite(s.id)}>{s.name}</Chip>
 */
export function Chip({
  pressed,
  variant = "filter",
  className,
  ...rest
}: NativeButtonProps & { pressed: boolean; variant?: "filter" | "pill" }) {
  const base = variant === "filter" ? "pro-chip" : "wb-chip";
  return (
    <button
      {...rest}
      type={rest.type ?? "button"}
      aria-pressed={pressed}
      className={`${base}${pressed ? " active" : ""}${className ? ` ${className}` : ""}`}
    />
  );
}
