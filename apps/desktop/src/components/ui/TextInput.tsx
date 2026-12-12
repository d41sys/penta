import type { InputHTMLAttributes, Ref, TextareaHTMLAttributes } from "react";

type TextInputProps = Omit<InputHTMLAttributes<HTMLInputElement>, "type" | "size"> & {
  type?: "text" | "search" | "url" | "email" | "password" | "number";
  /** Monospace text, for URLs, hosts, headers, filter queries and other machine input. */
  mono?: boolean;
  /** No field look (edge, fill, height): for an input styled entirely by its own class. */
  bare?: boolean;
  ref?: Ref<HTMLInputElement>;
};

/**
 * Single-line text field at the shared control height (`--control-h`), lining up with `Button`
 * and `Select` in a row. Focus tints the edge with the accent; no halo.
 *
 * @example
 * <TextInput aria-label="Filter name" placeholder="Filter name" value={name}
 *   onChange={(e) => setName(e.target.value)} />
 * <TextInput mono type="url" aria-label="Target URL" value={url} onChange={...} />
 */
export function TextInput({
  type = "text",
  mono = false,
  bare = false,
  className,
  ...rest
}: TextInputProps) {
  const classes = [bare ? "" : "wb-input", mono ? "mono" : "", className ?? ""]
    .filter(Boolean)
    .join(" ");
  return <input {...rest} type={type} className={classes || undefined} />;
}

type TextAreaProps = TextareaHTMLAttributes<HTMLTextAreaElement> & {
  /** No field look: for a textarea styled entirely by its own class (an inline editor). */
  bare?: boolean;
  ref?: Ref<HTMLTextAreaElement>;
};

/**
 * Multi-line monospace field (raw requests, scripts, payload lists); never resizable by drag,
 * size it with `rows` or layout.
 *
 * @example
 * <TextArea aria-label="Payloads" rows={8} value={text} onChange={(e) => setText(e.target.value)} />
 */
export function TextArea({ bare = false, className, ...rest }: TextAreaProps) {
  const classes = bare ? className : `wb-textarea${className ? ` ${className}` : ""}`;
  return <textarea {...rest} className={classes} />;
}

/**
 * Range slider (`input type="range"`): a position or amount picked by dragging; the look comes
 * from `className` and the accent colour.
 *
 * @example
 * <Slider aria-label="Seek" min={0} max={frames} value={cursor} onChange={(e) => seek(+e.target.value)} />
 */
export function Slider(
  props: Omit<InputHTMLAttributes<HTMLInputElement>, "type"> & { ref?: Ref<HTMLInputElement> },
) {
  return <input {...props} type="range" />;
}
