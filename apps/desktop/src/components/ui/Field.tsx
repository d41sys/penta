import { type CSSProperties, type ReactNode, useId } from "react";

/** What a `Field` hands its control: its id (the label's target) and the id of the hint/error. */
interface FieldControlProps {
  id: string;
  "aria-describedby"?: string;
}

/**
 * A labelled control: label above, the control, then a hint or an error under it. Spread the
 * props it passes onto the control so the label names it and the hint or error describes it.
 * An `error` replaces the hint (validation inline with its field, never a banner). For `TextInput` and
 * `TextArea`; `Select` and `Switch` take their name from their own `label`.
 *
 * @example
 * <Field label="Allowed hosts" hint="Comma-separated hosts, ports or wildcards.">
 *   {(control) => <TextInput {...control} mono value={hosts} onChange={(e) => setHosts(e.target.value)} />}
 * </Field>
 */
export function Field({
  label,
  hint,
  error,
  className,
  style,
  children,
}: {
  label: ReactNode;
  /** Layout only (flex, width) on the field's root. */
  className?: string;
  style?: CSSProperties;
  hint?: ReactNode;
  error?: ReactNode;
  children: (control: FieldControlProps) => ReactNode;
}) {
  const id = useId();
  const noteId = `${id}-note`;
  const note = error || hint;
  return (
    <div className={className ? `wb-field ${className}` : "wb-field"} style={style}>
      <label className="wb-field-label" htmlFor={id}>
        {label}
      </label>
      {children({ id, "aria-describedby": note ? noteId : undefined })}
      {error ? (
        <span id={noteId} className="wb-field-error" role="alert">
          {error}
        </span>
      ) : (
        hint && (
          <span id={noteId} className="wb-field-hint">
            {hint}
          </span>
        )
      )}
    </div>
  );
}
