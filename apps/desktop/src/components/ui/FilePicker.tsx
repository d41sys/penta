import { type ReactNode, useRef } from "react";
import { Button } from "./Button";

/**
 * A button that opens the system file chooser and hands over the picked files. The native
 * file input stays hidden; picking the same file twice still fires.
 *
 * @example
 * <FilePicker size="sm" accept=".har,application/json" onFiles={(files) => importHar(files[0])}>
 *   Load HAR…
 * </FilePicker>
 */
export function FilePicker({
  onFiles,
  accept,
  multiple = false,
  variant = "secondary",
  size = "md",
  icon,
  disabled = false,
  title,
  children,
}: {
  onFiles: (files: File[]) => void;
  /** File types the chooser offers, as in `<input accept>`. */
  accept?: string;
  multiple?: boolean;
  variant?: "primary" | "secondary" | "ghost";
  size?: "md" | "sm";
  icon?: ReactNode;
  disabled?: boolean;
  title?: string;
  /** The button text. */
  children: NonNullable<ReactNode>;
}) {
  const inputRef = useRef<HTMLInputElement | null>(null);
  return (
    <>
      <input
        ref={inputRef}
        type="file"
        hidden
        accept={accept}
        multiple={multiple}
        onChange={(e) => {
          const files = Array.from(e.target.files ?? []);
          e.target.value = "";
          if (files.length > 0) onFiles(files);
        }}
      />
      <Button
        variant={variant}
        size={size}
        icon={icon}
        disabled={disabled}
        title={title}
        onClick={() => inputRef.current?.click()}
      >
        {children}
      </Button>
    </>
  );
}
