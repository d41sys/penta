/**
 * The fold of the nearest collapsible `tool` around a node. A collapsible tool is a disclosure for
 * the previews inside it (https://docs.stencil.so/tern/elements/work.html#tool): while it is open an
 * `ansi`/`code` preview shows whole; folded, they clamp and their button opens the whole tool.
 */

import { createContext, useContext } from "react";

export interface ToolFold {
  /** The tool is folded (its local state, which starts from the program's `collapsed`). */
  folded: boolean;
  /** Opens the tool as a head click does: local state plus the `toggle` event. */
  expand: () => void;
}

export const ToolFoldContext = createContext<ToolFold | null>(null);

/** The fold of the nearest collapsible tool ancestor, or null outside one. */
export function useToolFold(): ToolFold | null {
  return useContext(ToolFoldContext);
}
