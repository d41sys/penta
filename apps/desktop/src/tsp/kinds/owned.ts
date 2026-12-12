import type { TspNodeRecord } from "../document";
import { useViewState } from "../view/context";

/**
 * A prop the user may change locally (a table's `sort`, `picked`): the user's value stands until
 * the program sends a different value for the prop, which wins (Tern's "wins when it changes from
 * what you sent last"). Kept in view state, so it survives re-renders and re-adds.
 */
export function useOwnedProp<T>(
  node: TspNodeRecord,
  name: string,
  sent: T,
): [T, (next: T) => void] {
  const sentKey = JSON.stringify(sent) ?? "";
  const [state, setState] = useViewState<{ sent: string; local: T } | null>(node, name, null);
  const value = state && state.sent === sentKey ? state.local : sent;
  return [value, (next: T) => setState({ sent: sentKey, local: next })];
}
