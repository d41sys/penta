import {
  createContext,
  type KeyboardEvent,
  type MouseEvent,
  type ReactNode,
  useContext,
} from "react";
import { eventChord, formatChord } from "../lib/keymap";
import {
  type CompareSlot,
  type MessageRef,
  type MessageSelection,
  messageActionsFor,
  messageShortcutAction,
  type ResolvedMessage,
  runMessageAction,
  type SinkId,
} from "../lib/messageActions";
import type { ContextMenuEntry, ContextMenuState } from "./ContextMenu";
import { AltArrowDownIcon } from "./PentaIcons";
import { IconButton } from "./ui";

type Source = MessageSelection | (() => MessageSelection | null) | null;

interface Services {
  openMenu: (menu: ContextMenuState) => void;
  paneId: string;
  onError: (message: string) => void;
  resolve: (ref: MessageRef) => Promise<ResolvedMessage>;
}

const MenuServices = createContext<Services | null>(null);

export function MessageActionsProvider({
  children,
  ...services
}: Services & { children: ReactNode }) {
  return <MenuServices.Provider value={services}>{children}</MenuServices.Provider>;
}

export function MessageMenuButton({ selection }: { selection: MessageSelection }) {
  const { bind, openMenu } = useMessageActions();
  return (
    <IconButton
      aria-haspopup="menu"
      aria-label={`HTTP ${selection.side} actions`}
      title={`HTTP ${selection.side} actions`}
      {...bind(selection)}
      onClick={(event) => openMenu(event, selection)}
      icon={<AltArrowDownIcon size={13} aria-hidden="true" />}
    />
  );
}

function selectedText(target: EventTarget | null, root: Element): string | undefined {
  if (target instanceof HTMLTextAreaElement || target instanceof HTMLInputElement) {
    const { selectionStart, selectionEnd } = target;
    if (selectionStart !== null && selectionEnd !== null && selectionStart !== selectionEnd) {
      return target.value.slice(selectionStart, selectionEnd);
    }
  }
  const selection = window.getSelection();
  if (
    selection &&
    !selection.isCollapsed &&
    root.contains(selection.anchorNode) &&
    root.contains(selection.focusNode)
  ) {
    return selection.toString();
  }
}

export function useMessageActions() {
  const services = useContext(MenuServices);

  const getSelection = (source: Source) => {
    try {
      return typeof source === "function" ? source() : source;
    } catch (error) {
      services?.onError(String(error));
      return null;
    }
  };

  const run = (id: SinkId, source: Source, slot?: CompareSlot) => {
    if (!services) return;
    const selection = getSelection(source);
    if (selection) {
      void runMessageAction(
        id,
        selection,
        { slot, paneId: services.paneId },
        services.resolve,
      ).catch((error: unknown) => services.onError(String(error)));
    }
  };

  /** `extra` is a leading group of caller-specific items (row highlights, notes). */
  const openMenu = (
    event: MouseEvent<Element> | KeyboardEvent<Element>,
    source: Source,
    extra: ContextMenuEntry[] = [],
  ) => {
    if (!services) return;
    const selection = getSelection(source);
    if (!selection) return;
    const text = selectedText(event.target, event.currentTarget);
    const selected = text === undefined ? selection : { ...selection, text };
    const groups = new Map<string, ContextMenuEntry[]>();
    for (const action of messageActionsFor(selected)) {
      let items = groups.get(action.group);
      if (!items) {
        items = [];
        groups.set(action.group, items);
      }
      if (action.id === "comparer") {
        for (const slot of ["left", "right"] as const) {
          items.push({
            type: "item",
            id: `comparer-${slot}`,
            label: `${action.label} (${slot})`,
            onSelect: () => run(action.id, selected, slot),
          });
        }
      } else {
        items.push({
          type: "item",
          id: action.id,
          label: action.label,
          shortcut: action.shortcut && formatChord(`mod+${action.shortcut}`),
          shortcutKey: action.shortcut,
          onSelect: () => run(action.id, selected),
        });
      }
    }
    if (!groups.size && !extra.length) return;
    event.preventDefault();
    event.stopPropagation();
    const entries: ContextMenuEntry[] = [...extra];
    for (const [group, items] of groups) {
      if (entries.length) entries.push({ type: "sep", id: `message-group-${group}` });
      entries.push(...items);
    }
    const bounds = event.currentTarget.getBoundingClientRect();
    const { clientX, clientY } = "clientX" in event ? event : { clientX: 0, clientY: 0 };
    services.openMenu({
      x: clientX || bounds.left,
      y: clientY || bounds.bottom,
      entries,
    });
  };

  return {
    run,
    openMenu,
    bind: (source: Source) => ({
      // The window's ⌘R / ⌘I fallback finds the focused pane's message here.
      "data-message-actions": "",
      onContextMenu: (event: MouseEvent<HTMLElement>) => openMenu(event, source),
      onKeyDown: (event: KeyboardEvent<HTMLElement>) => {
        if (!services || event.defaultPrevented) return;
        if (event.key === "ContextMenu" || (event.shiftKey && event.key === "F10")) {
          openMenu(event, source);
          return;
        }
        const chord = eventChord(event.nativeEvent);
        const sink = chord ? messageShortcutAction(chord) : undefined;
        if (!sink) return;
        const selection = getSelection(source);
        if (!selection) {
          if (typeof source === "function") {
            event.preventDefault();
            event.stopPropagation();
          }
          return;
        }
        if (!messageActionsFor(selection).some(({ id }) => id === sink)) return;
        event.preventDefault();
        event.stopPropagation();
        if (!event.repeat) run(sink, selection);
      },
    }),
  };
}
