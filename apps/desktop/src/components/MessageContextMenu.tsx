import {
  createContext,
  type KeyboardEvent,
  type MouseEvent,
  type ReactNode,
  useContext,
} from "react";
import {
  type CompareSlot,
  type MessageRef,
  type MessageSelection,
  messageActionsFor,
  type ResolvedMessage,
  runMessageAction,
  type SinkId,
} from "../lib/messageActions";
import type { ContextMenuEntry, ContextMenuState } from "./ContextMenu";
import { AltArrowDownIcon } from "./PentaIcons";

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
    <button
      type="button"
      className="wb-term-icon-btn"
      aria-haspopup="menu"
      aria-label={`HTTP ${selection.side} actions`}
      title={`HTTP ${selection.side} actions`}
      {...bind(selection)}
      onClick={(event) => openMenu(event, selection)}
    >
      <AltArrowDownIcon size={13} aria-hidden="true" />
    </button>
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

  const openMenu = (event: MouseEvent<Element> | KeyboardEvent<Element>, source: Source) => {
    if (!services) return;
    const selection = getSelection(source);
    if (!selection) return;
    const text = selectedText(event.target, event.currentTarget);
    const selected = text === undefined ? selection : { ...selection, text };
    const groups = new Map<string, ContextMenuEntry[]>();
    const mac = /Mac|iPhone|iPad/.test(navigator.platform);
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
          shortcut: action.shortcut && `${mac ? "⌘" : "Ctrl+"}${action.shortcut.toUpperCase()}`,
          shortcutKey: action.shortcut,
          onSelect: () => run(action.id, selected),
        });
      }
    }
    if (!groups.size) return;
    event.preventDefault();
    event.stopPropagation();
    const entries: ContextMenuEntry[] = [];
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
      onContextMenu: (event: MouseEvent<HTMLElement>) => openMenu(event, source),
      onKeyDown: (event: KeyboardEvent<HTMLElement>) => {
        if (!services || event.defaultPrevented) return;
        if (event.key === "ContextMenu" || (event.shiftKey && event.key === "F10")) {
          openMenu(event, source);
          return;
        }
        if (!(event.metaKey || event.ctrlKey) || event.altKey || event.shiftKey) return;
        const key = event.key.toLowerCase();
        if (key !== "r") return;
        const selection = getSelection(source);
        if (!selection) {
          if (typeof source === "function") {
            event.preventDefault();
            event.stopPropagation();
          }
          return;
        }
        const action = messageActionsFor(selection).find(({ shortcut }) => shortcut === key);
        if (!action) return;
        event.preventDefault();
        event.stopPropagation();
        if (!event.repeat) run(action.id, selection);
      },
    }),
  };
}
