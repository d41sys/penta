import type { ITheme } from "@xterm/xterm";
import {
  type Completions,
  insertionText,
  moveSelection,
  parseCompletions,
} from "./completionPayload";
import type { TerminalContext, TerminalFeature } from "./features";
import "./completion.css";

/**
 * Native completion (Settings › Terminal): the shell's Tab completions, sent by
 * penta-complete.zsh, show in a popover at the cursor. Arrows and Tab move, Enter or a click
 * types the choice into the pty, Esc closes, any other key closes it and goes to the shell.
 *
 * The popover types into the pty, so it opens only for a payload carrying this session's
 * completion token, never while replaying old output, and only at the shell's input. It closes
 * at any OSC 133 mark and as soon as output changes what was on screen when it opened (the
 * cursor's cell or its row's text): a stale popover never catches an Enter meant for whatever
 * printed next. A redraw that leaves the line as it was keeps it open.
 */
export function nativeCompletion(ctx: TerminalContext): TerminalFeature {
  let open: Popover | null = null;
  /** The cursor's absolute row and column, and that row's text, when the popover opened. */
  let openedAt = "";

  const close = () => {
    open?.dispose();
    open = null;
  };

  const choose = (completions: Completions, index: number) => {
    const item = completions.items[index];
    close();
    if (item) {
      ctx.write(insertionText(completions.prefix, item.word));
    }
    ctx.term.focus();
  };

  const screenState = () => {
    const buffer = ctx.term.buffer.active;
    const row = buffer.baseY + buffer.cursorY;
    const text = buffer.getLine(row)?.translateToString(true) ?? "";
    return `${buffer.type}:${row}:${buffer.cursorX}:${text}`;
  };

  const offShell = ctx.shell.on((event) => {
    if (event.type === "prompt" || event.type === "command" || event.type === "finished") {
      close();
      return;
    }
    if (event.type !== "completions") {
      return;
    }
    close();
    if (
      ctx.replaying() ||
      !ctx.appearance().nativeCompletion ||
      ctx.shell.phase !== "input" ||
      ctx.term.buffer.active.type !== "normal"
    ) {
      return;
    }
    const completions = parseCompletions(event.data, ctx.completionToken());
    if (completions) {
      openedAt = screenState();
      open = showPopover(ctx, completions, choose, close);
    }
  });

  const onKey = (event: KeyboardEvent) => {
    if (!open || event.isComposing) {
      return;
    }
    const handled = open.key(event);
    if (handled) {
      event.preventDefault();
      event.stopPropagation();
    } else if (!["Shift", "Control", "Alt", "Meta", "CapsLock"].includes(event.key)) {
      close();
    }
  };
  const onFocusOut = (event: FocusEvent) => {
    if (!(event.relatedTarget instanceof Node && ctx.hostEl.contains(event.relatedTarget))) {
      close();
    }
  };
  ctx.hostEl.addEventListener("keydown", onKey, true);
  ctx.hostEl.addEventListener("focusout", onFocusOut);
  const termEvents = [
    ctx.term.onResize(close),
    ctx.term.onScroll(close),
    ctx.term.onData(close),
    // Runs after the write holding the escape too, so output that followed it in the same
    // write is checked as well.
    ctx.term.onWriteParsed(() => {
      if (open && screenState() !== openedAt) {
        close();
      }
    }),
  ];

  return {
    appearanceChanged() {
      if (!ctx.appearance().nativeCompletion) {
        close();
      } else {
        open?.restyle();
      }
    },
    dispose() {
      close();
      offShell();
      ctx.hostEl.removeEventListener("keydown", onKey, true);
      ctx.hostEl.removeEventListener("focusout", onFocusOut);
      for (const disposable of termEvents) {
        disposable.dispose();
      }
    },
  };
}

interface Popover {
  /** Handles a key; false lets it through. */
  key(event: KeyboardEvent): boolean;
  restyle(): void;
  dispose(): void;
}

function showPopover(
  ctx: TerminalContext,
  completions: Completions,
  choose: (completions: Completions, index: number) => void,
  close: () => void,
): Popover {
  const { term, hostEl } = ctx;
  const list = document.createElement("div");
  list.className = "penta-completion";
  list.setAttribute("role", "listbox");
  list.setAttribute("aria-label", "Completions");

  const rows = completions.items.map((item, index) => {
    const row = document.createElement("div");
    row.className = "penta-completion-row";
    row.setAttribute("role", "option");
    const word = document.createElement("span");
    word.className = "penta-completion-word";
    word.textContent = item.word.trimEnd();
    row.append(word);
    if (item.desc) {
      const desc = document.createElement("span");
      desc.className = "penta-completion-desc";
      desc.textContent = item.desc;
      row.append(desc);
    }
    // Keep the terminal focused: the popover never takes it.
    row.addEventListener("mousedown", (event) => event.preventDefault());
    row.addEventListener("click", () => choose(completions, index));
    row.addEventListener("mousemove", () => select(index, false));
    return row;
  });
  list.append(...rows);

  let selected = 0;
  const select = (index: number, scroll: boolean) => {
    rows[selected]?.removeAttribute("aria-selected");
    selected = index;
    rows[selected]?.setAttribute("aria-selected", "true");
    if (scroll) {
      rows[selected]?.scrollIntoView({ block: "nearest" });
    }
  };

  const restyle = () => {
    const theme: ITheme = term.options.theme ?? {};
    list.style.setProperty("--completion-bg", theme.background ?? "#151820");
    list.style.setProperty("--completion-fg", theme.foreground ?? "#c8cad0");
    list.style.setProperty("--completion-dim", theme.brightBlack ?? "#5f646e");
    list.style.setProperty("--completion-accent", theme.cursor ?? theme.blue ?? "#1ba6e0");
    list.style.fontFamily = term.options.fontFamily ?? "monospace";
    list.style.fontSize = `${term.options.fontSize ?? 13}px`;
  };
  restyle();
  hostEl.append(list);
  select(0, false);
  place(ctx, list);

  const onOutside = (event: MouseEvent) => {
    if (!(event.target instanceof Node && list.contains(event.target))) {
      close();
    }
  };
  document.addEventListener("mousedown", onOutside, true);

  return {
    key(event) {
      if (event.metaKey || event.ctrlKey || event.altKey) {
        return false;
      }
      const page = Math.max(1, Math.floor(list.clientHeight / (rows[0]?.offsetHeight || 1)) - 1);
      const count = rows.length;
      switch (event.key) {
        case "ArrowDown":
          select(moveSelection(selected, 1, count), true);
          return true;
        case "ArrowUp":
          select(moveSelection(selected, -1, count), true);
          return true;
        case "Tab":
          select(moveSelection(selected, event.shiftKey ? -1 : 1, count), true);
          return true;
        case "PageDown":
          select(Math.min(count - 1, selected + page), true);
          return true;
        case "PageUp":
          select(Math.max(0, selected - page), true);
          return true;
        case "Home":
          select(0, true);
          return true;
        case "End":
          select(count - 1, true);
          return true;
        case "Enter":
          choose(completions, selected);
          return true;
        case "Escape":
          close();
          return true;
        default:
          return false;
      }
    },
    restyle,
    dispose() {
      document.removeEventListener("mousedown", onOutside, true);
      list.remove();
    },
  };
}

/** Puts `list` under the cursor cell, or above it when there is more room there. */
function place(ctx: TerminalContext, list: HTMLElement): void {
  const { term, hostEl } = ctx;
  const screen = hostEl.querySelector<HTMLElement>(".xterm-screen");
  if (!screen || term.cols < 1 || term.rows < 1) {
    return;
  }
  const host = hostEl.getBoundingClientRect();
  const box = screen.getBoundingClientRect();
  const cellW = box.width / term.cols;
  const cellH = box.height / term.rows;
  const buffer = term.buffer.active;
  const row = buffer.baseY + buffer.cursorY - buffer.viewportY;
  const top = box.top - host.top + row * cellH;
  const below = host.height - (top + cellH);
  const above = top;
  const room = Math.max(below, above) - 4;
  list.style.maxHeight = `${Math.max(cellH * 3, Math.min(room, cellH * 12))}px`;
  const height = list.offsetHeight;
  list.style.top = `${below >= height || below >= above ? top + cellH : top - height}px`;
  const left = box.left - host.left + buffer.cursorX * cellW;
  list.style.left = `${Math.max(0, Math.min(left, host.width - list.offsetWidth))}px`;
}
