import { WebLinksAddon } from "@xterm/addon-web-links";
import type { IDisposable } from "@xterm/xterm";
import { askInApp } from "../ask";
import { openExternal, safeHref } from "../externalLinks";
import { notify } from "../notify";
import type { TerminalContext, TerminalFeature } from "./features";
import {
  KittyNotifications,
  PASTE_WARNINGS,
  type ProgramNotification,
  parseOsc9,
  parseOsc52,
  parseOsc777,
  pasteRisk,
  pasteRules,
  preparePaste,
  RateLimiter,
  sanitizeControls,
} from "./io";

/** How much of a paste or a program's copy an ask shows. */
const PREVIEW_CHARS = 2000;
/** Program notifications per terminal: this many at once, then one more every `NOTIFY_REFILL_MS`. */
const NOTIFY_BURST = 3;
const NOTIFY_REFILL_MS = 5000;

/** Each pooled terminal's paste, by session, for pastes that do not arrive as its paste event. */
const pasters = new Map<string, (text: string) => void>();

/** Pastes `text` into a session's terminal by the paste rules, then focuses it. */
export function pasteIntoTerminal(sessionId: string, text: string): void {
  pasters.get(sessionId)?.(text);
}

/** `text` as an ask shows it: control codes visible, cut to `PREVIEW_CHARS`. */
function preview(text: string): string {
  const shown = sanitizeControls(text.slice(0, PREVIEW_CHARS));
  return text.length > PREVIEW_CHARS ? `${shown}…` : shown;
}

/**
 * A terminal's input and output permissions: pastes checked and rewritten per the paste settings,
 * links opened per `linkClick` and `hyperlinks`, programs' clipboard writes (OSC 52) per
 * `clipboardWrite`, and their notifications (OSC 9, 99, 777) as rate-limited toasts.
 */
export function ioFeature(ctx: TerminalContext): TerminalFeature {
  const { term, hostEl } = ctx;
  const closed = new AbortController();

  const paste = async (text: string) => {
    const rules = () =>
      pasteRules(ctx.appearance(), term.modes.bracketedPasteMode, ctx.shell.phase === "input");
    const risk = pasteRisk(text, rules());
    if (
      risk &&
      !(await askInApp(hostEl, {
        message: `${PASTE_WARNINGS[risk]} Paste it anyway?`,
        detail: preview(text),
        confirmLabel: "Paste",
        signal: closed.signal,
      }))
    ) {
      return;
    }
    term.paste(preparePaste(text, rules()));
  };
  const onPaste = (event: ClipboardEvent) => {
    const text = event.clipboardData?.getData("text/plain");
    if (text) {
      // xterm.js would paste it as is: this listener runs first, in the capture phase.
      event.preventDefault();
      event.stopPropagation();
      void paste(text);
    }
  };
  hostEl.addEventListener("paste", onPaste, true);
  const paster = (text: string) => {
    if (text) {
      void paste(text).then(() => term.focus());
    } else {
      term.focus();
    }
  };
  if (ctx.sessionId !== null) {
    pasters.set(ctx.sessionId, paster);
  }

  // A plain click opens a link unless linkClick asks for ⌘ or a program tracks the mouse;
  // ⌘-click always does. xterm.js activates a link only on a click, so a drag still selects.
  const clickOpens = (event: MouseEvent) =>
    event.metaKey ||
    (ctx.appearance().linkClick === "click" && term.modes.mouseTrackingMode === "none");
  const webLinks = new WebLinksAddon((event, uri) => {
    if (clickOpens(event)) {
      openExternal(uri);
    }
  });
  term.loadAddon(webLinks);
  term.options.linkHandler = {
    allowNonHttpProtocols: true,
    activate: (event, text) => {
      const href = safeHref(text);
      if (!href || !clickOpens(event) || ctx.appearance().hyperlinks === "never") {
        return;
      }
      if (ctx.appearance().hyperlinks === "allow") {
        openExternal(href);
        return;
      }
      void askInApp(hostEl, {
        message: "A program's link opens this address:",
        detail: href,
        confirmLabel: "Open",
        signal: closed.signal,
      }).then((open) => {
        if (open) openExternal(href);
      });
    },
    // An OSC 8 link's text need not say where it goes: hovering shows the address.
    hover: (_event, text) => {
      hostEl.title = text;
    },
    leave: () => {
      hostEl.removeAttribute("title");
    },
  };

  const writeClipboard = (text: string) => {
    void navigator.clipboard
      .writeText(text)
      .catch(() => notify("Could not write the clipboard.", "error"));
  };
  const askToCopy = (text: string, message: string) => {
    void askInApp(hostEl, {
      message,
      detail: preview(text),
      confirmLabel: "Copy",
      // WebKit writes the clipboard only during a user gesture: this click.
      onConfirm: () => writeClipboard(text),
      signal: closed.signal,
    });
  };

  const notifications = new RateLimiter(NOTIFY_BURST, NOTIFY_REFILL_MS, Date.now());
  const kitty = new KittyNotifications();
  const show = (note: ProgramNotification | null) => {
    if (note && ctx.appearance().programNotifications && notifications.take(Date.now())) {
      notify(note.title && note.body ? `${note.title}: ${note.body}` : note.title || note.body);
    }
  };

  // While a reattach replays old output, its OSC 52 and notifications already happened once:
  // they copy, answer and show nothing again. OSC 8 links stay links.
  const handlers: IDisposable[] = [
    // Returning true keeps xterm.js's own OSC 8 handler from making the link.
    term.parser.registerOscHandler(8, () => ctx.appearance().hyperlinks === "never"),
    term.parser.registerOscHandler(52, (data) => {
      const request = ctx.replaying() ? null : parseOsc52(data);
      const permission = ctx.appearance().clipboardWrite;
      if (request?.kind === "query") {
        // Programs never read the clipboard: the answer is always empty.
        ctx.write(`\x1b]52;${request.targets};\x1b\\`);
      } else if (request && permission === "allow") {
        // Without a user gesture WebKit refuses the write; then one click on Copy does it.
        navigator.clipboard
          .writeText(request.text)
          .catch(() =>
            askToCopy(
              request.text,
              "A program copied this; Penta needs a click to put it on the clipboard.",
            ),
          );
      } else if (request && permission === "ask") {
        askToCopy(request.text, "A program wants to copy this to the clipboard:");
      }
      return true;
    }),
    // ConEmu's `9;<n>;…` subcommands (progress) are left to other handlers.
    term.parser.registerOscHandler(9, (data) => {
      const note = parseOsc9(data);
      if (!ctx.replaying()) {
        show(note);
      }
      return note !== null;
    }),
    term.parser.registerOscHandler(99, (data) => {
      if (!ctx.replaying()) {
        show(kitty.feed(data));
      }
      return true;
    }),
    term.parser.registerOscHandler(777, (data) => {
      if (!ctx.replaying()) {
        show(parseOsc777(data));
      }
      return true;
    }),
  ];

  return {
    dispose() {
      closed.abort();
      if (ctx.sessionId !== null && pasters.get(ctx.sessionId) === paster) {
        pasters.delete(ctx.sessionId);
      }
      hostEl.removeEventListener("paste", onPaste, true);
      for (const handler of handlers) {
        handler.dispose();
      }
      term.options.linkHandler = null;
      webLinks.dispose();
    },
  };
}
