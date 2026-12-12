import { sanitizeMarkdownUrl } from "./markdown";

/** A link a click may follow: web and mail links only, like the rest of Penta's markdown. */
export function safeHref(value: unknown): string | undefined {
  return typeof value === "string" ? (sanitizeMarkdownUrl(value) ?? undefined) : undefined;
}

/** Opens a link outside Penta; anything `safeHref` refuses is never opened. */
export function openExternal(href: unknown): void {
  const safe = safeHref(href);
  if (safe) window.open(safe, "_blank", "noopener,noreferrer");
}
