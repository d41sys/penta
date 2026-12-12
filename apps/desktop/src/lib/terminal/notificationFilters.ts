import type { ProgramNotification } from "./io";

/** A compiled `notificationFilters` list: true when a notification should be dropped. */
export type NotificationFilter = (note: ProgramNotification) => boolean;

/**
 * Whether `text` contains `pattern`, ignoring case, where each `*` in the pattern stands for any
 * run of characters. Each piece between the `*`s is found at its leftmost place after the one
 * before it, which is exact for a pattern that may match anywhere, and takes linear time: a
 * program's notification text can never make it backtrack the way a regex could.
 */
function wildcardTest(pattern: string): (text: string) => boolean {
  const pieces = pattern
    .toLowerCase()
    .split("*")
    .filter((piece) => piece.length > 0);
  return (text) => {
    const haystack = text.toLowerCase();
    let from = 0;
    for (const piece of pieces) {
      const at = haystack.indexOf(piece, from);
      if (at < 0) {
        return false;
      }
      from = at + piece.length;
    }
    return true;
  };
}

/** One rule as a predicate, or null for a rule with no pattern. */
function compileRule(rule: string): NotificationFilter | null {
  if (rule.toLowerCase() === "all") {
    return () => true;
  }
  const prefixed = /^(title|body):/i.exec(rule);
  const text = prefixed ? rule.slice(prefixed[0].length).trim() : rule;
  if (!text) {
    return null;
  }
  const test = wildcardTest(text);
  switch (prefixed?.[1]?.toLowerCase()) {
    case "title":
      return (note) => test(note.title);
    case "body":
      return (note) => test(note.body);
    default:
      return (note) => test(note.title) || test(note.body);
  }
}

/**
 * The `notificationFilters` rules as one predicate: `all` drops every notification,
 * `title:<text>` and `body:<text>` match that field, a bare `<text>` matches the title or the
 * body. A rule matches when the field contains its text, ignoring case, with `*` standing for any
 * run of characters; a rule with no text matches nothing.
 */
export function compileNotificationFilters(rules: readonly string[]): NotificationFilter {
  const tests = rules.map(compileRule).filter((test): test is NotificationFilter => test !== null);
  return (note) => tests.some((test) => test(note));
}
