/**
 * Program stylesheets (`s` verb): CSS a program installs for its own nodes, scoped to its
 * surface. Per https://docs.stencil.so/tern/protocol/theme.html Penta drops what could reach
 * outside the surface: `@import`, `@font-face`, `url()` and `position: fixed`; `@property`
 * goes too, since it registers a custom property for the whole document.
 */

/** The attribute a surface's container carries; program CSS is scoped to it. */
const TSP_SCOPE_ATTRIBUTE = "data-scope";

/** The scope value for surface `sf` (surface ids are program-chosen, so keep it to safe chars). */
export function tspScopeName(sf: string): string {
  return `sf-${sf.replace(/[^A-Za-z0-9_-]/g, "_")}`;
}

/** Removes `@rule …;` or `@rule … { … }` (with nested braces) occurrences of the named at-rule. */
function stripAtRule(css: string, name: string): { css: string; count: number } {
  const pattern = new RegExp(`@${name}\\b`, "gi");
  let out = "";
  let count = 0;
  let from = 0;
  for (let match = pattern.exec(css); match; match = pattern.exec(css)) {
    out += css.slice(from, match.index);
    count += 1;
    let at = match.index + match[0].length;
    while (at < css.length && css[at] !== ";" && css[at] !== "{") {
      at += 1;
    }
    if (css[at] === "{") {
      let depth = 0;
      for (; at < css.length; at += 1) {
        if (css[at] === "{") {
          depth += 1;
        } else if (css[at] === "}") {
          depth -= 1;
          if (depth === 0) {
            break;
          }
        }
      }
    }
    from = at + 1;
    pattern.lastIndex = from;
  }
  return { css: out + css.slice(from), count };
}

/**
 * `css` without its comments, or why it cannot be scoped safely. Escapes can spell any name or
 * value past the checks below, and a stray `}` (or an unclosed `{`, string or comment) could end
 * the `@scope` block the sheet is wrapped in.
 */
function uncomment(css: string): { css: string } | { unsafe: string } {
  if (css.includes("\\")) {
    return { unsafe: "escapes" };
  }
  let out = "";
  let depth = 0;
  let quote: string | null = null;
  for (let at = 0; at < css.length; at += 1) {
    const char = css[at];
    if (quote) {
      if (char === "\n") {
        return { unsafe: "unterminated string" };
      }
      quote = char === quote ? null : quote;
    } else if (char === "/" && css[at + 1] === "*") {
      const end = css.indexOf("*/", at + 2);
      if (end < 0) {
        return { unsafe: "unterminated comment" };
      }
      at = end + 1;
      out += " ";
      continue;
    } else if (char === '"' || char === "'") {
      quote = char;
    } else if (char === "{") {
      depth += 1;
    } else if (char === "}") {
      depth -= 1;
      if (depth < 0) {
        return { unsafe: "unbalanced braces" };
      }
    }
    out += char;
  }
  if (quote || depth !== 0) {
    return { unsafe: quote ? "unterminated string" : "unbalanced braces" };
  }
  return { css: out };
}

const RESOURCE = /url\s*\(|image-set\s*\(|\bsrc\s*\(/i;
const FIXED = /\bposition\s*:\s*fixed\b/i;

/**
 * Program CSS with the forbidden parts removed and every rule scoped to surface `sf`; `css` is
 * empty when the sheet cannot be made safe as a whole.
 */
export function sanitizeProgramCss(css: string, sf: string): { css: string; dropped: string[] } {
  const dropped: string[] = [];
  const clean = uncomment(css);
  if ("unsafe" in clean) {
    return { css: "", dropped: [`sheet (${clean.unsafe})`] };
  }
  let text = clean.css;
  for (const rule of ["import", "font-face", "namespace", "property"]) {
    const result = stripAtRule(text, rule);
    if (result.count > 0) {
      dropped.push(`@${rule}`);
      text = result.css;
    }
  }
  // A declaration whose value loads a resource or escapes the surface goes entirely.
  const declaration = /([\w-]+)\s*:\s*([^;{}]*)(;|(?=}))/g;
  text = text.replace(declaration, (whole, property: string, value: string) => {
    if (RESOURCE.test(value)) {
      dropped.push("url()");
      return "";
    }
    if (property.toLowerCase() === "position" && /\bfixed\b/i.test(value)) {
      dropped.push("position: fixed");
      return "";
    }
    return whole;
  });
  // `el` controls are spans carrying `checked`/`disabled` attributes, which the pseudo-classes
  // match only on form elements: Tern reads `:checked` as `[checked]`, `:disabled` as `[disabled]`.
  text = text.replace(/:(checked|disabled)\b/g, "[$1]");
  // What the passes above missed (a declaration split by a `;` inside a string) or broke (an
  // at-rule named inside a string) takes the whole sheet: only a balanced, inert sheet is scoped.
  const final = uncomment(text);
  if ("unsafe" in final || RESOURCE.test(text) || FIXED.test(text)) {
    return { css: "", dropped: [...new Set([...dropped, "sheet (unsafe after cleanup)"])] };
  }
  const scope = `[${TSP_SCOPE_ATTRIBUTE}="${tspScopeName(sf)}"]`;
  return { css: `@scope (${scope}) {\n${text}\n}`, dropped: [...new Set(dropped)] };
}
