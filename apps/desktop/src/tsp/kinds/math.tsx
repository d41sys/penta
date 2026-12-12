/**
 * `math` (https://docs.stencil.so/tern/elements/text.html#math) and the formulas inside `md`:
 * TeX typeset by KaTeX. Its CSS and fonts ship as Vite assets, so no CSP change is needed.
 */

import katex from "katex";
import "katex/dist/katex.min.css";
import type { ReactNode } from "react";
import { cx, type KindViewProps, str } from "../view/node";

const CACHE_LIMIT = 400;
const cache = new Map<string, { html: string } | { error: string }>();

/** KaTeX's HTML for `tex`, or its error; recent results are cached. */
function typeset(tex: string, display: boolean): { html: string } | { error: string } {
  const key = `${display ? "D" : "I"}${tex}`;
  const hit = cache.get(key);
  if (hit) {
    return hit;
  }
  let result: { html: string } | { error: string };
  try {
    result = {
      html: katex.renderToString(tex, {
        displayMode: display,
        throwOnError: true,
        output: "htmlAndMathml",
        strict: "ignore",
        maxExpand: 500,
        maxSize: 40,
      }),
    };
  } catch (error) {
    result = { error: error instanceof Error ? error.message : String(error) };
  }
  if (cache.size >= CACHE_LIMIT) {
    const oldest = cache.keys().next().value;
    if (oldest !== undefined) cache.delete(oldest);
  }
  cache.set(key, result);
  return result;
}

/** The markup each formula element holds, so a re-render does not rebuild it. */
const filled = new WeakMap<HTMLElement, string>();

/** One formula: `span.math` inline, `div.math-display` for display; `code.math-err` on failure. */
export function TexMath({ tex, display = false }: { tex: string; display?: boolean }): ReactNode {
  const result = typeset(tex, display);
  if ("error" in result) {
    return (
      <code className="math-err" title={result.error}>
        {display ? `$$${tex}$$` : `$${tex}$`}
      </code>
    );
  }
  // KaTeX builds this markup from the TeX alone (no `trust`, so no links, classes or styles of
  // the source's choosing), which keeps it safe to inject.
  const fill = (element: HTMLElement | null) => {
    if (element && filled.get(element) !== result.html) {
      element.innerHTML = result.html;
      filled.set(element, result.html);
    }
  };
  return display ? (
    <div className="math-display" data-tex={tex} ref={fill} />
  ) : (
    <span className="math" data-tex={tex} ref={fill} />
  );
}

export function MathView({ node, root }: KindViewProps): ReactNode {
  const display = node.p.display === true;
  const text = str(node.p.text) ?? "";
  // Display math drops blank lines (they would end the block); inline math is one line.
  const tex = display ? text.replace(/\n[ \t]*(?=\n)/g, "") : text.replace(/\s*\n\s*/g, " ");
  return (
    <div {...root} className={cx(root.className, display && "display")}>
      <div className="md">
        {display ? (
          <TexMath tex={tex} display />
        ) : (
          <p>
            <TexMath tex={tex} />
          </p>
        )}
      </div>
    </div>
  );
}
