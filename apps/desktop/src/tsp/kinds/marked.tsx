/** A label with hit ranges drawn as `mark.sf-mark`, span styles kept across the cuts. */

import type { ReactNode } from "react";
import type { TspText } from "../protocol";
import { Spans, spanStyle } from "../view/spans";
import { markRuns, type TextRange } from "./listModel";

export function Marked({
  text,
  ranges,
}: {
  text: TspText | unknown;
  ranges: readonly TextRange[];
}): ReactNode {
  if (ranges.length === 0) {
    return <Spans text={text} />;
  }
  let offset = 0;
  return markRuns(text, ranges).map(({ span, mark }) => {
    const at = offset;
    offset += span.t.length;
    const { className, style } = spanStyle(span.s, span.fg);
    const run = (
      <span key={at} className={className} style={style}>
        {span.t}
      </span>
    );
    return mark ? (
      <mark key={at} className="sf-mark">
        {run}
      </mark>
    ) : (
      run
    );
  });
}
