const ESC = String.fromCharCode(0x1b);
const BEL = String.fromCharCode(0x07);

/** One escape sequence at the cursor: OSC, CSI, DCS/SOS/PM/APC, or a two-byte `ESC x`. */
const ESCAPE = new RegExp(
  `${ESC}(?:\\][^${BEL}${ESC}]*(?:${BEL}|${ESC}\\\\)` +
    `|\\[[0-9;?]*[ -/]*[@-~]` +
    `|[PX^_][^${ESC}${BEL}]*(?:${ESC}\\\\|${BEL})` +
    `|[^\\[\\]PX^_])`,
  "y",
);

/** zsh's PROMPT_SP mark: `%`, attribute resets, a row of spaces, then `\r \r`. */
const PROMPT_SP = new RegExp(`%(?:${ESC}\\[[0-9;]*m)* +\\r ?\\r`, "y");

/**
 * Starts a fresh terminal's first prompt on its top row, as Tern does: everything the shell
 * prints before its first visible character loses its line breaks, blanks and zsh's PROMPT_SP
 * padding, while escape sequences (titles, cwd, shell-integration marks, modes) are kept. That
 * covers prompts that open with a blank line (starship's `add_newline`) even when invisible marks
 * come first. Returns `sawContent` once the first visible character arrived; output after it
 * passes through untouched.
 */
export function trimBeforeFirstPrompt(data: string): { out: string; sawContent: boolean } {
  let kept = "";
  let i = 0;
  while (i < data.length) {
    ESCAPE.lastIndex = i;
    const sequence = ESCAPE.exec(data);
    if (sequence) {
      kept += sequence[0];
      i = ESCAPE.lastIndex;
      continue;
    }
    PROMPT_SP.lastIndex = i;
    if (PROMPT_SP.exec(data)) {
      i = PROMPT_SP.lastIndex;
      continue;
    }
    const ch = data[i];
    if (ch === "\r" || ch === "\n" || ch === " " || ch === "\t") {
      i += 1;
      continue;
    }
    // Home the cursor on a clear screen right before the first visible character.
    return { out: `${ESC}[H${ESC}[2J${kept}${data.slice(i)}`, sawContent: true };
  }
  return { out: kept, sawContent: false };
}
