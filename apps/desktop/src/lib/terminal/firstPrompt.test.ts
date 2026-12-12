import { describe, expect, it } from "vitest";
import { trimBeforeFirstPrompt } from "./firstPrompt";

const ESC = "\x1b";
const HOME_CLEAR = `${ESC}[H${ESC}[2J`;
const promptSp = `${ESC}[1m${ESC}[7m%${ESC}[27m${ESC}[1m${ESC}[0m${" ".repeat(79)}\r \r`;
const marks = `${ESC}]6973;prompt;{"cwd":"/Users/me"}${ESC}\\${ESC}]7;file://host/Users/me${ESC}\\`;

describe("trimBeforeFirstPrompt", () => {
  it("drops starship's leading blank line even after shell-integration marks", () => {
    // What an integrated zsh with starship's add_newline prints first.
    const data = `${promptSp}${marks}\r${ESC}[J${ESC}]133;A${ESC}\\\r\n${ESC}[1;36m~${ESC}[0m \r\n> ${ESC}]133;B${ESC}\\`;
    const { out, sawContent } = trimBeforeFirstPrompt(data);
    expect(sawContent).toBe(true);
    expect(out).toBe(
      `${HOME_CLEAR}${ESC}[1m${ESC}[7m${marks}${ESC}[J${ESC}]133;A${ESC}\\${ESC}[1;36m~${ESC}[0m \r\n> ${ESC}]133;B${ESC}\\`,
    );
  });

  it("keeps escapes but no line breaks from output before anything visible", () => {
    const { out, sawContent } = trimBeforeFirstPrompt(`${marks}\r\n\r\n${ESC}[?2004h`);
    expect(sawContent).toBe(false);
    expect(out).toBe(`${marks}${ESC}[?2004h`);
  });

  it("leaves a prompt that starts on its first character as it is", () => {
    expect(trimBeforeFirstPrompt("$ ls\r\n").out).toBe(`${HOME_CLEAR}$ ls\r\n`);
  });

  it("treats a literal % that is not PROMPT_SP padding as content", () => {
    expect(trimBeforeFirstPrompt("% ").out).toBe(`${HOME_CLEAR}% `);
  });
});
