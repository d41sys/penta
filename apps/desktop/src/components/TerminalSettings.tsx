import { type ReactNode, useEffect, useRef } from "react";
import {
  type AppearanceConfig,
  type CursorInactiveStyle,
  type CursorShape,
  clampSetting,
  type OptionAsMeta,
  PENTA_PALETTE,
  type ScrollbarMode,
  TERM_LIMITS,
  type UiLocale,
} from "../lib/appearance";
import { tr } from "../lib/i18n";
import { mountTerminalPreview } from "../lib/terminalPool";
import {
  DEFAULT_TSP_SETTINGS,
  type TspChatStyle,
  type TspChatWidth,
  type TspComposerText,
  type TspDiffLayout,
  type TspHeadings,
  type TspMarkdownColors,
  type TspPrefsPlacement,
  type TspViewSettings,
} from "../tsp/settings";
import { OMP_THEME_NAMES } from "../tsp/theme/ompTheme";
import { RefreshIcon } from "./PentaIcons";
import { ProSelect } from "./ProSelect";
import { RuneSwitch } from "./RunePrimitives";
import { SlidingSeg } from "./SlidingSeg";
import { TerminalFontSetting } from "./TerminalFontSetting";

type Choice<T extends string> = { value: T; label: string };
type Limit = { readonly min: number; readonly max: number; readonly step: number };

function Row({ label, hint, children }: { label: string; hint: string; children: ReactNode }) {
  return (
    <div className="pro-row">
      <div className="pro-row-meta">
        <span className="pro-row-label">{label}</span>
        <span className="pro-row-hint">{hint}</span>
      </div>
      {children}
    </div>
  );
}

function Seg<T extends string>({
  value,
  options,
  onChange,
}: {
  value: T;
  options: ReadonlyArray<Choice<T>>;
  onChange: (next: T) => void;
}) {
  return (
    <SlidingSeg activeKey={value}>
      {options.map((option) => (
        <button
          key={option.value}
          type="button"
          className={`wb-seg-btn ${value === option.value ? "active" : ""}`}
          onClick={() => onChange(option.value)}
        >
          {option.label}
        </button>
      ))}
    </SlidingSeg>
  );
}

function Stepper({
  name,
  value,
  limit,
  format,
  onChange,
}: {
  /** What the value is, for the buttons' accessible names. */
  name: string;
  value: number;
  limit: Limit;
  format: (value: number) => string;
  onChange: (next: number) => void;
}) {
  const step = (direction: 1 | -1) =>
    onChange(clampSetting(value + direction * limit.step, limit, value));
  return (
    <div className="pro-stepper">
      <button
        type="button"
        className="pro-stepper-btn"
        aria-label={`Decrease ${name}`}
        disabled={value <= limit.min}
        onClick={() => step(-1)}
      >
        −
      </button>
      <span className="pro-stepper-val">{format(value)}</span>
      <button
        type="button"
        className="pro-stepper-btn"
        aria-label={`Increase ${name}`}
        disabled={value >= limit.max}
        onClick={() => step(1)}
      >
        +
      </button>
    </div>
  );
}

/** A select over numbers (ProSelect works on strings). */
function NumberSelect({
  ariaLabel,
  value,
  options,
  onChange,
}: {
  ariaLabel: string;
  value: number;
  options: ReadonlyArray<{ value: number; label: string }>;
  onChange: (next: number) => void;
}) {
  return (
    <ProSelect
      ariaLabel={ariaLabel}
      value={String(value)}
      options={options.map((option) => ({ value: String(option.value), label: option.label }))}
      onChange={(next) => onChange(Number(next))}
    />
  );
}

const CURSOR_SHAPES: Array<Choice<CursorShape>> = [
  { value: "block", label: "Block" },
  { value: "bar", label: "Bar" },
  { value: "underline", label: "Underline" },
];

const INACTIVE_CURSORS: Array<Choice<CursorInactiveStyle>> = [
  { value: "outline", label: "Outline" },
  { value: "block", label: "Block" },
  { value: "bar", label: "Bar" },
  { value: "underline", label: "Underline" },
  { value: "none", label: "Hidden" },
];

const FONT_WEIGHTS = [
  { value: 100, label: "100 Thin" },
  { value: 200, label: "200 Extra Light" },
  { value: 300, label: "300 Light" },
  { value: 400, label: "400 Regular" },
  { value: 500, label: "500 Medium" },
  { value: 600, label: "600 Semibold" },
  { value: 700, label: "700 Bold" },
  { value: 800, label: "800 Extra Bold" },
  { value: 900, label: "900 Black" },
];

const SCROLLBACK_OPTIONS = [1000, 2000, 5000, 10000, 20000, 50000, 100000].map((lines) => ({
  value: lines,
  label: `${lines.toLocaleString("en-US")} lines`,
}));

const CONTRAST_OPTIONS = [
  { value: 1, label: "Off" },
  { value: 3, label: "3 : 1" },
  { value: 4.5, label: "4.5 : 1 (AA)" },
  { value: 7, label: "7 : 1 (AAA)" },
  { value: 21, label: "21 : 1 (black / white)" },
];

const SCROLLBARS: Array<Choice<ScrollbarMode>> = [
  { value: "scrolling", label: "While scrolling" },
  { value: "always", label: "Always" },
  { value: "never", label: "Never" },
];

const OPTION_AS_META: Array<Choice<OptionAsMeta>> = [
  { value: "off", label: "Off" },
  { value: "both", label: "Both" },
  { value: "left", label: "Left" },
  { value: "right", label: "Right" },
];

/** omp's palette names read as titles: `dark-gruvbox` → `Dark Gruvbox`. */
function paletteLabel(name: string): string {
  return name.replace(
    /(^|-)([a-z])/g,
    (_, dash: string, c: string) => `${dash ? " " : ""}${c.toUpperCase()}`,
  );
}

const PALETTES: Array<Choice<string>> = [
  { value: PENTA_PALETTE, label: "Penta (theme + accent)" },
  ...OMP_THEME_NAMES.map((name) => ({ value: name, label: `omp ${paletteLabel(name)}` })),
];

/** A sample terminal drawn with the live terminal appearance. */
function TerminalPreview() {
  const mountRef = useRef<HTMLElement | null>(null);
  useEffect(() => {
    const mount = mountRef.current;
    return mount ? mountTerminalPreview(mount) : undefined;
  }, []);
  return <section ref={mountRef} className="pro-term-preview" aria-label="Terminal preview" />;
}

const px = (value: number) => `${value}px`;

/** Settings › Terminal: how every terminal draws and behaves, with a live preview. */
export function TerminalSettings({
  appearance: a,
  onChange,
  locale,
}: {
  appearance: AppearanceConfig;
  onChange: (next: AppearanceConfig) => void;
  locale: UiLocale;
}) {
  const set = <K extends keyof AppearanceConfig>(key: K, value: AppearanceConfig[K]) =>
    onChange({ ...a, [key]: value });
  return (
    <section data-settings-section="terminal">
      <div className="pro-section-head">
        <h2 className="pro-section-title">{tr(locale, "settings.terminal")}</h2>
        <p className="pro-section-desc">{tr(locale, "settings.terminal.desc")}</p>
      </div>
      <TerminalPreview />
      <div className="pro-card">
        <Row label="Palette" hint="Penta's colours, or one of omp's built-in terminal palettes.">
          <ProSelect
            ariaLabel="Terminal palette"
            value={a.termPalette}
            options={PALETTES}
            onChange={(termPalette) => set("termPalette", termPalette)}
          />
        </Row>
        <TerminalFontSetting
          value={a.termFontFamily}
          onChange={(termFontFamily) => set("termFontFamily", termFontFamily)}
        />
        <Row label="Font size" hint="Cell size across all terminals. ⌘= ⌘- ⌘0 zoom and reset.">
          <Stepper
            name="terminal font size"
            value={a.termFontSize}
            limit={TERM_LIMITS.fontSize}
            format={px}
            onChange={(termFontSize) => set("termFontSize", termFontSize)}
          />
        </Row>
        <Row label="Font weight" hint="Weight of regular and bold text.">
          <div className="pro-row-control">
            <NumberSelect
              ariaLabel="Terminal font weight"
              value={a.termFontWeight}
              options={FONT_WEIGHTS}
              onChange={(termFontWeight) => set("termFontWeight", termFontWeight)}
            />
            <span className="pro-row-hint">Bold</span>
            <NumberSelect
              ariaLabel="Terminal bold font weight"
              value={a.termFontWeightBold}
              options={FONT_WEIGHTS}
              onChange={(termFontWeightBold) => set("termFontWeightBold", termFontWeightBold)}
            />
          </div>
        </Row>
        <Row label="Line height" hint="Row height as a multiple of the font's line height.">
          <Stepper
            name="line height"
            value={a.termLineHeight}
            limit={TERM_LIMITS.lineHeight}
            format={(value) => `${value.toFixed(2)}×`}
            onChange={(termLineHeight) => set("termLineHeight", termLineHeight)}
          />
        </Row>
        <Row label="Letter spacing" hint="Pixels added to every cell's width.">
          <Stepper
            name="letter spacing"
            value={a.termLetterSpacing}
            limit={TERM_LIMITS.letterSpacing}
            format={px}
            onChange={(termLetterSpacing) => set("termLetterSpacing", termLetterSpacing)}
          />
        </Row>
        <Row label="Padding" hint="Space between the text and the pane edge.">
          <Stepper
            name="terminal padding"
            value={a.termPadding}
            limit={TERM_LIMITS.padding}
            format={px}
            onChange={(termPadding) => set("termPadding", termPadding)}
          />
        </Row>
        <Row
          label="Minimum contrast"
          hint="Lightens or darkens text that sits too close to its background colour."
        >
          <NumberSelect
            ariaLabel="Minimum contrast ratio"
            value={a.termMinContrast}
            options={CONTRAST_OPTIONS}
            onChange={(termMinContrast) => set("termMinContrast", termMinContrast)}
          />
        </Row>
        <Row label="Bold as bright" hint="Draw bold text in the bright ANSI colours.">
          <RuneSwitch
            checked={a.termBoldAsBright}
            ariaLabel="Draw bold text in bright colours"
            onToggle={() => set("termBoldAsBright", !a.termBoldAsBright)}
          />
        </Row>
        <Row label="Cursor" hint="Shape and blink in the focused terminal.">
          <div className="pro-row-control">
            <ProSelect
              ariaLabel="Terminal cursor shape"
              value={a.cursorStyle}
              options={CURSOR_SHAPES}
              onChange={(cursorStyle) => set("cursorStyle", cursorStyle)}
            />
            <span className="pro-row-hint">Blink</span>
            <RuneSwitch
              checked={a.cursorBlink}
              ariaLabel="Blink terminal cursor"
              onToggle={() => set("cursorBlink", !a.cursorBlink)}
            />
          </div>
        </Row>
        <Row label="Bar cursor width" hint="Thickness of the bar cursor.">
          <Stepper
            name="bar cursor width"
            value={a.cursorWidth}
            limit={TERM_LIMITS.cursorWidth}
            format={px}
            onChange={(cursorWidth) => set("cursorWidth", cursorWidth)}
          />
        </Row>
        <Row
          label="Unfocused cursor"
          hint="How the cursor draws while its terminal is not focused."
        >
          <ProSelect
            ariaLabel="Unfocused terminal cursor"
            value={a.cursorInactiveStyle}
            options={INACTIVE_CURSORS}
            onChange={(cursorInactiveStyle) => set("cursorInactiveStyle", cursorInactiveStyle)}
          />
        </Row>
        <Row label="Scrollback" hint="Lines of history each terminal keeps.">
          <NumberSelect
            ariaLabel="Scrollback lines"
            value={a.termScrollback}
            options={SCROLLBACK_OPTIONS}
            onChange={(termScrollback) => set("termScrollback", termScrollback)}
          />
        </Row>
        <Row label="Scroll speed" hint="Distance each wheel or trackpad step scrolls.">
          <div className="pro-row-control">
            <Stepper
              name="scroll speed"
              value={a.scrollSpeed}
              limit={TERM_LIMITS.scrollSpeed}
              format={(value) => `${value}%`}
              onChange={(scrollSpeed) => set("scrollSpeed", scrollSpeed)}
            />
            <span className="pro-row-hint">Smooth</span>
            <RuneSwitch
              checked={a.smoothScroll}
              ariaLabel="Smooth scrolling"
              onToggle={() => set("smoothScroll", !a.smoothScroll)}
            />
          </div>
        </Row>
        <Row label="Scrollbar" hint="When the scrollbar shows beside the text.">
          <Seg
            value={a.scrollbar}
            options={SCROLLBARS}
            onChange={(scrollbar) => set("scrollbar", scrollbar)}
          />
        </Row>
        <Row label="Copy on select" hint="Copy every finished mouse selection to the clipboard.">
          <RuneSwitch
            checked={a.copyOnSelect}
            ariaLabel="Copy on select"
            onToggle={() => set("copyOnSelect", !a.copyOnSelect)}
          />
        </Row>
        <Row
          label="Option as Meta"
          hint="Which Option keys send Meta (Esc-prefixed keys) instead of typing symbols."
        >
          <Seg
            value={a.optionAsMeta}
            options={OPTION_AS_META}
            onChange={(optionAsMeta) => set("optionAsMeta", optionAsMeta)}
          />
        </Row>
        <Row label="Visual bell" hint="Flash the pane when a program rings the bell.">
          <RuneSwitch
            checked={a.visualBell}
            ariaLabel="Visual bell"
            onToggle={() => set("visualBell", !a.visualBell)}
          />
        </Row>
        <Row
          label="Confirm risky pastes"
          hint="Ask before pasting control characters, large text, or several lines outside bracketed paste."
        >
          <RuneSwitch
            checked={a.pasteConfirm}
            ariaLabel="Confirm risky pastes"
            onToggle={() => set("pasteConfirm", !a.pasteConfirm)}
          />
        </Row>
      </div>
    </section>
  );
}

const CHAT_STYLES: Array<Choice<TspChatStyle>> = [
  { value: "reader", label: "Reader" },
  { value: "spine", label: "Spine" },
  { value: "console", label: "Console" },
];

const CHAT_WIDTHS: Array<Choice<TspChatWidth>> = [
  { value: "standard", label: "Standard" },
  { value: "wide", label: "Wide" },
  { value: "full", label: "Full" },
];

const HEADINGS: Array<Choice<TspHeadings>> = [
  { value: "auto", label: "Auto" },
  { value: "annotated", label: "Annotated" },
  { value: "sized", label: "Sized" },
];

const MARKDOWN_COLORS: Array<Choice<TspMarkdownColors>> = [
  { value: "auto", label: "Auto" },
  { value: "plain", label: "Plain" },
  { value: "theme", label: "Theme" },
];

const DIFF_LAYOUTS: Array<Choice<TspDiffLayout>> = [
  { value: "inline", label: "Inline" },
  { value: "split", label: "Split" },
];

const COMPOSER_TEXT: Array<Choice<TspComposerText>> = [
  { value: "plain", label: "Plain" },
  { value: "markdown", label: "Markdown" },
];

const PREFS_PLACEMENTS: Array<Choice<TspPrefsPlacement>> = [
  { value: "overlay", label: "Overlay" },
  { value: "beside", label: "Beside" },
];

const PROGRAM_THEMES: Array<Choice<string>> = [
  { value: "auto", label: "Auto (omp Dark / Light)" },
  ...OMP_THEME_NAMES.map((name) => ({ value: name, label: paletteLabel(name) })),
];

/** The bounds `parseTspSettings` clamps these fields to. */
const THOUGHT_LINES: Limit = { min: 1, max: 5, step: 1 };
const TAB_WIDTH: Limit = { min: 1, max: 16, step: 1 };
const PREFS_WIDTH: Limit = { min: 280, max: 1200, step: 20 };

/** Settings › Programs: how program surfaces (Tern's TSP, e.g. omp) draw in terminals. */
export function ProgramSettings({
  appearance,
  onChange,
  locale,
}: {
  appearance: AppearanceConfig;
  onChange: (next: AppearanceConfig) => void;
  locale: UiLocale;
}) {
  const p = appearance.programs;
  const set = <K extends keyof TspViewSettings>(key: K, value: TspViewSettings[K]) =>
    onChange({ ...appearance, programs: { ...p, [key]: value } });
  return (
    <section data-settings-section="programs">
      <div className="pro-section-head">
        <h2 className="pro-section-title">{tr(locale, "settings.programs")}</h2>
        <p className="pro-section-desc">{tr(locale, "settings.programs.desc")}</p>
      </div>
      <div className="pro-card">
        <Row
          label="Native program surfaces"
          hint="Off: programs such as omp draw plain text rows in the terminal grid instead."
        >
          <RuneSwitch
            checked={p.enabled}
            ariaLabel="Native program surfaces"
            onToggle={() => set("enabled", !p.enabled)}
          />
        </Row>
        <Row label="Chat style" hint="Layout of an agent's chat transcript.">
          <Seg
            value={p.chatStyle}
            options={CHAT_STYLES}
            onChange={(chatStyle) => set("chatStyle", chatStyle)}
          />
        </Row>
        <Row label="Chat width" hint="Width of the chat column.">
          <Seg
            value={p.chatWidth}
            options={CHAT_WIDTHS}
            onChange={(chatWidth) => set("chatWidth", chatWidth)}
          />
        </Row>
        <Row label="Fold work" hint="Group a turn's tool calls and thoughts under one row.">
          <RuneSwitch
            checked={p.foldWork}
            ariaLabel="Fold work"
            onToggle={() => set("foldWork", !p.foldWork)}
          />
        </Row>
        <Row label="Fold thinking" hint="Show each thought as a folded “Thought for 5s” row.">
          <RuneSwitch
            checked={p.foldThinking}
            ariaLabel="Fold thinking"
            onToggle={() => set("foldThinking", !p.foldThinking)}
          />
        </Row>
        <Row label="Thought lines" hint="Lines a folded thought previews.">
          <Stepper
            name="thought lines"
            value={p.thoughtLines}
            limit={THOUGHT_LINES}
            format={String}
            onChange={(thoughtLines) => set("thoughtLines", thoughtLines)}
          />
        </Row>
        <Row label="Markdown headings" hint="Auto follows the chat style.">
          <Seg
            value={p.headings}
            options={HEADINGS}
            onChange={(headings) => set("headings", headings)}
          />
        </Row>
        <Row label="Markdown colors" hint="Plain text, or the program theme's Markdown colours.">
          <Seg
            value={p.markdownColors}
            options={MARKDOWN_COLORS}
            onChange={(markdownColors) => set("markdownColors", markdownColors)}
          />
        </Row>
        <Row label="Edits" hint="Show edit diffs inline or side by side.">
          <Seg value={p.diffs} options={DIFF_LAYOUTS} onChange={(diffs) => set("diffs", diffs)} />
        </Row>
        <Row label="Tab width" hint="Tab stops in code and diff views.">
          <Stepper
            name="tab width"
            value={p.tabWidth}
            limit={TAB_WIDTH}
            format={String}
            onChange={(tabWidth) => set("tabWidth", tabWidth)}
          />
        </Row>
        <Row label="Wrap code" hint="Wrap long lines in code and diff views.">
          <RuneSwitch
            checked={p.wrapCode}
            ariaLabel="Wrap code"
            onToggle={() => set("wrapCode", !p.wrapCode)}
          />
        </Row>
        <Row label="Composer" hint="Draw the composer's text plain or as Markdown.">
          <Seg
            value={p.composerText}
            options={COMPOSER_TEXT}
            onChange={(composerText) => set("composerText", composerText)}
          />
        </Row>
        <Row
          label="Native composer editing"
          hint="Mouse selection and caret placement in a program's composer."
        >
          <RuneSwitch
            checked={p.nativeEditing}
            ariaLabel="Native composer editing"
            onToggle={() => set("nativeEditing", !p.nativeEditing)}
          />
        </Row>
        <Row label="Keep composer open" hint="Keep the composer visible when the pane loses focus.">
          <RuneSwitch
            checked={p.keepComposerOpen}
            ariaLabel="Keep composer open"
            onToggle={() => set("keepComposerOpen", !p.keepComposerOpen)}
          />
        </Row>
        <Row
          label="omp settings"
          hint="Open a program's settings over the chat, or docked beside it at this width."
        >
          <div className="pro-row-control">
            <Seg
              value={p.prefsPlacement}
              options={PREFS_PLACEMENTS}
              onChange={(prefsPlacement) => set("prefsPlacement", prefsPlacement)}
            />
            <Stepper
              name="docked settings width"
              value={p.prefsWidth}
              limit={PREFS_WIDTH}
              format={px}
              onChange={(prefsWidth) => set("prefsWidth", prefsWidth)}
            />
          </div>
        </Row>
        <Row label="Program theme" hint="omp palette program surfaces take their colours from.">
          <ProSelect
            ariaLabel="Program theme"
            value={p.programTheme}
            options={PROGRAM_THEMES}
            onChange={(programTheme) => set("programTheme", programTheme)}
          />
        </Row>
        <div className="pro-row-footer">
          <span className="pro-footer-status mono">
            {p.enabled ? `${p.chatStyle}, ${p.diffs} edits` : "surfaces off"}
          </span>
          <button
            type="button"
            className="wb-btn wb-btn-ghost"
            onClick={() => onChange({ ...appearance, programs: DEFAULT_TSP_SETTINGS })}
          >
            <RefreshIcon size={13} />
            Reset programs
          </button>
        </div>
      </div>
    </section>
  );
}
