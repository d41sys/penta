import { type ReactNode, useEffect, useId, useRef, useState } from "react";
import {
  type AppearanceConfig,
  type ConfirmClose,
  type CursorInactiveStyle,
  type CursorPulse,
  type CursorShape,
  type CursorTrail,
  clampSetting,
  type LinkClick,
  normalizeFontFamily,
  normalizeShell,
  type OptionAsMeta,
  PENTA_PALETTE,
  type Permission,
  type PointerShape,
  type ScrollbarMode,
  TERM_LIMITS,
  type UiLocale,
} from "../lib/appearance";
import { tr } from "../lib/i18n";
import { listInstalledTerminalFonts } from "../lib/terminalFonts";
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

/** A number typed in, clamped to `limit` when it is committed (blur or Enter). */
function NumberField({
  name,
  value,
  limit,
  unit,
  disabled = false,
  onChange,
}: {
  name: string;
  value: number;
  limit: Limit;
  unit: string;
  disabled?: boolean;
  onChange: (next: number) => void;
}) {
  const [draft, setDraft] = useState<string | null>(null);
  const commit = () => {
    if (draft === null) return;
    setDraft(null);
    if (draft.trim() === "") return;
    const next = clampSetting(Number(draft), limit, value);
    if (next !== value) onChange(next);
  };
  return (
    <div className="pro-row-control">
      <input
        className="wb-input pro-num-input mono"
        type="number"
        inputMode="numeric"
        aria-label={name}
        min={limit.min}
        max={limit.max}
        step={limit.step}
        disabled={disabled}
        value={draft ?? String(value)}
        onChange={(e) => setDraft(e.target.value)}
        onBlur={commit}
        onKeyDown={(e) => {
          if (e.key === "Enter") commit();
          if (e.key === "Escape") setDraft(null);
        }}
      />
      <span className="pro-row-hint">{unit}</span>
    </div>
  );
}

/** Free text committed on blur or Enter, after `normalize`. */
function TextField({
  name,
  value,
  placeholder,
  normalize,
  suggestMonoFonts = false,
  onChange,
}: {
  name: string;
  value: string;
  placeholder: string;
  normalize: (raw: string) => string;
  /** Offer the installed monospaced families as suggestions. */
  suggestMonoFonts?: boolean;
  onChange: (next: string) => void;
}) {
  const listId = useId();
  const [draft, setDraft] = useState<string | null>(null);
  const commit = () => {
    if (draft === null) return;
    setDraft(null);
    const next = normalize(draft);
    if (next !== value) onChange(next);
  };
  return (
    <>
      <input
        className="wb-input pro-text-input"
        aria-label={name}
        placeholder={placeholder}
        list={suggestMonoFonts ? listId : undefined}
        spellCheck={false}
        autoCapitalize="off"
        autoCorrect="off"
        value={draft ?? value}
        onChange={(e) => setDraft(e.target.value)}
        onBlur={commit}
        onKeyDown={(e) => {
          if (e.key === "Enter") commit();
          if (e.key === "Escape") setDraft(null);
        }}
      />
      {suggestMonoFonts && <MonoFontList id={listId} />}
    </>
  );
}

let monoFonts: Promise<string[]> | null = null;

/** Installed monospaced families as a `<datalist>` (empty outside Penta.app); listed once. */
function MonoFontList({ id }: { id: string }) {
  const [fonts, setFonts] = useState<string[]>([]);
  useEffect(() => {
    let active = true;
    monoFonts ??= listInstalledTerminalFonts().catch(() => []);
    void monoFonts.then((list) => {
      if (active) setFonts(list);
    });
    return () => {
      active = false;
    };
  }, []);
  return (
    <datalist id={id}>
      {fonts.map((family) => (
        <option key={family} value={family} />
      ))}
    </datalist>
  );
}

const POINTER_SHAPES: Array<Choice<PointerShape>> = [
  { value: "ibeam", label: "I-beam" },
  { value: "arrow", label: "Arrow" },
];

const CURSOR_TRAILS: Array<Choice<CursorTrail>> = [
  { value: "off", label: "Off" },
  { value: "warp", label: "Warp" },
  { value: "comet", label: "Comet" },
  { value: "blaze", label: "Blaze" },
  { value: "sparks", label: "Sparks" },
  { value: "echo", label: "Echo" },
];

const CURSOR_PULSES: Array<Choice<CursorPulse>> = [
  { value: "off", label: "Off" },
  { value: "ripple", label: "Ripple" },
  { value: "sonic_boom", label: "Sonic boom" },
  { value: "box_ripple", label: "Box ripple" },
  { value: "box_boom", label: "Box boom" },
];

const LINK_CLICKS: Array<Choice<LinkClick>> = [
  { value: "click", label: "Click" },
  { value: "cmd-click", label: "⌘-click" },
];

const PERMISSIONS: Array<Choice<Permission>> = [
  { value: "allow", label: "Allowed" },
  { value: "ask", label: "Ask" },
  { value: "never", label: "Never" },
];

const CONFIRM_CLOSE: Array<Choice<ConfirmClose>> = [
  { value: "never", label: "Never" },
  { value: "running", label: "Running programs" },
  { value: "always", label: "Always" },
];

/** Penta's interface size when `uiFontSize` is null. */
const UI_FONT_SIZE_DEFAULT = 13;

const percent = (value: number) => `${value}%`;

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
        <Row
          label="Bold font"
          hint="Family bold text draws in; empty draws the terminal font at bold weight."
        >
          <TextField
            name="Terminal bold font"
            value={a.termFontFamilyBold}
            placeholder="Terminal font"
            normalize={normalizeFontFamily}
            suggestMonoFonts
            onChange={(termFontFamilyBold) => set("termFontFamilyBold", termFontFamilyBold)}
          />
        </Row>
        <Row
          label="Italic font"
          hint="Family italic text draws in; empty uses the terminal font's."
        >
          <TextField
            name="Terminal italic font"
            value={a.termFontFamilyItalic}
            placeholder="Terminal font"
            normalize={normalizeFontFamily}
            suggestMonoFonts
            onChange={(termFontFamilyItalic) => set("termFontFamilyItalic", termFontFamilyItalic)}
          />
        </Row>
        <Row
          label="Bold italic font"
          hint="Family bold italic text draws in; empty uses the terminal font's, not the bold or italic font's."
        >
          <TextField
            name="Terminal bold italic font"
            value={a.termFontFamilyBoldItalic}
            placeholder="Terminal font"
            normalize={normalizeFontFamily}
            suggestMonoFonts
            onChange={(termFontFamilyBoldItalic) =>
              set("termFontFamilyBoldItalic", termFontFamilyBoldItalic)
            }
          />
        </Row>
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
        <Row
          label="Thicken text"
          hint="macOS font smoothing draws terminal and code text heavier without a heavier face, by this strength."
        >
          <div className="pro-row-control">
            <NumberField
              name="Thicken strength"
              value={a.fontThickenStrength}
              limit={TERM_LIMITS.fontThickenStrength}
              unit="of 255"
              disabled={!a.fontThicken}
              onChange={(fontThickenStrength) => set("fontThickenStrength", fontThickenStrength)}
            />
            <RuneSwitch
              checked={a.fontThicken}
              ariaLabel="Thicken text"
              onToggle={() => set("fontThicken", !a.fontThicken)}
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
        <Row label="Pointer" hint="The mouse pointer over terminals.">
          <Seg
            value={a.pointerShape}
            options={POINTER_SHAPES}
            onChange={(pointerShape) => set("pointerShape", pointerShape)}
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
          hint="Ask before pasting control codes, or line breaks into a program that would run each line, offering to sanitize them."
        >
          <RuneSwitch
            checked={a.pasteConfirm}
            ariaLabel="Confirm risky pastes"
            onToggle={() => set("pasteConfirm", !a.pasteConfirm)}
          />
        </Row>
        <Row
          label="Confirm large pastes"
          hint={`Ask before pasting more than ${a.largePasteKb} KB.`}
        >
          <div className="pro-row-control">
            <NumberField
              name="Large paste size"
              value={a.largePasteKb}
              limit={TERM_LIMITS.largePasteKb}
              unit="KB"
              disabled={!a.confirmLargePaste}
              onChange={(largePasteKb) => set("largePasteKb", largePasteKb)}
            />
            <RuneSwitch
              checked={a.confirmLargePaste}
              ariaLabel="Confirm large pastes"
              onToggle={() => set("confirmLargePaste", !a.confirmLargePaste)}
            />
          </div>
        </Row>
        <Row
          label="Sanitize control codes"
          hint="Control codes paste as visible symbols, without asking."
        >
          <RuneSwitch
            checked={a.sanitizePaste}
            ariaLabel="Sanitize control codes"
            onToggle={() => set("sanitizePaste", !a.sanitizePaste)}
          />
        </Row>
        <Row
          label="Paste line breaks without Enter"
          hint="Into a program that would run each line, line breaks paste as NEL, which starts a new line without running the one before."
        >
          <RuneSwitch
            checked={a.pasteNewlinesWithoutEnter}
            ariaLabel="Paste line breaks without Enter"
            onToggle={() => set("pasteNewlinesWithoutEnter", !a.pasteNewlinesWithoutEnter)}
          />
        </Row>
        <Row
          label="Quote URLs at the prompt"
          hint="A URL pasted at the shell prompt is quoted, so ? and & stay part of it."
        >
          <RuneSwitch
            checked={a.quoteUrlsAtPrompt}
            ariaLabel="Quote URLs at the prompt"
            onToggle={() => set("quoteUrlsAtPrompt", !a.quoteUrlsAtPrompt)}
          />
        </Row>
        <Row
          label="Program links"
          hint="OSC 8 links, whose text need not show where they go. Ask shows the address before opening; Never ignores them."
        >
          <Seg
            value={a.hyperlinks}
            options={PERMISSIONS}
            onChange={(hyperlinks) => set("hyperlinks", hyperlinks)}
          />
        </Row>
        <Row
          label="Programs copy to the clipboard"
          hint="vim, tmux and programs over ssh copy with OSC 52. Ask shows what a program copies first. Programs never read the clipboard."
        >
          <Seg
            value={a.clipboardWrite}
            options={PERMISSIONS}
            onChange={(clipboardWrite) => set("clipboardWrite", clipboardWrite)}
          />
        </Row>
        <Row
          label="Program notifications"
          hint="Programs' alerts (OSC 9, 99 and 777) show as toasts."
        >
          <RuneSwitch
            checked={a.programNotifications}
            ariaLabel="Program notifications"
            onToggle={() => set("programNotifications", !a.programNotifications)}
          />
        </Row>
        <Row
          label="Fold output longer than"
          hint="A finished command's longer output folds to its first and last lines. 0 never folds and keeps every line. Applies to open terminals."
        >
          <NumberField
            name="Fold output longer than"
            value={a.foldOutputLines}
            limit={TERM_LIMITS.foldOutputLines}
            unit="lines"
            onChange={(foldOutputLines) => set("foldOutputLines", foldOutputLines)}
          />
        </Row>
        <Row
          label="Native prompt"
          hint="Penta draws the shell's prompt line itself (zsh, bash), so it never wraps or smears on resize. Applies to new terminals."
        >
          <RuneSwitch
            checked={a.nativePrompt}
            ariaLabel="Native prompt"
            onToggle={() => set("nativePrompt", !a.nativePrompt)}
          />
        </Row>
        <Row
          label="Native completion"
          hint="Show Tab completions in a native popover; the shell (zsh) still decides what completes. Applies to new terminals."
        >
          <RuneSwitch
            checked={a.nativeCompletion}
            ariaLabel="Native completion"
            onToggle={() => set("nativeCompletion", !a.nativeCompletion)}
          />
        </Row>
      </div>
    </section>
  );
}

type SectionProps = {
  appearance: AppearanceConfig;
  onChange: (next: AppearanceConfig) => void;
};

/** Settings › General: what new terminals run, how links open, selection and closing. */
export function GeneralSettings({
  appearance: a,
  onChange,
  locale,
}: SectionProps & { locale: UiLocale }) {
  const set = <K extends keyof AppearanceConfig>(key: K, value: AppearanceConfig[K]) =>
    onChange({ ...a, [key]: value });
  return (
    <section data-settings-section="general">
      <div className="pro-section-head">
        <h2 className="pro-section-title">{tr(locale, "settings.general")}</h2>
        <p className="pro-section-desc">{tr(locale, "settings.general.desc")}</p>
      </div>
      <div className="pro-card">
        <Row
          label="Shell"
          hint="What new terminals run, with its flags. Empty runs your login shell. Applies to new terminals."
        >
          <TextField
            name="Shell"
            value={a.shell}
            placeholder="Login shell"
            normalize={normalizeShell}
            onChange={(shell) => set("shell", shell)}
          />
        </Row>
        <Row
          label="Open links with"
          hint="Which click opens a link in terminal output; ⌘-click always does."
        >
          <Seg
            value={a.linkClick}
            options={LINK_CLICKS}
            onChange={(linkClick) => set("linkClick", linkClick)}
          />
        </Row>
        <Row label="Copy on select" hint="Finishing a selection puts it on the clipboard.">
          <RuneSwitch
            checked={a.copyOnSelect}
            ariaLabel="Copy on select"
            onToggle={() => set("copyOnSelect", !a.copyOnSelect)}
          />
        </Row>
        <Row
          label="Confirm before closing"
          hint="Running programs: only when closing would end a program other than an idle shell."
        >
          <Seg
            value={a.confirmClose}
            options={CONFIRM_CLOSE}
            onChange={(confirmClose) => set("confirmClose", confirmClose)}
          />
        </Row>
      </div>
    </section>
  );
}

/** Appearance rows: the interface's font size and the fonts outside the terminal grid. */
export function InterfaceFontRows({ appearance: a, onChange }: SectionProps) {
  const set = <K extends keyof AppearanceConfig>(key: K, value: AppearanceConfig[K]) =>
    onChange({ ...a, [key]: value });
  return (
    <>
      <Row
        label="UI font size"
        hint={`What the window's frame, panes, sheets and popups draw at. Default follows Penta's ${UI_FONT_SIZE_DEFAULT} px.`}
      >
        <div className="pro-row-control">
          <button
            type="button"
            className={`wb-btn wb-btn-ghost ${a.uiFontSize === null ? "active" : ""}`}
            aria-pressed={a.uiFontSize === null}
            disabled={a.uiFontSize === null}
            onClick={() => set("uiFontSize", null)}
          >
            Default
          </button>
          <Stepper
            name="interface font size"
            value={a.uiFontSize ?? UI_FONT_SIZE_DEFAULT}
            limit={TERM_LIMITS.uiFontSize}
            format={px}
            onChange={(uiFontSize) => set("uiFontSize", uiFontSize)}
          />
        </div>
      </Row>
      <Row label="UI font" hint="The interface's font family; empty uses the built-in face.">
        <TextField
          name="Interface font"
          value={a.uiFont}
          placeholder="Built-in"
          normalize={normalizeFontFamily}
          onChange={(uiFont) => set("uiFont", uiFont)}
        />
      </Row>
      <Row
        label="Code font"
        hint="Monospace text outside the terminal: code, diffs and editors. Empty uses the built-in face."
      >
        <TextField
          name="Code font"
          value={a.codeFont}
          placeholder="Built-in"
          normalize={normalizeFontFamily}
          suggestMonoFonts
          onChange={(codeFont) => set("codeFont", codeFont)}
        />
      </Row>
    </>
  );
}

/** Appearance rows: cursor effects, the bell's ripple, glass and unfocused panes. */
export function EffectRows({ appearance: a, onChange }: SectionProps) {
  const set = <K extends keyof AppearanceConfig>(key: K, value: AppearanceConfig[K]) =>
    onChange({ ...a, [key]: value });
  return (
    <>
      <Row label="Cursor trail" hint="What the terminal cursor leaves behind as it moves.">
        <ProSelect
          ariaLabel="Cursor trail"
          value={a.cursorTrail}
          options={CURSOR_TRAILS}
          onChange={(cursorTrail) => set("cursorTrail", cursorTrail)}
        />
      </Row>
      <Row label="Cursor pulse" hint="What the terminal cursor sends out when it jumps.">
        <ProSelect
          ariaLabel="Cursor pulse"
          value={a.cursorPulse}
          options={CURSOR_PULSES}
          onChange={(cursorPulse) => set("cursorPulse", cursorPulse)}
        />
      </Row>
      <Row
        label="Bell ripple"
        hint="A bell also ripples the terminal out of its cursor; off, the edge flash alone."
      >
        <RuneSwitch
          checked={a.bellRipple}
          ariaLabel="Bell ripple"
          onToggle={() => set("bellRipple", !a.bellRipple)}
        />
      </Row>
      <Row
        label="Glass opacity"
        hint="How opaque terminal panes' background is over the window's own glass gradient (not the desktop: the window is opaque); 100 % is solid."
      >
        <Stepper
          name="glass opacity"
          value={a.glassOpacity}
          limit={TERM_LIMITS.glassOpacity}
          format={percent}
          onChange={(glassOpacity) => set("glassOpacity", glassOpacity)}
        />
      </Row>
      <Row
        label="Dim unfocused panes"
        hint="Share of contrast split panes without focus give up; 0 keeps every pane at full contrast."
      >
        <Stepper
          name="unfocused pane dimming"
          value={a.unfocusedDim}
          limit={TERM_LIMITS.unfocusedDim}
          format={percent}
          onChange={(unfocusedDim) => set("unfocusedDim", unfocusedDim)}
        />
      </Row>
    </>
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
