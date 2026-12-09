import { type CSSProperties, type ReactNode, useEffect, useRef } from "react";
import { type AppearanceConfig, resolveAccentHex, type UiLocale } from "../../lib/appearance";
import { barPalette, renderBar, renderChar } from "../../lib/terminal/prompt/bar";
import { buildSegments, type PromptState } from "../../lib/terminal/prompt/segments";
import {
  isKnownSegment,
  PROMPT_PRESETS,
  PROMPT_SEGMENTS,
  PROMPT_STYLES,
  type PromptSettings as PromptConfig,
  type PromptStyle,
  parsePromptChar,
  resolvePromptLook,
} from "../../lib/terminal/prompt/settings";
import { ProSelect } from "../ProSelect";
import { RuneSwitch } from "../RunePrimitives";

interface Props {
  appearance: AppearanceConfig;
  onChange: (next: AppearanceConfig) => void;
  locale: UiLocale;
}

type Side = "left" | "right";

const TEXT = {
  en: {
    style: "Prompt style",
    styleHint: "The look the bar starts from. Picking one clears your parts below.",
    preview: "Preview of the prompt bar",
    segments: "Prompt segments",
    segmentsHint: "What the bar shows, left and right, in order. Applies at once to every pane.",
    left: "Left",
    right: "Right",
    add: "Add to",
    nothing: "Nothing on this side",
    unknown: "Not a segment Penta draws; kept as it is.",
    up: "Move up",
    down: "Move down",
    other: "Move to the other side",
    remove: "Remove",
    reset: "Reset to {label}'s segments",
    blank: "Blank line",
    blankHint:
      "A blank line above each prompt, between one command's output and the next prompt. Applies to new terminals.",
    collapse: "Collapse past prompts",
    collapseHint:
      "Earlier prompts shrink to their prompt character, like powerlevel10k's transient prompt. Off keeps a dim copy of each bar. zsh only; applies to new terminals.",
    char: "Prompt character",
    charHint: "Your own prompt character, one or two characters; empty uses the style's.",
  },
  vi: {
    style: "Kiểu prompt",
    styleHint: "Giao diện gốc của thanh. Chọn kiểu khác sẽ xoá các tuỳ chỉnh bên dưới.",
    preview: "Xem trước thanh prompt",
    segments: "Các phần của prompt",
    segmentsHint:
      "Những gì thanh hiển thị, bên trái và bên phải, theo thứ tự. Áp dụng ngay cho mọi khung.",
    left: "Trái",
    right: "Phải",
    add: "Thêm vào",
    nothing: "Bên này trống",
    unknown: "Penta không vẽ phần này; được giữ nguyên.",
    up: "Lên",
    down: "Xuống",
    other: "Chuyển sang bên kia",
    remove: "Xoá",
    reset: "Đặt lại các phần của {label}",
    blank: "Dòng trống",
    blankHint:
      "Một dòng trống phía trên mỗi prompt, giữa đầu ra của lệnh trước và prompt tiếp theo. Áp dụng cho terminal mới.",
    collapse: "Thu gọn prompt cũ",
    collapseHint:
      "Prompt cũ thu lại còn ký tự prompt, như transient prompt của powerlevel10k. Tắt thì giữ bản mờ của mỗi thanh. Chỉ zsh; áp dụng cho terminal mới.",
    char: "Ký tự prompt",
    charHint: "Ký tự prompt riêng, một hoặc hai ký tự; để trống dùng của kiểu.",
  },
} as const;

const SEGMENT_TITLES: Readonly<Record<(typeof PROMPT_SEGMENTS)[number], string>> = {
  dir: "Directory",
  vcs: "Git",
  node_version: "Node version",
  virtualenv: "Python virtualenv",
  background_jobs: "Background jobs",
  status: "Exit status",
  command_execution_time: "Command duration",
  context: "User and host",
  time: "Time",
};

/** What the preview shows: a repository with changes after a slow, failed command. */
const SAMPLE: PromptState = {
  cwd: "/Users/you/src/penta/apps",
  home: "/Users/you",
  status: 1,
  durationMs: 12_400,
  jobs: 1,
  venv: "venv",
  user: "you",
  host: "mac",
  git: { branch: "main", dirty: true },
  node: "v22.11.0",
};

const listStyle: CSSProperties = {
  display: "flex",
  flexDirection: "column",
  gap: 2,
  minWidth: 0,
  flex: 1,
};

function Row({ label, hint, children }: { label: string; hint: string; children: ReactNode }) {
  return (
    <div className="pro-row">
      <div className="pro-row-meta">
        <span className="pro-row-label">{label}</span>
        <span className="pro-row-hint">{hint}</span>
      </div>
      <div className="pro-row-control">{children}</div>
    </div>
  );
}

function Preview({ appearance, label }: { appearance: AppearanceConfig; label: string }) {
  const barRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLSpanElement>(null);
  const look = resolvePromptLook(appearance.prompt);
  const theme =
    typeof document !== "undefined" && document.documentElement.dataset.theme === "light"
      ? "light"
      : "dark";
  const palette = barPalette({}, resolveAccentHex(appearance.accent, theme));
  const now = new Date();
  useEffect(() => {
    if (barRef.current) {
      renderBar(
        barRef.current,
        buildSegments(look.left, SAMPLE, look.style, now),
        buildSegments(look.right, SAMPLE, look.style, now),
        look.look,
        palette,
      );
    }
    if (inputRef.current) {
      renderChar(inputRef.current, look.char, true, palette);
    }
  });
  return (
    <section
      aria-label={label}
      className="mono"
      style={{
        background: palette.bg,
        color: palette.fg,
        borderRadius: 6,
        padding: "6px 10px",
        fontSize: 12,
        lineHeight: "20px",
      }}
    >
      <div ref={barRef} style={{ height: 20 }} />
      <div style={{ whiteSpace: "pre" }}>
        <span ref={inputRef} />
        {" git status"}
      </div>
    </section>
  );
}

/** Settings for the native prompt (Tern's prompt style and parts); the integrator mounts it. */
export function PromptSettings({ appearance, onChange, locale }: Props) {
  const t = TEXT[locale];
  const prompt = appearance.prompt;
  const look = resolvePromptLook(prompt);
  const presetLabel = PROMPT_PRESETS[prompt.style].label;
  const set = (patch: Partial<PromptConfig>) =>
    onChange({ ...appearance, prompt: { ...prompt, ...patch } });

  const sides: Record<Side, readonly string[]> = { left: look.left, right: look.right };
  const setSides = (next: Record<Side, readonly string[]>) =>
    set({ left: [...next.left], right: [...next.right] });

  const move = (side: Side, id: string, index: number, by: -1 | 1) => {
    const list = sides[side].filter((_, i) => i !== index);
    list.splice(index + by, 0, id);
    setSides({ ...sides, [side]: list });
  };
  const toOther = (side: Side, id: string, index: number) => {
    const rest = sides[side].filter((_, i) => i !== index);
    const other = side === "left" ? sides.right : sides.left;
    setSides(
      side === "left"
        ? { left: rest, right: [...other, id] }
        : { left: [...other, id], right: rest },
    );
  };
  const remove = (side: Side, index: number) =>
    setSides({ ...sides, [side]: sides[side].filter((_, i) => i !== index) });
  const unused = PROMPT_SEGMENTS.filter(
    (id) => !look.left.includes(id) && !look.right.includes(id),
  );

  const column = (side: Side) => (
    <div style={listStyle}>
      <span className="pro-row-hint">
        {side === "left" ? t.left : t.right} ({sides[side].length})
      </span>
      {sides[side].length === 0 && <span className="pro-row-hint">{t.nothing}</span>}
      {sides[side].map((id, index) => {
        const title = isKnownSegment(id) ? SEGMENT_TITLES[id] : id;
        return (
          <div
            key={id}
            style={{ display: "flex", alignItems: "center", gap: 2 }}
            title={isKnownSegment(id) ? undefined : t.unknown}
          >
            <span
              style={{
                flex: 1,
                minWidth: 0,
                overflow: "hidden",
                textOverflow: "ellipsis",
                opacity: isKnownSegment(id) ? 1 : 0.55,
              }}
            >
              {title}
            </span>
            <button
              type="button"
              className="wb-btn wb-btn-ghost"
              aria-label={`${t.up}: ${title}`}
              disabled={index === 0}
              onClick={() => move(side, id, index, -1)}
            >
              ↑
            </button>
            <button
              type="button"
              className="wb-btn wb-btn-ghost"
              aria-label={`${t.down}: ${title}`}
              disabled={index === sides[side].length - 1}
              onClick={() => move(side, id, index, 1)}
            >
              ↓
            </button>
            <button
              type="button"
              className="wb-btn wb-btn-ghost"
              aria-label={`${t.other}: ${title}`}
              onClick={() => toOther(side, id, index)}
            >
              {side === "left" ? "→" : "←"}
            </button>
            <button
              type="button"
              className="wb-btn wb-btn-ghost"
              aria-label={`${t.remove}: ${title}`}
              onClick={() => remove(side, index)}
            >
              ×
            </button>
          </div>
        );
      })}
      {unused.length > 0 && (
        <ProSelect
          ariaLabel={`${t.add} ${side === "left" ? t.left : t.right}`}
          value=""
          options={[
            { value: "", label: `${t.add}…` },
            ...unused.map((id) => ({ value: id, label: SEGMENT_TITLES[id] })),
          ]}
          onChange={(id) => {
            if (id) setSides({ ...sides, [side]: [...sides[side], id] });
          }}
        />
      )}
    </div>
  );

  return (
    <>
      <Row label={t.style} hint={t.styleHint}>
        <ProSelect<PromptStyle>
          ariaLabel={t.style}
          value={prompt.style}
          options={PROMPT_STYLES.map((style) => ({
            value: style,
            label: PROMPT_PRESETS[style].label,
          }))}
          onChange={(style) =>
            onChange({
              ...appearance,
              prompt: {
                style,
                left: null,
                right: null,
                blankLine: null,
                collapse: prompt.collapse,
                char: null,
              },
            })
          }
        />
      </Row>
      <Preview appearance={appearance} label={t.preview} />
      <div className="pro-row" style={{ flexDirection: "column", alignItems: "stretch", gap: 6 }}>
        <div className="pro-row-meta">
          <span className="pro-row-label">{t.segments}</span>
          <span className="pro-row-hint">{t.segmentsHint}</span>
        </div>
        <div style={{ display: "flex", gap: 16 }}>
          {column("left")}
          {column("right")}
        </div>
        {(prompt.left !== null || prompt.right !== null) && (
          <button
            type="button"
            className="wb-btn wb-btn-ghost"
            style={{ alignSelf: "flex-start" }}
            onClick={() => set({ left: null, right: null })}
          >
            {t.reset.replace("{label}", presetLabel)}
          </button>
        )}
      </div>
      <Row label={t.blank} hint={t.blankHint}>
        <RuneSwitch
          checked={look.blankLine}
          ariaLabel={t.blank}
          onToggle={() => set({ blankLine: !look.blankLine })}
        />
      </Row>
      <Row label={t.collapse} hint={t.collapseHint}>
        <RuneSwitch
          checked={look.collapse}
          ariaLabel={t.collapse}
          onToggle={() => set({ collapse: !look.collapse })}
        />
      </Row>
      <Row label={t.char} hint={t.charHint}>
        <input
          className="wb-input mono"
          style={{ width: 64 }}
          aria-label={t.char}
          placeholder={PROMPT_PRESETS[prompt.style].char}
          defaultValue={prompt.char ?? ""}
          key={prompt.char ?? ""}
          onBlur={(e) => {
            const char = parsePromptChar(e.target.value);
            if (char !== prompt.char) set({ char });
          }}
          onKeyDown={(e) => {
            if (e.key === "Enter") e.currentTarget.blur();
          }}
        />
      </Row>
    </>
  );
}
