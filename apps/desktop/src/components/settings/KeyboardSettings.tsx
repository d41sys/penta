import { type KeyboardEvent as ReactKeyboardEvent, useMemo, useState } from "react";
import type { AppearanceConfig, UiLocale } from "../../lib/appearance";
import {
  bindChord,
  type CommandId,
  eventChord,
  formatChord,
  isCommandChanged,
  KEY_COMMANDS,
  KEY_GROUP_LABELS,
  type KeyGroup,
  keymapConflicts,
  normalizeChord,
  resetCommand,
  resolveKeymap,
  toAccelerator,
  unbindChord,
} from "../../lib/keymap";
import "./KeyboardSettings.css";

interface Props {
  appearance: AppearanceConfig;
  onChange: (next: AppearanceConfig) => void;
  locale: UiLocale;
}

const TEXT = {
  en: {
    title: "Keyboard shortcuts",
    desc: "Every command and its shortcuts. + records a shortcut, × on a keycap removes it. Search finds a command by name or by its keys.",
    globalTitle: "Global hotkey",
    globalLabel: "Show and hide Penta",
    globalHint: "From any app: brings Penta to the front, or hides it when it is in front.",
    notSet: "Not set",
    record: "Record",
    press: "Press keys…",
    clear: "Clear",
    globalNeedsKey: "The hotkey needs ⌘, Ctrl or Alt with a key, not a modifier alone",
    globalUnsupported: "That key cannot be a global hotkey; try a letter, digit or F-key",
    search: "Search commands or keys",
    restoreAll: "Restore all defaults",
    restored: "Restored the default shortcuts",
    reset: "Reset",
    add: "Add shortcut",
    remove: "Remove",
    none: "No shortcut",
    changed: "Changed",
    takenFrom: "Taken from",
    conflict: "used by more than one command; the first one listed runs:",
    noMatch: "No command matches",
  },
  vi: {
    title: "Phím tắt",
    desc: "Mọi lệnh và phím tắt của chúng. + ghi một phím tắt, × trên phím để xoá. Tìm theo tên lệnh hoặc theo phím.",
    globalTitle: "Phím tắt toàn cục",
    globalLabel: "Hiện và ẩn Penta",
    globalHint: "Từ bất kỳ ứng dụng nào: đưa Penta lên trước, hoặc ẩn khi nó đang ở trước.",
    notSet: "Chưa đặt",
    record: "Ghi",
    press: "Nhấn phím…",
    clear: "Xoá",
    globalNeedsKey: "Phím tắt cần ⌘, Ctrl hoặc Alt cùng một phím, không chỉ phím bổ trợ",
    globalUnsupported: "Phím này không dùng được làm phím tắt toàn cục; thử chữ, số hoặc phím F",
    search: "Tìm lệnh hoặc phím",
    restoreAll: "Khôi phục mặc định",
    restored: "Đã khôi phục phím tắt mặc định",
    reset: "Đặt lại",
    add: "Thêm phím tắt",
    remove: "Xoá",
    none: "Không có phím tắt",
    changed: "Đã đổi",
    takenFrom: "Đã lấy từ",
    conflict: "được nhiều lệnh dùng; lệnh đầu tiên sẽ chạy:",
    noMatch: "Không có lệnh phù hợp",
  },
} as const;

const GROUP_ORDER: readonly KeyGroup[] = [
  "window",
  "tabs",
  "splits",
  "terminal",
  "views",
  "workspace",
];

const LABELS: ReadonlyMap<CommandId, string> = new Map(KEY_COMMANDS.map((c) => [c.id, c.label]));

type Recording = CommandId | "global" | null;

/** Keydown → chord while recording; Escape alone cancels, lone modifiers keep listening. */
function recordedChord(event: ReactKeyboardEvent): string | "cancel" | null {
  event.preventDefault();
  event.stopPropagation();
  const native = event.nativeEvent;
  if (native.key === "Escape" && !native.metaKey && !native.ctrlKey && !native.altKey) {
    return "cancel";
  }
  return eventChord(native);
}

function Keycaps({ chord }: { chord: string }) {
  return (
    <span className="rune-keybind">
      <kbd className="rune-keycap">{formatChord(chord)}</kbd>
    </span>
  );
}

/** Settings editor for the keymap and the global hotkey. */
export function KeyboardSettings({ appearance, onChange, locale }: Props) {
  const t = TEXT[locale];
  const bindings = appearance.keybindings;
  const [query, setQuery] = useState("");
  const [recording, setRecording] = useState<Recording>(null);
  const [notice, setNotice] = useState<{ text: string; tone: "info" | "error" } | null>(null);
  const keymap = useMemo(() => resolveKeymap(bindings), [bindings]);
  const conflicts = useMemo(() => keymapConflicts(bindings), [bindings]);
  const anyChanged = KEY_COMMANDS.some((c) => isCommandChanged(bindings, c.id));

  const setBindings = (next: AppearanceConfig["keybindings"]) =>
    onChange({ ...appearance, keybindings: next });

  const onRecordCommand = (id: CommandId, event: ReactKeyboardEvent) => {
    const chord = recordedChord(event);
    if (chord === "cancel") {
      setRecording(null);
      return;
    }
    if (!chord) {
      return;
    }
    setRecording(null);
    const { bindings: next, takenFrom } = bindChord(bindings, id, chord);
    setBindings(next);
    setNotice(
      takenFrom
        ? { text: `${formatChord(chord)} · ${t.takenFrom} ${LABELS.get(takenFrom)}`, tone: "info" }
        : null,
    );
  };

  const onRecordGlobal = (event: ReactKeyboardEvent) => {
    const chord = recordedChord(event);
    if (chord === "cancel") {
      setRecording(null);
      return;
    }
    if (!chord) {
      return;
    }
    setRecording(null);
    if (!toAccelerator(chord)) {
      const plain = !/^(mod|ctrl|meta|alt)\+/.test(chord);
      setNotice({ text: plain ? t.globalNeedsKey : t.globalUnsupported, tone: "error" });
      return;
    }
    setNotice(null);
    onChange({ ...appearance, globalHotkey: chord });
  };

  const needle = query.trim().toLowerCase();
  const needleChord = needle ? normalizeChord(needle) : null;
  const matches = (id: CommandId, label: string, group: KeyGroup) => {
    if (!needle) {
      return true;
    }
    const chords = keymap.chordsOf(id);
    return (
      label.toLowerCase().includes(needle) ||
      KEY_GROUP_LABELS[group].toLowerCase().includes(needle) ||
      id.includes(needle) ||
      chords.some(
        (chord) =>
          chord === needleChord ||
          chord.includes(needle) ||
          formatChord(chord).toLowerCase().includes(needle),
      )
    );
  };

  const groups = GROUP_ORDER.map((group) => ({
    group,
    commands: KEY_COMMANDS.filter((c) => c.group === group && matches(c.id, c.label, group)),
  })).filter((g) => g.commands.length > 0);

  const globalChord = normalizeChord(appearance.globalHotkey);

  return (
    <section data-settings-section="keyboard" className="kb-settings" aria-label={t.title}>
      <div className="pro-section-head">
        <h2 className="pro-section-title">{t.globalTitle}</h2>
      </div>
      <div className="pro-card">
        <div className="pro-row">
          <div className="pro-row-meta">
            <span className="pro-row-label">{t.globalLabel}</span>
            <span className="pro-row-hint">{t.globalHint}</span>
          </div>
          <div className="pro-row-control kb-chords">
            {globalChord ? (
              <Keycaps chord={globalChord} />
            ) : (
              <span className="kb-none">{t.notSet}</span>
            )}
            <button
              type="button"
              className={`wb-btn ${recording === "global" ? "kb-recording" : "wb-btn-ghost"}`}
              onClick={(event) => {
                // WebKit does not focus a clicked button; the recorder listens for keys on it.
                event.currentTarget.focus();
                setRecording(recording === "global" ? null : "global");
              }}
              onKeyDown={recording === "global" ? onRecordGlobal : undefined}
              onBlur={() => recording === "global" && setRecording(null)}
            >
              {recording === "global" ? t.press : t.record}
            </button>
            {appearance.globalHotkey && (
              <button
                type="button"
                className="wb-btn wb-btn-ghost"
                onClick={() => onChange({ ...appearance, globalHotkey: "" })}
              >
                {t.clear}
              </button>
            )}
          </div>
        </div>
      </div>

      <div className="pro-section-head">
        <h2 className="pro-section-title">{t.title}</h2>
        <p className="pro-section-desc">{t.desc}</p>
      </div>
      <div className="kb-toolbar">
        <input
          type="search"
          className="wb-input pro-text-input"
          placeholder={t.search}
          aria-label={t.search}
          value={query}
          onChange={(event) => setQuery(event.target.value)}
        />
        <button
          type="button"
          className="wb-btn wb-btn-ghost"
          disabled={!anyChanged}
          onClick={() => {
            setBindings({});
            setNotice({ text: t.restored, tone: "info" });
          }}
        >
          {t.restoreAll}
        </button>
      </div>
      {notice && (
        <p className={`kb-notice ${notice.tone}`} role="status">
          {notice.text}
        </p>
      )}
      {conflicts.map((conflict) => (
        <p key={conflict.chord} className="kb-notice error" role="alert">
          {formatChord(conflict.chord)} {t.conflict}{" "}
          {conflict.commands.map((id) => LABELS.get(id)).join(", ")}
        </p>
      ))}
      {groups.length === 0 && <p className="kb-none">{t.noMatch}</p>}
      {groups.map(({ group, commands }) => (
        <div key={group} className="pro-card kb-group">
          <h3 className="kb-group-title">{KEY_GROUP_LABELS[group]}</h3>
          {commands.map((command) => {
            const chords = keymap.chordsOf(command.id);
            const changed = isCommandChanged(bindings, command.id);
            const isRecording = recording === command.id;
            return (
              <div key={command.id} className="pro-row kb-row">
                <div className="pro-row-meta">
                  <span className="pro-row-label">
                    {changed && <span className="kb-dot" role="img" aria-label={t.changed} />}
                    {command.label}
                  </span>
                </div>
                <div className="pro-row-control kb-chords">
                  {chords.length === 0 && !isRecording && <span className="kb-none">{t.none}</span>}
                  {chords.map((chord) => (
                    <span key={chord} className="kb-chord">
                      <Keycaps chord={chord} />
                      <button
                        type="button"
                        className="kb-remove"
                        aria-label={`${t.remove} ${formatChord(chord)}`}
                        title={t.remove}
                        onClick={() => setBindings(unbindChord(bindings, command.id, chord))}
                      >
                        ×
                      </button>
                    </span>
                  ))}
                  <button
                    type="button"
                    className={`wb-btn ${isRecording ? "kb-recording" : "wb-btn-ghost"}`}
                    aria-label={`${t.add}: ${command.label}`}
                    title={t.add}
                    onClick={(event) => {
                      event.currentTarget.focus();
                      setRecording(isRecording ? null : command.id);
                    }}
                    onKeyDown={
                      isRecording ? (event) => onRecordCommand(command.id, event) : undefined
                    }
                    onBlur={() => isRecording && setRecording(null)}
                  >
                    {isRecording ? t.press : "+"}
                  </button>
                  {changed && (
                    <button
                      type="button"
                      className="wb-btn wb-btn-ghost"
                      onClick={() => setBindings(resetCommand(bindings, command.id))}
                    >
                      {t.reset}
                    </button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      ))}
    </section>
  );
}
