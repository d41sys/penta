import { type DragEvent, useState } from "react";
import type { AppearanceConfig, UiLocale } from "../../lib/appearance";
import {
  addWidget,
  CLASSIC_WIDGETS,
  canAddWidget,
  moveWidget,
  removeWidgetAt,
  WIDGET_LOOKS,
  WIDGETS,
  type WidgetBarSettings,
  type WidgetId,
  widgetKeys,
} from "../../lib/widgets";
import { RuneSwitch } from "../RunePrimitives";
import { SlidingSeg } from "../SlidingSeg";
import "../WidgetBar.css";

interface Props {
  appearance: AppearanceConfig;
  onChange: (next: AppearanceConfig) => void;
  locale: UiLocale;
}

const TEXT = {
  en: {
    title: "Widget bar",
    desc: "Widgets of your choice along the window's foot, following the focused terminal.",
    show: "Show widget bar",
    showHint: "Put away, it keeps its widgets; Show/hide widget bar in the palette brings it back.",
    look: "Widget bar style",
    lookHint:
      "How the bar sets its widgets apart: an even space, soft pills, hairline outlines, or hairlines between them.",
    placed: "Widgets",
    placedHint: "Drag a widget along the bar to move it.",
    empty: "No widgets: add some below, or start from the classic set.",
    gallery: "Add widgets",
    galleryHint: "Click a widget to add it at the bar's end.",
    classic: "Classic set",
    clear: "Remove all",
    remove: "Remove",
    left: "Move left",
    right: "Move right",
    pane: "Focused pane",
    general: "General",
  },
  vi: {
    title: "Thanh widget",
    desc: "Các widget bạn chọn ở chân cửa sổ, theo terminal đang được chọn.",
    show: "Hiện thanh widget",
    showHint: "Khi ẩn, thanh vẫn giữ widget; lệnh Show/hide widget bar trong bảng lệnh hiện lại.",
    look: "Kiểu thanh widget",
    lookHint: "Cách tách các widget: khoảng trống, viên tròn, viền mảnh, hoặc vạch ngăn.",
    placed: "Widget",
    placedHint: "Kéo một widget dọc thanh để di chuyển.",
    empty: "Chưa có widget: thêm bên dưới, hoặc bắt đầu từ bộ cổ điển.",
    gallery: "Thêm widget",
    galleryHint: "Bấm một widget để thêm vào cuối thanh.",
    classic: "Bộ cổ điển",
    clear: "Xoá hết",
    remove: "Xoá",
    left: "Sang trái",
    right: "Sang phải",
    pane: "Pane đang chọn",
    general: "Chung",
  },
} as const;

const NAMES = new Map(WIDGETS.map((widget) => [widget.id, widget.name]));
const DRAG_TYPE = "application/x-penta-widget-index";

/** Settings editor for the widget bar: add, remove and reorder widgets, pick its look. */
export function WidgetSettings({ appearance, onChange, locale }: Props) {
  const t = TEXT[locale];
  const bar = appearance.widgets;
  const [dragOver, setDragOver] = useState<number | null>(null);
  const update = (next: Partial<WidgetBarSettings>) =>
    onChange({ ...appearance, widgets: { ...bar, ...next } });
  const keys = widgetKeys(bar.ids);
  const setIds = (ids: WidgetId[]) => update({ ids });

  const onDrop = (event: DragEvent, to: number) => {
    event.preventDefault();
    setDragOver(null);
    const from = Number.parseInt(event.dataTransfer.getData(DRAG_TYPE), 10);
    if (Number.isInteger(from) && from !== to) {
      setIds(moveWidget(bar.ids, from, from < to ? to - 1 : to));
    }
  };

  return (
    <section data-settings-section="widgets" className="wg-settings" aria-label={t.title}>
      <div className="pro-section-head">
        <h2 className="pro-section-title">{t.title}</h2>
        <p className="pro-section-desc">{t.desc}</p>
      </div>
      <div className="pro-card">
        <div className="pro-row">
          <div className="pro-row-meta">
            <span className="pro-row-label">{t.show}</span>
            <span className="pro-row-hint">{t.showHint}</span>
          </div>
          <RuneSwitch
            checked={!bar.hidden}
            ariaLabel={t.show}
            onToggle={() => update({ hidden: !bar.hidden })}
          />
        </div>
        <div className="pro-row">
          <div className="pro-row-meta">
            <span className="pro-row-label">{t.look}</span>
            <span className="pro-row-hint">{t.lookHint}</span>
          </div>
          <SlidingSeg activeKey={bar.look}>
            {WIDGET_LOOKS.map((option) => (
              <button
                key={option.value}
                type="button"
                className={`wb-seg-btn ${bar.look === option.value ? "active" : ""}`}
                onClick={() => update({ look: option.value })}
              >
                {option.label}
              </button>
            ))}
          </SlidingSeg>
        </div>
        <div className="pro-row wg-settings-block">
          <div className="pro-row-meta">
            <span className="pro-row-label">{t.placed}</span>
            <span className="pro-row-hint">{t.placedHint}</span>
          </div>
          <ol
            className="wg-settings-list"
            data-look={bar.look}
            onDragOver={(event) => {
              if (event.dataTransfer.types.includes(DRAG_TYPE)) {
                event.preventDefault();
                setDragOver(bar.ids.length);
              }
            }}
            onDragLeave={() => setDragOver(null)}
            onDrop={(event) => onDrop(event, bar.ids.length)}
          >
            {bar.ids.length === 0 && <li className="wg-settings-empty">{t.empty}</li>}
            {bar.ids.map((id, index) => {
              const name = NAMES.get(id) ?? id;
              return (
                <li
                  key={keys[index] ?? id}
                  className={`wg-settings-item ${dragOver === index ? "drop-before" : ""}`}
                  draggable
                  onDragStart={(event) => {
                    event.dataTransfer.setData(DRAG_TYPE, String(index));
                    event.dataTransfer.effectAllowed = "move";
                  }}
                  onDragOver={(event) => {
                    if (event.dataTransfer.types.includes(DRAG_TYPE)) {
                      event.preventDefault();
                      event.stopPropagation();
                      setDragOver(index);
                    }
                  }}
                  onDrop={(event) => {
                    event.stopPropagation();
                    onDrop(event, index);
                  }}
                  onDragEnd={() => setDragOver(null)}
                >
                  <span className="wg-settings-name">{name}</span>
                  <button
                    type="button"
                    className="wg-settings-act"
                    aria-label={`${t.left}: ${name}`}
                    title={t.left}
                    disabled={index === 0}
                    onClick={() => setIds(moveWidget(bar.ids, index, index - 1))}
                  >
                    ‹
                  </button>
                  <button
                    type="button"
                    className="wg-settings-act"
                    aria-label={`${t.right}: ${name}`}
                    title={t.right}
                    disabled={index === bar.ids.length - 1}
                    onClick={() => setIds(moveWidget(bar.ids, index, index + 1))}
                  >
                    ›
                  </button>
                  <button
                    type="button"
                    className="wg-settings-act"
                    aria-label={`${t.remove} ${name}`}
                    title={t.remove}
                    onClick={() => setIds(removeWidgetAt(bar.ids, index))}
                  >
                    ×
                  </button>
                </li>
              );
            })}
          </ol>
          <div className="pro-row-footer">
            <button
              type="button"
              className="wb-btn wb-btn-ghost"
              onClick={() => update({ ids: [...CLASSIC_WIDGETS], hidden: false })}
            >
              {t.classic}
            </button>
            <button
              type="button"
              className="wb-btn wb-btn-ghost"
              disabled={bar.ids.length === 0}
              onClick={() => setIds([])}
            >
              {t.clear}
            </button>
          </div>
        </div>
        <div className="pro-row wg-settings-block">
          <div className="pro-row-meta">
            <span className="pro-row-label">{t.gallery}</span>
            <span className="pro-row-hint">{t.galleryHint}</span>
          </div>
          {(["pane", "general"] as const).map((group) => (
            <div key={group} className="wg-settings-group">
              <span className="wg-settings-group-name">
                {group === "pane" ? t.pane : t.general}
              </span>
              <div className="wg-settings-gallery">
                {WIDGETS.filter((widget) => widget.group === group).map((widget) => (
                  <button
                    key={widget.id}
                    type="button"
                    className="wg-settings-tile"
                    disabled={!canAddWidget(bar.ids, widget.id)}
                    title={widget.description}
                    onClick={() => setIds(addWidget(bar.ids, widget.id))}
                  >
                    <span className="wg-settings-name">{widget.name}</span>
                    <span className="wg-settings-desc">{widget.description}</span>
                  </button>
                ))}
              </div>
            </div>
          ))}
        </div>
      </div>
    </section>
  );
}
