import type { UiLocale } from "./appearance";

const DICT: Record<UiLocale, Record<string, string>> = {
  en: {
    "pane.terminal": "Shell",
    "pane.history": "HTTP History",
    "pane.intercept": "Intercept",
    "pane.repeater": "Repeater",
    "pane.decoder": "Decoder & JWT",
    "pane.intruder": "Intruder",
    "pane.comparer": "Comparer",
    "pane.findings": "Findings",
    "pane.graph": "Attack Graph",
    "pane.agent": "Agent",
    "pane.dashboard": "Analytics & Logs",
    "pane.tools": "Tools & Guides",
    "pane.notes": "Notes & Files",
    "pane.settings": "Settings",
    "settings.language": "Interface language",
    "settings.language.desc": "Switch Penta Desktop labels between English and Vietnamese.",
  },
  vi: {
    "pane.terminal": "Terminal",
    "pane.history": "Lịch sử HTTP",
    "pane.intercept": "Chặn & Sửa",
    "pane.repeater": "Gửi lại (Repeater)",
    "pane.decoder": "Giải mã & JWT",
    "pane.intruder": "Fuzz & Intruder",
    "pane.comparer": "So sánh Diff",
    "pane.findings": "Lỗ hổng",
    "pane.graph": "Đồ thị Tấn công",
    "pane.agent": "Trợ lý Agent",
    "pane.dashboard": "Phân tích & Nhật ký",
    "pane.tools": "Công cụ & MCP",
    "pane.notes": "Ghi chú & Tệp",
    "pane.settings": "Cài đặt",
    "settings.language": "Ngôn ngữ giao diện",
    "settings.language.desc": "Chuyển đổi giao diện Penta Desktop giữa Tiếng Anh và Tiếng Việt.",
  },
};

export function tr(locale: UiLocale, key: string, fallback?: string): string {
  const localeDict = Object.hasOwn(DICT, locale) ? DICT[locale] : undefined;
  if (localeDict && Object.hasOwn(localeDict, key)) {
    return localeDict[key] ?? fallback ?? key;
  }
  if (Object.hasOwn(DICT.en, key)) {
    return DICT.en[key] ?? fallback ?? key;
  }
  return fallback ?? key;
}
