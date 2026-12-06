import type { UiLocale } from "./appearance";

const EN_DICT = {
  // Workbench panes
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

  // Common actions
  "action.save": "Save",
  "action.cancel": "Cancel",
  "action.refresh": "Refresh",
  "action.retry": "Retry",
  "action.purge": "Purge",
  "action.restore": "Restore",
  "action.copy": "Copy",
  "action.copyCode": "Copy as Code",
  "action.delete": "Delete",
  "action.add": "Add",
  "action.close": "Close",
  "action.send": "Send",
  "action.compare": "Compare",

  // Severity labels
  "severity.critical": "Critical",
  "severity.high": "High",
  "severity.medium": "Medium",
  "severity.low": "Low",
  "severity.info": "Info",

  // Approval modal
  "approval.title": "Operator approval required",
  "approval.closeDialog": "Close dialog",
  "approval.commandPreview": "Command preview",
  "approval.pasteToTerminal": "Paste to terminal",
  "approval.alwaysAllowPrefix": "Always allow prefix",
  "approval.savingRule": "Saving rule...",
  "approval.alwaysAllowBlockedTitle": "Always-allow blocked by denylist",
  "approval.alwaysAllowReady": "Prefix eligible for persistent allow rule:",
  "approval.alwaysAllowSaved": "Saved always-allow rule for prefix",

  // Comparer pane
  "comparer.loadHistory": "Load from HTTP History...",
  "comparer.loadLeft": "Load left exchange",
  "comparer.loadRight": "Load right exchange",
  "comparer.ignoreWhitespace": "Ignore whitespace",
  "comparer.layoutUnified": "Unified",
  "comparer.layoutSideBySide": "Side-by-Side",
  "comparer.leftColumn": "Left",
  "comparer.rightColumn": "Right",
  "comparer.added": "added",
  "comparer.removed": "removed",
  "comparer.unchanged": "unchanged",
  "comparer.emptyTitle": "Visual Request / Response Comparer",
  "comparer.emptyDesc":
    "Pick two captured exchanges or paste payloads above, then click Compare to inspect line-by-line deltas.",

  // Intruder pane
  "intruder.run": "Run Intruder",
  "intruder.running": "Running...",
  "intruder.modeLabel": "Intruder attack mode",
  "intruder.mode.sniper": "Sniper",
  "intruder.mode.battering_ram": "Battering Ram",
  "intruder.mode.pitchfork": "Pitchfork",
  "intruder.mode.cluster_bomb": "Cluster Bomb",
  "intruder.mode.sniper.desc":
    "Iterates one payload list across each §marker§ position sequentially while keeping other markers at baseline.",
  "intruder.mode.battering_ram.desc":
    "Substitutes the same payload simultaneously into every §marker§ position in each request.",
  "intruder.mode.pitchfork.desc":
    "Zips parallel payload lists in lockstep across multiple §marker§ positions (index i for all markers).",
  "intruder.mode.cluster_bomb.desc":
    "Computes the Cartesian product across payload lists for multi-parameter combinations (capped by max requests).",
  "intruder.payloadsHint": "Payloads (one per line, replaces §marker§)",
  "intruder.bodyTemplateHint": "Optional body template (scope & Noise Governor enforced)",
  "intruder.emptyTitle": "Scope-gated batch replay ready",
  "intruder.emptyDesc":
    "Wrap target positions in §markers§ and run authorized Sniper, Battering Ram, Pitchfork, or Cluster Bomb sweeps paced by the Noise Governor.",

  // Traffic / Repeater / History pane
  "traffic.copyCode": "Copy Code",
  "traffic.copyAsCode": "Copy as Code",
  "traffic.sendToDecoder": "Send to Decoder",
  "traffic.sendToComparer": "Send to Comparer",
  "traffic.sendToIntruder": "Intruder",
  "traffic.sendToRepeater": "Repeater",
  "traffic.colorTag": "Color tag",
  "traffic.color.accent": "Accent",
  "traffic.color.danger": "Danger",
  "traffic.color.warn": "Warn",
  "traffic.color.ok": "OK",
  "traffic.color.info": "Info",
  "traffic.saveAnnotation": "Save tag",
  "traffic.purgeHostPlaceholder": "Host to purge (e.g. 127.0.0.1:3000)",
  "traffic.purgeHost": "Purge Host",
  "traffic.purgeAll": "Purge All",
  "traffic.bookmark": "☆ Bookmark",
  "traffic.bookmarked": "★ Saved",
  "traffic.hideStatic": "Hide static",
  "traffic.request": "Request",
  "traffic.response": "Response",
  "traffic.roleDiff": "Role Diff",
  "traffic.probe": "Probe",
  "traffic.emptyHistory": "No HTTP traffic captured yet",

  // Docs & Playbooks pane
  "docs.edit": "Edit",
  "docs.split": "Split",
  "docs.preview": "Preview",
  "docs.files": "Files",
  "docs.playbooks": "Playbooks",
  "docs.knowledge": "Knowledge",
  "docs.savePlaybook": "Save Playbook",
  "docs.savingPlaybook": "Saving...",
  "docs.playbookEditorLabel": "Playbook SKILL.md editor",
  "docs.playbookCount": "playbooks",

  // Settings / Archive / Alerts / Noise
  "settings.language": "Interface language",
  "settings.language.desc": "Switch Penta Desktop labels between English and Vietnamese.",
  "settings.appearance": "Appearance",
  "settings.targetScope": "Target Scope",
  "settings.saveScope": "Save scope",
  "settings.credentialVault": "Credential Vault",
  "settings.noiseGovernor": "Noise Governor & Approval Rules",
  "settings.hostPaceStats": "Noise Governor host pacing stats",
  "settings.refreshStats": "Refresh Stats",
  "settings.hostStatsEmpty": "No host pacing activity recorded yet.",
  "settings.alertDeliveries": "Recent alert deliveries",
  "settings.retryDelivery": "Retry",
  "settings.workspaceStorage": "Workspace Storage",
  "settings.exportArchive": "Export Archive",
  "settings.restoreArchive": "Restore Archive",
  "settings.restoreArchiveLabel": "Restore workspace archive",
  "settings.restoreArchiveDesc":
    "Extract and verify a checksum-signed .tar.gz workspace archive into the active workspace.",
  "settings.restoreArchivePlaceholder": "/path/to/penta-archive.tar.gz",
  "settings.compactGc": "Compact & GC",
  "settings.verifyIntegrity": "Verify integrity",
} as const;

export type I18nKey = keyof typeof EN_DICT;

const VI_DICT: Record<I18nKey, string> = {
  // Workbench panes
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

  // Common actions
  "action.save": "Lưu",
  "action.cancel": "Hủy",
  "action.refresh": "Làm mới",
  "action.retry": "Thử lại",
  "action.purge": "Xóa sạch",
  "action.restore": "Khôi phục",
  "action.copy": "Sao chép",
  "action.copyCode": "Sao chép mã",
  "action.delete": "Xóa",
  "action.add": "Thêm",
  "action.close": "Đóng",
  "action.send": "Gửi",
  "action.compare": "So sánh",

  // Severity labels
  "severity.critical": "Nghiêm trọng",
  "severity.high": "Cao",
  "severity.medium": "Trung bình",
  "severity.low": "Thấp",
  "severity.info": "Thông tin",

  // Approval modal
  "approval.title": "Cần xác nhận từ người vận hành",
  "approval.closeDialog": "Đóng hộp thoại",
  "approval.commandPreview": "Xem trước lệnh",
  "approval.pasteToTerminal": "Dán vào terminal",
  "approval.alwaysAllowPrefix": "Luôn cho phép tiền tố",
  "approval.savingRule": "Đang lưu quy tắc...",
  "approval.alwaysAllowBlockedTitle": "Tiền tố bị chặn bởi danh sách cấm",
  "approval.alwaysAllowReady": "Tiền tố hợp lệ cho quy tắc tự động cho phép:",
  "approval.alwaysAllowSaved": "Đã lưu quy tắc tự động cho phép cho tiền tố",

  // Comparer pane
  "comparer.loadHistory": "Tải từ Lịch sử HTTP...",
  "comparer.loadLeft": "Tải bản ghi bên trái",
  "comparer.loadRight": "Tải bản ghi bên phải",
  "comparer.ignoreWhitespace": "Bỏ qua khoảng trắng",
  "comparer.layoutUnified": "Hợp nhất",
  "comparer.layoutSideBySide": "Song song",
  "comparer.leftColumn": "Bên trái",
  "comparer.rightColumn": "Bên phải",
  "comparer.added": "thêm mới",
  "comparer.removed": "đã xóa",
  "comparer.unchanged": "không đổi",
  "comparer.emptyTitle": "Trình so sánh Request / Response trực quan",
  "comparer.emptyDesc":
    "Chọn hai bản ghi hoặc dán nội dung ở trên, sau đó nhấn So sánh để xem khác biệt từng dòng.",

  // Intruder pane
  "intruder.run": "Chạy Intruder",
  "intruder.running": "Đang chạy...",
  "intruder.modeLabel": "Chế độ tấn công Intruder",
  "intruder.mode.sniper": "Sniper",
  "intruder.mode.battering_ram": "Battering Ram",
  "intruder.mode.pitchfork": "Pitchfork",
  "intruder.mode.cluster_bomb": "Cluster Bomb",
  "intruder.mode.sniper.desc":
    "Thử lần lượt một danh sách payload vào từng vị trí §marker§ trong khi giữ nguyên các vị trí khác.",
  "intruder.mode.battering_ram.desc":
    "Chèn cùng một payload đồng thời vào mọi vị trí §marker§ trong mỗi yêu cầu.",
  "intruder.mode.pitchfork.desc":
    "Ghép song song các danh sách payload theo chỉ số tương ứng cho nhiều vị trí §marker§.",
  "intruder.mode.cluster_bomb.desc":
    "Tổ hợp tích Descartes giữa các danh sách payload cho nhiều tham số (giới hạn bởi số yêu cầu tối đa).",
  "intruder.payloadsHint": "Payload (mỗi dòng một giá trị, thay thế §marker§)",
  "intruder.bodyTemplateHint": "Mẫu body tùy chọn (áp dụng Phạm vi & Bộ điều tiết nhiễu)",
  "intruder.emptyTitle": "Sẵn sàng gửi hàng loạt theo phạm vi",
  "intruder.emptyDesc":
    "Đánh dấu vị trí bằng §marker§ và chạy Sniper, Battering Ram, Pitchfork hoặc Cluster Bomb được kiểm soát bởi Bộ điều tiết nhiễu.",

  // Traffic / Repeater / History pane
  "traffic.copyCode": "Sao chép mã",
  "traffic.copyAsCode": "Sao chép dạng mã",
  "traffic.sendToDecoder": "Gửi tới Decoder",
  "traffic.sendToComparer": "Gửi tới Comparer",
  "traffic.sendToIntruder": "Intruder",
  "traffic.sendToRepeater": "Repeater",
  "traffic.colorTag": "Thẻ màu",
  "traffic.color.accent": "Nổi bật",
  "traffic.color.danger": "Nguy hiểm",
  "traffic.color.warn": "Cảnh báo",
  "traffic.color.ok": "An toàn",
  "traffic.color.info": "Thông tin",
  "traffic.saveAnnotation": "Lưu thẻ",
  "traffic.purgeHostPlaceholder": "Host cần xóa (vd. 127.0.0.1:3000)",
  "traffic.purgeHost": "Xóa theo Host",
  "traffic.purgeAll": "Xóa tất cả",
  "traffic.bookmark": "☆ Đánh dấu",
  "traffic.bookmarked": "★ Đã lưu",
  "traffic.hideStatic": "Ẩn tệp tĩnh",
  "traffic.request": "Yêu cầu",
  "traffic.response": "Phản hồi",
  "traffic.roleDiff": "So sánh Vai trò",
  "traffic.probe": "Thăm dò",
  "traffic.emptyHistory": "Chưa ghi nhận lưu lượng HTTP nào",

  // Docs & Playbooks pane
  "docs.edit": "Soạn thảo",
  "docs.split": "Chia đôi",
  "docs.preview": "Xem trước",
  "docs.files": "Tệp tin",
  "docs.playbooks": "Kịch bản (Playbooks)",
  "docs.knowledge": "Tri thức",
  "docs.savePlaybook": "Lưu Playbook",
  "docs.savingPlaybook": "Đang lưu...",
  "docs.playbookEditorLabel": "Trình soạn thảo SKILL.md",
  "docs.playbookCount": "kịch bản",

  // Settings / Archive / Alerts / Noise
  "settings.language": "Ngôn ngữ giao diện",
  "settings.language.desc": "Chuyển đổi giao diện Penta Desktop giữa Tiếng Anh và Tiếng Việt.",
  "settings.appearance": "Giao diện",
  "settings.targetScope": "Phạm vi mục tiêu",
  "settings.saveScope": "Lưu phạm vi",
  "settings.credentialVault": "Két thông tin xác thực",
  "settings.noiseGovernor": "Bộ điều tiết nhiễu & Quy tắc duyệt",
  "settings.hostPaceStats": "Thống kê điều tiết theo Host",
  "settings.refreshStats": "Làm mới thống kê",
  "settings.hostStatsEmpty": "Chưa có thống kê điều tiết lưu lượng theo host.",
  "settings.alertDeliveries": "Lịch sử gửi cảnh báo gần đây",
  "settings.retryDelivery": "Thử lại",
  "settings.workspaceStorage": "Lưu trữ không gian làm việc",
  "settings.exportArchive": "Xuất bản lưu trữ",
  "settings.restoreArchive": "Khôi phục bản lưu trữ",
  "settings.restoreArchiveLabel": "Khôi phục bản lưu trữ không gian làm việc",
  "settings.restoreArchiveDesc":
    "Giải nén và xác minh bản lưu trữ .tar.gz có chữ ký kiểm tra vào không gian làm việc hiện tại.",
  "settings.restoreArchivePlaceholder": "/duong-dan/den/penta-archive.tar.gz",
  "settings.compactGc": "Nén & Dọn rác",
  "settings.verifyIntegrity": "Kiểm tra toàn vẹn",
};

const DICT: Record<UiLocale, Record<string, string>> = {
  en: EN_DICT,
  vi: VI_DICT,
};

export const I18N_KEYS: readonly I18nKey[] = Object.keys(EN_DICT) as I18nKey[];

export function getSupportedI18nKeys(): readonly I18nKey[] {
  return I18N_KEYS;
}

export function getI18nDictionary(locale: UiLocale): Readonly<Record<string, string>> {
  return Object.hasOwn(DICT, locale) ? DICT[locale] : DICT.en;
}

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
