import type { PaneKind } from "./types";

/** Who a setting belongs to: this installation's user, or the open workspace. */
type SettingsScope = "user" | "workspace";

/** Top-level blocks of the Settings pane; each `<section>` carries `data-settings-section`. */
export type SettingsSectionId =
  | "general"
  | "appearance"
  | "terminal"
  | "programs"
  | "prompt"
  | "widgets"
  | "keyboard"
  | "scope"
  | "vault"
  | "agent"
  | "acp"
  | "noise"
  | "llm-alerts"
  | "proxy"
  | "storage"
  | "rest-api";

export interface SettingsEntry {
  id: string;
  label: string;
  /** Section heading shown as the breadcrumb, and the anchor scrolled to in Settings. */
  section: SettingsSectionId;
  keywords: readonly string[];
  scope: SettingsScope;
  /** Pane that renders the setting; anything other than `settings` opens that pane instead. */
  pane: PaneKind;
}

export const SETTINGS_SECTION_LABELS: Readonly<Record<SettingsSectionId, string>> = {
  general: "General",
  appearance: "Appearance",
  terminal: "Terminal",
  programs: "Programs",
  prompt: "Native prompt",
  widgets: "Widget bar",
  keyboard: "Keyboard",
  scope: "Target scope",
  vault: "Credential vault",
  agent: "LLM providers",
  acp: "ACP agents",
  noise: "Noise governor",
  "llm-alerts": "Outbound alerts",
  proxy: "HTTP proxy",
  storage: "Workspace & storage",
  "rest-api": "REST API",
};

const entry = (
  id: string,
  label: string,
  section: SettingsSectionId,
  scope: SettingsScope,
  keywords: string,
  pane: PaneKind = "settings",
): SettingsEntry => ({ id, label, section, scope, keywords: keywords.split(" "), pane });

/** Every setting an operator can search for, in the order Settings shows them. */
export const SETTINGS_REGISTRY: readonly SettingsEntry[] = [
  entry("general", "General", "general", "user", "shell links selection closing"),
  entry("shell", "Shell", "general", "user", "login zsh bash fish command new terminals"),
  entry("link-click", "Open links with", "general", "user", "url click cmd command hyperlink"),
  entry("link-target", "Open web links in", "general", "user", "url browser testing proxy"),
  entry(
    "new-terminal-folder",
    "New terminals start in",
    "general",
    "user",
    "start folder directory cwd tab split home",
  ),
  entry("new-tab-opens", "⌘T opens", "general", "user", "new tab shell chooser block cmd t"),
  entry("split-placement", "⌘D splits", "general", "user", "split right below room pane cmd d"),
  entry("pane-focus-edge", "At the edge of a tab", "general", "user", "focus pane arrows wrap"),
  entry("copy-on-select", "Copy on select", "general", "user", "clipboard selection"),
  entry("confirm-close", "Confirm before closing", "general", "user", "quit close running ask"),
  entry("appearance", "Appearance", "appearance", "user", "look ui display"),
  entry("theme", "Theme", "appearance", "user", "dark light mode system colour color"),
  entry("accent", "Accent color", "appearance", "user", "colour highlight swatch"),
  entry("layout", "Layout style", "appearance", "user", "chrome window tabs"),
  entry("language", "Language", "appearance", "user", "locale i18n translation"),
  entry("density", "Density", "appearance", "user", "spacing compact comfortable size"),
  entry("corners", "Corners", "appearance", "user", "radius rounded square"),
  entry("ui-font-size", "UI font size", "appearance", "user", "interface text zoom scale"),
  entry("ui-font", "UI font", "appearance", "user", "interface family typeface sans"),
  entry("code-font", "Code font", "appearance", "user", "monospace family typeface editor diff"),
  entry("spinner", "Activity spinner", "appearance", "user", "loader animation reasoning"),
  entry("glass", "Glass backdrop", "appearance", "user", "blur transparency translucent"),
  entry("privacy-blur", "Privacy blur", "appearance", "user", "screen share hide secrets"),
  entry("cursor-trail", "Cursor trail", "appearance", "user", "effect warp comet blaze sparks"),
  entry("cursor-pulse", "Cursor pulse", "appearance", "user", "effect ripple sonic boom jump"),
  entry("bell-ripple", "Bell ripple", "appearance", "user", "beep effect flash"),
  entry(
    "glass-opacity",
    "Glass opacity",
    "appearance",
    "user",
    "transparency translucent pane background",
  ),
  entry("unfocused-dim", "Dim unfocused panes", "appearance", "user", "split contrast focus"),
  entry("tabs-position", "Tabs", "appearance", "user", "side vertical top auto-hide sidebar"),
  entry("wheel-tabs", "Scroll over tabs to switch", "appearance", "user", "wheel trackpad tab"),
  entry("tab-slide", "Slide between tabs", "appearance", "user", "carousel animation switch"),
  entry("close-animation", "Closing a pane", "appearance", "user", "crt fade animation close"),
  entry("pane-headers", "Terminal pane headers", "appearance", "user", "title folder branch bar"),
  entry("terminal", "Terminal", "terminal", "user", "shell console xterm"),
  entry(
    "terminal-palette",
    "Terminal palette",
    "terminal",
    "user",
    "colour color theme omp ansi dark light",
  ),
  entry("terminal-renderer", "Renderer", "terminal", "user", "webgl dom gpu fast performance"),
  entry("terminal-font", "Terminal font", "terminal", "user", "shell family typeface"),
  entry("terminal-font-bold", "Bold font", "terminal", "user", "family typeface weight"),
  entry("terminal-font-italic", "Italic font", "terminal", "user", "family typeface oblique"),
  entry("terminal-font-bold-italic", "Bold italic font", "terminal", "user", "family typeface"),
  entry("terminal-font-size", "Terminal font size", "terminal", "user", "shell text zoom"),
  entry("terminal-font-weight", "Terminal font weight", "terminal", "user", "bold thin heavy"),
  entry("font-thicken", "Thicken text", "terminal", "user", "font smoothing weight strength"),
  entry("terminal-line-height", "Line height", "terminal", "user", "row spacing cell height"),
  entry("terminal-letter-spacing", "Letter spacing", "terminal", "user", "cell width tracking"),
  entry(
    "terminal-padding",
    "Terminal padding",
    "terminal",
    "user",
    "margin edge space horizontal vertical",
  ),
  entry("terminal-contrast", "Minimum contrast", "terminal", "user", "legibility accessibility"),
  entry("terminal-bold-bright", "Bold as bright", "terminal", "user", "ansi colour color"),
  entry(
    "terminal-cursor",
    "Terminal cursor",
    "terminal",
    "user",
    "shell block bar underline blink",
  ),
  entry("pointer-shape", "Pointer", "terminal", "user", "mouse ibeam arrow"),
  entry("cursor-glide", "Cursor glide", "terminal", "user", "smooth move animation cursor"),
  entry("terminal-scrollback", "Scrollback", "terminal", "user", "history lines buffer"),
  entry("terminal-scroll", "Scroll speed", "terminal", "user", "wheel trackpad smooth"),
  entry("terminal-scrollbar", "Scrollbar", "terminal", "user", "scroll bar hide"),
  entry("overscroll", "Overscroll", "terminal", "user", "rubber band bounce scroll"),
  entry("option-as-meta", "Option as Meta", "terminal", "user", "alt key modifier esc"),
  entry("visual-bell", "Visual bell", "terminal", "user", "beep flash"),
  entry("paste-confirm", "Confirm risky pastes", "terminal", "user", "paste safety clipboard"),
  entry("large-paste", "Confirm large pastes", "terminal", "user", "paste size kb clipboard"),
  entry("sanitize-paste", "Sanitize control codes", "terminal", "user", "paste escape symbols"),
  entry(
    "paste-newlines",
    "Paste line breaks without Enter",
    "terminal",
    "user",
    "nel newline multiline run",
  ),
  entry("quote-urls", "Quote URLs at the prompt", "terminal", "user", "paste link shell"),
  entry("hyperlinks", "Program links", "terminal", "user", "osc 8 hyperlink url open"),
  entry("clipboard-write", "Programs copy to the clipboard", "terminal", "user", "osc 52 tmux"),
  entry(
    "notification-filters",
    "Notification filters",
    "terminal",
    "user",
    "osc 9 toast drop mute rules",
  ),
  entry("program-notifications", "Program notifications", "terminal", "user", "osc 9 toast"),
  entry("fold-output", "Fold output longer than", "terminal", "user", "collapse lines command"),
  entry("native-prompt", "Native prompt", "prompt", "user", "zsh bash bar new terminals"),
  entry(
    "native-completion",
    "Native completion",
    "terminal",
    "user",
    "tab complete popover zsh new terminals",
  ),
  entry("prompt", "Native prompt bar", "prompt", "user", "style segments starship powerline"),
  entry("prompt-style", "Prompt style", "prompt", "user", "starship lean pure powerline theme"),
  entry("prompt-segments", "Prompt segments", "prompt", "user", "git dir node status time parts"),
  entry("widgets", "Widget bar", "widgets", "user", "status bar cwd git size lines footer"),
  entry("keyboard", "Keyboard shortcuts", "keyboard", "user", "keys keybindings chords keymap"),
  entry("global-hotkey", "Global hotkey", "keyboard", "user", "show hide summon quake system"),
  entry("programs", "Programs", "programs", "user", "tsp omp surfaces agent"),
  entry("native-surfaces", "Native program surfaces", "programs", "user", "tsp omp tern"),
  entry("chat-style", "Chat style", "programs", "user", "reader spine console omp"),
  entry("fold-work", "Fold work", "programs", "user", "tool calls collapse"),
  entry("fold-thinking", "Fold thinking", "programs", "user", "thought reasoning collapse"),
  entry("markdown-headings", "Markdown headings", "programs", "user", "annotated sized"),
  entry("markdown-colors", "Markdown colors", "programs", "user", "colour plain theme"),
  entry("edits-layout", "Edits inline or split", "programs", "user", "diff side by side"),
  entry("tab-width", "Tab width", "programs", "user", "indent code diff"),
  entry("wrap-code", "Wrap code", "programs", "user", "long lines diff"),
  entry("composer", "Composer text", "programs", "user", "plain markdown prompt input"),
  entry("native-editing", "Native composer editing", "programs", "user", "selection caret"),
  entry("keep-composer", "Keep composer open", "programs", "user", "focus prompt"),
  entry("chat-width", "Chat width", "programs", "user", "standard wide full"),
  entry("omp-settings", "omp settings placement", "programs", "user", "prefs overlay beside"),
  entry("program-theme", "Program theme", "programs", "user", "omp palette colour color"),
  entry("scope", "Target scope", "scope", "workspace", "allow deny hosts in-scope target"),
  entry("scope-allow", "Allowed hosts", "scope", "workspace", "include allow list scope"),
  entry("scope-deny", "Denied hosts", "scope", "workspace", "exclude deny block list scope"),
  entry("scope-loopback", "Allow loopback target", "scope", "workspace", "localhost lab 127"),
  entry(
    "out-of-scope-recording",
    "Record out-of-scope traffic",
    "scope",
    "workspace",
    "history capture drop log",
  ),
  entry("vault", "Credential vault", "vault", "workspace", "secret token role header auth"),
  entry("vault-roles", "Sealed roles", "vault", "workspace", "user role authorization bearer"),
  entry("agent", "LLM providers", "agent", "user", "llm provider model ai mentor default"),
  entry("agent-endpoint", "LLM endpoint URL", "agent", "user", "provider ollama openai api"),
  entry("agent-api-key", "LLM API key", "agent", "user", "provider secret token"),
  entry("llm-pool", "LLM failover", "agent", "user", "provider fallback breaker backup"),
  entry("acp", "ACP agents", "acp", "user", "omp claude code codex copilot gemini bridge"),
  entry("acp-detect", "Detect installed agents", "acp", "user", "acp scan find install npx"),
  entry("acp-model", "ACP agent model", "acp", "user", "acp model default switch"),
  entry("noise", "Noise governor", "noise", "workspace", "rate limit throttle pace"),
  entry("noise-profile", "Noise profile", "noise", "workspace", "rate concurrency requests"),
  entry("approval-rules", "Approval rules", "noise", "workspace", "command allow deny confirm"),
  entry("socks5", "Loopback SOCKS5 proxy", "noise", "workspace", "socks proxy tunnel"),
  entry(
    "asset-intercept-rules",
    "Asset interception rules",
    "noise",
    "workspace",
    "cidr host intercept rule",
  ),
  entry("alerts", "Outbound alert channels", "llm-alerts", "workspace", "slack webhook notify"),
  entry("storage", "Workspace storage", "storage", "workspace", "directory data disk"),
  entry("integrity", "Blob integrity check", "storage", "workspace", "blake3 verify corrupt"),
  entry("archive", "Archive export & restore", "storage", "workspace", "backup zip import"),
  entry("gc", "Compact storage", "storage", "workspace", "garbage collect vacuum cleanup"),
  entry(
    "assessment-identity",
    "Assessment User-Agent",
    "storage",
    "workspace",
    "identification header origin",
  ),
  entry("proxy-listener", "Proxy listener", "proxy", "workspace", "port bind address mitm http"),
  entry("ca-cert", "Proxy CA certificate", "proxy", "workspace", "certificate trust install"),
  entry(
    "testing-browser",
    "Testing browser",
    "proxy",
    "user",
    "chrome chromium edge brave profile isolated",
  ),
  entry("tls-passthrough", "TLS pass-through", "proxy", "workspace", "ssl https bypass advanced"),
  entry("upstream-proxy", "Upstream proxy rules", "proxy", "workspace", "chain socks http"),
  entry(
    "rest-api",
    "Listen for requests",
    "rest-api",
    "user",
    "rest api enable http automation integration ci endpoint",
  ),
  entry("rest-api-key", "REST API key", "rest-api", "user", "token secret regenerate header"),
  entry(
    "intercept-rules",
    "Match & replace rules",
    "storage",
    "workspace",
    "intercept rewrite header",
    "intercept",
  ),
  entry(
    "luau-scripts",
    "Luau script library",
    "storage",
    "workspace",
    "extension script hook automation",
    "extensions",
  ),
  entry(
    "custom-checks",
    "Custom YAML checks",
    "storage",
    "workspace",
    "template passive scan extension",
    "extensions",
  ),
];

function tokenScore(token: string, item: SettingsEntry): number {
  const label = item.label.toLowerCase();
  if (label === token) return 100;
  if (label.startsWith(token)) return 80;
  const words = label.split(/[^a-z0-9]+/);
  if (words.some((word) => word.startsWith(token))) return 60;
  if (label.includes(token)) return 40;
  if (item.keywords.some((keyword) => keyword.startsWith(token))) return 30;
  if (item.keywords.some((keyword) => keyword.includes(token))) return 20;
  const section = SETTINGS_SECTION_LABELS[item.section].toLowerCase();
  if (section.includes(token) || item.id.includes(token)) return 10;
  return 0;
}

/**
 * Rank settings for `query`: every whitespace-separated token must match the label, a keyword
 * or the section; label matches outrank keyword matches. Ties keep registry order.
 */
export function searchSettings(
  query: string,
  registry: readonly SettingsEntry[] = SETTINGS_REGISTRY,
): SettingsEntry[] {
  const tokens = query.toLowerCase().split(/\s+/).filter(Boolean);
  if (tokens.length === 0) return [...registry];
  const scored: Array<{ item: SettingsEntry; score: number; index: number }> = [];
  registry.forEach((item, index) => {
    let score = 0;
    for (const token of tokens) {
      const s = tokenScore(token, item);
      if (s === 0) return;
      score += s;
    }
    scored.push({ item, score, index });
  });
  scored.sort((a, b) => b.score - a.score || a.index - b.index);
  return scored.map(({ item }) => item);
}

/** Sections of the Settings pane that hold at least one of `entries`. */
export function sectionsOf(entries: readonly SettingsEntry[]): Set<SettingsSectionId> {
  return new Set(entries.filter((e) => e.pane === "settings").map((e) => e.section));
}

export const OPEN_SETTINGS_EVENT = "penta:open-settings";

let pendingSection: SettingsSectionId | null = null;

/**
 * Ask the workbench to show `item`: App opens its pane and Settings scrolls to the section.
 * The section is also kept until Settings mounts, for when the pane is not open yet.
 */
export function openSettingsEntry(item: SettingsEntry): void {
  if (item.pane === "settings") pendingSection = item.section;
  window.dispatchEvent(new CustomEvent<SettingsEntry>(OPEN_SETTINGS_EVENT, { detail: item }));
}

/** The section a deep link asked for, cleared once read. */
export function takePendingSettingsSection(): SettingsSectionId | null {
  const section = pendingSection;
  pendingSection = null;
  return section;
}

export function settingsSectionSelector(section: SettingsSectionId): string {
  return `[data-settings-section="${section}"]`;
}

export type SettingsTabId =
  | "general"
  | "appearance"
  | "terminal"
  | "keyboard"
  | "programs"
  | "target"
  | "proxy"
  | "agent"
  | "workspace";

interface SettingsTab {
  id: SettingsTabId;
  label: string;
  /** The sidebar heading the page is listed under. */
  group: "Workbench" | "Engagement";
  /** The sections the tab shows, in page order. */
  sections: readonly SettingsSectionId[];
}

/** The pages of the Settings pane, in sidebar order; every section belongs to exactly one. */
export const SETTINGS_TABS: readonly [SettingsTab, ...SettingsTab[]] = [
  { id: "general", label: "General", group: "Workbench", sections: ["general"] },
  { id: "appearance", label: "Appearance", group: "Workbench", sections: ["appearance"] },
  {
    id: "terminal",
    label: "Terminal",
    group: "Workbench",
    sections: ["terminal", "prompt", "widgets"],
  },
  { id: "keyboard", label: "Keyboard", group: "Workbench", sections: ["keyboard"] },
  { id: "programs", label: "Programs", group: "Workbench", sections: ["programs"] },
  { id: "target", label: "Target", group: "Engagement", sections: ["scope", "noise"] },
  { id: "proxy", label: "Proxy", group: "Engagement", sections: ["proxy"] },
  {
    id: "agent",
    label: "Agent & AI",
    group: "Engagement",
    sections: ["agent", "acp", "llm-alerts"],
  },
  {
    id: "workspace",
    label: "Workspace",
    group: "Engagement",
    sections: ["vault", "storage", "rest-api"],
  },
];

/** The tab that shows `section`. */
export function tabOfSection(section: SettingsSectionId): SettingsTabId {
  return SETTINGS_TABS.find((tab) => tab.sections.includes(section))?.id ?? "general";
}
