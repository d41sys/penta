import { createLucideIcon, type LucideIcon } from "lucide-react";

/**
 * Penta's custom two-tone icon family, matching d41sys/ours's ShelfIcons & ComposerIcons system:
 * one 24px optical grid, rounded joins, a subtle 16% currentColor washed body (`penta-duo`)
 * and crisp solid focal accents (`penta-duo-solid`) so marks read as clear shapes at 14–16px.
 */
const duo = "penta-duo";
const solid = "penta-duo-solid";
const shelf = "penta-shelf-fill";

/* ── Top Bar & Workspace Controls ─────────────────────────────────── */

export const WorkspaceHomeIcon = createLucideIcon("penta-home", [
  [
    "path",
    {
      d: "M4 10.4a2 2 0 0 1 .74-1.55l6-4.9a2 2 0 0 1 2.52 0l6 4.9A2 2 0 0 1 20 10.4V18a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2z",
      className: shelf,
      key: "house",
    },
  ],
  ["path", { d: "M9.75 20v-4.25a2.25 2.25 0 0 1 4.5 0V20", key: "door" }],
]);

export const SplitRightIcon = createLucideIcon("penta-split-right", [
  ["rect", { x: "3.5", y: "4.5", width: "17", height: "15", rx: "2.5", key: "frame" }],
  [
    "path",
    {
      d: "M12 4.5h6a2.5 2.5 0 0 1 2.5 2.5v10a2.5 2.5 0 0 1-2.5 2.5h-6z",
      className: duo,
      key: "right",
    },
  ],
  ["path", { d: "M12 4.5v15", key: "divider" }],
]);

export const SplitDownIcon = createLucideIcon("penta-split-down", [
  ["rect", { x: "3.5", y: "4.5", width: "17", height: "15", rx: "2.5", key: "frame" }],
  [
    "path",
    {
      d: "M3.5 12h17v5a2.5 2.5 0 0 1-2.5 2.5H6A2.5 2.5 0 0 1 3.5 17z",
      className: duo,
      key: "bottom",
    },
  ],
  ["path", { d: "M3.5 12h17", key: "divider" }],
]);

export const SearchLensIcon = createLucideIcon("penta-search-lens", [
  ["circle", { cx: "10.75", cy: "10.75", r: "6.5", className: duo, key: "lens" }],
  ["path", { d: "m15.6 15.6 4.4 4.4", key: "handle" }],
]);

export const ProxyPulseIcon = createLucideIcon("penta-proxy-pulse", [
  ["circle", { cx: "12", cy: "12", r: "2.25", className: solid, key: "core" }],
  ["path", { d: "M8.1 15.9a5.5 5.5 0 0 1 0-7.8M15.9 8.1a5.5 5.5 0 0 1 0 7.8", key: "inner" }],
  ["path", { d: "M5.1 18.9a9.75 9.75 0 0 1 0-13.8M18.9 5.1a9.75 9.75 0 0 1 0 13.8", key: "outer" }],
]);

export const PracticeLabIcon = createLucideIcon("penta-practice-lab", [
  [
    "path",
    {
      d: "M9.5 3.5h5M10 3.5v4.75L5.1 16.9A2.25 2.25 0 0 0 7.05 20.25h9.9a2.25 2.25 0 0 0 1.95-3.35L14 8.25V3.5",
      key: "flask",
    },
  ],
  [
    "path",
    {
      d: "M7.2 13.5h9.6l2.1 3.4a2.25 2.25 0 0 1-1.95 3.35h-9.9A2.25 2.25 0 0 1 5.1 16.9z",
      className: duo,
      key: "liquid",
    },
  ],
  ["circle", { cx: "10.5", cy: "16.75", r: "0.9", className: solid, key: "b1" }],
  ["circle", { cx: "13.75", cy: "15.5", r: "0.7", className: solid, key: "b2" }],
]);

export const ThemeSunIcon = createLucideIcon("penta-theme-sun", [
  ["circle", { cx: "12", cy: "12", r: "4.25", className: duo, key: "disc" }],
  [
    "path",
    {
      d: "M12 3v2M12 19v2M3 12h2M19 12h2M5.6 5.6l1.45 1.45M16.95 16.95l1.45 1.45M18.4 5.6l-1.45 1.45M7.05 16.95 5.6 18.4",
      key: "rays",
    },
  ],
]);

export const ThemeMoonIcon = createLucideIcon("penta-theme-moon", [
  [
    "path",
    {
      d: "M19.5 14.2A7.5 7.5 0 0 1 9.8 4.5a7.5 7.5 0 1 0 9.7 9.7z",
      className: duo,
      key: "crescent",
    },
  ],
]);

/* ── Workbench Domain Block Marks (10 Panes) ──────────────────────── */

export const ShellBlockIcon = createLucideIcon("penta-block-shell", [
  [
    "rect",
    { x: "3.25", y: "4.5", width: "17.5", height: "15", rx: "2.75", className: duo, key: "box" },
  ],
  ["path", { d: "m7.5 9.5 3 2.5-3 2.5M12.5 14.5h4", key: "prompt" }],
]);

export const HistoryBlockIcon = createLucideIcon("penta-block-history", [
  [
    "rect",
    { x: "3.25", y: "4.5", width: "17.5", height: "15", rx: "2.75", className: duo, key: "frame" },
  ],
  ["path", { d: "M6.25 12h2.6l1.7-3.5 2.9 7 1.7-3.5h2.6", key: "pulse" }],
]);

export const InterceptBlockIcon = createLucideIcon("penta-block-intercept", [
  ["circle", { cx: "12", cy: "12", r: "8.5", className: duo, key: "ring" }],
  ["path", { d: "M9.75 8.75v6.5M14.25 8.75v6.5", key: "bars" }],
]);

export const RepeaterBlockIcon = createLucideIcon("penta-block-repeater", [
  [
    "rect",
    { x: "3.5", y: "5.25", width: "17", height: "13.5", rx: "3", className: duo, key: "well" },
  ],
  ["path", { d: "M7.25 9.75h8.25m0 0-2.25-2.25m2.25 2.25-2.25 2.25", key: "fwd" }],
  ["path", { d: "M16.75 14.25H8.5m0 0 2.25-2.25M8.5 14.25l2.25 2.25", key: "rev" }],
]);

export const FindingsBlockIcon = createLucideIcon("penta-block-findings", [
  [
    "path",
    {
      d: "M12 3.5 5 6.4v5.35c0 4.45 2.95 7.9 7 9.25 4.05-1.35 7-4.8 7-9.25V6.4z",
      className: duo,
      key: "shield",
    },
  ],
  ["path", { d: "m9.25 12.1 1.9 1.9 3.75-4", key: "check" }],
]);

/** Hub-and-node attack graph matching d41sys/ours ConnectorHubIcon geometry. */
export const GraphBlockIcon = createLucideIcon("penta-block-graph", [
  ["circle", { cx: "12", cy: "12.5", r: "2.1", className: solid, key: "hub" }],
  ["circle", { cx: "12", cy: "4.5", r: "2.25", className: duo, key: "top" }],
  ["circle", { cx: "5", cy: "16.75", r: "2.25", className: duo, key: "left" }],
  ["circle", { cx: "19", cy: "16.75", r: "2.25", className: duo, key: "right" }],
  ["path", { d: "M12 10.1V6.9M9.9 13.75l-2.9 1.75M14.1 13.75l2.9 1.75", key: "spokes" }],
]);

/** Autonomous agent deck matching d41sys/ours SkillDeckIcon spark geometry. */
export const AgentBlockIcon = createLucideIcon("penta-block-agent", [
  [
    "rect",
    { x: "3.75", y: "4.25", width: "16.5", height: "15.5", rx: "3", className: duo, key: "body" },
  ],
  [
    "path",
    {
      d: "M12 7.5c.45 2.25 1.75 3.55 4 4-2.25.45-3.55 1.75-4 4-.45-2.25-1.75-3.55-4-4 2.25-.45 3.55-1.75 4-4z",
      className: solid,
      key: "spark",
    },
  ],
]);

export const ToolsBlockIcon = createLucideIcon("penta-block-tools", [
  [
    "path",
    { d: "M8.5 6.5V5.25a2 2 0 0 1 2-2h7.75a2 2 0 0 1 2 2V15.5a2 2 0 0 1-2 2h-1.5", key: "back" },
  ],
  [
    "rect",
    { x: "3.75", y: "6.5", width: "13", height: "14", rx: "2.25", className: duo, key: "front" },
  ],
  ["path", { d: "M7.25 11.25h6M7.25 14.75h3.75", key: "lines" }],
]);

export const NotesBlockIcon = createLucideIcon("penta-block-notes", [
  [
    "path",
    {
      d: "M6 3.75h8.25L18.75 8.25v10a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V5.75a2 2 0 0 1 2-2z",
      className: duo,
      key: "sheet",
    },
  ],
  ["path", { d: "M14 3.75v4.5h4.5M8 12.25h7.5M8 15.75h4.75", key: "lines" }],
]);

export const SettingsBlockIcon = createLucideIcon("penta-block-settings", [
  ["circle", { cx: "12", cy: "12", r: "7.75", className: duo, key: "dial" }],
  ["circle", { cx: "12", cy: "12", r: "2.35", className: solid, key: "hub" }],
  ["path", { d: "M12 4.25V6.5M12 17.5v2.25M4.25 12H6.5M17.5 12h2.25", key: "ticks" }],
]);

/* ── Action & Security Domain Marks ───────────────────────────────── */

export const PlaySendIcon = createLucideIcon("penta-play", [
  [
    "path",
    {
      d: "M7.5 5.65v12.7c0 .9.98 1.45 1.75.98l10.1-6.35a1.15 1.15 0 0 0 0-1.96L9.25 4.67c-.77-.47-1.75.08-1.75.98z",
      className: duo,
      key: "tri",
    },
  ],
]);

export const ProbeRadarIcon = createLucideIcon("penta-probe-radar", [
  ["circle", { cx: "12", cy: "12", r: "8.25", className: duo, key: "outer" }],
  ["circle", { cx: "12", cy: "12", r: "4.25", key: "mid" }],
  ["circle", { cx: "12", cy: "12", r: "1.35", className: solid, key: "center" }],
  ["path", { d: "m12 12 5.6-5.6", key: "sweep" }],
]);

export const RoleDiffIcon = createLucideIcon("penta-role-diff", [
  ["rect", { x: "9.25", y: "4.25", width: "11", height: "11", rx: "2.25", key: "back" }],
  [
    "rect",
    { x: "3.75", y: "8.75", width: "11", height: "11", rx: "2.25", className: duo, key: "front" },
  ],
  ["path", { d: "M7.25 14.25h4", key: "diff" }],
]);

export const VaultLockIcon = createLucideIcon("penta-vault-lock", [
  [
    "rect",
    { x: "4.75", y: "10.5", width: "14.5", height: "10", rx: "2.5", className: duo, key: "body" },
  ],
  ["path", { d: "M8.25 10.5V7.75a3.75 3.75 0 0 1 7.5 0v2.75", key: "shackle" }],
  ["circle", { cx: "12", cy: "15.5", r: "1.25", className: solid, key: "keyhole" }],
]);

export const VerifySealIcon = createLucideIcon("penta-verify-seal", [
  ["circle", { cx: "12", cy: "12", r: "8.5", className: duo, key: "seal" }],
  ["path", { d: "m8.75 12.2 2.2 2.2 4.3-4.6", key: "check" }],
]);

export const AlertShieldIcon = createLucideIcon("penta-alert-shield", [
  [
    "path",
    {
      d: "M12 3.5 5 6.4v5.35c0 4.45 2.95 7.9 7 9.25 4.05-1.35 7-4.8 7-9.25V6.4z",
      className: duo,
      key: "shield",
    },
  ],
  ["path", { d: "M12 8.75v3.75", key: "bar" }],
  ["circle", { cx: "12", cy: "15.75", r: "0.85", className: solid, key: "dot" }],
]);

export const SaveDiskIcon = createLucideIcon("penta-save-disk", [
  [
    "path",
    {
      d: "M5.5 4.25h10.25L19.75 8.25v10a1.75 1.75 0 0 1-1.75 1.75H5.5a1.75 1.75 0 0 1-1.75-1.75V6A1.75 1.75 0 0 1 5.5 4.25z",
      className: duo,
      key: "body",
    },
  ],
  ["path", { d: "M8 4.25v4.5h6.5v-4.5M8 19.75v-5.5h8v5.5", key: "slots" }],
]);

export const CopySheetIcon = createLucideIcon("penta-copy-sheet", [
  [
    "path",
    {
      d: "M9 6.5V5a1.75 1.75 0 0 1 1.75-1.75h8.5A1.75 1.75 0 0 1 21 5v10.5a1.75 1.75 0 0 1-1.75 1.75H17.5",
      key: "back",
    },
  ],
  [
    "rect",
    { x: "3.75", y: "6.75", width: "13", height: "14", rx: "2", className: duo, key: "front" },
  ],
]);

export const ExportDownIcon = createLucideIcon("penta-export-down", [
  ["path", { d: "M4.5 14.75v3a2 2 0 0 0 2 2h11a2 2 0 0 0 2-2v-3", className: duo, key: "tray" }],
  ["path", { d: "M12 4.5v10.25m0 0-3.5-3.5m3.5 3.5 3.5-3.5", key: "arrow" }],
]);

export const SendPaperIcon = createLucideIcon("penta-send-paper", [
  [
    "path",
    {
      d: "M20.25 4.25 10.75 13.75m9.5-9.5-5.75 15.5-3.75-6-6-3.75z",
      className: duo,
      key: "plane",
    },
  ],
]);

export const PANE_ICONS: Record<string, LucideIcon> = {
  terminal: ShellBlockIcon,
  history: HistoryBlockIcon,
  intercept: InterceptBlockIcon,
  repeater: RepeaterBlockIcon,
  findings: FindingsBlockIcon,
  graph: GraphBlockIcon,
  agent: AgentBlockIcon,
  tools: ToolsBlockIcon,
  notes: NotesBlockIcon,
  settings: SettingsBlockIcon,
};
