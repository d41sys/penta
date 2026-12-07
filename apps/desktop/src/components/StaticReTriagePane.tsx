import { useEffect, useMemo, useRef, useState } from "react";
import type { UiLocale } from "../lib/appearance";
import { t } from "../lib/i18n";
import {
  CheckIcon,
  CodeSquareIcon,
  CopyIcon,
  InfoCircleIcon,
  LockKeyholeIcon,
  MagnifierIcon,
  ShieldCheckIcon,
  ShieldWarningIcon,
} from "./PentaIcons";
import { RuneBadge } from "./RunePrimitives";

export type BinaryFormat = "ELF" | "PE" | "Mach-O" | "Wasm" | "DEX" | "APK" | "JS";

export interface BinaryMitigationFlags {
  nx: boolean;
  pie: boolean;
  fullRelro: boolean;
  stackCanary: boolean;
  aslr: boolean;
  signed: boolean;
}

export interface BinarySectionSummary {
  name: string;
  permissions: string;
  sizeBytes: number;
  entropy: number;
  virtualAddress?: string;
}

export interface LlmInjectionAlert {
  id?: string;
  offset: string;
  source: string;
  snippet: string;
  rule?: string;
}

export type CvePatchVerdict = "PatchedByVersion" | "PatchedByGuard" | "Vulnerable" | "Inconclusive";

export interface CvePatchRow {
  cveId: string;
  ecosystem: string;
  packageName: string;
  installedVersion: string;
  fixedVersion?: string;
  verdict: CvePatchVerdict;
  evidence?: string;
}

export interface LlmPacketDryRunStats {
  packetBytes: number;
  budgetBytes: number;
  redactionCount: number;
  truncated: boolean;
  blake3CacheKey: string;
}

export interface StaticStringEntry {
  value: string;
  kind: "string" | "xor" | "endpoint";
  offset?: string;
  section?: string;
  xorKey?: string;
  isChaff?: boolean;
}

export interface StaticReTriageReport {
  fileName: string;
  format: BinaryFormat;
  architecture: string;
  sha256: string;
  fileSizeBytes?: number;
  overallEntropy: number;
  mitigations: BinaryMitigationFlags;
  sections: BinarySectionSummary[];
  imports: string[];
  strings: StaticStringEntry[];
  llmInjectionAlerts: LlmInjectionAlert[];
  yaraXRule?: string;
  cvePatchRows: CvePatchRow[];
  llmPacketDryRun?: LlmPacketDryRunStats;
}

export type StaticReTriageTab = "sections" | "strings" | "yara" | "cves" | "llm_packet";
export type SectionSortKey = "entropy" | "size" | "name";

export interface StaticReTriagePaneProps {
  report: StaticReTriageReport | null;
  locale?: UiLocale;
  initialTab?: StaticReTriageTab;
  initialSectionQuery?: string;
  initialSectionSort?: SectionSortKey;
  initialOnlyFlaggedSections?: boolean;
  initialStringQuery?: string;
  initialHideChaff?: boolean;
  onCopyText?: (text: string) => Promise<void> | void;
}

export const HIGH_ENTROPY_THRESHOLD = 7.2;

export const STATIC_RE_TAB_ORDER: readonly StaticReTriageTab[] = [
  "sections",
  "strings",
  "yara",
  "cves",
  "llm_packet",
];

export function getNextStaticReTab(
  current: StaticReTriageTab,
  key: string,
  order: readonly StaticReTriageTab[] = STATIC_RE_TAB_ORDER,
): StaticReTriageTab | null {
  const idx = order.indexOf(current);
  if (idx < 0 || order.length === 0) {
    return null;
  }
  switch (key) {
    case "ArrowRight":
      return order[(idx + 1) % order.length] ?? null;
    case "ArrowLeft":
      return order[(idx - 1 + order.length) % order.length] ?? null;
    case "Home":
      return order[0] ?? null;
    case "End":
      return order[order.length - 1] ?? null;
    default:
      return null;
  }
}

const COMMON_CHAFF_PATTERNS: readonly RegExp[] = [
  /^GCC:\s*\(/i,
  /^clang version\s/i,
  /^GLIBC_\d/i,
  /^GLIBCXX_\d/i,
  /^__libc_start_main$/i,
  /^_ITM_(?:register|deregister)TMCloneTable$/i,
  /^__gmon_start__$/i,
  /^crtstuff\.c$/i,
  /^PADDINGXXPADDING/i,
  /^@\(#\)PROGRAM:/i,
  /^\.(?:eh_frame|rodata|comment|symtab|strtab|shstrtab|note\.gnu)$/i,
];

export function isRwxSection(section: BinarySectionSummary): boolean {
  const perms = section.permissions.toLowerCase();
  return perms.includes("w") && perms.includes("x");
}

export function isHighEntropySection(section: BinarySectionSummary): boolean {
  return Number.isFinite(section.entropy) && section.entropy >= HIGH_ENTROPY_THRESHOLD;
}

export function isFlaggedSection(section: BinarySectionSummary): boolean {
  return isRwxSection(section) || isHighEntropySection(section);
}

export function isCommonChaffString(entry: StaticStringEntry): boolean {
  if (typeof entry.isChaff === "boolean") {
    return entry.isChaff;
  }
  const trimmed = entry.value.trim();
  if (trimmed.length < 3) {
    return true;
  }
  return COMMON_CHAFF_PATTERNS.some((pattern) => pattern.test(trimmed));
}

export function filterAndSortSections(
  sections: readonly BinarySectionSummary[],
  query: string,
  sortBy: SectionSortKey,
  onlyFlagged: boolean,
): BinarySectionSummary[] {
  const needle = query.trim().toLowerCase();
  const filtered = sections.filter((sec) => {
    if (onlyFlagged && !isFlaggedSection(sec)) {
      return false;
    }
    if (!needle) {
      return true;
    }
    return (
      sec.name.toLowerCase().includes(needle) ||
      sec.permissions.toLowerCase().includes(needle) ||
      (sec.virtualAddress?.toLowerCase().includes(needle) ?? false)
    );
  });

  return [...filtered].sort((a, b) => {
    switch (sortBy) {
      case "entropy":
        return b.entropy - a.entropy || a.name.localeCompare(b.name);
      case "size":
        return b.sizeBytes - a.sizeBytes || a.name.localeCompare(b.name);
      case "name":
        return a.name.localeCompare(b.name);
      default: {
        const _exhaustive: never = sortBy;
        void _exhaustive;
        return 0;
      }
    }
  });
}

export function filterStaticStrings(
  entries: readonly StaticStringEntry[],
  query: string,
  hideChaff: boolean,
): StaticStringEntry[] {
  const needle = query.trim().toLowerCase();
  return entries.filter((entry) => {
    if (hideChaff && isCommonChaffString(entry)) {
      return false;
    }
    if (!needle) {
      return true;
    }
    return (
      entry.value.toLowerCase().includes(needle) ||
      entry.kind.toLowerCase().includes(needle) ||
      (entry.section?.toLowerCase().includes(needle) ?? false) ||
      (entry.offset?.toLowerCase().includes(needle) ?? false) ||
      (entry.xorKey?.toLowerCase().includes(needle) ?? false)
    );
  });
}

export function formatByteSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) {
    return "0 B";
  }
  if (bytes < 1024) {
    return `${Math.round(bytes)} B`;
  }
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(1)} KiB`;
  }
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

export async function copyTextToClipboard(
  text: string,
  onCopyText?: (text: string) => Promise<void> | void,
): Promise<boolean> {
  try {
    if (onCopyText) {
      await onCopyText(text);
      return true;
    }
    if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

function getVerdictBadgeVariant(verdict: CvePatchVerdict): "ok" | "info" | "danger" | "warn" {
  switch (verdict) {
    case "PatchedByVersion":
      return "ok";
    case "PatchedByGuard":
      return "info";
    case "Vulnerable":
      return "danger";
    case "Inconclusive":
      return "warn";
    default: {
      const _exhaustive: never = verdict;
      void _exhaustive;
      return "warn";
    }
  }
}

export function StaticReTriagePane({
  report,
  locale = "en",
  initialTab = "sections",
  initialSectionQuery = "",
  initialSectionSort = "entropy",
  initialOnlyFlaggedSections = false,
  initialStringQuery = "",
  initialHideChaff = true,
  onCopyText,
}: StaticReTriagePaneProps) {
  const [activeTab, setActiveTab] = useState<StaticReTriageTab>(initialTab);
  const [sectionQuery, setSectionQuery] = useState(initialSectionQuery);
  const [sectionSort, setSectionSort] = useState<SectionSortKey>(initialSectionSort);
  const [onlyFlaggedSections, setOnlyFlaggedSections] = useState(initialOnlyFlaggedSections);
  const [stringQuery, setStringQuery] = useState(initialStringQuery);
  const [hideChaff, setHideChaff] = useState(initialHideChaff);
  const [copiedTarget, setCopiedTarget] = useState<"sha256" | "yara" | "blake3" | null>(null);
  const copyTimerRef = useRef<number | null>(null);
  const mountedRef = useRef(true);
  const tabRefs = useRef<Partial<Record<StaticReTriageTab, HTMLButtonElement | null>>>({});

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (copyTimerRef.current !== null && typeof window !== "undefined") {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const handleCopy = async (target: "sha256" | "yara" | "blake3", value: string) => {
    const ok = await copyTextToClipboard(value, onCopyText);
    if (!ok || !mountedRef.current) {
      return;
    }
    setCopiedTarget(target);
    if (typeof window !== "undefined") {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = window.setTimeout(() => {
        if (!mountedRef.current) {
          return;
        }
        setCopiedTarget((prev) => (prev === target ? null : prev));
        copyTimerRef.current = null;
      }, 1500);
    }
  };

  const flaggedSections = useMemo(
    () => (report ? report.sections.filter(isFlaggedSection) : []),
    [report],
  );

  const visibleSections = useMemo(
    () =>
      report
        ? filterAndSortSections(report.sections, sectionQuery, sectionSort, onlyFlaggedSections)
        : [],
    [report, sectionQuery, sectionSort, onlyFlaggedSections],
  );

  const visibleImports = useMemo(() => {
    if (!report) {
      return [];
    }
    const needle = sectionQuery.trim().toLowerCase();
    if (!needle) {
      return report.imports;
    }
    return report.imports.filter((sym) => sym.toLowerCase().includes(needle));
  }, [report, sectionQuery]);

  const visibleStrings = useMemo(
    () => (report ? filterStaticStrings(report.strings, stringQuery, hideChaff) : []),
    [report, stringQuery, hideChaff],
  );

  if (!report) {
    return (
      <section
        className="wb-pane"
        style={{ flex: 1 }}
        aria-label={t(locale, "staticRe.title")}
        data-static-re-pane="empty"
      >
        <div className="wb-toolbar">
          <div className="wb-toolbar-group">
            <CodeSquareIcon size={14} aria-hidden="true" />
            <span style={{ fontWeight: 600, color: "var(--ink-bright)" }}>
              {t(locale, "staticRe.title")}
            </span>
          </div>
          <RuneBadge variant="info" mono>
            <LockKeyholeIcon size={11} aria-hidden="true" /> {t(locale, "staticRe.offlineBadge")}
          </RuneBadge>
        </div>
        <div className="wb-empty">
          <strong>{t(locale, "staticRe.emptyTitle")}</strong>
          <span>{t(locale, "staticRe.emptyDesc")}</span>
        </div>
      </section>
    );
  }

  const mitigationItems: ReadonlyArray<{
    key: keyof BinaryMitigationFlags;
    label: string;
    enabled: boolean;
  }> = [
    { key: "nx", label: t(locale, "staticRe.mitigation.nx"), enabled: report.mitigations.nx },
    { key: "pie", label: t(locale, "staticRe.mitigation.pie"), enabled: report.mitigations.pie },
    {
      key: "fullRelro",
      label: t(locale, "staticRe.mitigation.fullRelro"),
      enabled: report.mitigations.fullRelro,
    },
    {
      key: "stackCanary",
      label: t(locale, "staticRe.mitigation.canary"),
      enabled: report.mitigations.stackCanary,
    },
    { key: "aslr", label: t(locale, "staticRe.mitigation.aslr"), enabled: report.mitigations.aslr },
    {
      key: "signed",
      label: t(locale, "staticRe.mitigation.signed"),
      enabled: report.mitigations.signed,
    },
  ];

  const tabs: ReadonlyArray<{ id: StaticReTriageTab; label: string; count?: number }> = [
    { id: "sections", label: t(locale, "staticRe.tab.sections"), count: report.sections.length },
    { id: "strings", label: t(locale, "staticRe.tab.strings"), count: report.strings.length },
    { id: "yara", label: t(locale, "staticRe.tab.yara") },
    { id: "cves", label: t(locale, "staticRe.tab.cves"), count: report.cvePatchRows.length },
    { id: "llm_packet", label: t(locale, "staticRe.tab.llmPacket") },
  ];

  return (
    <section
      className="wb-pane"
      style={{ flex: 1, display: "flex", flexDirection: "column", minHeight: 0 }}
      aria-label={t(locale, "staticRe.title")}
      data-static-re-pane="loaded"
    >
      {/* Header & file identity bar */}
      <header
        className="wb-toolbar"
        style={{
          flexWrap: "wrap",
          gap: "var(--space-xs)",
          height: "auto",
          padding: "var(--space-xs) var(--space-sm)",
        }}
      >
        <div className="wb-toolbar-group" style={{ flexWrap: "wrap", gap: "var(--space-xs)" }}>
          <CodeSquareIcon size={15} aria-hidden="true" />
          <strong style={{ color: "var(--ink-bright)", fontSize: "var(--text-sm)" }}>
            {report.fileName}
          </strong>
          <RuneBadge variant="accent" mono>
            {report.format}
          </RuneBadge>
          <RuneBadge variant="subtle" mono>
            {t(locale, "staticRe.arch")}: {report.architecture}
          </RuneBadge>
          <RuneBadge
            variant={report.overallEntropy >= HIGH_ENTROPY_THRESHOLD ? "warn" : "neutral"}
            mono
          >
            {t(locale, "staticRe.entropy")}: {report.overallEntropy.toFixed(2)}
          </RuneBadge>
          {typeof report.fileSizeBytes === "number" && (
            <RuneBadge variant="subtle" mono>
              {t(locale, "staticRe.size")}: {formatByteSize(report.fileSizeBytes)}
            </RuneBadge>
          )}
        </div>

        <div className="wb-toolbar-group" style={{ flexWrap: "wrap", gap: "var(--space-xs)" }}>
          <span
            style={{
              display: "inline-flex",
              alignItems: "center",
              gap: "var(--space-2xs)",
              fontSize: "var(--text-2xs)",
              color: "var(--ink-secondary)",
            }}
          >
            <span>{t(locale, "staticRe.sha256")}:</span>
            <code
              className="mono"
              data-testid="sha256-digest"
              style={{
                color: "var(--ink-primary)",
                background: "var(--surface-code)",
                padding: "2px 6px",
                borderRadius: "var(--radius-xs)",
              }}
            >
              {report.sha256}
            </code>
            <button
              type="button"
              className="wb-btn wb-btn-xs wb-btn-ghost"
              aria-label={t(locale, "staticRe.copySha256")}
              onClick={() => void handleCopy("sha256", report.sha256)}
            >
              {copiedTarget === "sha256" ? (
                <>
                  <CheckIcon size={12} aria-hidden="true" /> {t(locale, "staticRe.copied")}
                </>
              ) : (
                <>
                  <CopyIcon size={12} aria-hidden="true" /> {t(locale, "action.copy")}
                </>
              )}
            </button>
          </span>
          <RuneBadge variant="info" mono>
            <LockKeyholeIcon size={11} aria-hidden="true" /> {t(locale, "staticRe.offlineBadge")}
          </RuneBadge>
        </div>
      </header>

      {/* Binary Hardening Mitigations bar */}
      <section
        aria-label={t(locale, "staticRe.mitigations")}
        style={{
          display: "flex",
          flexWrap: "wrap",
          alignItems: "center",
          gap: "var(--space-xs)",
          padding: "var(--space-xs) var(--space-sm)",
          borderBottom: "1px solid var(--border-subtle)",
          background: "var(--surface-subtle)",
        }}
      >
        <span
          style={{
            fontSize: "var(--text-2xs)",
            fontWeight: 600,
            color: "var(--ink-secondary)",
            marginRight: "var(--space-2xs)",
          }}
        >
          {t(locale, "staticRe.mitigations")}:
        </span>
        {mitigationItems.map((item) => {
          const statusLabel = item.enabled
            ? t(locale, "staticRe.mitigation.enabled")
            : t(locale, "staticRe.mitigation.missing");
          return (
            <span
              key={item.key}
              data-mitigation={item.key}
              data-enabled={item.enabled ? "true" : "false"}
            >
              <RuneBadge variant={item.enabled ? "ok" : "danger"} mono>
                {item.enabled ? (
                  <ShieldCheckIcon size={11} aria-hidden="true" />
                ) : (
                  <ShieldWarningIcon size={11} aria-hidden="true" />
                )}{" "}
                {item.label}: {statusLabel}
              </RuneBadge>
            </span>
          );
        })}
      </section>

      {/* High-Priority Security Alerts */}
      {(flaggedSections.length > 0 || report.llmInjectionAlerts.length > 0) && (
        <div
          style={{
            display: "flex",
            flexDirection: "column",
            gap: "var(--space-xs)",
            padding: "var(--space-xs) var(--space-sm)",
            borderBottom: "1px solid var(--border-subtle)",
          }}
        >
          {flaggedSections.length > 0 && (
            <div className="rune-callout warn" role="alert" data-alert-kind="rwx-entropy">
              <span className="rune-callout-rule" aria-hidden="true" />
              <div className="rune-callout-body">
                <div className="rune-callout-head">
                  <div className="rune-callout-title-row">
                    <ShieldWarningIcon size={15} className="rune-callout-icon" aria-hidden="true" />
                    <span className="rune-callout-title">
                      {t(locale, "staticRe.alert.rwxTitle")}
                    </span>
                  </div>
                </div>
                <div
                  style={{
                    display: "flex",
                    flexWrap: "wrap",
                    gap: "var(--space-2xs)",
                    marginTop: "var(--space-2xs)",
                  }}
                >
                  {flaggedSections.map((sec) => (
                    <RuneBadge
                      key={`${sec.name}-${sec.permissions}`}
                      variant={isRwxSection(sec) ? "danger" : "warn"}
                      mono
                    >
                      {sec.name} ({sec.permissions})
                      {isRwxSection(sec) ? ` · ${t(locale, "staticRe.alert.rwxTag")}` : ""}
                      {isHighEntropySection(sec)
                        ? ` · ${t(locale, "staticRe.alert.highEntropyTag")} ${sec.entropy.toFixed(2)}`
                        : ""}
                    </RuneBadge>
                  ))}
                </div>
              </div>
            </div>
          )}

          {report.llmInjectionAlerts.length > 0 && (
            <div className="rune-callout danger" role="alert" data-alert-kind="llm-injection">
              <span className="rune-callout-rule" aria-hidden="true" />
              <div className="rune-callout-body">
                <div className="rune-callout-head">
                  <div className="rune-callout-title-row">
                    <ShieldWarningIcon size={15} className="rune-callout-icon" aria-hidden="true" />
                    <span className="rune-callout-title">
                      {t(locale, "staticRe.alert.llmInjectionTitle")} (
                      {report.llmInjectionAlerts.length})
                    </span>
                  </div>
                </div>
                <div className="rune-callout-desc">
                  {t(locale, "staticRe.alert.llmInjectionDesc")}
                </div>
                <div
                  style={{
                    display: "flex",
                    flexDirection: "column",
                    gap: "var(--space-2xs)",
                    marginTop: "var(--space-2xs)",
                  }}
                >
                  {report.llmInjectionAlerts.map((alert) => (
                    <div
                      key={
                        alert.id ?? `${alert.offset}-${alert.source}-${alert.snippet.slice(0, 24)}`
                      }
                      data-llm-injection-item="true"
                      style={{
                        padding: "var(--space-2xs) var(--space-xs)",
                        borderRadius: "var(--radius-xs)",
                        border: "1px solid var(--sem-err-border)",
                        background: "var(--surface-code)",
                      }}
                    >
                      <div
                        style={{
                          display: "flex",
                          flexWrap: "wrap",
                          gap: "var(--space-xs)",
                          fontSize: "var(--text-2xs)",
                          color: "var(--ink-secondary)",
                          marginBottom: "2px",
                        }}
                      >
                        <span className="mono">
                          {t(locale, "staticRe.alert.offset")}: {alert.offset}
                        </span>
                        <span>
                          {t(locale, "staticRe.alert.source")}: {alert.source}
                        </span>
                        {alert.rule && (
                          <RuneBadge variant="danger" mono>
                            {alert.rule}
                          </RuneBadge>
                        )}
                      </div>
                      <pre
                        style={{
                          margin: 0,
                          whiteSpace: "pre-wrap",
                          wordBreak: "break-word",
                          fontSize: "var(--text-2xs)",
                          color: "var(--ink-primary)",
                        }}
                      >
                        <code className="mono">{alert.snippet}</code>
                      </pre>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Interactive Tab Bar */}
      <div className="wb-toolbar" style={{ borderBottom: "1px solid var(--border-subtle)" }}>
        <div role="tablist" aria-label={t(locale, "staticRe.title")} className="wb-seg">
          {tabs.map((tab) => (
            <button
              key={tab.id}
              ref={(el) => {
                tabRefs.current[tab.id] = el;
              }}
              id={`static-re-tab-${tab.id}`}
              type="button"
              role="tab"
              aria-selected={activeTab === tab.id}
              aria-controls={`static-re-panel-${tab.id}`}
              tabIndex={activeTab === tab.id ? 0 : -1}
              className={`wb-seg-btn ${activeTab === tab.id ? "active" : ""}`}
              onClick={() => setActiveTab(tab.id)}
              onKeyDown={(e) => {
                const next = getNextStaticReTab(tab.id, e.key);
                if (next) {
                  e.preventDefault();
                  setActiveTab(next);
                  tabRefs.current[next]?.focus();
                }
              }}
            >
              {tab.label}
              {typeof tab.count === "number" ? ` (${tab.count})` : ""}
            </button>
          ))}
        </div>
      </div>

      {/* Tab Panels */}
      <div
        id={`static-re-panel-${activeTab}`}
        role="tabpanel"
        aria-labelledby={`static-re-tab-${activeTab}`}
        className="wb-scroll"
        style={{ flex: 1, padding: "var(--space-sm)" }}
      >
        {activeTab === "sections" && (
          <div style={{ display: "flex", flexDirection: "column", gap: "var(--space-sm)" }}>
            <div className="wb-toolbar-group" style={{ flexWrap: "wrap", gap: "var(--space-xs)" }}>
              <label
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  gap: "var(--space-2xs)",
                  flex: "1 1 220px",
                }}
              >
                <MagnifierIcon size={13} aria-hidden="true" />
                <input
                  type="search"
                  className="wb-input"
                  aria-label={t(locale, "staticRe.sections.filterPlaceholder")}
                  placeholder={t(locale, "staticRe.sections.filterPlaceholder")}
                  value={sectionQuery}
                  onChange={(e) => setSectionQuery(e.target.value)}
                  style={{ width: "100%" }}
                />
              </label>

              <select
                className="wb-select"
                aria-label={t(locale, "staticRe.sections.sortBy")}
                value={sectionSort}
                onChange={(e) => {
                  const val = e.target.value;
                  if (val === "entropy" || val === "size" || val === "name") {
                    setSectionSort(val);
                  }
                }}
              >
                <option value="entropy">{t(locale, "staticRe.sections.sortEntropy")}</option>
                <option value="size">{t(locale, "staticRe.sections.sortSize")}</option>
                <option value="name">{t(locale, "staticRe.sections.sortName")}</option>
              </select>

              <button
                type="button"
                aria-pressed={onlyFlaggedSections}
                className={`pro-chip ${onlyFlaggedSections ? "active" : ""}`}
                onClick={() => setOnlyFlaggedSections((v) => !v)}
              >
                {t(locale, "staticRe.sections.onlyFlagged")}
              </button>
            </div>

            {visibleSections.length === 0 ? (
              <div className="wb-empty">
                <span>{t(locale, "staticRe.sections.empty")}</span>
              </div>
            ) : (
              <table className="wb-table">
                <thead>
                  <tr>
                    <th>{t(locale, "staticRe.sections.colName")}</th>
                    <th>{t(locale, "staticRe.sections.colPerms")}</th>
                    <th>{t(locale, "staticRe.sections.colSize")}</th>
                    <th>{t(locale, "staticRe.sections.colEntropy")}</th>
                    <th>{t(locale, "staticRe.sections.colFlags")}</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleSections.map((sec) => {
                    const rwx = isRwxSection(sec);
                    const highEnt = isHighEntropySection(sec);
                    const entropyVal = Number(sec.entropy.toFixed(2));
                    return (
                      <tr key={`${sec.name}-${sec.virtualAddress ?? sec.sizeBytes}`}>
                        <td className="mono" style={{ fontWeight: 500 }}>
                          {sec.name}
                          {sec.virtualAddress && (
                            <span
                              style={{
                                marginLeft: "var(--space-2xs)",
                                fontSize: "var(--text-2xs)",
                                color: "var(--ink-muted)",
                              }}
                            >
                              {sec.virtualAddress}
                            </span>
                          )}
                        </td>
                        <td className="mono">{sec.permissions}</td>
                        <td className="mono">{formatByteSize(sec.sizeBytes)}</td>
                        <td style={{ minWidth: 140 }}>
                          <div
                            style={{
                              display: "flex",
                              alignItems: "center",
                              gap: "var(--space-xs)",
                            }}
                          >
                            <span className="mono" style={{ width: 38 }}>
                              {sec.entropy.toFixed(2)}
                            </span>
                            <meter
                              aria-label={`${sec.name} ${t(locale, "staticRe.entropy")}`}
                              min={0}
                              max={8}
                              low={4}
                              high={HIGH_ENTROPY_THRESHOLD}
                              optimum={3}
                              value={entropyVal}
                              style={{ flex: 1, height: 8 }}
                            >
                              {sec.entropy.toFixed(2)} / 8.00
                            </meter>
                          </div>
                        </td>
                        <td>
                          <div
                            style={{ display: "flex", flexWrap: "wrap", gap: "var(--space-2xs)" }}
                          >
                            {rwx && (
                              <RuneBadge variant="danger" mono>
                                {t(locale, "staticRe.alert.rwxTag")}
                              </RuneBadge>
                            )}
                            {highEnt && (
                              <RuneBadge variant="warn" mono>
                                {t(locale, "staticRe.alert.highEntropyTag")}
                              </RuneBadge>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}

            <div style={{ display: "flex", flexDirection: "column", gap: "var(--space-2xs)" }}>
              <strong style={{ fontSize: "var(--text-xs)", color: "var(--ink-secondary)" }}>
                {t(locale, "staticRe.sections.importsHeading")} ({visibleImports.length})
              </strong>
              <div style={{ display: "flex", flexWrap: "wrap", gap: "var(--space-2xs)" }}>
                {visibleImports.map((sym) => (
                  <RuneBadge key={sym} variant="subtle" mono>
                    {sym}
                  </RuneBadge>
                ))}
              </div>
            </div>
          </div>
        )}

        {activeTab === "strings" && (
          <div style={{ display: "flex", flexDirection: "column", gap: "var(--space-sm)" }}>
            <div className="wb-toolbar-group" style={{ flexWrap: "wrap", gap: "var(--space-xs)" }}>
              <label
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  gap: "var(--space-2xs)",
                  flex: "1 1 240px",
                }}
              >
                <MagnifierIcon size={13} aria-hidden="true" />
                <input
                  type="search"
                  className="wb-input"
                  aria-label={t(locale, "staticRe.strings.searchPlaceholder")}
                  placeholder={t(locale, "staticRe.strings.searchPlaceholder")}
                  value={stringQuery}
                  onChange={(e) => setStringQuery(e.target.value)}
                  style={{ width: "100%" }}
                />
              </label>

              <button
                type="button"
                aria-pressed={hideChaff}
                className={`pro-chip ${hideChaff ? "active" : ""}`}
                onClick={() => setHideChaff((v) => !v)}
              >
                {t(locale, "staticRe.strings.hideChaff")}
              </button>

              <RuneBadge variant="subtle" mono>
                {t(locale, "staticRe.strings.showing")}: {visibleStrings.length} /{" "}
                {report.strings.length}
              </RuneBadge>
            </div>

            {visibleStrings.length === 0 ? (
              <div className="wb-empty">
                <span>{t(locale, "staticRe.strings.empty")}</span>
              </div>
            ) : (
              <ul
                style={{
                  listStyle: "none",
                  margin: 0,
                  padding: 0,
                  display: "flex",
                  flexDirection: "column",
                  gap: "var(--space-2xs)",
                }}
              >
                {visibleStrings.map((entry) => {
                  const kindLabel =
                    entry.kind === "xor"
                      ? t(locale, "staticRe.strings.kindXor")
                      : entry.kind === "endpoint"
                        ? t(locale, "staticRe.strings.kindEndpoint")
                        : t(locale, "staticRe.strings.kindString");
                  const kindVariant =
                    entry.kind === "xor"
                      ? "warn"
                      : entry.kind === "endpoint"
                        ? "accent"
                        : "neutral";
                  return (
                    <li
                      key={`${entry.kind}-${entry.offset ?? entry.section ?? "na"}-${entry.value.slice(0, 32)}`}
                      data-string-kind={entry.kind}
                      style={{
                        display: "flex",
                        alignItems: "baseline",
                        gap: "var(--space-xs)",
                        padding: "var(--space-2xs) var(--space-xs)",
                        borderRadius: "var(--radius-xs)",
                        border: "1px solid var(--border-subtle)",
                        background: "var(--layer-02)",
                      }}
                    >
                      <RuneBadge variant={kindVariant} mono>
                        {kindLabel}
                      </RuneBadge>
                      {entry.offset && (
                        <span
                          className="mono"
                          style={{ fontSize: "var(--text-2xs)", color: "var(--ink-muted)" }}
                        >
                          {entry.offset}
                        </span>
                      )}
                      {entry.xorKey && (
                        <RuneBadge variant="subtle" mono>
                          key={entry.xorKey}
                        </RuneBadge>
                      )}
                      <code
                        className="mono"
                        style={{
                          fontSize: "var(--text-xs)",
                          color: "var(--ink-primary)",
                          wordBreak: "break-all",
                        }}
                      >
                        {entry.value}
                      </code>
                    </li>
                  );
                })}
              </ul>
            )}
          </div>
        )}

        {activeTab === "yara" && (
          <div style={{ display: "flex", flexDirection: "column", gap: "var(--space-sm)" }}>
            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: "var(--space-xs)",
              }}
            >
              <strong style={{ fontSize: "var(--text-sm)", color: "var(--ink-bright)" }}>
                {t(locale, "staticRe.yara.heading")}
              </strong>
              {report.yaraXRule && (
                <div className="wb-toolbar-group">
                  <button
                    type="button"
                    className="wb-btn wb-btn-xs wb-btn-ghost"
                    aria-label={t(locale, "staticRe.yara.copyRule")}
                    onClick={() => void handleCopy("yara", report.yaraXRule ?? "")}
                  >
                    {copiedTarget === "yara" ? (
                      <>
                        <CheckIcon size={12} aria-hidden="true" /> {t(locale, "staticRe.copied")}
                      </>
                    ) : (
                      <>
                        <CopyIcon size={12} aria-hidden="true" />{" "}
                        {t(locale, "staticRe.yara.copyRule")}
                      </>
                    )}
                  </button>
                  <span role="status" aria-live="polite" style={{ fontSize: "var(--text-2xs)" }}>
                    {copiedTarget === "yara" ? t(locale, "staticRe.copied") : ""}
                  </span>
                </div>
              )}
            </div>

            {report.yaraXRule ? (
              <pre
                data-yara-preview="true"
                style={{
                  margin: 0,
                  padding: "var(--space-sm)",
                  borderRadius: "var(--radius-sm)",
                  border: "1px solid var(--border-subtle)",
                  background: "var(--surface-code)",
                  overflowX: "auto",
                  fontSize: "var(--text-xs)",
                  lineHeight: 1.55,
                  color: "var(--ink-primary)",
                }}
              >
                <code className="mono">{report.yaraXRule}</code>
              </pre>
            ) : (
              <div className="wb-empty">
                <span>{t(locale, "staticRe.yara.empty")}</span>
              </div>
            )}
          </div>
        )}

        {activeTab === "cves" &&
          (report.cvePatchRows.length === 0 ? (
            <div className="wb-empty">
              <span>{t(locale, "staticRe.cves.empty")}</span>
            </div>
          ) : (
            <table className="wb-table">
              <thead>
                <tr>
                  <th>{t(locale, "staticRe.cves.colCve")}</th>
                  <th>{t(locale, "staticRe.cves.colEcosystem")}</th>
                  <th>{t(locale, "staticRe.cves.colPackage")}</th>
                  <th>{t(locale, "staticRe.cves.colInstalled")}</th>
                  <th>{t(locale, "staticRe.cves.colFixed")}</th>
                  <th>{t(locale, "staticRe.cves.colVerdict")}</th>
                </tr>
              </thead>
              <tbody>
                {report.cvePatchRows.map((row) => (
                  <tr key={`${row.cveId}-${row.ecosystem}-${row.packageName}`}>
                    <td className="mono" style={{ fontWeight: 600 }}>
                      {row.cveId}
                      {row.evidence && (
                        <div
                          style={{
                            fontWeight: 400,
                            fontSize: "var(--text-2xs)",
                            color: "var(--ink-secondary)",
                          }}
                        >
                          {row.evidence}
                        </div>
                      )}
                    </td>
                    <td>{row.ecosystem}</td>
                    <td className="mono">{row.packageName}</td>
                    <td className="mono">{row.installedVersion}</td>
                    <td className="mono">{row.fixedVersion ?? "—"}</td>
                    <td>
                      <span data-cve-verdict={row.verdict}>
                        <RuneBadge variant={getVerdictBadgeVariant(row.verdict)} mono>
                          {t(locale, `staticRe.cves.verdict.${row.verdict}`, row.verdict)}
                        </RuneBadge>
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ))}

        {activeTab === "llm_packet" &&
          (report.llmPacketDryRun ? (
            <div
              data-llm-packet-panel="true"
              style={{ display: "flex", flexDirection: "column", gap: "var(--space-sm)" }}
            >
              <strong style={{ fontSize: "var(--text-sm)", color: "var(--ink-bright)" }}>
                {t(locale, "staticRe.llm.heading")}
              </strong>

              <div
                style={{
                  display: "grid",
                  gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))",
                  gap: "var(--space-xs)",
                }}
              >
                <div
                  style={{
                    padding: "var(--space-sm)",
                    borderRadius: "var(--radius-sm)",
                    border: "1px solid var(--border-subtle)",
                    background: "var(--layer-02)",
                  }}
                >
                  <div style={{ fontSize: "var(--text-2xs)", color: "var(--ink-secondary)" }}>
                    {t(locale, "staticRe.llm.packetBytes")}
                  </div>
                  <div className="mono" style={{ fontSize: "var(--text-md)", fontWeight: 600 }}>
                    {report.llmPacketDryRun.packetBytes} B / {report.llmPacketDryRun.budgetBytes} B
                  </div>
                </div>

                <div
                  style={{
                    padding: "var(--space-sm)",
                    borderRadius: "var(--radius-sm)",
                    border: "1px solid var(--border-subtle)",
                    background: "var(--layer-02)",
                  }}
                >
                  <div style={{ fontSize: "var(--text-2xs)", color: "var(--ink-secondary)" }}>
                    {t(locale, "staticRe.llm.redactions")}
                  </div>
                  <div className="mono" style={{ fontSize: "var(--text-md)", fontWeight: 600 }}>
                    {report.llmPacketDryRun.redactionCount}
                  </div>
                </div>

                <div
                  style={{
                    padding: "var(--space-sm)",
                    borderRadius: "var(--radius-sm)",
                    border: "1px solid var(--border-subtle)",
                    background: "var(--layer-02)",
                  }}
                >
                  <div
                    style={{
                      fontSize: "var(--text-2xs)",
                      color: "var(--ink-secondary)",
                      marginBottom: "var(--space-2xs)",
                    }}
                  >
                    {t(locale, "staticRe.llm.truncated")}
                  </div>
                  <RuneBadge variant={report.llmPacketDryRun.truncated ? "warn" : "ok"} mono>
                    <InfoCircleIcon size={11} aria-hidden="true" />{" "}
                    {report.llmPacketDryRun.truncated
                      ? t(locale, "staticRe.llm.truncatedYes")
                      : t(locale, "staticRe.llm.truncatedNo")}
                  </RuneBadge>
                </div>
              </div>

              <div
                style={{
                  padding: "var(--space-sm)",
                  borderRadius: "var(--radius-sm)",
                  border: "1px solid var(--border-subtle)",
                  background: "var(--layer-02)",
                  display: "flex",
                  flexDirection: "column",
                  gap: "var(--space-2xs)",
                }}
              >
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: "var(--space-xs)",
                  }}
                >
                  <span style={{ fontSize: "var(--text-2xs)", color: "var(--ink-secondary)" }}>
                    {t(locale, "staticRe.llm.cacheKey")}
                  </span>
                  <button
                    type="button"
                    className="wb-btn wb-btn-xs wb-btn-ghost"
                    aria-label={t(locale, "staticRe.llm.copyCacheKey")}
                    onClick={() =>
                      void handleCopy("blake3", report.llmPacketDryRun?.blake3CacheKey ?? "")
                    }
                  >
                    {copiedTarget === "blake3" ? (
                      <>
                        <CheckIcon size={12} aria-hidden="true" /> {t(locale, "staticRe.copied")}
                      </>
                    ) : (
                      <>
                        <CopyIcon size={12} aria-hidden="true" /> {t(locale, "action.copy")}
                      </>
                    )}
                  </button>
                </div>
                <code
                  className="mono"
                  data-blake3-key="true"
                  style={{
                    fontSize: "var(--text-xs)",
                    color: "var(--ink-primary)",
                    wordBreak: "break-all",
                  }}
                >
                  {report.llmPacketDryRun.blake3CacheKey}
                </code>
              </div>
            </div>
          ) : (
            <div className="wb-empty">
              <span>{t(locale, "staticRe.llm.empty")}</span>
            </div>
          ))}
      </div>
    </section>
  );
}
