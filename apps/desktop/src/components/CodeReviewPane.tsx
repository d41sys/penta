import { type FormEvent, useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { UiLocale } from "../lib/appearance";
import { type I18nKey, tr } from "../lib/i18n";
import { CODE_REVIEW_IPC, type CodeReviewIpcClient } from "../lib/ipc";
import type {
  CodeReviewAnnotationInput,
  CodeReviewAnnotationRecord,
  CodeReviewAnnotationSeverity,
  CodeReviewCoverageSummary,
  CodeReviewDiff,
  CodeReviewFileRecord,
  CodeReviewStatus,
  DiffLine,
  FileChangeKind,
  FileDiff,
  HotspotCategory,
  HotspotScore,
  SecurityHotspot,
} from "../lib/types";
import {
  AddIcon,
  CloseIcon,
  CodeSquareIcon,
  GitDiffIcon,
  LockKeyholeIcon,
  RefreshIcon,
  ShieldWarningIcon,
  TrashBinMinimalisticIcon,
} from "./PentaIcons";
import { RuneBadge, RuneCallout, RuneKeybind } from "./RunePrimitives";

export type CodeReviewStatusFilter = "all" | CodeReviewStatus;
export type CodeReviewViewMode = "diff" | "source";
export type CodeReviewAnnotationCategory = "general" | HotspotCategory;

export const CODE_REVIEW_STATUS_ORDER: readonly CodeReviewStatus[] = [
  "unreviewed",
  "in_review",
  "clean",
  "flagged",
];

export const CODE_REVIEW_FILTER_ORDER: readonly CodeReviewStatusFilter[] = [
  "all",
  "flagged",
  "in_review",
  "unreviewed",
  "clean",
];

export const HOTSPOT_CATEGORY_ORDER: readonly HotspotCategory[] = [
  "auth_rbac",
  "route_handler",
  "crypto",
  "sql_sink",
  "shell_sink",
  "deserialization",
  "iac",
  "dependency",
  "secret_pattern",
];

export const ANNOTATION_CATEGORY_ORDER: readonly CodeReviewAnnotationCategory[] = [
  "general",
  ...HOTSPOT_CATEGORY_ORDER,
];

export const ANNOTATION_SEVERITY_ORDER: readonly CodeReviewAnnotationSeverity[] = [
  "critical",
  "high",
  "medium",
  "low",
  "info",
];

export interface CodeReviewFileRow {
  file_path: string;
  status: CodeReviewStatus;
  hotspot_score: number;
  hotspot_categories: HotspotCategory[];
  hotspots: SecurityHotspot[];
  diff: FileDiff | null;
  annotation_count: number;
  updated_at_ms: number;
}

export interface CodeReviewSessionSnapshot {
  repoPath: string;
  diff: CodeReviewDiff | null;
  hotspots: HotspotScore[];
  fileRecords: CodeReviewFileRecord[];
  annotations: CodeReviewAnnotationRecord[];
  summary: CodeReviewCoverageSummary;
}

export interface CodeReviewKeyboardEventLike {
  key: string;
  defaultPrevented?: boolean;
  metaKey?: boolean;
  ctrlKey?: boolean;
  altKey?: boolean;
  target?: unknown;
}

export type CodeReviewKeyAction =
  | { kind: "navigate"; delta: 1 | -1 }
  | { kind: "set_status"; status: CodeReviewStatus }
  | { kind: "close_composer" };

export interface CodeReviewPaneProps {
  locale?: UiLocale;
  isActive?: boolean;
  initialRepoPath?: string;
  initialBaseRef?: string;
  initialHeadRef?: string;
  initialDiff?: CodeReviewDiff | null;
  initialHotspots?: HotspotScore[];
  initialFileRecords?: CodeReviewFileRecord[];
  initialAnnotations?: CodeReviewAnnotationRecord[];
  initialSourceByFile?: Record<string, string>;
  initialSelectedFile?: string | null;
  initialStatusFilter?: CodeReviewStatusFilter;
  initialViewMode?: CodeReviewViewMode;
  initialComposerLine?: number | null;
  initialErrorMessage?: string | null;
  ipc?: CodeReviewIpcClient;
  onStatusChanged?: (record: CodeReviewFileRecord) => void;
  onAnnotationCreated?: (record: CodeReviewAnnotationRecord) => void;
  onAnnotationDeleted?: (id: string) => void;
}

const STATUS_PRIORITY: Record<CodeReviewStatus, number> = {
  flagged: 0,
  in_review: 1,
  unreviewed: 2,
  clean: 3,
};

export function getStatusLabel(locale: UiLocale, status: CodeReviewStatus): string {
  switch (status) {
    case "unreviewed":
      return tr(locale, "codeReview.status.unreviewed");
    case "in_review":
      return tr(locale, "codeReview.status.in_review");
    case "clean":
      return tr(locale, "codeReview.status.clean");
    case "flagged":
      return tr(locale, "codeReview.status.flagged");
    default: {
      const _exhaustive: never = status;
      void _exhaustive;
      return tr(locale, "codeReview.status.unreviewed");
    }
  }
}

export function getFilterLabel(locale: UiLocale, filter: CodeReviewStatusFilter): string {
  if (filter === "all") {
    return tr(locale, "codeReview.status.all");
  }
  return getStatusLabel(locale, filter);
}

export function getStatusBadgeVariant(
  status: CodeReviewStatus,
): "subtle" | "warn" | "ok" | "danger" {
  switch (status) {
    case "unreviewed":
      return "subtle";
    case "in_review":
      return "warn";
    case "clean":
      return "ok";
    case "flagged":
      return "danger";
    default: {
      const _exhaustive: never = status;
      void _exhaustive;
      return "subtle";
    }
  }
}

export function getHotspotScoreBadgeVariant(score: number): "subtle" | "info" | "warn" | "danger" {
  if (score >= 75) {
    return "danger";
  }
  if (score >= 45) {
    return "warn";
  }
  if (score > 0) {
    return "info";
  }
  return "subtle";
}

export function getSeverityBadgeVariant(
  severity: CodeReviewAnnotationSeverity,
): "danger" | "warn" | "info" | "subtle" {
  switch (severity) {
    case "critical":
    case "high":
      return "danger";
    case "medium":
      return "warn";
    case "low":
      return "info";
    case "info":
      return "subtle";
    default: {
      const _exhaustive: never = severity;
      void _exhaustive;
      return "subtle";
    }
  }
}

export function getSeverityLabel(locale: UiLocale, severity: CodeReviewAnnotationSeverity): string {
  switch (severity) {
    case "critical":
      return tr(locale, "severity.critical");
    case "high":
      return tr(locale, "severity.high");
    case "medium":
      return tr(locale, "severity.medium");
    case "low":
      return tr(locale, "severity.low");
    case "info":
      return tr(locale, "severity.info");
    default: {
      const _exhaustive: never = severity;
      void _exhaustive;
      return tr(locale, "severity.medium");
    }
  }
}

export function getHotspotCategoryLabel(locale: UiLocale, category: HotspotCategory): string {
  switch (category) {
    case "auth_rbac":
      return tr(locale, "codeReview.category.auth_rbac");
    case "route_handler":
      return tr(locale, "codeReview.category.route_handler");
    case "crypto":
      return tr(locale, "codeReview.category.crypto");
    case "sql_sink":
      return tr(locale, "codeReview.category.sql_sink");
    case "shell_sink":
      return tr(locale, "codeReview.category.shell_sink");
    case "deserialization":
      return tr(locale, "codeReview.category.deserialization");
    case "iac":
      return tr(locale, "codeReview.category.iac");
    case "dependency":
      return tr(locale, "codeReview.category.dependency");
    case "secret_pattern":
      return tr(locale, "codeReview.category.secret_pattern");
    default: {
      const _exhaustive: never = category;
      void _exhaustive;
      return tr(locale, "codeReview.category.general");
    }
  }
}

export function getAnnotationCategoryLabel(locale: UiLocale, category: string): string {
  const key = `codeReview.category.${category}` as I18nKey;
  if (category === "general") {
    return tr(locale, "codeReview.category.general");
  }
  for (const known of HOTSPOT_CATEGORY_ORDER) {
    if (known === category) {
      return getHotspotCategoryLabel(locale, known);
    }
  }
  return tr(locale, key, category);
}

export function getChangeKindLabel(locale: UiLocale, kind: FileChangeKind): string {
  switch (kind) {
    case "added":
      return tr(locale, "codeReview.changeKind.added");
    case "modified":
      return tr(locale, "codeReview.changeKind.modified");
    case "deleted":
      return tr(locale, "codeReview.changeKind.deleted");
    case "renamed":
      return tr(locale, "codeReview.changeKind.renamed");
    default: {
      const _exhaustive: never = kind;
      void _exhaustive;
      return tr(locale, "codeReview.changeKind.modified");
    }
  }
}

function isHotspotCategory(value: string): value is HotspotCategory {
  return (HOTSPOT_CATEGORY_ORDER as readonly string[]).includes(value);
}

function isAnnotationSeverity(value: string): value is CodeReviewAnnotationSeverity {
  return (ANNOTATION_SEVERITY_ORDER as readonly string[]).includes(value);
}

export function buildRankedFileRows(
  diff: CodeReviewDiff | null,
  hotspots: readonly HotspotScore[],
  fileRecords: readonly CodeReviewFileRecord[],
  annotations: readonly CodeReviewAnnotationRecord[],
): CodeReviewFileRow[] {
  const diffByPath = new Map<string, FileDiff>();
  if (diff) {
    for (const file of diff.files) {
      diffByPath.set(file.path, file);
    }
  }

  const hotspotByPath = new Map<string, HotspotScore>();
  for (const item of hotspots) {
    hotspotByPath.set(item.file_path, item);
  }

  const recordByPath = new Map<string, CodeReviewFileRecord>();
  for (const rec of fileRecords) {
    recordByPath.set(rec.file_path, rec);
  }

  const annotationCounts = new Map<string, number>();
  for (const ann of annotations) {
    annotationCounts.set(ann.file_path, (annotationCounts.get(ann.file_path) ?? 0) + 1);
  }

  const allPaths = new Set<string>([
    ...diffByPath.keys(),
    ...hotspotByPath.keys(),
    ...recordByPath.keys(),
  ]);

  const rows: CodeReviewFileRow[] = [];
  for (const filePath of allPaths) {
    const fileDiff = diffByPath.get(filePath) ?? null;
    const hotspot = hotspotByPath.get(filePath);
    const record = recordByPath.get(filePath);
    const categories = hotspot?.categories ?? record?.hotspot_categories ?? [];
    const score = hotspot?.score ?? record?.hotspot_score ?? 0;

    rows.push({
      file_path: filePath,
      status: record?.status ?? "unreviewed",
      hotspot_score: score,
      hotspot_categories: categories,
      hotspots: hotspot?.hotspots ?? [],
      diff: fileDiff,
      annotation_count: annotationCounts.get(filePath) ?? 0,
      updated_at_ms: record?.updated_at_ms ?? 0,
    });
  }

  rows.sort((a, b) => {
    if (b.hotspot_score !== a.hotspot_score) {
      return b.hotspot_score - a.hotspot_score;
    }
    if (b.hotspots.length !== a.hotspots.length) {
      return b.hotspots.length - a.hotspots.length;
    }
    const statusDelta = STATUS_PRIORITY[a.status] - STATUS_PRIORITY[b.status];
    if (statusDelta !== 0) {
      return statusDelta;
    }
    return a.file_path.localeCompare(b.file_path);
  });

  return rows;
}

export function filterCodeReviewFiles(
  rows: readonly CodeReviewFileRow[],
  filter: CodeReviewStatusFilter,
): CodeReviewFileRow[] {
  if (filter === "all") {
    return [...rows];
  }
  return rows.filter((row) => row.status === filter);
}

export function computeCoverageSummary(
  rows: readonly CodeReviewFileRow[],
  annotations: readonly CodeReviewAnnotationRecord[],
): CodeReviewCoverageSummary {
  let unreviewed = 0;
  let inReview = 0;
  let clean = 0;
  let flagged = 0;
  let highestHotspotScore = 0;

  for (const row of rows) {
    if (row.hotspot_score > highestHotspotScore) {
      highestHotspotScore = row.hotspot_score;
    }
    switch (row.status) {
      case "unreviewed":
        unreviewed += 1;
        break;
      case "in_review":
        inReview += 1;
        break;
      case "clean":
        clean += 1;
        break;
      case "flagged":
        flagged += 1;
        break;
      default: {
        const _exhaustive: never = row.status;
        void _exhaustive;
      }
    }
  }

  return {
    total_files: rows.length,
    unreviewed,
    in_review: inReview,
    clean,
    flagged,
    total_annotations: annotations.length,
    highest_hotspot_score: highestHotspotScore,
  };
}

export function computeCoveragePercent(summary: CodeReviewCoverageSummary): number {
  if (summary.total_files <= 0) {
    return 0;
  }
  const completed = summary.clean + summary.flagged;
  return Math.round((completed / summary.total_files) * 100);
}

export function isEditableKeyboardTarget(target: unknown): boolean {
  if (!target || typeof target !== "object") {
    return false;
  }
  if ("tagName" in target && typeof target.tagName === "string") {
    const tag = target.tagName.toUpperCase();
    if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") {
      return true;
    }
  }
  if ("isContentEditable" in target && target.isContentEditable === true) {
    return true;
  }
  if ("contentEditable" in target && typeof target.contentEditable === "string") {
    const editable = target.contentEditable.toLowerCase();
    if (editable === "true" || editable === "" || editable === "plaintext-only") {
      return true;
    }
  }
  return false;
}

export function resolveCodeReviewKeyAction(
  event: CodeReviewKeyboardEventLike,
  options: { isActive: boolean; hasSelectedFile: boolean },
): CodeReviewKeyAction | null {
  if (!options.isActive) {
    return null;
  }
  if (event.defaultPrevented) {
    return null;
  }
  if (event.metaKey || event.ctrlKey || event.altKey) {
    return null;
  }
  if (isEditableKeyboardTarget(event.target)) {
    return null;
  }

  switch (event.key) {
    case "j":
    case "J":
    case "ArrowDown":
      return { kind: "navigate", delta: 1 };
    case "k":
    case "K":
    case "ArrowUp":
      return { kind: "navigate", delta: -1 };
    case "1":
      return options.hasSelectedFile ? { kind: "set_status", status: "unreviewed" } : null;
    case "2":
      return options.hasSelectedFile ? { kind: "set_status", status: "in_review" } : null;
    case "3":
      return options.hasSelectedFile ? { kind: "set_status", status: "clean" } : null;
    case "4":
      return options.hasSelectedFile ? { kind: "set_status", status: "flagged" } : null;
    case "Escape":
      return { kind: "close_composer" };
    default:
      return null;
  }
}

export function getNextSelectedFilePath(
  visibleFiles: readonly CodeReviewFileRow[],
  currentFilePath: string | null,
  delta: 1 | -1,
): string | null {
  if (visibleFiles.length === 0) {
    return null;
  }
  const idx = currentFilePath
    ? visibleFiles.findIndex((row) => row.file_path === currentFilePath)
    : -1;
  if (idx < 0) {
    return visibleFiles[0]?.file_path ?? null;
  }
  const nextIdx = Math.max(0, Math.min(visibleFiles.length - 1, idx + delta));
  return visibleFiles[nextIdx]?.file_path ?? null;
}

export function upsertFileRecordInList(
  existing: readonly CodeReviewFileRecord[],
  updated: CodeReviewFileRecord,
): CodeReviewFileRecord[] {
  const index = existing.findIndex((rec) => rec.file_path === updated.file_path);
  if (index < 0) {
    return [...existing, updated];
  }
  const prev = existing[index];
  const merged: CodeReviewFileRecord = {
    ...updated,
    hotspot_score: updated.hotspot_score || prev?.hotspot_score || 0,
    hotspot_categories:
      updated.hotspot_categories.length > 0
        ? updated.hotspot_categories
        : (prev?.hotspot_categories ?? []),
  };
  return existing.map((rec, i) => (i === index ? merged : rec));
}

export function upsertAnnotationInList(
  existing: readonly CodeReviewAnnotationRecord[],
  saved: CodeReviewAnnotationRecord,
): CodeReviewAnnotationRecord[] {
  const index = existing.findIndex((ann) => ann.id === saved.id);
  const next =
    index < 0 ? [...existing, saved] : existing.map((ann, i) => (i === index ? saved : ann));
  return next.sort((a, b) => {
    const fileCmp = a.file_path.localeCompare(b.file_path);
    if (fileCmp !== 0) {
      return fileCmp;
    }
    if (a.line_start !== b.line_start) {
      return a.line_start - b.line_start;
    }
    if (a.line_end !== b.line_end) {
      return a.line_end - b.line_end;
    }
    return a.id.localeCompare(b.id);
  });
}

export function splitSourceLines(content: string): Array<{ line: number; content: string }> {
  const normalized = content.replace(/\r\n/g, "\n");
  if (normalized.length === 0) {
    return [];
  }
  return normalized.split("\n").map((text, idx) => ({
    line: idx + 1,
    content: text,
  }));
}

export function getDiffLineAnchorNumber(line: DiffLine): number {
  return line.new_line ?? line.old_line ?? 1;
}

export async function loadCodeReviewSession(
  ipc: CodeReviewIpcClient,
  params: { repoPath: string; baseRef?: string | null; headRef?: string | null },
): Promise<CodeReviewSessionSnapshot> {
  const trimmedRepo = params.repoPath.trim();
  const [bundle, fileRecords, annotations] = await Promise.all([
    ipc.loadDiff({ ...params, repoPath: trimmedRepo }),
    ipc.listFiles({ status: null, limit: 500 }),
    ipc.listAnnotations({ filePath: null, limit: 500 }),
  ]);
  const diff = bundle?.diff ?? null;
  const hotspots = bundle?.hotspots ?? [];
  const rows = buildRankedFileRows(diff, hotspots, fileRecords, annotations);
  const summary = computeCoverageSummary(rows, annotations);
  return {
    repoPath: trimmedRepo,
    diff,
    hotspots,
    fileRecords,
    annotations,
    summary,
  };
}

export async function updateFileReviewStatus(
  ipc: CodeReviewIpcClient,
  snapshot: Pick<CodeReviewSessionSnapshot, "diff" | "hotspots" | "fileRecords" | "annotations">,
  filePath: string,
  status: CodeReviewStatus,
): Promise<{
  record: CodeReviewFileRecord;
  fileRecords: CodeReviewFileRecord[];
  summary: CodeReviewCoverageSummary;
}> {
  const record = await ipc.setFileStatus({ filePath, status });
  const fileRecords = upsertFileRecordInList(snapshot.fileRecords, record);
  const rows = buildRankedFileRows(
    snapshot.diff,
    snapshot.hotspots,
    fileRecords,
    snapshot.annotations,
  );
  const summary = computeCoverageSummary(rows, snapshot.annotations);
  return { record, fileRecords, summary };
}

export async function createInlineAnnotation(
  ipc: CodeReviewIpcClient,
  snapshot: Pick<CodeReviewSessionSnapshot, "diff" | "hotspots" | "fileRecords" | "annotations">,
  input: CodeReviewAnnotationInput,
): Promise<{
  annotation: CodeReviewAnnotationRecord;
  annotations: CodeReviewAnnotationRecord[];
  summary: CodeReviewCoverageSummary;
}> {
  const annotation = await ipc.addAnnotation(input);
  const annotations = upsertAnnotationInList(snapshot.annotations, annotation);
  const rows = buildRankedFileRows(
    snapshot.diff,
    snapshot.hotspots,
    snapshot.fileRecords,
    annotations,
  );
  const summary = computeCoverageSummary(rows, annotations);
  return { annotation, annotations, summary };
}

export async function removeInlineAnnotation(
  ipc: CodeReviewIpcClient,
  snapshot: Pick<CodeReviewSessionSnapshot, "diff" | "hotspots" | "fileRecords" | "annotations">,
  annotationId: string,
): Promise<{
  deleted: boolean;
  annotations: CodeReviewAnnotationRecord[];
  summary: CodeReviewCoverageSummary;
}> {
  const deleted = await ipc.deleteAnnotation(annotationId);
  const annotations = deleted
    ? snapshot.annotations.filter((ann) => ann.id !== annotationId)
    : [...snapshot.annotations];
  const rows = buildRankedFileRows(
    snapshot.diff,
    snapshot.hotspots,
    snapshot.fileRecords,
    annotations,
  );
  const summary = computeCoverageSummary(rows, annotations);
  return { deleted, annotations, summary };
}

export interface CodeReviewDiffReloadTargets {
  setActiveRepoPath: (repoPath: string) => void;
  setDiff: (diff: CodeReviewDiff | null) => void;
  setHotspots: (hotspots: HotspotScore[]) => void;
  setFileRecords: (records: CodeReviewFileRecord[]) => void;
  setAnnotations: (annotations: CodeReviewAnnotationRecord[]) => void;
  setSourceByFile: (sources: Record<string, string>) => void;
  setComposerLine: (line: number | null) => void;
  setSelectedFilePath: (filePath: string | null) => void;
}

export function applyLoadedCodeReviewSession(
  session: CodeReviewSessionSnapshot,
  targets: CodeReviewDiffReloadTargets,
): string | null {
  targets.setActiveRepoPath(session.repoPath);
  targets.setDiff(session.diff);
  targets.setHotspots(session.hotspots);
  targets.setFileRecords(session.fileRecords);
  targets.setAnnotations(session.annotations);
  targets.setSourceByFile({});
  targets.setComposerLine(null);
  const nextRows = buildRankedFileRows(
    session.diff,
    session.hotspots,
    session.fileRecords,
    session.annotations,
  );
  const nextSelected = nextRows[0]?.file_path ?? null;
  targets.setSelectedFilePath(nextSelected);
  return nextSelected;
}

export interface StartSelectedFileSourceLoadParams {
  viewMode: CodeReviewViewMode;
  selectedFilePath: string | null;
  repoPath: string;
  sourceByFile: Readonly<Record<string, string>>;
  ipc: CodeReviewIpcClient;
  locale: UiLocale;
  isMounted: () => boolean;
  onSourceLoaded: (updater: (prev: Record<string, string>) => Record<string, string>) => void;
  onError: (message: string | null) => void;
}

export function startSelectedFileSourceLoad(
  params: StartSelectedFileSourceLoadParams,
): (() => void) | undefined {
  const {
    viewMode,
    selectedFilePath,
    repoPath,
    sourceByFile,
    ipc,
    locale,
    isMounted,
    onSourceLoaded,
    onError,
  } = params;
  if (viewMode !== "source" || !selectedFilePath) {
    return undefined;
  }
  if (Object.hasOwn(sourceByFile, selectedFilePath)) {
    return undefined;
  }
  const trimmedRepo = repoPath.trim();
  if (!trimmedRepo) {
    return undefined;
  }
  let cancelled = false;
  onError(null);
  void ipc
    .readFileSource({
      repoPath: trimmedRepo,
      filePath: selectedFilePath,
    })
    .then((loaded) => {
      if (cancelled || !isMounted() || !loaded) {
        return;
      }
      onSourceLoaded((prev) => ({
        ...prev,
        [selectedFilePath]: loaded.content,
      }));
    })
    .catch((err: unknown) => {
      if (cancelled || !isMounted()) {
        return;
      }
      onError(
        err instanceof Error && err.message
          ? err.message
          : tr(locale, "codeReview.errorLoadFailed"),
      );
    });
  return () => {
    cancelled = true;
  };
}

export async function applyFileReviewStatusUpdate(
  ipc: CodeReviewIpcClient,
  filePath: string,
  status: CodeReviewStatus,
  options: {
    isMounted: () => boolean;
    setFileRecords: (updater: (prev: CodeReviewFileRecord[]) => CodeReviewFileRecord[]) => void;
    onStatusChanged?: (record: CodeReviewFileRecord) => void;
  },
): Promise<CodeReviewFileRecord | null> {
  const record = await ipc.setFileStatus({ filePath, status });
  if (!options.isMounted()) {
    return null;
  }
  options.setFileRecords((prev) => upsertFileRecordInList(prev, record));
  options.onStatusChanged?.(record);
  return record;
}

export async function applyInlineAnnotationCreate(
  ipc: CodeReviewIpcClient,
  input: CodeReviewAnnotationInput,
  options: {
    isMounted: () => boolean;
    setAnnotations: (
      updater: (prev: CodeReviewAnnotationRecord[]) => CodeReviewAnnotationRecord[],
    ) => void;
    onAnnotationCreated?: (record: CodeReviewAnnotationRecord) => void;
  },
): Promise<CodeReviewAnnotationRecord | null> {
  const annotation = await ipc.addAnnotation(input);
  if (!options.isMounted()) {
    return null;
  }
  options.setAnnotations((prev) => upsertAnnotationInList(prev, annotation));
  options.onAnnotationCreated?.(annotation);
  return annotation;
}

export async function applyInlineAnnotationDelete(
  ipc: CodeReviewIpcClient,
  annotationId: string,
  options: {
    isMounted: () => boolean;
    setAnnotations: (
      updater: (prev: CodeReviewAnnotationRecord[]) => CodeReviewAnnotationRecord[],
    ) => void;
    onAnnotationDeleted?: (id: string) => void;
  },
): Promise<boolean> {
  const deleted = await ipc.deleteAnnotation(annotationId);
  if (!options.isMounted()) {
    return false;
  }
  if (deleted) {
    options.setAnnotations((prev) => prev.filter((ann) => ann.id !== annotationId));
    options.onAnnotationDeleted?.(annotationId);
  }
  return deleted;
}

function getDiffLineColors(kind: DiffLine["kind"]): {
  background: string;
  sign: string;
  signColor: string;
} {
  switch (kind) {
    case "added":
      return {
        background: "var(--sem-ok-bg)",
        sign: "+",
        signColor: "var(--sem-ok)",
      };
    case "removed":
      return {
        background: "var(--sem-err-bg)",
        sign: "-",
        signColor: "var(--sem-err)",
      };
    case "context":
      return {
        background: "transparent",
        sign: " ",
        signColor: "var(--ink-muted)",
      };
    default: {
      const _exhaustive: never = kind;
      void _exhaustive;
      return {
        background: "transparent",
        sign: " ",
        signColor: "var(--ink-muted)",
      };
    }
  }
}

export function CodeReviewPane({
  locale = "en",
  isActive = true,
  initialRepoPath = "",
  initialBaseRef = "main",
  initialHeadRef = "HEAD",
  initialDiff = null,
  initialHotspots = [],
  initialFileRecords = [],
  initialAnnotations = [],
  initialSourceByFile = {},
  initialSelectedFile = null,
  initialStatusFilter = "all",
  initialViewMode = "diff",
  initialComposerLine = null,
  initialErrorMessage = null,
  ipc = CODE_REVIEW_IPC,
  onStatusChanged,
  onAnnotationCreated,
  onAnnotationDeleted,
}: CodeReviewPaneProps) {
  const [repoPath, setRepoPath] = useState(initialRepoPath);
  const [activeRepoPath, setActiveRepoPath] = useState(() => initialRepoPath.trim());
  const [baseRef, setBaseRef] = useState(initialBaseRef);
  const [headRef, setHeadRef] = useState(initialHeadRef);
  const [diff, setDiff] = useState<CodeReviewDiff | null>(initialDiff);
  const [hotspots, setHotspots] = useState<HotspotScore[]>(initialHotspots);
  const [fileRecords, setFileRecords] = useState<CodeReviewFileRecord[]>(initialFileRecords);
  const [annotations, setAnnotations] = useState<CodeReviewAnnotationRecord[]>(initialAnnotations);
  const [sourceByFile, setSourceByFile] = useState<Record<string, string>>(initialSourceByFile);
  const [statusFilter, setStatusFilter] = useState<CodeReviewStatusFilter>(initialStatusFilter);
  const [viewMode, setViewMode] = useState<CodeReviewViewMode>(initialViewMode);
  const [loading, setLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(initialErrorMessage);

  const [composerLine, setComposerLine] = useState<number | null>(initialComposerLine);
  const [draftSeverity, setDraftSeverity] = useState<CodeReviewAnnotationSeverity>("medium");
  const [draftCategory, setDraftCategory] = useState<string>("general");
  const [draftBody, setDraftBody] = useState("");
  const [composerError, setComposerError] = useState<string | null>(null);
  const [savingAnnotation, setSavingAnnotation] = useState(false);

  const rankedRows = useMemo(
    () => buildRankedFileRows(diff, hotspots, fileRecords, annotations),
    [diff, hotspots, fileRecords, annotations],
  );

  const visibleRows = useMemo(
    () => filterCodeReviewFiles(rankedRows, statusFilter),
    [rankedRows, statusFilter],
  );

  const [selectedFilePath, setSelectedFilePath] = useState<string | null>(() => {
    if (initialSelectedFile) {
      return initialSelectedFile;
    }
    const initialRanked = buildRankedFileRows(
      initialDiff,
      initialHotspots,
      initialFileRecords,
      initialAnnotations,
    );
    const initialVisible = filterCodeReviewFiles(initialRanked, initialStatusFilter);
    return initialVisible[0]?.file_path ?? null;
  });

  const resolvedSelectedPath = useMemo(() => {
    if (selectedFilePath && visibleRows.some((row) => row.file_path === selectedFilePath)) {
      return selectedFilePath;
    }
    return visibleRows[0]?.file_path ?? null;
  }, [selectedFilePath, visibleRows]);

  const selectedRow = useMemo(
    () => visibleRows.find((row) => row.file_path === resolvedSelectedPath) ?? null,
    [visibleRows, resolvedSelectedPath],
  );

  const coverageSummary = useMemo(
    () => computeCoverageSummary(rankedRows, annotations),
    [rankedRows, annotations],
  );
  const coveragePct = useMemo(() => computeCoveragePercent(coverageSummary), [coverageSummary]);

  const selectedFileAnnotations = useMemo(() => {
    if (!selectedRow) {
      return [];
    }
    return annotations.filter((ann) => ann.file_path === selectedRow.file_path);
  }, [annotations, selectedRow]);

  const annotationsByLine = useMemo(() => {
    const map = new Map<number, CodeReviewAnnotationRecord[]>();
    for (const ann of selectedFileAnnotations) {
      const list = map.get(ann.line_start) ?? [];
      list.push(ann);
      map.set(ann.line_start, list);
    }
    return map;
  }, [selectedFileAnnotations]);

  const hotspotsByLine = useMemo(() => {
    const map = new Map<number, SecurityHotspot[]>();
    if (!selectedRow) {
      return map;
    }
    for (const hs of selectedRow.hotspots) {
      const list = map.get(hs.line) ?? [];
      list.push(hs);
      map.set(hs.line, list);
    }
    return map;
  }, [selectedRow]);

  const mountedRef = useRef(true);
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const handleLoadDiff = async (event?: FormEvent) => {
    if (event) {
      event.preventDefault();
    }
    const trimmedRepo = repoPath.trim();
    if (!trimmedRepo) {
      return;
    }
    setLoading(true);
    setErrorMessage(null);
    try {
      const session = await loadCodeReviewSession(ipc, {
        repoPath: trimmedRepo,
        baseRef: baseRef.trim() || null,
        headRef: headRef.trim() || null,
      });
      if (!mountedRef.current) {
        return;
      }
      applyLoadedCodeReviewSession(session, {
        setActiveRepoPath,
        setDiff,
        setHotspots,
        setFileRecords,
        setAnnotations,
        setSourceByFile,
        setComposerLine,
        setSelectedFilePath,
      });
    } catch (err) {
      if (mountedRef.current) {
        setErrorMessage(
          err instanceof Error && err.message
            ? err.message
            : tr(locale, "codeReview.errorLoadFailed"),
        );
      }
    } finally {
      if (mountedRef.current) {
        setLoading(false);
      }
    }
  };

  const handleSelectFile = useCallback((filePath: string) => {
    setSelectedFilePath(filePath);
    setComposerLine(null);
    setComposerError(null);
  }, []);

  const handleSetFileStatus = useCallback(
    async (filePath: string, status: CodeReviewStatus) => {
      setErrorMessage(null);
      try {
        await applyFileReviewStatusUpdate(ipc, filePath, status, {
          isMounted: () => mountedRef.current,
          setFileRecords,
          onStatusChanged,
        });
      } catch (err) {
        if (mountedRef.current) {
          setErrorMessage(
            err instanceof Error && err.message
              ? err.message
              : tr(locale, "codeReview.errorSaveFailed"),
          );
        }
      }
    },
    [ipc, locale, onStatusChanged],
  );

  const handleSwitchViewMode = (nextMode: CodeReviewViewMode) => {
    setViewMode(nextMode);
  };

  useEffect(() => {
    return startSelectedFileSourceLoad({
      viewMode,
      selectedFilePath: resolvedSelectedPath,
      repoPath: activeRepoPath,
      sourceByFile,
      ipc,
      locale,
      isMounted: () => mountedRef.current,
      onSourceLoaded: setSourceByFile,
      onError: setErrorMessage,
    });
  }, [viewMode, resolvedSelectedPath, activeRepoPath, ipc, sourceByFile, locale]);

  const handleOpenComposer = (lineNumber: number, suggestedCategory?: HotspotCategory) => {
    setComposerLine((prev) => (prev === lineNumber ? null : lineNumber));
    setComposerError(null);
    if (suggestedCategory) {
      setDraftCategory(suggestedCategory);
    } else if (selectedRow?.hotspot_categories[0]) {
      setDraftCategory(selectedRow.hotspot_categories[0]);
    } else {
      setDraftCategory("general");
    }
  };

  const handleSubmitAnnotation = async (event: FormEvent) => {
    event.preventDefault();
    if (!selectedRow || composerLine === null) {
      return;
    }
    const trimmed = draftBody.trim();
    if (!trimmed) {
      setComposerError(tr(locale, "codeReview.annotation.emptyBodyError"));
      return;
    }
    setSavingAnnotation(true);
    setComposerError(null);
    setErrorMessage(null);
    try {
      const annotation = await applyInlineAnnotationCreate(
        ipc,
        {
          id: null,
          file_path: selectedRow.file_path,
          line_start: composerLine,
          line_end: composerLine,
          severity: draftSeverity,
          category: draftCategory,
          body: trimmed,
          linked_finding_id: null,
        },
        {
          isMounted: () => mountedRef.current,
          setAnnotations,
          onAnnotationCreated,
        },
      );
      if (!annotation) {
        return;
      }
      setDraftBody("");
      setComposerLine(null);
    } catch (err) {
      if (mountedRef.current) {
        setComposerError(
          err instanceof Error && err.message
            ? err.message
            : tr(locale, "codeReview.errorSaveFailed"),
        );
      }
    } finally {
      if (mountedRef.current) {
        setSavingAnnotation(false);
      }
    }
  };

  const handleDeleteAnnotation = async (annotationId: string) => {
    setErrorMessage(null);
    try {
      await applyInlineAnnotationDelete(ipc, annotationId, {
        isMounted: () => mountedRef.current,
        setAnnotations,
        onAnnotationDeleted,
      });
    } catch (err) {
      if (mountedRef.current) {
        setErrorMessage(
          err instanceof Error && err.message
            ? err.message
            : tr(locale, "codeReview.errorSaveFailed"),
        );
      }
    }
  };

  useEffect(() => {
    if (!isActive || typeof window === "undefined") {
      return;
    }
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.defaultPrevented) {
        return;
      }
      const action = resolveCodeReviewKeyAction(event, {
        isActive,
        hasSelectedFile: Boolean(selectedRow),
      });
      if (!action) {
        return;
      }
      switch (action.kind) {
        case "navigate": {
          const nextPath = getNextSelectedFilePath(visibleRows, resolvedSelectedPath, action.delta);
          if (nextPath) {
            event.preventDefault();
            handleSelectFile(nextPath);
          }
          break;
        }
        case "set_status": {
          if (selectedRow) {
            event.preventDefault();
            void handleSetFileStatus(selectedRow.file_path, action.status);
          }
          break;
        }
        case "close_composer": {
          if (composerLine !== null) {
            event.preventDefault();
            setComposerLine(null);
            setComposerError(null);
          }
          break;
        }
        default: {
          const _exhaustive: never = action;
          void _exhaustive;
        }
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [
    isActive,
    visibleRows,
    resolvedSelectedPath,
    selectedRow,
    composerLine,
    handleSelectFile,
    handleSetFileStatus,
  ]);

  const filterCounts: Record<CodeReviewStatusFilter, number> = {
    all: coverageSummary.total_files,
    flagged: coverageSummary.flagged,
    in_review: coverageSummary.in_review,
    unreviewed: coverageSummary.unreviewed,
    clean: coverageSummary.clean,
  };

  const renderInlineComposer = (lineNumber: number) => (
    <form
      onSubmit={(e) => void handleSubmitAnnotation(e)}
      aria-label={`${tr(locale, "codeReview.annotation.newTitle")} · ${tr(locale, "codeReview.annotation.lineLabel")} ${lineNumber}`}
      data-annotation-composer-line={lineNumber}
      style={{
        margin: "var(--space-2xs) var(--space-sm) var(--space-xs)",
        padding: "var(--space-sm)",
        background: "var(--bg-elevated)",
        border: "1px solid var(--border-strong)",
        borderRadius: "var(--radius-sm)",
        display: "flex",
        flexDirection: "column",
        gap: "var(--space-xs)",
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
        <strong style={{ color: "var(--ink-bright)", fontSize: "var(--text-xs)" }}>
          {tr(locale, "codeReview.annotation.newTitle")} ·{" "}
          {tr(locale, "codeReview.annotation.lineLabel")} {lineNumber}
        </strong>
        <button
          type="button"
          className="wb-btn wb-btn-xs wb-btn-ghost"
          aria-label={tr(locale, "action.close")}
          onClick={() => {
            setComposerLine(null);
            setComposerError(null);
          }}
        >
          <CloseIcon size={12} aria-hidden="true" />
        </button>
      </div>

      <div
        style={{
          display: "grid",
          gridTemplateColumns: "minmax(120px, 1fr) minmax(160px, 1fr)",
          gap: "var(--space-xs)",
        }}
      >
        <label
          style={{
            display: "flex",
            flexDirection: "column",
            gap: "var(--space-3xs)",
            fontSize: "var(--text-2xs)",
            color: "var(--ink-secondary)",
          }}
        >
          <span>{tr(locale, "codeReview.annotation.severity")}</span>
          <select
            className="wb-select"
            aria-label={tr(locale, "codeReview.annotation.severity")}
            value={draftSeverity}
            onChange={(e) => {
              if (isAnnotationSeverity(e.target.value)) {
                setDraftSeverity(e.target.value);
              }
            }}
          >
            {ANNOTATION_SEVERITY_ORDER.map((sev) => (
              <option key={sev} value={sev}>
                {getSeverityLabel(locale, sev)}
              </option>
            ))}
          </select>
        </label>

        <label
          style={{
            display: "flex",
            flexDirection: "column",
            gap: "var(--space-3xs)",
            fontSize: "var(--text-2xs)",
            color: "var(--ink-secondary)",
          }}
        >
          <span>{tr(locale, "codeReview.annotation.category")}</span>
          <select
            className="wb-select"
            aria-label={tr(locale, "codeReview.annotation.category")}
            value={draftCategory}
            onChange={(e) => setDraftCategory(e.target.value)}
          >
            {ANNOTATION_CATEGORY_ORDER.map((cat) => (
              <option key={cat} value={cat}>
                {cat === "general"
                  ? tr(locale, "codeReview.category.general")
                  : getHotspotCategoryLabel(locale, cat)}
              </option>
            ))}
          </select>
        </label>
      </div>

      <label
        style={{
          display: "flex",
          flexDirection: "column",
          gap: "var(--space-3xs)",
          fontSize: "var(--text-2xs)",
          color: "var(--ink-secondary)",
        }}
      >
        <span>{tr(locale, "codeReview.annotation.body")}</span>
        <textarea
          className="wb-textarea"
          rows={3}
          aria-label={tr(locale, "codeReview.annotation.body")}
          placeholder={tr(locale, "codeReview.annotation.bodyPlaceholder")}
          value={draftBody}
          onChange={(e) => setDraftBody(e.target.value)}
        />
      </label>

      {composerError && (
        <span role="alert" style={{ color: "var(--sem-err)", fontSize: "var(--text-2xs)" }}>
          {composerError}
        </span>
      )}

      <div style={{ display: "flex", justifyContent: "flex-end", gap: "var(--space-xs)" }}>
        <button
          type="button"
          className="wb-btn wb-btn-xs wb-btn-ghost"
          onClick={() => {
            setComposerLine(null);
            setComposerError(null);
          }}
        >
          {tr(locale, "action.cancel")}
        </button>
        <button
          type="submit"
          className="wb-btn wb-btn-xs wb-btn-primary"
          disabled={savingAnnotation}
        >
          {tr(locale, "codeReview.annotation.submit")}
        </button>
      </div>
    </form>
  );

  const renderInlineAnnotations = (lineNumber: number) => {
    const items = annotationsByLine.get(lineNumber);
    if (!items || items.length === 0) {
      return null;
    }
    return (
      <div
        style={{
          display: "flex",
          flexDirection: "column",
          gap: "var(--space-2xs)",
          margin: "var(--space-2xs) var(--space-sm) var(--space-xs)",
        }}
      >
        {items.map((ann) => {
          const lineLabel =
            ann.line_end > ann.line_start
              ? `L${ann.line_start}–L${ann.line_end}`
              : `L${ann.line_start}`;
          return (
            <article
              key={ann.id}
              data-annotation-id={ann.id}
              data-annotation-line={ann.line_start}
              style={{
                padding: "var(--space-xs) var(--space-sm)",
                background: "var(--bg-elevated)",
                border: "1px solid var(--border-subtle)",
                borderLeft: "2px solid var(--ink-secondary)",
                borderRadius: "var(--radius-xs)",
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
                  flexWrap: "wrap",
                }}
              >
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    gap: "var(--space-2xs)",
                    flexWrap: "wrap",
                  }}
                >
                  <RuneBadge variant={getSeverityBadgeVariant(ann.severity)} mono>
                    {getSeverityLabel(locale, ann.severity)}
                  </RuneBadge>
                  <RuneBadge variant="subtle" mono>
                    {isHotspotCategory(ann.category)
                      ? getHotspotCategoryLabel(locale, ann.category)
                      : getAnnotationCategoryLabel(locale, ann.category)}
                  </RuneBadge>
                  <span
                    style={{
                      fontFamily: "var(--font-mono)",
                      fontSize: "var(--text-2xs)",
                      color: "var(--ink-secondary)",
                    }}
                  >
                    {lineLabel}
                  </span>
                  {ann.linked_finding_id && (
                    <RuneBadge variant="info" mono>
                      {ann.linked_finding_id}
                    </RuneBadge>
                  )}
                </div>
                <button
                  type="button"
                  className="wb-btn wb-btn-xs wb-btn-ghost"
                  aria-label={`${tr(locale, "codeReview.annotation.delete")} ${ann.id}`}
                  data-delete-annotation={ann.id}
                  onClick={() => void handleDeleteAnnotation(ann.id)}
                >
                  <TrashBinMinimalisticIcon size={12} aria-hidden="true" />
                  <span>{tr(locale, "action.delete")}</span>
                </button>
              </div>
              <p
                style={{
                  margin: 0,
                  color: "var(--ink-primary)",
                  fontSize: "var(--text-xs)",
                  lineHeight: 1.45,
                  whiteSpace: "pre-wrap",
                  wordBreak: "break-word",
                }}
              >
                {ann.body}
              </p>
            </article>
          );
        })}
      </div>
    );
  };

  const renderToolbar = () => (
    <header
      className="wb-toolbar"
      style={{
        flexWrap: "wrap",
        gap: "var(--space-xs)",
        height: "auto",
        padding: "var(--space-xs) var(--space-sm)",
      }}
    >
      <div className="wb-toolbar-group" style={{ gap: "var(--space-xs)" }}>
        <GitDiffIcon size={15} aria-hidden="true" />
        <strong style={{ color: "var(--ink-bright)", fontSize: "var(--text-sm)" }}>
          {tr(locale, "codeReview.title")}
        </strong>
        <RuneBadge variant="subtle" mono>
          <LockKeyholeIcon size={11} aria-hidden="true" /> {tr(locale, "codeReview.confinedBadge")}
        </RuneBadge>
      </div>

      <form
        onSubmit={(e) => void handleLoadDiff(e)}
        style={{
          display: "flex",
          flexWrap: "wrap",
          alignItems: "center",
          gap: "var(--space-2xs)",
          flex: "1 1 360px",
          justifyContent: "flex-end",
        }}
      >
        <input
          type="text"
          className="wb-input"
          aria-label={tr(locale, "codeReview.repoPathLabel")}
          placeholder={tr(locale, "codeReview.repoPathPlaceholder")}
          value={repoPath}
          onChange={(e) => setRepoPath(e.target.value)}
          style={{ minWidth: "180px", flex: "1 1 180px", maxWidth: "280px" }}
        />
        <input
          type="text"
          className="wb-input"
          aria-label={tr(locale, "codeReview.baseRefLabel")}
          placeholder={tr(locale, "codeReview.baseRefPlaceholder")}
          value={baseRef}
          onChange={(e) => setBaseRef(e.target.value)}
          style={{ width: "92px" }}
        />
        <input
          type="text"
          className="wb-input"
          aria-label={tr(locale, "codeReview.headRefLabel")}
          placeholder={tr(locale, "codeReview.headRefPlaceholder")}
          value={headRef}
          onChange={(e) => setHeadRef(e.target.value)}
          style={{ width: "92px" }}
        />
        <button
          type="submit"
          className="wb-btn wb-btn-xs wb-btn-primary"
          disabled={loading || !repoPath.trim()}
        >
          <RefreshIcon size={12} aria-hidden="true" />
          <span>
            {loading ? tr(locale, "codeReview.loading") : tr(locale, "codeReview.loadDiff")}
          </span>
        </button>
      </form>
    </header>
  );

  if (rankedRows.length === 0) {
    return (
      <section
        className="wb-pane"
        style={{ flex: 1, display: "flex", flexDirection: "column", minHeight: 0 }}
        aria-label={tr(locale, "codeReview.title")}
        data-code-review-pane="empty"
      >
        {renderToolbar()}
        {errorMessage && (
          <div style={{ padding: "var(--space-xs) var(--space-sm)" }}>
            <RuneCallout
              tone="danger"
              title={tr(locale, "codeReview.errorLoadFailed")}
              description={errorMessage}
              onDismiss={() => setErrorMessage(null)}
            />
          </div>
        )}
        <div className="wb-empty">
          <strong>{tr(locale, "codeReview.emptyTitle")}</strong>
          <span>{tr(locale, "codeReview.emptyDesc")}</span>
          <span
            style={{
              marginTop: "var(--space-xs)",
              fontSize: "var(--text-2xs)",
              color: "var(--ink-secondary)",
            }}
          >
            {tr(locale, "codeReview.keyboardHint")}
          </span>
        </div>
      </section>
    );
  }

  const totalFilesSafe = Math.max(coverageSummary.total_files, 1);
  const cleanPct = (coverageSummary.clean / totalFilesSafe) * 100;
  const flaggedPct = (coverageSummary.flagged / totalFilesSafe) * 100;
  const inReviewPct = (coverageSummary.in_review / totalFilesSafe) * 100;

  const selectedSourceText = selectedRow ? sourceByFile[selectedRow.file_path] : undefined;
  const selectedSourceLines = selectedSourceText ? splitSourceLines(selectedSourceText) : [];

  return (
    <section
      className="wb-pane"
      style={{ flex: 1, display: "flex", flexDirection: "column", minHeight: 0 }}
      aria-label={tr(locale, "codeReview.title")}
      data-code-review-pane="loaded"
    >
      {renderToolbar()}

      {errorMessage && (
        <div
          style={{
            padding: "var(--space-xs) var(--space-sm)",
            borderBottom: "1px solid var(--border-subtle)",
          }}
        >
          <RuneCallout
            tone="danger"
            description={errorMessage}
            onDismiss={() => setErrorMessage(null)}
          />
        </div>
      )}

      <div
        style={{
          flex: 1,
          minHeight: 0,
          display: "grid",
          gridTemplateColumns: "minmax(260px, 320px) minmax(0, 1fr)",
        }}
      >
        {/* Left Panel: Coverage summary, status filter tabs, hotspot-ranked file tree */}
        <aside
          aria-label={tr(locale, "codeReview.fileTreeLabel")}
          style={{
            display: "flex",
            flexDirection: "column",
            minHeight: 0,
            borderRight: "1px solid var(--border-subtle)",
            background: "var(--bg-surface)",
          }}
        >
          {/* Coverage Progress Bar */}
          <div
            style={{
              padding: "var(--space-sm)",
              borderBottom: "1px solid var(--border-subtle)",
              display: "flex",
              flexDirection: "column",
              gap: "var(--space-xs)",
            }}
          >
            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                fontSize: "var(--text-2xs)",
                color: "var(--ink-secondary)",
              }}
            >
              <strong style={{ color: "var(--ink-bright)" }}>
                {tr(locale, "codeReview.coverage")}
              </strong>
              <span style={{ fontFamily: "var(--font-mono)", color: "var(--ink-primary)" }}>
                {coverageSummary.clean + coverageSummary.flagged}/{coverageSummary.total_files} (
                {coveragePct}%)
              </span>
            </div>

            <div
              role="progressbar"
              aria-label={tr(locale, "codeReview.coverageProgress")}
              aria-valuemin={0}
              aria-valuemax={100}
              aria-valuenow={coveragePct}
              style={{
                height: "6px",
                width: "100%",
                borderRadius: "var(--radius-pill)",
                background: "var(--layer-03)",
                overflow: "hidden",
                display: "flex",
              }}
            >
              {cleanPct > 0 && (
                <span style={{ width: `${cleanPct}%`, background: "var(--sem-ok)" }} />
              )}
              {flaggedPct > 0 && (
                <span style={{ width: `${flaggedPct}%`, background: "var(--sem-err)" }} />
              )}
              {inReviewPct > 0 && (
                <span style={{ width: `${inReviewPct}%`, background: "var(--sem-warn)" }} />
              )}
            </div>

            <div
              style={{
                display: "grid",
                gridTemplateColumns: "repeat(4, minmax(0, 1fr))",
                gap: "var(--space-2xs)",
                fontSize: "var(--text-2xs)",
              }}
            >
              {(
                [
                  ["clean", coverageSummary.clean, "var(--sem-ok)"],
                  ["flagged", coverageSummary.flagged, "var(--sem-err)"],
                  ["in_review", coverageSummary.in_review, "var(--sem-warn)"],
                  ["unreviewed", coverageSummary.unreviewed, "var(--ink-secondary)"],
                ] as const
              ).map(([statusKey, count, color]) => (
                <div
                  key={statusKey}
                  data-coverage-count={statusKey}
                  style={{
                    padding: "4px 6px",
                    borderRadius: "var(--radius-xs)",
                    background: "var(--layer-02)",
                    border: "1px solid var(--border-subtle)",
                    display: "flex",
                    flexDirection: "column",
                    gap: "1px",
                  }}
                >
                  <span
                    style={{
                      fontFamily: "var(--font-mono)",
                      fontWeight: 600,
                      color,
                      fontSize: "var(--text-xs)",
                    }}
                  >
                    {count}
                  </span>
                  <span
                    style={{
                      color: "var(--ink-secondary)",
                      whiteSpace: "nowrap",
                      overflow: "hidden",
                      textOverflow: "ellipsis",
                    }}
                  >
                    {getStatusLabel(locale, statusKey)}
                  </span>
                </div>
              ))}
            </div>

            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                fontSize: "var(--text-2xs)",
                color: "var(--ink-secondary)",
              }}
            >
              <span data-coverage-annotations={coverageSummary.total_annotations}>
                {coverageSummary.total_annotations} {tr(locale, "codeReview.annotationsCount")}
              </span>
              {diff && (
                <span style={{ fontFamily: "var(--font-mono)" }}>
                  <span style={{ color: "var(--sem-ok)" }}>+{diff.total_additions}</span>{" "}
                  <span style={{ color: "var(--sem-err)" }}>-{diff.total_deletions}</span>
                </span>
              )}
            </div>
          </div>

          {/* Status Filter Tabs */}
          <div
            role="tablist"
            aria-label={tr(locale, "codeReview.statusFilterLabel")}
            style={{
              display: "flex",
              flexWrap: "wrap",
              gap: "var(--space-3xs)",
              padding: "var(--space-xs) var(--space-sm)",
              borderBottom: "1px solid var(--border-subtle)",
              background: "var(--surface-subtle)",
            }}
          >
            {CODE_REVIEW_FILTER_ORDER.map((filterKey) => {
              const selected = statusFilter === filterKey;
              return (
                <button
                  key={filterKey}
                  type="button"
                  role="tab"
                  aria-selected={selected}
                  data-status-filter={filterKey}
                  className={`wb-btn wb-btn-xs ${selected ? "wb-btn-primary" : "wb-btn-ghost"}`}
                  onClick={() => setStatusFilter(filterKey)}
                >
                  <span>{getFilterLabel(locale, filterKey)}</span>
                  <span style={{ fontFamily: "var(--font-mono)", opacity: 0.8 }}>
                    {filterCounts[filterKey]}
                  </span>
                </button>
              );
            })}
          </div>

          {/* Hotspot-Ranked File Tree */}
          <div
            role="listbox"
            aria-label={tr(locale, "codeReview.fileTreeLabel")}
            style={{
              flex: 1,
              overflowY: "auto",
              padding: "var(--space-2xs)",
              display: "flex",
              flexDirection: "column",
              gap: "var(--space-3xs)",
            }}
          >
            {visibleRows.length === 0 ? (
              <div
                style={{
                  padding: "var(--space-md) var(--space-sm)",
                  textAlign: "center",
                  color: "var(--ink-secondary)",
                  fontSize: "var(--text-xs)",
                }}
              >
                {tr(locale, "codeReview.noMatchingFiles")}
              </div>
            ) : (
              visibleRows.map((row) => {
                const isSelected = row.file_path === resolvedSelectedPath;
                return (
                  <button
                    key={row.file_path}
                    type="button"
                    role="option"
                    aria-selected={isSelected}
                    data-file-path={row.file_path}
                    data-hotspot-score={row.hotspot_score}
                    data-review-status={row.status}
                    onClick={() => handleSelectFile(row.file_path)}
                    style={{
                      width: "100%",
                      textAlign: "left",
                      padding: "var(--space-xs) var(--space-sm)",
                      borderRadius: "var(--radius-xs)",
                      border: isSelected
                        ? "1px solid var(--border-strong)"
                        : "1px solid transparent",
                      background: isSelected ? "var(--bg-active)" : "transparent",
                      color: isSelected ? "var(--ink-bright)" : "var(--ink-primary)",
                      cursor: "pointer",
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
                        gap: "var(--space-2xs)",
                      }}
                    >
                      <span
                        title={row.file_path}
                        style={{
                          fontFamily: "var(--font-mono)",
                          fontSize: "var(--text-xs)",
                          fontWeight: isSelected ? 600 : 500,
                          overflow: "hidden",
                          textOverflow: "ellipsis",
                          whiteSpace: "nowrap",
                        }}
                      >
                        {row.file_path}
                      </span>
                      <RuneBadge variant={getHotspotScoreBadgeVariant(row.hotspot_score)} mono>
                        {row.hotspot_score}
                      </RuneBadge>
                    </div>

                    <div
                      style={{
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "space-between",
                        gap: "var(--space-2xs)",
                        flexWrap: "wrap",
                      }}
                    >
                      <div
                        style={{
                          display: "flex",
                          alignItems: "center",
                          gap: "var(--space-3xs)",
                          flexWrap: "wrap",
                        }}
                      >
                        <RuneBadge variant={getStatusBadgeVariant(row.status)}>
                          {getStatusLabel(locale, row.status)}
                        </RuneBadge>
                        {row.annotation_count > 0 && (
                          <RuneBadge variant="info" mono>
                            {row.annotation_count}
                          </RuneBadge>
                        )}
                      </div>
                      {row.diff && (
                        <span
                          style={{
                            fontFamily: "var(--font-mono)",
                            fontSize: "var(--text-2xs)",
                          }}
                        >
                          <span style={{ color: "var(--sem-ok)" }}>+{row.diff.additions}</span>{" "}
                          <span style={{ color: "var(--sem-err)" }}>-{row.diff.deletions}</span>
                        </span>
                      )}
                    </div>
                  </button>
                );
              })
            )}
          </div>

          <div
            style={{
              padding: "var(--space-2xs) var(--space-sm)",
              borderTop: "1px solid var(--border-subtle)",
              fontSize: "var(--text-2xs)",
              color: "var(--ink-secondary)",
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: "var(--space-2xs)",
            }}
          >
            <span>{tr(locale, "codeReview.keyboardHint")}</span>
            <RuneKeybind shortcut="J/K" variant="ghost" />
          </div>
        </aside>

        {/* Main Panel: File header, status toggles, hotspots strip, diff/source viewer */}
        <div
          style={{
            display: "flex",
            flexDirection: "column",
            minHeight: 0,
            minWidth: 0,
            background: "var(--bg-app)",
          }}
        >
          {!selectedRow ? (
            <div className="wb-empty">
              <strong>{tr(locale, "codeReview.noMatchingFiles")}</strong>
            </div>
          ) : (
            <>
              {/* Selected File Header & One-Click Status Toggle */}
              <div
                style={{
                  padding: "var(--space-xs) var(--space-sm)",
                  borderBottom: "1px solid var(--border-subtle)",
                  background: "var(--bg-surface)",
                  display: "flex",
                  flexWrap: "wrap",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: "var(--space-xs)",
                }}
              >
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    gap: "var(--space-xs)",
                    flexWrap: "wrap",
                    minWidth: 0,
                  }}
                >
                  <CodeSquareIcon size={14} aria-hidden="true" />
                  <strong
                    style={{
                      fontFamily: "var(--font-mono)",
                      fontSize: "var(--text-sm)",
                      color: "var(--ink-bright)",
                      wordBreak: "break-all",
                    }}
                  >
                    {selectedRow.file_path}
                  </strong>
                  {selectedRow.diff && (
                    <RuneBadge variant="subtle" mono>
                      {getChangeKindLabel(locale, selectedRow.diff.change_kind)}
                    </RuneBadge>
                  )}
                  <RuneBadge variant={getHotspotScoreBadgeVariant(selectedRow.hotspot_score)} mono>
                    {tr(locale, "codeReview.hotspotScore")}: {selectedRow.hotspot_score}
                  </RuneBadge>
                  {selectedRow.hotspot_categories.map((cat) => (
                    <RuneBadge key={cat} variant="neutral" mono>
                      {getHotspotCategoryLabel(locale, cat)}
                    </RuneBadge>
                  ))}
                </div>

                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    gap: "var(--space-xs)",
                    flexWrap: "wrap",
                  }}
                >
                  {/* One-Click File Status Toggle (1-4) */}
                  <fieldset
                    aria-label={tr(locale, "codeReview.setStatusLabel")}
                    style={{
                      border: "none",
                      margin: 0,
                      padding: 0,
                      display: "flex",
                      alignItems: "center",
                      gap: "var(--space-3xs)",
                    }}
                  >
                    {CODE_REVIEW_STATUS_ORDER.map((statusKey, idx) => {
                      const active = selectedRow.status === statusKey;
                      return (
                        <button
                          key={statusKey}
                          type="button"
                          aria-pressed={active}
                          data-status-toggle={statusKey}
                          className={`wb-btn wb-btn-xs ${active ? "wb-btn-primary" : "wb-btn-ghost"}`}
                          onClick={() => void handleSetFileStatus(selectedRow.file_path, statusKey)}
                        >
                          <span style={{ fontFamily: "var(--font-mono)", opacity: 0.7 }}>
                            {idx + 1}
                          </span>
                          <span>{getStatusLabel(locale, statusKey)}</span>
                        </button>
                      );
                    })}
                  </fieldset>

                  {/* Unified Diff / Source View Switch */}
                  <fieldset
                    aria-label={tr(locale, "codeReview.viewModeLabel")}
                    style={{
                      border: "none",
                      margin: 0,
                      padding: 0,
                      display: "flex",
                      alignItems: "center",
                      gap: "var(--space-3xs)",
                    }}
                  >
                    <button
                      type="button"
                      aria-pressed={viewMode === "diff"}
                      data-view-mode="diff"
                      className={`wb-btn wb-btn-xs ${viewMode === "diff" ? "wb-btn-primary" : "wb-btn-ghost"}`}
                      onClick={() => handleSwitchViewMode("diff")}
                    >
                      {tr(locale, "codeReview.viewMode.diff")}
                    </button>
                    <button
                      type="button"
                      aria-pressed={viewMode === "source"}
                      data-view-mode="source"
                      className={`wb-btn wb-btn-xs ${viewMode === "source" ? "wb-btn-primary" : "wb-btn-ghost"}`}
                      onClick={() => handleSwitchViewMode("source")}
                    >
                      {tr(locale, "codeReview.viewMode.source")}
                    </button>
                  </fieldset>
                </div>
              </div>

              {/* Security Hotspots Summary Strip */}
              {selectedRow.hotspots.length > 0 && (
                <section
                  aria-label={tr(locale, "codeReview.hotspotsHeading")}
                  style={{
                    padding: "var(--space-xs) var(--space-sm)",
                    borderBottom: "1px solid var(--border-subtle)",
                    background: "var(--surface-subtle)",
                    display: "flex",
                    flexWrap: "wrap",
                    alignItems: "center",
                    gap: "var(--space-2xs)",
                  }}
                >
                  <ShieldWarningIcon size={14} aria-hidden="true" />
                  <span
                    style={{
                      fontSize: "var(--text-2xs)",
                      fontWeight: 600,
                      color: "var(--ink-secondary)",
                    }}
                  >
                    {tr(locale, "codeReview.hotspotsHeading")} ({selectedRow.hotspots.length}):
                  </span>
                  {selectedRow.hotspots.map((hs) => (
                    <button
                      key={`${hs.line}-${hs.category}-${hs.score}`}
                      type="button"
                      className="wb-btn wb-btn-xs wb-btn-ghost"
                      title={hs.rationale}
                      onClick={() => handleOpenComposer(hs.line, hs.category)}
                    >
                      <span style={{ fontFamily: "var(--font-mono)" }}>L{hs.line}</span>
                      <span>{getHotspotCategoryLabel(locale, hs.category)}</span>
                      <span style={{ fontFamily: "var(--font-mono)", opacity: 0.75 }}>
                        ({hs.score})
                      </span>
                    </button>
                  ))}
                </section>
              )}

              {/* Diff / Source Code Body */}
              <div
                style={{
                  flex: 1,
                  minHeight: 0,
                  overflow: "auto",
                  fontFamily: "var(--font-mono)",
                  fontSize: "var(--text-xs)",
                  lineHeight: 1.55,
                }}
              >
                {viewMode === "diff" ? (
                  !selectedRow.diff ? (
                    <div className="wb-empty">
                      <strong>{tr(locale, "codeReview.noHunks")}</strong>
                    </div>
                  ) : selectedRow.diff.is_binary ? (
                    <div className="wb-empty">
                      <strong>{tr(locale, "codeReview.binaryFile")}</strong>
                    </div>
                  ) : selectedRow.diff.hunks.length === 0 ? (
                    <div className="wb-empty">
                      <strong>{tr(locale, "codeReview.noHunks")}</strong>
                    </div>
                  ) : (
                    <section aria-label={selectedRow.file_path}>
                      {selectedRow.diff.hunks.map((hunk) => {
                        const newLinesInHunk = new Set<number>();
                        for (const hunkLine of hunk.lines) {
                          if (hunkLine.new_line !== null) {
                            newLinesInHunk.add(hunkLine.new_line);
                          }
                        }
                        const renderedAnchorLines = new Set<number>();
                        const hunkKey = `${hunk.old_start}-${hunk.old_count}-${hunk.new_start}-${hunk.new_count}-${hunk.header}`;
                        return (
                          <div
                            key={hunkKey}
                            style={{ borderBottom: "1px solid var(--border-subtle)" }}
                          >
                            <div
                              data-diff-hunk-header="true"
                              style={{
                                padding: "4px var(--space-sm)",
                                background: "var(--surface-subtle)",
                                borderBottom: "1px solid var(--border-subtle)",
                                color: "var(--ink-secondary)",
                                fontSize: "var(--text-2xs)",
                              }}
                            >
                              {hunk.header}
                            </div>

                            {hunk.lines.map((line) => {
                              const anchorLine = getDiffLineAnchorNumber(line);
                              const colors = getDiffLineColors(line.kind);
                              const deferRemovedToNewLine =
                                line.kind === "removed" && newLinesInHunk.has(anchorLine);
                              const canRenderAttachments =
                                !deferRemovedToNewLine && !renderedAnchorLines.has(anchorLine);
                              if (canRenderAttachments) {
                                renderedAnchorLines.add(anchorLine);
                              }
                              const lineHotspots = hotspotsByLine.get(anchorLine);
                              const lineKey = `${hunkKey}-${line.kind}-${line.old_line ?? "n"}-${line.new_line ?? "n"}`;
                              return (
                                <div key={lineKey}>
                                  <div
                                    data-diff-line-kind={line.kind}
                                    style={{
                                      display: "grid",
                                      gridTemplateColumns: "92px 20px minmax(0, 1fr)",
                                      alignItems: "stretch",
                                      background: colors.background,
                                    }}
                                  >
                                    <button
                                      type="button"
                                      data-line-anchor={anchorLine}
                                      aria-label={`${tr(locale, "codeReview.lineAnchorAdd")} ${anchorLine}`}
                                      onClick={() =>
                                        handleOpenComposer(anchorLine, lineHotspots?.[0]?.category)
                                      }
                                      style={{
                                        border: "none",
                                        borderRight: "1px solid var(--border-subtle)",
                                        background: "transparent",
                                        color: "var(--ink-muted)",
                                        fontFamily: "var(--font-mono)",
                                        fontSize: "var(--text-2xs)",
                                        padding: "0 6px",
                                        cursor: "pointer",
                                        display: "grid",
                                        gridTemplateColumns: "1fr 1fr 14px",
                                        alignItems: "center",
                                        textAlign: "right",
                                        gap: "4px",
                                      }}
                                    >
                                      <span>{line.old_line ?? ""}</span>
                                      <span>{line.new_line ?? ""}</span>
                                      <AddIcon size={11} aria-hidden="true" />
                                    </button>
                                    <span
                                      aria-hidden="true"
                                      style={{
                                        textAlign: "center",
                                        color: colors.signColor,
                                        userSelect: "none",
                                      }}
                                    >
                                      {colors.sign}
                                    </span>
                                    <span
                                      style={{
                                        color: "var(--ink-primary)",
                                        whiteSpace: "pre-wrap",
                                        wordBreak: "break-word",
                                        paddingRight: "var(--space-sm)",
                                      }}
                                    >
                                      {line.content.length > 0 ? line.content : " "}
                                    </span>
                                  </div>
                                  {canRenderAttachments &&
                                    composerLine === anchorLine &&
                                    renderInlineComposer(anchorLine)}
                                  {canRenderAttachments && renderInlineAnnotations(anchorLine)}
                                </div>
                              );
                            })}
                          </div>
                        );
                      })}
                    </section>
                  )
                ) : selectedSourceLines.length === 0 ? (
                  <div className="wb-empty">
                    <strong>{tr(locale, "codeReview.viewMode.source")}</strong>
                    <span>{tr(locale, "codeReview.sourceUnavailable")}</span>
                  </div>
                ) : (
                  <section aria-label={selectedRow.file_path}>
                    {selectedSourceLines.map((srcLine) => {
                      const lineHotspots = hotspotsByLine.get(srcLine.line);
                      return (
                        <div key={srcLine.line}>
                          <div
                            data-source-line={srcLine.line}
                            style={{
                              display: "grid",
                              gridTemplateColumns: "68px minmax(0, 1fr)",
                              alignItems: "stretch",
                              background: lineHotspots?.length
                                ? "var(--sem-warn-bg)"
                                : "transparent",
                            }}
                          >
                            <button
                              type="button"
                              data-line-anchor={srcLine.line}
                              aria-label={`${tr(locale, "codeReview.lineAnchorAdd")} ${srcLine.line}`}
                              onClick={() =>
                                handleOpenComposer(srcLine.line, lineHotspots?.[0]?.category)
                              }
                              style={{
                                border: "none",
                                borderRight: "1px solid var(--border-subtle)",
                                background: "transparent",
                                color: "var(--ink-muted)",
                                fontFamily: "var(--font-mono)",
                                fontSize: "var(--text-2xs)",
                                padding: "0 6px",
                                cursor: "pointer",
                                display: "grid",
                                gridTemplateColumns: "1fr 14px",
                                alignItems: "center",
                                textAlign: "right",
                                gap: "4px",
                              }}
                            >
                              <span>{srcLine.line}</span>
                              <AddIcon size={11} aria-hidden="true" />
                            </button>
                            <span
                              style={{
                                color: "var(--ink-primary)",
                                whiteSpace: "pre-wrap",
                                wordBreak: "break-word",
                                padding: "0 var(--space-sm)",
                              }}
                            >
                              {srcLine.content.length > 0 ? srcLine.content : " "}
                            </span>
                          </div>
                          {composerLine === srcLine.line && renderInlineComposer(srcLine.line)}
                          {renderInlineAnnotations(srcLine.line)}
                        </div>
                      );
                    })}
                  </section>
                )}
              </div>
            </>
          )}
        </div>
      </div>
    </section>
  );
}
