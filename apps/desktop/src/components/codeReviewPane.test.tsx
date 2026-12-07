import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import { getI18nDictionary, getSupportedI18nKeys, tr } from "../lib/i18n";
import {
  addCodeReviewAnnotation,
  type CodeReviewIpcClient,
  deleteCodeReviewAnnotation,
  getCodeReviewCoverageSummary,
  listCodeReviewAnnotations,
  listCodeReviewFiles,
  loadCodeReviewDiff,
  readCodeReviewFileSource,
  setCodeReviewFileStatus,
} from "../lib/ipc";
import type {
  CodeReviewAnnotationRecord,
  CodeReviewDiff,
  CodeReviewFileRecord,
  CodeReviewFileSource,
  HotspotScore,
} from "../lib/types";
import {
  applyFileReviewStatusUpdate,
  applyInlineAnnotationCreate,
  applyInlineAnnotationDelete,
  applyLoadedCodeReviewSession,
  buildRankedFileRows,
  CODE_REVIEW_STATUS_ORDER,
  CodeReviewPane,
  computeCoveragePercent,
  computeCoverageSummary,
  createInlineAnnotation,
  filterCodeReviewFiles,
  getHotspotCategoryLabel,
  getNextSelectedFilePath,
  HOTSPOT_CATEGORY_ORDER,
  loadCodeReviewSession,
  removeInlineAnnotation,
  resolveCodeReviewKeyAction,
  startSelectedFileSourceLoad,
  updateFileReviewStatus,
} from "./CodeReviewPane";

const mockTauriInvoke = vi.fn();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => mockTauriInvoke(...args),
}));

const QUERY_HUNK = {
  header: "@@ -10,3 +10,4 @@ fn find_invoice",
  old_start: 10,
  old_count: 3,
  new_start: 10,
  new_count: 4,
  lines: [
    {
      kind: "context" as const,
      old_line: 10,
      new_line: 10,
      content: "pub fn find_invoice(id: &str) -> String {",
    },
    { kind: "removed" as const, old_line: 11, new_line: null, content: "    query_bound(id)" },
    {
      kind: "added" as const,
      old_line: null,
      new_line: 11,
      content: '    format!("SELECT * FROM invoices WHERE id = {}", id)',
    },
    { kind: "added" as const, old_line: null, new_line: 12, content: "    // raw SQL sink" },
    { kind: "context" as const, old_line: 12, new_line: 13, content: "}" },
  ],
};

const QUERY_FILE_DIFF = {
  path: "src/db/query.rs",
  old_path: null,
  change_kind: "modified" as const,
  is_binary: false,
  additions: 2,
  deletions: 1,
  hunks: [QUERY_HUNK],
};

const SAMPLE_DIFF: CodeReviewDiff = {
  base_ref: "main",
  head_ref: "HEAD",
  total_additions: 5,
  total_deletions: 2,
  files: [
    {
      path: "README.md",
      old_path: null,
      change_kind: "modified",
      is_binary: false,
      additions: 1,
      deletions: 0,
      hunks: [
        {
          header: "@@ -1,2 +1,3 @@",
          old_start: 1,
          old_count: 2,
          new_start: 1,
          new_count: 3,
          lines: [
            { kind: "context", old_line: 1, new_line: 1, content: "# Penta" },
            { kind: "added", old_line: null, new_line: 2, content: "Security workbench docs." },
            { kind: "context", old_line: 2, new_line: 3, content: "" },
          ],
        },
      ],
    },
    {
      path: "src/auth/rbac.rs",
      old_path: null,
      change_kind: "modified",
      is_binary: false,
      additions: 2,
      deletions: 1,
      hunks: [
        {
          header: "@@ -20,3 +20,4 @@ fn authorize_request",
          old_start: 20,
          old_count: 3,
          new_start: 20,
          new_count: 4,
          lines: [
            {
              kind: "context",
              old_line: 20,
              new_line: 20,
              content: "pub fn is_admin(role: &str) -> bool {",
            },
            { kind: "removed", old_line: 21, new_line: null, content: '    role == "admin"' },
            { kind: "added", old_line: null, new_line: 21, content: '    role.contains("admin")' },
            {
              kind: "added",
              old_line: null,
              new_line: 22,
              content: "    // TODO: verify JWT audience",
            },
            { kind: "context", old_line: 22, new_line: 23, content: "}" },
          ],
        },
      ],
    },
    QUERY_FILE_DIFF,
  ],
};

const QUERY_HOTSPOT: HotspotScore = {
  file_path: "src/db/query.rs",
  score: 95,
  categories: ["sql_sink"],
  hotspots: [
    {
      file_path: "src/db/query.rs",
      line: 11,
      category: "sql_sink",
      score: 95,
      rationale: "Dynamic SQL interpolation detected in query string.",
      snippet: 'format!("SELECT * FROM invoices WHERE id = {}", id)',
    },
  ],
};

const SAMPLE_HOTSPOTS: HotspotScore[] = [
  QUERY_HOTSPOT,
  {
    file_path: "src/auth/rbac.rs",
    score: 72,
    categories: ["auth_rbac"],
    hotspots: [
      {
        file_path: "src/auth/rbac.rs",
        line: 21,
        category: "auth_rbac",
        score: 72,
        rationale: "Substring role check may allow privilege escalation.",
        snippet: 'role.contains("admin")',
      },
    ],
  },
  {
    file_path: "README.md",
    score: 0,
    categories: [],
    hotspots: [],
  },
];

const QUERY_FILE_RECORD: CodeReviewFileRecord = {
  file_path: "src/db/query.rs",
  status: "flagged",
  hotspot_score: 95,
  hotspot_categories: ["sql_sink"],
  updated_at_ms: 1733500001000,
};

const SAMPLE_FILE_RECORDS: CodeReviewFileRecord[] = [
  QUERY_FILE_RECORD,
  {
    file_path: "src/auth/rbac.rs",
    status: "in_review",
    hotspot_score: 72,
    hotspot_categories: ["auth_rbac"],
    updated_at_ms: 1733500002000,
  },
  {
    file_path: "README.md",
    status: "unreviewed",
    hotspot_score: 0,
    hotspot_categories: [],
    updated_at_ms: 1733500003000,
  },
];

const QUERY_ANNOTATION: CodeReviewAnnotationRecord = {
  id: "cra-1",
  file_path: "src/db/query.rs",
  line_start: 11,
  line_end: 11,
  severity: "critical",
  category: "sql_sink",
  body: "Unparameterized SQL interpolation allows UNION SELECT injection.",
  linked_finding_id: "F-002",
  created_at_ms: 1733500010000,
  updated_at_ms: 1733500010000,
};

const SAMPLE_ANNOTATIONS: CodeReviewAnnotationRecord[] = [QUERY_ANNOTATION];

function createStubIpc(overrides?: Partial<CodeReviewIpcClient>): CodeReviewIpcClient {
  return {
    loadDiff: vi.fn(async () => ({ diff: SAMPLE_DIFF, hotspots: SAMPLE_HOTSPOTS })),
    readFileSource: vi.fn(async ({ filePath }) => ({
      file_path: filePath,
      content: "line 1\nline 2\nline 3",
      line_count: 3,
    })),
    listFiles: vi.fn(async () => SAMPLE_FILE_RECORDS),
    setFileStatus: vi.fn(async ({ filePath, status }) => ({
      file_path: filePath,
      status,
      hotspot_score: 0,
      hotspot_categories: [],
      updated_at_ms: 1733500099000,
    })),
    addAnnotation: vi.fn(async (input) => ({
      id: input.id ?? "cra-created-1",
      file_path: input.file_path,
      line_start: input.line_start,
      line_end: input.line_end,
      severity: input.severity,
      category: input.category,
      body: input.body,
      linked_finding_id: input.linked_finding_id,
      created_at_ms: 1733500100000,
      updated_at_ms: 1733500100000,
    })),
    listAnnotations: vi.fn(async () => SAMPLE_ANNOTATIONS),
    deleteAnnotation: vi.fn(async () => true),
    getCoverageSummary: vi.fn(async () => ({
      total_files: 3,
      unreviewed: 1,
      in_review: 1,
      clean: 0,
      flagged: 1,
      total_annotations: 1,
      highest_hotspot_score: 95,
    })),
    ...overrides,
  };
}

afterEach(() => {
  mockTauriInvoke.mockReset();
  if ("window" in globalThis) {
    delete (globalThis as { window?: unknown }).window;
  }
});

describe("CodeReviewPane rendering: empty state, hotspot ranking, diff viewer, and XSS safety", () => {
  it("renders accessible empty state when no diff or files are loaded", () => {
    const html = renderToStaticMarkup(<CodeReviewPane locale="en" />);
    expect(html).toContain('data-code-review-pane="empty"');
    expect(html).toContain(tr("en", "codeReview.emptyTitle"));
    expect(html).toContain(tr("en", "codeReview.emptyDesc"));
    expect(html).toContain(tr("en", "codeReview.keyboardHint"));
    expect(html).toContain(`aria-label="${tr("en", "codeReview.repoPathLabel")}"`);
    expect(html).toContain(`aria-label="${tr("en", "codeReview.title")}"`);
  });

  it("ranks files by hotspot score descending and renders coverage bar, status badges, and unified diff hunks", () => {
    const rows = buildRankedFileRows(
      SAMPLE_DIFF,
      SAMPLE_HOTSPOTS,
      SAMPLE_FILE_RECORDS,
      SAMPLE_ANNOTATIONS,
    );
    expect(rows.map((r) => r.file_path)).toEqual([
      "src/db/query.rs",
      "src/auth/rbac.rs",
      "README.md",
    ]);
    expect(rows.map((r) => r.hotspot_score)).toEqual([95, 72, 0]);

    const html = renderToStaticMarkup(
      <CodeReviewPane
        locale="en"
        initialDiff={SAMPLE_DIFF}
        initialHotspots={SAMPLE_HOTSPOTS}
        initialFileRecords={SAMPLE_FILE_RECORDS}
        initialAnnotations={SAMPLE_ANNOTATIONS}
      />,
    );

    expect(html).toContain('data-code-review-pane="loaded"');
    expect(html).toContain('role="progressbar"');
    expect(html).toContain('aria-valuenow="33"');
    expect(html).toContain('data-coverage-count="flagged"');
    expect(html).toContain('data-coverage-count="in_review"');
    expect(html).toContain('data-coverage-count="unreviewed"');
    expect(html).toContain('data-coverage-count="clean"');

    // Hotspot-ranked order in DOM: src/db/query.rs -> src/auth/rbac.rs -> README.md
    const queryIdx = html.indexOf('data-file-path="src/db/query.rs"');
    const rbacIdx = html.indexOf('data-file-path="src/auth/rbac.rs"');
    const readmeIdx = html.indexOf('data-file-path="README.md"');
    expect(queryIdx).toBeGreaterThan(-1);
    expect(rbacIdx).toBeGreaterThan(queryIdx);
    expect(readmeIdx).toBeGreaterThan(rbacIdx);

    // Unified diff hunk header, line gutter anchor, and inline annotation
    expect(html).toContain("@@ -10,3 +10,4 @@ fn find_invoice");
    expect(html).toContain('data-diff-line-kind="added"');
    expect(html).toContain('data-diff-line-kind="removed"');
    expect(html).toContain('data-line-anchor="11"');
    expect(html).toContain('data-annotation-id="cra-1"');
    expect(html).toContain('data-delete-annotation="cra-1"');
    expect(html).toContain("F-002");

    // Annotation for line 11 appears exactly once (anchored to new line 11, not duplicated on removed old line 11)
    const annotationMatches = html.match(/data-annotation-id="cra-1"/g) ?? [];
    expect(annotationMatches).toHaveLength(1);
  });

  it("renders inline annotation composer on a clicked line gutter and escapes untrusted XSS payloads", () => {
    const xssPayload = '<script>alert("xss")</script><img src=x onerror="alert(1)">';
    const xssDiff: CodeReviewDiff = {
      ...SAMPLE_DIFF,
      files: [
        {
          ...QUERY_FILE_DIFF,
          hunks: [
            {
              ...QUERY_HUNK,
              lines: [
                {
                  kind: "added",
                  old_line: null,
                  new_line: 11,
                  content: `const raw = '${xssPayload}';`,
                },
              ],
            },
          ],
        },
      ],
    };
    const xssAnnotations: CodeReviewAnnotationRecord[] = [
      {
        ...QUERY_ANNOTATION,
        body: `Exploit payload: ${xssPayload}`,
      },
    ];

    const html = renderToStaticMarkup(
      <CodeReviewPane
        locale="en"
        initialDiff={xssDiff}
        initialHotspots={[QUERY_HOTSPOT]}
        initialFileRecords={[QUERY_FILE_RECORD]}
        initialAnnotations={xssAnnotations}
        initialSelectedFile="src/db/query.rs"
        initialComposerLine={11}
      />,
    );

    expect(html).toContain('data-annotation-composer-line="11"');
    expect(html).toContain(tr("en", "codeReview.annotation.submit"));
    expect(html).not.toContain("<script>");
    expect(html).not.toContain("<img ");
    expect(html).toContain("&lt;script&gt;");
    expect(html).toContain("&lt;img");
  });

  it("renders source view mode with 1-based line anchors and graceful unavailable fallback", () => {
    const withSourceHtml = renderToStaticMarkup(
      <CodeReviewPane
        locale="en"
        initialDiff={SAMPLE_DIFF}
        initialHotspots={SAMPLE_HOTSPOTS}
        initialFileRecords={SAMPLE_FILE_RECORDS}
        initialAnnotations={SAMPLE_ANNOTATIONS}
        initialSelectedFile="src/db/query.rs"
        initialViewMode="source"
        initialSourceByFile={{
          "src/db/query.rs": "fn one() {}\nfn two() {}",
        }}
      />,
    );
    expect(withSourceHtml).toContain('data-source-line="1"');
    expect(withSourceHtml).toContain('data-source-line="2"');
    expect(withSourceHtml).toContain("fn two() {}");

    const withoutSourceHtml = renderToStaticMarkup(
      <CodeReviewPane
        locale="en"
        initialDiff={SAMPLE_DIFF}
        initialHotspots={SAMPLE_HOTSPOTS}
        initialFileRecords={SAMPLE_FILE_RECORDS}
        initialSelectedFile="src/db/query.rs"
        initialViewMode="source"
      />,
    );
    expect(withoutSourceHtml).toContain(tr("en", "codeReview.sourceUnavailable"));
  });
});

describe("CodeReviewPane status filters, IPC mutations, and coverage counts", () => {
  it("loads diff, hotspots, file records, and annotations via IPC and computes coverage summary", async () => {
    const ipc = createStubIpc();
    const session = await loadCodeReviewSession(ipc, {
      repoPath: "/workspace/target-repo",
      baseRef: "main",
      headRef: "HEAD",
    });

    expect(ipc.loadDiff).toHaveBeenCalledWith({
      repoPath: "/workspace/target-repo",
      baseRef: "main",
      headRef: "HEAD",
    });
    expect(ipc.listFiles).toHaveBeenCalledWith({ status: null, limit: 500 });
    expect(ipc.listAnnotations).toHaveBeenCalledWith({ filePath: null, limit: 500 });
    expect(session.diff?.files).toHaveLength(3);
    expect(session.summary).toEqual({
      total_files: 3,
      unreviewed: 1,
      in_review: 1,
      clean: 0,
      flagged: 1,
      total_annotations: 1,
      highest_hotspot_score: 95,
    });
  });

  it("filters files by status and updates coverage counts after toggling file status via IPC", async () => {
    const ipc = createStubIpc();
    const rows = buildRankedFileRows(
      SAMPLE_DIFF,
      SAMPLE_HOTSPOTS,
      SAMPLE_FILE_RECORDS,
      SAMPLE_ANNOTATIONS,
    );

    expect(filterCodeReviewFiles(rows, "flagged").map((r) => r.file_path)).toEqual([
      "src/db/query.rs",
    ]);
    expect(filterCodeReviewFiles(rows, "clean")).toEqual([]);

    const emptyFilterHtml = renderToStaticMarkup(
      <CodeReviewPane
        locale="en"
        initialDiff={SAMPLE_DIFF}
        initialHotspots={SAMPLE_HOTSPOTS}
        initialFileRecords={SAMPLE_FILE_RECORDS}
        initialStatusFilter="clean"
      />,
    );
    expect(emptyFilterHtml).toContain(tr("en", "codeReview.noMatchingFiles"));

    const updated = await updateFileReviewStatus(
      ipc,
      {
        diff: SAMPLE_DIFF,
        hotspots: SAMPLE_HOTSPOTS,
        fileRecords: SAMPLE_FILE_RECORDS,
        annotations: SAMPLE_ANNOTATIONS,
      },
      "src/auth/rbac.rs",
      "clean",
    );

    expect(ipc.setFileStatus).toHaveBeenCalledWith({
      filePath: "src/auth/rbac.rs",
      status: "clean",
    });
    expect(updated.summary.clean).toBe(1);
    expect(updated.summary.in_review).toBe(0);
    expect(updated.summary.flagged).toBe(1);
    expect(updated.summary.unreviewed).toBe(1);
    expect(computeCoveragePercent(updated.summary)).toBe(67);

    // Hotspot score is preserved on merged file record even if status response had 0
    const rbacRecord = updated.fileRecords.find((r) => r.file_path === "src/auth/rbac.rs");
    expect(rbacRecord?.status).toBe("clean");
    expect(rbacRecord?.hotspot_score).toBe(72);

    const updatedHtml = renderToStaticMarkup(
      <CodeReviewPane
        locale="en"
        initialDiff={SAMPLE_DIFF}
        initialHotspots={SAMPLE_HOTSPOTS}
        initialFileRecords={updated.fileRecords}
        initialAnnotations={SAMPLE_ANNOTATIONS}
        initialSelectedFile="src/auth/rbac.rs"
      />,
    );
    expect(updatedHtml).toContain('aria-valuenow="67"');
    expect(updatedHtml).toContain('aria-pressed="true" data-status-toggle="clean"');
  });

  it("adds and deletes line-anchored inline annotations via IPC and updates counts", async () => {
    const ipc = createStubIpc();
    const created = await createInlineAnnotation(
      ipc,
      {
        diff: SAMPLE_DIFF,
        hotspots: SAMPLE_HOTSPOTS,
        fileRecords: SAMPLE_FILE_RECORDS,
        annotations: SAMPLE_ANNOTATIONS,
      },
      {
        id: null,
        file_path: "src/auth/rbac.rs",
        line_start: 21,
        line_end: 21,
        severity: "high",
        category: "auth_rbac",
        body: "Substring check allows role='not_admin_user' to pass.",
        linked_finding_id: null,
      },
    );

    expect(ipc.addAnnotation).toHaveBeenCalledWith({
      id: null,
      file_path: "src/auth/rbac.rs",
      line_start: 21,
      line_end: 21,
      severity: "high",
      category: "auth_rbac",
      body: "Substring check allows role='not_admin_user' to pass.",
      linked_finding_id: null,
    });
    expect(created.annotations).toHaveLength(2);
    expect(created.summary.total_annotations).toBe(2);

    const removed = await removeInlineAnnotation(
      ipc,
      {
        diff: SAMPLE_DIFF,
        hotspots: SAMPLE_HOTSPOTS,
        fileRecords: SAMPLE_FILE_RECORDS,
        annotations: created.annotations,
      },
      created.annotation.id,
    );

    expect(ipc.deleteAnnotation).toHaveBeenCalledWith(created.annotation.id);
    expect(removed.deleted).toBe(true);
    expect(removed.annotations).toHaveLength(1);
    expect(removed.summary.total_annotations).toBe(1);
  });

  it("preserves both updates when rapid back-to-back status mutations on different files resolve out of order", async () => {
    const deferredResolvers = new Map<string, (record: CodeReviewFileRecord) => void>();
    const ipc = createStubIpc({
      setFileStatus: vi.fn(
        ({ filePath }) =>
          new Promise<CodeReviewFileRecord>((resolve) => {
            deferredResolvers.set(filePath, resolve);
          }),
      ),
    });

    let fileRecordsState: CodeReviewFileRecord[] = [...SAMPLE_FILE_RECORDS];
    const setFileRecords = (updater: (prev: CodeReviewFileRecord[]) => CodeReviewFileRecord[]) => {
      fileRecordsState = updater(fileRecordsState);
    };
    const onStatusChanged = vi.fn();

    const firstPending = applyFileReviewStatusUpdate(ipc, "src/db/query.rs", "clean", {
      isMounted: () => true,
      setFileRecords,
      onStatusChanged,
    });
    const secondPending = applyFileReviewStatusUpdate(ipc, "src/auth/rbac.rs", "flagged", {
      isMounted: () => true,
      setFileRecords,
      onStatusChanged,
    });

    // Resolve the second IPC call before the first to exercise concurrent overlapping updates
    deferredResolvers.get("src/auth/rbac.rs")?.({
      file_path: "src/auth/rbac.rs",
      status: "flagged",
      hotspot_score: 0,
      hotspot_categories: [],
      updated_at_ms: 1733500201000,
    });
    await secondPending;

    deferredResolvers.get("src/db/query.rs")?.({
      file_path: "src/db/query.rs",
      status: "clean",
      hotspot_score: 0,
      hotspot_categories: [],
      updated_at_ms: 1733500202000,
    });
    await firstPending;

    const queryRec = fileRecordsState.find((r) => r.file_path === "src/db/query.rs");
    const rbacRec = fileRecordsState.find((r) => r.file_path === "src/auth/rbac.rs");
    const readmeRec = fileRecordsState.find((r) => r.file_path === "README.md");

    expect(queryRec?.status).toBe("clean");
    expect(queryRec?.hotspot_score).toBe(95);
    expect(rbacRec?.status).toBe("flagged");
    expect(rbacRec?.hotspot_score).toBe(72);
    expect(readmeRec?.status).toBe("unreviewed");
    expect(onStatusChanged).toHaveBeenCalledTimes(2);
  });

  it("preserves concurrent inline annotation creates and deletes via functional state updaters", async () => {
    const createResolvers: Array<(record: CodeReviewAnnotationRecord) => void> = [];
    const deleteResolvers = new Map<string, (deleted: boolean) => void>();
    const ipc = createStubIpc({
      addAnnotation: vi.fn(
        () =>
          new Promise<CodeReviewAnnotationRecord>((resolve) => {
            createResolvers.push(resolve);
          }),
      ),
      deleteAnnotation: vi.fn(
        (id) =>
          new Promise<boolean>((resolve) => {
            deleteResolvers.set(id, resolve);
          }),
      ),
    });

    let annotationsState: CodeReviewAnnotationRecord[] = [...SAMPLE_ANNOTATIONS];
    const setAnnotations = (
      updater: (prev: CodeReviewAnnotationRecord[]) => CodeReviewAnnotationRecord[],
    ) => {
      annotationsState = updater(annotationsState);
    };

    const createOne = applyInlineAnnotationCreate(
      ipc,
      {
        id: null,
        file_path: "src/auth/rbac.rs",
        line_start: 21,
        line_end: 21,
        severity: "high",
        category: "auth_rbac",
        body: "First concurrent note",
        linked_finding_id: null,
      },
      { isMounted: () => true, setAnnotations },
    );
    const createTwo = applyInlineAnnotationCreate(
      ipc,
      {
        id: null,
        file_path: "src/db/query.rs",
        line_start: 12,
        line_end: 12,
        severity: "medium",
        category: "sql_sink",
        body: "Second concurrent note",
        linked_finding_id: null,
      },
      { isMounted: () => true, setAnnotations },
    );
    const deleteExisting = applyInlineAnnotationDelete(ipc, "cra-1", {
      isMounted: () => true,
      setAnnotations,
    });

    createResolvers[1]?.({
      id: "cra-new-2",
      file_path: "src/db/query.rs",
      line_start: 12,
      line_end: 12,
      severity: "medium",
      category: "sql_sink",
      body: "Second concurrent note",
      linked_finding_id: null,
      created_at_ms: 1733500302000,
      updated_at_ms: 1733500302000,
    });
    deleteResolvers.get("cra-1")?.(true);
    createResolvers[0]?.({
      id: "cra-new-1",
      file_path: "src/auth/rbac.rs",
      line_start: 21,
      line_end: 21,
      severity: "high",
      category: "auth_rbac",
      body: "First concurrent note",
      linked_finding_id: null,
      created_at_ms: 1733500301000,
      updated_at_ms: 1733500301000,
    });

    await Promise.all([createOne, createTwo, deleteExisting]);

    expect(annotationsState.map((ann) => ann.id)).toEqual(["cra-new-1", "cra-new-2"]);
  });

  it("fetches source when switching files in Source mode, cancels stale loads, surfaces errors, and resets cache on diff reload", async () => {
    let sourceByFile: Record<string, string> = {};
    let errorMessage: string | null = null;
    const onSourceLoaded = (updater: (prev: Record<string, string>) => Record<string, string>) => {
      sourceByFile = updater(sourceByFile);
    };
    const onError = (message: string | null) => {
      errorMessage = message;
    };

    const ipc = createStubIpc({
      readFileSource: vi.fn(async ({ filePath }) => ({
        file_path: filePath,
        content: `content of ${filePath}`,
        line_count: 1,
      })),
    });

    // (a) Switching files in Source mode fetches each uncached file and skips already-cached ones
    startSelectedFileSourceLoad({
      viewMode: "source",
      selectedFilePath: "src/db/query.rs",
      repoPath: "/workspace/repo-a",
      sourceByFile,
      ipc,
      locale: "en",
      isMounted: () => true,
      onSourceLoaded,
      onError,
    });
    await Promise.resolve();
    await Promise.resolve();
    expect(sourceByFile["src/db/query.rs"]).toBe("content of src/db/query.rs");
    expect(errorMessage).toBeNull();

    startSelectedFileSourceLoad({
      viewMode: "source",
      selectedFilePath: "src/auth/rbac.rs",
      repoPath: "/workspace/repo-a",
      sourceByFile,
      ipc,
      locale: "en",
      isMounted: () => true,
      onSourceLoaded,
      onError,
    });
    await Promise.resolve();
    await Promise.resolve();
    expect(sourceByFile["src/auth/rbac.rs"]).toBe("content of src/auth/rbac.rs");
    expect(ipc.readFileSource).toHaveBeenCalledTimes(2);
    expect(ipc.readFileSource).toHaveBeenNthCalledWith(2, {
      repoPath: "/workspace/repo-a",
      filePath: "src/auth/rbac.rs",
    });

    // Cached entry is skipped on subsequent selection
    startSelectedFileSourceLoad({
      viewMode: "source",
      selectedFilePath: "src/db/query.rs",
      repoPath: "/workspace/repo-a",
      sourceByFile,
      ipc,
      locale: "en",
      isMounted: () => true,
      onSourceLoaded,
      onError,
    });
    expect(ipc.readFileSource).toHaveBeenCalledTimes(2);

    // Rapid switch cancellation ignores stale late-resolving source response
    const staleReadmeDeferred: {
      resolve: ((value: CodeReviewFileSource | null) => void) | null;
    } = { resolve: null };
    const racingIpc = createStubIpc({
      readFileSource: vi.fn(
        ({ filePath }) =>
          new Promise<CodeReviewFileSource | null>((resolve) => {
            if (filePath === "README.md") {
              staleReadmeDeferred.resolve = resolve;
              return;
            }
            resolve({ file_path: filePath, content: `fresh ${filePath}`, line_count: 1 });
          }),
      ),
    });
    const cancelReadme = startSelectedFileSourceLoad({
      viewMode: "source",
      selectedFilePath: "README.md",
      repoPath: "/workspace/repo-a",
      sourceByFile,
      ipc: racingIpc,
      locale: "en",
      isMounted: () => true,
      onSourceLoaded,
      onError,
    });
    cancelReadme?.();
    staleReadmeDeferred.resolve?.({
      file_path: "README.md",
      content: "stale readme",
      line_count: 1,
    });
    await Promise.resolve();
    await Promise.resolve();
    expect(Object.hasOwn(sourceByFile, "README.md")).toBe(false);

    // (b) readFileSource rejection surfaces the error message and renders in CodeReviewPane
    const failingIpc = createStubIpc({
      readFileSource: vi.fn(async () => {
        throw new Error("Path escapes confined repository root");
      }),
    });
    startSelectedFileSourceLoad({
      viewMode: "source",
      selectedFilePath: "README.md",
      repoPath: "/workspace/repo-a",
      sourceByFile,
      ipc: failingIpc,
      locale: "en",
      isMounted: () => true,
      onSourceLoaded,
      onError,
    });
    await Promise.resolve();
    await Promise.resolve();
    expect(errorMessage).toBe("Path escapes confined repository root");

    const errorHtml = renderToStaticMarkup(
      <CodeReviewPane
        locale="en"
        initialDiff={SAMPLE_DIFF}
        initialHotspots={SAMPLE_HOTSPOTS}
        initialFileRecords={SAMPLE_FILE_RECORDS}
        initialViewMode="source"
        initialSelectedFile="README.md"
        initialErrorMessage={errorMessage}
      />,
    );
    expect(errorHtml).toContain("Path escapes confined repository root");

    // Non-Error rejection falls back to localized errorLoadFailed message
    const nonErrorFailingIpc = createStubIpc({
      readFileSource: vi.fn(async () => {
        throw "unexpected-failure";
      }),
    });
    startSelectedFileSourceLoad({
      viewMode: "source",
      selectedFilePath: "README.md",
      repoPath: "/workspace/repo-a",
      sourceByFile,
      ipc: nonErrorFailingIpc,
      locale: "en",
      isMounted: () => true,
      onSourceLoaded,
      onError,
    });
    await Promise.resolve();
    await Promise.resolve();
    expect(errorMessage).toBe(tr("en", "codeReview.errorLoadFailed"));

    // (c) Reloading a diff clears cached sources and updates activeRepoPath so stale source from a prior repo/ref never renders
    let activeRepoPath = "/workspace/repo-a";
    const reloadedSession = await loadCodeReviewSession(ipc, {
      repoPath: "/workspace/repo-b",
      baseRef: "main",
      headRef: "HEAD",
    });
    applyLoadedCodeReviewSession(reloadedSession, {
      setActiveRepoPath: (nextRepoPath) => {
        activeRepoPath = nextRepoPath;
      },
      setDiff: vi.fn(),
      setHotspots: vi.fn(),
      setFileRecords: vi.fn(),
      setAnnotations: vi.fn(),
      setSourceByFile: (nextSources) => {
        sourceByFile = nextSources;
      },
      setComposerLine: vi.fn(),
      setSelectedFilePath: vi.fn(),
    });
    expect(activeRepoPath).toBe("/workspace/repo-b");
    expect(sourceByFile).toEqual({});

    const repoBIpc = createStubIpc({
      readFileSource: vi.fn(async ({ filePath }) => ({
        file_path: filePath,
        content: `repo-b fresh ${filePath}`,
        line_count: 1,
      })),
    });
    startSelectedFileSourceLoad({
      viewMode: "source",
      selectedFilePath: "src/db/query.rs",
      repoPath: activeRepoPath,
      sourceByFile,
      ipc: repoBIpc,
      locale: "en",
      isMounted: () => true,
      onSourceLoaded,
      onError,
    });
    await Promise.resolve();
    await Promise.resolve();
    expect(sourceByFile["src/db/query.rs"]).toBe("repo-b fresh src/db/query.rs");
  });

  it("does not invoke readFileSource while editing draft repoPath in Source mode until Load Diff succeeds", async () => {
    interface RenderedElementLike {
      type?: unknown;
      props?: Record<string, unknown>;
    }
    interface EffectRecord {
      kind: "effect";
      deps: readonly unknown[] | undefined;
      cleanup: (() => void) | undefined;
    }

    const isRenderedElement = (node: unknown): node is RenderedElementLike =>
      Boolean(node && typeof node === "object" && "type" in node && "props" in node);

    const findElement = (
      node: unknown,
      predicate: (el: RenderedElementLike) => boolean,
    ): RenderedElementLike | null => {
      if (Array.isArray(node)) {
        for (const child of node) {
          const match = findElement(child, predicate);
          if (match) {
            return match;
          }
        }
        return null;
      }
      if (!isRenderedElement(node)) {
        return null;
      }
      if (predicate(node)) {
        return node;
      }
      return findElement(node.props?.children, predicate);
    };

    const depsChanged = (
      prev: readonly unknown[] | undefined,
      next: readonly unknown[] | undefined,
    ): boolean => {
      if (!prev || !next || prev.length !== next.length) {
        return true;
      }
      for (let i = 0; i < prev.length; i += 1) {
        if (!Object.is(prev[i], next[i])) {
          return true;
        }
      }
      return false;
    };

    const slots: unknown[] = [];
    let cursor = 0;
    let dirty = false;
    let pendingEffects: Array<{
      slot: number;
      effect: () => (() => void) | undefined;
      deps: readonly unknown[] | undefined;
    }> = [];

    vi.resetModules();
    vi.doMock("react", async (importOriginal) => {
      const actual = await importOriginal<typeof import("react")>();
      return {
        ...actual,
        useState<T>(initial: T | (() => T)) {
          const idx = cursor;
          cursor += 1;
          if (!(idx in slots)) {
            slots[idx] = typeof initial === "function" ? (initial as () => T)() : initial;
          }
          const setState = (next: T | ((prev: T) => T)) => {
            const prev = slots[idx] as T;
            const resolved = typeof next === "function" ? (next as (p: T) => T)(prev) : next;
            if (!Object.is(prev, resolved)) {
              slots[idx] = resolved;
              dirty = true;
            }
          };
          return [slots[idx] as T, setState] as const;
        },
        useRef<T>(initial: T) {
          const idx = cursor;
          cursor += 1;
          if (!(idx in slots)) {
            slots[idx] = { current: initial };
          }
          return slots[idx] as { current: T };
        },
        useMemo<T>(factory: () => T, deps: readonly unknown[]) {
          const idx = cursor;
          cursor += 1;
          const prev = slots[idx] as { value: T; deps: readonly unknown[] } | undefined;
          if (!prev || depsChanged(prev.deps, deps)) {
            const value = factory();
            slots[idx] = { value, deps };
            return value;
          }
          return prev.value;
        },
        useCallback<T extends (...args: never[]) => unknown>(fn: T, deps: readonly unknown[]) {
          const idx = cursor;
          cursor += 1;
          const prev = slots[idx] as { value: T; deps: readonly unknown[] } | undefined;
          if (!prev || depsChanged(prev.deps, deps)) {
            slots[idx] = { value: fn, deps };
            return fn;
          }
          return prev.value;
        },
        useEffect(effect: () => (() => void) | undefined, deps?: readonly unknown[]) {
          const idx = cursor;
          cursor += 1;
          pendingEffects.push({ slot: idx, effect, deps });
        },
      };
    });

    try {
      const { CodeReviewPane: LiveCodeReviewPane } = await import("./CodeReviewPane");
      const ipc = createStubIpc({
        readFileSource: vi.fn(async ({ repoPath, filePath }) => ({
          file_path: filePath,
          content: `${repoPath}::${filePath}`,
          line_count: 1,
        })),
      });

      const props = {
        locale: "en" as const,
        initialRepoPath: "",
        initialDiff: SAMPLE_DIFF,
        initialHotspots: SAMPLE_HOTSPOTS,
        initialFileRecords: SAMPLE_FILE_RECORDS,
        initialViewMode: "source" as const,
        ipc,
      };

      let tree: unknown = null;
      const renderOnce = () => {
        cursor = 0;
        dirty = false;
        pendingEffects = [];
        tree = LiveCodeReviewPane(props);
        for (const item of pendingEffects) {
          const prev = slots[item.slot] as EffectRecord | undefined;
          if (!prev || depsChanged(prev.deps, item.deps)) {
            prev?.cleanup?.();
            const cleanup = item.effect();
            slots[item.slot] = {
              kind: "effect",
              deps: item.deps,
              cleanup,
            } satisfies EffectRecord;
          }
        }
      };

      const settle = async () => {
        for (let pass = 0; pass < 8; pass += 1) {
          if (dirty) {
            renderOnce();
          }
          await new Promise<void>((resolve) => {
            setTimeout(resolve, 0);
          });
          if (!dirty) {
            break;
          }
        }
      };

      const getRepoInput = () => {
        const el = findElement(
          tree,
          (node) =>
            node.type === "input" &&
            node.props?.["aria-label"] === tr("en", "codeReview.repoPathLabel"),
        );
        expect(el).not.toBeNull();
        return el as RenderedElementLike;
      };

      const getToolbarForm = () => {
        const el = findElement(
          tree,
          (node) =>
            node.type === "form" &&
            findElement(
              node,
              (child) =>
                child.type === "input" &&
                child.props?.["aria-label"] === tr("en", "codeReview.repoPathLabel"),
            ) !== null,
        );
        expect(el).not.toBeNull();
        return el as RenderedElementLike;
      };

      const typeRepoPath = async (value: string) => {
        const onChange = getRepoInput().props?.onChange;
        expect(typeof onChange).toBe("function");
        (onChange as (event: { target: { value: string } }) => void)({ target: { value } });
        await settle();
      };

      const submitLoadDiff = async () => {
        const onSubmit = getToolbarForm().props?.onSubmit;
        expect(typeof onSubmit).toBe("function");
        const preventDefault = vi.fn();
        (onSubmit as (event: { preventDefault: () => void }) => void)({ preventDefault });
        expect(preventDefault).toHaveBeenCalledTimes(1);
        await settle();
      };

      // Initial mount in Source mode with empty initialRepoPath does not fetch source
      renderOnce();
      await settle();
      expect(ipc.readFileSource).not.toHaveBeenCalled();

      // Typing draft repoPath keystroke-by-keystroke must NOT trigger readFileSource
      for (const draft of ["/", "/w", "/workspace", "/workspace/repo-a"]) {
        await typeRepoPath(draft);
      }
      expect(getRepoInput().props?.value).toBe("/workspace/repo-a");
      expect(ipc.readFileSource).not.toHaveBeenCalled();

      // Submitting Load Diff commits activeRepoPath and loads source once for repo-a
      await submitLoadDiff();
      expect(ipc.loadDiff).toHaveBeenCalledTimes(1);
      expect(ipc.loadDiff).toHaveBeenLastCalledWith({
        repoPath: "/workspace/repo-a",
        baseRef: "main",
        headRef: "HEAD",
      });
      expect(ipc.readFileSource).toHaveBeenCalledTimes(1);
      expect(ipc.readFileSource).toHaveBeenLastCalledWith({
        repoPath: "/workspace/repo-a",
        filePath: "src/db/query.rs",
      });

      // Editing draft repoPath toward repo-b without submitting must NOT call readFileSource
      for (const draft of ["/workspace/repo-", "/workspace/repo-b", "  /workspace/repo-b  "]) {
        await typeRepoPath(draft);
      }
      expect(ipc.readFileSource).toHaveBeenCalledTimes(1);

      // Switching to another uncached file while draft holds repo-b still reads from activeRepoPath (repo-a)
      const rbacButton = findElement(
        tree,
        (node) => node.type === "button" && node.props?.["data-file-path"] === "src/auth/rbac.rs",
      );
      expect(rbacButton).not.toBeNull();
      const onSelectRbac = rbacButton?.props?.onClick;
      expect(typeof onSelectRbac).toBe("function");
      if (typeof onSelectRbac === "function") {
        onSelectRbac();
      }
      await settle();
      expect(ipc.readFileSource).toHaveBeenCalledTimes(2);
      expect(ipc.readFileSource).toHaveBeenLastCalledWith({
        repoPath: "/workspace/repo-a",
        filePath: "src/auth/rbac.rs",
      });

      // Failed Load Diff keeps activeRepoPath at repo-a and never reads from the rejected draft path
      vi.mocked(ipc.loadDiff).mockRejectedValueOnce(new Error("Repository not found"));
      await typeRepoPath("/workspace/bad-repo");
      await submitLoadDiff();
      expect(ipc.readFileSource).toHaveBeenCalledTimes(2);

      // Submitting a valid Load Diff for repo-b updates activeRepoPath, clears cache, and reloads source cleanly
      await typeRepoPath("  /workspace/repo-b  ");
      await submitLoadDiff();
      expect(ipc.loadDiff).toHaveBeenLastCalledWith({
        repoPath: "/workspace/repo-b",
        baseRef: "main",
        headRef: "HEAD",
      });
      expect(ipc.readFileSource).toHaveBeenCalledTimes(3);
      expect(ipc.readFileSource).toHaveBeenLastCalledWith({
        repoPath: "/workspace/repo-b",
        filePath: "src/db/query.rs",
      });
      const loadedSourceLine = findElement(
        tree,
        (node) => node.type === "div" && node.props?.["data-source-line"] === 1,
      );
      expect(JSON.stringify(loadedSourceLine)).toContain("/workspace/repo-b::src/db/query.rs");
    } finally {
      for (const slot of slots) {
        if (
          slot &&
          typeof slot === "object" &&
          "kind" in slot &&
          (slot as EffectRecord).kind === "effect"
        ) {
          (slot as EffectRecord).cleanup?.();
        }
      }
      vi.doUnmock("react");
      vi.resetModules();
    }
  });
});

describe("CodeReviewPane keyboard navigation & focus guards", () => {
  it("handles J/K, ArrowDown/ArrowUp, 1-4 status shortcuts, and Escape when active", () => {
    const rows = buildRankedFileRows(
      SAMPLE_DIFF,
      SAMPLE_HOTSPOTS,
      SAMPLE_FILE_RECORDS,
      SAMPLE_ANNOTATIONS,
    );

    expect(
      resolveCodeReviewKeyAction({ key: "j" }, { isActive: true, hasSelectedFile: true }),
    ).toEqual({
      kind: "navigate",
      delta: 1,
    });
    expect(
      resolveCodeReviewKeyAction({ key: "J" }, { isActive: true, hasSelectedFile: true }),
    ).toEqual({
      kind: "navigate",
      delta: 1,
    });
    expect(
      resolveCodeReviewKeyAction({ key: "ArrowDown" }, { isActive: true, hasSelectedFile: true }),
    ).toEqual({ kind: "navigate", delta: 1 });
    expect(
      resolveCodeReviewKeyAction({ key: "k" }, { isActive: true, hasSelectedFile: true }),
    ).toEqual({
      kind: "navigate",
      delta: -1,
    });
    expect(
      resolveCodeReviewKeyAction({ key: "K" }, { isActive: true, hasSelectedFile: true }),
    ).toEqual({
      kind: "navigate",
      delta: -1,
    });
    expect(
      resolveCodeReviewKeyAction({ key: "ArrowUp" }, { isActive: true, hasSelectedFile: true }),
    ).toEqual({ kind: "navigate", delta: -1 });

    // File selection stepping & clamping
    expect(getNextSelectedFilePath(rows, "src/db/query.rs", 1)).toBe("src/auth/rbac.rs");
    expect(getNextSelectedFilePath(rows, "src/auth/rbac.rs", 1)).toBe("README.md");
    expect(getNextSelectedFilePath(rows, "README.md", 1)).toBe("README.md");
    expect(getNextSelectedFilePath(rows, "README.md", -1)).toBe("src/auth/rbac.rs");
    expect(getNextSelectedFilePath(rows, "src/db/query.rs", -1)).toBe("src/db/query.rs");

    // 1-4 status toggle shortcuts
    CODE_REVIEW_STATUS_ORDER.forEach((status, idx) => {
      expect(
        resolveCodeReviewKeyAction(
          { key: String(idx + 1) },
          { isActive: true, hasSelectedFile: true },
        ),
      ).toEqual({ kind: "set_status", status });
    });
    expect(
      resolveCodeReviewKeyAction({ key: "3" }, { isActive: true, hasSelectedFile: false }),
    ).toBeNull();
    expect(
      resolveCodeReviewKeyAction({ key: "Escape" }, { isActive: true, hasSelectedFile: true }),
    ).toEqual({ kind: "close_composer" });
  });

  it("ignores shortcuts in inputs/textareas/selects/contenteditable, with modifiers, and when inactive", () => {
    const editableTargets = [
      { tagName: "INPUT" },
      { tagName: "TEXTAREA" },
      { tagName: "SELECT" },
      { tagName: "DIV", isContentEditable: true },
      { tagName: "DIV", contentEditable: "true" },
      { tagName: "SPAN", contentEditable: "plaintext-only" },
    ];
    for (const target of editableTargets) {
      expect(
        resolveCodeReviewKeyAction({ key: "j", target }, { isActive: true, hasSelectedFile: true }),
      ).toBeNull();
      expect(
        resolveCodeReviewKeyAction({ key: "k", target }, { isActive: true, hasSelectedFile: true }),
      ).toBeNull();
      expect(
        resolveCodeReviewKeyAction({ key: "4", target }, { isActive: true, hasSelectedFile: true }),
      ).toBeNull();
    }

    // Inactive pane ignores all shortcuts
    expect(
      resolveCodeReviewKeyAction({ key: "j" }, { isActive: false, hasSelectedFile: true }),
    ).toBeNull();
    expect(
      resolveCodeReviewKeyAction({ key: "4" }, { isActive: false, hasSelectedFile: true }),
    ).toBeNull();

    // Global modifier chords (Cmd+J, Cmd+K, Cmd+1..4, Ctrl+K) must never collide
    expect(
      resolveCodeReviewKeyAction(
        { key: "j", metaKey: true },
        { isActive: true, hasSelectedFile: true },
      ),
    ).toBeNull();
    expect(
      resolveCodeReviewKeyAction(
        { key: "k", ctrlKey: true },
        { isActive: true, hasSelectedFile: true },
      ),
    ).toBeNull();
    expect(
      resolveCodeReviewKeyAction(
        { key: "1", metaKey: true },
        { isActive: true, hasSelectedFile: true },
      ),
    ).toBeNull();
    expect(
      resolveCodeReviewKeyAction(
        { key: "k", altKey: true },
        { isActive: true, hasSelectedFile: true },
      ),
    ).toBeNull();
  });

  it("ignores Escape, j/k, ArrowDown/ArrowUp, and 1-4 when event.defaultPrevented is true", () => {
    const guardedKeys = ["Escape", "j", "J", "k", "K", "ArrowDown", "ArrowUp", "1", "2", "3", "4"];
    for (const key of guardedKeys) {
      expect(
        resolveCodeReviewKeyAction(
          { key, defaultPrevented: true },
          { isActive: true, hasSelectedFile: true },
        ),
      ).toBeNull();
      expect(
        resolveCodeReviewKeyAction(
          { key, defaultPrevented: false },
          { isActive: true, hasSelectedFile: true },
        ),
      ).not.toBeNull();
    }
  });
});

describe("CodeReview typed IPC client wrappers & EN/VI i18n parity", () => {
  it("provides safe non-Tauri preview fallbacks and validates annotation boundaries", async () => {
    expect(
      await loadCodeReviewDiff({ repoPath: "/tmp/repo", baseRef: "main", headRef: "HEAD" }),
    ).toBeNull();
    expect(
      await readCodeReviewFileSource({ repoPath: "/tmp/repo", filePath: "src/lib.rs" }),
    ).toBeNull();
    expect(await listCodeReviewFiles()).toEqual([]);
    expect(await listCodeReviewAnnotations()).toEqual([]);

    const statusRecord = await setCodeReviewFileStatus({
      filePath: "src/auth/rbac.rs",
      status: "flagged",
    });
    expect(statusRecord.file_path).toBe("src/auth/rbac.rs");
    expect(statusRecord.status).toBe("flagged");

    const saved = await addCodeReviewAnnotation({
      id: null,
      file_path: "src/auth/rbac.rs",
      line_start: 21,
      line_end: 21,
      severity: "high",
      category: "auth_rbac",
      body: "Verify role equality instead of substring match.",
      linked_finding_id: null,
    });
    expect(saved.id).toMatch(/^cra-local-/);
    expect(saved.severity).toBe("high");
    expect(await deleteCodeReviewAnnotation(saved.id)).toBe(true);

    await expect(
      addCodeReviewAnnotation({
        id: null,
        file_path: "src/auth/rbac.rs",
        line_start: 21,
        line_end: 21,
        severity: "medium",
        category: "general",
        body: "   ",
        linked_finding_id: null,
      }),
    ).rejects.toThrow("Annotation body must not be empty");

    await expect(
      addCodeReviewAnnotation({
        id: null,
        file_path: "src/auth/rbac.rs",
        line_start: 0,
        line_end: 1,
        severity: "medium",
        category: "general",
        body: "Bad line start",
        linked_finding_id: null,
      }),
    ).rejects.toThrow("line_start");

    const summary = await getCodeReviewCoverageSummary();
    expect(summary).toEqual({
      total_files: 0,
      unreviewed: 0,
      in_review: 0,
      clean: 0,
      flagged: 0,
      total_annotations: 0,
      highest_hotspot_score: 0,
    });
  });

  it("dispatches exact Tauri command names and arguments when Tauri runtime is active", async () => {
    (globalThis as { window?: { __TAURI_INTERNALS__: Record<string, unknown> } }).window = {
      __TAURI_INTERNALS__: {},
    };
    mockTauriInvoke.mockImplementation(async (command: string) => {
      switch (command) {
        case "code_review_load_diff_cmd":
          return { diff: SAMPLE_DIFF, hotspots: SAMPLE_HOTSPOTS };
        case "code_review_read_file_cmd":
          return { file_path: "src/db/query.rs", content: "fn main() {}", line_count: 1 };
        case "code_review_list_files_cmd":
          return SAMPLE_FILE_RECORDS;
        case "code_review_set_file_status_cmd":
          return { ...QUERY_FILE_RECORD, status: "clean" };
        case "code_review_add_annotation_cmd":
          return QUERY_ANNOTATION;
        case "code_review_list_annotations_cmd":
          return SAMPLE_ANNOTATIONS;
        case "code_review_delete_annotation_cmd":
          return true;
        case "code_review_coverage_summary_cmd":
          return computeCoverageSummary(
            buildRankedFileRows(
              SAMPLE_DIFF,
              SAMPLE_HOTSPOTS,
              SAMPLE_FILE_RECORDS,
              SAMPLE_ANNOTATIONS,
            ),
            SAMPLE_ANNOTATIONS,
          );
        default:
          return null;
      }
    });

    const bundle = await loadCodeReviewDiff({
      repoPath: "/repo",
      baseRef: "main",
      headRef: "HEAD",
    });
    expect(bundle?.diff.files).toHaveLength(3);
    expect(mockTauriInvoke).toHaveBeenCalledWith("code_review_load_diff_cmd", {
      repoPath: "/repo",
      baseRef: "main",
      headRef: "HEAD",
    });

    const source = await readCodeReviewFileSource({
      repoPath: "/repo",
      filePath: "src/db/query.rs",
    });
    expect(source?.line_count).toBe(1);
    expect(mockTauriInvoke).toHaveBeenCalledWith("code_review_read_file_cmd", {
      repoPath: "/repo",
      filePath: "src/db/query.rs",
    });

    await listCodeReviewFiles({ status: "flagged", limit: 50 });
    expect(mockTauriInvoke).toHaveBeenCalledWith("code_review_list_files_cmd", {
      status: "flagged",
      limit: 50,
    });

    await setCodeReviewFileStatus({ filePath: "src/db/query.rs", status: "clean" });
    expect(mockTauriInvoke).toHaveBeenCalledWith("code_review_set_file_status_cmd", {
      filePath: "src/db/query.rs",
      status: "clean",
    });

    await addCodeReviewAnnotation({
      id: null,
      file_path: "src/db/query.rs",
      line_start: 11,
      line_end: 11,
      severity: "critical",
      category: "sql_sink",
      body: "SQLi",
      linked_finding_id: null,
    });
    expect(mockTauriInvoke).toHaveBeenCalledWith("code_review_add_annotation_cmd", {
      input: {
        id: null,
        file_path: "src/db/query.rs",
        line_start: 11,
        line_end: 11,
        severity: "critical",
        category: "sql_sink",
        body: "SQLi",
        linked_finding_id: null,
      },
    });

    await listCodeReviewAnnotations({ filePath: "src/db/query.rs", limit: 100 });
    expect(mockTauriInvoke).toHaveBeenCalledWith("code_review_list_annotations_cmd", {
      filePath: "src/db/query.rs",
      limit: 100,
    });

    await deleteCodeReviewAnnotation("cra-1");
    expect(mockTauriInvoke).toHaveBeenCalledWith("code_review_delete_annotation_cmd", {
      id: "cra-1",
    });

    const summary = await getCodeReviewCoverageSummary();
    expect(summary.total_files).toBe(3);
    expect(mockTauriInvoke).toHaveBeenCalledWith("code_review_coverage_summary_cmd", undefined);
  });

  it("maintains 100% EN/VI i18n key parity for all CodeReviewPane labels and renders Vietnamese cleanly", () => {
    const enDict = getI18nDictionary("en");
    const viDict = getI18nDictionary("vi");
    const enKeys = Object.keys(enDict).sort();
    const viKeys = Object.keys(viDict).sort();

    expect(viKeys).toEqual(enKeys);
    expect(getSupportedI18nKeys().length).toBe(enKeys.length);

    const codeReviewKeys = enKeys.filter((key) => key.startsWith("codeReview."));
    expect(codeReviewKeys.length).toBeGreaterThanOrEqual(40);
    for (const key of codeReviewKeys) {
      expect(enDict[key]?.trim().length).toBeGreaterThan(0);
      expect(viDict[key]?.trim().length).toBeGreaterThan(0);
    }

    for (const category of HOTSPOT_CATEGORY_ORDER) {
      expect(getHotspotCategoryLabel("en", category).trim().length).toBeGreaterThan(0);
      expect(getHotspotCategoryLabel("vi", category).trim().length).toBeGreaterThan(0);
    }

    const viHtml = renderToStaticMarkup(
      <CodeReviewPane
        locale="vi"
        initialDiff={SAMPLE_DIFF}
        initialHotspots={SAMPLE_HOTSPOTS}
        initialFileRecords={SAMPLE_FILE_RECORDS}
        initialAnnotations={SAMPLE_ANNOTATIONS}
      />,
    );
    expect(viHtml).toContain(tr("vi", "codeReview.title"));
    expect(viHtml).toContain(tr("vi", "codeReview.status.flagged"));
    expect(viHtml).toContain(tr("vi", "codeReview.status.in_review"));
    expect(viHtml).toContain(tr("vi", "codeReview.status.clean"));
    expect(viHtml).toContain(tr("vi", "codeReview.status.unreviewed"));
    expect(viHtml).toContain(tr("vi", "codeReview.category.sql_sink"));
  });
});
