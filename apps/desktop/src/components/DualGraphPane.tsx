import {
  addEdge,
  Background,
  type Connection,
  Controls,
  type Edge,
  type Node,
  type NodeChange,
  Position,
  ReactFlow,
  useEdgesState,
  useNodesState,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { GRAPH_NODE_WIDTH, layoutGraph } from "../lib/graphLayout";
import { invokeNative } from "../lib/ipc";
import { type MessageSelection, trafficMessage } from "../lib/messageActions";
import { notify } from "../lib/notify";
import type {
  AssetEnrichmentItem,
  GraphEdgeData,
  GraphNodeData,
  HypothesisItem,
  SearchableAssetItem,
  SiteMapHostItem,
} from "../lib/types";
import { CodeViewer } from "./CodeViewer";
import { useMessageActions } from "./MessageContextMenu";
import {
  AddIcon,
  LockKeyholeIcon,
  MagnifierIcon,
  Radar2Icon,
  RefreshIcon,
  SendSquareIcon,
  TrashBinMinimalisticIcon,
} from "./PentaIcons";
import { ProSelect } from "./ProSelect";
import { RuneBadge } from "./RunePrimitives";
import { SlidingSeg } from "./SlidingSeg";
import {
  Button,
  Pressable,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeaderCell,
  TableRow,
  TextArea,
  TextInput,
} from "./ui";

interface RepeaterSeed {
  method: string;
  url: string;
  body?: string;
}

function endpointMessage({ method, url, body }: RepeaterSeed): MessageSelection {
  return {
    ref: { kind: "raw", request: { method, url, headers: [], body: body ?? "" } },
    side: "request",
  };
}

interface SiteMapPathNode {
  segment: string;
  fullPath: string;
  url: string;
  methods: string[];
  findingCount: number;
  endpointCount: number;
  latestTrafficId?: number;
  sampleBody?: string;
  nodeIds: string[];
  children: SiteMapPathNode[];
}

export interface SiteMapOriginGroup {
  origin: string;
  scheme: "http" | "https";
  host: string;
  tlsPadlock: boolean;
  inScope: boolean;
  methods: string[];
  findingCount: number;
  endpointCount: number;
  children: SiteMapPathNode[];
}

interface ImportedApiEndpointItem {
  method: string;
  path: string;
  url: string;
  summary?: string;
  sample_body?: string;
}

type DualGraphView = "asset" | "sitemap" | "exploration" | "hypotheses" | "import";

interface Props {
  assetNodes: GraphNodeData[];
  assetEdges: GraphEdgeData[];
  explorationNodes: GraphNodeData[];
  explorationEdges: GraphEdgeData[];
  onRefreshGraphs: () => void;
  initialView?: DualGraphView;
}

/**
 * Build a normalized endpoint URL from a site-map host and path:
 * - Preserves an existing `http://` or `https://` scheme (lowercased), defaulting to `http://`.
 * - Trims trailing slashes on the host and ensures a single leading `/` on the path.
 */
export function buildSiteMapEndpointUrl(host: string, path: string): string {
  const trimmedHost = host.trim().replace(/\/+$/, "");
  const schemeMatch = /^(https?):\/\/(.*)$/i.exec(trimmedHost);
  const normalizedHost = schemeMatch
    ? `${(schemeMatch[1] ?? "http").toLowerCase()}://${schemeMatch[2] ?? ""}`
    : `http://${trimmedHost}`;
  const trimmedPath = path.trim();
  const normalizedPath = `/${trimmedPath.replace(/^\/+/, "")}`;
  return `${normalizedHost}${normalizedPath}`;
}

interface ParsedNodeMetadata {
  url?: string;
  host?: string;
  path?: string;
  method?: string;
  methods: string[];
  body?: string;
  inScope?: boolean;
  findingCount: number;
  latestTrafficId?: number;
  assetId?: string;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function readStringField(
  obj: Record<string, unknown>,
  keys: readonly string[],
): string | undefined {
  for (const key of keys) {
    const val = obj[key];
    if (typeof val === "string" && val.trim().length > 0) {
      return val.trim();
    }
  }
  return undefined;
}

function parseNodeMetadata(raw?: string): ParsedNodeMetadata {
  const empty: ParsedNodeMetadata = { methods: [], findingCount: 0 };
  if (!raw) {
    return empty;
  }
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!isPlainRecord(parsed)) {
      return empty;
    }
    const methods: string[] = [];
    const singleMethod = readStringField(parsed, ["method"]);
    if (singleMethod) {
      methods.push(singleMethod.toUpperCase());
    }
    if (Array.isArray(parsed.methods)) {
      for (const m of parsed.methods) {
        if (typeof m === "string" && m.trim().length > 0) {
          methods.push(m.trim().toUpperCase());
        }
      }
    }

    let inScope: boolean | undefined;
    if (typeof parsed.inScope === "boolean") {
      inScope = parsed.inScope;
    } else if (typeof parsed.in_scope === "boolean") {
      inScope = parsed.in_scope;
    } else if (typeof parsed.scope === "string") {
      const lowered = parsed.scope.trim().toLowerCase();
      if (lowered === "out_of_scope" || lowered === "out-of-scope" || lowered === "denied") {
        inScope = false;
      } else if (lowered === "in_scope" || lowered === "in-scope" || lowered === "allowed") {
        inScope = true;
      }
    }

    let findingCount = 0;
    if (typeof parsed.findingCount === "number" && Number.isFinite(parsed.findingCount)) {
      findingCount = Math.max(0, Math.floor(parsed.findingCount));
    } else if (typeof parsed.finding_count === "number" && Number.isFinite(parsed.finding_count)) {
      findingCount = Math.max(0, Math.floor(parsed.finding_count));
    } else if (typeof parsed.findings === "number" && Number.isFinite(parsed.findings)) {
      findingCount = Math.max(0, Math.floor(parsed.findings));
    } else if (Array.isArray(parsed.findings)) {
      findingCount = parsed.findings.length;
    }
    const trafficId = parsed.latest_traffic_id ?? parsed.traffic_id;

    return {
      url: readStringField(parsed, ["url", "target", "endpoint", "endpoint_url"]),
      host: readStringField(parsed, ["host", "origin", "base_url", "baseUrl"]),
      path: readStringField(parsed, ["path"]),
      method: singleMethod?.toUpperCase(),
      methods,
      body: readStringField(parsed, ["sample_body", "sampleBody", "body"]),
      inScope,
      findingCount,
      latestTrafficId:
        typeof trafficId === "number" && Number.isSafeInteger(trafficId) && trafficId > 0
          ? trafficId
          : undefined,
      assetId: readStringField(parsed, ["assetId", "asset_id"]),
    };
  } catch {
    return empty;
  }
}

interface ParsedOriginParts {
  scheme: "http" | "https";
  host: string;
  origin: string;
  tlsPadlock: boolean;
  pathname: string;
  search: string;
}

function restoreTemplateBraces(value: string): string {
  return value.replace(/%7B/gi, "{").replace(/%7D/gi, "}");
}

function parseUrlOrOrigin(raw: string): ParsedOriginParts | null {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.startsWith("/")) {
    return null;
  }
  const hasScheme = /^https?:\/\//i.test(trimmed);
  const candidate = hasScheme ? trimmed : `http://${trimmed}`;
  try {
    const parsed = new URL(candidate);
    const scheme = parsed.protocol === "https:" ? "https" : "http";
    const host = parsed.host.toLowerCase();
    if (!host) {
      return null;
    }
    return {
      scheme,
      host,
      origin: `${scheme}://${host}`,
      tlsPadlock: scheme === "https",
      pathname: restoreTemplateBraces(parsed.pathname || "/"),
      search: restoreTemplateBraces(parsed.search || ""),
    };
  } catch {
    return null;
  }
}

function splitPathSegments(rawPath: string): { segments: string[]; cleanPath: string } {
  const withoutHash = rawPath.split("#")[0] ?? rawPath;
  const withoutQuery = withoutHash.split("?")[0] ?? withoutHash;
  const trimmed = withoutQuery.trim();
  const normalized = `/${trimmed.replace(/^\/+/, "")}`;
  const rawSegments = normalized.split("/").filter((seg) => seg.length > 0);
  if (rawSegments.length === 0) {
    return { segments: ["/"], cleanPath: "/" };
  }
  return {
    segments: rawSegments,
    cleanPath: `/${rawSegments.join("/")}`,
  };
}

interface MutablePathNode {
  segment: string;
  fullPath: string;
  url: string;
  ownMethods: Set<string>;
  ownFindingCount: number;
  ownEndpointCount: number;
  latestTrafficId?: number;
  sampleBody?: string;
  nodeIds: string[];
  children: Map<string, MutablePathNode>;
}

interface MutableOriginGroup {
  origin: string;
  scheme: "http" | "https";
  host: string;
  tlsPadlock: boolean;
  inScope: boolean;
  ownFindingCount: number;
  children: Map<string, MutablePathNode>;
}

function ensureOriginGroup(
  origins: Map<string, MutableOriginGroup>,
  parts: ParsedOriginParts,
  inScope?: boolean,
): MutableOriginGroup {
  const existing = origins.get(parts.origin);
  if (existing) {
    if (inScope === false) {
      existing.inScope = false;
    }
    return existing;
  }
  const created: MutableOriginGroup = {
    origin: parts.origin,
    scheme: parts.scheme,
    host: parts.host,
    tlsPadlock: parts.tlsPadlock,
    inScope: inScope ?? true,
    ownFindingCount: 0,
    children: new Map(),
  };
  origins.set(parts.origin, created);
  return created;
}

function insertPathSegments(
  originGroup: MutableOriginGroup,
  segments: string[],
  leafUrl: string,
): MutablePathNode {
  let map = originGroup.children;
  let current: MutablePathNode | null = null;
  const prefix: string[] = [];

  for (const segment of segments) {
    const fullPath = segment === "/" ? "/" : `/${[...prefix, segment].join("/")}`;
    if (segment !== "/") {
      prefix.push(segment);
    }
    let child = map.get(segment);
    if (!child) {
      child = {
        segment,
        fullPath,
        url: `${originGroup.origin}${fullPath}`,
        ownMethods: new Set(),
        ownFindingCount: 0,
        ownEndpointCount: 0,
        nodeIds: [],
        children: new Map(),
      };
      map.set(segment, child);
    }
    current = child;
    map = child.children;
  }

  if (!current) {
    return insertPathSegments(originGroup, ["/"], leafUrl);
  }
  current.url = leafUrl;
  return current;
}

function finalizePathNode(node: MutablePathNode): SiteMapPathNode {
  const children = Array.from(node.children.values())
    .sort((a, b) => a.segment.localeCompare(b.segment))
    .map(finalizePathNode);

  const methodSet = new Set(node.ownMethods);
  let findingCount = node.ownFindingCount;
  let endpointCount = node.ownEndpointCount;
  for (const child of children) {
    for (const m of child.methods) {
      methodSet.add(m);
    }
    findingCount += child.findingCount;
    endpointCount += child.endpointCount;
  }

  return {
    segment: node.segment,
    fullPath: node.fullPath,
    url: node.url,
    methods: Array.from(methodSet).sort((a, b) => a.localeCompare(b)),
    findingCount,
    endpointCount,
    latestTrafficId: node.latestTrafficId,
    sampleBody: node.sampleBody,
    nodeIds: node.nodeIds,
    children,
  };
}

const HTTP_METHOD_PREFIX_RE = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT)\s+(.+)$/i;

/**
 * Group asset and endpoint graph nodes deterministically by origin
 * (`scheme`, `host`, `tlsPadlock`, `inScope`) and nested URL path segments
 * with rolled-up HTTP method lists and finding counts.
 */
export function buildHierarchicalSiteMap(nodes: GraphNodeData[]): SiteMapOriginGroup[] {
  const origins = new Map<string, MutableOriginGroup>();
  let defaultOrigin: ParsedOriginParts | null = null;
  const nodeIdTargets = new Map<
    string,
    { origin: ParsedOriginParts; segments: string[]; url: string }
  >();

  const parsedEntries = nodes.map((node) => ({
    node,
    kind: node.kind.trim().toUpperCase(),
    meta: parseNodeMetadata(node.metadata),
  }));

  // Pass 1: register explicit origins.
  for (const { node, kind, meta } of parsedEntries) {
    if (kind !== "ORIGIN" && kind !== "HOST" && kind !== "DOMAIN") {
      continue;
    }
    const rawOrigin = meta.url ?? meta.host ?? node.label;
    const parts = parseUrlOrOrigin(rawOrigin);
    if (!parts) {
      continue;
    }
    const group = ensureOriginGroup(origins, parts, meta.inScope);
    group.ownFindingCount += meta.findingCount;
    if (!defaultOrigin) {
      defaultOrigin = parts;
    }
  }

  // Pass 2: insert endpoint/service URL paths into their origin's segment tree.
  for (const { node, kind, meta } of parsedEntries) {
    if (kind === "ORIGIN" || kind === "HOST" || kind === "DOMAIN" || kind === "FINDING") {
      continue;
    }
    const methodMatch = HTTP_METHOD_PREFIX_RE.exec(node.label.trim());
    const labelMethod = methodMatch?.[1]?.toUpperCase();
    const labelRemainder = (methodMatch?.[2] ?? node.label).trim();

    let resolvedOrigin: ParsedOriginParts | null = null;
    let rawPath = meta.path ?? "";
    let fullUrl = "";

    const directUrlCandidate =
      meta.url ?? (/^https?:\/\//i.test(labelRemainder) ? labelRemainder : undefined);
    if (directUrlCandidate) {
      const parsed = parseUrlOrOrigin(directUrlCandidate);
      if (parsed) {
        resolvedOrigin = parsed;
        rawPath = `${parsed.pathname}${parsed.search}`;
        fullUrl = `${parsed.origin}${parsed.pathname}${parsed.search}`;
      }
    }

    if (!resolvedOrigin) {
      const hostCandidate = meta.host ? parseUrlOrOrigin(meta.host) : defaultOrigin;
      if (hostCandidate && (rawPath.startsWith("/") || labelRemainder.startsWith("/"))) {
        resolvedOrigin = hostCandidate;
        rawPath = rawPath || labelRemainder;
        fullUrl = buildSiteMapEndpointUrl(hostCandidate.origin, rawPath);
      } else if (labelRemainder.startsWith("/")) {
        const fallback = parseUrlOrOrigin("http://unassigned");
        if (fallback) {
          resolvedOrigin = fallback;
          rawPath = labelRemainder;
          fullUrl = buildSiteMapEndpointUrl(fallback.origin, rawPath);
        }
      }
    }

    if (!resolvedOrigin) {
      continue;
    }

    const group = ensureOriginGroup(origins, resolvedOrigin, meta.inScope);
    const { segments } = splitPathSegments(rawPath);
    const leaf = insertPathSegments(group, segments, fullUrl);

    const methods = new Set<string>(meta.methods);
    if (labelMethod) {
      methods.add(labelMethod);
    }
    if (methods.size === 0) {
      methods.add("GET");
    }
    for (const m of methods) {
      leaf.ownMethods.add(m);
    }
    leaf.ownEndpointCount += 1;
    leaf.ownFindingCount += meta.findingCount;
    if (meta.latestTrafficId !== undefined && meta.latestTrafficId > (leaf.latestTrafficId ?? 0)) {
      leaf.latestTrafficId = meta.latestTrafficId;
    }
    leaf.nodeIds.push(node.id);
    if (meta.body && !leaf.sampleBody) {
      leaf.sampleBody = meta.body;
    }

    nodeIdTargets.set(node.id, { origin: resolvedOrigin, segments, url: fullUrl });
  }

  // Pass 3: attach finding nodes to their matching endpoint segment or origin.
  for (const { node, kind, meta } of parsedEntries) {
    if (kind !== "FINDING") {
      continue;
    }
    const delta = meta.findingCount > 0 ? meta.findingCount : 1;

    if (meta.assetId) {
      const target = nodeIdTargets.get(meta.assetId);
      if (target) {
        const group = ensureOriginGroup(origins, target.origin, meta.inScope);
        const leaf = insertPathSegments(group, target.segments, target.url);
        leaf.ownFindingCount += delta;
        continue;
      }
    }

    const embeddedUrlMatch = /https?:\/\/[^\s)]+/i.exec(node.label);
    const findingUrl = meta.url ?? embeddedUrlMatch?.[0];
    if (findingUrl) {
      const parsed = parseUrlOrOrigin(findingUrl);
      if (parsed) {
        const group = ensureOriginGroup(origins, parsed, meta.inScope);
        const { segments } = splitPathSegments(`${parsed.pathname}${parsed.search}`);
        const leaf = insertPathSegments(
          group,
          segments,
          `${parsed.origin}${parsed.pathname}${parsed.search}`,
        );
        leaf.ownFindingCount += delta;
        continue;
      }
    }

    const embeddedPathMatch = /\/[A-Za-z0-9._~:/?#[\]@!$&'()*+,;=%{}-]+/.exec(node.label);
    const findingPath = meta.path ?? embeddedPathMatch?.[0];
    const targetOrigin = meta.host ? parseUrlOrOrigin(meta.host) : defaultOrigin;
    if (targetOrigin) {
      const group = ensureOriginGroup(origins, targetOrigin, meta.inScope);
      if (findingPath) {
        const { segments } = splitPathSegments(findingPath);
        const leaf = insertPathSegments(
          group,
          segments,
          buildSiteMapEndpointUrl(targetOrigin.origin, findingPath),
        );
        leaf.ownFindingCount += delta;
      } else {
        group.ownFindingCount += delta;
      }
    }
  }

  return Array.from(origins.values())
    .map((group) => {
      const children = Array.from(group.children.values())
        .sort((a, b) => a.segment.localeCompare(b.segment))
        .map(finalizePathNode);
      const methodSet = new Set<string>();
      let findingCount = group.ownFindingCount;
      let endpointCount = 0;
      for (const child of children) {
        for (const m of child.methods) {
          methodSet.add(m);
        }
        findingCount += child.findingCount;
        endpointCount += child.endpointCount;
      }
      return {
        origin: group.origin,
        scheme: group.scheme,
        host: group.host,
        tlsPadlock: group.tlsPadlock,
        inScope: group.inScope,
        methods: Array.from(methodSet).sort((a, b) => a.localeCompare(b)),
        findingCount,
        endpointCount,
        children,
      };
    })
    .sort(
      (a, b) =>
        Number(b.inScope) - Number(a.inScope) ||
        a.host.localeCompare(b.host) ||
        a.scheme.localeCompare(b.scheme),
    );
}

function SiteMapTreeBranch({
  nodes,
  depth,
  parentLabel,
}: {
  nodes: SiteMapPathNode[];
  depth: number;
  parentLabel: string;
}) {
  const { bind, run } = useMessageActions();
  if (nodes.length === 0) {
    return null;
  }
  return (
    <ul
      aria-label={`Endpoints under ${parentLabel}`}
      style={{
        listStyle: "none",
        margin: 0,
        paddingLeft: depth > 1 ? "var(--space-md)" : "var(--space-xs)",
        borderLeft: depth > 1 ? "1px solid var(--border-subtle)" : "none",
      }}
    >
      {nodes.map((node) => {
        const hasChildren = node.children.length > 0;
        const primaryMethod = node.methods[0] ?? "GET";
        const isActionableEndpoint = node.nodeIds.length > 0 || !hasChildren;
        const selection = node.latestTrafficId ? trafficMessage(node.latestTrafficId) : null;
        return (
          <li key={node.fullPath} style={{ marginTop: 4 }}>
            <div
              {...bind(selection)}
              className="wb-toolbar-group"
              style={{
                justifyContent: "space-between",
                padding: "4px 6px",
                borderRadius: "var(--radius-sm)",
                background: isActionableEndpoint ? "var(--bg-surface)" : "transparent",
              }}
            >
              <div className="wb-toolbar-group" style={{ gap: 6, flexWrap: "wrap" }}>
                <span className="mono" style={{ fontSize: "var(--text-xs)", fontWeight: 500 }}>
                  {node.segment === "/" ? "/" : `/${node.segment}`}
                </span>
                {node.methods.map((method) => (
                  <RuneBadge key={`${node.fullPath}-${method}`} variant="subtle" mono>
                    {method}
                  </RuneBadge>
                ))}
                {node.findingCount > 0 && (
                  <RuneBadge variant="danger" mono>
                    {node.findingCount} finding{node.findingCount === 1 ? "" : "s"}
                  </RuneBadge>
                )}
              </div>
              {isActionableEndpoint && (
                <Button
                  size="sm"
                  aria-label={`Send ${primaryMethod} ${node.url} to Repeater`}
                  onClick={() =>
                    run(
                      "repeater",
                      selection ??
                        endpointMessage({
                          method: primaryMethod,
                          url: node.url,
                          body: node.sampleBody,
                        }),
                    )
                  }
                >
                  <SendSquareIcon size={12} aria-hidden="true" />
                  Send to Repeater
                </Button>
              )}
            </div>
            {hasChildren && (
              <SiteMapTreeBranch
                nodes={node.children}
                depth={depth + 1}
                parentLabel={node.fullPath}
              />
            )}
          </li>
        );
      })}
    </ul>
  );
}

function buildNodeStyle(highlighted: boolean) {
  return {
    background: highlighted ? "var(--accent-tint)" : "var(--bg-surface)",
    border: highlighted ? "1.5px solid var(--accent)" : "1px solid var(--border-strong)",
    borderRadius: "var(--radius-sm)",
    color: "var(--ink-primary)",
    fontSize: "var(--text-xs)",
    fontFamily: "var(--font-mono)",
    fontWeight: highlighted ? 600 : 500,
    padding: "var(--space-xs) var(--space-sm)",
    width: GRAPH_NODE_WIDTH,
  };
}

function toFlowNodes(
  items: GraphNodeData[],
  links: readonly { source: string; target: string }[],
  selectedId: string | null,
  draggedPositions: Map<string, { x: number; y: number }>,
): Node[] {
  const layout = layoutGraph(items, links);
  return items.map((item) => {
    const highlighted = item.id === selectedId || Boolean(item.focal);
    return {
      id: item.id,
      sourcePosition: Position.Right,
      targetPosition: Position.Left,
      position: draggedPositions.get(item.id) ?? layout.get(item.id) ?? { x: 0, y: 0 },
      data: { label: `${item.kind.toLowerCase()}: ${item.label}` },
      style: buildNodeStyle(highlighted),
    };
  });
}

// A relation repeated on more edges than this is not labelled on each one: the labels pile up
// in the gap between two columns and cover each other.
const MAX_LABELLED_EDGES_PER_RELATION = 6;

function toFlowEdges(items: GraphEdgeData[]): Edge[] {
  const perRelation = new Map<string, number>();
  for (const e of items) {
    const relation = e.label.toLowerCase();
    perRelation.set(relation, (perRelation.get(relation) ?? 0) + 1);
  }
  return items.map((e) => {
    const relation = e.label.toLowerCase();
    const labelled = (perRelation.get(relation) ?? 0) <= MAX_LABELLED_EDGES_PER_RELATION;
    return {
      id: e.id,
      source: e.source,
      target: e.target,
      label: labelled ? relation : undefined,
      style: { stroke: "var(--ink-muted)", strokeWidth: 1.25 },
      labelStyle: { fill: "var(--ink-secondary)", fontSize: 11, fontWeight: 500 },
      labelBgStyle: { fill: "var(--bg-surface)", fillOpacity: 0.92 },
    };
  });
}

function extractRepeaterSeed(node: GraphNodeData, fallbackOrigin?: string): RepeaterSeed | null {
  const kind = node.kind.trim().toUpperCase();
  if (kind === "FINDING" || kind === "GOAL" || kind === "HYPOTHESIS") {
    return null;
  }
  const meta = parseNodeMetadata(node.metadata);
  const methodMatch = HTTP_METHOD_PREFIX_RE.exec(node.label.trim());
  const method = meta.method ?? methodMatch?.[1]?.toUpperCase() ?? "GET";
  const remainder = (methodMatch?.[2] ?? node.label).trim();

  if (meta.url && /^https?:\/\//i.test(meta.url)) {
    return { method, url: meta.url, body: meta.body };
  }
  if (/^https?:\/\//i.test(remainder)) {
    return { method, url: remainder, body: meta.body };
  }
  const host = meta.host ?? fallbackOrigin;
  const path = meta.path ?? (remainder.startsWith("/") ? remainder : undefined);
  if (host && path) {
    return { method, url: buildSiteMapEndpointUrl(host, path), body: meta.body };
  }
  return null;
}

export function DualGraphPane({
  assetNodes,
  assetEdges,
  explorationNodes,
  explorationEdges,
  onRefreshGraphs,
  initialView = "asset",
}: Props) {
  const { bind, openMenu, run } = useMessageActions();
  const [graphView, setGraphView] = useState<DualGraphView>(initialView);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [customNodes, setCustomNodes] = useState<Record<"asset" | "exploration", GraphNodeData[]>>({
    asset: [],
    exploration: [],
  });
  const [customEdges, setCustomEdges] = useState<Record<"asset" | "exploration", Edge[]>>({
    asset: [],
    exploration: [],
  });
  const nextCustomIdRef = useRef(1);

  const [enrichTarget, setEnrichTarget] = useState("http://127.0.0.1:3000");
  const [enrichBusy, setEnrichBusy] = useState(false);

  const [hypotheses, setHypotheses] = useState<HypothesisItem[]>([]);
  const [newHypothesis, setNewHypothesis] = useState("");
  const [newDirection, setNewDirection] = useState("");
  const [transitionNote, setTransitionNote] = useState("");

  const [siteMap, setSiteMap] = useState<SiteMapHostItem[]>([]);
  const [importedEndpoints, setImportedEndpoints] = useState<ImportedApiEndpointItem[]>([]);
  const [dslQuery, setDslQuery] = useState("");
  const [dslResults, setDslResults] = useState<SearchableAssetItem[] | null>(null);
  const [importKind, setImportKind] = useState<
    | "api_schema"
    | "nmap_xml"
    | "nuclei_jsonl"
    | "httpx_json"
    | "ffuf_json"
    | "sarif"
    | "trivy_json"
    | "capa_json"
    | "floss_json"
  >("api_schema");
  const [importBaseUrl, setImportBaseUrl] = useState("http://127.0.0.1:3000");
  const [importPayload, setImportPayload] = useState(
    JSON.stringify(
      {
        openapi: "3.0.0",
        servers: [{ url: "http://127.0.0.1:3000" }],
        paths: { "/api/invoices/{id}": { get: { summary: "Fetch invoice" } } },
      },
      null,
      2,
    ),
  );

  const [nodes, setNodes, onNodesChange] = useNodesState<Node>([]);
  // Only positions the user dragged survive a re-layout; everything else follows the layout.
  const draggedIds = useRef(new Set<string>());
  const handleNodesChange = useCallback(
    (changes: NodeChange<Node>[]) => {
      for (const change of changes) {
        if (change.type === "position" && change.dragging) draggedIds.current.add(change.id);
      }
      onNodesChange(changes);
    },
    [onNodesChange],
  );
  const [edges, setEdges, onEdgesChange] = useEdgesState<Edge>([]);

  const hierarchicalSiteMap = useMemo(() => {
    const liveNodes: GraphNodeData[] = [];
    for (const hostEntry of siteMap) {
      liveNodes.push({
        id: `live-origin:${hostEntry.host}`,
        kind: "ORIGIN",
        label: hostEntry.host,
      });
      for (const ep of hostEntry.endpoints) {
        liveNodes.push({
          id: `live-ep:${hostEntry.host}:${ep.path}`,
          kind: "ENDPOINT",
          label: `${ep.methods[0] ?? "GET"} ${ep.path}`,
          metadata: JSON.stringify({
            url: buildSiteMapEndpointUrl(hostEntry.host, ep.path),
            methods: ep.methods,
            latest_traffic_id: ep.latest_traffic_id,
          }),
        });
      }
    }
    return buildHierarchicalSiteMap([...assetNodes, ...customNodes.asset, ...liveNodes]);
  }, [assetNodes, customNodes.asset, siteMap]);

  const canvasView: "asset" | "exploration" = graphView === "exploration" ? "exploration" : "asset";
  const serverItems = canvasView === "asset" ? assetNodes : explorationNodes;
  const serverEdges = canvasView === "asset" ? assetEdges : explorationEdges;
  const userNodes = customNodes[canvasView];
  const userEdges = customEdges[canvasView];

  useEffect(() => {
    let cancelled = false;
    void (async () => {
      try {
        const loaded = await invokeNative<HypothesisItem[]>("list_hypotheses_cmd");
        if (!cancelled && loaded) {
          setHypotheses(loaded);
        }
      } catch {
        // Keep empty local state when running outside Tauri
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    if (graphView !== "sitemap") {
      return;
    }
    let cancelled = false;
    void (async () => {
      try {
        const res = await invokeNative<SiteMapHostItem[]>("get_site_map_cmd");
        if (!cancelled && res) {
          setSiteMap(res);
        }
      } catch (err) {
        if (!cancelled) {
          notify(`Failed to load site map: ${String(err)}`, "error");
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [graphView]);

  useEffect(() => {
    const combined = [...serverItems, ...userNodes];
    setNodes((prev) => {
      const dragged = new Map(
        prev.filter((n) => draggedIds.current.has(n.id)).map((n) => [n.id, n.position]),
      );
      return toFlowNodes(combined, serverEdges, selectedNodeId, dragged);
    });
  }, [serverItems, serverEdges, userNodes, selectedNodeId, setNodes]);

  useEffect(() => {
    const base = toFlowEdges(serverEdges);
    setEdges([...base, ...userEdges]);
  }, [serverEdges, userEdges, setEdges]);

  const handleConnect = useCallback(
    (connection: Connection) => {
      const edge: Edge = {
        ...connection,
        id: `custom-edge-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        style: { stroke: "var(--accent)", strokeWidth: 1.5 },
      };
      setEdges((eds) => addEdge(edge, eds));
      setCustomEdges((prev) => ({
        ...prev,
        [canvasView]: [...prev[canvasView], edge],
      }));
    },
    [canvasView, setEdges],
  );

  const handleAddNode = useCallback(() => {
    const n = nextCustomIdRef.current++;
    const kind = canvasView === "asset" ? "ENDPOINT" : "HYPOTHESIS";
    const id = `wb-${canvasView}-${n}`;
    const newNode: GraphNodeData = {
      id,
      kind,
      label: canvasView === "asset" ? `/api/target-${n}` : `Step ${n}: test auth boundary`,
      focal: false,
    };
    setCustomNodes((prev) => ({
      ...prev,
      [canvasView]: [...prev[canvasView], newNode],
    }));
    setSelectedNodeId(id);
  }, [canvasView]);

  const handleDeleteSelected = useCallback(() => {
    if (!selectedNodeId?.startsWith("wb-")) {
      return;
    }
    setCustomNodes((prev) => ({
      ...prev,
      [canvasView]: prev[canvasView].filter((n) => n.id !== selectedNodeId),
    }));
    setCustomEdges((prev) => ({
      ...prev,
      [canvasView]: prev[canvasView].filter(
        (e) => e.source !== selectedNodeId && e.target !== selectedNodeId,
      ),
    }));
    setSelectedNodeId(null);
  }, [canvasView, selectedNodeId]);

  const handleEnrichAsset = useCallback(async () => {
    const target = enrichTarget.trim();
    if (!target) {
      return;
    }
    setEnrichBusy(true);
    try {
      const result = await invokeNative<AssetEnrichmentItem>("enrich_asset_host_cmd", { target });
      if (result) {
        const missing =
          result.missing_security_headers.length > 0
            ? ` Missing headers: ${result.missing_security_headers.join(", ")}.`
            : "";
        notify(
          `Enriched ${result.host} (${result.resolved_ips.join(", ") || "no DNS IPs"}), HTTP ${result.status_code ?? "n/a"}, +${result.nodes_added} nodes.${missing}`,
        );
        onRefreshGraphs();
      } else {
        notify(`Preview mode: queued passive DNS & header enrichment for ${target}.`);
      }
    } catch (err) {
      notify(`Enrichment blocked or failed: ${String(err)}`, "error");
    } finally {
      setEnrichBusy(false);
    }
  }, [enrichTarget, onRefreshGraphs]);

  const handleAddHypothesis = useCallback(async () => {
    const hyp = newHypothesis.trim();
    if (!hyp) {
      return;
    }
    const dir = newDirection.trim() || "Authorization & state checks";
    const id = `hyp-${Date.now()}`;
    const draft: HypothesisItem = {
      id,
      hypothesis: hyp,
      direction: dir,
      status: "open",
      close_reason: "",
      new_evidence: "",
      reopen_reason: "",
      updated_at_ms: Date.now(),
    };
    try {
      const saved = await invokeNative<HypothesisItem>("upsert_hypothesis_cmd", {
        payload: {
          id: draft.id,
          hypothesis: draft.hypothesis,
          direction: draft.direction,
          status: draft.status,
          closeReason: draft.close_reason,
          newEvidence: draft.new_evidence,
          reopenReason: draft.reopen_reason,
        },
      });
      setHypotheses((prev) => [saved ?? draft, ...prev]);
      setNewHypothesis("");
      setNewDirection("");
    } catch (err) {
      notify(`Failed to save hypothesis: ${String(err)}`, "error");
    }
  }, [newDirection, newHypothesis]);

  const handleToggleHypothesis = useCallback(
    async (item: HypothesisItem) => {
      const closing = item.status === "open";
      const note = transitionNote.trim();
      const next: HypothesisItem = closing
        ? {
            ...item,
            status: "closed",
            close_reason: note || "Verified via authorized check",
            updated_at_ms: Date.now(),
          }
        : {
            ...item,
            status: "open",
            new_evidence: note || "New response signal observed",
            reopen_reason: note || "Reopened for follow-up validation",
            updated_at_ms: Date.now(),
          };
      try {
        const saved = await invokeNative<HypothesisItem>("upsert_hypothesis_cmd", {
          payload: {
            id: next.id,
            hypothesis: next.hypothesis,
            direction: next.direction,
            status: next.status,
            closeReason: next.close_reason,
            newEvidence: next.new_evidence,
            reopenReason: next.reopen_reason,
          },
        });
        setHypotheses((prev) => prev.map((h) => (h.id === item.id ? (saved ?? next) : h)));
        setTransitionNote("");
      } catch (err) {
        notify(`Failed to update hypothesis: ${String(err)}`, "error");
      }
    },
    [transitionNote],
  );

  const allItems = [...serverItems, ...userNodes];
  const selectedNode = allItems.find((n) => n.id === selectedNodeId) ?? null;
  const selectedTrafficId = parseNodeMetadata(selectedNode?.metadata).latestTrafficId;
  const selectedMessage = selectedTrafficId ? trafficMessage(selectedTrafficId) : null;
  const selectedNodeSeed = selectedNode
    ? extractRepeaterSeed(selectedNode, hierarchicalSiteMap[0]?.origin)
    : null;
  const assetTotal = assetNodes.length + customNodes.asset.length;
  const explorationTotal = explorationNodes.length + customNodes.exploration.length;

  return (
    <div className="wb-pane" style={{ flex: 1 }}>
      <div className="wb-toolbar">
        <SlidingSeg activeKey={graphView}>
          <Pressable
            type="button"
            aria-pressed={graphView === "asset"}
            className={`wb-seg-btn ${graphView === "asset" ? "active" : ""}`}
            onClick={() => {
              setGraphView("asset");
              setSelectedNodeId(null);
            }}
          >
            Graph ({assetTotal})
          </Pressable>
          <Pressable
            type="button"
            aria-pressed={graphView === "sitemap"}
            className={`wb-seg-btn ${graphView === "sitemap" ? "active" : ""}`}
            onClick={() => {
              setGraphView("sitemap");
              setSelectedNodeId(null);
            }}
          >
            Site Map ({hierarchicalSiteMap.length})
          </Pressable>
          <Pressable
            type="button"
            aria-pressed={graphView === "exploration"}
            className={`wb-seg-btn ${graphView === "exploration" ? "active" : ""}`}
            onClick={() => {
              setGraphView("exploration");
              setSelectedNodeId(null);
            }}
          >
            Exploration ({explorationTotal})
          </Pressable>
          <Pressable
            type="button"
            aria-pressed={graphView === "hypotheses"}
            className={`wb-seg-btn ${graphView === "hypotheses" ? "active" : ""}`}
            onClick={() => {
              setGraphView("hypotheses");
              setSelectedNodeId(null);
            }}
          >
            Hypotheses ({hypotheses.length})
          </Pressable>
          <Pressable
            type="button"
            aria-pressed={graphView === "import"}
            className={`wb-seg-btn ${graphView === "import" ? "active" : ""}`}
            onClick={() => {
              setGraphView("import");
              setSelectedNodeId(null);
            }}
          >
            Import API / Scan
          </Pressable>
        </SlidingSeg>

        {(graphView === "asset" || graphView === "exploration") && (
          <div className="wb-toolbar-group">
            {graphView === "asset" && (
              <>
                <TextInput
                  aria-label="Target URL to enrich"
                  mono
                  style={{ width: 210 }}
                  value={enrichTarget}
                  onChange={(e) => setEnrichTarget(e.target.value)}
                  placeholder="http://127.0.0.1:3000"
                />
                <Button disabled={enrichBusy} onClick={() => void handleEnrichAsset()}>
                  <Radar2Icon size={14} />
                  {enrichBusy ? "Enriching..." : "Enrich"}
                </Button>
              </>
            )}
            <Button onClick={handleAddNode}>
              <AddIcon size={14} />
              Add node
            </Button>
            <Button onClick={onRefreshGraphs}>
              <RefreshIcon size={14} />
              Refresh
            </Button>
          </div>
        )}
      </div>

      {graphView === "sitemap" ? (
        <div className="wb-pane" style={{ flex: 1 }}>
          <div className="wb-toolbar" style={{ gap: "var(--space-xs)" }}>
            <MagnifierIcon size={14} style={{ color: "var(--ink-muted)" }} />
            <TextInput
              aria-label="Asset DSL search expression"
              mono
              style={{ flex: 1 }}
              value={dslQuery}
              onChange={(e) => setDslQuery(e.target.value)}
              placeholder={"Asset DSL: domain=lab AND status_code>=200 OR method=POST"}
            />
            <Button
              variant="primary"
              onClick={async () => {
                try {
                  const res = await invokeNative<SearchableAssetItem[]>("search_assets_dsl_cmd", {
                    query: dslQuery,
                  });
                  if (res) {
                    setDslResults(res);
                  } else {
                    const q = dslQuery.trim().toLowerCase();
                    setDslResults(
                      assetNodes
                        .filter((n) => !q || n.label.toLowerCase().includes(q))
                        .map((n) => ({
                          id: n.id,
                          kind: n.kind,
                          label: n.label,
                          domain: n.label,
                          ip: "",
                          method: "",
                          technology: "",
                        })),
                    );
                  }
                } catch (err) {
                  notify(`DSL parse error: ${String(err)}`, "error");
                }
              }}
            >
              Filter DSL
            </Button>
            {dslResults && <Button onClick={() => setDslResults(null)}>Clear</Button>}
          </div>

          {dslResults ? (
            <div className="wb-scroll">
              <Table>
                <TableHead>
                  <TableRow>
                    <TableHeaderCell>Kind</TableHeaderCell>
                    <TableHeaderCell>Label</TableHeaderCell>
                    <TableHeaderCell>Domain / IP</TableHeaderCell>
                    <TableHeaderCell>Tech</TableHeaderCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {dslResults.map((a) => (
                    <TableRow key={a.id}>
                      <TableCell>
                        <RuneBadge variant="accent" mono>
                          {a.kind}
                        </RuneBadge>
                      </TableCell>
                      <TableCell className="mono">{a.label}</TableCell>
                      <TableCell className="mono">{a.domain || a.ip}</TableCell>
                      <TableCell
                        style={{ fontSize: "var(--text-xs)", color: "var(--ink-secondary)" }}
                      >
                        {a.technology}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          ) : hierarchicalSiteMap.length === 0 ? (
            <div className="wb-empty">
              <strong>Site Map is empty</strong>
              <span>
                Capture HTTP traffic via the proxy, import an API schema, or enrich a target to
                build a hierarchical origin &amp; endpoint tree automatically.
              </span>
            </div>
          ) : (
            <div className="wb-scroll" style={{ padding: "var(--space-md)" }}>
              <ul
                aria-label="Hierarchical site map"
                style={{ listStyle: "none", margin: 0, padding: 0 }}
              >
                {hierarchicalSiteMap.map((originGroup) => (
                  <li
                    key={originGroup.origin}
                    className="pro-card"
                    style={{ marginBottom: "var(--space-sm)", padding: "var(--space-sm)" }}
                  >
                    <div
                      className="wb-toolbar-group"
                      style={{ justifyContent: "space-between", marginBottom: 6, flexWrap: "wrap" }}
                    >
                      <div className="wb-toolbar-group" style={{ gap: 6, flexWrap: "wrap" }}>
                        {originGroup.tlsPadlock ? (
                          <RuneBadge variant="ok" mono>
                            <LockKeyholeIcon size={11} aria-hidden="true" /> HTTPS
                          </RuneBadge>
                        ) : (
                          <RuneBadge variant="warn" mono>
                            HTTP
                          </RuneBadge>
                        )}
                        <strong className="mono">{originGroup.host}</strong>
                        <RuneBadge variant={originGroup.inScope ? "accent" : "subtle"}>
                          {originGroup.inScope ? "In Scope" : "Out of Scope"}
                        </RuneBadge>
                      </div>
                      <div className="wb-toolbar-group" style={{ gap: 6 }}>
                        <RuneBadge variant="subtle" mono>
                          {originGroup.endpointCount} endpoint
                          {originGroup.endpointCount === 1 ? "" : "s"}
                        </RuneBadge>
                        {originGroup.findingCount > 0 && (
                          <RuneBadge variant="danger" mono>
                            {originGroup.findingCount} finding
                            {originGroup.findingCount === 1 ? "" : "s"}
                          </RuneBadge>
                        )}
                      </div>
                    </div>
                    <SiteMapTreeBranch
                      nodes={originGroup.children}
                      depth={2}
                      parentLabel={originGroup.origin}
                    />
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      ) : graphView === "import" ? (
        <div
          className="wb-scroll"
          style={{
            padding: "var(--space-md)",
            display: "flex",
            flexDirection: "column",
            gap: "var(--space-sm)",
          }}
        >
          <div className="wb-toolbar-group" style={{ flexWrap: "wrap" }}>
            <ProSelect
              ariaLabel="Import format"
              value={importKind}
              options={[
                { value: "api_schema", label: "OpenAPI / Swagger / GraphQL JSON" },
                { value: "nuclei_jsonl", label: "Nuclei JSONL (-jsonl)" },
                { value: "httpx_json", label: "httpx JSONL (-json)" },
                { value: "ffuf_json", label: "ffuf JSON (-of json)" },
                { value: "nmap_xml", label: "Nmap XML (-oX)" },
                { value: "sarif", label: "SARIF 2.1.0 (Semgrep, CodeQL, …)" },
                { value: "trivy_json", label: "Trivy JSON (-f json)" },
                { value: "capa_json", label: "capa JSON (-j)" },
                { value: "floss_json", label: "FLOSS JSON (-j)" },
              ]}
              onChange={setImportKind}
            />
            {importKind === "api_schema" && (
              <TextInput
                aria-label="Default API base URL"
                mono
                style={{ width: 220 }}
                value={importBaseUrl}
                onChange={(e) => setImportBaseUrl(e.target.value)}
                placeholder="http://127.0.0.1:3000"
              />
            )}
            <Button
              variant="primary"
              onClick={async () => {
                try {
                  if (importKind === "api_schema") {
                    const res = await invokeNative<{
                      schema_kind: string;
                      endpoints: ImportedApiEndpointItem[];
                      nodes_added: number;
                    }>("import_api_schema_cmd", {
                      rawJson: importPayload,
                      defaultBaseUrl: importBaseUrl,
                    });
                    if (res) {
                      setImportedEndpoints(res.endpoints);
                    }
                    notify(
                      res
                        ? `Imported ${res.endpoints.length} ${res.schema_kind.toUpperCase()} endpoints (+${res.nodes_added} graph nodes).`
                        : "Preview mode: parsed OpenAPI/GraphQL schema endpoints.",
                    );
                  } else {
                    const res = await invokeNative<{
                      format: string;
                      assets_added: number;
                      findings_added: number;
                      findings_deduplicated: number;
                      coverage_added: number;
                    }>("ingest_scan_output_cmd", {
                      format: importKind,
                      rawContent: importPayload,
                    });
                    notify(
                      res
                        ? `Ingested ${res.format}: +${res.assets_added} assets, +${res.findings_added} findings (${res.findings_deduplicated} deduplicated), +${res.coverage_added} coverage entries.`
                        : `Preview mode: deterministically parsed ${importKind} output.`,
                    );
                  }
                  onRefreshGraphs();
                } catch (err) {
                  notify(`Import error: ${String(err)}`, "error");
                }
              }}
            >
              <AddIcon size={14} />
              Import deterministically
            </Button>
          </div>
          <TextArea
            aria-label="API schema or scanner output payload"
            className="mono"
            rows={14}
            value={importPayload}
            onChange={(e) => setImportPayload(e.target.value)}
          />
          {importedEndpoints.length > 0 && (
            <Table aria-label="Imported HTTP endpoints">
              <TableHead>
                <TableRow>
                  <TableHeaderCell>Method</TableHeaderCell>
                  <TableHeaderCell>URL</TableHeaderCell>
                  <TableHeaderCell />
                </TableRow>
              </TableHead>
              <TableBody>
                {importedEndpoints.map((ep) => (
                  <TableRow key={`${ep.method}:${ep.url}`}>
                    <TableCell>
                      <RuneBadge variant="subtle" mono>
                        {ep.method}
                      </RuneBadge>
                    </TableCell>
                    <TableCell className="mono">{ep.url}</TableCell>
                    <TableCell style={{ textAlign: "right" }}>
                      <Button
                        size="sm"
                        aria-label={`Send ${ep.method} ${ep.url} to Repeater`}
                        onClick={() =>
                          run(
                            "repeater",
                            endpointMessage({
                              method: ep.method,
                              url: ep.url,
                              body: ep.sample_body,
                            }),
                          )
                        }
                      >
                        <SendSquareIcon size={12} aria-hidden="true" />
                        Send to Repeater
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </div>
      ) : graphView === "hypotheses" ? (
        <div className="wb-pane" style={{ flex: 1 }}>
          <div
            style={{
              padding: "var(--space-sm) var(--space-md)",
              borderBottom: "1px solid var(--border-subtle)",
              display: "grid",
              gridTemplateColumns: "2fr 1.2fr 1.2fr auto",
              gap: "var(--space-xs)",
            }}
          >
            <TextInput
              aria-label="Hypothesis statement"
              value={newHypothesis}
              onChange={(e) => setNewHypothesis(e.target.value)}
              placeholder="Hypothesis (e.g., Invoice download lacks tenant ownership check)"
            />
            <TextInput
              aria-label="Investigation direction"
              value={newDirection}
              onChange={(e) => setNewDirection(e.target.value)}
              placeholder="Direction (e.g., IDOR / AuthZ)"
            />
            <TextInput
              aria-label="Close or reopen evidence note"
              value={transitionNote}
              onChange={(e) => setTransitionNote(e.target.value)}
              placeholder="Evidence note for close/reopen"
            />
            <Button variant="primary" onClick={() => void handleAddHypothesis()}>
              <AddIcon size={14} />
              Add
            </Button>
          </div>

          {hypotheses.length === 0 ? (
            <div className="wb-empty">
              <strong>No planner hypotheses logged yet</strong>
              <span>
                Track security hypotheses with required close reasons and new evidence before
                reopening.
              </span>
            </div>
          ) : (
            <div className="wb-scroll">
              <Table>
                <TableHead>
                  <TableRow>
                    <TableHeaderCell>Status</TableHeaderCell>
                    <TableHeaderCell>Hypothesis</TableHeaderCell>
                    <TableHeaderCell>Direction</TableHeaderCell>
                    <TableHeaderCell>Evidence / Reason</TableHeaderCell>
                    <TableHeaderCell />
                  </TableRow>
                </TableHead>
                <TableBody>
                  {hypotheses.map((h) => (
                    <TableRow key={h.id}>
                      <TableCell>
                        <RuneBadge variant={h.status === "open" ? "accent" : "neutral"} mono>
                          {h.status}
                        </RuneBadge>
                      </TableCell>
                      <TableCell style={{ fontWeight: 500 }}>{h.hypothesis}</TableCell>
                      <TableCell>{h.direction}</TableCell>
                      <TableCell
                        style={{ color: "var(--ink-secondary)", fontSize: "var(--text-xs)" }}
                      >
                        {h.status === "closed"
                          ? h.close_reason || "Closed"
                          : h.reopen_reason || h.new_evidence || "Active investigation"}
                      </TableCell>
                      <TableCell>
                        <Button size="sm" onClick={() => void handleToggleHypothesis(h)}>
                          {h.status === "open" ? "Close" : "Reopen"}
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          )}
        </div>
      ) : (
        <div className="wb-graph-canvas" {...bind(selectedMessage)}>
          <div className="wb-graph-legend">
            <span className="wb-graph-legend-item">
              <span className="wb-dot accent" />
              {canvasView === "asset" ? "Origin" : "Goal"}
            </span>
            <span className="wb-graph-legend-item">
              <span className="wb-dot" />
              {canvasView === "asset" ? "Endpoint / Service" : "Intent / Step"}
            </span>
            <span className="wb-graph-legend-item">
              <span className="wb-dot err" />
              Finding
            </span>
          </div>

          {nodes.length === 0 && (
            <div className="wb-graph-empty-hint">
              Click “Add node” to sketch attack paths, or enrich a scoped target to populate live
              nodes.
            </div>
          )}

          <ReactFlow
            key={canvasView}
            nodes={nodes}
            edges={edges}
            onNodesChange={handleNodesChange}
            onEdgesChange={onEdgesChange}
            onConnect={handleConnect}
            onNodeClick={(_ev, node) => setSelectedNodeId(node.id)}
            onNodeContextMenu={(event, node) => {
              const trafficId = parseNodeMetadata(
                allItems.find(({ id }) => id === node.id)?.metadata,
              ).latestTrafficId;
              if (trafficId) {
                setSelectedNodeId(node.id);
                openMenu(event, trafficMessage(trafficId));
              }
            }}
            onPaneClick={() => setSelectedNodeId(null)}
            proOptions={{ hideAttribution: true }}
            fitView={nodes.length > 0}
            fitViewOptions={{ padding: 0.24 }}
          >
            <Background color="var(--border-strong)" gap={24} />
            <Controls showInteractive={false} />
          </ReactFlow>

          {selectedNode && (
            <div className="wb-graph-card">
              <div className="wb-toolbar-group" style={{ justifyContent: "space-between" }}>
                <RuneBadge variant="accent" mono>
                  {selectedNode.kind.toLowerCase()}
                </RuneBadge>
                <div className="wb-toolbar-group">
                  {(selectedMessage || selectedNodeSeed) && (
                    <Button
                      size="sm"
                      aria-label={
                        selectedNodeSeed
                          ? `Send ${selectedNodeSeed.method} ${selectedNodeSeed.url} to Repeater`
                          : "Send captured request to Repeater"
                      }
                      onClick={() =>
                        run(
                          "repeater",
                          selectedMessage ??
                            (selectedNodeSeed && endpointMessage(selectedNodeSeed)),
                        )
                      }
                    >
                      <SendSquareIcon size={12} aria-hidden="true" />
                      Send to Repeater
                    </Button>
                  )}
                  {selectedNode.id.startsWith("wb-") && (
                    <Button
                      variant="danger"
                      size="sm"
                      aria-label="Delete custom node"
                      onClick={handleDeleteSelected}
                    >
                      <TrashBinMinimalisticIcon size={12} />
                    </Button>
                  )}
                  <Button variant="ghost" size="sm" onClick={() => setSelectedNodeId(null)}>
                    Close
                  </Button>
                </div>
              </div>
              {selectedNode.id.startsWith("wb-") ? (
                <TextInput
                  aria-label="Edit node label"
                  mono
                  value={selectedNode.label}
                  onChange={(e) => {
                    const nextLabel = e.target.value;
                    setCustomNodes((prev) => ({
                      ...prev,
                      [canvasView]: prev[canvasView].map((n) =>
                        n.id === selectedNode.id ? { ...n, label: nextLabel } : n,
                      ),
                    }));
                  }}
                />
              ) : (
                <strong className="mono" style={{ fontSize: "var(--text-xs)" }}>
                  {selectedNode.label}
                </strong>
              )}
              <div
                className="mono"
                style={{ fontSize: "var(--text-2xs)", color: "var(--ink-muted)" }}
              >
                {selectedNode.id}
              </div>
              {selectedNode.metadata && (
                <CodeViewer code={selectedNode.metadata} language="json" showLineNumbers={false} />
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
