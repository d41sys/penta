import { findTraffic, invokeNative } from "./ipc";
import {
  type MessageSelection,
  type ResolvedMessage,
  registerMessageAction,
} from "./messageActions";
import { buildRawRequest, buildRawResponse, parseHttpUrl } from "./rawHttp";

export type OrganizerStatus = "new" | "in_progress" | "postponed" | "done" | "ignored";

export const ORGANIZER_STATUSES: Array<{ id: OrganizerStatus; label: string }> = [
  { id: "new", label: "New" },
  { id: "in_progress", label: "In progress" },
  { id: "postponed", label: "Postponed" },
  { id: "done", label: "Done" },
  { id: "ignored", label: "Ignored" },
];

/** Tool names an item can carry; "manual" marks messages edited by hand before stashing. */
export const ORGANIZER_TOOLS = [
  "proxy",
  "repeater",
  "intruder",
  "scanner",
  "crawler",
  "sequencer",
  "discovery",
  "import",
  "agent",
  "authz",
  "manual",
  "unknown",
] as const;

/** Receives the items of deleted collections; cannot be deleted itself. */
export const DEFAULT_COLLECTION_ID = 1;

/** Marks the Organizer's own message refs so they are not offered "Send to Organizer" again. */
export const ORGANIZER_LABEL = "organizer";

export interface OrganizerCollection {
  id: number;
  name: string;
  created_ms: number;
  item_count: number;
}

export interface OrganizerItem {
  id: number;
  collection_id: number;
  status: OrganizerStatus;
  notes: string;
  tool: string;
  method: string;
  url: string;
  status_code: number | null;
  response_len: number | null;
  source_traffic_id: number | null;
  created_ms: number;
  updated_ms: number;
}

export interface OrganizerItemDetail {
  item: OrganizerItem;
  request_raw: string;
  response_raw: string | null;
}

export interface OrganizerFilter {
  collection_id: number | null;
  statuses: OrganizerStatus[];
  tools: string[];
  text: string;
}

export interface StashInput {
  collection_id: number;
  tool: string;
  method: string;
  url: string;
  request_raw: string;
  response_raw: string | null;
  source_traffic_id: number | null;
}

function desktopOnly<T>(value: T | null): T {
  if (value === null) throw new Error("The Organizer needs the Penta desktop app.");
  return value;
}

export async function listCollections(): Promise<OrganizerCollection[]> {
  return (await invokeNative<OrganizerCollection[]>("organizer_list_collections")) ?? [];
}

export async function createCollection(name: string): Promise<OrganizerCollection> {
  return desktopOnly(
    await invokeNative<OrganizerCollection>("organizer_create_collection", { name }),
  );
}

export async function renameCollection(id: number, name: string): Promise<void> {
  await invokeNative("organizer_rename_collection", { id, name });
}

/** Returns how many items moved to the default collection. */
export async function deleteCollection(id: number): Promise<number> {
  return (await invokeNative<number>("organizer_delete_collection", { id })) ?? 0;
}

export async function clearCollection(id: number): Promise<number> {
  return (await invokeNative<number>("organizer_clear_collection", { id })) ?? 0;
}

export async function listItems(filter: OrganizerFilter): Promise<OrganizerItem[]> {
  return (await invokeNative<OrganizerItem[]>("organizer_list_items", { filter })) ?? [];
}

export async function getItem(id: number): Promise<OrganizerItemDetail | null> {
  return invokeNative<OrganizerItemDetail>("organizer_get_item", { id });
}

export async function updateItem(
  id: number,
  change: { status?: OrganizerStatus; notes?: string },
): Promise<OrganizerItem | null> {
  return invokeNative<OrganizerItem>("organizer_update_item", {
    id,
    status: change.status ?? null,
    notes: change.notes ?? null,
  });
}

export async function moveItems(ids: number[], collectionId: number): Promise<void> {
  await invokeNative("organizer_move_items", { ids, collectionId });
}

export async function deleteItems(ids: number[]): Promise<void> {
  await invokeNative("organizer_delete_items", { ids });
}

async function stashItem(input: StashInput): Promise<OrganizerItem> {
  const item = desktopOnly(await invokeNative<OrganizerItem>("organizer_stash", { item: input }));
  notifyOrganizerChanged();
  return item;
}

// Collection that "Send to Organizer" stashes into: the one last selected in the Organizer.

export interface ActiveCollection {
  id: number;
  name: string;
}

const ACTIVE_COLLECTION_KEY = "penta.organizer.activeCollection";
const DEFAULT_ACTIVE: ActiveCollection = { id: DEFAULT_COLLECTION_ID, name: "Default" };

export function activeCollection(): ActiveCollection {
  try {
    const parsed = JSON.parse(globalThis.localStorage?.getItem(ACTIVE_COLLECTION_KEY) ?? "null");
    if (typeof parsed?.id === "number" && typeof parsed?.name === "string") return parsed;
  } catch {
    // A corrupt entry falls back to the default collection.
  }
  return DEFAULT_ACTIVE;
}

export function setActiveCollection(collection: ActiveCollection): void {
  globalThis.localStorage?.setItem(
    ACTIVE_COLLECTION_KEY,
    JSON.stringify({ id: collection.id, name: collection.name }),
  );
}

const changeListeners = new Set<() => void>();

/** Called after any stash so open Organizer panes reload. */
export function onOrganizerChanged(listener: () => void): () => void {
  changeListeners.add(listener);
  return () => {
    changeListeners.delete(listener);
  };
}

function notifyOrganizerChanged(): void {
  for (const listener of changeListeners) listener();
}

// Pure helpers.

export function splitItemUrl(url: string): { host: string; path: string } {
  const parsed = parseHttpUrl(url);
  if (!parsed) return { host: "", path: url };
  return { host: parsed.host, path: `${parsed.pathname}${parsed.search}` };
}

export type OrganizerSortColumn =
  | "time"
  | "tool"
  | "method"
  | "host"
  | "path"
  | "status_code"
  | "length"
  | "status"
  | "notes";

export interface OrganizerSort {
  column: OrganizerSortColumn;
  descending: boolean;
}

const STATUS_RANK = new Map(ORGANIZER_STATUSES.map(({ id }, index) => [id, index]));

function sortKey(item: OrganizerItem, column: OrganizerSortColumn): string | number {
  switch (column) {
    case "time":
      return item.created_ms;
    case "tool":
      return item.tool;
    case "method":
      return item.method;
    case "host":
      return splitItemUrl(item.url).host;
    case "path":
      return splitItemUrl(item.url).path;
    case "status_code":
      return item.status_code ?? -1;
    case "length":
      return item.response_len ?? -1;
    case "status":
      return STATUS_RANK.get(item.status) ?? 0;
    case "notes":
      return item.notes;
  }
}

/** Stable sort by one column; ties keep newest first. */
export function sortItems(items: OrganizerItem[], sort: OrganizerSort): OrganizerItem[] {
  const direction = sort.descending ? -1 : 1;
  return items
    .map((item) => ({ item, key: sortKey(item, sort.column) }))
    .sort((a, b) => {
      const order =
        typeof a.key === "number" && typeof b.key === "number"
          ? a.key - b.key
          : String(a.key).localeCompare(String(b.key));
      return order * direction || b.item.id - a.item.id;
    })
    .map(({ item }) => item);
}

/** Clicking the sorted column flips direction; a new column starts ascending, time descending. */
export function nextSort(current: OrganizerSort, column: OrganizerSortColumn): OrganizerSort {
  if (current.column === column) return { column, descending: !current.descending };
  return { column, descending: column === "time" };
}

function rawRequestText(selection: MessageSelection, message: ResolvedMessage): string {
  if (selection.side === "request" && selection.rawText !== undefined) return selection.rawText;
  if (message.requestText !== undefined) return message.requestText;
  if (!message.request) throw new Error("This message has no request to stash.");
  const url = parseHttpUrl(message.request.url);
  return buildRawRequest({
    ...message.request,
    path: url ? `${url.pathname}${url.search}` : message.request.url,
    hostPort: url?.host ?? "",
  });
}

function rawResponseText(selection: MessageSelection, message: ResolvedMessage): string | null {
  if (selection.side === "response" && selection.rawText !== undefined) return selection.rawText;
  if (message.responseText !== undefined) return message.responseText;
  return message.response ? buildRawResponse(message.response) : null;
}

/** The stash payload for a message: the whole exchange, whichever side was selected. */
export function stashInputFor(
  selection: MessageSelection,
  message: ResolvedMessage,
  collectionId: number,
  trafficTool?: string,
): StashInput {
  const { ref } = selection;
  return {
    collection_id: collectionId,
    tool:
      ref.kind === "traffic"
        ? trafficTool || "proxy"
        : ref.kind === "raw"
          ? (ref.label ?? "manual")
          : "proxy",
    method: message.request?.method ?? "",
    url: message.url,
    request_raw: rawRequestText(selection, message),
    response_raw: rawResponseText(selection, message),
    source_traffic_id: ref.kind === "traffic" ? ref.id : null,
  };
}

export function registerOrganizerMessageAction(
  notify: (text: string, tone?: "info" | "error") => void,
): () => void {
  return registerMessageAction({
    id: "organizer",
    label: "Send to Organizer",
    group: "send",
    accepts: ({ ref, analysisOnly }) =>
      !analysisOnly &&
      (ref.kind === "traffic" || (ref.kind === "raw" && ref.label !== ORGANIZER_LABEL)),
    run: async (selection, message) => {
      const { ref } = selection;
      const tool = ref.kind === "traffic" ? (await findTraffic(ref.id))?.tool : undefined;
      const remembered = activeCollection();
      const collections = await listCollections();
      // A remembered collection deleted elsewhere falls back to the default one.
      const target =
        collections.find(({ id }) => id === remembered.id) ??
        collections.find(({ id }) => id === DEFAULT_COLLECTION_ID) ??
        DEFAULT_ACTIVE;
      await stashItem(stashInputFor(selection, message, target.id, tool));
      notify(`Stashed in Organizer › ${target.name}`);
    },
  });
}
