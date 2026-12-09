/** Data kinds: https://docs.stencil.so/tern/elements/data.html */

import { type CSSProperties, type MouseEvent, type ReactNode, useState } from "react";
import { openExternal, safeHref } from "../../lib/externalLinks";
import type { TspNodeRecord } from "../document";
import { useBlob, useSurface, useViewState } from "../view/context";
import { cx, type KindView, type KindViewProps, num, str } from "../view/node";
import { plainText, Spans } from "../view/spans";
import { ImageView } from "./dataImage";
import { TableView } from "./dataTable";
import { IconGlyph, iconGlyph, keyCap } from "./icons";
import { positionalKeys } from "./keys";
import { truncateMiddle } from "./tableLayout";
import "../styles/data.css";

type Obj = Record<string, unknown>;

function obj(value: unknown): Obj | undefined {
  return value && typeof value === "object" && !Array.isArray(value) ? (value as Obj) : undefined;
}

/** Follows a web link outside Penta, instead of navigating the webview. */
function followLink(event: MouseEvent<HTMLAnchorElement>, href: string): void {
  event.preventDefault();
  event.stopPropagation();
  openExternal(href);
}

// kv

function KvView({ node, root }: KindViewProps): ReactNode {
  const items = (Array.isArray(node.p.items) ? node.p.items : []).flatMap((raw) => {
    if (Array.isArray(raw)) return [{ k: raw[0], v: raw[1] }];
    const item = obj(raw);
    return item ? [{ k: item.k, v: item.v }] : [];
  });
  const keys = positionalKeys(items.map((item) => plainText(item.k)));
  return (
    <div {...root} className={cx(root.className, node.p.layout === "inline" && "inline")}>
      {items.map((item, index) => (
        <div key={keys[index]} className={cx("sf-kv-item", index === 0 && "first")}>
          <span className="sf-kv-sep" aria-hidden="true">
            ·
          </span>
          <div className="sf-kv-k">
            <Spans text={item.k} />
          </div>
          <div className="sf-kv-v">
            <Spans text={item.v} />
          </div>
        </div>
      ))}
    </div>
  );
}

// tree

interface TreeItem {
  id: string;
  label: unknown;
  icon?: string;
  open: boolean;
  children: TreeItem[];
}

/** Items with ids unique in the tree; an item without one, or a repeat, is skipped with its children. */
function parseTree(value: unknown, seen: Set<string>): TreeItem[] {
  if (!Array.isArray(value)) return [];
  return value.flatMap((raw) => {
    const item = obj(raw);
    const id = str(item?.id);
    if (!item || !id || seen.has(id)) return [];
    seen.add(id);
    return [
      {
        id,
        label: item.label ?? "",
        icon: str(item.icon),
        open: item.open === true,
        children: parseTree(item.children, seen),
      },
    ];
  });
}

/** The user's choice per item, kept until the program sends a different `open` for it. */
type TreeChoices = Readonly<Record<string, { sent: boolean; open: boolean }>>;

function TreeRows({
  items,
  depth,
  choices,
  onToggle,
}: {
  items: readonly TreeItem[];
  depth: number;
  choices: TreeChoices;
  onToggle: (item: TreeItem, open: boolean) => void;
}): ReactNode {
  return items.map((item) => {
    const parent = item.children.length > 0;
    const choice = choices[item.id];
    const open = choice && choice.sent === item.open ? choice.open : item.open;
    return (
      <div
        key={item.id}
        className={cx("sf-tree-node", parent && !open && "shut")}
        style={{ "--d": depth } as CSSProperties}
      >
        <div className={cx("sf-tree-row", !parent && "leaf")}>
          {parent ? (
            <button
              type="button"
              className="sf-tree-tw"
              data-key={item.id}
              title={open ? "Collapse" : "Expand"}
              aria-label={open ? "Collapse" : "Expand"}
              aria-expanded={open}
              onClick={(event) => {
                event.stopPropagation();
                onToggle(item, !open);
              }}
            >
              <IconGlyph name="chev-r" className="sf-tree-chev" />
            </button>
          ) : (
            <span className="sf-tree-tw" aria-hidden="true" />
          )}
          <span className={cx("sf-tree-ic", !item.icon && "sf-hidden")} aria-hidden="true">
            {item.icon && <IconGlyph name={item.icon} />}
          </span>
          <div className="sf-tree-lbl">
            <Spans text={item.label} />
          </div>
        </div>
        {parent && (
          <div className="sf-tree-kids">
            <div>
              <TreeRows
                items={item.children}
                depth={depth + 1}
                choices={choices}
                onToggle={onToggle}
              />
            </div>
          </div>
        )}
      </div>
    );
  });
}

function TreeView({ node, root }: KindViewProps): ReactNode {
  const ctx = useSurface();
  const ids = new Set<string>();
  const items = parseTree(node.p.nodes, ids);
  const [choices, setChoices] = useViewState<TreeChoices>(node, "open", {});
  const onToggle = (item: TreeItem, open: boolean) => {
    if (ctx.doc.meta.closed || ctx.session === null) return;
    // An item whose id disappeared forgets its local state.
    const kept = Object.fromEntries(Object.entries(choices).filter(([id]) => ids.has(id)));
    setChoices({ ...kept, [item.id]: { sent: item.open, open } });
    ctx.emit({ ev: "toggle", id: node.id, key: item.id, collapsed: !open });
  };
  return (
    <div {...root}>
      <TreeRows items={items} depth={0} choices={choices} onToggle={onToggle} />
    </div>
  );
}

// json

/** About how wide a container's one-line form may be and still show whole. */
const JSON_INLINE = 60;

function isContainer(value: unknown): value is Obj | unknown[] {
  return value !== null && typeof value === "object";
}

function scalarText(value: unknown): string {
  return typeof value === "string"
    ? JSON.stringify(value)
    : value === undefined
      ? "null"
      : String(value);
}

/** The one-line form: `{stream: 0, lines: 70}`, `[[3, "vt"], 98]`. */
function oneLine(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(oneLine).join(", ")}]`;
  if (isContainer(value)) {
    return `{${Object.entries(value)
      .map(([key, entry]) => `${key}: ${oneLine(entry)}`)
      .join(", ")}}`;
  }
  return scalarText(value);
}

/** A folded container's preview: nested containers as `{…}` / `[…]`, arrays with their length. */
function preview(value: Obj | unknown[]): string {
  const short = (entry: unknown) =>
    Array.isArray(entry) ? "[…]" : isContainer(entry) ? "{…}" : scalarText(entry);
  const parts: string[] = [];
  let width = 0;
  const entries = Array.isArray(value)
    ? value.map((entry) => short(entry))
    : Object.entries(value).map(([key, entry]) => `${key}: ${short(entry)}`);
  for (const part of entries) {
    if (width + part.length > JSON_INLINE && parts.length > 0) {
      parts.push("…");
      break;
    }
    parts.push(part);
    width += part.length + 2;
  }
  return Array.isArray(value) ? `(${value.length}) [${parts.join(", ")}]` : `{${parts.join(", ")}}`;
}

function JsonScalar({ value }: { value: unknown }): ReactNode {
  const kind =
    typeof value === "string"
      ? "str"
      : typeof value === "number"
        ? "num"
        : typeof value === "boolean"
          ? "bool"
          : "null";
  return <span className={`sf-json-${kind}`}>{scalarText(value)}</span>;
}

/** A container's one-line form, coloured like its scalars. */
function JsonInline({ value }: { value: unknown }): ReactNode {
  if (!isContainer(value)) return <JsonScalar value={value} />;
  const entries: Array<[string | null, unknown]> = Array.isArray(value)
    ? value.map((entry) => [null, entry])
    : Object.entries(value);
  const keys = positionalKeys(entries.map(([key, entry]) => key ?? oneLine(entry)));
  return (
    <span className="sf-json-inline">
      {Array.isArray(value) ? "[" : "{"}
      {entries.map(([key, entry], index) => (
        <span key={keys[index]}>
          {index > 0 && ", "}
          {key !== null && <span className="sf-json-key">{key}: </span>}
          <JsonInline value={entry} />
        </span>
      ))}
      {Array.isArray(value) ? "]" : "}"}
    </span>
  );
}

function JsonEntries({
  value,
  path,
  depth,
  open,
  folds,
  onFold,
}: {
  value: Obj | unknown[];
  path: string;
  depth: number;
  open: number;
  folds: Readonly<Record<string, boolean>>;
  onFold: (path: string, expanded: boolean) => void;
}): ReactNode {
  const entries: Array<[string, unknown]> = Array.isArray(value)
    ? value.map((entry, index) => [String(index), entry])
    : Object.entries(value);
  const array = Array.isArray(value);
  return entries.map(([key, entry]) => {
    const here = `${path}/${key}`;
    const label = (
      <span className={cx("sf-json-key", array && "idx")}>
        {key}
        <span className="sf-json-colon">:</span>
      </span>
    );
    if (typeof entry === "string" && entry.includes("\n")) {
      const lines = entry.split("\n");
      const lineKeys = positionalKeys(lines);
      return (
        <div key={here} className="sf-json-entry" style={{ "--d": depth } as CSSProperties}>
          <div className="sf-json-row">
            <span className="sf-json-tw" />
            {label}
          </div>
          <div className="sf-json-lines">
            {lines.map((line, index) => (
              <div key={lineKeys[index]} className="sf-json-str">
                {line}
              </div>
            ))}
          </div>
        </div>
      );
    }
    if (!isContainer(entry) || oneLine(entry).length <= JSON_INLINE) {
      return (
        <div key={here} className="sf-json-entry" style={{ "--d": depth } as CSSProperties}>
          <div className="sf-json-row">
            <span className="sf-json-tw" />
            {label}
            <JsonInline value={entry} />
          </div>
        </div>
      );
    }
    const expanded = folds[here] ?? depth < open;
    return (
      <div
        key={here}
        className={cx("sf-json-entry", !expanded && "shut")}
        style={{ "--d": depth } as CSSProperties}
      >
        <button
          type="button"
          className="sf-json-row sf-json-fold"
          aria-expanded={expanded}
          onClick={(event) => {
            event.stopPropagation();
            onFold(here, !expanded);
          }}
        >
          <span className="sf-json-tw">
            <IconGlyph name="chev-r" className="sf-json-chev" />
          </span>
          {label}
          <span className="sf-json-preview">
            {expanded ? (Array.isArray(entry) ? `Array(${entry.length})` : "") : preview(entry)}
          </span>
        </button>
        {expanded && (
          <div className="sf-json-kids">
            <JsonEntries
              value={entry}
              path={here}
              depth={depth + 1}
              open={open}
              folds={folds}
              onFold={onFold}
            />
          </div>
        )}
      </div>
    );
  });
}

function JsonView({ node, root }: KindViewProps): ReactNode {
  const value = node.p.value ?? null;
  const open = Math.max(0, Math.floor(num(node.p.open) ?? 0));
  const [folds, setFolds] = useViewState<Readonly<Record<string, boolean>>>(node, "folds", {});
  return (
    <div {...root}>
      {isContainer(value) ? (
        <JsonEntries
          value={value}
          path=""
          depth={0}
          open={open}
          folds={folds}
          onFold={(path, expanded) => setFolds({ ...folds, [path]: expanded })}
        />
      ) : (
        <div className="sf-json-row">
          <JsonScalar value={value} />
        </div>
      )}
    </div>
  );
}

// badge, kbd, icon

function BadgeView({ node, root }: KindViewProps): ReactNode {
  return <span {...root}>{str(node.p.text) ?? ""}</span>;
}

function KbdView({ node, root }: KindViewProps): ReactNode {
  const caps = (Array.isArray(node.p.keys) ? node.p.keys : [])
    .filter((key): key is string => typeof key === "string")
    .map(keyCap);
  const keys = positionalKeys(caps.map((key) => key.cap));
  const aria = str(node.p.aria);
  const keycaps = caps.map((key, index) => (
    <span key={keys[index]} className="kbd">
      {key.cap}
    </span>
  ));
  // With `aria` the root already carries the label, and the keycaps are not an image.
  return aria ? (
    <span {...root} className={cx(root.className, "kbds")}>
      {keycaps}
    </span>
  ) : (
    <span
      {...root}
      className={cx(root.className, "kbds")}
      role="img"
      aria-label={caps.map((key) => key.spoken).join(" ")}
    >
      {keycaps}
    </span>
  );
}

function IconView({ node, root }: KindViewProps): ReactNode {
  const glyph = iconGlyph(node.p.name);
  return (
    <span
      {...root}
      className={cx(root.className, !glyph && "unknown")}
      aria-hidden={str(node.p.aria) ? undefined : true}
    >
      <span className="ico" aria-hidden="true">
        {glyph ?? ""}
      </span>
    </span>
  );
}

// media, web

const MEDIA_KINDS: ReadonlyArray<[RegExp, string, string]> = [
  [/\.(png|jpe?g|gif|webp|bmp|ico|heic|avif|tiff?)$/i, "Image", "file-image"],
  [/\.svg$/i, "SVG image", "file-image"],
  [/\.(gltf|glb|obj|stl|fbx|usdz|ply|3mf)$/i, "3D model", "box"],
  [/\.pdf$/i, "PDF", "file-pdf"],
  [/\.(mp4|mov|webm|mkv|avi|m4v)$/i, "Video", "reel"],
  [/\.(mp3|wav|flac|ogg|m4a|aac|opus)$/i, "Audio", "wave"],
];

function splitPath(path: string): { dir: string; name: string } {
  const cut = path.replace(/\/+$/, "").lastIndexOf("/");
  return cut < 0
    ? { dir: "", name: path }
    : { dir: path.slice(0, cut + 1), name: path.slice(cut + 1) };
}

function MediaView({ node, root }: KindViewProps): ReactNode {
  const path = str(node.p.path) ?? "";
  const rev = str(node.p.rev);
  const { dir, name } = splitPath(path);
  const [, label, icon] = MEDIA_KINDS.find(([pattern]) => pattern.test(name)) ?? [
    null,
    "File",
    "file",
  ];
  const href = safeHref(path);
  const max = obj(node.p.max);
  return (
    <div
      {...root}
      className={cx(root.className, max?.h !== undefined && "sf-clip")}
      data-link={str(node.p.link)}
    >
      <div className="sf-media-bar">
        <IconGlyph name={icon} />
        <span className="sf-media-name" title={path}>
          {name || path}
        </span>
        {rev && <span className="sf-media-rev">{rev === ":0" ? "index" : rev}</span>}
        {href && (
          <a className="sf-media-open" href={href} onClick={(event) => followLink(event, href)}>
            Open <IconGlyph name="open" />
          </a>
        )}
      </div>
      <div className="sf-media-card">
        <span className="sf-media-ic" aria-hidden="true">
          <IconGlyph name={icon} />
        </span>
        <span className="sf-media-kind">
          {label}
          {rev ? ` at ${rev === ":0" ? "the index" : rev}` : ""}
        </span>
        <span className="sf-media-path" title={path}>
          {dir}
          <span className="sf-media-file">{name}</span>
        </span>
      </div>
    </div>
  );
}

/** A `web` size prop as a CSS length; `%` of `h` is of the window's height. */
function webLength(value: unknown, axis: "w" | "h"): string | undefined {
  if (typeof value === "number" && Number.isFinite(value) && value > 0) return `${value}px`;
  if (typeof value !== "string") return undefined;
  const match = /^(\d+(?:\.\d+)?)(px|%|vw|vh|ch|em)?$/.exec(value.trim());
  if (!match) return undefined;
  const unit = match[2] ?? "px";
  return `${match[1]}${unit === "%" && axis === "h" ? "vh" : unit}`;
}

function WebView({ node, root }: KindViewProps): ReactNode {
  const url = str(node.p.url) ?? "";
  const href = safeHref(url);
  const host = href ? new URL(href).host : url;
  const title = str(node.p.title) ?? host;
  const width = webLength(node.p.w, "w");
  const height = webLength(node.p.h, "h");
  const card = (
    <div className="sf-web-card">
      <span className="sf-web-card-ic" aria-hidden="true">
        <IconGlyph name="globe" />
      </span>
      <span className="sf-web-card-t">{title}</span>
      <span className="sf-web-card-h">{href ?? url}</span>
      <span className="sf-web-card-n">
        {href ? "Opens in your browser" : "Not a web address Penta opens"}
      </span>
    </div>
  );
  return (
    <div
      {...root}
      className={cx(root.className, !href && "none")}
      style={{ ...root.style, ...(width ? { width, maxWidth: "100%" } : {}) }}
    >
      {href ? (
        <a
          className="sf-web-box"
          href={href}
          style={height ? { height } : undefined}
          onClick={(event) => followLink(event, href)}
        >
          <div className="sf-web-page">{card}</div>
        </a>
      ) : (
        <div className="sf-web-box" style={height ? { height } : undefined}>
          <div className="sf-web-page">{card}</div>
        </div>
      )}
      <div className="sf-web-cap">
        <span className="sf-web-title">{title}</span>
        <span className="sf-web-host">{host}</span>
        {href && (
          <a className="sf-web-visit" href={href} onClick={(event) => followLink(event, href)}>
            Visit
          </a>
        )}
      </div>
    </div>
  );
}

// attachment

type FileFamily =
  | "image"
  | "pdf"
  | "sheet"
  | "code"
  | "archive"
  | "audio"
  | "video"
  | "doc"
  | "file";

const FAMILIES: ReadonlyArray<[FileFamily, RegExp]> = [
  ["image", /^(png|jpe?g|gif|webp|svg|bmp|ico|heic|heif|avif|tiff?)$/],
  ["pdf", /^pdf$/],
  ["sheet", /^(csv|tsv|xlsx?|numbers|ods|parquet)$/],
  [
    "code",
    /^(js|mjs|cjs|ts|tsx|jsx|py|rs|go|rb|java|kt|swift|c|h|cc|cpp|hpp|cs|php|sh|zsh|bash|lua|json|jsonl|ya?ml|toml|xml|html?|css|scss|sql|zig|ex|exs|hs|ml|scala|dart|vue|svelte)$/,
  ],
  ["archive", /^(zip|tar|gz|tgz|bz2|xz|7z|rar|zst)$/],
  ["audio", /^(mp3|wav|flac|ogg|m4a|aac|opus)$/],
  ["video", /^(mp4|mov|webm|mkv|avi|m4v)$/],
  ["doc", /^(txt|md|markdown|rtf|docx?|odt|pages|key|pptx?|odp|epub)$/],
];

const FAMILY_ICONS: Readonly<Record<FileFamily, string>> = {
  image: "file-image",
  pdf: "file-pdf",
  sheet: "grid",
  code: "file-code",
  archive: "box",
  audio: "wave",
  video: "reel",
  doc: "doc",
  file: "file",
};

/** MIME subtypes whose usual extension differs from the subtype. */
const MIME_EXTS: Readonly<Record<string, string>> = {
  plain: "txt",
  jpeg: "jpg",
  markdown: "md",
  javascript: "js",
};

function familyOf(ext: string, mime: string): FileFamily {
  const byExt = FAMILIES.find(([, pattern]) => pattern.test(ext))?.[0];
  if (byExt) return byExt;
  if (mime.startsWith("image/")) return "image";
  if (mime.startsWith("audio/")) return "audio";
  if (mime.startsWith("video/")) return "video";
  if (mime === "application/pdf") return "pdf";
  if (mime.startsWith("text/")) return "doc";
  return "file";
}

/** Bytes in decimal units, as people say them: `2.4 MB`. */
function formatSize(bytes: number): string {
  const units = ["B", "kB", "MB", "GB", "TB"];
  let value = bytes;
  let unit = 0;
  while (value >= 1000 && unit < units.length - 1) {
    value /= 1000;
    unit += 1;
  }
  return unit === 0
    ? `${Math.round(value)} B`
    : `${value < 10 ? value.toFixed(1) : Math.round(value)} ${units[unit]}`;
}

interface AttachmentAction {
  act: string;
  icon: string;
  title: string;
}

function attachmentActions(node: TspNodeRecord, error: boolean, busy: boolean): AttachmentAction[] {
  const listed = (Array.isArray(node.p.actions) ? node.p.actions : []).flatMap((raw) => {
    const action = obj(raw);
    const act = str(action?.act);
    if (!action || !act) return [];
    return [
      {
        act,
        icon: str(action.icon) ?? act,
        title: str(action.title) ?? act.charAt(0).toUpperCase() + act.slice(1),
      },
    ];
  });
  const extra: AttachmentAction[] = [];
  if (error && !listed.some((action) => action.act === "retry")) {
    extra.push({ act: "retry", icon: "revert", title: "Retry" });
  }
  if (node.p.removable === true) {
    extra.push({ act: "remove", icon: "x", title: busy ? "Cancel upload" : "Remove" });
  }
  return [...listed, ...extra];
}

function AttachmentView({ node, root }: KindViewProps): ReactNode {
  const ctx = useSurface();
  const p = node.p;
  const name = str(p.name) ?? "";
  const variant = p.variant === "tile" || p.variant === "pill" ? p.variant : "chip";
  const mime = str(p.mime) ?? "";
  const mimeExt = mime.split("/")[1]?.split(/[+;]/)[0] ?? "";
  const nameExt = name.includes(".") ? name.slice(name.lastIndexOf(".") + 1) : "";
  const ext = (
    str(p.ext)?.replace(/^\./, "") ||
    nameExt ||
    MIME_EXTS[mimeExt] ||
    mimeExt
  ).toLowerCase();
  const family = familyOf(ext, mime);
  const state =
    p.state === "uploading" || p.state === "processing" || p.state === "error" || p.state === "done"
      ? p.state
      : "idle";
  const busy = state === "uploading" || state === "processing";
  const error = state === "error";
  const progressRaw = num(p.progress);
  const progress = progressRaw === undefined ? undefined : Math.min(1, Math.max(0, progressRaw));
  const size = num(p.size);
  const errorText = str(p.error) ?? "Upload failed";
  const blob = useBlob(family === "image" ? str(p.blob) : undefined);
  const [thumbReady, setThumbReady] = useState<string | null>(null);
  // A remove click fades the attachment at once; a changed `state` brings it back.
  const [removingAt, setRemovingAt] = useState<string | null>(null);
  const removing = removingAt === state;
  const closed = ctx.doc.meta.closed || ctx.session === null;

  const meta = error
    ? errorText
    : busy
      ? `${state === "uploading" ? "Uploading" : "Processing"}${progress === undefined ? "" : ` · ${Math.round(progress * 100)}%`}`
      : (str(p.meta) ??
        [ext.toUpperCase(), size === undefined ? "" : formatSize(size)]
          .filter(Boolean)
          .join(" · "));
  const actions = attachmentActions(node, error, busy);
  const extLabel = ext.toUpperCase().slice(0, 4);
  const shortName = (limit: number) =>
    truncateMiddle(name, (candidate) => candidate.length <= limit);

  const onAction = (event: MouseEvent<HTMLButtonElement>, act: string) => {
    event.stopPropagation();
    if (closed) return;
    if (act === "remove") setRemovingAt(state);
    ctx.emit({ ev: "action", id: node.id, act });
  };
  const actionButton = (action: AttachmentAction, className?: string) => (
    <button
      key={action.act}
      type="button"
      className={cx("att-act", className)}
      data-act={action.act}
      title={action.title}
      aria-label={action.title}
      onClick={(event) => onAction(event, action.act)}
    >
      <IconGlyph name={action.icon} />
    </button>
  );

  const thumb = blob && (
    <img
      className="sf-thumb"
      src={blob.url}
      alt=""
      aria-hidden="true"
      draggable={false}
      onLoad={() => setThumbReady(blob.url)}
    />
  );
  const tileClass = cx("att-tile", thumb && thumbReady === blob?.url && "sf-thumb-ready");
  const bar = busy && (
    <div
      className={cx("att-bar", progress === undefined && "indeterminate")}
      role="progressbar"
      aria-valuenow={progress === undefined ? undefined : Math.round(progress * 100)}
    >
      <i style={progress === undefined ? undefined : { width: `${progress * 100}%` }} />
    </div>
  );

  let body: ReactNode;
  if (variant === "tile") {
    const remove = actions.find((action) => action.act === "remove");
    const retry = actions.find((action) => action.act === "retry");
    body = (
      <>
        <div className={tileClass}>
          <span className="att-face" aria-hidden="true">
            <IconGlyph name={FAMILY_ICONS[family]} />
            {extLabel && <span className="att-ext">{extLabel}</span>}
          </span>
          {thumb}
          {retry && actionButton(retry, "att-retry")}
          {remove && actionButton(remove, "att-x")}
          {bar}
        </div>
        <span className={cx("att-name", busy && "sf-fx-shimmer")}>{shortName(12)}</span>
      </>
    );
  } else if (variant === "pill") {
    body = (
      <>
        <span className="att-ic" aria-hidden="true">
          <IconGlyph name={FAMILY_ICONS[family]} />
        </span>
        <span className={cx("att-name", busy && "sf-fx-shimmer")}>{shortName(28)}</span>
        {actions.length > 0 && (
          <div className="att-acts">{actions.map((action) => actionButton(action))}</div>
        )}
        {bar}
      </>
    );
  } else {
    body = (
      <>
        <div className={tileClass} aria-hidden="true">
          <span className="att-ext">{extLabel || <IconGlyph name={FAMILY_ICONS[family]} />}</span>
          {thumb}
        </div>
        <div className="att-body">
          <span className={cx("att-name", busy && "sf-fx-shimmer")}>{name}</span>
          <span className="att-meta">{meta}</span>
        </div>
        {actions.length > 0 && (
          <div className="att-acts">{actions.map((action) => actionButton(action))}</div>
        )}
        {bar}
      </>
    );
  }

  return (
    <div
      {...root}
      className={cx(
        root.className,
        safeHref(p.href) && "openable",
        busy && "busy",
        removing && "removing",
      )}
      data-variant={variant}
      data-state={state}
      data-type={family}
      aria-busy={busy || undefined}
      title={
        error
          ? `${name}: ${errorText}`
          : variant === "chip"
            ? name
            : `${name}${meta ? ` · ${meta}` : ""}`
      }
    >
      {body}
    </div>
  );
}

export const DATA_VIEWS: Record<string, KindView> = {
  kv: KvView,
  table: TableView,
  tree: TreeView,
  json: JsonView,
  badge: BadgeView,
  kbd: KbdView,
  icon: IconView,
  image: ImageView,
  media: MediaView,
  web: WebView,
  attachment: AttachmentView,
};
