/**
 * The `image` kind (https://docs.stencil.so/tern/elements/data.html#image): blob pictures with
 * sizing, fit and children drawn over them, the builtin omp mark, a zoom viewer, and the annotator
 * (`annotate` feature) that answers with `change {value: {mime, data, w, h}}`.
 */

import {
  type CSSProperties,
  type KeyboardEvent,
  type PointerEvent,
  type ReactNode,
  useCallback,
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useState,
} from "react";
import { createPortal } from "react-dom";
import type { TspMenuEntry } from "../protocol";
import { type SurfaceContextValue, useBlob, useSurface } from "../view/context";
import { Children, cssExtent, cx, emitAction, type KindViewProps, num, str } from "../view/node";
import { openMenu } from "../view/popups";
import { IconGlyph, KeyCaps } from "./icons";

/** omp's π mark in a 64×64 box, from oh-my-pi `browser-relay/extension/overlay/dom.ts` (MIT). */
const OMP_MARK_PATH = "M10 14h44v9H43v33h-9V23h-9v22h-9V23H10z";

function OmpMark({ alt }: { alt: string }): ReactNode {
  const gradient = useId();
  return (
    <svg className="sf-img-builtin" viewBox="6 9 52 52" role="img" aria-label={alt}>
      <defs>
        <linearGradient id={gradient} x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#f84fcc" />
          <stop offset=".5" stopColor="#9362f4" />
          <stop offset="1" stopColor="#00dbe4" />
        </linearGradient>
      </defs>
      <path fill={`url(#${gradient})`} d={OMP_MARK_PATH} />
    </svg>
  );
}

interface Size {
  w: number;
  h: number;
}

/** A positive px size prop, or undefined (zero or negative is ignored). */
function px(value: unknown): number | undefined {
  const n = num(value);
  return n !== undefined && n > 0 ? n : undefined;
}

function overlayHost(element: HTMLElement | null): HTMLElement | null {
  return element?.closest<HTMLElement>(".sf-surface") ?? null;
}

/** Overlay chrome shared by the viewer and the annotator: focus on open, Esc closes. */
function useOverlayFocus(onClose: () => void) {
  const ref = useRef<HTMLDivElement | null>(null);
  useEffect(() => {
    ref.current?.focus();
  }, []);
  const onKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    event.stopPropagation();
    if (event.key === "Escape") {
      event.preventDefault();
      onClose();
    }
  };
  return { ref, onKeyDown };
}

interface ViewerImage {
  url: string;
  title: string;
}

function ZoomViewer({
  images,
  start,
  onClose,
}: {
  images: readonly ViewerImage[];
  start: number;
  onClose: () => void;
}): ReactNode {
  const [index, setIndex] = useState(start);
  const { ref, onKeyDown } = useOverlayFocus(onClose);
  const image = images[index] ?? images[0];
  if (!image) return null;
  const step = (delta: number) => setIndex((index + delta + images.length) % images.length);
  return (
    <div
      ref={ref}
      className="sf-img-viewer"
      data-keeps-focus
      tabIndex={-1}
      role="dialog"
      aria-label={image.title}
      onKeyDown={(event) => {
        if (images.length > 1 && (event.key === "ArrowLeft" || event.key === "ArrowRight")) {
          step(event.key === "ArrowLeft" ? -1 : 1);
          return;
        }
        onKeyDown(event);
      }}
      onPointerDown={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
    >
      <div className="sf-img-viewer-bar">
        <span className="sf-img-viewer-title">{image.title}</span>
        {images.length > 1 && (
          <span className="sf-img-viewer-count">
            {index + 1} / {images.length}
          </span>
        )}
        <button
          type="button"
          className="sf-img-tool"
          aria-label="Close"
          title="Close (esc)"
          onClick={onClose}
        >
          <IconGlyph name="x" />
        </button>
      </div>
      <img className="sf-img-viewer-pic" src={image.url} alt={image.title} />
      {images.length > 1 && (
        <>
          <button
            type="button"
            className="sf-img-viewer-step prev"
            aria-label="Previous image"
            onClick={() => step(-1)}
          >
            <IconGlyph name="chev-r" />
          </button>
          <button
            type="button"
            className="sf-img-viewer-step next"
            aria-label="Next image"
            onClick={() => step(1)}
          >
            <IconGlyph name="chev-r" />
          </button>
        </>
      )}
    </div>
  );
}

type Tool = "pen" | "marker" | "arrow" | "box" | "ellipse" | "step" | "text" | "redact";

type Shape =
  | { tool: "pen" | "marker"; color: string; points: Array<[number, number]> }
  | {
      tool: "arrow" | "box" | "ellipse" | "redact";
      color: string;
      from: [number, number];
      to: [number, number];
    }
  | { tool: "step"; color: string; at: [number, number]; n: number }
  | { tool: "text"; color: string; at: [number, number]; text: string };

const TOOLS: ReadonlyArray<{ tool: Tool; icon: string; label: string; key: string }> = [
  { tool: "pen", icon: "pen", label: "Pen", key: "p" },
  { tool: "marker", icon: "ink", label: "Highlighter", key: "h" },
  { tool: "arrow", icon: "arrow-right", label: "Arrow", key: "a" },
  { tool: "box", icon: "square", label: "Box", key: "b" },
  { tool: "ellipse", icon: "circle", label: "Ellipse", key: "e" },
  { tool: "step", icon: "hash", label: "Numbered step", key: "n" },
  { tool: "text", icon: "type", label: "Text", key: "t" },
  { tool: "redact", icon: "blur", label: "Redact", key: "r" },
];

const COLORS = ["#ff4d4f", "#ffb020", "#2ecc71", "#3b82f6", "#a855f7", "#ffffff", "#111111"];

/** Draws `shapes` over `image` onto `canvas` at the image's pixel size. */
function paint(canvas: HTMLCanvasElement, image: HTMLImageElement, shapes: readonly Shape[]): void {
  const g = canvas.getContext("2d");
  if (!g) return;
  const { width, height } = canvas;
  const unit = Math.max(2, Math.round(Math.max(width, height) / 300));
  g.clearRect(0, 0, width, height);
  g.drawImage(image, 0, 0, width, height);
  g.lineCap = "round";
  g.lineJoin = "round";
  for (const shape of shapes) {
    g.save();
    g.strokeStyle = shape.color;
    g.fillStyle = shape.color;
    g.lineWidth = unit * 2;
    switch (shape.tool) {
      case "pen":
      case "marker": {
        if (shape.tool === "marker") {
          g.globalAlpha = 0.35;
          g.lineWidth = unit * 8;
        }
        g.beginPath();
        shape.points.forEach(([x, y], index) => {
          if (index === 0) g.moveTo(x, y);
          else g.lineTo(x, y);
        });
        g.stroke();
        break;
      }
      case "box":
        g.strokeRect(
          shape.from[0],
          shape.from[1],
          shape.to[0] - shape.from[0],
          shape.to[1] - shape.from[1],
        );
        break;
      case "ellipse": {
        const [x0, y0] = shape.from;
        const [x1, y1] = shape.to;
        g.beginPath();
        g.ellipse(
          (x0 + x1) / 2,
          (y0 + y1) / 2,
          Math.abs(x1 - x0) / 2,
          Math.abs(y1 - y0) / 2,
          0,
          0,
          Math.PI * 2,
        );
        g.stroke();
        break;
      }
      case "arrow": {
        const [x0, y0] = shape.from;
        const [x1, y1] = shape.to;
        const angle = Math.atan2(y1 - y0, x1 - x0);
        const head = unit * 7;
        g.beginPath();
        g.moveTo(x0, y0);
        g.lineTo(x1, y1);
        g.stroke();
        g.beginPath();
        g.moveTo(x1, y1);
        g.lineTo(x1 - head * Math.cos(angle - 0.45), y1 - head * Math.sin(angle - 0.45));
        g.lineTo(x1 - head * Math.cos(angle + 0.45), y1 - head * Math.sin(angle + 0.45));
        g.closePath();
        g.fill();
        break;
      }
      case "redact": {
        // Pixelate the picture's own pixels under the box, so what it hides never leaves.
        const x = Math.round(Math.min(shape.from[0], shape.to[0]));
        const y = Math.round(Math.min(shape.from[1], shape.to[1]));
        const w = Math.round(Math.abs(shape.to[0] - shape.from[0]));
        const h = Math.round(Math.abs(shape.to[1] - shape.from[1]));
        if (w < 1 || h < 1) break;
        const block = Math.max(6, unit * 6);
        const small = document.createElement("canvas");
        small.width = Math.max(1, Math.ceil(w / block));
        small.height = Math.max(1, Math.ceil(h / block));
        small
          .getContext("2d")
          ?.drawImage(
            image,
            x * (image.naturalWidth / width),
            y * (image.naturalHeight / height),
            w * (image.naturalWidth / width),
            h * (image.naturalHeight / height),
            0,
            0,
            small.width,
            small.height,
          );
        g.imageSmoothingEnabled = false;
        g.drawImage(small, x, y, w, h);
        break;
      }
      case "step": {
        const r = unit * 7;
        g.beginPath();
        g.arc(shape.at[0], shape.at[1], r, 0, Math.PI * 2);
        g.fill();
        g.fillStyle = shape.color === "#ffffff" ? "#111111" : "#ffffff";
        g.font = `600 ${r * 1.2}px system-ui, sans-serif`;
        g.textAlign = "center";
        g.textBaseline = "middle";
        g.fillText(String(shape.n), shape.at[0], shape.at[1] + r * 0.05);
        break;
      }
      case "text":
        g.font = `600 ${unit * 9}px system-ui, sans-serif`;
        g.textBaseline = "top";
        g.lineWidth = unit;
        g.strokeStyle = shape.color === "#111111" ? "#ffffff" : "#000000";
        g.strokeText(shape.text, shape.at[0], shape.at[1]);
        g.fillText(shape.text, shape.at[0], shape.at[1]);
        break;
    }
    g.restore();
  }
}

/** Largest side of the annotated result; bigger pictures scale down to it. */
const MAX_SIDE = 4096;

interface AnnotatedImage {
  mime: "image/png" | "image/jpeg";
  data: string;
  w: number;
  h: number;
}

function Annotator({
  url,
  mime,
  title,
  onDone,
  onClose,
}: {
  url: string;
  mime: string;
  title: string;
  onDone: (result: AnnotatedImage) => void;
  onClose: () => void;
}): ReactNode {
  const { ref, onKeyDown } = useOverlayFocus(onClose);
  const canvas = useRef<HTMLCanvasElement | null>(null);
  const [image, setImage] = useState<HTMLImageElement | null>(null);
  const [shapes, setShapes] = useState<Shape[]>([]);
  const [draft, setDraft] = useState<Shape | null>(null);
  const [tool, setTool] = useState<Tool>("pen");
  const [color, setColor] = useState(COLORS[0] as string);
  const [typing, setTyping] = useState<{
    at: [number, number];
    left: number;
    top: number;
    text: string;
  } | null>(null);

  useEffect(() => {
    const picture = new Image();
    picture.onload = () => setImage(picture);
    picture.src = url;
  }, [url]);

  useLayoutEffect(() => {
    const el = canvas.current;
    if (!el || !image) return;
    const scale = Math.min(1, MAX_SIDE / Math.max(image.naturalWidth, image.naturalHeight));
    const w = Math.max(1, Math.round(image.naturalWidth * scale));
    const h = Math.max(1, Math.round(image.naturalHeight * scale));
    if (el.width !== w || el.height !== h) {
      el.width = w;
      el.height = h;
    }
    paint(el, image, draft ? [...shapes, draft] : shapes);
  }, [image, shapes, draft]);

  const point = (event: { clientX: number; clientY: number }): [number, number] => {
    const el = canvas.current;
    if (!el) return [0, 0];
    const rect = el.getBoundingClientRect();
    return [
      ((event.clientX - rect.left) / rect.width) * el.width,
      ((event.clientY - rect.top) / rect.height) * el.height,
    ];
  };

  const commitText = () => {
    if (typing?.text.trim()) {
      setShapes([...shapes, { tool: "text", color, at: typing.at, text: typing.text }]);
    }
    setTyping(null);
  };

  const onPointerDown = (event: PointerEvent<HTMLCanvasElement>) => {
    if (event.button !== 0) return;
    const at = point(event);
    if (tool === "text") {
      if (typing) {
        commitText();
        return;
      }
      const rect = event.currentTarget.getBoundingClientRect();
      const host = event.currentTarget.parentElement?.getBoundingClientRect() ?? rect;
      setTyping({ at, left: event.clientX - host.left, top: event.clientY - host.top, text: "" });
      return;
    }
    if (tool === "step") {
      const n = shapes.filter((shape) => shape.tool === "step").length + 1;
      setShapes([...shapes, { tool: "step", color, at, n }]);
      return;
    }
    event.currentTarget.setPointerCapture(event.pointerId);
    setDraft(
      tool === "pen" || tool === "marker"
        ? { tool, color, points: [at] }
        : { tool, color: tool === "redact" ? "#000000" : color, from: at, to: at },
    );
  };

  const onPointerMove = (event: PointerEvent<HTMLCanvasElement>) => {
    if (!draft) return;
    const at = point(event);
    if (draft.tool === "pen" || draft.tool === "marker") {
      setDraft({ ...draft, points: [...draft.points, at] });
    } else if ("from" in draft) {
      setDraft({ ...draft, to: at });
    }
  };

  const onPointerUp = () => {
    if (draft) setShapes([...shapes, draft]);
    setDraft(null);
  };

  const done = () => {
    const el = canvas.current;
    if (!el || !image) return;
    paint(el, image, shapes);
    // A big photo goes back as a JPEG; anything else as a PNG.
    const jpeg = mime === "image/jpeg" && el.width * el.height > 1_000_000;
    const kind = jpeg ? "image/jpeg" : "image/png";
    const dataUrl = el.toDataURL(kind, 0.92);
    onDone({
      mime: kind,
      data: dataUrl.slice(dataUrl.indexOf(",") + 1),
      w: el.width,
      h: el.height,
    });
  };

  const undo = () => setShapes(shapes.slice(0, -1));

  return (
    <div
      ref={ref}
      className="sf-img-annotator"
      data-keeps-focus
      tabIndex={-1}
      role="dialog"
      aria-label={`Annotate ${title}`}
      onKeyDown={(event) => {
        if (event.target instanceof HTMLInputElement) {
          event.stopPropagation();
          return;
        }
        if (event.key === "Enter" && (event.metaKey || event.ctrlKey)) {
          event.preventDefault();
          event.stopPropagation();
          done();
          return;
        }
        if (event.key === "z" && (event.metaKey || event.ctrlKey)) {
          event.preventDefault();
          event.stopPropagation();
          undo();
          return;
        }
        const picked = TOOLS.find((entry) => entry.key === event.key);
        if (picked && !event.metaKey && !event.ctrlKey && !event.altKey) {
          event.stopPropagation();
          setTool(picked.tool);
          return;
        }
        onKeyDown(event);
      }}
    >
      <div className="sf-img-ann-bar" role="toolbar" aria-label="Annotation tools">
        {TOOLS.map((entry) => (
          <button
            key={entry.tool}
            type="button"
            className={cx("sf-img-tool", tool === entry.tool && "on")}
            aria-pressed={tool === entry.tool}
            aria-label={entry.label}
            title={`${entry.label} (${entry.key})`}
            onClick={() => setTool(entry.tool)}
          >
            <IconGlyph name={entry.icon} />
          </button>
        ))}
        <span className="sf-img-ann-sep" />
        {COLORS.map((swatch) => (
          <button
            key={swatch}
            type="button"
            className={cx("sf-img-swatch", color === swatch && "on")}
            style={{ "--sw": swatch } as CSSProperties}
            aria-label={`Colour ${swatch}`}
            aria-pressed={color === swatch}
            onClick={() => setColor(swatch)}
          />
        ))}
        <span className="sf-img-ann-sep" />
        <button
          type="button"
          className="sf-img-tool"
          aria-label="Undo"
          title="Undo (⌘Z)"
          disabled={shapes.length === 0}
          onClick={undo}
        >
          <IconGlyph name="undo" />
        </button>
        <span className="sf-img-ann-grow" />
        <button type="button" className="sf-img-btn" onClick={onClose}>
          Cancel <KeyCaps keys={["esc"]} />
        </button>
        <button type="button" className="sf-img-btn primary" disabled={!image} onClick={done}>
          Done <KeyCaps keys={["cmd", "enter"]} />
        </button>
      </div>
      <div className="sf-img-ann-stage">
        <div className="sf-img-ann-pic">
          <canvas
            ref={canvas}
            className={cx("sf-img-ann-canvas", `t-${tool}`)}
            onPointerDown={onPointerDown}
            onPointerMove={onPointerMove}
            onPointerUp={onPointerUp}
            onPointerCancel={onPointerUp}
          />
          {typing && (
            <input
              className="sf-img-ann-text"
              style={{ left: typing.left, top: typing.top, color }}
              ref={(input) => input?.focus()}
              value={typing.text}
              placeholder="Text"
              onChange={(event) => setTyping({ ...typing, text: event.target.value })}
              onKeyDown={(event) => {
                if (event.key === "Enter") commitText();
                else if (event.key === "Escape") setTyping(null);
              }}
              onBlur={commitText}
            />
          )}
        </div>
      </div>
    </div>
  );
}

/** Images among `parentId`'s children whose blobs have arrived, for stepping through in the viewer. */
function siblingImages(
  ctx: SurfaceContextValue,
  parentId: string | null,
  fallback: ViewerImage,
): {
  images: ViewerImage[];
  start: number;
} {
  const parent = parentId ? ctx.doc.get(parentId) : undefined;
  const images: ViewerImage[] = [];
  let start = 0;
  for (const childId of parent?.c ?? []) {
    const child = ctx.doc.get(childId);
    const blob = child?.k === "image" ? str(child.p.blob) : undefined;
    const data = blob ? ctx.session?.blob(blob) : undefined;
    if (!child || !data) continue;
    if (data.url === fallback.url) start = images.length;
    images.push({ url: data.url, title: str(child.p.alt) ?? str(child.p.title) ?? "Image" });
  }
  return images.length > 0 ? { images, start } : { images: [fallback], start: 0 };
}

type Overlay = { kind: "zoom" } | { kind: "annotate" } | null;

export function ImageView({ node, root }: KindViewProps): ReactNode {
  const ctx = useSurface();
  const p = node.p;
  const alt = str(p.alt);
  const builtin = p.builtin === "omp";
  const blobId = builtin ? undefined : str(p.blob);
  const blob = useBlob(blobId);
  const [decoded, setDecoded] = useState<{ url: string; size: Size | null } | null>(null);
  const [overlay, setOverlay] = useState<Overlay>(null);
  const element = useRef<HTMLElement | null>(null);
  const rootRef = root.ref;
  const ref = useCallback(
    (el: HTMLElement | null) => {
      element.current = el;
      rootRef(el);
    },
    [rootRef],
  );

  const url = blob?.url;
  const loaded = decoded && decoded.url === url ? decoded : null;
  const drawn = builtin || Boolean(loaded?.size);
  const failed = Boolean(loaded && !loaded.size);

  const w = px(p.w);
  const h = px(p.h);
  const natural: Size | null = builtin ? { w: 1, h: 1 } : (loaded?.size ?? null);
  const ratio = w && h ? w / h : natural ? natural.w / natural.h : undefined;
  const width = w ?? (h && ratio ? h * ratio : natural && !builtin ? natural.w : undefined);
  const max = p.max && typeof p.max === "object" ? (p.max as { h?: string | number }) : undefined;
  const maxH = typeof max?.h === "string" ? cssExtent(max.h) : undefined;
  const frameStyle: CSSProperties = {
    // Shrinks both axes together: the width gives way to the container and to `max.h`.
    width: `${width ?? 128}px`,
    maxWidth: maxH && ratio ? `min(100%, calc(${maxH} * ${ratio}))` : "100%",
    ...(ratio ? { aspectRatio: String(ratio) } : {}),
    ...(maxH ? { maxHeight: maxH } : {}),
  };

  const actions =
    p.actions && typeof p.actions === "object"
      ? (p.actions as { click?: string; dblclick?: string; menu?: readonly TspMenuEntry[] })
      : {};
  const closed = ctx.doc.meta.closed || ctx.session === null;
  const canAnnotate = Boolean(url && drawn && !closed);
  const annotateClick = actions.click === "annotate";
  const zoomable = !builtin && drawn && (!actions.click || (annotateClick && closed));
  const title = alt ?? str(p.title) ?? "Image";

  const rootProps = { ...root };
  if (annotateClick && canAnnotate) {
    rootProps.onClick = (event) => {
      event.stopPropagation();
      setOverlay({ kind: "annotate" });
    };
  } else if (zoomable) {
    rootProps.onClick = (event) => {
      if (event.target instanceof Element && event.target.closest(".sf-img-over > *")) return;
      event.stopPropagation();
      setOverlay({ kind: "zoom" });
    };
  }
  if (actions.dblclick === "annotate" && canAnnotate) {
    rootProps.onDoubleClick = (event) => {
      event.stopPropagation();
      setOverlay({ kind: "annotate" });
    };
  }
  const menu = actions.menu ?? [];
  if (
    canAnnotate &&
    menu.some((entry) => typeof entry === "object" && "id" in entry && entry.id === "annotate")
  ) {
    rootProps.onContextMenu = (event) => {
      event.preventDefault();
      event.stopPropagation();
      openMenu(ctx.sf, menu, event.clientX, event.clientY, (entry) => {
        if (entry.id === "annotate") setOverlay({ kind: "annotate" });
        else
          emitAction(
            ctx,
            node.id,
            entry.id,
            entry.checked === undefined ? {} : { checked: !entry.checked },
          );
      });
    };
  }

  const host = overlay ? overlayHost(element.current) : null;
  const close = () => setOverlay(null);
  const missingTitle = !blob
    ? "The image data has not arrived"
    : failed
      ? "Not an image format Penta can show"
      : "The image is loading";

  // The overlays sit beside the root, not in it: React bubbles portal events through the
  // component tree, so a click in the annotator would otherwise reach the root's click action.
  return (
    <>
      <div
        {...rootProps}
        ref={ref}
        className={cx(
          rootProps.className,
          !drawn && "missing",
          zoomable && "sf-zoom",
          annotateClick && canAnnotate && "sf-annotate",
        )}
      >
        {builtin ? (
          <div className="sf-img-frame sf-img-mark" style={frameStyle}>
            <OmpMark alt={alt ?? "omp"} />
          </div>
        ) : (
          url && (
            <img
              className={cx("sf-img-frame", !drawn && "sf-hidden")}
              src={url}
              alt={alt ?? "Image"}
              style={drawn ? frameStyle : undefined}
              draggable={false}
              onLoad={(event) =>
                setDecoded({
                  url,
                  size: {
                    w: event.currentTarget.naturalWidth || 1,
                    h: event.currentTarget.naturalHeight || 1,
                  },
                })
              }
              onError={() => setDecoded({ url, size: null })}
            />
          )
        )}
        {!drawn && (
          <div
            className="sf-img-card"
            role="img"
            aria-busy={!failed}
            title={missingTitle}
            aria-label={`${alt ?? "Image"} (${failed ? "image unavailable" : "image loading"})`}
          >
            <span className="sf-img-ic">
              <IconGlyph name="image" />
            </span>
            <span className="sf-img-alt">
              {alt ?? (failed ? "Image unavailable" : "Image loading")}
            </span>
          </div>
        )}
        {annotateClick && canAnnotate && (
          <span className="sf-img-edit" aria-hidden="true">
            <IconGlyph name="pen" />
          </span>
        )}
        {node.c.length > 0 && (
          <div className="sf-img-over">
            <Children node={node} />
          </div>
        )}
      </div>
      {host &&
        url &&
        overlay?.kind === "zoom" &&
        createPortal(
          <ZoomViewer {...siblingImages(ctx, node.parent, { url, title })} onClose={close} />,
          host,
        )}
      {host &&
        url &&
        overlay?.kind === "annotate" &&
        createPortal(
          <Annotator
            url={url}
            mime={blob?.mime ?? "image/png"}
            title={title}
            onClose={close}
            onDone={(value) => {
              ctx.emit({ ev: "change", id: node.id, value });
              close();
            }}
          />,
          host,
        )}
    </>
  );
}
