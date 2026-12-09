/**
 * One surface: its `main`, `dock` and `layer` regions, its program stylesheet and theme variables.
 * DOM contract: https://docs.stencil.so/tern/styles/ (`.sf-region.sf-main|sf-dock|sf-layer`,
 * `data-scope`, `data-surface`).
 */

import {
  type CSSProperties,
  type ReactNode,
  useEffect,
  useMemo,
  useRef,
  useSyncExternalStore,
} from "react";
import type { TspDocument, TspViewRequest } from "../document";
import type { TspSession } from "../session";
import { tspScopeName } from "../stylesheet";
import { ompTheme, ompThemeStyle } from "../theme/ompTheme";
import {
  SurfaceContext,
  type SurfaceContextValue,
  useSurfaceMeta,
  useTspSettings,
} from "./context";
import { NodeView } from "./node";
import { PopupLayer } from "./popups";
import { MainRegion } from "./transcript";
import "../styles/tsp.css";

function subscribeAppTheme(listener: () => void): () => void {
  const observer = new MutationObserver(listener);
  observer.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
  return () => observer.disconnect();
}

/** Whether Penta draws dark (the `data-theme` the appearance settings put on `<html>`). */
function useAppDark(): boolean {
  return useSyncExternalStore(
    subscribeAppTheme,
    () => document.documentElement.dataset.theme !== "light",
  );
}

function scrollableAncestor(element: HTMLElement, stop: HTMLElement): HTMLElement {
  for (let at: HTMLElement | null = element; at && at !== stop; at = at.parentElement) {
    const overflow = getComputedStyle(at).overflowY;
    if ((overflow === "auto" || overflow === "scroll") && at.scrollHeight > at.clientHeight) {
      return at;
    }
  }
  return stop;
}

function carryOut(request: TspViewRequest, container: HTMLElement, main: HTMLElement | null): void {
  const target = container.querySelector<HTMLElement>(`[data-id="${CSS.escape(request.id)}"]`);
  if (!target) {
    return;
  }
  if (request.type === "reveal") {
    target.scrollIntoView({ block: request.where, inline: "nearest" });
    return;
  }
  const scroller =
    request.id === "main" && main ? main : scrollableAncestor(target, main ?? container);
  const line = Number.parseFloat(getComputedStyle(scroller).lineHeight) || 20;
  switch (request.by) {
    case "line-up":
      scroller.scrollBy({ top: -line });
      break;
    case "line-down":
      scroller.scrollBy({ top: line });
      break;
    case "page-up":
      scroller.scrollBy({ top: -(scroller.clientHeight - line) });
      break;
    case "page-down":
      scroller.scrollBy({ top: scroller.clientHeight - line });
      break;
    case "start":
      scroller.scrollTo({ top: 0 });
      break;
    case "end":
      scroller.scrollTo({ top: scroller.scrollHeight });
      break;
  }
}

export interface SurfaceViewProps {
  doc: TspDocument;
  session: TspSession;
  sheet: string | undefined;
  focusTerminal: () => void;
  writeInput: (data: string) => void;
}

export function SurfaceView({
  doc,
  session,
  sheet,
  focusTerminal,
  writeInput,
}: SurfaceViewProps): ReactNode {
  const meta = useSurfaceMeta(doc);
  const settings = useTspSettings();
  const dark = useAppDark();
  const containerRef = useRef<HTMLDivElement | null>(null);
  const mainRef = useRef<HTMLDivElement | null>(null);

  const ctx = useMemo<SurfaceContextValue>(
    () => ({
      doc,
      session,
      sf: doc.id,
      emit: (event) => session.emit(doc.id, event),
      focusTerminal,
      writeInput,
    }),
    [doc, session, focusTerminal, writeInput],
  );

  // A frame counts as drawn once the browser has painted it.
  useEffect(() => {
    if (meta.seq === 0) {
      return undefined;
    }
    const frame = requestAnimationFrame(() => session.drawn(doc.id, meta.seq));
    return () => cancelAnimationFrame(frame);
  }, [meta.seq, session, doc.id]);

  useEffect(() => {
    const container = containerRef.current;
    if (!container || meta.requests.length === 0) {
      return;
    }
    for (const request of meta.requests) {
      carryOut(request, container, mainRef.current);
      doc.consumeRequest(request.seq);
    }
  }, [meta.requests, doc]);

  const grid = session.grid();
  const theme = ompTheme(
    settings.programTheme === "auto" ? (dark ? "dark" : "light") : settings.programTheme,
    dark,
  );
  const style = {
    ...ompThemeStyle(theme),
    "--sf-tab": String(settings.tabWidth),
    "--sf-fs": `${grid.fontSize}px`,
    ...(grid.cell ? { "--sf-cw": `${grid.cell.w}px`, "--sf-grid-lh": `${grid.cell.h}px` } : {}),
    "--sf-thought-lines": String(settings.thoughtLines),
    ...(meta.font ? { "--sf-font": meta.font } : {}),
  } as CSSProperties;

  return (
    <SurfaceContext.Provider value={ctx}>
      <div
        ref={containerRef}
        className="sf-surface"
        data-scope={tspScopeName(doc.id)}
        data-surface={meta.role || undefined}
        data-mode={meta.mode}
        data-chat={settings.chatStyle}
        data-chat-width={settings.chatWidth}
        data-fold-work={settings.foldWork ? "on" : "off"}
        data-fold-thinking={settings.foldThinking ? "on" : "off"}
        data-headings={settings.headings}
        data-md-colors={settings.markdownColors}
        data-diffs={settings.diffs}
        data-wrap={settings.wrapCode ? "on" : "off"}
        data-composer={settings.composerText}
        data-closed={meta.closed ? "true" : undefined}
        style={style}
      >
        {sheet ? <style>{sheet}</style> : null}
        <MainRegion scrollerRef={mainRef} />
        {doc.region("dock") ? (
          <div className="sf-region sf-dock">
            <NodeView id="dock" />
          </div>
        ) : null}
        {doc.region("layer") ? (
          <div className="sf-region sf-layer">
            <NodeView id="layer" />
          </div>
        ) : null}
        <PopupLayer sf={doc.id} />
      </div>
    </SurfaceContext.Provider>
  );
}
