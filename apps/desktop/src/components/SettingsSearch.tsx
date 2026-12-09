import { type RefObject, useEffect, useMemo, useState } from "react";
import {
  OPEN_SETTINGS_EVENT,
  openSettingsEntry,
  SETTINGS_SECTION_LABELS,
  SETTINGS_TABS,
  type SettingsEntry,
  type SettingsScope,
  type SettingsSectionId,
  type SettingsTabId,
  searchSettings,
  sectionsOf,
  settingsSectionSelector,
  tabOfSection,
  takePendingSettingsSection,
} from "../lib/settingsRegistry";
import { PANE_CATALOG } from "../lib/splitTree";
import {
  BotIcon,
  CodeSquareIcon,
  Folder2Icon,
  KeyboardIcon,
  MagnifierIcon,
  PaletteIcon,
  TargetIcon,
  Tuning2Icon,
  Widget5Icon,
} from "./PentaIcons";
import { SlidingSeg } from "./SlidingSeg";

const SCOPES: ReadonlyArray<{ id: SettingsScope | "all"; label: string }> = [
  { id: "all", label: "All" },
  { id: "user", label: "User" },
  { id: "workspace", label: "Workspace" },
];

function breadcrumb(item: SettingsEntry): string {
  if (item.pane === "settings") return SETTINGS_SECTION_LABELS[item.section];
  return PANE_CATALOG.find((pane) => pane.kind === item.pane)?.title ?? item.pane;
}

const TAB_ICONS: Record<SettingsTabId, typeof BotIcon> = {
  general: Tuning2Icon,
  appearance: PaletteIcon,
  terminal: CodeSquareIcon,
  keyboard: KeyboardIcon,
  programs: Widget5Icon,
  target: TargetIcon,
  agent: BotIcon,
  workspace: Folder2Icon,
};

/** -1 or 1 as `to` sits left or right of `from` in the tab bar; 0 for the same tab. */
function tabStep(from: SettingsTabId, to: SettingsTabId): number {
  const index = (id: SettingsTabId) => SETTINGS_TABS.findIndex((t) => t.id === id);
  return Math.sign(index(to) - index(from));
}

/** The tab Settings shows next time it opens: the one the user left it on. */
let lastTab: SettingsTabId = "general";

/**
 * Settings navigation: category tabs over the registry's sections, and a search box. The
 * active tab shows its sections only; typing or picking a scope shows matching sections from
 * every tab instead. Picking a result switches to its tab and scrolls to its section, or opens
 * the pane that owns it.
 */
export function SettingsSearch({ containerRef }: { containerRef: RefObject<HTMLElement | null> }) {
  const [query, setQuery] = useState("");
  const [scope, setScope] = useState<SettingsScope | "all">("all");
  const [tab, setTabState] = useState<SettingsTabId>(lastTab);
  // Which side a switched-to tab's sections slide in from: -1 left, 1 right, 0 straight up.
  const [slide, setSlide] = useState(0);
  const results = useMemo(() => searchSettings(query, scope), [query, scope]);
  const filtering = query.trim() !== "" || scope !== "all";
  const visible = useMemo(
    () =>
      filtering
        ? sectionsOf(results)
        : new Set(SETTINGS_TABS.find((t) => t.id === tab)?.sections ?? []),
    [filtering, results, tab],
  );

  const setTab = (next: SettingsTabId) => {
    setSlide(tabStep(lastTab, next));
    lastTab = next;
    setTabState(next);
  };

  useEffect(() => {
    const jump = (section: SettingsSectionId | null) => {
      if (!section) return;
      const next = tabOfSection(section);
      setSlide(tabStep(lastTab, next));
      lastTab = next;
      setTabState(next);
      requestAnimationFrame(() => {
        const el = containerRef.current?.querySelector<HTMLElement>(
          settingsSectionSelector(section),
        );
        // Glides, or jumps under Reduce Motion: `.pro-settings-wrap` sets the scroll behaviour.
        el?.scrollIntoView({ block: "start" });
      });
    };
    jump(takePendingSettingsSection());
    const onOpen = (event: Event) => {
      const item = (event as CustomEvent<SettingsEntry>).detail;
      if (item.pane !== "settings") return;
      takePendingSettingsSection();
      setQuery("");
      setScope("all");
      jump(item.section);
    };
    window.addEventListener(OPEN_SETTINGS_EVENT, onOpen);
    return () => window.removeEventListener(OPEN_SETTINGS_EVENT, onOpen);
  }, [containerRef]);

  const hiddenRule = `[data-settings-section]${[...visible].map((id) => `:not(${settingsSectionSelector(id)})`).join("")} { display: none; }`;
  // Sections a search reveals rise in place; a tab switch's come from the side of the new tab.
  const slideRule = `.pro-settings-inner { --pro-tab-dir: ${filtering ? 0 : slide}; }`;

  // A fragment: the tab bar must sit directly in the settings column to stay sticky in it.
  return (
    <>
      <style>{`${hiddenRule}\n${slideRule}`}</style>
      <SlidingSeg activeKey={filtering ? "search" : tab} className="pro-settings-tabs">
        {SETTINGS_TABS.map(({ id, label }) => {
          const Icon = TAB_ICONS[id];
          return (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={!filtering && tab === id}
              className={`wb-seg-btn ${!filtering && tab === id ? "active" : ""}`}
              onClick={() => {
                setTab(id);
                setQuery("");
                setScope("all");
                // `.pro-settings-wrap`, the parent of the container, is what scrolls.
                containerRef.current?.parentElement?.scrollTo({ top: 0 });
              }}
            >
              <Icon size={14} aria-hidden="true" />
              {label}
            </button>
          );
        })}
      </SlidingSeg>
      <div className="wb-stack" style={{ gap: "var(--space-xs)" }}>
        <div className="wb-toolbar-group" style={{ width: "100%" }}>
          <MagnifierIcon size={14} aria-hidden="true" style={{ color: "var(--ink-muted)" }} />
          <input
            type="search"
            className="wb-input"
            style={{ flex: 1 }}
            aria-label="Search settings"
            placeholder="Search settings: theme, scope, proxy, API key…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              const first = results[0];
              if (e.key === "Enter" && first && query.trim()) openSettingsEntry(first);
              if (e.key === "Escape") setQuery("");
            }}
          />
          <fieldset
            aria-label="Settings scope"
            className="wb-toolbar-group"
            style={{ border: 0, margin: 0, padding: 0 }}
          >
            {SCOPES.map(({ id, label }) => (
              <button
                key={id}
                type="button"
                aria-pressed={scope === id}
                className={`wb-btn wb-btn-xs ${scope === id ? "wb-btn-primary" : "wb-btn-ghost"}`}
                onClick={() => setScope(id)}
              >
                {label}
              </button>
            ))}
          </fieldset>
        </div>
        {query.trim() !== "" && (
          <ul
            aria-label="Matching settings"
            style={{
              listStyle: "none",
              margin: 0,
              padding: 0,
              display: "flex",
              flexWrap: "wrap",
              gap: 6,
            }}
          >
            {results.length === 0 && (
              <li className="wb-muted">No setting matches “{query.trim()}”.</li>
            )}
            {results.slice(0, 12).map((item) => (
              <li key={item.id}>
                <button
                  type="button"
                  className="wb-btn wb-btn-xs"
                  title={`${breadcrumb(item)} › ${item.label} (${item.scope})`}
                  onClick={() => openSettingsEntry(item)}
                >
                  <span className="wb-muted">{breadcrumb(item)} ›</span> {item.label}
                </button>
              </li>
            ))}
          </ul>
        )}
      </div>
    </>
  );
}
