import { type CSSProperties, type ReactNode, useEffect, useMemo, useRef, useState } from "react";
import {
  OPEN_SETTINGS_EVENT,
  openSettingsEntry,
  SETTINGS_SECTION_LABELS,
  SETTINGS_TABS,
  type SettingsEntry,
  type SettingsSectionId,
  type SettingsTabId,
  searchSettings,
  sectionsOf,
  settingsSectionSelector,
  tabOfSection,
  takePendingSettingsSection,
} from "../lib/settingsRegistry";
import { PANE_CATALOG } from "../lib/splitTree";
import { useFlipIndicator } from "../lib/useFlipSlide";
import {
  BotIcon,
  CodeSquareIcon,
  Folder2Icon,
  GlobalIcon,
  KeyboardIcon,
  MagnifierIcon,
  PaletteIcon,
  TargetIcon,
  Tuning2Icon,
  Widget5Icon,
} from "./PentaIcons";
import { Button, Pressable, TextInput } from "./ui";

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
  proxy: GlobalIcon,
  agent: BotIcon,
  workspace: Folder2Icon,
};

/** The sidebar's groups: runs of consecutive tabs that share a group, in tab order. */
const NAV_GROUPS = SETTINGS_TABS.reduce<
  Array<{ label: string; tabs: (typeof SETTINGS_TABS)[number][] }>
>((groups, tab) => {
  const last = groups.at(-1);
  if (last?.label === tab.group) last.tabs.push(tab);
  else groups.push({ label: tab.group, tabs: [tab] });
  return groups;
}, []);

/** -1 or 1 as `to` sits above or below `from` in the sidebar; 0 for the same page. */
function tabStep(from: SettingsTabId, to: SettingsTabId): number {
  const index = (id: SettingsTabId) => SETTINGS_TABS.findIndex((t) => t.id === id);
  return Math.sign(index(to) - index(from));
}

/** The page Settings shows next time it opens: the one the user left it on. */
let lastTab: SettingsTabId = "general";

/**
 * The Settings pane's frame, after Tern's settings window: the pages listed down the side under
 * a search field, the open page scrolling beside them (an icon rail when the pane is narrow).
 * A page shows its sections only, without a section heading that repeats the page's title;
 * typing shows matching sections from every page instead, headings included. Picking a result
 * opens its page and scrolls to its section, or opens the pane that owns it.
 */
export function SettingsShell({ children }: { children: ReactNode }) {
  const docRef = useRef<HTMLDivElement | null>(null);
  const navRef = useRef<HTMLDivElement | null>(null);
  const pillRef = useRef<HTMLSpanElement | null>(null);
  const [query, setQuery] = useState("");
  const [tab, setTabState] = useState<SettingsTabId>(lastTab);
  // Where a switched-to page's sections rise from: -1 above, 1 below, 0 in place.
  const [slide, setSlide] = useState(0);
  const results = useMemo(() => searchSettings(query), [query]);
  const filtering = query.trim() !== "";
  const page = SETTINGS_TABS.find((t) => t.id === tab) ?? SETTINGS_TABS[0];
  const visible = useMemo(
    () => (filtering ? sectionsOf(results) : new Set(page.sections)),
    [filtering, results, page],
  );

  useFlipIndicator(navRef, pillRef, {
    activeKey: filtering ? "search" : tab,
    getTarget: (nav) => nav.querySelector<HTMLElement>(".pro-settings-nav-row.active"),
  });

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
        const el = docRef.current?.querySelector<HTMLElement>(settingsSectionSelector(section));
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
      jump(item.section);
    };
    window.addEventListener(OPEN_SETTINGS_EVENT, onOpen);
    return () => window.removeEventListener(OPEN_SETTINGS_EVENT, onOpen);
  }, []);

  const hiddenRule = `[data-settings-section]${[...visible].map((id) => `:not(${settingsSectionSelector(id)})`).join("")} { display: none; }`;
  const pageIndex = SETTINGS_TABS.indexOf(page) + 1;

  return (
    <div
      className={`pro-settings${filtering ? "" : " browsing"}`}
      style={{ "--pro-tab-dir": filtering ? 0 : slide } as CSSProperties}
    >
      <style>{hiddenRule}</style>
      <nav className="pro-settings-nav" aria-label="Settings pages">
        <div className="pro-settings-find">
          <MagnifierIcon size={14} aria-hidden="true" />
          <TextInput
            bare
            type="search"
            aria-label="Search settings"
            placeholder="Search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              const first = results[0];
              if (e.key === "Enter" && first && filtering) openSettingsEntry(first);
              if (e.key === "Escape") setQuery("");
            }}
          />
        </div>
        <div className="pro-settings-groups" ref={navRef}>
          <span ref={pillRef} className="pro-settings-nav-pill" aria-hidden="true" />
          {NAV_GROUPS.map((group) => (
            <div key={group.label} className="pro-settings-group">
              <div className="pro-settings-group-head">{group.label}</div>
              {group.tabs.map(({ id, label }) => {
                const Icon = TAB_ICONS[id];
                const active = !filtering && tab === id;
                return (
                  <Pressable
                    key={id}
                    className={`pro-settings-nav-row${active ? " active" : ""}`}
                    aria-current={active ? "page" : undefined}
                    title={label}
                    onClick={() => {
                      setTab(id);
                      setQuery("");
                      // `.pro-settings-wrap`, the parent of the page, is what scrolls.
                      docRef.current?.parentElement?.scrollTo({ top: 0 });
                    }}
                  >
                    <Icon size={15} aria-hidden="true" />
                    <span className="pro-settings-nav-label">{label}</span>
                  </Pressable>
                );
              })}
            </div>
          ))}
        </div>
      </nav>
      <div className="pro-settings-wrap">
        <div className="pro-settings-inner" ref={docRef}>
          {/* Keyed so it rises again with each page, like the page's sections. */}
          <header key={filtering ? "search" : tab} className="pro-settings-head">
            <div className="pro-settings-eyebrow">
              {filtering
                ? `Search · ${results.length} ${results.length === 1 ? "setting" : "settings"}`
                : `${String(pageIndex).padStart(2, "0")} · ${page.group}`}
            </div>
            <h1 className="pro-settings-title">{filtering ? `“${query.trim()}”` : page.label}</h1>
            {filtering && (
              <ul className="pro-settings-found" aria-label="Matching settings">
                {results.length === 0 && <li className="wb-muted">No setting matches.</li>}
                {results.slice(0, 12).map((item) => (
                  <li key={item.id}>
                    <Button
                      size="sm"
                      title={`${breadcrumb(item)} › ${item.label}${item.scope === "workspace" ? " (saved in this workspace)" : ""}`}
                      onClick={() => openSettingsEntry(item)}
                    >
                      <span className="wb-muted">{breadcrumb(item)} ›</span> {item.label}
                    </Button>
                  </li>
                ))}
              </ul>
            )}
          </header>
          {children}
        </div>
      </div>
    </div>
  );
}
