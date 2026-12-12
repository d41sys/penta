import { useCallback, useEffect, useState } from "react";
import { invokeNative } from "../../lib/ipc";
import { notify } from "../../lib/notify";
import { RefreshIcon } from "../PentaIcons";
import { RuneBadge } from "../RunePrimitives";
import { IconButton, RadioGroup, Select } from "../ui";

type ProfileMode = "isolated" | "personal";

interface BrowserPrefs {
  /** Browser id; empty picks the first one installed. */
  browser: string;
  profile_mode: ProfileMode;
  profile_directory: string;
}

interface InstalledBrowser {
  id: string;
  name: string;
  path: string;
  for_testing: boolean;
  user_data_dir: string | null;
  profiles: Array<{ directory: string; name: string }>;
  running: boolean;
}

interface TestingBrowserView {
  prefs: BrowserPrefs;
  browsers: InstalledBrowser[];
}

/** Settings › Proxy: which browser "Open browser" starts, and with which profile. */
export function TestingBrowserSettings() {
  const [view, setView] = useState<TestingBrowserView | null>(null);

  const refresh = useCallback(() => {
    void invokeNative<TestingBrowserView>("list_testing_browsers")
      .then((next) => next && setView(next))
      .catch((err: unknown) => notify(`Browsers could not be listed: ${String(err)}`, "error"));
  }, []);

  useEffect(refresh, [refresh]);

  const save = (prefs: BrowserPrefs) => {
    void invokeNative<TestingBrowserView>("save_testing_browser_prefs", { prefs })
      .then((next) => next && setView(next))
      .catch((err: unknown) => notify(String(err), "error"));
  };

  const prefs = view?.prefs ?? { browser: "", profile_mode: "isolated", profile_directory: "" };
  const browsers = view?.browsers ?? [];
  const chosen = browsers.find((b) => b.id === prefs.browser) ?? browsers[0] ?? null;
  const personal = prefs.profile_mode === "personal";

  return (
    <div className="pro-row pro-row-stack">
      <div className="pro-row-meta">
        <span className="pro-row-label">Testing browser</span>
        <span className="pro-row-hint">
          The browser Open browser starts, routed through the proxy with the Penta CA trusted.
          Chrome for Testing and Chromium do not auto-update or ask you to sign in, so runs stay
          repeatable.
        </span>
      </div>
      {browsers.length === 0 ? (
        <span className="pro-row-hint">
          {view
            ? "No Chrome, Chromium, Edge or Brave found. Install one, or point another browser at the proxy and trust the CA certificate."
            : "Installed browsers and their profiles are listed in the Penta desktop app."}
        </span>
      ) : (
        <>
          <div className="wb-toolbar-group" style={{ flexWrap: "wrap", gap: "var(--space-xs)" }}>
            <Select
              label="Testing browser"
              value={prefs.browser}
              options={[
                { value: "", label: `Automatic (${browsers[0]?.name ?? "none"})` },
                ...browsers.map((b) => ({
                  value: b.id,
                  label: b.for_testing ? `${b.name} · testing build` : b.name,
                })),
              ]}
              onChange={(browser) => {
                const next = browsers.find((b) => b.id === browser) ?? browsers[0];
                save({
                  ...prefs,
                  browser,
                  profile_mode: next?.user_data_dir ? prefs.profile_mode : "isolated",
                  profile_directory: "",
                });
              }}
            />
            {chosen && (
              <code
                className="penta-inline-code"
                title={chosen.path}
                style={{ minWidth: 0, overflow: "hidden", textOverflow: "ellipsis" }}
              >
                {chosen.path}
              </code>
            )}
            <IconButton
              icon={<RefreshIcon size={13} />}
              aria-label="Look for browsers again"
              onClick={refresh}
            />
          </div>
          <RadioGroup
            label="Browser profile"
            inline={false}
            value={prefs.profile_mode}
            options={[
              { value: "isolated", label: "Isolated testing profile (recommended)" },
              {
                value: "personal",
                label: `My ${chosen?.name ?? "browser"} profile (logins, cookies, extensions)`,
                disabled: !chosen?.user_data_dir,
              },
            ]}
            onChange={(profile_mode) => save({ ...prefs, profile_mode })}
          />
          {personal && chosen && (
            <div className="wb-toolbar-group" style={{ flexWrap: "wrap", gap: "var(--space-xs)" }}>
              {chosen.profiles.length > 1 && (
                <Select
                  label="Profile"
                  value={prefs.profile_directory || "Default"}
                  options={chosen.profiles.map((p) => ({ value: p.directory, label: p.name }))}
                  onChange={(profile_directory) => save({ ...prefs, profile_directory })}
                />
              )}
              {chosen.running ? (
                <>
                  <RuneBadge variant="warn">running</RuneBadge>
                  <span className="pro-row-hint">
                    Quit {chosen.name} completely (⌘Q) before opening the testing browser: a running{" "}
                    {chosen.name} ignores the proxy settings.
                  </span>
                </>
              ) : (
                <span className="pro-row-hint">
                  Your real profile sends its own background traffic (sync, extensions) through the
                  proxy too. Quit {chosen.name} before each launch.
                </span>
              )}
            </div>
          )}
        </>
      )}
    </div>
  );
}
