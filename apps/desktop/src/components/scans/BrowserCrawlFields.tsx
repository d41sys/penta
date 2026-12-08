import type { ScanTaskSpec } from "../../lib/scanTasks";
import { Check, NumField } from "../intruder/fields";

type BrowserOptions = ScanTaskSpec["browser"];

export function BrowserCrawlFields({
  browser,
  onChange,
}: {
  browser: BrowserOptions;
  onChange: (patch: Partial<BrowserOptions>) => void;
}) {
  return (
    <>
      <p className="wb-muted">
        Runs a headless Chrome/Chromium/Edge/Brave through the Penta proxy; traffic appears in
        History as Crawler.
      </p>
      <div className="wb-row-wrap">
        <NumField
          label="Max pages"
          value={browser.maxPages}
          min={1}
          max={1000}
          onChange={(maxPages) => onChange({ maxPages })}
        />
        <NumField
          label="Max depth"
          value={browser.maxDepth}
          min={0}
          max={10}
          onChange={(maxDepth) => onChange({ maxDepth })}
        />
        <NumField
          label="Page timeout (ms)"
          value={browser.pageTimeoutMs}
          min={1000}
          max={120000}
          width={96}
          onChange={(pageTimeoutMs) => onChange({ pageTimeoutMs })}
        />
      </div>
      <div className="wb-stack" style={{ gap: 2 }}>
        <Check
          label={
            <>
              Click buttons and script links{" "}
              <span className="wb-muted">
                Skips elements labelled delete, remove, log out and similar
              </span>
            </>
          }
          checked={browser.clickElements}
          onChange={(clickElements) => onChange({ clickElements })}
        />
        <Check
          label="Report DOM sources reaching sinks (DOM XSS)"
          checked={browser.domHooks}
          onChange={(domHooks) => onChange({ domHooks })}
        />
      </div>
    </>
  );
}
