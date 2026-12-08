import { useEffect, useMemo, useState } from "react";
import { invokeNative } from "../lib/ipc";
import {
  buildClickjackPoc,
  buildCsrfPoc,
  type ClickjackOptions,
  type CsrfTechnique,
  defaultClickjackOptions,
  type FramingVerdict,
  framingVerdict,
  onPocSeed,
  type PocSeed,
  takePendingPocSeed,
} from "../lib/poc";
import { buildRawRequest, guessScheme, parseRawRequest, type RawRequest } from "../lib/rawHttp";
import { Check, NumField, TextField } from "./intruder/fields";
import { RuneBadge } from "./RunePrimitives";

const TECHNIQUES: Array<{ id: CsrfTechnique; label: string }> = [
  { id: "auto", label: "Auto" },
  { id: "form", label: "HTML form" },
  { id: "text_plain_form", label: "text/plain form (JSON bodies)" },
  { id: "fetch", label: "fetch with credentials" },
];

const VERDICT_VARIANT: Record<FramingVerdict["kind"], "ok" | "warn" | "danger"> = {
  blocked: "ok",
  partial: "warn",
  unprotected: "danger",
};

function rawFromRequest(request: RawRequest): string {
  const url = new URL(request.url);
  return buildRawRequest({
    method: request.method,
    path: `${url.pathname}${url.search}`,
    hostPort: url.host,
    headers: request.headers,
    body: request.body,
  });
}

/** Raw request text back to a request with an absolute URL; throws a readable message. */
function requestFromRaw(text: string): RawRequest {
  const parsed = parseRawRequest(text);
  if (parsed.url) return { ...parsed, url: parsed.url };
  const host = Object.entries(parsed.headers).find(([k]) => k.toLowerCase() === "host")?.[1];
  if (!host) throw new Error("Add a Host header or an absolute URL in the request line.");
  return { ...parsed, url: `${guessScheme(host)}://${host}${parsed.path}` };
}

function download(name: string, html: string) {
  const url = URL.createObjectURL(new Blob([html], { type: "text/html" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  URL.revokeObjectURL(url);
}

export function PocPane({ onNotify }: { onNotify: (message: string) => void }) {
  const [tab, setTab] = useState<"csrf" | "clickjack">("csrf");
  const [rawText, setRawText] = useState("");
  const [technique, setTechnique] = useState<CsrfTechnique>("auto");
  const [autoSubmit, setAutoSubmit] = useState(false);
  const [clickjack, setClickjack] = useState<ClickjackOptions>(defaultClickjackOptions());
  const [verdict, setVerdict] = useState<FramingVerdict | null>(null);
  // Hand edits of the generated page survive until the inputs change.
  const [editedHtml, setEditedHtml] = useState<string | null>(null);

  useEffect(() => {
    const apply = (seed: PocSeed) => {
      setEditedHtml(null);
      if (seed.kind === "csrf") {
        setTab("csrf");
        setRawText(rawFromRequest(seed.request));
      } else {
        setTab("clickjack");
        setClickjack((prev) => ({ ...prev, targetUrl: seed.url }));
        setVerdict(seed.responseHeaders ? framingVerdict(seed.responseHeaders) : null);
      }
    };
    const pending = takePendingPocSeed();
    if (pending) apply(pending);
    return onPocSeed(apply);
  }, []);

  const csrf = useMemo(() => {
    if (!rawText.trim()) return null;
    try {
      return buildCsrfPoc(requestFromRaw(rawText), { technique, autoSubmit });
    } catch (err) {
      return { error: err instanceof Error ? err.message : String(err) };
    }
  }, [rawText, technique, autoSubmit]);

  const generated =
    tab === "csrf"
      ? csrf && "html" in csrf
        ? csrf.html
        : ""
      : clickjack.targetUrl
        ? buildClickjackPoc(clickjack)
        : "";
  const html = editedHtml ?? generated;

  const openInBrowser = async () => {
    try {
      const url = await invokeNative<string>("open_poc_in_testing_browser", { html });
      onNotify(
        url ? `Opened ${url} in the testing browser` : "Opening PoCs runs inside Penta.app.",
      );
    } catch (err) {
      onNotify(String(err));
    }
  };

  return (
    <div className="wb-pane">
      <div className="wb-toolbar">
        <div className="wb-toolbar-group" role="tablist">
          {(
            [
              ["csrf", "CSRF"],
              ["clickjack", "Clickjacking"],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={tab === id}
              className={`wb-btn wb-btn-xs ${tab === id ? "wb-btn-primary" : "wb-btn-ghost"}`}
              onClick={() => {
                setTab(id);
                setEditedHtml(null);
              }}
            >
              {label}
            </button>
          ))}
        </div>
      </div>
      <div className="wb-split-h">
        <div className="wb-scroll wb-stack" style={{ padding: 8 }}>
          {tab === "csrf" ? (
            <>
              <label className="wb-field" style={{ flex: 1 }}>
                Request
                <textarea
                  className="wb-textarea mono"
                  rows={14}
                  value={rawText}
                  placeholder={
                    "POST /account/email HTTP/1.1\nHost: app.example.test\n\nemail=a@b.test"
                  }
                  onChange={(e) => {
                    setRawText(e.target.value);
                    setEditedHtml(null);
                  }}
                />
              </label>
              <div className="wb-row-wrap">
                <label className="wb-field">
                  Technique
                  <select
                    className="wb-input"
                    value={technique}
                    onChange={(e) => {
                      setTechnique(e.target.value as CsrfTechnique);
                      setEditedHtml(null);
                    }}
                  >
                    {TECHNIQUES.map((t) => (
                      <option key={t.id} value={t.id}>
                        {t.label}
                      </option>
                    ))}
                  </select>
                </label>
                <Check
                  label="Submit automatically on load"
                  checked={autoSubmit}
                  onChange={(on) => {
                    setAutoSubmit(on);
                    setEditedHtml(null);
                  }}
                />
              </div>
              {csrf && "error" in csrf && (
                <div role="alert">
                  <RuneBadge variant="danger">invalid request</RuneBadge> {csrf.error}
                </div>
              )}
              {csrf &&
                "notes" in csrf &&
                csrf.notes.map((note) => (
                  <div key={note} className="wb-muted">
                    {note}
                  </div>
                ))}
            </>
          ) : (
            <>
              <TextField
                label="Target URL"
                value={clickjack.targetUrl}
                placeholder="https://app.example.test/settings"
                onChange={(targetUrl) => {
                  setClickjack({ ...clickjack, targetUrl });
                  setEditedHtml(null);
                }}
              />
              {verdict && (
                <div>
                  <RuneBadge variant={VERDICT_VARIANT[verdict.kind]}>{verdict.kind}</RuneBadge>{" "}
                  {verdict.reason}. Headers only say what the browser should enforce; open the PoC
                  to prove the page can be framed.
                </div>
              )}
              <label className="wb-field">
                Overlay opacity {clickjack.opacity.toFixed(2)}
                <input
                  type="range"
                  min={0}
                  max={1}
                  step={0.05}
                  value={clickjack.opacity}
                  onChange={(e) => {
                    setClickjack({ ...clickjack, opacity: Number(e.target.value) });
                    setEditedHtml(null);
                  }}
                />
              </label>
              <div className="wb-row-wrap">
                {(
                  [
                    ["width", "Frame width"],
                    ["height", "Frame height"],
                    ["decoyX", "Decoy left"],
                    ["decoyY", "Decoy top"],
                  ] as const
                ).map(([key, label]) => (
                  <NumField
                    key={key}
                    label={label}
                    value={clickjack[key]}
                    min={0}
                    max={4000}
                    onChange={(value) => {
                      setClickjack({ ...clickjack, [key]: value });
                      setEditedHtml(null);
                    }}
                  />
                ))}
              </div>
              <TextField
                label="Decoy text"
                value={clickjack.decoyText}
                onChange={(decoyText) => {
                  setClickjack({ ...clickjack, decoyText });
                  setEditedHtml(null);
                }}
              />
            </>
          )}
        </div>
        <div className="wb-pane">
          <div className="wb-toolbar">
            <div className="wb-toolbar-group">
              <button
                type="button"
                className="wb-btn wb-btn-xs"
                disabled={!html}
                onClick={() =>
                  void navigator.clipboard.writeText(html).then(() => onNotify("PoC copied"))
                }
              >
                Copy
              </button>
              <button
                type="button"
                className="wb-btn wb-btn-xs"
                disabled={!html}
                onClick={() => download(`${tab}-poc.html`, html)}
              >
                Save HTML
              </button>
              <button
                type="button"
                className="wb-btn wb-btn-xs wb-btn-primary"
                disabled={!html}
                title="Served from a separate loopback origin, opened through the proxy"
                onClick={() => void openInBrowser()}
              >
                Test in browser
              </button>
              {editedHtml !== null && (
                <button
                  type="button"
                  className="wb-btn wb-btn-xs wb-btn-ghost"
                  onClick={() => setEditedHtml(null)}
                >
                  Regenerate
                </button>
              )}
            </div>
          </div>
          <textarea
            aria-label="Generated PoC HTML"
            className="wb-textarea mono"
            style={{ flex: 1, resize: "none" }}
            value={html}
            placeholder={
              tab === "csrf"
                ? "Paste a request or use Generate CSRF PoC from any request's menu."
                : "Enter a target URL."
            }
            onChange={(e) => setEditedHtml(e.target.value)}
          />
        </div>
      </div>
    </div>
  );
}
