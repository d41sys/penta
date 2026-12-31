import { HeroDesktop } from "@/components/HeroDesktop";
import { MotionShell, ScrollReveal } from "@/components/MotionShell";
import { ScrollWalkthrough } from "@/components/ScrollWalkthrough";
import { SiteHeader } from "@/components/SiteHeader";
import { SuiteExplorer } from "@/components/SuiteExplorer";
import { ThemeCompare } from "@/components/ThemeCompare";
import { ReleaseNewsForm } from "@/components/ReleaseNewsForm";
import { RELEASE } from "@/lib/release";

const BENEFITS = [
  {
    title: "AI agents you approve first",
    body: "Run autonomous tasks or external ACP agents while every active request pauses for Allow, Always allow, or Deny.",
    value: "Human-in-the-loop",
  },
  {
    title: "Live Dual Attack Graph",
    body: "Every proxy exchange, scanner import, and hypothesis maps onto an interactive Asset and Exploration canvas.",
    value: "Asset + Exploration",
  },
  {
    title: "20 hybrid DAG workflows",
    body: "Chain scope locks, white-box route correlation, bounded AI probes, PoC verification, and redacted reports.",
    value: "W01 to W20",
  },
  {
    title: "Manual override in one click",
    body: "Jump from any agent finding into live Intercept, Repeater, Opengrep variant rules, or Secret Vault redaction.",
    value: "Zero tool sprawl",
  },
];

const COMPARISON_ROWS = [
  {
    axis: "AI agents",
    legacy: "Manual or chat add-ons",
    headless: "Unsupervised CLI loop",
    penta: "Supervised + Allow / Deny gate",
  },
  {
    axis: "Scope safety",
    legacy: "Soft UI filters",
    headless: "No hard guardrails",
    penta: "Fail-closed scope + risk caps",
  },
  {
    axis: "Attack graph",
    legacy: "Flat site tree",
    headless: "Hidden internal state",
    penta: "Live Dual Graph + DSL",
  },
  {
    axis: "Workflows",
    legacy: "Manual stitching",
    headless: "Prompt loops only",
    penta: "20 DAG + AI runs + PoC Oracle",
  },
  {
    axis: "Depth & license",
    legacy: "Proxy only, paid Pro",
    headless: "Terminal only, cloud APIs",
    penta: "Proxy, Code, Vault, RE + Ollama",
  },
];

const FAQS = [
  {
    q: "How is Penta different from Burp Suite or ARTEX?",
    a: "Legacy proxies stay manual, while headless AI runners operate without scope locks or live oversight. Penta combines supervised AI agents, a Dual Attack Graph, 20 hybrid workflows, Code Review, Secret Vault, and a full HTTP Proxy in one desktop app.",
  },
  {
    q: "Can I run the AI agent locally without cloud APIs?",
    a: "Yes. Connect local Ollama models like llama3.1 for air-gapped work, or use a cloud provider when allowed. Every active probe still stops at your approval gate.",
  },
  {
    q: "Are project saves or workflows paywalled?",
    a: "No. Local project saves, all 20 workflows, unthrottled Repeater, and five zero-Docker Practice Labs ship under Apache-2.0.",
  },
  {
    q: "Why does macOS block Penta the first time?",
    a: "Penta is not notarized by Apple. Try to open it once, then open System Settings › Privacy & Security, scroll down to Security, and choose Open Anyway.",
  },
];

export default function HomePage() {
  return (
    <MotionShell>
      <div id="top">
        <SiteHeader />

        <main>
          <HeroDesktop />

          <section
            id="why-penta"
            className="section section--specs"
            aria-labelledby="why-penta-heading"
          >
            <div className="container">
              <ScrollReveal className="head-split">
                <h2 id="why-penta-heading">Autonomous speed without blind risk</h2>
                <p className="lead head-split__lead">
                  Headless AI runners burn scope. Legacy proxies stall in manual
                  tabs. Penta puts both on one controlled canvas.
                </p>
              </ScrollReveal>

              <dl className="spec-rows">
                {BENEFITS.map((item, idx) => (
                  <ScrollReveal
                    key={item.title}
                    delay={idx * 0.06}
                    y={20}
                    className="spec-rows__item"
                  >
                    <dt>{item.title}</dt>
                    <dd className="spec-rows__body">{item.body}</dd>
                    <dd className="spec-rows__val mono">{item.value}</dd>
                  </ScrollReveal>
                ))}
              </dl>
            </div>
          </section>

          <section
            id="platform"
            className="section section--screens"
            aria-labelledby="platform-heading"
          >
            <div className="container">
              <ScrollReveal className="head-block">
                <h2 id="platform-heading">Six engines in one desktop window</h2>
                <p className="lead">
                  Scroll through the live app from supervised AI agents and
                  hybrid workflows to Attack Graph, Code Review, Vault, and
                  HTTP Proxy.
                </p>
              </ScrollReveal>

              <ScrollWalkthrough />
            </div>
          </section>

          <section
            id="compare"
            className="section section--compare"
            aria-labelledby="compare-heading"
          >
            <div className="container">
              <ScrollReveal className="head-split">
                <h2 id="compare-heading">
                  Beyond legacy proxies and headless AI
                </h2>
                <p className="lead head-split__lead">
                  Autonomous velocity with operator control, side by side.
                </p>
              </ScrollReveal>

              <ScrollReveal delay={0.08}>
                <div className="matrix-wrap">
                  <table className="matrix-table">
                    <thead>
                      <tr>
                        <th scope="col">Capability</th>
                        <th scope="col">Legacy proxies</th>
                        <th scope="col">Headless AI (ARTEX)</th>
                        <th scope="col" className="matrix-table__penta-head">
                          Penta
                        </th>
                      </tr>
                    </thead>
                    <tbody>
                      {COMPARISON_ROWS.map((row) => (
                        <tr key={row.axis}>
                          <th scope="row">{row.axis}</th>
                          <td data-label="Legacy proxies">{row.legacy}</td>
                          <td data-label="Headless AI (ARTEX)">
                            {row.headless}
                          </td>
                          <td
                            data-label="Penta"
                            className="matrix-table__penta-cell"
                          >
                            {row.penta}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </ScrollReveal>
            </div>
          </section>

          <section
            id="toolkit"
            className="section section--suites"
            aria-labelledby="toolkit-heading"
          >
            <div className="container">
              <ScrollReveal className="head-split">
                <h2 id="toolkit-heading">One workspace across every target</h2>
                <p className="lead head-split__lead">
                  Load web, mobile, cloud, forensics, AI red-teaming tools, or
                  local practice labs only when the target calls for them.
                </p>
              </ScrollReveal>

              <ScrollReveal delay={0.08}>
                <SuiteExplorer />
              </ScrollReveal>
            </div>
          </section>

          <section
            id="themes"
            className="section section--themes"
            aria-labelledby="themes-heading"
          >
            <div className="container">
              <ScrollReveal className="head-split">
                <h2 id="themes-heading">
                  Made for midnight hunts and bright desks
                </h2>
                <p className="lead head-split__lead">
                  Switch between dark and light workspaces across AI Agent and
                  HTTP History with six accent presets and density controls.
                </p>
              </ScrollReveal>

              <ScrollReveal delay={0.08}>
                <ThemeCompare />
              </ScrollReveal>
            </div>
          </section>

          <section
            id="download"
            className="section section--download"
            aria-labelledby="download-heading"
          >
            <div className="container download-split">
              <ScrollReveal className="download-left">
                <div className="head-block download-head">
                  <h2 id="download-heading">Download Penta</h2>
                  <p className="lead">
                    Penta needs macOS 13 or later on Apple silicon. macOS
                    blocks it the first time;{" "}
                    <a href={RELEASE.install} target="_blank" rel="noreferrer">
                      see how to open it
                    </a>
                    .
                  </p>
                  <div className="hero__actions">
                    <a href={RELEASE.dmg} className="btn btn--primary">
                      Download v{RELEASE.version} for macOS
                    </a>
                    <a
                      href={RELEASE.notes}
                      className="btn btn--quiet"
                      target="_blank"
                      rel="noreferrer"
                    >
                      Release notes
                    </a>
                  </div>
                </div>

                <figure
                  className="app-frame app-frame--scope"
                  data-slot="close-desktop"
                  data-kind="product"
                  data-alt="Penta Target Scope settings screen showing Passive-only lock, allowed hosts, and denied hosts"
                >
                  <img
                    src="/screens/scope-target-dark.webp"
                    width={1600}
                    height={1067}
                    alt="Penta Target Scope panel with passive-only lock, allowed hosts, and denied hosts"
                    loading="lazy"
                  />
                </figure>
                <p className="showcase-caption">
                  Scope rules lock inside the workspace before any agent,
                  workflow stage, or browser tab sends a byte.
                </p>

                <div className="faq-list">
                  {FAQS.map((item) => (
                    <details key={item.q} className="faq-item">
                      <summary>{item.q}</summary>
                      <p>{item.a}</p>
                    </details>
                  ))}
                </div>
              </ScrollReveal>

              <ScrollReveal className="download-right" delay={0.1}>
                <ReleaseNewsForm />
              </ScrollReveal>
            </div>
          </section>
        </main>

        <footer className="site-footer">
          <div className="container colophon">
            <div className="colophon__top">
              <a href="#top" className="wordmark" aria-label="Back to top">
                Penta
              </a>
              <nav className="footer-links" aria-label="Footer">
                <a href="#why-penta">Why Penta</a>
                <a href="#platform">Platform</a>
                <a href="#compare">Compare</a>
                <a href="#toolkit">Toolkit</a>
                <a href="#themes">Themes</a>
                <a href="#download">Download</a>
                <a
                  href="https://github.com/d41sys/penta"
                  target="_blank"
                  rel="noreferrer"
                >
                  GitHub
                </a>
                <a
                  href="https://oursnerver.com"
                  target="_blank"
                  rel="noreferrer"
                >
                  oursnerver.com
                </a>
              </nav>
            </div>
            <p className="colophon__text">
              Penta is open source under Apache-2.0. Intended strictly for
              authorized security testing, research, and educational use.
            </p>
          </div>
        </footer>
      </div>
    </MotionShell>
  );
}
