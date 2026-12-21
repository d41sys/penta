"use client";

import { useRef, useState } from "react";
import {
  AnimatePresence,
  motion,
  useMotionValueEvent,
  useScroll,
  useSpring,
} from "framer-motion";

const EASE_OUT: [number, number, number, number] = [0.16, 1, 0.3, 1];

interface Chapter {
  id: string;
  pillLabel: string;
  title: string;
  summary: string;
  spec: string;
  src: string;
  width: number;
  height: number;
  alt: string;
  highlights: string[];
}

const CHAPTERS: Chapter[] = [
  {
    id: "agent",
    pillLabel: "AI Agent",
    title: "Autonomous agents that wait for your nod",
    summary:
      "Diff auth roles, search traffic, or trace IDOR bugs on local Ollama or cloud models while active probes pause behind an inline Allow or Deny gate.",
    spec: "Approval gate, ACP Bridge, OWASP Mentor Lens, local Ollama",
    src: "/screens/agent-dark.webp",
    width: 1600,
    height: 1005,
    alt: "Penta AI Agent pane inspecting captured HTTP traffic with inline Allow, Always allow, and Deny approval prompt",
    highlights: [
      "Inspect exact active HTTP probes before packets leave",
      "Route external ACP agents through the same scope gate",
      "Pair live OWASP ASVS Mentor cards and side questions",
    ],
  },
  {
    id: "workflows",
    pillLabel: "Workflows",
    title: "20 hybrid workflows from recon to verified PoC",
    summary:
      "Run deterministic DAG stages alongside bounded AI intent with token budgets, risk caps, and an independent PoC Verification Oracle.",
    spec: "W01 to W20 DAG + AI pipelines, PoC Verification Oracle",
    src: "/screens/workflows-dark.webp",
    width: 1600,
    height: 1005,
    alt: "Penta Workflows and Suites pane showing W01 Full Web Application Audit and Protection with 7 pipeline stages",
    highlights: [
      "Chain scope lock, secret scan, and white-box correlation",
      "Verify candidate findings independently before export",
      "Run regression benchmarks and Post-Quantum CBOM checks",
    ],
  },
  {
    id: "graph",
    pillLabel: "Attack Graph",
    title: "Map every host, route, and hypothesis live",
    summary:
      "Switch between Asset and Exploration Graphs on one pan-and-zoom canvas, filter with Asset DSL, and ingest OpenAPI, Nmap, Nuclei, or SARIF.",
    spec: "Dual Asset and Exploration Graph, Asset DSL, 10+ ingest formats",
    src: "/screens/graph-dark.webp",
    width: 1600,
    height: 1005,
    alt: "Penta Attack Graph showing Asset graph, Exploration graph, Hypotheses, and Ingest tabs with connected nodes",
    highlights: [
      "Track hypotheses with enforced open and close reasons",
      "Unify OpenAPI specs, scanners, and live traffic visually",
      "Pivot from any graph node to Repeater or an agent task",
    ],
  },
  {
    id: "code",
    pillLabel: "Code Review",
    title: "Turn one bug into a codebase variant sweep",
    summary:
      "Correlate dynamic routes with source files, rank risky git diffs, auto-generate Opengrep YAML rules, and build STRIDE plus MITRE ATLAS models.",
    spec: "White-box correlation, Opengrep variants, STRIDE + ATLAS",
    src: "/screens/code-review-dark.webp",
    width: 1600,
    height: 1005,
    alt: "Penta Code Review pane showing auto-generated Opengrep YAML variant rule for SQL injection across Review, Diff, Hotspots, Variants, Triage, and Threat model tabs",
    highlights: [
      "Generate local Opengrep rules from confirmed findings",
      "Rank diff hotspots beside live dynamic evidence",
      "Model web and agentic AI threats in one workspace",
    ],
  },
  {
    id: "protect",
    pillLabel: "Protect",
    title: "Catch leaked secrets and ship clean reports",
    summary:
      "Scan traffic and repos through a 3-stage secret detector, strip tokens automatically on export, mint canary honeytokens, and triage binaries offline.",
    spec: "3-stage Secret Vault, export redaction, Honeytokens, Static RE",
    src: "/screens/protect-dark.webp",
    width: 1600,
    height: 1005,
    alt: "Penta Protect and Vault pane flagging leaked PostgreSQL URI and GitHub personal access token with masked secret previews",
    highlights: [
      "Mask DB URIs, tokens, and cookies before export",
      "Deploy SQLite honeytokens and remediation playbooks",
      "Grade offline posture and generate YARA-X rules locally",
    ],
  },
  {
    id: "proxy",
    pillLabel: "HTTP Proxy",
    title: "Take the wheel manually in one click",
    summary:
      "Launch an isolated test browser with zero cert setup, inspect Raw beside Hex bytes, and iterate payloads in multi-tab Repeater at Cmd+Enter speed.",
    spec: "1-click test browser, Intercept, HTTP History, Repeater",
    src: "/screens/history-exchange-dark.webp",
    width: 1600,
    height: 1005,
    alt: "Penta HTTP History showing recorded exchanges, row highlights, raw HTTP request, and hexadecimal response inspector",
    highlights: [
      "Keep your everyday browser profile completely untouched",
      "Flip between Intercept, History, Repeater, Intruder, Authz",
      "Save projects locally and export HAR, SARIF, or Markdown",
    ],
  },
];

export function ScrollWalkthrough() {
  const trackRef = useRef<HTMLDivElement | null>(null);
  const chapterRefs = useRef<(HTMLDivElement | null)[]>([]);
  const [activeIdx, setActiveIdx] = useState(0);

  const { scrollYProgress } = useScroll({
    target: trackRef,
    offset: ["start 25%", "end 75%"],
  });

  const smoothProgress = useSpring(scrollYProgress, {
    stiffness: 160,
    damping: 28,
    restDelta: 0.001,
  });

  useMotionValueEvent(scrollYProgress, "change", (latest) => {
    const next = Math.min(
      CHAPTERS.length - 1,
      Math.max(0, Math.floor(latest * CHAPTERS.length))
    );
    setActiveIdx((prev) => (prev === next ? prev : next));
  });

  const jumpTo = (idx: number) => {
    setActiveIdx(idx);
    chapterRefs.current[idx]?.scrollIntoView({
      behavior: "smooth",
      block: "center",
    });
  };

  const activeChapter = CHAPTERS[activeIdx];

  return (
    <div ref={trackRef} className="walkthrough">
      <div className="walkthrough__chapters">
        <div className="walkthrough__spine" aria-hidden="true">
          <div className="walkthrough__spine-track" />
          <motion.div
            className="walkthrough__spine-fill"
            style={{ scaleY: smoothProgress }}
          />
        </div>

        <div className="walkthrough__list">
          {CHAPTERS.map((chapter, idx) => {
            const isActive = idx === activeIdx;
            return (
              <div
                key={chapter.id}
                ref={(el) => {
                  chapterRefs.current[idx] = el;
                }}
                className={`chapter-card ${isActive ? "is-active" : ""}`}
              >
                <button
                  type="button"
                  className="chapter-card__trigger"
                  aria-current={isActive ? "step" : undefined}
                  onClick={() => jumpTo(idx)}
                >
                  <h3 className="chapter-card__title">{chapter.title}</h3>
                  <p className="chapter-card__summary">{chapter.summary}</p>
                  <p className="chapter-card__spec mono">{chapter.spec}</p>
                  <ul className="chapter-card__points">
                    {chapter.highlights.map((point) => (
                      <li key={point}>{point}</li>
                    ))}
                  </ul>
                </button>

                {/* Mobile-only inline real capture so small screens see every screen in order */}
                <figure
                  className="app-frame chapter-card__mobile-shot"
                  data-slot={`mobile-${chapter.id}`}
                  data-kind="product"
                  data-alt={chapter.alt}
                >
                  <img
                    src={chapter.src}
                    width={chapter.width}
                    height={chapter.height}
                    alt={chapter.alt}
                    loading="lazy"
                  />
                </figure>
              </div>
            );
          })}
        </div>
      </div>

      {/* Desktop pinned GPU capture that crossfades and lifts as you scroll */}
      <div className="walkthrough__pin">
        <div
          className="walkthrough__pin-nav"
          role="tablist"
          aria-label="Platform screens"
        >
          {CHAPTERS.map((chapter, idx) => (
            <button
              key={chapter.id}
              type="button"
              role="tab"
              aria-selected={idx === activeIdx}
              className={`pin-pill ${idx === activeIdx ? "is-active" : ""}`}
              onClick={() => jumpTo(idx)}
            >
              {idx === activeIdx && (
                <motion.span
                  layoutId="walkthrough-pill"
                  className="pin-pill__bg"
                  transition={{ duration: 0.32, ease: EASE_OUT }}
                />
              )}
              <span className="pin-pill__label">{chapter.pillLabel}</span>
            </button>
          ))}
        </div>

        <div className="walkthrough__viewport">
          <AnimatePresence mode="wait">
            <motion.figure
              key={activeChapter.id}
              className="app-frame app-frame--wide"
              data-slot={`screen-${activeChapter.id}`}
              data-kind="product"
              data-alt={activeChapter.alt}
              initial={{ opacity: 0, y: 16, scale: 0.975 }}
              animate={{ opacity: 1, y: 0, scale: 1 }}
              exit={{ opacity: 0, y: -12, scale: 0.985 }}
              transition={{ duration: 0.38, ease: EASE_OUT }}
            >
              <img
                src={activeChapter.src}
                width={activeChapter.width}
                height={activeChapter.height}
                alt={activeChapter.alt}
                loading="lazy"
              />
            </motion.figure>
          </AnimatePresence>
        </div>

        <p className="showcase-caption">{activeChapter.spec}</p>
      </div>
    </div>
  );
}
