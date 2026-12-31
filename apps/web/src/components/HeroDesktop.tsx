"use client";

import { useRef, useState } from "react";
import { motion, useScroll, useTransform } from "framer-motion";
import { RELEASE } from "@/lib/release";

const EASE_OUT: [number, number, number, number] = [0.16, 1, 0.3, 1];

interface HeroView {
  id: "agent" | "workflows" | "graph" | "proxy";
  label: string;
  src: string;
  alt: string;
  caption: string;
}

const HERO_VIEWS: HeroView[] = [
  {
    id: "agent",
    label: "AI Agent",
    src: "/screens/agent-dark.webp",
    alt: "Penta desktop AI Agent analyzing captured HTTP traffic for IDOR vulnerabilities with inline Allow, Always allow, and Deny approval gate on local ollama llama3.1",
    caption:
      "Autonomous agent diffs auth roles, logs hypotheses, and pauses on active probes until you click Allow.",
  },
  {
    id: "workflows",
    label: "Workflows",
    src: "/screens/workflows-dark.webp",
    alt: "Penta Workflows and Suites pane showing 20 canonical hybrid DAG and AI workflows from W01 to W20 with a 7-stage PoC Verification Oracle pipeline",
    caption:
      "20 hybrid DAG and AI workflows chain scope lock, secret scan, agent probes, and PoC verification.",
  },
  {
    id: "graph",
    label: "Attack Graph",
    src: "/screens/graph-dark.webp",
    alt: "Penta Dual Attack Graph pane showing Asset graph, Exploration graph, Hypotheses, Ingest tabs, Asset DSL search, and linked host to endpoint nodes",
    caption:
      "Interactive Dual Attack Graph maps imported schemas, scanners, endpoints, and hypotheses visually.",
  },
  {
    id: "proxy",
    label: "HTTP Proxy",
    src: "/screens/history-exchange-dark.webp",
    alt: "Penta native HTTP History table with raw request inspector and hexadecimal response viewer",
    caption:
      "Take manual control any second with an isolated test browser, Raw and Hex views, and Repeater.",
  },
];

export function HeroDesktop() {
  const [activeId, setActiveId] = useState<HeroView["id"]>("agent");
  const heroRef = useRef<HTMLElement | null>(null);

  const { scrollYProgress } = useScroll({
    target: heroRef,
    offset: ["start start", "end start"],
  });

  // Scroll-driven depth: copy glides gently up while the GPU desktop frame settles into parallax lift
  const copyY = useTransform(scrollYProgress, [0, 1], [0, -48]);
  const copyOpacity = useTransform(scrollYProgress, [0, 0.85], [1, 0.2]);
  const stageY = useTransform(scrollYProgress, [0, 1], [0, -28]);
  const stageScale = useTransform(scrollYProgress, [0, 1], [1, 0.96]);

  const activeView =
    HERO_VIEWS.find((v) => v.id === activeId) ?? HERO_VIEWS[0];

  return (
    <section ref={heroRef} className="hero" aria-labelledby="hero-heading">
      <div className="container hero__grid">
        <motion.div
          className="hero__copy"
          style={{ y: copyY, opacity: copyOpacity }}
        >
          <motion.h1
            id="hero-heading"
            className="hero__title"
            initial={{ opacity: 0, y: 24 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.65, ease: EASE_OUT }}
          >
            AI red teaming you actually control.
          </motion.h1>

          <motion.p
            className="lead hero__lead"
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.65, delay: 0.08, ease: EASE_OUT }}
          >
            Autonomous agents with inline approval gates, live attack graphs,
            20 hybrid workflows, and a full proxy in one desktop app.
          </motion.p>

          <motion.div
            className="hero__actions"
            initial={{ opacity: 0, y: 18 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.6, delay: 0.16, ease: EASE_OUT }}
          >
            <a href={RELEASE.dmg} className="btn btn--primary">
              Download v{RELEASE.version} for macOS
            </a>
            <a href="#platform" className="btn btn--quiet">
              Tour the platform
            </a>
          </motion.div>

          <motion.dl
            className="hero-facts"
            aria-label="Core desktop capabilities"
            initial={{ opacity: 0, y: 16 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.6, delay: 0.24, ease: EASE_OUT }}
          >
            <div>
              <dt>AI Agents</dt>
              <dd>Approval gate + local LLMs</dd>
            </div>
            <div>
              <dt>Attack Graph</dt>
              <dd>Live assets + hypotheses</dd>
            </div>
            <div>
              <dt>Full Workbench</dt>
              <dd>Workflows, Code, Vault, Proxy</dd>
            </div>
          </motion.dl>
        </motion.div>

        <motion.div
          className="hero__stage"
          style={{ y: stageY, scale: stageScale }}
          initial={{ opacity: 0, y: 32, scale: 0.95, rotateX: 8 }}
          animate={{ opacity: 1, y: 0, scale: 1, rotateX: 0 }}
          transition={{ duration: 0.85, delay: 0.12, ease: EASE_OUT }}
        >
          <figure
            className="app-frame"
            data-slot="hero-desktop"
            data-kind="product"
            data-alt={activeView.alt}
          >
            {HERO_VIEWS.map((view, idx) => (
              <img
                key={view.id}
                src={view.src}
                width={1600}
                height={1005}
                alt={view.alt}
                className={`hero-img ${activeId === view.id ? "is-visible" : ""}`}
                fetchPriority={idx === 0 ? "high" : undefined}
                loading={idx === 0 ? undefined : "lazy"}
              />
            ))}
          </figure>

          <div className="hero__bar">
            <div
              className="scheme-switch hero__switcher"
              role="group"
              aria-label="Preview Penta desktop panes"
            >
              {HERO_VIEWS.map((view) => (
                <button
                  key={view.id}
                  type="button"
                  className={`scheme-switch__btn ${activeId === view.id ? "is-on" : ""}`}
                  aria-pressed={activeId === view.id}
                  onClick={() => setActiveId(view.id)}
                >
                  {view.label}
                </button>
              ))}
            </div>
            <span className="hero__caption">{activeView.caption}</span>
          </div>
        </motion.div>
      </div>
    </section>
  );
}
