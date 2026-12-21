"use client";

import { useState, type KeyboardEvent } from "react";
import { AnimatePresence, motion } from "framer-motion";

const EASE_OUT: [number, number, number, number] = [0.16, 1, 0.3, 1];

interface SuiteData {
  id: string;
  label: string;
  count: string;
  summary: string;
  standards: string;
  mode: string;
  command: string;
  items: { name: string; detail: string }[];
}

const SUITES: SuiteData[] = [
  {
    id: "app-web",
    label: "Web and APIs",
    count: "8 integrated tools",
    summary:
      "Move from subdomain discovery and path fuzzing to GraphQL, REST, OAuth, and BOLA verification without juggling terminal windows or losing scope.",
    standards: "OWASP WSTG, ASVS, API Top 10, PTES",
    mode: "Stays inside your project scope",
    command: "penta plugin list",
    items: [
      { name: "httpx", detail: "Verify live hosts and endpoints" },
      { name: "ffuf", detail: "Discover hidden paths inside scope" },
      { name: "nuclei", detail: "Check known CVEs and misconfigs" },
      { name: "jwt-tool", detail: "Audit JWT claims and signatures" },
      { name: "sqlmap", detail: "Confirm SQL injection cleanly" },
      { name: "playwright", detail: "Drive modern SPA auth flows" },
      { name: "shannon", detail: "Spot leaked high-entropy secrets" },
      { name: "blackbird", detail: "Check target OSINT exposure" },
    ],
  },
  {
    id: "client-binary",
    label: "Mobile and Binaries",
    count: "10 integrated tools",
    summary:
      "Inspect Android apps, thick clients, firmware images, compiled binaries, and smart contracts alongside your network captures in one project.",
    standards: "OWASP MASVS, NIST FIPS 203/204, CBOM",
    mode: "Works offline on local files",
    command: "penta plugin list",
    items: [
      { name: "ghidra", detail: "Decompile binaries without switching suites" },
      { name: "frida", detail: "Hook mobile and runtime calls live" },
      { name: "jadx", detail: "Read Android APK source quickly" },
      { name: "binwalk", detail: "Unpack and inspect firmware images" },
      { name: "aflpp", detail: "Fuzz native targets for crashes" },
      { name: "qemu", detail: "Emulate foreign CPU architectures" },
      { name: "kraftwerk", detail: "Triage compiled binaries faster" },
      { name: "foundry", detail: "Reproduce smart contract exploits" },
      { name: "slither", detail: "Catch Solidity bugs statically" },
      { name: "echidna", detail: "Property-fuzz contract invariants" },
    ],
  },
  {
    id: "dfir-purple",
    label: "Defense and Forensics",
    count: "7 integrated tools",
    summary:
      "Analyze packet captures, memory images, and detection rules in a passive-locked workspace so nothing touches live production systems.",
    standards: "NIST SP 800-82, MITRE ATT&CK, D3FEND",
    mode: "Passive-locked by default",
    command: "penta init ./audit --scope 127.0.0.1 --passive-only",
    items: [
      { name: "yara-x", detail: "Hunt malware patterns at high speed" },
      { name: "sigma", detail: "Validate portable detection rules" },
      { name: "suricata", detail: "Inspect recorded PCAP traffic offline" },
      { name: "volatility", detail: "Investigate memory dumps cleanly" },
      { name: "falco", detail: "Review runtime syscall alerts" },
      { name: "capa", detail: "Identify executable behaviors fast" },
      { name: "floss", detail: "Extract hidden obfuscated strings" },
    ],
  },
  {
    id: "infra-ad-cloud",
    label: "Cloud and Internal",
    count: "5 integrated tools",
    summary:
      "Map internal hosts, audit IAM and Kubernetes RBAC policies, and catch infrastructure drift before deploying or delivering a client report.",
    standards: "MITRE ATT&CK, NIST 800-115, Zero Trust",
    mode: "Strict allowlist enforcement",
    command: "penta plugin list",
    items: [
      { name: "nmap", detail: "Map in-scope ports and services" },
      { name: "trivy", detail: "Audit containers, IaC, and SBOMs" },
      { name: "opa", detail: "Check policy rules locally" },
      { name: "kyverno", detail: "Verify Kubernetes cluster policies" },
      { name: "terraform-sec", detail: "Catch cloud misconfigs before apply" },
    ],
  },
  {
    id: "frontier",
    label: "AI Red Teaming",
    count: "4 integrated tools",
    summary:
      "Probe LLM prompts, multi-turn agent loops, and MCP tool integrations while keeping evaluation runs reproducible and documented.",
    standards: "OWASP LLM Top 10, Agentic Top 10, ATLAS",
    mode: "Opt-in when testing AI targets",
    command: "penta mcp --workspace ./audit",
    items: [
      { name: "garak", detail: "Test LLM jailbreaks and leaks" },
      { name: "pyrit", detail: "Run multi-turn AI red-team probes" },
      { name: "promptfoo", detail: "Benchmark prompt security regressions" },
      { name: "inspect-ai", detail: "Review structured model eval runs" },
    ],
  },
  {
    id: "appsec",
    label: "Code and Supply Chain",
    count: "2 integrated tools",
    summary:
      "Combine dynamic proxy findings with source-level code checks, secret scanning, and clean SARIF exports for developer handoff.",
    standards: "NIST SSDF, SLSA, CycloneDX, SARIF",
    mode: "Runs 100% locally offline",
    command: "penta plugin list",
    items: [
      { name: "opengrep", detail: "Scan source trees with custom rules" },
      { name: "security-audit", detail: "Package findings for CI and teams" },
    ],
  },
  {
    id: "labs",
    label: "Practice Labs",
    count: "5 built-in targets",
    summary:
      "Sharpen your workflow or onboard teammates on five safe local targets immediately after install, with zero Docker setup or VM downloads.",
    standards: "Safe local training targets",
    mode: "Ready out of the box",
    command: "penta lab list",
    items: [
      { name: "lab-01-idor", detail: "Practice broken object access (IDOR)" },
      { name: "lab-02-sqli", detail: "Practice search parameter SQL injection" },
      { name: "lab-03-jwt", detail: "Practice weak JWT token forgery" },
      { name: "lab-04-xss", detail: "Practice reflected XSS verification" },
      { name: "lab-05-privacy-dsar", detail: "Practice residual cache PII leaks" },
    ],
  },
];

export function SuiteExplorer() {
  const [activeId, setActiveId] = useState(SUITES[0].id);
  const [copied, setCopied] = useState(false);
  const current = SUITES.find((s) => s.id === activeId) ?? SUITES[0];

  const onTabKeyDown = (e: KeyboardEvent<HTMLButtonElement>, idx: number) => {
    if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
    e.preventDefault();
    const next =
      e.key === "ArrowRight"
        ? (idx + 1) % SUITES.length
        : (idx - 1 + SUITES.length) % SUITES.length;
    setActiveId(SUITES[next].id);
    setCopied(false);
  };

  const copyCommand = async () => {
    try {
      await navigator.clipboard.writeText(current.command);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      setCopied(false);
    }
  };

  return (
    <div className="suite-explorer">
      <div
        className="screen-tabs"
        role="tablist"
        aria-label="Penta plugin suites and starter labs"
      >
        {SUITES.map((suite, idx) => {
          const selected = suite.id === activeId;
          return (
            <button
              key={suite.id}
              type="button"
              role="tab"
              id={`suite-tab-${suite.id}`}
              aria-selected={selected}
              aria-controls={`suite-panel-${suite.id}`}
              tabIndex={selected ? 0 : -1}
              className={`pin-pill ${selected ? "is-active" : ""}`}
              onClick={() => {
                setActiveId(suite.id);
                setCopied(false);
              }}
              onKeyDown={(e) => onTabKeyDown(e, idx)}
            >
              {selected && (
                <motion.span
                  layoutId="suite-active-pill"
                  className="pin-pill__bg"
                  transition={{ duration: 0.3, ease: EASE_OUT }}
                />
              )}
              <span className="pin-pill__label">{suite.label}</span>
            </button>
          );
        })}
      </div>

      <AnimatePresence mode="wait">
        <motion.div
          key={current.id}
          id={`suite-panel-${current.id}`}
          role="tabpanel"
          aria-labelledby={`suite-tab-${current.id}`}
          className="suite-panel"
          initial={{ opacity: 0, y: 12 }}
          animate={{ opacity: 1, y: 0 }}
          exit={{ opacity: 0, y: -8 }}
          transition={{ duration: 0.28, ease: EASE_OUT }}
        >
          <div className="suite-panel__meta">
            <div className="suite-panel__intro">
              <h3 className="suite-panel__title">{current.label}</h3>
              <p className="suite-panel__count">{current.count}</p>
              <p className="suite-panel__summary">{current.summary}</p>
            </div>

            <dl className="suite-facts">
              <div>
                <dt>Aligned with</dt>
                <dd className="mono">{current.standards}</dd>
              </div>
              <div>
                <dt>Guardrail</dt>
                <dd>{current.mode}</dd>
              </div>
            </dl>

            <div className="suite-cmd">
              <code className="suite-cmd__text">$ {current.command}</code>
              <button
                type="button"
                className="btn btn--quiet btn--sm"
                onClick={copyCommand}
                aria-label={`Copy ${current.command}`}
              >
                {copied ? "Copied" : "Copy"}
              </button>
            </div>
          </div>

          <ul className="plugin-grid" aria-label={`${current.label} entries`}>
            {current.items.map((item, idx) => (
              <motion.li
                key={item.name}
                className="plugin-cell"
                initial={{ opacity: 0, y: 10 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{
                  duration: 0.3,
                  delay: idx * 0.025,
                  ease: EASE_OUT,
                }}
              >
                <span className="plugin-cell__name mono">{item.name}</span>
                <span className="plugin-cell__detail">{item.detail}</span>
              </motion.li>
            ))}
          </ul>
        </motion.div>
      </AnimatePresence>
    </div>
  );
}
