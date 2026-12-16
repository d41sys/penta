import { describe, expect, it } from "vitest";
import registryJson from "../../../registry/registry.json";
import {
  executeCustomTool,
  invokeNative,
  isTauriRuntime,
  listenNative,
  listTraffic,
  STARTER_PLUGINS,
} from "./lib/ipc";
import type {
  BenchmarkReportView,
  CbomReportView,
  CustomToolExecutionRequest,
  CustomToolExecutionResult,
  FindingItem,
  HoneytokenRecord,
  LivingRemediation,
  PluginRegistryView,
  SecretScanHit,
  WorkflowSpecView,
} from "./lib/types";

describe("Desktop IPC runtime & plugin registry parity", () => {
  it("reports non-Tauri preview runtime safely and fails gracefully without crashing", async () => {
    expect(isTauriRuntime()).toBe(false);
    expect(await invokeNative<string>("list_domain_suites_cmd")).toBeNull();
    const unlisten = await listenNative("penta://event", () => {});
    expect(typeof unlisten).toBe("function");
    unlisten();
  });

  it("syncs STARTER_PLUGINS with all 16 plugins in registry/registry.json", () => {
    const registry = registryJson as PluginRegistryView;
    expect(registry.suites).toHaveLength(6);
    expect(registry.plugins).toHaveLength(16);
    expect(STARTER_PLUGINS).toHaveLength(16);

    const byId = new Map(STARTER_PLUGINS.map((p) => [p.id, p]));
    expect(byId.size).toBe(16);

    for (const regEntry of registry.plugins) {
      const starter = byId.get(regEntry.id);
      expect(starter, `STARTER_PLUGINS missing '${regEntry.id}'`).toBeDefined();
      if (!starter) {
        continue;
      }
      expect(starter.name).toBe(regEntry.name);
      expect(starter.version).toBe(regEntry.version);
      expect(starter.tier).toBe(regEntry.tier);
      expect(starter.risk).toBe(regEntry.risk);
      expect(starter.capabilities).toEqual(regEntry.capabilities);
      expect(starter.ephemeralSupported).toBe(regEntry.ephemeral_supported);
      expect(starter.installed).toBe(false);
      expect(starter.guideMarkdown.trim().length).toBeGreaterThan(20);
    }
  });

  it("supports consolidated IPC contract types including fixed findings and honeytoken timestamps", () => {
    const fixedFinding: FindingItem = {
      id: "F-FIXED-1",
      title: "IDOR remediated",
      severity: "high",
      vulnClass: "CWE-639",
      status: "fixed",
      assetId: "endpoint:/api/invoices/102",
      summary: "Ownership check verified on retest.",
      pocCurl: "curl -s http://127.0.0.1:3000/api/invoices/102",
    };
    const token: HoneytokenRecord = {
      id: "ht-abcdef1234",
      label: "staging-canary",
      kind: "oast_callback_url",
      decoy_value: "http://127.0.0.1:49999/cb/canary-1234",
      placement: "staging/.env",
      created_at_ms: 1733456789000,
      trigger_count: 0,
    };
    const hit: SecretScanHit = {
      detector_id: "aws-access-key",
      title: "AWS Access Key ID",
      category: "cloud",
      severity: "critical",
      confidence: "high",
      location: "response.txt",
      line: 3,
      masked_preview: "AKIA****WXYZ",
      fingerprint_blake3: "0123456789abcdef0123456789abcdef",
      remediation: "Revoke key immediately.",
    };
    const rem: LivingRemediation = {
      vuln_class: "CWE-798",
      standard_refs: ["OWASP ASVS V2.10.4"],
      remediation: "Use managed secret leases.",
      verification_step: "Run secret scan on exported artifacts.",
    };
    const wf: WorkflowSpecView = {
      id: "web-full-audit",
      name: "Web Full Audit",
      suite: "app-web",
      mode: "guided",
      standards: ["OWASP WSTG v4.2"],
      summary: "Full web application workflow.",
      safety: { noise_profile: "balanced", passive_only_lock: false },
      nodes: [{ id: "n1", kind: "probe", title: "Probe", risk: "passive" }],
    };
    const bench: BenchmarkReportView = {
      total_checks: 1,
      passed_checks: 1,
      failed_checks: 0,
      all_passed: true,
      total_duration_ms: 12,
      checks: [{ id: "c1", name: "zero-leak", passed: true, detail: "ok", duration_ms: 12 }],
    };
    const cbom: CbomReportView = {
      spec_format: "CycloneDX 1.6",
      total_crypto_assets: 1,
      pqc_ready_count: 1,
      quantum_vulnerable_count: 0,
      deprecated_weak_count: 0,
      assets: [
        {
          algorithm: "X25519MLKEM768",
          posture: "pqc_ready",
          fips_target: "FIPS 203",
          location: "tls-config.conf:1",
        },
      ],
    };

    expect(fixedFinding.status).toBe("fixed");
    expect(token.created_at_ms).toBeGreaterThan(0);
    expect(hit.line).toBe(3);
    expect(rem.standard_refs).toHaveLength(1);
    expect(wf.nodes).toHaveLength(1);
    expect(bench.all_passed).toBe(true);
    expect(cbom.pqc_ready_count).toBe(1);
  });

  it("supports executeCustomTool IPC contract and safe non-Tauri fallback", async () => {
    const request: CustomToolExecutionRequest = {
      tool_name: "invoice_probe",
      arguments: { id: "101" },
      workspace_path: "/tmp/demo-ws",
    };
    const result: CustomToolExecutionResult = await executeCustomTool(request);
    expect(result.tool_name).toBe("invoice_probe");
    expect(result.exit_code).toBe(0);
    expect(result.stdout).toBe("");
    expect(result.stderr).toContain("Penta.app");
    expect(result.duration_ms).toBe(0);
    expect(result.truncated).toBe(false);

    expect(await listTraffic(25)).toBeNull();
  });
});
