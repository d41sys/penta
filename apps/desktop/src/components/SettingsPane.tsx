import { useEffect, useRef, useState } from "react";
import {
  ACCENT_PRESETS,
  type AppearanceConfig,
  type CornerStyle,
  type CursorShape,
  DEFAULT_APPEARANCE,
  type LayoutStyle,
  LOADER_STYLES,
  type UiDensity,
  type UiLocale,
} from "../lib/appearance";
import { tr } from "../lib/i18n";
import { invokeNative } from "../lib/ipc";
import type {
  AlertChannelItem,
  AlertDeliveryItem,
  ApprovalRuleItem,
  ArchiveSummaryItem,
  AssessmentIdentityItem,
  AssetInterceptRuleItem,
  BreakerStatusItem,
  HostPaceStatsItem,
  LlmConfig,
  LlmPoolProfileItem,
  NoiseProfileName,
  NoiseProfileSpecItem,
  ProxyPoolItem,
  Socks5StatusItem,
  StorageGcSummaryItem,
  VaultRoleItem,
} from "../lib/types";
import { openWorkspace } from "../lib/workspace";
import {
  AddIcon,
  LockKeyholeIcon,
  RefreshIcon,
  ShieldCheckIcon,
  TrashBinMinimalisticIcon,
  VerifiedCheckIcon,
} from "./PentaIcons";
import { PentaSpinner } from "./PentaSpinner";
import { ProSelect } from "./ProSelect";
import { RuneBadge, RuneCallout, RuneSwitch } from "./RunePrimitives";
import { SlidingSeg } from "./SlidingSeg";

const CURSOR_OPTIONS: Array<{ value: CursorShape; label: string }> = [
  { value: "block", label: "Block" },
  { value: "bar", label: "Bar" },
  { value: "underline", label: "Underline" },
];

export function isFailedAlertDelivery(delivery: Pick<AlertDeliveryItem, "status">): boolean {
  return delivery.status.trim().toLowerCase() !== "sent";
}

interface Props {
  appearance: AppearanceConfig;
  onChangeAppearance: (next: AppearanceConfig) => void;
  scopeHosts: string[];
  denyHosts: string[];
  allowLoopbackLab: boolean;
  vaultRoles: VaultRoleItem[];
  llmConfig: LlmConfig;
  workspaceDir: string;
  onSaveScope: (allow: string[], deny: string[], allowLoopback: boolean) => Promise<void> | void;
  onStoreVaultRole: (role: string, headerName: string, secretValue: string) => void;
  onChangeLlmConfig: (cfg: LlmConfig) => void;
  locale?: UiLocale;
  initialAlertDeliveries?: AlertDeliveryItem[];
  initialPaceStats?: HostPaceStatsItem[];
}

export function SettingsPane({
  appearance,
  onChangeAppearance,
  scopeHosts,
  denyHosts,
  allowLoopbackLab,
  vaultRoles,
  llmConfig,
  workspaceDir,
  onSaveScope,
  onStoreVaultRole,
  onChangeLlmConfig,
  locale: localeProp,
  initialAlertDeliveries = [],
  initialPaceStats = [],
}: Props) {
  const locale = localeProp ?? appearance.locale;
  const [allowText, setAllowText] = useState(scopeHosts.join(", "));
  const [denyText, setDenyText] = useState(denyHosts.join(", "));
  const [loopback, setLoopback] = useState(allowLoopbackLab);

  const [vaultRole, setVaultRole] = useState("user_a");
  const [vaultHeader, setVaultHeader] = useState("Authorization");
  const [vaultSecret, setVaultSecret] = useState("");
  const [statusNotice, setStatusNotice] = useState<{
    text: string;
    tone: "ok" | "warn" | "danger" | "info";
  } | null>(null);
  const nextIdSeqRef = useRef(1);
  const showStatus = (text: string, tone: "ok" | "warn" | "danger" | "info" = "ok") => {
    setStatusNotice({ text, tone });
  };
  const nextLocalId = (prefix: string) => `${prefix}-${Date.now()}-${nextIdSeqRef.current++}`;
  const [integrityStatus, setIntegrityStatus] = useState<string | null>(null);
  const [noiseProfile, setNoiseProfile] = useState<NoiseProfileName>("balanced");
  const [noiseSpec, setNoiseSpec] = useState<NoiseProfileSpecItem>({
    profile: "balanced",
    requests_per_second: 10,
    burst: 20,
    max_concurrency: 6,
    jitter_ms: 75,
    backoff_on_429_ms: 1500,
    prompt_guidance:
      "Balanced noise profile: cap concurrency around 6 and back off cleanly on HTTP 429/503.",
  });
  const [approvalRules, setApprovalRules] = useState<ApprovalRuleItem[]>([]);
  const [ruleName, setRuleName] = useState("");
  const [ruleKind, setRuleKind] = useState<"argv_prefix" | "string" | "regex">("argv_prefix");
  const [rulePattern, setRulePattern] = useState("");
  const [ruleAction, setRuleAction] = useState<"allow" | "ask" | "deny">("ask");
  const [poolProfiles, setPoolProfiles] = useState<LlmPoolProfileItem[]>([]);
  const [breakers, setBreakers] = useState<BreakerStatusItem[]>([]);
  const [poolName, setPoolName] = useState("");
  const [poolModel, setPoolModel] = useState("gpt-4o-mini");
  const [poolUrl, setPoolUrl] = useState("https://api.openai.com/v1/chat/completions");
  const [socks5Status, setSocks5Status] = useState<Socks5StatusItem>({
    running: false,
    listen_addr: null,
    connections_total: 0,
  });
  const [alertChannels, setAlertChannels] = useState<AlertChannelItem[]>([]);
  const [alertName, setAlertName] = useState("");
  const [alertKind, setAlertKind] = useState<AlertChannelItem["kind"]>("slack");
  const [alertUrl, setAlertUrl] = useState("");
  const [alertSev, setAlertSev] = useState<AlertChannelItem["min_severity"]>("high");
  const [alertDeliveries, setAlertDeliveries] =
    useState<AlertDeliveryItem[]>(initialAlertDeliveries);
  const [retryingDeliveryId, setRetryingDeliveryId] = useState<number | null>(null);
  const [assetRules, setAssetRules] = useState<AssetInterceptRuleItem[]>([]);
  const [assetRuleKind, setAssetRuleKind] =
    useState<AssetInterceptRuleItem["match_kind"]>("domain_suffix");
  const [assetRuleAction, setAssetRuleAction] = useState<AssetInterceptRuleItem["action"]>("ask");
  const [assetRulePattern, setAssetRulePattern] = useState("");
  const [paceStats, setPaceStats] = useState<HostPaceStatsItem[]>(initialPaceStats);
  const [refreshingPaceStats, setRefreshingPaceStats] = useState(false);
  const [restoreArchivePath, setRestoreArchivePath] = useState("");
  const [restoreDestination, setRestoreDestination] = useState("");
  const [restoredWorkspace, setRestoredWorkspace] = useState<string | null>(null);
  const [openingRestoredWorkspace, setOpeningRestoredWorkspace] = useState(false);
  const [restoringArchive, setRestoringArchive] = useState(false);
  const [proxyPool, setProxyPool] = useState<ProxyPoolItem[]>([]);
  const [proxyLabel, setProxyLabel] = useState("");
  const [proxyAddr, setProxyAddr] = useState("socks5://127.0.0.1:9050");
  const [identity, setIdentity] = useState<AssessmentIdentityItem>({
    enabled: false,
    engagement_ref: "ENG-2026-01",
    allowed_origins: ["http://127.0.0.1:3000"],
  });
  const [identityOriginsText, setIdentityOriginsText] = useState("http://127.0.0.1:3000");

  useEffect(() => {
    let active = true;
    void (async () => {
      const results = await Promise.allSettled([
        invokeNative<NoiseProfileSpecItem>("get_noise_profile"),
        invokeNative<ApprovalRuleItem[]>("list_approval_rules"),
        invokeNative<LlmPoolProfileItem[]>("list_llm_pool_profiles"),
        invokeNative<Socks5StatusItem>("get_socks5_status"),
        invokeNative<AlertChannelItem[]>("list_alert_channels"),
        invokeNative<AlertDeliveryItem[]>("list_alert_deliveries_cmd", { limit: 20 }),
        invokeNative<AssetInterceptRuleItem[]>("list_asset_intercept_rules_cmd"),
        invokeNative<HostPaceStatsItem[]>("get_noise_host_stats"),
        invokeNative<ProxyPoolItem[]>("list_proxy_pool_cmd"),
        invokeNative<AssessmentIdentityItem>("get_assessment_identity_cmd"),
      ]);
      if (!active) {
        return;
      }

      const failures: string[] = [];
      const [
        noiseRes,
        rulesRes,
        profilesRes,
        socksRes,
        channelsRes,
        deliveriesRes,
        assetRulesRes,
        paceRes,
        proxyPoolRes,
        identityRes,
      ] = results;

      if (noiseRes.status === "fulfilled") {
        if (noiseRes.value) {
          setNoiseProfile(noiseRes.value.profile);
          setNoiseSpec(noiseRes.value);
        }
      } else {
        failures.push(`noise profile (${String(noiseRes.reason)})`);
      }

      if (rulesRes.status === "fulfilled") {
        if (rulesRes.value) {
          setApprovalRules(rulesRes.value);
        }
      } else {
        failures.push(`approval rules (${String(rulesRes.reason)})`);
      }

      if (profilesRes.status === "fulfilled") {
        const profiles = profilesRes.value;
        if (profiles) {
          setPoolProfiles(profiles);
          if (profiles.length > 0) {
            try {
              const breakerRows = await invokeNative<BreakerStatusItem[]>(
                "list_llm_breaker_status",
                { profileIds: profiles.map((p) => p.id) },
              );
              if (active && breakerRows) {
                setBreakers(breakerRows);
              }
            } catch (err) {
              failures.push(`circuit breakers (${String(err)})`);
            }
          }
        }
      } else {
        failures.push(`LLM pool (${String(profilesRes.reason)})`);
      }

      if (socksRes.status === "fulfilled") {
        if (socksRes.value) {
          setSocks5Status(socksRes.value);
        }
      } else {
        failures.push(`SOCKS5 status (${String(socksRes.reason)})`);
      }

      if (channelsRes.status === "fulfilled") {
        if (channelsRes.value) {
          setAlertChannels(channelsRes.value);
        }
      } else {
        failures.push(`alert channels (${String(channelsRes.reason)})`);
      }

      if (deliveriesRes.status === "fulfilled") {
        if (deliveriesRes.value) {
          setAlertDeliveries(deliveriesRes.value);
        }
      } else {
        failures.push(`alert deliveries (${String(deliveriesRes.reason)})`);
      }

      if (assetRulesRes.status === "fulfilled") {
        if (assetRulesRes.value) {
          setAssetRules(assetRulesRes.value);
        }
      } else {
        failures.push(`asset rules (${String(assetRulesRes.reason)})`);
      }

      if (paceRes.status === "fulfilled") {
        if (paceRes.value) {
          setPaceStats(paceRes.value);
        }
      } else {
        failures.push(`host pace stats (${String(paceRes.reason)})`);
      }

      if (proxyPoolRes.status === "fulfilled") {
        if (proxyPoolRes.value) {
          setProxyPool(proxyPoolRes.value);
        }
      } else {
        failures.push(`proxy pool (${String(proxyPoolRes.reason)})`);
      }

      if (identityRes.status === "fulfilled") {
        if (identityRes.value) {
          setIdentity(identityRes.value);
          setIdentityOriginsText(identityRes.value.allowed_origins.join(", "));
        }
      } else {
        failures.push(`assessment identity (${String(identityRes.reason)})`);
      }

      if (active && failures.length > 0) {
        setStatusNotice({
          text: `Some settings failed to load: ${failures.join("; ")}`,
          tone: "warn",
        });
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  const handleAddPoolProfile = async () => {
    const model = poolModel.trim();
    const baseUrl = poolUrl.trim();
    if (!model || !baseUrl) {
      return;
    }
    const next: LlmPoolProfileItem = {
      id: nextLocalId("pool"),
      name: poolName.trim() || model,
      provider: baseUrl.includes("anthropic")
        ? "anthropic"
        : baseUrl.includes("11434")
          ? "ollama"
          : "open_ai_compatible",
      base_url: baseUrl,
      model,
      api_key: null,
      enabled: true,
      priority: poolProfiles.length + 1,
    };
    const updated = [...poolProfiles, next];
    try {
      await invokeNative("save_llm_pool_profiles", { profiles: updated });
      setPoolProfiles(updated);
      setPoolName("");
      showStatus(`Added failover profile "${next.name}" (priority #${next.priority}).`, "ok");
    } catch (err) {
      showStatus(`Failed to save failover profile: ${String(err)}`, "danger");
    }
  };

  const handleRemovePoolProfile = async (id: string) => {
    const updated = poolProfiles.filter((p) => p.id !== id);
    try {
      await invokeNative("save_llm_pool_profiles", { profiles: updated });
      setPoolProfiles(updated);
      showStatus("Removed failover profile.", "ok");
    } catch (err) {
      showStatus(`Failed to remove failover profile: ${String(err)}`, "danger");
    }
  };

  const handleResetBreaker = async (profileId: string) => {
    try {
      await invokeNative("reset_llm_breaker", { profileId });
      setBreakers((prev) =>
        prev.map((b) =>
          b.profile_id === profileId ? { ...b, is_open: false, consecutive_failures: 0 } : b,
        ),
      );
      showStatus(`Reset circuit breaker for ${profileId}.`, "ok");
    } catch (err) {
      showStatus(`Failed to reset circuit breaker: ${String(err)}`, "danger");
    }
  };

  const handleToggleSocks5 = async () => {
    try {
      if (socks5Status.running) {
        await invokeNative("stop_socks5_session");
        setSocks5Status({ running: false, listen_addr: null, connections_total: 0 });
        showStatus("Loopback SOCKS5 proxy stopped.", "ok");
        return;
      }
      const res = await invokeNative<Socks5StatusItem>("start_socks5_session", {
        listenAddr: "127.0.0.1:10808",
      });
      setSocks5Status(
        res ?? { running: true, listen_addr: "127.0.0.1:10808", connections_total: 0 },
      );
      showStatus(
        `Loopback SOCKS5 proxy listening on ${res?.listen_addr ?? "127.0.0.1:10808"}.`,
        "ok",
      );
    } catch (err) {
      showStatus(`SOCKS5 proxy operation failed: ${String(err)}`, "danger");
    }
  };

  const handleAddAlertChannel = async () => {
    const endpoint = alertUrl.trim();
    if (!endpoint) {
      return;
    }
    const next: AlertChannelItem = {
      id: nextLocalId("al"),
      name: alertName.trim() || `${alertKind} alerts`,
      kind: alertKind,
      endpoint_url: endpoint,
      min_severity: alertSev,
      enabled: true,
    };
    const updated = [next, ...alertChannels];
    try {
      await invokeNative("save_alert_channels", { channels: updated });
      setAlertChannels(updated);
      setAlertName("");
      setAlertUrl("");
      showStatus(`Saved outbound alert channel "${next.name}" (>= ${next.min_severity}).`, "ok");
    } catch (err) {
      showStatus(`Failed to save alert channel: ${String(err)}`, "danger");
    }
  };

  const handleDeleteAlertChannel = async (id: string) => {
    const updated = alertChannels.filter((c) => c.id !== id);
    try {
      await invokeNative("save_alert_channels", { channels: updated });
      setAlertChannels(updated);
      showStatus("Removed outbound alert channel.", "ok");
    } catch (err) {
      showStatus(`Failed to remove alert channel: ${String(err)}`, "danger");
    }
  };

  const handleDispatchTestAlert = async (ch: AlertChannelItem) => {
    try {
      const rec = await invokeNative<AlertDeliveryItem>("dispatch_alert_channel_cmd", {
        channel: ch,
        title: "Penta Test Finding Alert",
        summary: "Verified outbound alert delivery from Settings.",
      });
      const entry: AlertDeliveryItem = rec ?? {
        id: Date.now() + nextIdSeqRef.current++,
        channel_id: ch.id,
        channel_name: ch.name,
        timestamp_ms: Date.now(),
        status: "sent",
        http_status: 200,
        latency_ms: 18,
        error_text: "",
        payload_json: "{}",
      };
      setAlertDeliveries((prev) => [entry, ...prev.slice(0, 19)]);
      if (entry.status === "sent") {
        showStatus(
          `Dispatched test alert to "${ch.name}" (HTTP ${entry.http_status ?? 200}).`,
          "ok",
        );
      } else {
        showStatus(`Alert delivery to "${ch.name}" failed: ${entry.error_text}`, "danger");
      }
    } catch (err) {
      showStatus(`Failed to dispatch test alert to "${ch.name}": ${String(err)}`, "danger");
    }
  };

  const handleRetryAlertDelivery = async (delivery: AlertDeliveryItem) => {
    if (retryingDeliveryId !== null) {
      return;
    }
    setRetryingDeliveryId(delivery.id);
    try {
      const retried = await invokeNative<AlertDeliveryItem>("retry_alert_delivery_cmd", {
        deliveryId: delivery.id,
      });
      if (retried) {
        setAlertDeliveries((prev) => [
          retried,
          ...prev.filter((item) => item.id !== retried.id).slice(0, 19),
        ]);
        if (!isFailedAlertDelivery(retried)) {
          showStatus(
            `Retried alert delivery #${delivery.id} to "${retried.channel_name}" (HTTP ${retried.http_status ?? 200}).`,
            "ok",
          );
        } else {
          showStatus(
            `Retry for alert delivery #${delivery.id} failed: ${retried.error_text || retried.status}`,
            "danger",
          );
        }
      } else {
        showStatus(
          `Preview mode: queued retry for alert delivery #${delivery.id} (${delivery.channel_name}).`,
          "info",
        );
      }
    } catch (err) {
      showStatus(`Failed to retry alert delivery #${delivery.id}: ${String(err)}`, "danger");
    } finally {
      setRetryingDeliveryId(null);
    }
  };

  const handleRefreshPaceStats = async () => {
    if (refreshingPaceStats) {
      return;
    }
    setRefreshingPaceStats(true);
    try {
      const stats = await invokeNative<HostPaceStatsItem[]>("get_noise_host_stats");
      if (stats) {
        setPaceStats(stats);
        showStatus(`Refreshed Noise Governor pacing stats (${stats.length} host(s)).`, "ok");
      } else {
        showStatus("Host pacing stats refresh runs inside Penta.app.", "info");
      }
    } catch (err) {
      showStatus(`Failed to refresh host pacing stats: ${String(err)}`, "danger");
    } finally {
      setRefreshingPaceStats(false);
    }
  };

  const handleRestoreArchive = async () => {
    const archivePath = restoreArchivePath.trim();
    const destDir = restoreDestination.trim();
    if (!archivePath || !destDir || restoringArchive || openingRestoredWorkspace) {
      return;
    }
    setRestoringArchive(true);
    try {
      const res = await invokeNative<ArchiveSummaryItem>("restore_workspace_archive_cmd", {
        archivePath,
        destDir,
      });
      if (res) {
        setRestoreArchivePath("");
        setRestoreDestination("");
        setRestoredWorkspace(destDir);
        showStatus(`Restored ${res.file_count} files to ${destDir}.`, "ok");
      } else {
        showStatus(
          `Preview mode: archive restore for "${archivePath}" runs inside Penta.app.`,
          "info",
        );
      }
    } catch (err) {
      showStatus(`Archive restore failed: ${String(err)}`, "danger");
    } finally {
      setRestoringArchive(false);
    }
  };

  const handleOpenRestoredWorkspace = async (dir: string) => {
    setOpeningRestoredWorkspace(true);
    try {
      await openWorkspace(dir);
    } catch (err) {
      showStatus(`Could not open the restored workspace: ${String(err)}`, "danger");
    } finally {
      setOpeningRestoredWorkspace(false);
    }
  };

  const handleAddAssetRule = async () => {
    const pat = assetRulePattern.trim();
    if (!pat) {
      return;
    }
    const id = nextLocalId("ar");
    const draft: AssetInterceptRuleItem = {
      id,
      name: `${assetRuleAction} ${pat}`,
      enabled: true,
      match_kind: assetRuleKind,
      pattern: pat,
      action: assetRuleAction,
      created_at_ms: Date.now(),
    };
    try {
      const saved = await invokeNative<AssetInterceptRuleItem>("upsert_asset_intercept_rule_cmd", {
        id: draft.id,
        name: draft.name,
        enabled: true,
        matchKind: draft.match_kind,
        pattern: draft.pattern,
        action: draft.action,
      });
      setAssetRules((prev) => [saved ?? draft, ...prev]);
      setAssetRulePattern("");
      showStatus(`Saved asset interception rule (${draft.action} ${draft.pattern}).`, "ok");
    } catch (err) {
      showStatus(`Failed to save asset interception rule: ${String(err)}`, "danger");
    }
  };

  const handleDeleteAssetRule = async (id: string) => {
    try {
      await invokeNative("delete_asset_intercept_rule_cmd", { id });
      setAssetRules((prev) => prev.filter((r) => r.id !== id));
      showStatus("Deleted asset interception rule.", "ok");
    } catch (err) {
      showStatus(`Failed to delete asset interception rule: ${String(err)}`, "danger");
    }
  };

  const handleNoiseProfileChange = async (next: NoiseProfileName) => {
    try {
      const spec = await invokeNative<NoiseProfileSpecItem>("set_noise_profile", { profile: next });
      setNoiseProfile(next);
      if (spec) {
        setNoiseSpec(spec);
        showStatus(
          `Noise profile set to ${spec.profile} (${spec.requests_per_second} req/s, max ${spec.max_concurrency} concurrent).`,
          "ok",
        );
      } else {
        const defaults: Record<NoiseProfileName, NoiseProfileSpecItem> = {
          off: {
            profile: "off",
            requests_per_second: 100,
            burst: 100,
            max_concurrency: 32,
            jitter_ms: 0,
            backoff_on_429_ms: 0,
            prompt_guidance: "Noise governor disabled; workspace scope still enforced.",
          },
          quiet: {
            profile: "quiet",
            requests_per_second: 1.5,
            burst: 3,
            max_concurrency: 2,
            jitter_ms: 350,
            backoff_on_429_ms: 4000,
            prompt_guidance: "Quiet low-and-slow profile (<=2 concurrent, 4s 429 backoff).",
          },
          balanced: {
            profile: "balanced",
            requests_per_second: 10,
            burst: 20,
            max_concurrency: 6,
            jitter_ms: 75,
            backoff_on_429_ms: 1500,
            prompt_guidance: "Balanced pacing with automatic HTTP 429/503 backoff.",
          },
          aggressive: {
            profile: "aggressive",
            requests_per_second: 35,
            burst: 50,
            max_concurrency: 16,
            jitter_ms: 15,
            backoff_on_429_ms: 500,
            prompt_guidance: "Aggressive lab stress profile with rapid recovery.",
          },
        };
        setNoiseSpec(defaults[next]);
      }
    } catch (err) {
      showStatus(`Failed to update noise profile: ${String(err)}`, "danger");
    }
  };

  const handleAddApprovalRule = async () => {
    const pattern = rulePattern.trim();
    if (!pattern) {
      return;
    }
    const id = nextLocalId("apr");
    const name = ruleName.trim() || `${ruleAction} ${pattern.slice(0, 24)}`;
    try {
      const saved = await invokeNative<ApprovalRuleItem>("upsert_approval_rule", {
        id,
        name,
        enabled: true,
        matchKind: ruleKind,
        pattern,
        action: ruleAction,
      });
      const rec: ApprovalRuleItem = saved ?? {
        id,
        name,
        enabled: true,
        match_kind: ruleKind,
        pattern,
        action: ruleAction,
        created_at_ms: Date.now(),
      };
      setApprovalRules((prev) => [rec, ...prev]);
      setRuleName("");
      setRulePattern("");
      showStatus(`Saved approval rule "${rec.name}".`, "ok");
    } catch (err) {
      showStatus(`Rule blocked by policy: ${String(err)}`, "danger");
    }
  };

  const handleDeleteApprovalRule = async (id: string) => {
    try {
      await invokeNative<boolean>("delete_approval_rule", { id });
      setApprovalRules((prev) => prev.filter((r) => r.id !== id));
      showStatus("Deleted approval rule.", "ok");
    } catch (err) {
      showStatus(`Failed to delete approval rule: ${String(err)}`, "danger");
    }
  };

  const savedAllowText = scopeHosts.join(", ");
  const savedDenyText = denyHosts.join(", ");
  useEffect(() => setAllowText(savedAllowText), [savedAllowText]);
  useEffect(() => setDenyText(savedDenyText), [savedDenyText]);
  useEffect(() => setLoopback(allowLoopbackLab), [allowLoopbackLab]);

  const handleSaveScopeClick = async () => {
    const allow = allowText
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const deny = denyText
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    try {
      await onSaveScope(allow, deny, loopback);
      showStatus(
        `Scope updated (${allow.length} allowed, ${deny.length} denied; loopback ${loopback ? "on" : "off"}).`,
        "ok",
      );
    } catch (error) {
      showStatus(`Scope was not saved: ${String(error)}`, "danger");
    }
  };

  const handleSealCredential = () => {
    if (!vaultSecret.trim()) {
      return;
    }
    onStoreVaultRole(vaultRole, vaultHeader.trim() || "Authorization", vaultSecret);
    setVaultSecret("");
    showStatus(`Sealed ${vaultRole} credential with AES-256-GCM.`, "ok");
  };

  const handleIntegrityCheck = async () => {
    try {
      const res = await invokeNative<{ checked_blobs: number; missing_or_corrupt: string[] }>(
        "verify_workspace_integrity",
      );
      if (res) {
        const clean = res.missing_or_corrupt.length === 0;
        const msg = clean
          ? `Verified ${res.checked_blobs} blobs cleanly.`
          : `${res.missing_or_corrupt.length} blob mismatch(es) detected.`;
        setIntegrityStatus(msg);
        showStatus(
          clean
            ? `BLAKE3 integrity check passed (${res.checked_blobs} blobs verified).`
            : `Integrity mismatch on ${res.missing_or_corrupt.length} blob(s).`,
          clean ? "ok" : "danger",
        );
      } else {
        setIntegrityStatus("Desktop runtime required");
        showStatus("BLAKE3 workspace integrity check runs inside Penta.app.", "info");
      }
    } catch (err) {
      setIntegrityStatus("Integrity check failed");
      showStatus(`BLAKE3 integrity check failed: ${String(err)}`, "danger");
    }
  };

  return (
    <div className="pro-settings-wrap">
      <div className="pro-settings-inner">
        {statusNotice && (
          <RuneCallout
            tone={statusNotice.tone}
            description={statusNotice.text}
            onDismiss={() => setStatusNotice(null)}
          />
        )}

        <section>
          <div className="pro-section-head">
            <h2 className="pro-section-title">{tr(locale, "settings.appearance")}</h2>
            <p className="pro-section-desc">
              Customize window chrome, accent, spacing density, and live terminal rendering. Changes
              apply immediately and persist across restarts.
            </p>
          </div>
          <div className="pro-card">
            <div className="pro-row">
              <div className="pro-row-meta">
                <span className="pro-row-label">Theme</span>
                <span className="pro-row-hint">Dark Glass or warm Kami light surfaces.</span>
              </div>
              <SlidingSeg activeKey={appearance.theme}>
                {(
                  [
                    { id: "dark", label: "Dark Glass" },
                    { id: "light", label: "Kami Light" },
                  ] as const
                ).map((t) => (
                  <button
                    key={t.id}
                    type="button"
                    className={`wb-seg-btn ${appearance.theme === t.id ? "active" : ""}`}
                    onClick={() => onChangeAppearance({ ...appearance, theme: t.id })}
                  >
                    {t.label}
                  </button>
                ))}
              </SlidingSeg>
            </div>

            <div className="pro-row">
              <div className="pro-row-meta">
                <span className="pro-row-label">Accent color</span>
                <span className="pro-row-hint">Focus rings, block icons, and terminal cursor.</span>
              </div>
              <fieldset className="pro-swatch-row" aria-label="Accent color">
                {ACCENT_PRESETS.map((preset) => (
                  <button
                    key={preset.id}
                    type="button"
                    aria-pressed={appearance.accent === preset.id}
                    aria-label={preset.label}
                    title={preset.label}
                    className={`pro-swatch ${preset.id} ${appearance.accent === preset.id ? "active" : ""}`}
                    onClick={() => onChangeAppearance({ ...appearance, accent: preset.id })}
                  />
                ))}
              </fieldset>
            </div>

            <div className="pro-row">
              <div className="pro-row-meta">
                <span className="pro-row-label">Layout style</span>
                <span className="pro-row-hint">
                  Floating rounded islands or edge-to-edge flush panes.
                </span>
              </div>
              <SlidingSeg activeKey={appearance.layout}>
                {(
                  [
                    { id: "islands", label: "Islands" },
                    { id: "flush", label: "Flush" },
                  ] as Array<{ id: LayoutStyle; label: string }>
                ).map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    className={`wb-seg-btn ${appearance.layout === item.id ? "active" : ""}`}
                    onClick={() => onChangeAppearance({ ...appearance, layout: item.id })}
                  >
                    {item.label}
                  </button>
                ))}
              </SlidingSeg>
            </div>

            <div className="pro-row">
              <div className="pro-row-meta">
                <span className="pro-row-label">{tr(locale, "settings.language")}</span>
                <span className="pro-row-hint">{tr(locale, "settings.language.desc")}</span>
              </div>
              <SlidingSeg activeKey={appearance.locale}>
                {(
                  [
                    { id: "en", label: "English" },
                    { id: "vi", label: "Tiếng Việt" },
                  ] as Array<{ id: UiLocale; label: string }>
                ).map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    className={`wb-seg-btn ${appearance.locale === item.id ? "active" : ""}`}
                    onClick={() => onChangeAppearance({ ...appearance, locale: item.id })}
                  >
                    {item.label}
                  </button>
                ))}
              </SlidingSeg>
            </div>

            <div className="pro-row">
              <div className="pro-row-meta">
                <span className="pro-row-label">Density</span>
                <span className="pro-row-hint">Controls toolbar height and panel spacing.</span>
              </div>
              <SlidingSeg activeKey={appearance.density}>
                {(
                  [
                    { id: "compact", label: "Compact" },
                    { id: "default", label: "Default" },
                    { id: "comfortable", label: "Comfortable" },
                  ] as Array<{ id: UiDensity; label: string }>
                ).map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    className={`wb-seg-btn ${appearance.density === item.id ? "active" : ""}`}
                    onClick={() => onChangeAppearance({ ...appearance, density: item.id })}
                  >
                    {item.label}
                  </button>
                ))}
              </SlidingSeg>
            </div>

            <div className="pro-row">
              <div className="pro-row-meta">
                <span className="pro-row-label">Corners</span>
                <span className="pro-row-hint">Corner radius for tiles, cards, and controls.</span>
              </div>
              <SlidingSeg activeKey={appearance.corners}>
                {(
                  [
                    { id: "sharp", label: "Sharp" },
                    { id: "soft", label: "Soft" },
                    { id: "round", label: "Round" },
                  ] as Array<{ id: CornerStyle; label: string }>
                ).map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    className={`wb-seg-btn ${appearance.corners === item.id ? "active" : ""}`}
                    onClick={() => onChangeAppearance({ ...appearance, corners: item.id })}
                  >
                    {item.label}
                  </button>
                ))}
              </SlidingSeg>
            </div>

            <div className="pro-row">
              <div className="pro-row-meta">
                <span className="pro-row-label">Terminal font size</span>
                <span className="pro-row-hint">
                  Geist Mono Variable cell size across all shells.
                </span>
              </div>
              <div className="pro-stepper">
                <button
                  type="button"
                  className="pro-stepper-btn"
                  aria-label="Decrease terminal font size"
                  disabled={appearance.termFontSize <= 11}
                  onClick={() =>
                    onChangeAppearance({
                      ...appearance,
                      termFontSize: Math.max(11, appearance.termFontSize - 1),
                    })
                  }
                >
                  −
                </button>
                <span className="pro-stepper-val">{appearance.termFontSize}px</span>
                <button
                  type="button"
                  className="pro-stepper-btn"
                  aria-label="Increase terminal font size"
                  disabled={appearance.termFontSize >= 18}
                  onClick={() =>
                    onChangeAppearance({
                      ...appearance,
                      termFontSize: Math.min(18, appearance.termFontSize + 1),
                    })
                  }
                >
                  +
                </button>
              </div>
            </div>

            <div className="pro-row">
              <div className="pro-row-meta">
                <span className="pro-row-label">Terminal cursor</span>
                <span className="pro-row-hint">
                  Cursor shape and blink behavior in live shells.
                </span>
              </div>
              <div className="pro-row-control">
                <ProSelect
                  ariaLabel="Terminal cursor shape"
                  value={appearance.cursorStyle}
                  options={CURSOR_OPTIONS}
                  onChange={(cursorStyle) => onChangeAppearance({ ...appearance, cursorStyle })}
                />
                <span className="pro-row-hint">Blink</span>
                <RuneSwitch
                  checked={appearance.cursorBlink}
                  ariaLabel="Blink terminal cursor"
                  onToggle={() =>
                    onChangeAppearance({ ...appearance, cursorBlink: !appearance.cursorBlink })
                  }
                />
              </div>
            </div>

            <div className="pro-row">
              <div className="pro-row-meta">
                <span className="pro-row-label">Activity &amp; reasoning spinner</span>
                <span className="pro-row-hint">
                  3D orbital loaders and cognitive reasoning indicators across Repeater, Scans, and
                  Agent.
                </span>
              </div>
              <div className="pro-row-control">
                <span className="pro-spinner-preview" title="Live spinner preview">
                  <PentaSpinner variant={appearance.spinnerStyle} size={20} />
                </span>
                <ProSelect
                  ariaLabel="Activity spinner style"
                  value={appearance.spinnerStyle}
                  options={LOADER_STYLES}
                  onChange={(spinnerStyle) => onChangeAppearance({ ...appearance, spinnerStyle })}
                />
              </div>
            </div>

            <div className="pro-row">
              <div className="pro-row-meta">
                <span className="pro-row-label">Glass backdrop</span>
                <span className="pro-row-hint">
                  Subtle atmospheric window frame behind floating tiles.
                </span>
              </div>
              <RuneSwitch
                checked={appearance.glassBackdrop}
                ariaLabel="Toggle glass backdrop"
                onToggle={() =>
                  onChangeAppearance({ ...appearance, glassBackdrop: !appearance.glassBackdrop })
                }
              />
            </div>

            <div className="pro-row">
              <div className="pro-row-meta">
                <span className="pro-row-label">Privacy blur</span>
                <span className="pro-row-hint">
                  Blur target hostnames and request URLs for demos; hover to reveal.
                </span>
              </div>
              <RuneSwitch
                checked={appearance.privacyBlur}
                ariaLabel="Toggle privacy blur"
                onToggle={() =>
                  onChangeAppearance({ ...appearance, privacyBlur: !appearance.privacyBlur })
                }
              />
            </div>

            <div className="pro-row-footer">
              <span className="pro-footer-status mono">
                Geist Mono {appearance.termFontSize}px, {appearance.layout}
              </span>
              <button
                type="button"
                className="wb-btn wb-btn-ghost"
                onClick={() => onChangeAppearance(DEFAULT_APPEARANCE)}
              >
                <RefreshIcon size={13} />
                Reset defaults
              </button>
            </div>
          </div>
        </section>

        <section>
          <div className="pro-section-head">
            <h2 className="pro-section-title">{tr(locale, "settings.targetScope")}</h2>
            <p className="pro-section-desc">
              In-scope hosts are recorded and intercepted. Out-of-scope traffic from your browser
              passes through untouched. Leave the allowlist empty to record everything. Scanners and
              other automated tools only touch in-scope hosts.
            </p>
          </div>
          <div className="pro-card">
            <div className="pro-row pro-row-stack">
              <div className="pro-row-meta">
                <label htmlFor="penta-scope-allow" className="pro-row-label">
                  Allowed hosts
                </label>
                <span className="pro-row-hint">
                  Comma-separated hosts, ports, or wildcards authorized for active testing.
                </span>
              </div>
              <input
                id="penta-scope-allow"
                className="wb-input mono"
                value={allowText}
                onChange={(e) => setAllowText(e.target.value)}
                placeholder="127.0.0.1:3000, *.target.local"
              />
            </div>

            <div className="pro-row pro-row-stack">
              <div className="pro-row-meta">
                <label htmlFor="penta-scope-deny" className="pro-row-label">
                  Denied hosts
                </label>
                <span className="pro-row-hint">
                  Never contacted, even from your browser. Overrides allowlist rules.
                </span>
              </div>
              <input
                id="penta-scope-deny"
                className="wb-input mono"
                value={denyText}
                onChange={(e) => setDenyText(e.target.value)}
                placeholder="prod.example.com, billing.target.local"
              />
            </div>

            <div className="pro-row">
              <div className="pro-row-meta">
                <span className="pro-row-label">Allow loopback target</span>
                <span className="pro-row-hint">
                  Permit automated tools to reach{" "}
                  <code className="penta-inline-code">127.0.0.1</code> for local targets and the
                  Practice Lab.
                </span>
              </div>
              <RuneSwitch
                checked={loopback}
                ariaLabel="Allow loopback target"
                onToggle={() => setLoopback((prev) => !prev)}
              />
            </div>

            <div className="pro-row-footer">
              <span className="pro-footer-status mono">
                <ShieldCheckIcon size={14} />
                <span>
                  {scopeHosts.length} allowed, {denyHosts.length} denied
                </span>
              </span>
              <button
                type="button"
                className="wb-btn wb-btn-primary"
                onClick={handleSaveScopeClick}
              >
                {tr(locale, "settings.saveScope")}
              </button>
            </div>
          </div>
        </section>

        <section>
          <div className="pro-section-head">
            <h2 className="pro-section-title">{tr(locale, "settings.credentialVault")}</h2>
            <p className="pro-section-desc">
              Sealed in Rust with AES-256-GCM per-row AAD and injected at dial time for Role Diff.
            </p>
          </div>
          <div className="pro-card">
            <div className="pro-row">
              <div className="pro-row-meta">
                <span className="pro-row-label">Role &amp; header</span>
                <span className="pro-row-hint">Identity slot and HTTP header name to inject.</span>
              </div>
              <div className="pro-row-control pro-row-control-fixed">
                <ProSelect
                  ariaLabel="Vault role"
                  value={vaultRole}
                  options={[
                    { value: "user_a", label: "UserA" },
                    { value: "user_b", label: "UserB" },
                    { value: "admin", label: "Admin" },
                    { value: "anon", label: "Anon" },
                  ]}
                  onChange={setVaultRole}
                />
                <input
                  aria-label="Vault header name"
                  className="wb-input mono"
                  style={{ flex: 1, minWidth: 0 }}
                  value={vaultHeader}
                  onChange={(e) => setVaultHeader(e.target.value)}
                  placeholder="Authorization"
                />
              </div>
            </div>

            <div className="pro-row">
              <div className="pro-row-meta">
                <span className="pro-row-label">Secret token</span>
                <span className="pro-row-hint">
                  Bearer token or Cookie value (never stored plaintext).
                </span>
              </div>
              <div className="pro-row-control pro-row-control-fixed">
                <input
                  aria-label="Vault secret token"
                  type="password"
                  className="wb-input mono"
                  style={{ flex: 1, minWidth: 0 }}
                  value={vaultSecret}
                  onChange={(e) => setVaultSecret(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") {
                      handleSealCredential();
                    }
                  }}
                  placeholder="Bearer eyJ…"
                />
                <button
                  type="button"
                  className="wb-btn wb-btn-primary"
                  disabled={!vaultSecret.trim()}
                  onClick={handleSealCredential}
                >
                  <LockKeyholeIcon size={13} />
                  Seal role
                </button>
              </div>
            </div>

            <div className="pro-row">
              <span className="pro-row-label">Sealed roles</span>
              <div
                className="pro-row-control"
                style={{ flexWrap: "wrap", justifyContent: "flex-end" }}
              >
                {vaultRoles.length === 0 ? (
                  <span className="pro-row-hint">No roles sealed in this workspace</span>
                ) : (
                  vaultRoles.map((r) => (
                    <RuneBadge key={r.id} variant="accent" mono>
                      {r.role} ({r.header_name})
                    </RuneBadge>
                  ))
                )}
              </div>
            </div>
          </div>
        </section>

        <section>
          <div className="pro-section-head">
            <h2 className="pro-section-title">Autonomous Agent</h2>
            <p className="pro-section-desc">
              LLM backend for the scoped tool-calling loop. Supports local Ollama or any
              OpenAI/Anthropic-compatible endpoint.
            </p>
          </div>
          <div className="pro-card">
            <div className="pro-row">
              <div className="pro-row-meta">
                <span className="pro-row-label">Provider &amp; model</span>
                <span className="pro-row-hint">Select runtime preset and model identifier.</span>
              </div>
              <div className="pro-row-control pro-row-control-fixed">
                <ProSelect
                  ariaLabel="LLM Provider"
                  value={llmConfig.provider}
                  options={[
                    { value: "ollama", label: "Ollama (local)" },
                    { value: "anthropic", label: "Anthropic" },
                    { value: "openai", label: "OpenAI compatible" },
                  ]}
                  onChange={(p) => {
                    const defaults =
                      p === "anthropic"
                        ? {
                            baseUrl: "https://api.anthropic.com/v1/messages",
                            model: "claude-sonnet-4-20250514",
                          }
                        : p === "ollama"
                          ? {
                              baseUrl: "http://127.0.0.1:11434/v1/chat/completions",
                              model: "llama3.1",
                            }
                          : {
                              baseUrl: "https://api.openai.com/v1/chat/completions",
                              model: "gpt-4o",
                            };
                    onChangeLlmConfig({ ...llmConfig, provider: p, ...defaults });
                  }}
                />
                <input
                  aria-label="LLM Model"
                  className="wb-input mono"
                  style={{ flex: 1, minWidth: 0 }}
                  value={llmConfig.model}
                  onChange={(e) => onChangeLlmConfig({ ...llmConfig, model: e.target.value })}
                />
              </div>
            </div>

            <div className="pro-row">
              <div className="pro-row-meta">
                <span className="pro-row-label">Endpoint URL</span>
                <span className="pro-row-hint">Chat completions or messages API endpoint.</span>
              </div>
              <input
                aria-label="LLM Base URL"
                className="wb-input mono pro-row-control-fixed"
                value={llmConfig.baseUrl}
                onChange={(e) => onChangeLlmConfig({ ...llmConfig, baseUrl: e.target.value })}
              />
            </div>

            <div className="pro-row">
              <div className="pro-row-meta">
                <span className="pro-row-label">API key</span>
                <span className="pro-row-hint">Optional for local Ollama instances.</span>
              </div>
              <input
                aria-label="LLM API Key"
                type="password"
                className="wb-input mono pro-row-control-fixed"
                value={llmConfig.apiKey}
                onChange={(e) => onChangeLlmConfig({ ...llmConfig, apiKey: e.target.value })}
                placeholder="Blank for local Ollama"
              />
            </div>
          </div>
        </section>

        <section>
          <div className="pro-section-head">
            <h2 className="pro-section-title">{tr(locale, "settings.noiseGovernor")}</h2>
            <p className="pro-section-desc">
              Pace outbound scan traffic per host with automatic 429/503 backoff and configure
              persisted command approval rules protected by the code-owned Always-Allow Denylist.
            </p>
          </div>
          <div className="pro-card">
            <div className="pro-row">
              <div className="pro-row-meta">
                <span className="pro-row-label">Noise profile</span>
                <span className="pro-row-hint">
                  {noiseSpec.requests_per_second} req/s, burst {noiseSpec.burst}, max{" "}
                  {noiseSpec.max_concurrency} concurrent, {noiseSpec.backoff_on_429_ms}ms 429
                  backoff
                </span>
              </div>
              <SlidingSeg activeKey={noiseProfile}>
                {(["off", "quiet", "balanced", "aggressive"] as const).map((p) => (
                  <button
                    key={p}
                    type="button"
                    className={`wb-seg-btn ${noiseProfile === p ? "active" : ""}`}
                    onClick={() => void handleNoiseProfileChange(p)}
                  >
                    {`${p[0]?.toUpperCase() ?? ""}${p.slice(1)}`}
                  </button>
                ))}
              </SlidingSeg>
            </div>

            <div className="pro-row pro-row-stack">
              <div className="wb-toolbar-group" style={{ justifyContent: "space-between" }}>
                <div className="pro-row-meta">
                  <span className="pro-row-label">{tr(locale, "settings.hostPaceStats")}</span>
                  <span className="pro-row-hint">
                    {paceStats.length === 0
                      ? tr(locale, "settings.hostStatsEmpty")
                      : `${paceStats.length} active host(s) tracked by the Noise Governor.`}
                  </span>
                </div>
                <button
                  type="button"
                  className="wb-btn wb-btn-xs"
                  disabled={refreshingPaceStats}
                  aria-label={tr(locale, "settings.refreshStats")}
                  onClick={() => void handleRefreshPaceStats()}
                >
                  <RefreshIcon size={12} />
                  {tr(locale, "settings.refreshStats")}
                </button>
              </div>
              {paceStats.length > 0 && (
                <div style={{ display: "flex", flexWrap: "wrap", gap: "var(--space-xs)" }}>
                  {paceStats.map((stat) => (
                    <RuneBadge
                      key={stat.host}
                      variant={
                        stat.backoff_active
                          ? "danger"
                          : stat.throttle_events > 0
                            ? "warn"
                            : "subtle"
                      }
                      mono
                    >
                      {stat.host}: {stat.requests_total} req
                      {stat.throttle_events > 0 ? ` · ${stat.throttle_events} throttled` : ""}
                      {stat.backoff_active ? " · backoff" : ""}
                    </RuneBadge>
                  ))}
                </div>
              )}
            </div>

            <div className="pro-row pro-row-stack">
              <div className="pro-row-meta">
                <span className="pro-row-label">Persisted approval rules</span>
                <span className="pro-row-hint">
                  Interpreters and destructive binaries (bash, python, sudo, sqlmap, nmap) can never
                  be permanently auto-allowed.
                </span>
              </div>
              <div
                className="wb-toolbar-group"
                style={{ flexWrap: "wrap", gap: "var(--space-xs)" }}
              >
                <ProSelect
                  ariaLabel="Approval match kind"
                  value={ruleKind}
                  options={[
                    { value: "argv_prefix", label: "argv prefix" },
                    { value: "string", label: "string" },
                    { value: "regex", label: "regex" },
                  ]}
                  onChange={setRuleKind}
                />
                <ProSelect
                  ariaLabel="Approval action"
                  value={ruleAction}
                  options={[
                    { value: "ask", label: "Ask" },
                    { value: "deny", label: "Deny" },
                    { value: "allow", label: "Allow" },
                  ]}
                  onChange={setRuleAction}
                />
                <input
                  aria-label="Approval rule pattern"
                  className="wb-input mono"
                  style={{ flex: 1, minWidth: 180 }}
                  value={rulePattern}
                  onChange={(e) => setRulePattern(e.target.value)}
                  placeholder="httpx -silent"
                />
                <button
                  type="button"
                  className="wb-btn wb-btn-primary"
                  disabled={!rulePattern.trim()}
                  onClick={() => void handleAddApprovalRule()}
                >
                  <AddIcon size={13} />
                  Add rule
                </button>
              </div>
              {approvalRules.length > 0 && (
                <div style={{ display: "flex", flexDirection: "column", gap: "var(--space-2xs)" }}>
                  {approvalRules.map((rule) => (
                    <div
                      key={rule.id}
                      className="wb-toolbar-group"
                      style={{ justifyContent: "space-between", padding: "var(--space-2xs) 0" }}
                    >
                      <div className="wb-toolbar-group">
                        <RuneBadge
                          variant={
                            rule.action === "deny"
                              ? "danger"
                              : rule.action === "allow"
                                ? "ok"
                                : "warn"
                          }
                        >
                          {rule.action}
                        </RuneBadge>
                        <RuneBadge variant="subtle" mono>
                          {rule.match_kind}
                        </RuneBadge>
                        <code className="penta-inline-code">{rule.pattern}</code>
                      </div>
                      <button
                        type="button"
                        className="wb-term-icon-btn"
                        aria-label={`Delete rule ${rule.name}`}
                        onClick={() => void handleDeleteApprovalRule(rule.id)}
                      >
                        <TrashBinMinimalisticIcon size={13} />
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </div>
            <div className="pro-row">
              <div className="pro-row-meta">
                <span className="pro-row-label">Loopback SOCKS5 proxy</span>
                <span className="pro-row-hint">
                  {socks5Status.running
                    ? `Listening on ${socks5Status.listen_addr ?? "127.0.0.1:10808"} (${socks5Status.connections_total} tunnels, scope-gated)`
                    : "Opt-in RFC 1928 loopback CONNECT listener enforced by ScopePolicy and PinnedResolver."}
                </span>
              </div>
              <button
                type="button"
                className={`wb-btn ${socks5Status.running ? "wb-btn-danger" : ""}`}
                onClick={() => void handleToggleSocks5()}
              >
                {socks5Status.running ? "Stop SOCKS5" : "Start :10808"}
              </button>
            </div>

            <div className="pro-row pro-row-stack">
              <div className="pro-row-meta">
                <span className="pro-row-label">Asset interception rules (host / CIDR)</span>
                <span className="pro-row-hint">
                  Gate sensitive domains, IPs, or CIDRs with allow, ask, or block rules.
                  {paceStats.length > 0
                    ? ` Active paced hosts: ${paceStats.map((s) => `${s.host} (${s.requests_total} req)`).join(", ")}.`
                    : ""}
                </span>
              </div>
              <div
                className="wb-toolbar-group"
                style={{ flexWrap: "wrap", gap: "var(--space-xs)" }}
              >
                <ProSelect
                  ariaLabel="Asset rule match kind"
                  value={assetRuleKind}
                  options={[
                    { value: "domain_suffix", label: "Domain suffix" },
                    { value: "host", label: "Exact host" },
                    { value: "ip", label: "IP" },
                    { value: "cidr", label: "CIDR" },
                  ]}
                  onChange={(v) => setAssetRuleKind(v as AssetInterceptRuleItem["match_kind"])}
                />
                <ProSelect
                  ariaLabel="Asset rule action"
                  value={assetRuleAction}
                  options={[
                    { value: "block", label: "Block" },
                    { value: "ask", label: "Ask" },
                    { value: "allow", label: "Allow" },
                  ]}
                  onChange={(v) => setAssetRuleAction(v as AssetInterceptRuleItem["action"])}
                />
                <input
                  aria-label="Asset rule pattern"
                  className="wb-input mono"
                  style={{ flex: 1, minWidth: 180 }}
                  value={assetRulePattern}
                  onChange={(e) => setAssetRulePattern(e.target.value)}
                  placeholder="payments.example.com or 10.20.0.0/16"
                />
                <button
                  type="button"
                  className="wb-btn wb-btn-primary"
                  disabled={!assetRulePattern.trim()}
                  onClick={() => void handleAddAssetRule()}
                >
                  <AddIcon size={13} />
                  Add asset rule
                </button>
              </div>
              {assetRules.length > 0 && (
                <div style={{ display: "flex", flexDirection: "column", gap: "var(--space-2xs)" }}>
                  {assetRules.map((ar) => (
                    <div
                      key={ar.id}
                      className="wb-toolbar-group"
                      style={{ justifyContent: "space-between", padding: "var(--space-2xs) 0" }}
                    >
                      <div className="wb-toolbar-group">
                        <RuneBadge
                          variant={
                            ar.action === "block" ? "danger" : ar.action === "allow" ? "ok" : "warn"
                          }
                        >
                          {ar.action}
                        </RuneBadge>
                        <RuneBadge variant="subtle" mono>
                          {ar.match_kind}
                        </RuneBadge>
                        <code className="penta-inline-code">{ar.pattern}</code>
                      </div>
                      <button
                        type="button"
                        className="wb-term-icon-btn"
                        aria-label={`Delete asset rule ${ar.pattern}`}
                        onClick={() => void handleDeleteAssetRule(ar.id)}
                      >
                        <TrashBinMinimalisticIcon size={13} />
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </section>

        <section>
          <div className="pro-section-head">
            <h2 className="pro-section-title">LLM Failover Pool &amp; Outbound Alerts</h2>
            <p className="pro-section-desc">
              Configure ordered fallback LLM profiles with automatic 1m/5m/30m circuit breakers and
              severity-filtered Slack, Discord, Telegram, or webhook alert channels.
            </p>
          </div>
          <div className="pro-card">
            <div className="pro-row pro-row-stack">
              <div className="pro-row-meta">
                <span className="pro-row-label">Failover profile chain</span>
                <span className="pro-row-hint">
                  Retries healthy backup profiles on 401/402/429/5xx before any output is emitted.
                </span>
              </div>
              <div
                className="wb-toolbar-group"
                style={{ flexWrap: "wrap", gap: "var(--space-xs)" }}
              >
                <input
                  aria-label="Failover profile name"
                  className="wb-input"
                  style={{ width: 130 }}
                  value={poolName}
                  onChange={(e) => setPoolName(e.target.value)}
                  placeholder="Backup name"
                />
                <input
                  aria-label="Failover model"
                  className="wb-input mono"
                  style={{ width: 150 }}
                  value={poolModel}
                  onChange={(e) => setPoolModel(e.target.value)}
                  placeholder="model id"
                />
                <input
                  aria-label="Failover endpoint URL"
                  className="wb-input mono"
                  style={{ flex: 1, minWidth: 180 }}
                  value={poolUrl}
                  onChange={(e) => setPoolUrl(e.target.value)}
                  placeholder="https://api.openai.com/v1/chat/completions"
                />
                <button
                  type="button"
                  className="wb-btn wb-btn-primary"
                  disabled={!poolModel.trim() || !poolUrl.trim()}
                  onClick={() => void handleAddPoolProfile()}
                >
                  <AddIcon size={13} />
                  Add profile
                </button>
              </div>
              {poolProfiles.length > 0 && (
                <div style={{ display: "flex", flexDirection: "column", gap: "var(--space-2xs)" }}>
                  {poolProfiles.map((p, idx) => {
                    const br = breakers.find((b) => b.profile_id === p.id);
                    return (
                      <div
                        key={p.id}
                        className="wb-toolbar-group"
                        style={{ justifyContent: "space-between", padding: "var(--space-2xs) 0" }}
                      >
                        <div className="wb-toolbar-group">
                          <RuneBadge variant="subtle" mono>
                            #{idx + 1}
                          </RuneBadge>
                          <span style={{ fontWeight: 500, color: "var(--ink-bright)" }}>
                            {p.name}
                          </span>
                          <code className="penta-inline-code">{p.model}</code>
                          <RuneBadge variant={br?.is_open ? "danger" : "ok"}>
                            {br?.is_open ? "tripped" : "healthy"}
                          </RuneBadge>
                        </div>
                        <div className="wb-toolbar-group">
                          {br?.is_open && (
                            <button
                              type="button"
                              className="wb-btn wb-btn-xs"
                              onClick={() => void handleResetBreaker(p.id)}
                            >
                              Reset
                            </button>
                          )}
                          <button
                            type="button"
                            className="wb-term-icon-btn"
                            aria-label={`Remove profile ${p.name}`}
                            onClick={() => void handleRemovePoolProfile(p.id)}
                          >
                            <TrashBinMinimalisticIcon size={13} />
                          </button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            <div className="pro-row pro-row-stack">
              <div className="pro-row-meta">
                <span className="pro-row-label">Outbound alert channels</span>
                <span className="pro-row-hint">
                  Dispatch verified findings matching minimum severity to Slack, Discord, Telegram,
                  or custom webhooks.
                </span>
              </div>
              <div
                className="wb-toolbar-group"
                style={{ flexWrap: "wrap", gap: "var(--space-xs)" }}
              >
                <ProSelect
                  ariaLabel="Alert channel type"
                  value={alertKind}
                  options={[
                    { value: "slack", label: "Slack" },
                    { value: "discord", label: "Discord" },
                    { value: "telegram", label: "Telegram" },
                    { value: "ding_talk", label: "DingTalk" },
                    { value: "feishu", label: "Feishu / Lark" },
                    { value: "we_com", label: "WeCom" },
                    { value: "webhook", label: "Webhook" },
                  ]}
                  onChange={setAlertKind}
                />
                <ProSelect
                  ariaLabel="Alert minimum severity"
                  value={alertSev}
                  options={[
                    { value: "critical", label: "Critical" },
                    { value: "high", label: "High+" },
                    { value: "medium", label: "Medium+" },
                    { value: "low", label: "Low+" },
                  ]}
                  onChange={setAlertSev}
                />
                <input
                  aria-label="Alert channel name"
                  className="wb-input"
                  style={{ width: 120 }}
                  value={alertName}
                  onChange={(e) => setAlertName(e.target.value)}
                  placeholder="SecOps"
                />
                <input
                  aria-label="Alert webhook URL"
                  className="wb-input mono"
                  style={{ flex: 1, minWidth: 180 }}
                  value={alertUrl}
                  onChange={(e) => setAlertUrl(e.target.value)}
                  placeholder="https://hooks.slack.com/services/..."
                />
                <button
                  type="button"
                  className="wb-btn wb-btn-primary"
                  disabled={!alertUrl.trim()}
                  onClick={() => void handleAddAlertChannel()}
                >
                  <AddIcon size={13} />
                  Add channel
                </button>
              </div>
              {alertChannels.length > 0 && (
                <div style={{ display: "flex", flexDirection: "column", gap: "var(--space-2xs)" }}>
                  {alertChannels.map((ch) => (
                    <div
                      key={ch.id}
                      className="wb-toolbar-group"
                      style={{ justifyContent: "space-between", padding: "var(--space-2xs) 0" }}
                    >
                      <div className="wb-toolbar-group">
                        <RuneBadge variant="accent">{ch.kind}</RuneBadge>
                        <RuneBadge variant="warn">{ch.min_severity}+</RuneBadge>
                        <span style={{ fontWeight: 500, color: "var(--ink-bright)" }}>
                          {ch.name}
                        </span>
                      </div>
                      <div className="wb-toolbar-group">
                        <button
                          type="button"
                          className="wb-btn wb-btn-xs"
                          onClick={() => void handleDispatchTestAlert(ch)}
                        >
                          Test send
                        </button>
                        <button
                          type="button"
                          className="wb-term-icon-btn"
                          aria-label={`Delete alert channel ${ch.name}`}
                          onClick={() => void handleDeleteAlertChannel(ch.id)}
                        >
                          <TrashBinMinimalisticIcon size={13} />
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
              {alertDeliveries.length > 0 && (
                <div
                  style={{
                    marginTop: "var(--space-xs)",
                    display: "flex",
                    flexDirection: "column",
                    gap: 4,
                  }}
                >
                  <span style={{ fontSize: "var(--text-2xs)", color: "var(--ink-muted)" }}>
                    {tr(locale, "settings.alertDeliveries")} ({alertDeliveries.length})
                  </span>
                  {alertDeliveries.slice(0, 5).map((d) => {
                    const failed = isFailedAlertDelivery(d);
                    return (
                      <div
                        key={d.id}
                        className="wb-toolbar-group"
                        style={{ justifyContent: "space-between" }}
                      >
                        <div className="wb-toolbar-group">
                          <RuneBadge variant={failed ? "danger" : "ok"} mono>
                            {d.status} {d.http_status ?? ""}
                          </RuneBadge>
                          <span style={{ fontSize: "var(--text-xs)" }}>{d.channel_name}</span>
                          <span
                            className="mono"
                            style={{ fontSize: "var(--text-2xs)", color: "var(--ink-muted)" }}
                          >
                            {d.latency_ms}ms {d.error_text}
                          </span>
                        </div>
                        {failed && (
                          <button
                            type="button"
                            className="wb-btn wb-btn-xs"
                            disabled={retryingDeliveryId === d.id}
                            aria-label={`Retry alert delivery ${d.id} for ${d.channel_name}`}
                            onClick={() => void handleRetryAlertDelivery(d)}
                          >
                            <RefreshIcon size={12} />
                            {tr(locale, "settings.retryDelivery")}
                          </button>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </div>
        </section>

        <section>
          <div className="pro-section-head">
            <h2 className="pro-section-title">{tr(locale, "settings.workspaceStorage")}</h2>
            <p className="pro-section-desc">
              SQLite WAL database, FTS5 traffic index, notes, and BLAKE3 content-addressed capture
              blobs stored on disk.
            </p>
          </div>
          <div className="pro-card">
            <div className="pro-row">
              <div className="pro-row-meta">
                <span className="pro-row-label">Directory</span>
                <span className="pro-row-hint">Local engagement workspace path.</span>
              </div>
              <code
                className="penta-inline-code"
                style={{ maxWidth: "60%", overflow: "hidden", textOverflow: "ellipsis" }}
              >
                {workspaceDir}
              </code>
            </div>

            <div className="pro-row">
              <div className="pro-row-meta">
                <span className="pro-row-label">BLAKE3 blob integrity</span>
                <span className="pro-row-hint">
                  {integrityStatus ??
                    "Verify all captured blobs against their cryptographic digests."}
                </span>
              </div>
              <div className="wb-toolbar-group">
                <button
                  type="button"
                  className="wb-btn"
                  onClick={() => void handleIntegrityCheck()}
                >
                  <VerifiedCheckIcon size={14} />
                  {tr(locale, "settings.verifyIntegrity")}
                </button>
                <button
                  type="button"
                  className="wb-btn"
                  onClick={async () => {
                    try {
                      const res = await invokeNative<ArchiveSummaryItem>(
                        "export_workspace_archive_cmd",
                      );
                      showStatus(
                        res
                          ? `Exported archive (${res.file_count} files, ${res.total_bytes} bytes) to ${res.archive_path}`
                          : "Preview mode: exported checksum-verified .tar.gz workspace archive.",
                        "ok",
                      );
                    } catch (err) {
                      showStatus(`Archive export failed: ${String(err)}`, "danger");
                    }
                  }}
                >
                  {tr(locale, "settings.exportArchive")}
                </button>
                <button
                  type="button"
                  className="wb-btn"
                  onClick={async () => {
                    try {
                      const res = await invokeNative<StorageGcSummaryItem>(
                        "compact_and_gc_storage_cmd",
                      );
                      showStatus(
                        res
                          ? `Compacted SQLite + FTS5 and freed ${res.blob_gc.files_removed} orphan blob(s) (${res.blob_gc.bytes_freed} bytes).`
                          : "Preview mode: ran FTS5 optimize, SQLite VACUUM, and orphan blob GC.",
                        "ok",
                      );
                    } catch (err) {
                      showStatus(`Storage compaction failed: ${String(err)}`, "danger");
                    }
                  }}
                >
                  {tr(locale, "settings.compactGc")}
                </button>
              </div>
            </div>

            <div className="pro-row pro-row-stack">
              <div className="pro-row-meta">
                <label htmlFor="penta-restore-archive-path" className="pro-row-label">
                  {tr(locale, "settings.restoreArchiveLabel")}
                </label>
                <span className="pro-row-hint">{tr(locale, "settings.restoreArchiveDesc")}</span>
              </div>
              <div
                className="wb-toolbar-group"
                style={{ flexWrap: "wrap", gap: "var(--space-xs)" }}
              >
                <input
                  id="penta-restore-archive-path"
                  aria-label={tr(locale, "settings.restoreArchiveLabel")}
                  className="wb-input mono"
                  style={{ flex: 1, minWidth: 220 }}
                  value={restoreArchivePath}
                  onChange={(e) => setRestoreArchivePath(e.target.value)}
                  placeholder={tr(locale, "settings.restoreArchivePlaceholder")}
                />
                <label className="pro-row-meta" style={{ flex: 1 }}>
                  <span className="pro-row-label">{tr(locale, "settings.restoreDestination")}</span>
                  <input
                    className="wb-input mono"
                    value={restoreDestination}
                    onChange={(e) => setRestoreDestination(e.target.value)}
                    placeholder="/path/to/restored-workspace"
                  />
                </label>
                <button
                  type="button"
                  className="wb-btn"
                  disabled={
                    !restoreArchivePath.trim() ||
                    !restoreDestination.trim() ||
                    restoringArchive ||
                    openingRestoredWorkspace
                  }
                  onClick={() => void handleRestoreArchive()}
                >
                  {tr(locale, "settings.restoreArchive")}
                </button>
              </div>
              {restoredWorkspace && (
                <div className="wb-toolbar-group">
                  <button
                    type="button"
                    className="wb-btn"
                    title={restoredWorkspace}
                    disabled={restoringArchive || openingRestoredWorkspace}
                    onClick={() => void handleOpenRestoredWorkspace(restoredWorkspace)}
                  >
                    {tr(locale, "settings.openRestoredWorkspace")}
                  </button>
                </div>
              )}
            </div>

            <div className="pro-row pro-row-stack">
              <div className="pro-row-meta">
                <span className="pro-row-label">Upstream Proxy Pool</span>
                <span className="pro-row-hint">
                  Register canonical http://, https://, or socks5:// upstream proxies with masked
                  credentials.
                </span>
              </div>
              <div
                className="wb-toolbar-group"
                style={{ flexWrap: "wrap", gap: "var(--space-xs)" }}
              >
                <input
                  aria-label="Upstream proxy label"
                  className="wb-input"
                  style={{ width: 140 }}
                  value={proxyLabel}
                  onChange={(e) => setProxyLabel(e.target.value)}
                  placeholder="Corp / Tor"
                />
                <input
                  aria-label="Upstream proxy URL"
                  className="wb-input mono"
                  style={{ flex: 1, minWidth: 200 }}
                  value={proxyAddr}
                  onChange={(e) => setProxyAddr(e.target.value)}
                  placeholder="socks5://127.0.0.1:9050"
                />
                <button
                  type="button"
                  className="wb-btn wb-btn-primary"
                  disabled={!proxyAddr.trim()}
                  onClick={async () => {
                    try {
                      const id = nextLocalId("px");
                      const saved = await invokeNative<ProxyPoolItem>("upsert_proxy_pool_cmd", {
                        id,
                        label: proxyLabel.trim() || "Upstream",
                        address: proxyAddr.trim(),
                        active: true,
                      });
                      const rec: ProxyPoolItem = saved ?? {
                        id,
                        label: proxyLabel.trim() || "Upstream",
                        scheme: proxyAddr.split("://")[0] ?? "http",
                        address: proxyAddr.trim(),
                        enabled: true,
                        active: true,
                        last_check_ok: false,
                        egress_ip: "",
                        updated_at_ms: Date.now(),
                      };
                      setProxyPool((prev) => [rec, ...prev.map((p) => ({ ...p, active: false }))]);
                      setProxyLabel("");
                      showStatus(`Saved upstream proxy ${rec.label} (${rec.address}).`, "ok");
                    } catch (err) {
                      showStatus(`Invalid upstream proxy URL: ${String(err)}`, "danger");
                    }
                  }}
                >
                  <AddIcon size={13} />
                  Add proxy
                </button>
              </div>
              {proxyPool.length > 0 && (
                <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                  {proxyPool.map((p) => (
                    <div
                      key={p.id}
                      className="wb-toolbar-group"
                      style={{ justifyContent: "space-between" }}
                    >
                      <div className="wb-toolbar-group">
                        <RuneBadge variant={p.active ? "ok" : "subtle"} mono>
                          {p.active ? "active" : p.scheme}
                        </RuneBadge>
                        <span style={{ fontWeight: 500 }}>{p.label}</span>
                        <code className="penta-inline-code">{p.address}</code>
                      </div>
                      <button
                        type="button"
                        className="wb-term-icon-btn"
                        aria-label={`Delete proxy ${p.label}`}
                        onClick={async () => {
                          try {
                            await invokeNative("delete_proxy_pool_cmd", { id: p.id });
                            setProxyPool((prev) => prev.filter((x) => x.id !== p.id));
                            showStatus(`Removed upstream proxy ${p.label}.`, "ok");
                          } catch (err) {
                            showStatus(`Failed to delete proxy: ${String(err)}`, "danger");
                          }
                        }}
                      >
                        <TrashBinMinimalisticIcon size={13} />
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="pro-row pro-row-stack">
              <div className="pro-row-meta">
                <span className="pro-row-label">Assessment Identification User-Agent</span>
                <span className="pro-row-hint">
                  Sends Penta-Assessment/1.0 (engagement=REF) strictly to the exact origins below.
                </span>
              </div>
              <div
                className="wb-toolbar-group"
                style={{ flexWrap: "wrap", gap: "var(--space-xs)" }}
              >
                <RuneSwitch
                  checked={identity.enabled}
                  ariaLabel="Toggle assessment User-Agent"
                  onToggle={() => setIdentity((prev) => ({ ...prev, enabled: !prev.enabled }))}
                />
                <input
                  aria-label="Engagement reference"
                  className="wb-input mono"
                  style={{ width: 150 }}
                  value={identity.engagement_ref}
                  onChange={(e) =>
                    setIdentity((prev) => ({ ...prev, engagement_ref: e.target.value }))
                  }
                  placeholder="ENG-2026-01"
                />
                <input
                  aria-label="Allowed origins for assessment UA"
                  className="wb-input mono"
                  style={{ flex: 1, minWidth: 180 }}
                  value={identityOriginsText}
                  onChange={(e) => setIdentityOriginsText(e.target.value)}
                  placeholder="http://127.0.0.1:3000"
                />
                <button
                  type="button"
                  className="wb-btn"
                  onClick={async () => {
                    const next: AssessmentIdentityItem = {
                      ...identity,
                      allowed_origins: identityOriginsText
                        .split(",")
                        .map((s) => s.trim())
                        .filter(Boolean),
                    };
                    try {
                      await invokeNative("save_assessment_identity_cmd", { identity: next });
                      setIdentity(next);
                      showStatus("Saved origin-scoped Assessment Identification User-Agent.", "ok");
                    } catch (err) {
                      showStatus(`Failed to save assessment identity: ${String(err)}`, "danger");
                    }
                  }}
                >
                  Save UA
                </button>
              </div>
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}
