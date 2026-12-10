import { useEffect, useState } from "react";
import { generatePayloads } from "../../lib/collaborator";
import { invokeNative } from "../../lib/ipc";
import {
  type JwtAttackReport,
  type JwtAttackSeed,
  type JwtForgeResult,
  onJwtAttackSeed,
  parseClaimOverrides,
  requestFromEditor,
  requestToEditor,
  takePendingJwtAttack,
} from "../../lib/jwt";
import { trafficMessage } from "../../lib/messageActions";
import { toWireRequest } from "../../lib/rawHttp";
import { Check, TextField } from "../intruder/fields";
import { useMessageActions } from "../MessageContextMenu";
import { CopyIcon, PlayIcon } from "../PentaIcons";
import { RuneBadge, RuneCallout } from "../RunePrimitives";

const MAX_VARIANTS = 64;
const NATIVE_ONLY = "JWT attacks run in the Penta desktop app; this preview cannot run them.";

const labelStyle = { fontSize: "var(--text-xs)", color: "var(--ink-secondary)" };
const columnStyle = { display: "flex", flexDirection: "column", gap: "var(--space-xs)" } as const;

interface Props {
  /** The token from the inspector, without a Bearer prefix. */
  token: string;
  /** A "Test JWT attacks" message action delivered this token. */
  onSeed: (token: string) => void;
}

function overridesProblem(text: string): string | null {
  try {
    parseClaimOverrides(text);
    return null;
  } catch (error) {
    return error instanceof Error ? error.message : String(error);
  }
}

export function JwtAttackPanel({ token, onSeed }: Props) {
  const { bind } = useMessageActions();
  const [overrides, setOverrides] = useState("");
  const [publicKeyPem, setPublicKeyPem] = useState("");
  const [secrets, setSecrets] = useState("");
  const [callbackUrl, setCallbackUrl] = useState("");
  const [forged, setForged] = useState<JwtForgeResult | null>(null);
  const [excluded, setExcluded] = useState<Set<string>>(new Set());
  const [origin, setOrigin] = useState("");
  const [raw, setRaw] = useState("");
  const [report, setReport] = useState<JwtAttackReport | null>(null);
  const [busy, setBusy] = useState<"forge" | "attack" | "collaborator" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    const apply = (seed: JwtAttackSeed) => {
      const editor = requestToEditor(seed.request);
      setOrigin(editor.origin);
      setRaw(editor.raw);
      setReport(null);
      setForged(null);
      onSeed(seed.token);
    };
    const pending = takePendingJwtAttack();
    if (pending) apply(pending);
    return onJwtAttackSeed(apply);
  }, [onSeed]);

  const overrideError = overridesProblem(overrides);
  const chosen = forged?.variants.filter(({ id }) => !excluded.has(id)) ?? [];

  const fail = (err: unknown) => setError(err instanceof Error ? err.message : String(err));

  const copy = (text: string, what: string) => {
    if (!navigator.clipboard) {
      setError("The clipboard is unavailable.");
      return;
    }
    navigator.clipboard.writeText(text).then(() => setNotice(`${what} copied.`), fail);
  };

  const handleForge = async () => {
    setError(null);
    setNotice(null);
    setBusy("forge");
    try {
      const result = await invokeNative<JwtForgeResult>("jwt_forge", {
        token,
        options: {
          publicKeyPem: publicKeyPem.trim() || null,
          secretWordlist: secrets
            .split(/\r?\n/)
            .map((line) => line.trim())
            .filter(Boolean),
          claimOverrides: parseClaimOverrides(overrides),
          callbackUrl: callbackUrl.trim() || null,
        },
      });
      if (!result) {
        setNotice(NATIVE_ONLY);
        return;
      }
      setForged(result);
      setExcluded(new Set());
      setReport(null);
    } catch (err) {
      fail(err);
    } finally {
      setBusy(null);
    }
  };

  const handleCollaborator = async () => {
    setError(null);
    setBusy("collaborator");
    try {
      const payloads = await generatePayloads(1);
      const url = payloads?.[0]?.url;
      if (url) setCallbackUrl(url);
      else setNotice("Collaborator payloads come from the Penta desktop app.");
    } catch (err) {
      fail(err);
    } finally {
      setBusy(null);
    }
  };

  const handleAttack = async () => {
    setError(null);
    setNotice(null);
    if (chosen.length === 0 || chosen.length > MAX_VARIANTS) {
      setError(`Pick 1 to ${MAX_VARIANTS} variants to send.`);
      return;
    }
    setBusy("attack");
    try {
      const request = requestFromEditor(origin, raw);
      const result = await invokeNative<JwtAttackReport>("jwt_attack", {
        request: toWireRequest(request),
        token,
        variants: chosen,
      });
      if (!result) {
        setNotice(NATIVE_ONLY);
        return;
      }
      setReport(result);
    } catch (err) {
      fail(err);
    } finally {
      setBusy(null);
    }
  };

  const toggle = (id: string, include: boolean) =>
    setExcluded((prev) => {
      const next = new Set(prev);
      if (include) next.delete(id);
      else next.add(id);
      return next;
    });

  const accepted = report?.results.filter((result) => result.accepted).length ?? 0;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "var(--space-sm)" }}>
      <span style={{ fontWeight: 600 }}>Attack</span>
      {error && <RuneCallout tone="danger" description={error} onDismiss={() => setError(null)} />}
      {notice && <RuneCallout tone="info" description={notice} onDismiss={() => setNotice(null)} />}

      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "var(--space-sm)" }}>
        <label style={columnStyle}>
          <span style={labelStyle}>Claim overrides (JSON object)</span>
          <textarea
            aria-label="JWT claim overrides"
            className="wb-textarea mono"
            rows={4}
            value={overrides}
            placeholder='{"role": "admin"}'
            onChange={(e) => setOverrides(e.target.value)}
          />
          {overrideError && (
            <span style={{ fontSize: "var(--text-xs)", color: "var(--danger)" }}>
              {overrideError}
            </span>
          )}
        </label>
        <label style={columnStyle}>
          <span style={labelStyle}>Public key PEM (for key confusion)</span>
          <textarea
            aria-label="JWT public key PEM"
            className="wb-textarea mono"
            rows={4}
            value={publicKeyPem}
            placeholder="-----BEGIN PUBLIC KEY-----"
            onChange={(e) => setPublicKeyPem(e.target.value)}
          />
        </label>
        <label style={columnStyle}>
          <span style={labelStyle}>Extra secrets to try (one per line)</span>
          <textarea
            aria-label="JWT extra secrets"
            className="wb-textarea mono"
            rows={4}
            value={secrets}
            onChange={(e) => setSecrets(e.target.value)}
          />
        </label>
        <div style={columnStyle}>
          <div className="wb-toolbar-group" style={{ alignItems: "flex-end" }}>
            <TextField
              label="Callback URL (jku / x5u)"
              value={callbackUrl}
              onChange={setCallbackUrl}
              placeholder="https://…"
            />
            <button
              type="button"
              className="wb-btn"
              disabled={busy !== null}
              onClick={() => void handleCollaborator()}
            >
              Use Collaborator
            </button>
          </div>
          <div className="wb-toolbar-group">
            <button
              type="button"
              className="wb-btn wb-btn-primary"
              disabled={busy !== null || overrideError !== null || token === ""}
              onClick={() => void handleForge()}
            >
              <PlayIcon size={13} />
              {busy === "forge" ? "Forging…" : "Forge"}
            </button>
          </div>
        </div>
      </div>

      {forged && (
        <>
          {forged.crackedSecret !== null && (
            <RuneCallout
              tone="danger"
              title="Signing secret cracked"
              description={
                <span>
                  The token is signed with <code className="mono">{forged.crackedSecret}</code>.
                </span>
              }
            />
          )}
          <div className="wb-toolbar-group" style={{ justifyContent: "space-between" }}>
            <span style={labelStyle}>
              Variants · {chosen.length} of {forged.variants.length} selected
            </span>
            <button
              type="button"
              className="wb-btn wb-btn-xs"
              onClick={() => copy(forged.jwksJson, "JWKS")}
            >
              <CopyIcon size={12} />
              Copy JWKS
            </button>
          </div>
          <table className="wb-table">
            <thead>
              <tr>
                <th>Send</th>
                <th>Variant</th>
                <th>Description</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {forged.variants.map((variant) => (
                <tr key={variant.id}>
                  <td>
                    <Check
                      label=""
                      checked={!excluded.has(variant.id)}
                      onChange={(include) => toggle(variant.id, include)}
                    />
                  </td>
                  <td className="mono">{variant.id}</td>
                  <td>{variant.description}</td>
                  <td>
                    <button
                      type="button"
                      className="wb-btn wb-btn-xs"
                      aria-label={`Copy ${variant.id} token`}
                      onClick={() => copy(variant.token, "Token")}
                    >
                      <CopyIcon size={12} />
                      Copy token
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}

      <span style={{ fontWeight: 600 }}>Target request</span>
      <span style={labelStyle}>
        Each variant replaces the token in this request. Requests go to the target and accepted
        variants are saved as findings.
      </span>
      <TextField
        label="Target origin (used when the request line has only a path)"
        value={origin}
        onChange={setOrigin}
        placeholder="https://app.example"
      />
      <textarea
        aria-label="JWT target raw request"
        className="wb-textarea mono"
        rows={8}
        value={raw}
        placeholder={"GET /api/me HTTP/1.1\nHost: app.example\nAuthorization: Bearer eyJ…"}
        onChange={(e) => setRaw(e.target.value)}
      />
      <div className="wb-toolbar-group">
        <button
          type="button"
          className="wb-btn wb-btn-primary"
          disabled={busy !== null || chosen.length === 0 || raw.trim() === ""}
          onClick={() => void handleAttack()}
        >
          <PlayIcon size={13} />
          {busy === "attack" ? "Attacking…" : "Run attack"}
        </button>
      </div>

      {report && (
        <>
          {report.inconclusive && (
            <RuneCallout
              tone="warn"
              title="Inconclusive"
              description="The endpoint answers the same with a tampered signature; pick a request that needs the token."
            />
          )}
          {accepted > 0 && (
            <RuneCallout
              tone="danger"
              description={`${accepted} variant${accepted === 1 ? " was" : "s were"} accepted; ${report.findings.length} finding${report.findings.length === 1 ? "" : "s"} saved.`}
            />
          )}
          <span style={labelStyle}>
            {(
              [
                ["Valid token", report.baseline],
                ["Tampered signature", report.control],
              ] as const
            )
              .map(
                ([label, probe]) =>
                  `${label}: ${probe ? `${probe.status} · ${probe.length} bytes` : "no response"}`,
              )
              .join(" · ")}
          </span>
          <table className="wb-table">
            <thead>
              <tr>
                <th>Variant</th>
                <th>Status</th>
                <th>Length</th>
                <th>Result</th>
              </tr>
            </thead>
            <tbody>
              {report.results.map((result) => (
                <tr
                  key={result.id}
                  {...(result.response ? bind(trafficMessage(result.response.trafficId)) : {})}
                >
                  <td className="mono" title={result.description}>
                    {result.id}
                  </td>
                  <td className="mono">{result.response?.status ?? "—"}</td>
                  <td className="mono">{result.response?.length ?? "—"}</td>
                  <td>
                    {result.accepted ? (
                      <RuneBadge variant="danger">accepted</RuneBadge>
                    ) : (
                      <RuneBadge variant="neutral">rejected</RuneBadge>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
    </div>
  );
}
