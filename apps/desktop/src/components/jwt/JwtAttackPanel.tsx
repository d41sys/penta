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
import { notify } from "../../lib/notify";
import { toWireRequest } from "../../lib/rawHttp";
import { Check, TextField } from "../intruder/fields";
import { useMessageActions } from "../MessageContextMenu";
import { CopyIcon, PlayIcon } from "../PentaIcons";
import { RuneBadge, RuneCallout } from "../RunePrimitives";
import {
  Button,
  Field,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeaderCell,
  TableRow,
  TextArea,
} from "../ui";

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

  const fail = (err: unknown) => notify(err instanceof Error ? err.message : String(err), "error");

  const copy = (text: string, what: string) => {
    if (!navigator.clipboard) {
      notify("The clipboard is unavailable.", "error");
      return;
    }
    navigator.clipboard.writeText(text).then(() => notify(`${what} copied.`, "info"), fail);
  };

  const handleForge = async () => {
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
        notify(NATIVE_ONLY, "info");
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
    setBusy("collaborator");
    try {
      const payloads = await generatePayloads(1);
      const url = payloads?.[0]?.url;
      if (url) setCallbackUrl(url);
      else notify("Collaborator payloads come from the Penta desktop app.", "info");
    } catch (err) {
      fail(err);
    } finally {
      setBusy(null);
    }
  };

  const handleAttack = async () => {
    if (chosen.length === 0 || chosen.length > MAX_VARIANTS) {
      notify(`Pick 1 to ${MAX_VARIANTS} variants to send.`, "error");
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
        notify(NATIVE_ONLY, "info");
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

      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "var(--space-sm)" }}>
        <Field label="Claim overrides (JSON object)" error={overrideError}>
          {(control) => (
            <TextArea
              {...control}
              className="mono"
              aria-label="JWT claim overrides"
              rows={4}
              value={overrides}
              placeholder='{"role": "admin"}'
              onChange={(e) => setOverrides(e.target.value)}
            />
          )}
        </Field>
        <Field label="Public key PEM (for key confusion)">
          {(control) => (
            <TextArea
              {...control}
              className="mono"
              aria-label="JWT public key PEM"
              rows={4}
              value={publicKeyPem}
              placeholder="-----BEGIN PUBLIC KEY-----"
              onChange={(e) => setPublicKeyPem(e.target.value)}
            />
          )}
        </Field>
        <Field label="Extra secrets to try (one per line)">
          {(control) => (
            <TextArea
              {...control}
              className="mono"
              aria-label="JWT extra secrets"
              rows={4}
              value={secrets}
              onChange={(e) => setSecrets(e.target.value)}
            />
          )}
        </Field>
        <div style={columnStyle}>
          <div className="wb-toolbar-group" style={{ alignItems: "flex-end" }}>
            <TextField
              label="Callback URL (jku / x5u)"
              value={callbackUrl}
              onChange={setCallbackUrl}
              placeholder="https://…"
            />
            <Button disabled={busy !== null} onClick={() => void handleCollaborator()}>
              Use Collaborator
            </Button>
          </div>
          <div className="wb-toolbar-group">
            <Button
              variant="primary"
              disabled={busy !== null || overrideError !== null || token === ""}
              onClick={() => void handleForge()}
            >
              <PlayIcon size={13} />
              {busy === "forge" ? "Forging…" : "Forge"}
            </Button>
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
            <Button size="sm" onClick={() => copy(forged.jwksJson, "JWKS")}>
              <CopyIcon size={12} />
              Copy JWKS
            </Button>
          </div>
          <Table>
            <TableHead>
              <TableRow>
                <TableHeaderCell>Send</TableHeaderCell>
                <TableHeaderCell>Variant</TableHeaderCell>
                <TableHeaderCell>Description</TableHeaderCell>
                <TableHeaderCell />
              </TableRow>
            </TableHead>
            <TableBody>
              {forged.variants.map((variant) => (
                <TableRow key={variant.id}>
                  <TableCell>
                    <Check
                      label=""
                      checked={!excluded.has(variant.id)}
                      onChange={(include) => toggle(variant.id, include)}
                    />
                  </TableCell>
                  <TableCell className="mono">{variant.id}</TableCell>
                  <TableCell>{variant.description}</TableCell>
                  <TableCell>
                    <Button
                      size="sm"
                      aria-label={`Copy ${variant.id} token`}
                      onClick={() => copy(variant.token, "Token")}
                    >
                      <CopyIcon size={12} />
                      Copy token
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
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
      <TextArea
        className="mono"
        aria-label="JWT target raw request"
        rows={8}
        value={raw}
        placeholder={"GET /api/me HTTP/1.1\nHost: app.example\nAuthorization: Bearer eyJ…"}
        onChange={(e) => setRaw(e.target.value)}
      />
      <div className="wb-toolbar-group">
        <Button
          variant="primary"
          disabled={busy !== null || chosen.length === 0 || raw.trim() === ""}
          onClick={() => void handleAttack()}
        >
          <PlayIcon size={13} />
          {busy === "attack" ? "Attacking…" : "Run attack"}
        </Button>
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
          <Table>
            <TableHead>
              <TableRow>
                <TableHeaderCell>Variant</TableHeaderCell>
                <TableHeaderCell>Status</TableHeaderCell>
                <TableHeaderCell>Length</TableHeaderCell>
                <TableHeaderCell>Result</TableHeaderCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {report.results.map((result) => (
                <TableRow
                  key={result.id}
                  {...(result.response ? bind(trafficMessage(result.response.trafficId)) : {})}
                >
                  <TableCell className="mono" title={result.description}>
                    {result.id}
                  </TableCell>
                  <TableCell className="mono">{result.response?.status ?? "—"}</TableCell>
                  <TableCell className="mono">{result.response?.length ?? "—"}</TableCell>
                  <TableCell>
                    {result.accepted ? (
                      <RuneBadge variant="danger">accepted</RuneBadge>
                    ) : (
                      <RuneBadge variant="neutral">rejected</RuneBadge>
                    )}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </>
      )}
    </div>
  );
}
