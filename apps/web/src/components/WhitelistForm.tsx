"use client";

import { useRef, useState, type FormEvent } from "react";
import { EncryptedText } from "@/components/EncryptedText";
import {
  ALLOWED_OS,
  ALLOWED_WORKFLOWS,
  type TargetOs,
  type TargetWorkflow,
} from "@/lib/whitelist-types";

interface SubmitResponse {
  ok: boolean;
  alreadyRegistered?: boolean;
  id?: string;
  message?: string;
  error?: string;
  field?: "email" | "os" | "workflow" | "handle";
}

export function WhitelistForm() {
  const [email, setEmail] = useState("");
  const [os, setOs] = useState<TargetOs>("macOS");
  const [workflow, setWorkflow] = useState<TargetWorkflow>(ALLOWED_WORKFLOWS[0]);
  const [handle, setHandle] = useState("");
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState<{
    kind: "idle" | "error" | "success";
    message: string;
    field?: string;
  }>({ kind: "idle", message: "" });

  const emailRef = useRef<HTMLInputElement | null>(null);
  const workflowRef = useRef<HTMLSelectElement | null>(null);
  const handleRef = useRef<HTMLInputElement | null>(null);

  const handleSubmit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const trimmed = email.trim();
    if (!trimmed || !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(trimmed)) {
      setStatus({
        kind: "error",
        field: "email",
        message: "That email address looks incomplete. Write it as name@domain.tld.",
      });
      emailRef.current?.focus();
      return;
    }

    setBusy(true);
    setStatus({ kind: "idle", message: "" });

    try {
      const res = await fetch("/api/whitelist", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          email: trimmed,
          os,
          workflow,
          handle: handle.trim(),
        }),
      });
      const data = (await res.json()) as SubmitResponse;

      if (!res.ok || !data.ok) {
        setStatus({
          kind: "error",
          field: data.field,
          message:
            data.error ||
            "Could not record your request. Check your details and try again.",
        });
        if (data.field === "workflow") workflowRef.current?.focus();
        else if (data.field === "handle") handleRef.current?.focus();
        else emailRef.current?.focus();
        return;
      }

      setStatus({
        kind: "success",
        message:
          data.message || `Queued for Wave 1 (${data.id || "recorded"}).`,
      });
      if (!data.alreadyRegistered) {
        setEmail("");
        setHandle("");
      }
    } catch {
      setStatus({
        kind: "error",
        message:
          "Could not reach the local whitelist endpoint. Confirm the server is running.",
      });
    } finally {
      setBusy(false);
    }
  };

  return (
    <form
      className="wl-panel"
      onSubmit={handleSubmit}
      noValidate
      aria-labelledby="whitelist-heading"
    >
      <div className="wl-field">
        <label htmlFor="wl-email">Work or research email</label>
        <input
          ref={emailRef}
          id="wl-email"
          name="email"
          type="email"
          autoComplete="email"
          inputMode="email"
          required
          placeholder="researcher@example.com"
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          aria-invalid={
            status.kind === "error" && status.field === "email"
              ? "true"
              : undefined
          }
          aria-describedby="wl-status"
          disabled={busy}
        />
      </div>

      <fieldset className="wl-fieldset" disabled={busy}>
        <legend>Desktop operating system</legend>
        <div className="seg">
          {ALLOWED_OS.map((item) => {
            const id = `wl-os-${item.toLowerCase()}`;
            return (
              <div key={item} className="seg__item">
                <input
                  id={id}
                  type="radio"
                  name="os"
                  value={item}
                  checked={os === item}
                  onChange={() => setOs(item)}
                />
                <label htmlFor={id}>{item}</label>
              </div>
            );
          })}
        </div>
      </fieldset>

      <div className="wl-row">
        <div className="wl-field">
          <label htmlFor="wl-workflow">Primary workflow</label>
          <select
            ref={workflowRef}
            id="wl-workflow"
            name="workflow"
            value={workflow}
            onChange={(e) => setWorkflow(e.target.value as TargetWorkflow)}
            disabled={busy}
          >
            {ALLOWED_WORKFLOWS.map((item) => (
              <option key={item} value={item}>
                {item}
              </option>
            ))}
          </select>
        </div>

        <div className="wl-field">
          <label htmlFor="wl-handle">GitHub or X handle (optional)</label>
          <input
            ref={handleRef}
            id="wl-handle"
            name="handle"
            type="text"
            autoComplete="username"
            placeholder="@handle"
            maxLength={120}
            value={handle}
            onChange={(e) => setHandle(e.target.value)}
            disabled={busy}
          />
        </div>
      </div>

      <div className="wl-submit-row">
        <button
          type="submit"
          className="btn btn--primary"
          disabled={busy}
          aria-busy={busy}
        >
          {busy ? "Recording request…" : "Request Wave 1 invite"}
        </button>
        <span className="wl-note">
          Small-batch early access before oursnerver.com release.
        </span>
      </div>

      <p
        id="wl-status"
        className={`wl-status ${
          status.kind === "error"
            ? "is-error"
            : status.kind === "success"
              ? "is-success"
              : ""
        }`}
        aria-live="polite"
      >
        {status.kind === "success" ? (
          <EncryptedText text={status.message} />
        ) : (
          status.message
        )}
      </p>
    </form>
  );
}
