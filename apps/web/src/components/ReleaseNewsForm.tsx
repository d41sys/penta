"use client";

import { useRef, useState, type FormEvent } from "react";
import { EncryptedText } from "@/components/EncryptedText";
import { ALLOWED_WORKFLOWS, type TargetWorkflow } from "@/lib/release-news-types";

interface SubmitResponse {
  ok: boolean;
  alreadyRegistered?: boolean;
  message?: string;
  error?: string;
  field?: "email" | "workflow" | "handle";
}

export function ReleaseNewsForm() {
  const [email, setEmail] = useState("");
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
      const res = await fetch("/api/release-news", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          email: trimmed,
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
            "Could not save your sign-up. Check your details and try again.",
        });
        if (data.field === "workflow") workflowRef.current?.focus();
        else if (data.field === "handle") handleRef.current?.focus();
        else emailRef.current?.focus();
        return;
      }

      setStatus({
        kind: "success",
        message: data.message || "You are on the list for new releases.",
      });
      if (!data.alreadyRegistered) {
        setEmail("");
        setHandle("");
      }
    } catch {
      setStatus({
        kind: "error",
        message:
          "Could not reach the server. Check your connection and try again.",
      });
    } finally {
      setBusy(false);
    }
  };

  return (
    <form
      className="news-panel"
      onSubmit={handleSubmit}
      noValidate
      aria-labelledby="news-heading"
    >
      <h3 id="news-heading">Get an email when a new version is out</h3>
      <div className="news-field">
        <label htmlFor="news-email">Email</label>
        <input
          ref={emailRef}
          id="news-email"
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
          aria-describedby="news-status"
          disabled={busy}
        />
      </div>

      <div className="news-row">
        <div className="news-field">
          <label htmlFor="news-workflow">Primary workflow</label>
          <select
            ref={workflowRef}
            id="news-workflow"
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

        <div className="news-field">
          <label htmlFor="news-handle">GitHub or X handle (optional)</label>
          <input
            ref={handleRef}
            id="news-handle"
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

      <button
        type="submit"
        className="btn news-submit"
        disabled={busy}
        aria-busy={busy}
      >
        {busy ? "Signing up…" : "Sign up"}
      </button>

      <p
        id="news-status"
        className={`news-status ${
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
