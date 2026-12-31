"use client";

import { useRef, useState, type FormEvent } from "react";
import { EncryptedText } from "@/components/EncryptedText";

interface SubmitResponse {
  ok: boolean;
  alreadyRegistered?: boolean;
  message?: string;
  error?: string;
  field?: "email";
}

export function ReleaseNewsForm() {
  const [email, setEmail] = useState("");
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState<{
    kind: "idle" | "error" | "success";
    message: string;
    field?: "email";
  }>({ kind: "idle", message: "" });

  const emailRef = useRef<HTMLInputElement | null>(null);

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
        body: JSON.stringify({ email: trimmed }),
      });
      const data = (await res.json()) as SubmitResponse;

      if (!res.ok || !data.ok) {
        setStatus({
          kind: "error",
          field: data.field,
          message:
            data.error ||
            "Could not save your sign-up. Try again in a moment.",
        });
        emailRef.current?.focus();
        return;
      }

      setStatus({
        kind: "success",
        message: data.message || "You are on the list for new releases.",
      });
      if (!data.alreadyRegistered) setEmail("");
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
