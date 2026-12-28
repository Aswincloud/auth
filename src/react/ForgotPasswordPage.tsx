// Framework-agnostic "forgot password" page. POSTs { email } to your endpoint,
// which calls the package's requestPasswordReset flow. Always shows the same
// "if registered, a link is on its way" message (anti-enumeration) once the
// server has answered; a request that never arrived, a rate limit or a server
// error is reported as such, since no email is coming. No next/*.

import { useState, type FormEvent, type ReactNode } from "react";
import { defaultAuthStyles, type AuthPageStyles } from "./styles.js";
import { NETWORK_ERROR } from "./messages.js";

export interface ForgotPasswordPageProps {
  /** Endpoint the form POSTs { email } to. Default "/api/auth/forgot". */
  action?: string;
  title?: string;
  subtitle?: string;
  /** href back to sign-in. Omit to hide. */
  loginHref?: string;
  /** Called after a 2xx. */
  onSuccess?: () => void;
  styles?: AuthPageStyles;
}

export function ForgotPasswordPage({
  action = "/api/auth/forgot",
  title = "Reset your password",
  subtitle = "Enter your email and we'll send a reset link.",
  loginHref,
  onSuccess,
  styles,
}: ForgotPasswordPageProps) {
  const [email, setEmail] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [sent, setSent] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const s = { ...defaultAuthStyles, ...(styles ?? {}) } as Required<AuthPageStyles>;

  async function handle(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const res = await fetch(action, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email }),
      });
      // None of these say anything about whether the account exists, and in
      // none of them is an email on its way, so don't claim one is.
      if (res.status === 429) {
        setError("Too many requests. Wait a moment and try again.");
        return;
      }
      if (res.status >= 500) {
        setError("Something went wrong. Try again.");
        return;
      }
      // Any other answer gets the same neutral message (anti-enumeration).
      setSent(true);
      if (res.ok) onSuccess?.();
    } catch {
      setError(NETWORK_ERROR);
    } finally {
      setSubmitting(false);
    }
  }

  const footer: ReactNode = loginHref ? (
    <p style={s.footer}>
      <a href={loginHref} style={s.link}>Back to sign in</a>
    </p>
  ) : null;

  if (sent) {
    return (
      <main style={s.wrap}>
        <h1 style={s.title}>Check your email</h1>
        <p role="status" style={s.success}>If an account exists for {email || "that address"}, a reset link is on its way.</p>
        {footer}
      </main>
    );
  }

  return (
    <main style={s.wrap}>
      <h1 style={s.title}>{title}</h1>
      {subtitle && <p style={s.subtitle}>{subtitle}</p>}
      <form onSubmit={handle} style={s.form}>
        <label style={s.label}>
          Email
          <input type="email" required value={email} onChange={(e) => setEmail(e.target.value)} style={s.input} autoComplete="email" />
        </label>
        <button type="submit" disabled={submitting} aria-busy={submitting} style={submitting ? { ...s.button, opacity: 0.7, cursor: "progress" } : s.button}>
          {submitting ? "Sending…" : "Send reset link"}
        </button>
        {error && <div role="alert" style={s.error}>{error}</div>}
      </form>
      {footer}
    </main>
  );
}
