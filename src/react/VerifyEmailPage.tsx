// Framework-agnostic email-verification page. User enters the 6-digit code sent
// to their email; POSTs { email, code } to your endpoint (→ verifyOtp flow), and
// can resend via a second endpoint (→ resendOtp). Email prefills from ?email.

import { useEffect, useState, type FormEvent } from "react";
import { defaultAuthStyles, type AuthPageStyles } from "./styles.js";
import { NETWORK_ERROR } from "./messages.js";

export interface VerifyEmailPageProps {
  /** Endpoint the form POSTs { email, code } to. Default "/api/auth/verify". */
  action?: string;
  /** Endpoint to POST { email } to for a resend. Default "/api/auth/resend-otp". */
  resendAction?: string;
  /** Prefill the email. Defaults to reading ?email from the URL. */
  email?: string;
  /**
   * The password the user just chose on your signup screen (kept in memory,
   * never in the URL). When set it is POSTed as { email, code, password } so
   * your endpoint can hand it to verifyOtp, which then applies THIS password.
   */
  password?: string;
  title?: string;
  /**
   * Focus the code field when the page appears. Off by default; SignupPage
   * turns it on because it swaps this page in after its own form is submitted,
   * which would otherwise leave keyboard focus nowhere.
   */
  autoFocusCode?: boolean;
  /** Where to go after successful verification (e.g. "/dashboard"). */
  nextHref?: string;
  onSuccess?: () => void;
  onError?: (message: string) => void;
  mapError?: (error: string | undefined, status: number) => string;
  styles?: AuthPageStyles;
}

function readEmailFromUrl(): string {
  if (typeof window === "undefined") return "";
  return new URLSearchParams(window.location.search).get("email") ?? "";
}

function defaultMapError(error: string | undefined): string {
  switch (error) {
    case "invalid_code": return "That code isn't right. Check and try again.";
    // A code requested right now would be refused too: the guess budget only
    // starts again once the current code has expired.
    case "too_many_attempts": return "Too many attempts. Wait a few minutes, then request a new code.";
    case "expired": return "That code has expired. Request a new one.";
    case "no_account": return "No account found for that email.";
    default: return "Couldn't verify. Try again.";
  }
}

export function VerifyEmailPage({
  action = "/api/auth/verify",
  resendAction = "/api/auth/resend-otp",
  email: emailProp,
  password,
  title = "Verify your email",
  autoFocusCode = false,
  nextHref,
  onSuccess,
  onError,
  mapError = defaultMapError,
  styles,
}: VerifyEmailPageProps) {
  // The URL is only known in the browser. Starting from the prop (or empty)
  // and filling in ?email after mount keeps the first client render identical
  // to a server render, so a server-rendered page hydrates without a mismatch
  // (reading the URL in the initializer left the field out of sync with it).
  const [email, setEmail] = useState(emailProp ?? "");
  useEffect(() => {
    if (emailProp !== undefined) return;
    const fromUrl = readEmailFromUrl();
    if (fromUrl) setEmail((current) => current || fromUrl);
  }, [emailProp]);
  const [code, setCode] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [resendMsg, setResendMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [resending, setResending] = useState(false);
  const [done, setDone] = useState(false);
  const s = { ...defaultAuthStyles, ...(styles ?? {}) } as Required<AuthPageStyles>;

  async function handle(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const res = await fetch(action, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(password ? { email, code, password } : { email, code }),
      });
      if (res.ok) {
        onSuccess?.();
        if (nextHref) {
          window.location.assign(nextHref);
          return;
        }
        // No redirect configured: say so, rather than leaving the filled-in
        // form on screen as if nothing had happened.
        setDone(true);
        return;
      }
      const body = (await res.json().catch(() => null)) as { error?: string } | null;
      const msg = mapError(body?.error, res.status);
      setError(msg);
      onError?.(msg);
    } catch {
      setError(NETWORK_ERROR);
      onError?.(NETWORK_ERROR);
    } finally {
      setSubmitting(false);
    }
  }

  async function resend() {
    if (resending) return;
    if (!email.trim()) {
      setResendMsg({ ok: false, text: "Enter your email first." });
      return;
    }
    setResendMsg(null);
    setResending(true);
    try {
      const res = await fetch(resendAction, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email }),
      });
      setResendMsg(
        res.ok
          ? { ok: true, text: "A new code is on its way." }
          : { ok: false, text: "Couldn't resend just yet. Wait a bit and try again." },
      );
    } catch {
      setResendMsg({ ok: false, text: NETWORK_ERROR });
    } finally {
      setResending(false);
    }
  }

  if (done) {
    return (
      <main style={s.wrap}>
        <h1 style={s.title}>Email verified</h1>
        <p role="status" style={s.success}>Your email address is confirmed. You're all set.</p>
      </main>
    );
  }

  return (
    <main style={s.wrap}>
      <h1 style={s.title}>{title}</h1>
      <p style={s.subtitle}>Enter the 6-digit code we emailed you.</p>
      <form onSubmit={handle} style={s.form}>
        <label style={s.label}>
          Email
          <input type="email" required value={email} onChange={(e) => setEmail(e.target.value)} style={s.input} autoComplete="email" />
        </label>
        <label style={s.label}>
          Code
          <input
            inputMode="numeric"
            pattern="[0-9]*"
            maxLength={6}
            required
            value={code}
            onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))}
            style={{ ...s.input, letterSpacing: "0.3em", textAlign: "center", fontSize: 20 }}
            autoComplete="one-time-code"
            autoFocus={autoFocusCode}
          />
        </label>
        <button type="submit" disabled={submitting} aria-busy={submitting} style={submitting ? { ...s.button, opacity: 0.7, cursor: "progress" } : s.button}>
          {submitting ? "Verifying…" : "Verify"}
        </button>
        {error && <div role="alert" style={s.error}>{error}</div>}
      </form>
      <p style={s.footer}>
        <button
          type="button"
          onClick={resend}
          disabled={resending}
          style={{ font: "inherit", ...s.link, background: "none", border: "none", cursor: resending ? "progress" : "pointer", padding: 0, opacity: resending ? 0.6 : 1 }}
        >
          {resending ? "Sending…" : "Resend code"}
        </button>
        {/* A failed resend is an error, not a green success message. */}
        {resendMsg && <span role="status" style={resendMsg.ok ? s.success : { ...s.error, fontSize: 14 }}>{resendMsg.text}</span>}
      </p>
    </main>
  );
}
