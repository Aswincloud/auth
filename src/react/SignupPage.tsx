// Framework-agnostic "create account" page. POSTs { email, password } to your
// endpoint (→ signup flow), then shows VerifyEmailPage for the emailed code.
//
// The password chosen here is kept in memory and handed to VerifyEmailPage, so
// it is POSTed again with the code ({ email, code, password }) and your verify
// endpoint can pass it to verifyOtp. That is the recommended wiring: the person
// who enters the code decides the account's password. It is never put in the
// URL or in storage. No next/*.

import { useState, type FormEvent, type ReactNode } from "react";
import { defaultAuthStyles, type AuthPageStyles } from "./styles.js";
import { NETWORK_ERROR } from "./messages.js";
import { VerifyEmailPage } from "./VerifyEmailPage.js";

export interface SignupPageProps {
  /** Endpoint the form POSTs { email, password } to. Default "/api/auth/signup". */
  action?: string;
  /** Endpoint the code step POSTs { email, code, password } to. Default "/api/auth/verify". */
  verifyAction?: string;
  /** Endpoint the code step POSTs { email } to for a resend. Default "/api/auth/resend-otp". */
  resendAction?: string;
  title?: string;
  subtitle?: string;
  /** Title of the code step. Default "Verify your email". */
  verifyTitle?: string;
  /** href for the "Sign in" link. Omit to hide. */
  loginHref?: string;
  /** Where to go once the email is verified (e.g. "/dashboard"). */
  nextHref?: string;
  /** Minimum password length enforced in the form. Default 8, the signup flow's minimum. */
  minPasswordLength?: number;
  /** Slot above the form, e.g. SSO buttons + an "or" divider. */
  ssoSlot?: ReactNode;
  /** Called when the signup request succeeded and the code step is shown. */
  onPending?: (email: string) => void;
  /** Called once the code is verified (before any nextHref redirect). */
  onSuccess?: () => void;
  onError?: (message: string) => void;
  /** Map the signup endpoint's error code to a user-facing message. */
  mapError?: (error: string | undefined, status: number) => string;
  /** Map the verify endpoint's error code to a user-facing message. */
  mapVerifyError?: (error: string | undefined, status: number) => string;
  styles?: AuthPageStyles;
}

function defaultMapError(error: string | undefined, status: number): string {
  if (error === "invalid_email") return "Enter a valid email address.";
  if (error === "weak_password") return "Password must be at least 8 characters.";
  if (error === "send_failed") return "We couldn't send the verification email. Try again in a moment.";
  if (status === 429) return "Too many attempts. Wait a moment and try again.";
  return "Couldn't create the account. Try again.";
}

export function SignupPage({
  action = "/api/auth/signup",
  verifyAction,
  resendAction,
  title = "Create your account",
  subtitle,
  verifyTitle,
  loginHref,
  nextHref,
  minPasswordLength = 8,
  ssoSlot,
  onPending,
  onSuccess,
  onError,
  mapError = defaultMapError,
  mapVerifyError,
  styles,
}: SignupPageProps) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const s = { ...defaultAuthStyles, ...(styles ?? {}) } as Required<AuthPageStyles>;

  async function handle(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const res = await fetch(action, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password }),
      });
      if (res.ok) {
        setPending(true);
        onPending?.(email);
        return;
      }
      const body = (await res.json().catch(() => null)) as { error?: unknown } | null;
      // Only a string is an error code; anything else gets the generic message.
      const msg = mapError(typeof body?.error === "string" ? body.error : undefined, res.status);
      setError(msg);
      onError?.(msg);
    } catch {
      setError(NETWORK_ERROR);
      onError?.(NETWORK_ERROR);
    } finally {
      setSubmitting(false);
    }
  }

  if (pending) {
    return (
      <VerifyEmailPage
        action={verifyAction}
        resendAction={resendAction}
        email={email}
        password={password}
        title={verifyTitle}
        autoFocusCode
        nextHref={nextHref}
        onSuccess={onSuccess}
        onError={onError}
        mapError={mapVerifyError}
        styles={styles}
      />
    );
  }

  return (
    <main style={s.wrap}>
      {/* With no subtitle the title would sit 6px above the form; give it the subtitle's gap. */}
      <h1 style={subtitle ? s.title : { ...s.title, marginBottom: styles?.title?.marginBottom ?? 28 }}>{title}</h1>
      {subtitle && <p style={s.subtitle}>{subtitle}</p>}
      {ssoSlot}
      <form onSubmit={handle} style={s.form}>
        <label style={s.label}>
          Email
          <input type="email" required value={email} onChange={(e) => setEmail(e.target.value)} style={s.input} autoComplete="email" />
        </label>
        <label style={s.label}>
          Password
          <input
            type="password"
            required
            minLength={minPasswordLength}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            style={s.input}
            autoComplete="new-password"
          />
          <span>At least {minPasswordLength} characters.</span>
        </label>
        <button type="submit" disabled={submitting} aria-busy={submitting} style={submitting ? { ...s.button, opacity: 0.7, cursor: "progress" } : s.button}>
          {submitting ? "Creating account…" : "Create account"}
        </button>
        {error && <div role="alert" style={s.error}>{error}</div>}
      </form>
      {loginHref && (
        <p style={s.footer}>
          <span>Already have an account?</span>
          <a href={loginHref} style={s.link}>Sign in</a>
        </p>
      )}
    </main>
  );
}
