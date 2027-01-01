// Framework-agnostic user-management flows. Each returns a discriminated result
// and NEVER throws (mirrors the core handleOAuthCallback style). They take the
// D1 db + plain values the site already has (e.g. userId from its own session) —
// NOT a Request. The site owns: HTTP routing, status mapping, session cookie
// issuance, the EmailSender it injects, the D1 binding, and TOKEN_SECRET.

import { hashPassword, verifyPassword } from "../passwords.js";
import { signToken, verifyToken } from "../tokens.js";
import { newUlid, sha256Hex } from "../random.js";
import {
  getUserByEmail,
  getUserById,
  createUser,
  updateUserPasswordHash,
  updateUserName,
  updateUserEmail,
  markEmailVerified,
  deleteUser,
  countAdmins,
  upsertOtp,
  isUniqueViolation,
  getOtp,
  claimOtpAttempt,
  deleteOtp,
  clearOtpCooldown,
} from "./users.js";
import { STAMP_LENGTH } from "./stamp.js";
import { generateOtp, hashOtp, otpHashEquals, OTP_TTL_SECONDS, OTP_MAX_ATTEMPTS, OTP_RESEND_COOLDOWN_SECONDS } from "./otp.js";
import { OAUTH_ONLY_HASH, hasRealPassword, type D1Database, type EmailSender } from "./types.js";
import { passwordResetEmail, verifyEmail as verifyEmailTpl, otpEmail, emailChangeEmail, emailChangedNoticeEmail, type EmailTemplate } from "./email.js";

export type Result<E extends string, T = Record<never, never>> = ({ ok: true } & T) | { ok: false; error: E };

// Optional template-render overrides. A consumer passes one of these to emit
// its own branded HTML; when omitted, the flow uses the built-in template. The
// flow still owns when/whether to send and what URL/code goes in — the override
// only controls the {subject,html,text}.
export type RenderOtp = (args: { code: string; ttlMinutes: number }) => EmailTemplate;
export type RenderReset = (args: { resetUrl: string; ttlHours: number }) => EmailTemplate;
export type RenderEmailChange = (args: { confirmUrl: string; newEmail: string; ttlHours: number }) => EmailTemplate;

/**
 * Same shape the old pattern accepted — local@domain.tld, exactly one "@", no
 * whitespace, a dot inside the domain with something on both sides — checked
 * with plain string operations so the cost is linear in the input (the regex
 * form could backtrack polynomially on crafted input).
 */
function isValidEmail(email: string): boolean {
  if (email.length === 0 || email.length > 254) return false;
  for (let i = 0; i < email.length; i++) {
    const c = email.charCodeAt(i);
    // ASCII whitespace/controls plus the Unicode spaces \s also covers.
    if (c <= 32 || c === 0x7f || c === 0xa0 || c === 0x1680 || (c >= 0x2000 && c <= 0x200a) ||
        c === 0x2028 || c === 0x2029 || c === 0x202f || c === 0x205f || c === 0x3000 || c === 0xfeff) return false;
  }
  const at = email.indexOf("@");
  if (at <= 0 || at !== email.lastIndexOf("@")) return false;
  const domain = email.slice(at + 1);
  const dot = domain.indexOf(".");
  // A dot that is neither the first nor the last character of the domain.
  return dot > 0 && domain.lastIndexOf(".") < domain.length - 1;
}
const MIN_PASSWORD = 8;
const nowSec = () => Math.floor(Date.now() / 1000);
// Flows are handed request fields as they arrive; a missing or non-string one
// (an absent JSON key, a number) must come back as the flow's normal error
// code, never as a TypeError. An unusable email normalizes to "", which no
// account has and which isValidEmail rejects.
const normEmail = (e: unknown) => (typeof e === "string" ? e.trim().toLowerCase() : "");
const passwordOk = (p: unknown): p is string => typeof p === "string" && p.length >= MIN_PASSWORD;

/**
 * Fingerprint bound into emailed links (password reset, email change). Like
 * securityStamp it changes with the password, and it also changes with the
 * account's email: a link is proof of control of the inbox it was sent to (or
 * requested from), so it must stop working once the account has moved to a
 * different address. Otherwise a reset link sitting in the old inbox would
 * still open the account after its owner moved it away from that inbox.
 * Same length as securityStamp, so token subjects keep their shape.
 */
async function linkStamp(user: { password_hash: string; email: string }): Promise<string> {
  return (await sha256Hex(`link|${user.password_hash}|${normEmail(user.email)}`)).slice(0, STAMP_LENGTH);
}

/**
 * True while the current code is still live but its guesses are used up. A new
 * code issued now would inherit the spent budget (see upsertOtp) and be refused
 * on arrival, and would push the lockout further out, so callers hold off
 * until the code expires and the budget starts again.
 */
const otpLockedOut = (otp: { attempts: number; expires_at: number } | null) =>
  !!otp && otp.attempts >= OTP_MAX_ATTEMPTS && otp.expires_at > nowSec();

/**
 * The code just stored never reached the inbox. Left as is it would start the
 * resend cooldown, so the retry would be told "sent" (or "cooldown") with no
 * email on its way. Lift the cooldown for that code only: the guesses already
 * spent still count, and a code a concurrent request stored and delivered is
 * not touched. Best-effort, so the caller still reports send_failed.
 */
async function allowRetryAfterFailedSend(db: D1Database, email: string, codeHash: string): Promise<void> {
  try {
    await clearOtpCooldown(db, email, codeHash);
  } catch {
    // the send failure is what the caller needs to hear about
  }
}

/**
 * Make the token `resetPassword` accepts, for a site that sends the link itself
 * (an admin "force reset", say) instead of calling requestPasswordReset. Use
 * this rather than signing your own: what the token is bound to is internal to
 * the package and has changed before. `user` is the account's current row; the
 * link must only go to that account's own email address. Default lifetime 1h.
 *
 * Unlike the flows, it throws on a missing secret or an invalid lifetime.
 */
export async function createPasswordResetToken(
  user: { id: string; email: string; password_hash: string },
  args: { secret: string; ttlSeconds?: number },
): Promise<string> {
  return signToken(args.secret, `${user.id}:${await linkStamp(user)}`, "password_reset", args.ttlSeconds ?? 60 * 60);
}

// ---- signup + OTP verification --------------------------------------------

export async function signup(
  db: D1Database,
  args: { email: string; password: string; secret: string; sendEmail: EmailSender; appName?: string; otpTtlSeconds?: number; newUserId?: () => string; renderOtp?: RenderOtp },
): Promise<Result<"invalid_email" | "weak_password" | "send_failed", { status: "pending_verification" }>> {
  const email = normEmail(args.email);
  if (!isValidEmail(email)) return { ok: false, error: "invalid_email" };
  if (!passwordOk(args.password)) return { ok: false, error: "weak_password" };

  const existing = await getUserByEmail(db, email);
  const hash = await hashPassword(args.password);
  let pending: string | null = null;
  if (existing) {
    // Never overwrite an existing account's password here: anyone can call
    // signup with someone else's email. For a still-unverified account the new
    // password is held with the code and applied only when the code is
    // verified, which proves the caller controls the inbox. Re-sends respect
    // the resend cooldown so this can't flood the inbox. Same 202 either way,
    // so it doesn't reveal whether the account exists.
    const current = await getOtp(db, email);
    const cooldown = OTP_RESEND_COOLDOWN_SECONDS;
    if (current && nowSec() - current.created_at < cooldown) return { ok: true, status: "pending_verification" };
    // Guesses used up: a fresh code would be refused anyway (see otpLockedOut).
    if (otpLockedOut(current)) return { ok: true, status: "pending_verification" };
    if (existing.email_verified !== 1) pending = hash;
  } else {
    const id = (args.newUserId ?? newUlid)();
    try {
      await createUser(db, { id, email, passwordHash: hash });
    } catch (e) {
      // Two signups for the same new address raced and the other one created
      // the row first. It is also sending the code, so answer exactly as for
      // any existing account instead of surfacing a raw UNIQUE error.
      if (isUniqueViolation(e)) return { ok: true, status: "pending_verification" };
      throw e;
    }
  }

  const code = generateOtp();
  const ttl = args.otpTtlSeconds ?? OTP_TTL_SECONDS;
  const codeHash = await hashOtp(code, args.secret);
  await upsertOtp(db, email, codeHash, nowSec() + ttl, pending);
  const ttlMinutes = Math.round(ttl / 60);
  try {
    const tpl = args.renderOtp?.({ code, ttlMinutes }) ?? otpEmail({ code, ttlMinutes, appName: args.appName });
    await args.sendEmail({ to: email, ...tpl });
  } catch {
    await allowRetryAfterFailedSend(db, email, codeHash);
    return { ok: false, error: "send_failed" };
  }
  return { ok: true, status: "pending_verification" };
}

/**
 * Verify the emailed code and mark the account verified.
 *
 * `password` (optional, recommended): the password typed by the person
 * entering the code. When given, a still-unverified account is set to THIS
 * password on success, and any password left pending by a `signup` call is
 * ignored. The code proves control of the inbox, but anyone can call `signup`
 * for an address; passing the password here means the inbox owner — not the
 * most recent signup caller — decides the account's password. It never changes
 * the password of an already-verified account.
 *
 * `unverifiedOnly` (optional, default false): refuse a code for an account that
 * is already verified, with the same `invalid_code` as a wrong code. `signup`
 * emails a code to any address, registered or not (so its answer doesn't
 * reveal which), and by default a correct code succeeds here for a verified
 * account too. A site that signs the user in on success therefore accepts the
 * 6-digit code in place of the password. Set this on sites where a password
 * (or OAuth) should be the only way into an existing account.
 */
export async function verifyOtp(
  db: D1Database,
  args: { email: string; code: string; secret: string; password?: string; unverifiedOnly?: boolean },
): Promise<Result<"too_many_attempts" | "invalid_code" | "weak_password", { userId: string; email: string }>> {
  // Checked before anything else so it reveals nothing about the account and
  // doesn't spend a guess.
  if (args.password !== undefined && !passwordOk(args.password)) {
    return { ok: false, error: "weak_password" };
  }
  // One error for "no such account", "no code", "expired" and "wrong code", so
  // the response doesn't reveal whether an account exists.
  const email = normEmail(args.email);
  // No code at all can't be right; don't spend one of the account's guesses on it.
  if (typeof args.code !== "string" && typeof args.code !== "number") return { ok: false, error: "invalid_code" };
  const user = await getUserByEmail(db, email);
  if (!user) return { ok: false, error: "invalid_code" };
  const otp = await getOtp(db, email);
  if (!otp || otp.expires_at < nowSec()) return { ok: false, error: "invalid_code" };

  // Spend the guess before comparing, atomically, so parallel requests can't
  // all pass a "fewer than N attempts" check.
  if (!(await claimOtpAttempt(db, email, OTP_MAX_ATTEMPTS))) return { ok: false, error: "too_many_attempts" };

  // Codes get pasted with stray spaces ("123 456", trailing newline); only the
  // digits are part of the code.
  // A code sent as a JSON number has lost its leading zeros ("012345" → 12345).
  const typed = typeof args.code === "number" ? String(args.code).padStart(6, "0") : String(args.code);
  const candidate = await hashOtp(typed.replace(/\s/g, ""), args.secret);
  if (!otpHashEquals(candidate, otp.code_hash)) return { ok: false, error: "invalid_code" };
  // Checked only after the guess is spent and compared, so the answer (and how
  // long it takes) is the same as for a wrong code.
  if (args.unverifiedOnly === true && user.email_verified === 1) return { ok: false, error: "invalid_code" };

  // The password chosen at a re-signup of an unverified account takes effect
  // only now that the caller has proved they control the inbox.
  if (user.email_verified !== 1) {
    if (args.password !== undefined) {
      // The verifier's own password wins over anything a signup call left behind.
      await updateUserPasswordHash(db, user.id, await hashPassword(args.password));
    } else if (otp.pending_password_hash) {
      await updateUserPasswordHash(db, user.id, otp.pending_password_hash);
    }
  }
  await markEmailVerified(db, user.id);
  await deleteOtp(db, email);
  return { ok: true, userId: user.id, email: user.email };
}

export async function resendOtp(
  db: D1Database,
  args: { email: string; secret: string; sendEmail: EmailSender; appName?: string; otpTtlSeconds?: number; cooldownSeconds?: number; renderOtp?: RenderOtp },
): Promise<Result<"no_account" | "cooldown" | "send_failed", { status: "sent" }>> {
  const email = normEmail(args.email);
  const user = await getUserByEmail(db, email);
  if (!user) return { ok: false, error: "no_account" };
  const existing = await getOtp(db, email);
  const cooldown = args.cooldownSeconds ?? OTP_RESEND_COOLDOWN_SECONDS;
  if (existing && nowSec() - existing.created_at < cooldown) return { ok: false, error: "cooldown" };
  // Guesses used up on the live code: sending another now would deliver a code
  // that is refused on arrival and extend the lockout with every resend. Report
  // it as a cooldown; once the current code expires a resend starts a new budget.
  if (otpLockedOut(existing)) return { ok: false, error: "cooldown" };

  const code = generateOtp();
  const ttl = args.otpTtlSeconds ?? OTP_TTL_SECONDS;
  // A resend clears any password a re-signup left pending. Anyone can call
  // signup for an unverified address, so a pending password may be a third
  // party's; keeping it across a resend would let the inbox owner's "resend" +
  // code apply it. The account keeps its original signup password instead. Sites
  // that want the verifier's chosen password applied should pass `password` to
  // verifyOtp (the inbox owner decides; nothing pending is used).
  const codeHash = await hashOtp(code, args.secret);
  await upsertOtp(db, email, codeHash, nowSec() + ttl, null);
  const ttlMinutes = Math.round(ttl / 60);
  try {
    const tpl = args.renderOtp?.({ code, ttlMinutes }) ?? otpEmail({ code, ttlMinutes, appName: args.appName });
    await args.sendEmail({ to: email, ...tpl });
  } catch {
    await allowRetryAfterFailedSend(db, email, codeHash);
    return { ok: false, error: "send_failed" };
  }
  return { ok: true, status: "sent" };
}

// ---- password reset --------------------------------------------------------

/**
 * Always returns { ok: true } regardless of whether the email exists, to avoid
 * account enumeration, and swallows send errors for the same reason.
 *
 * `waitUntil` (optional, recommended on Workers): pass `ctx.waitUntil.bind(ctx)`.
 * Sending the email takes far longer than finding no account, so when the send
 * is awaited the response time tells a caller whether the address is
 * registered. With `waitUntil` the email is sent after the function returns,
 * and both cases answer after the same single lookup.
 *
 * `onError` (optional): called with whatever went wrong while building or
 * sending the email (the caller still gets { ok: true }). Use it to log, e.g.
 * `onError: (e) => console.error("reset email failed", e)`.
 */
export async function requestPasswordReset(
  db: D1Database,
  args: { email: string; secret: string; sendEmail: EmailSender; appUrl: string; resetPath?: string; ttlSeconds?: number; appName?: string; renderReset?: RenderReset; waitUntil?: (promise: Promise<unknown>) => void; onError?: (error: unknown) => void },
): Promise<{ ok: true }> {
  const email = normEmail(args.email);
  const user = await getUserByEmail(db, email);
  if (user) {
    // A logger that throws or rejects must not change the answer either.
    const report = async (e: unknown) => {
      try {
        await args.onError?.(e);
      } catch {
        // ignore
      }
    };
    const send = async () => {
      // Everything in here runs only when the account exists, so nothing in it
      // may throw: an error (a missing secret or appUrl, a failing template)
      // would turn into a 500 for registered addresses only.
      try {
        const ttl = args.ttlSeconds ?? 60 * 60; // 1h
        // Binding the link stamp makes the link single-use: once the password
        // changes (by this link or any other way) the stamp changes and the link
        // dies. It dies the same way if the account's email changes.
        const token = await createPasswordResetToken(user, { secret: args.secret, ttlSeconds: ttl });
        const path = args.resetPath ?? "/reset";
        const resetUrl = `${args.appUrl.replace(/\/$/, "")}${path}?token=${encodeURIComponent(token)}`;
        const ttlHours = Math.max(1, Math.round(ttl / 3600));
        const tpl = args.renderReset?.({ resetUrl, ttlHours }) ?? passwordResetEmail({ resetUrl, ttlHours, appName: args.appName });
        await args.sendEmail({ to: email, ...tpl });
      } catch (e) {
        // Swallow — never reveal send success/failure. Report it where the
        // site's logs can see it, since a misconfiguration is otherwise silent.
        await report(e);
      }
    };
    if (typeof args.waitUntil === "function") {
      // Deferred: nothing that happens in the background (a send failure, a
      // misconfigured secret) may surface as an unhandled rejection. send()
      // never rejects.
      const sending = send();
      try {
        args.waitUntil(sending);
      } catch (e) {
        // e.g. ctx.waitUntil passed without .bind(ctx). Still only reached for
        // a registered address, so finish the send here rather than throw.
        await report(e);
        await sending;
      }
    } else {
      await send();
    }
  }
  return { ok: true };
}

export async function resetPassword(
  db: D1Database,
  args: { token: string; newPassword: string; secret: string },
): Promise<Result<"invalid_token" | "weak_password", { userId: string }>> {
  if (!passwordOk(args.newPassword)) return { ok: false, error: "weak_password" };
  const subject = await verifyToken(args.secret, args.token, "password_reset");
  if (!subject) return { ok: false, error: "invalid_token" };
  const idx = subject.lastIndexOf(":");
  if (idx < 0) return { ok: false, error: "invalid_token" };
  const userId = subject.slice(0, idx);
  const user = await getUserById(db, userId);
  if (!user || (await linkStamp(user)) !== subject.slice(idx + 1)) return { ok: false, error: "invalid_token" };
  await updateUserPasswordHash(db, userId, await hashPassword(args.newPassword));
  // The link was only ever sent to the account's address, so using it proves
  // control of that inbox — the same proof a verification code gives. Mark the
  // email verified and drop any outstanding code: a password left pending by
  // someone's earlier signup call must never be applied over this one.
  if (user.email_verified !== 1) await markEmailVerified(db, userId);
  await deleteOtp(db, normEmail(user.email));
  return { ok: true, userId };
}

// ---- logged-in account changes --------------------------------------------

export async function changePassword(
  db: D1Database,
  args: { userId: string; currentPassword?: string; newPassword: string },
): Promise<Result<"not_found" | "current_password_required" | "invalid_credentials" | "weak_password">> {
  if (!passwordOk(args.newPassword)) return { ok: false, error: "weak_password" };
  const user = await getUserById(db, args.userId);
  if (!user) return { ok: false, error: "not_found" };

  if (hasRealPassword(user)) {
    if (!args.currentPassword) return { ok: false, error: "current_password_required" };
    if (!(await verifyPassword(args.currentPassword, user.password_hash))) {
      return { ok: false, error: "invalid_credentials" };
    }
  }
  // OAuth-only accounts set their first password without a current one (they're
  // already authenticated via the session the site issued at OAuth login).
  await updateUserPasswordHash(db, user.id, await hashPassword(args.newPassword));
  // Drop any outstanding code so a password left pending by an earlier signup
  // call can't later replace the one just chosen. (An unverified user simply
  // requests a fresh code to verify.)
  await deleteOtp(db, normEmail(user.email));
  return { ok: true };
}

export async function changeUsername(
  db: D1Database,
  args: { userId: string; name: string | null },
): Promise<Result<"not_found">> {
  const user = await getUserById(db, args.userId);
  if (!user) return { ok: false, error: "not_found" };
  await updateUserName(db, user.id, args.name);
  return { ok: true };
}

// ---- self-service email change (token-verified, no admin) ------------------

/**
 * Start an email change: emails a confirm link to the NEW address.
 *
 * `currentPassword` (optional, recommended): re-authenticate the change. An
 * email change followed by a password reset hands over the whole account, so a
 * borrowed or stolen session alone should not be enough to start one. When
 * passed, it must match for accounts that have a password (OAuth-only accounts
 * have none to check); when omitted, behaviour is as before.
 */
export async function requestEmailChange(
  db: D1Database,
  args: { userId: string; newEmail: string; secret: string; sendEmail: EmailSender; appUrl: string; confirmPath?: string; ttlSeconds?: number; appName?: string; renderEmailChange?: RenderEmailChange; currentPassword?: string },
): Promise<Result<"not_found" | "invalid_email" | "same_as_current" | "email_taken" | "send_failed" | "invalid_credentials", { status: "sent" }>> {
  const newEmail = normEmail(args.newEmail);
  if (!isValidEmail(newEmail)) return { ok: false, error: "invalid_email" };
  const user = await getUserById(db, args.userId);
  if (!user) return { ok: false, error: "not_found" };
  if (args.currentPassword !== undefined && hasRealPassword(user)) {
    if (!(await verifyPassword(String(args.currentPassword), user.password_hash))) {
      return { ok: false, error: "invalid_credentials" };
    }
  }
  if (normEmail(user.email) === newEmail) return { ok: false, error: "same_as_current" };
  const taken = await getUserByEmail(db, newEmail);
  if (taken) return { ok: false, error: "email_taken" };

  const ttl = args.ttlSeconds ?? 60 * 60;
  // Subject binds BOTH the userId and the target email so the confirm link
  // can't be retargeted to a different address.
  // Also bind the link stamp, so the link dies if the password changes, and
  // once the email has changed (by this link or another). The stamp is a
  // function of (password, email) only, so a link does come back to life if
  // the account returns to this exact email with the same password before the
  // link expires; closing that too would need a per-user counter column.
  // Building the link is inside the try as well: a missing secret or appUrl, or
  // a template that throws, is a failed send, not an exception (flows never throw).
  try {
    const token = await signToken(args.secret, `${user.id}:${await linkStamp(user)}:${newEmail}`, "email_change", ttl);
    const path = args.confirmPath ?? "/confirm-email";
    const confirmUrl = `${args.appUrl.replace(/\/$/, "")}${path}?token=${encodeURIComponent(token)}`;
    const ttlHours = Math.max(1, Math.round(ttl / 3600));
    const tpl = args.renderEmailChange?.({ confirmUrl, newEmail, ttlHours }) ?? emailChangeEmail({ confirmUrl, newEmail, ttlHours, appName: args.appName });
    await args.sendEmail({ to: newEmail, ...tpl }); // sent to the NEW address — proves control
  } catch {
    return { ok: false, error: "send_failed" };
  }
  return { ok: true, status: "sent" };
}

/**
 * Complete an email change from the confirm link.
 *
 * Pass `sendEmail` to also notify the OLD address that the account's email was
 * changed (best-effort; a failed send never fails the change). That notice is
 * how an owner finds out about a change they didn't make.
 */
export async function confirmEmailChange(
  db: D1Database,
  args: { token: string; secret: string; sendEmail?: EmailSender; appName?: string },
): Promise<Result<"invalid_token" | "email_taken", { userId: string; email: string }>> {
  const subject = await verifyToken(args.secret, args.token, "email_change");
  if (!subject) return { ok: false, error: "invalid_token" };
  // The subject is "<userId>:<stamp>:<newEmail>". Ids from a site's own
  // newUserId may contain ":" (and so may an email's local part), so don't
  // split on the first colon: the stamp is always STAMP_LENGTH characters
  // between two colons, and the signed subject only verifies for the split
  // whose user exists and whose current stamp matches.
  let user: Awaited<ReturnType<typeof getUserById>> = null;
  let newEmail = "";
  let lookups = 0;
  for (let i = subject.indexOf(":"); i > 0 && lookups < 8; i = subject.indexOf(":", i + 1)) {
    const end = i + 1 + STAMP_LENGTH;
    if (subject.charAt(end) !== ":" || end + 1 >= subject.length) continue;
    lookups++;
    const candidate = await getUserById(db, subject.slice(0, i));
    if (candidate && (await linkStamp(candidate)) === subject.slice(i + 1, end)) {
      user = candidate;
      newEmail = subject.slice(end + 1);
      break;
    }
  }
  if (!user) return { ok: false, error: "invalid_token" };
  const userId = user.id;
  const oldEmail = user.email;
  const res = await updateUserEmail(db, userId, newEmail);
  if (!res.ok) return { ok: false, error: "email_taken" };
  // A newly confirmed email is verified by definition.
  await markEmailVerified(db, userId);
  await deleteOtp(db, normEmail(oldEmail)); // nothing stays keyed to the address this account left
  if (args.sendEmail && normEmail(oldEmail) !== normEmail(newEmail)) {
    try {
      await args.sendEmail({ to: oldEmail, ...emailChangedNoticeEmail({ newEmail, appName: args.appName }) });
    } catch {
      // best-effort
    }
  }
  return { ok: true, userId, email: newEmail };
}

// ---- account removal -------------------------------------------------------

export async function removeUser(
  db: D1Database,
  args: { userId: string; currentPassword?: string; confirmPhrase?: string; protectLastAdmin?: boolean; sendEmail?: EmailSender; appName?: string },
): Promise<Result<"not_found" | "last_admin" | "password_required" | "invalid_credentials" | "confirm_required", { status: "deleted" }>> {
  const user = await getUserById(db, args.userId);
  if (!user) return { ok: false, error: "not_found" };

  // Require an explicit confirm phrase as a deliberate guard. An account with
  // no password (OAuth-only) has nothing else to prove intent, so for those
  // the phrase is mandatory, not merely checked when supplied.
  const phraseOk = typeof args.confirmPhrase === "string" && args.confirmPhrase.trim().toLowerCase() === "delete my account";
  if (args.confirmPhrase !== undefined && !phraseOk) return { ok: false, error: "confirm_required" };
  if (!hasRealPassword(user) && !phraseOk) return { ok: false, error: "confirm_required" };

  if (hasRealPassword(user)) {
    if (!args.currentPassword) return { ok: false, error: "password_required" };
    if (!(await verifyPassword(args.currentPassword, user.password_hash))) {
      return { ok: false, error: "invalid_credentials" };
    }
  }

  const protect = args.protectLastAdmin ?? true;
  if (protect && user.is_admin === 1 && (await countAdmins(db)) <= 1) {
    return { ok: false, error: "last_admin" };
  }

  await deleteUser(db, user.id);
  // Drop any outstanding code (and the password pending with it) so nothing
  // tied to the deleted account lingers for a later signup with this address.
  await deleteOtp(db, normEmail(user.email));
  if (args.sendEmail) {
    const { accountDeletedEmail } = await import("./email.js");
    const tpl = accountDeletedEmail({ appName: args.appName });
    try {
      await args.sendEmail({ to: user.email, ...tpl });
    } catch {
      // best-effort
    }
  }
  return { ok: true, status: "deleted" };
}

export { OAUTH_ONLY_HASH, hasRealPassword };
