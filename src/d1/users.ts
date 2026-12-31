// D1 data layer for the canonical users / oauth_identities / otp_codes tables
// (see schema.sql). Lifted and generalized from shiptrack's lib/db.ts — same
// parameterized-SQL discipline, with watch/* and resend_api_key dropped.
//
// Every function takes the D1Database as its first arg; the site owns the
// binding (env.DB). All timestamps are epoch SECONDS.

import type { D1Database } from "@cloudflare/workers-types";
import type { UserRow, ListedUser, OtpRow } from "./types.js";

const nowSec = () => Math.floor(Date.now() / 1000);

/** True for the error D1/SQLite raises when an INSERT/UPDATE hits a UNIQUE index. */
export function isUniqueViolation(e: unknown): boolean {
  const msg = String((e as Error | null)?.message ?? e).toLowerCase();
  return msg.includes("unique constraint");
}

// ---- users -----------------------------------------------------------------

export async function getUserByEmail(db: D1Database, email: string): Promise<UserRow | null> {
  const row = await db.prepare(`SELECT * FROM users WHERE email = ?`).bind(email).first<UserRow>();
  return row ?? null;
}

export async function getUserById(db: D1Database, id: string): Promise<UserRow | null> {
  const row = await db.prepare(`SELECT * FROM users WHERE id = ?`).bind(id).first<UserRow>();
  return row ?? null;
}

export async function createUser(
  db: D1Database,
  u: { id: string; email: string; passwordHash: string; name?: string | null; isAdmin?: boolean; emailVerified?: boolean },
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO users (id, email, password_hash, email_verified, is_admin, name, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      u.id,
      u.email,
      u.passwordHash,
      u.emailVerified ? 1 : 0,
      u.isAdmin ? 1 : 0,
      typeof u.name === "string" ? u.name.trim().slice(0, 80) || null : null,
      nowSec(),
    )
    .run();
}

export async function markEmailVerified(db: D1Database, userId: string): Promise<void> {
  await db.prepare(`UPDATE users SET email_verified = 1 WHERE id = ?`).bind(userId).run();
}

export async function updateUserName(db: D1Database, userId: string, name: string | null): Promise<void> {
  // A non-string name (a number or object from a JSON body) is stored as no name.
  const cleaned = typeof name === "string" ? name.trim().slice(0, 80) : "";
  await db.prepare(`UPDATE users SET name = ? WHERE id = ?`).bind(cleaned || null, userId).run();
}

export async function updateUserPasswordHash(db: D1Database, userId: string, passwordHash: string): Promise<void> {
  await db.prepare(`UPDATE users SET password_hash = ? WHERE id = ?`).bind(passwordHash, userId).run();
}

/** Change email, with a friendly conflict result instead of a raw UNIQUE error. */
export async function updateUserEmail(
  db: D1Database,
  userId: string,
  newEmail: string,
): Promise<{ ok: boolean; conflict?: boolean }> {
  const existing = await db
    .prepare(`SELECT id FROM users WHERE email = ? AND id != ?`)
    .bind(newEmail, userId)
    .first<{ id: string }>();
  if (existing) return { ok: false, conflict: true };
  try {
    await db.prepare(`UPDATE users SET email = ? WHERE id = ?`).bind(newEmail, userId).run();
  } catch (e) {
    // Another request took the address between the check and the update: the
    // UNIQUE index is the real guard, so report it as the same friendly conflict.
    if (isUniqueViolation(e)) return { ok: false, conflict: true };
    throw e;
  }
  return { ok: true };
}

export async function setUserAdmin(db: D1Database, userId: string, isAdmin: boolean): Promise<void> {
  await db.prepare(`UPDATE users SET is_admin = ? WHERE id = ?`).bind(isAdmin ? 1 : 0, userId).run();
}

export async function deleteUser(db: D1Database, userId: string): Promise<void> {
  // D1 doesn't guarantee PRAGMA foreign_keys per connection, so clean up the
  // dependent rows explicitly rather than relying on ON DELETE CASCADE.
  await db.prepare(`DELETE FROM oauth_identities WHERE user_id = ?`).bind(userId).run();
  await db.prepare(`DELETE FROM users WHERE id = ?`).bind(userId).run();
}

export async function listUsers(db: D1Database): Promise<ListedUser[]> {
  const res = await db
    .prepare(
      `SELECT id, email, email_verified, is_admin, name, created_at
       FROM users ORDER BY created_at DESC`,
    )
    .all<ListedUser>();
  return res.results ?? [];
}

export async function countAdmins(db: D1Database): Promise<number> {
  const row = await db.prepare(`SELECT COUNT(*) AS n FROM users WHERE is_admin = 1`).first<{ n: number }>();
  return row?.n ?? 0;
}

export async function listAdminEmails(db: D1Database): Promise<string[]> {
  const res = await db
    .prepare(`SELECT email FROM users WHERE is_admin = 1 AND email_verified = 1`)
    .all<{ email: string }>();
  return (res.results ?? []).map((r) => r.email);
}

// ---- oauth identities ------------------------------------------------------

export async function getUserByOAuthIdentity(
  db: D1Database,
  provider: string,
  providerUserId: string,
): Promise<UserRow | null> {
  const row = await db
    .prepare(
      `SELECT u.* FROM users u
       JOIN oauth_identities oi ON oi.user_id = u.id
       WHERE oi.provider = ? AND oi.provider_user_id = ?`,
    )
    .bind(provider, providerUserId)
    .first<UserRow>();
  return row ?? null;
}

export async function linkOAuthIdentity(
  db: D1Database,
  args: { provider: string; providerUserId: string; userId: string; email?: string | null },
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO oauth_identities (provider, provider_user_id, user_id, email, created_at)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(provider, provider_user_id) DO UPDATE SET user_id = excluded.user_id, email = excluded.email`,
    )
    .bind(args.provider, args.providerUserId, args.userId, args.email ?? null, nowSec())
    .run();
}

// ---- otp codes -------------------------------------------------------------

// Databases created before 0.6.0 lack otp_codes.pending_password_hash. A site
// upgrading the package shouldn't have to run a migration first, so when the
// insert fails because that column is missing, add it and try once more. This
// is decided per statement from the database's own answer rather than by a
// "checked once" flag: a flag is shared by every database a Worker talks to,
// and it cost each fresh isolate an ALTER TABLE that failed.
function isMissingPendingColumn(e: unknown): boolean {
  return String((e as Error | null)?.message ?? e).toLowerCase().includes("pending_password_hash");
}

async function addPendingColumn(db: D1Database): Promise<void> {
  try {
    await db.prepare(`ALTER TABLE otp_codes ADD COLUMN pending_password_hash TEXT`).run();
  } catch (e) {
    // "duplicate column" means another request added it first.
    if (!String((e as Error | null)?.message ?? e).toLowerCase().includes("duplicate column")) throw e;
  }
}

/**
 * Issue (or re-issue) the code for an email.
 *
 * Re-issuing keeps the failed-attempt count while the previous code is still
 * live, so sending a fresh code can't be used to reset the guess budget and
 * brute-force a 6-digit code. Once the previous code has expired the count
 * starts again from zero.
 *
 * `pendingPasswordHash` is the password chosen at signup, applied only when the
 * code is verified (see flows.signup). Pass null to leave none pending.
 *
 * `keepPending` re-issues the code WITHOUT touching whatever password is
 * already pending (the `pendingPasswordHash` argument is then ignored).
 * `resendOtp` deliberately does NOT use it: anyone can call `signup` for an
 * unverified address, so a pending password may be a third party's, and a
 * resend clears it. Use `keepPending` only when the caller knows the pending
 * password is the inbox owner's; the safe way to apply the verifier's own
 * password is `verifyOtp({ password })`.
 */
export async function upsertOtp(
  db: D1Database,
  email: string,
  codeHash: string,
  expiresAt: number,
  pendingPasswordHash: string | null = null,
  keepPending: boolean = false,
): Promise<void> {
  const now = nowSec();
  const upsert = () =>
    db
      .prepare(
        `INSERT INTO otp_codes (email, code_hash, expires_at, attempts, created_at, pending_password_hash)
         VALUES (?, ?, ?, 0, ?, ?)
         ON CONFLICT(email) DO UPDATE SET
           code_hash = excluded.code_hash,
           attempts = CASE WHEN otp_codes.expires_at > ? THEN otp_codes.attempts ELSE 0 END,
           expires_at = excluded.expires_at,
           created_at = excluded.created_at,
           pending_password_hash = CASE WHEN ? = 1 THEN otp_codes.pending_password_hash ELSE excluded.pending_password_hash END`,
      )
      .bind(email, codeHash, expiresAt, now, keepPending ? null : pendingPasswordHash, now, keepPending ? 1 : 0)
      .run();
  try {
    await upsert();
  } catch (e) {
    if (!isMissingPendingColumn(e)) throw e;
    await addPendingColumn(db);
    await upsert();
  }
}

export async function getOtp(db: D1Database, email: string): Promise<OtpRow | null> {
  const row = await db.prepare(`SELECT * FROM otp_codes WHERE email = ?`).bind(email).first<OtpRow>();
  return row ?? null;
}

export async function incrementOtpAttempts(db: D1Database, email: string): Promise<void> {
  await db.prepare(`UPDATE otp_codes SET attempts = attempts + 1 WHERE email = ?`).bind(email).run();
}

/**
 * Atomically spend one guess. Returns true if a guess was available (and is now
 * used up), false if the cap is already reached. Doing the increment BEFORE
 * comparing the code means parallel guesses can't all slip through the
 * check-then-increment race.
 */
export async function claimOtpAttempt(db: D1Database, email: string, maxAttempts: number): Promise<boolean> {
  const res = await db
    .prepare(`UPDATE otp_codes SET attempts = attempts + 1 WHERE email = ? AND attempts < ?`)
    .bind(email, maxAttempts)
    .run();
  return (res.meta?.changes ?? 0) > 0;
}

/**
 * Lift the resend cooldown for one specific code (matched by its hash) without
 * touching its guess count, expiry or pending password. Used when the email
 * carrying that code failed to send: a retry must be allowed straight away, but
 * the spent guesses still count, and a newer code stored by a concurrent
 * request is left alone.
 */
export async function clearOtpCooldown(db: D1Database, email: string, codeHash: string): Promise<void> {
  await db.prepare(`UPDATE otp_codes SET created_at = 0 WHERE email = ? AND code_hash = ?`).bind(email, codeHash).run();
}

export async function deleteOtp(db: D1Database, email: string): Promise<void> {
  await db.prepare(`DELETE FROM otp_codes WHERE email = ?`).bind(email).run();
}
