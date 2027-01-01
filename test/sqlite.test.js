// Runs the D1 flows against REAL SQLite (node:sqlite) with the shipped
// schema.sql. The in-memory fake in fake-d1.js matches on query substrings and
// never parses SQL, so this is what proves the statements, the bind order and
// the UNIQUE / ON CONFLICT behaviour are right. Skipped where node:sqlite is
// not available (Node < 22.5).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import {
  signup, verifyOtp, resendOtp, getOtp, getUserById, createUser, updateUserEmail,
  removeUser, requestPasswordReset, resetPassword, linkOAuthIdentity, getUserByOAuthIdentity,
  listUsers, countAdmins,
} from "../dist/d1/index.js";
import { verifyPassword } from "../dist/index.js";

let DatabaseSync = null;
try {
  ({ DatabaseSync } = await import("node:sqlite"));
} catch {
  // not available on this Node
}
const skip = DatabaseSync ? false : "node:sqlite not available";

// The slice of the D1 API the package uses, over node:sqlite.
function makeDb() {
  const sdb = new DatabaseSync(":memory:");
  sdb.exec(readFileSync(new URL("../schema.sql", import.meta.url), "utf8"));
  const prepare = (sql) => {
    const st = sdb.prepare(sql);
    let bound = [];
    const stmt = {
      bind: (...a) => { bound = a; return stmt; },
      first: async () => st.get(...bound) ?? null,
      all: async () => ({ results: st.all(...bound) }),
      run: async () => ({ success: true, meta: { changes: Number(st.run(...bound).changes) } }),
    };
    return stmt;
  };
  return { prepare, _raw: sdb };
}

const SECRET = "sqlite-test-secret";
function collector() {
  const sent = [];
  return { sent, sendEmail: async (m) => { sent.push(m); } };
}
const codeFrom = (mail) => mail.text.match(/\b\d{6}\b/)[0];
const tokenFrom = (mail) => new URL(mail.text.match(/https?:\S+/)[0]).searchParams.get("token");

test("sqlite: signup → re-signup → resend → verify keeps the original password", { skip }, async () => {
  const db = makeDb();
  const c = collector();
  assert.equal((await signup(db, { email: "A@x.com", password: "firstpass1", secret: SECRET, sendEmail: c.sendEmail, newUserId: () => "u1" })).ok, true);
  db._raw.exec("UPDATE otp_codes SET created_at = created_at - 3600");
  await signup(db, { email: "a@x.com", password: "secondpass1", secret: SECRET, sendEmail: c.sendEmail });
  // Spend one guess, then resend: the guess budget carries over, the pending password does not.
  assert.equal((await verifyOtp(db, { email: "a@x.com", code: "000000", secret: SECRET })).ok, false);
  assert.equal((await resendOtp(db, { email: "a@x.com", secret: SECRET, sendEmail: c.sendEmail, cooldownSeconds: 0 })).ok, true);
  const otp = await getOtp(db, "A@X.COM"); // COLLATE NOCASE
  assert.equal(otp.pending_password_hash, null);
  assert.equal(otp.attempts, 1);
  assert.deepEqual(await verifyOtp(db, { email: "a@x.com", code: codeFrom(c.sent.at(-1)), secret: SECRET }), { ok: true, userId: "u1", email: "A@x.com".toLowerCase() });
  const u = await getUserById(db, "u1");
  assert.equal(u.email_verified, 1);
  assert.ok(await verifyPassword("firstpass1", u.password_hash));
  assert.equal(await verifyPassword("secondpass1", u.password_hash), false);
  assert.equal(await getOtp(db, "a@x.com"), null);
});

test("sqlite: the attempt cap holds", { skip }, async () => {
  const db = makeDb();
  const c = collector();
  await signup(db, { email: "cap@x.com", password: "password1", secret: SECRET, sendEmail: c.sendEmail });
  const results = [];
  for (let i = 0; i < 7; i++) results.push((await verifyOtp(db, { email: "cap@x.com", code: "000000", secret: SECRET })).error);
  assert.deepEqual(results, [...Array(5).fill("invalid_code"), "too_many_attempts", "too_many_attempts"]);
  assert.equal((await verifyOtp(db, { email: "cap@x.com", code: codeFrom(c.sent[0]), secret: SECRET })).error, "too_many_attempts");
});

test("sqlite: UNIQUE races come back as normal results", { skip }, async () => {
  const db = makeDb();
  const c = collector();
  const both = await Promise.all([1, 2].map(() => signup(db, { email: "race@x.com", password: "password1", secret: SECRET, sendEmail: c.sendEmail })));
  assert.deepEqual(both.map((r) => r.ok), [true, true]);
  assert.equal((await listUsers(db)).length, 1);

  await createUser(db, { id: "e1", email: "e1@x.com", passwordHash: "h" });
  await createUser(db, { id: "e2", email: "Taken@x.com", passwordHash: "h" });
  await assert.rejects(() => createUser(db, { id: "e3", email: "taken@X.com", passwordHash: "h" }), /unique constraint/i);
  assert.deepEqual(await updateUserEmail(db, "e1", "taken@x.com"), { ok: false, conflict: true });
});

test("sqlite: reset, oauth link and removal run against the real schema", { skip }, async () => {
  const db = makeDb();
  const c = collector();
  await signup(db, { email: "full@x.com", password: "password1", secret: SECRET, sendEmail: c.sendEmail, newUserId: () => "uf" });
  await requestPasswordReset(db, { email: "full@x.com", secret: SECRET, sendEmail: c.sendEmail, appUrl: "https://s.com" });
  assert.deepEqual(await resetPassword(db, { token: tokenFrom(c.sent.at(-1)), newPassword: "resetpass1", secret: SECRET }), { ok: true, userId: "uf" });
  assert.equal((await getUserById(db, "uf")).email_verified, 1);
  assert.equal(await getOtp(db, "full@x.com"), null);

  await linkOAuthIdentity(db, { provider: "google", providerUserId: "g-1", userId: "uf", email: "full@x.com" });
  await linkOAuthIdentity(db, { provider: "google", providerUserId: "g-1", userId: "uf", email: "full@x.com" }); // upsert
  assert.equal((await getUserByOAuthIdentity(db, "google", "g-1")).id, "uf");
  assert.equal(await countAdmins(db), 0);

  assert.deepEqual(await removeUser(db, { userId: "uf", currentPassword: "resetpass1", confirmPhrase: "delete my account" }), { ok: true, status: "deleted" });
  assert.equal(await getUserById(db, "uf"), null);
  assert.equal(await getUserByOAuthIdentity(db, "google", "g-1"), null);
});

test("sqlite: a pre-0.6.0 otp_codes table gets its missing column on first use, per database", { skip }, async () => {
  const oldSchema = readFileSync(new URL("../schema.sql", import.meta.url), "utf8")
    .replace(/created_at INTEGER NOT NULL,\n\s*pending_password_hash TEXT[^\n]*\n/, "created_at INTEGER NOT NULL\n");
  const columns = (db) => db._raw.prepare("PRAGMA table_info(otp_codes)").all().map((c) => c.name);
  const c = collector();
  // Two old databases in one process: each must be migrated, not just the first.
  for (const email of ["one@x.com", "two@x.com"]) {
    const db = makeDb();
    db._raw.exec("DROP TABLE otp_codes");
    db._raw.exec(oldSchema);
    assert.ok(!columns(db).includes("pending_password_hash"));
    assert.equal((await signup(db, { email, password: "password1", secret: SECRET, sendEmail: c.sendEmail })).ok, true);
    assert.ok(columns(db).includes("pending_password_hash"));
    assert.equal((await resendOtp(db, { email, secret: SECRET, sendEmail: c.sendEmail, cooldownSeconds: 0 })).ok, true);
    assert.equal((await verifyOtp(db, { email, code: codeFrom(c.sent.at(-1)), secret: SECRET })).ok, true);
  }
});

test("sqlite: a current schema is never sent an ALTER TABLE", { skip }, async () => {
  const db = makeDb();
  const seen = [];
  const spy = { prepare: (sql) => { seen.push(sql); return db.prepare(sql); } };
  const c = collector();
  assert.equal((await signup(spy, { email: "new@x.com", password: "password1", secret: SECRET, sendEmail: c.sendEmail })).ok, true);
  assert.ok(seen.some((q) => q.includes("INSERT INTO otp_codes")));
  assert.ok(!seen.some((q) => q.includes("ALTER TABLE")));
});

test("sqlite: a failed send lifts the cooldown but keeps the spent guesses", { skip }, async () => {
  const db = makeDb();
  const c = collector();
  await signup(db, { email: "f@x.com", password: "password1", secret: SECRET, sendEmail: c.sendEmail });
  assert.equal((await verifyOtp(db, { email: "f@x.com", code: "000000", secret: SECRET })).ok, false);
  db._raw.exec("UPDATE otp_codes SET created_at = created_at - 3600");
  const down = async () => { throw new Error("provider down"); };
  assert.equal((await resendOtp(db, { email: "F@x.com", secret: SECRET, sendEmail: down })).error, "send_failed");
  assert.equal((await getOtp(db, "f@x.com")).created_at, 0);
  assert.equal((await resendOtp(db, { email: "f@x.com", secret: SECRET, sendEmail: c.sendEmail })).ok, true);
  assert.equal((await getOtp(db, "f@x.com")).attempts, 1);
  assert.equal((await verifyOtp(db, { email: "f@x.com", code: codeFrom(c.sent.at(-1)), secret: SECRET })).ok, true);
});
