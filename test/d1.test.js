// Tests for @aswincloud/auth/d1 — runs against built dist/. Uses the in-memory
// fake D1 stub (no DB dependency).
import { test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { createElement as h } from "react";

import {
  createUser,
  getUserByEmail,
  getUserById,
  updateUserEmail,
  listUsers,
  countAdmins,
  deleteUser,
  linkOAuthIdentity,
  getUserByOAuthIdentity,
  signup,
  verifyOtp,
  resendOtp,
  requestPasswordReset,
  resetPassword,
  changePassword,
  changeUsername,
  requestEmailChange,
  confirmEmailChange,
  removeUser,
  passwordResetEmail,
  verifyEmail,
  otpEmail,
  emailChangeEmail,
  accountDeletedEmail,
  OAUTH_ONLY_HASH,
  hasRealPassword,
  securityStamp,
  verifyPasswordOrDummy,
} from "../dist/d1/index.js";
import { hashPassword } from "../dist/index.js";
import {
  ForgotPasswordPage,
  ResetPasswordPage,
  VerifyEmailPage,
  SignupPage,
} from "../dist/react/index.js";
import { makeFakeDb } from "./fake-d1.js";

const SECRET = "test-token-secret";
// captures outgoing email so flows can be asserted
function collector() {
  const sent = [];
  const sendEmail = async (a) => { sent.push(a); };
  return { sent, sendEmail };
}

// ---------------------------------------------------------------- data layer
test("users data layer: create / get / list / conflict / delete", async () => {
  const db = makeFakeDb();
  await createUser(db, { id: "u1", email: "A@X.com", passwordHash: "h1", name: "Al" });
  await createUser(db, { id: "u2", email: "b@x.com", passwordHash: "h2", isAdmin: true, emailVerified: true });

  assert.equal((await getUserByEmail(db, "a@x.com"))?.id, "u1"); // case-insensitive
  assert.equal((await getUserById(db, "u2"))?.is_admin, 1);
  assert.equal((await listUsers(db)).length, 2);
  assert.equal(await countAdmins(db), 1);

  // email conflict
  const conflict = await updateUserEmail(db, "u1", "b@x.com");
  assert.deepEqual(conflict, { ok: false, conflict: true });
  const okChange = await updateUserEmail(db, "u1", "new@x.com");
  assert.equal(okChange.ok, true);

  // oauth identity link + lookup, then cascade on delete
  await linkOAuthIdentity(db, { provider: "google", providerUserId: "g1", userId: "u1" });
  assert.equal((await getUserByOAuthIdentity(db, "google", "g1"))?.id, "u1");
  await deleteUser(db, "u1");
  assert.equal(await getUserById(db, "u1"), null);
  assert.equal(await getUserByOAuthIdentity(db, "google", "g1"), null); // cascaded
});

// ---------------------------------------------------------------- signup + otp
test("signup → verifyOtp happy path, and code is emailed", async () => {
  const db = makeFakeDb();
  const { sent, sendEmail } = collector();
  const r = await signup(db, { email: "New@X.com", password: "hunter2pw", secret: SECRET, sendEmail, newUserId: () => "u-new" });
  assert.deepEqual(r, { ok: true, status: "pending_verification" });
  assert.equal(sent.length, 1);
  const code = sent[0].text.match(/\b(\d{6})\b/)[1]; // otp email contains the code

  const bad = await verifyOtp(db, { email: "new@x.com", code: "000000", secret: SECRET });
  // (unless we got unlucky and 000000 == code) — treat a match as fine
  if (code !== "000000") assert.deepEqual(bad, { ok: false, error: "invalid_code" });

  const good = await verifyOtp(db, { email: "new@x.com", code, secret: SECRET });
  assert.equal(good.ok, true);
  assert.equal(good.userId, "u-new");
  assert.equal((await getUserById(db, "u-new")).email_verified, 1);
});

test("signup rejects bad email + weak password", async () => {
  const db = makeFakeDb();
  const { sendEmail } = collector();
  assert.equal((await signup(db, { email: "nope", password: "longenough", secret: SECRET, sendEmail })).error, "invalid_email");
  assert.equal((await signup(db, { email: "a@b.com", password: "short", secret: SECRET, sendEmail })).error, "weak_password");
});

test("verifyOtp: too_many_attempts after max", async () => {
  const db = makeFakeDb();
  const { sendEmail } = collector();
  await signup(db, { email: "z@x.com", password: "hunter2pw", secret: SECRET, sendEmail, newUserId: () => "uz" });
  for (let i = 0; i < 5; i++) await verifyOtp(db, { email: "z@x.com", code: "999999", secret: SECRET });
  const r = await verifyOtp(db, { email: "z@x.com", code: "999999", secret: SECRET });
  assert.equal(r.error, "too_many_attempts");
});

// ---------------------------------------------------------------- password reset
test("requestPasswordReset always ok + emails only when user exists", async () => {
  const db = makeFakeDb();
  await createUser(db, { id: "u1", email: "a@x.com", passwordHash: await hashPassword("oldpassw") });

  const c1 = collector();
  assert.deepEqual(await requestPasswordReset(db, { email: "a@x.com", secret: SECRET, sendEmail: c1.sendEmail, appUrl: "https://s.com" }), { ok: true });
  assert.equal(c1.sent.length, 1); // existing → emailed

  const c2 = collector();
  assert.deepEqual(await requestPasswordReset(db, { email: "ghost@x.com", secret: SECRET, sendEmail: c2.sendEmail, appUrl: "https://s.com" }), { ok: true });
  assert.equal(c2.sent.length, 0); // unknown → no email, but still ok (anti-enumeration)
});

test("resetPassword: valid token sets new password; bad token rejected", async () => {
  const db = makeFakeDb();
  await createUser(db, { id: "u1", email: "a@x.com", passwordHash: await hashPassword("oldpassw") });
  const c = collector();
  await requestPasswordReset(db, { email: "a@x.com", secret: SECRET, sendEmail: c.sendEmail, appUrl: "https://s.com" });
  const token = new URL(c.sent[0].text.match(/https?:\S+/)[0]).searchParams.get("token");

  assert.equal((await resetPassword(db, { token: "garbage", newPassword: "brandnewpw", secret: SECRET })).error, "invalid_token");
  assert.equal((await resetPassword(db, { token, newPassword: "short", secret: SECRET })).error, "weak_password");
  const ok = await resetPassword(db, { token, newPassword: "brandnewpw", secret: SECRET });
  assert.equal(ok.ok, true);
  // new password verifies
  const { verifyPassword } = await import("../dist/index.js");
  assert.ok(await verifyPassword("brandnewpw", (await getUserById(db, "u1")).password_hash));
});

// ---------------------------------------------------------------- change password
test("changePassword: real-pw requires correct current; OAuth-only skips it", async () => {
  const db = makeFakeDb();
  await createUser(db, { id: "real", email: "r@x.com", passwordHash: await hashPassword("currentpw") });
  await createUser(db, { id: "oauth", email: "o@x.com", passwordHash: OAUTH_ONLY_HASH });

  assert.equal((await changePassword(db, { userId: "real", newPassword: "newpassw" })).error, "current_password_required");
  assert.equal((await changePassword(db, { userId: "real", currentPassword: "wrong", newPassword: "newpassw" })).error, "invalid_credentials");
  assert.equal((await changePassword(db, { userId: "real", currentPassword: "currentpw", newPassword: "newpassw" })).ok, true);

  // OAuth-only sets first password with no current
  assert.equal(hasRealPassword({ password_hash: OAUTH_ONLY_HASH }), false);
  assert.equal((await changePassword(db, { userId: "oauth", newPassword: "firstpass" })).ok, true);
});

test("changeUsername updates name", async () => {
  const db = makeFakeDb();
  await createUser(db, { id: "u1", email: "a@x.com", passwordHash: "h" });
  assert.equal((await changeUsername(db, { userId: "u1", name: "  Alice  " })).ok, true);
  assert.equal((await getUserById(db, "u1")).name, "Alice");
  assert.equal((await changeUsername(db, { userId: "missing", name: "x" })).error, "not_found");
});

// ---------------------------------------------------------------- email change
test("requestEmailChange → confirmEmailChange (self-service, token-bound)", async () => {
  const db = makeFakeDb();
  await createUser(db, { id: "u1", email: "old@x.com", passwordHash: "h" });
  const c = collector();

  assert.equal((await requestEmailChange(db, { userId: "u1", newEmail: "bad", secret: SECRET, sendEmail: c.sendEmail, appUrl: "https://s.com" })).error, "invalid_email");
  assert.equal((await requestEmailChange(db, { userId: "u1", newEmail: "old@x.com", secret: SECRET, sendEmail: c.sendEmail, appUrl: "https://s.com" })).error, "same_as_current");

  const r = await requestEmailChange(db, { userId: "u1", newEmail: "New@X.com", secret: SECRET, sendEmail: c.sendEmail, appUrl: "https://s.com" });
  assert.equal(r.ok, true);
  assert.equal(c.sent[0].to, "new@x.com"); // sent to the NEW address
  // not changed until confirmed
  assert.equal((await getUserById(db, "u1")).email, "old@x.com");

  const token = new URL(c.sent[0].text.match(/https?:\S+/)[0]).searchParams.get("token");
  const conf = await confirmEmailChange(db, { token, secret: SECRET });
  assert.equal(conf.ok, true);
  assert.equal((await getUserById(db, "u1")).email, "new@x.com");

  // tampered/invalid token
  assert.equal((await confirmEmailChange(db, { token: "garbage", secret: SECRET })).error, "invalid_token");
});

// ---------------------------------------------------------------- remove user
test("removeUser: last-admin guard + confirm phrase + password", async () => {
  const db = makeFakeDb();
  await createUser(db, { id: "admin", email: "a@x.com", passwordHash: await hashPassword("adminpw1"), isAdmin: true });

  // last admin protected
  assert.equal((await removeUser(db, { userId: "admin", currentPassword: "adminpw1" })).error, "last_admin");

  // a normal user with wrong confirm phrase
  await createUser(db, { id: "u1", email: "u@x.com", passwordHash: await hashPassword("userpw12") });
  assert.equal((await removeUser(db, { userId: "u1", currentPassword: "userpw12", confirmPhrase: "nope" })).error, "confirm_required");
  assert.equal((await removeUser(db, { userId: "u1", currentPassword: "wrong" })).error, "invalid_credentials");

  const ok = await removeUser(db, { userId: "u1", currentPassword: "userpw12", confirmPhrase: "delete my account" });
  assert.deepEqual(ok, { ok: true, status: "deleted" });
  assert.equal(await getUserById(db, "u1"), null);
});

// ---------------------------------------------------------------- email templates
test("email templates return non-empty subject/html/text with the data", () => {
  const r = passwordResetEmail({ resetUrl: "https://s.com/reset?token=abc", ttlHours: 1, appName: "Acme" });
  assert.ok(r.subject && r.html && r.text);
  assert.ok(r.html.includes("https://s.com/reset?token=abc"));
  assert.ok(verifyEmail({ verifyUrl: "https://s.com/v", ttlHours: 2 }).html.includes("https://s.com/v"));
  assert.ok(otpEmail({ code: "123456", ttlMinutes: 10 }).html.includes("123456"));
  assert.ok(emailChangeEmail({ confirmUrl: "https://s.com/c", newEmail: "n@x.com", ttlHours: 1 }).html.includes("n@x.com"));
  assert.ok(accountDeletedEmail({ appName: "Acme" }).subject.includes("Acme"));
});

// ---------------------------------------------------------------- render overrides
test("render* overrides replace the built-in template in flows", async () => {
  const db = makeFakeDb();
  const c = collector();
  // signup with a renderOtp override
  await signup(db, {
    email: "ov@x.com", password: "hunter2pw", secret: SECRET, sendEmail: c.sendEmail,
    newUserId: () => "u-ov",
    renderOtp: ({ code, ttlMinutes }) => ({
      subject: `BRANDED-OTP ${ttlMinutes}m`, html: `<b>BRANDED ${code}</b>`, text: `branded ${code}`,
    }),
  });
  assert.ok(c.sent[0].subject.startsWith("BRANDED-OTP"));
  assert.ok(c.sent[0].html.includes("BRANDED"));
  assert.ok(!c.sent[0].html.includes("verification code we emailed")); // built-in copy absent

  // requestPasswordReset with a renderReset override (user must exist to send)
  await createUser(db, { id: "u-r", email: "r@x.com", passwordHash: await hashPassword("oldpassw") });
  const c2 = collector();
  await requestPasswordReset(db, {
    email: "r@x.com", secret: SECRET, sendEmail: c2.sendEmail, appUrl: "https://s.com",
    renderReset: ({ resetUrl }) => ({ subject: "BRANDED-RESET", html: `go ${resetUrl}`, text: resetUrl }),
  });
  assert.equal(c2.sent[0].subject, "BRANDED-RESET");
  assert.ok(c2.sent[0].html.includes("https://s.com/reset?token=")); // flow still builds the URL
});

// ---------------------------------------------------------------- react pages
test("auth pages render and contain no next/* import in output", async () => {
  const forgot = renderToStaticMarkup(h(ForgotPasswordPage, { loginHref: "/login" }));
  assert.ok(forgot.includes('type="email"') && forgot.includes("Send reset link"));

  // ResetPasswordPage with no token shows the missing-token branch
  const resetNoTok = renderToStaticMarkup(h(ResetPasswordPage, { token: "", forgotHref: "/forgot" }));
  assert.ok(resetNoTok.includes("missing its token"));
  const resetTok = renderToStaticMarkup(h(ResetPasswordPage, { token: "abc" }));
  assert.ok(resetTok.includes('type="password"'));

  const verify = renderToStaticMarkup(h(VerifyEmailPage, { email: "a@x.com" }));
  assert.ok(verify.includes("Verify"));
  assert.ok(verify.includes('pattern="[0-9]*"')); // 6-digit code field rendered
  assert.ok(verify.includes("Resend code"));
  assert.ok(verify.includes('value="a@x.com"')); // email prefilled from prop

  const { readFileSync } = await import("node:fs");
  for (const f of ["ForgotPasswordPage", "ResetPasswordPage", "VerifyEmailPage"]) {
    assert.ok(!/from\s+["']next/.test(readFileSync(new URL(`../dist/react/${f}.js`, import.meta.url), "utf8")), `${f} leaked next/*`);
  }
});

// ---------------------------------------------------------------- 0.6.0 security fixes
// Each test is the attacker's move; it must fail.

const codeFrom = (mail) => mail.text.match(/\b\d{6}\b/)[0];
const tokenFrom = (mail) => new URL(mail.text.match(/https?:\S+/)[0]).searchParams.get("token");
const passwordOf = async (db, id) => (await getUserById(db, id)).password_hash;

test("signup on an existing unverified account does NOT replace its password", async () => {
  const { verifyPassword } = await import("../dist/index.js");
  const db = makeFakeDb();
  const c = collector();
  // The real owner signs up but hasn't verified yet.
  await signup(db, { email: "v@x.com", password: "ownerpass1", secret: SECRET, sendEmail: c.sendEmail, newUserId: () => "uv" });
  const ownerHash = await passwordOf(db, "uv");
  // Expire the owner's code so the attacker's re-signup isn't held by the cooldown.
  db._otps.get("v@x.com").created_at -= 3600;
  // Attacker re-signs up with the victim's email and their own password.
  await signup(db, { email: "v@x.com", password: "attacker1", secret: SECRET, sendEmail: c.sendEmail });
  assert.equal(await passwordOf(db, "uv"), ownerHash, "password untouched until the code is verified");
  assert.equal(await verifyPassword("attacker1", await passwordOf(db, "uv")), false);
});

test("a re-signup password applies only after the inbox owner verifies the code", async () => {
  const { verifyPassword } = await import("../dist/index.js");
  const db = makeFakeDb();
  const c = collector();
  await signup(db, { email: "w@x.com", password: "firstpass", secret: SECRET, sendEmail: c.sendEmail, newUserId: () => "uw" });
  db._otps.get("w@x.com").created_at -= 3600;
  await signup(db, { email: "w@x.com", password: "secondpass", secret: SECRET, sendEmail: c.sendEmail });
  const r = await verifyOtp(db, { email: "w@x.com", code: codeFrom(c.sent.at(-1)), secret: SECRET });
  assert.equal(r.ok, true);
  assert.ok(await verifyPassword("secondpass", await passwordOf(db, "uw")), "pending password applied on verify");
});

test("signup on a VERIFIED account never changes its password", async () => {
  const db = makeFakeDb();
  await createUser(db, { id: "uq", email: "q@x.com", passwordHash: await hashPassword("realpass1") });
  await (await import("../dist/d1/index.js")).markEmailVerified(db, "uq");
  const before = await passwordOf(db, "uq");
  await signup(db, { email: "q@x.com", password: "attacker1", secret: SECRET, sendEmail: collector().sendEmail });
  assert.equal(await passwordOf(db, "uq"), before);
});

test("signup re-sends are rate-limited by the resend cooldown (no inbox flood)", async () => {
  const db = makeFakeDb();
  const c = collector();
  await signup(db, { email: "f@x.com", password: "password1", secret: SECRET, sendEmail: c.sendEmail, newUserId: () => "uf" });
  for (let i = 0; i < 5; i++) await signup(db, { email: "f@x.com", password: "password1", secret: SECRET, sendEmail: c.sendEmail });
  assert.equal(c.sent.length, 1, "repeat signups within the cooldown send nothing");
});

test("re-issuing a code does NOT reset the guess budget", async () => {
  const db = makeFakeDb();
  const c = collector();
  await signup(db, { email: "b@x.com", password: "password1", secret: SECRET, sendEmail: c.sendEmail, newUserId: () => "ub" });
  for (let i = 0; i < 3; i++) await verifyOtp(db, { email: "b@x.com", code: "000000", secret: SECRET });
  // Attacker asks for a fresh code (bypassing the cooldown) hoping for 5 more guesses.
  db._otps.get("b@x.com").created_at -= 3600;
  assert.equal((await resendOtp(db, { email: "b@x.com", secret: SECRET, sendEmail: c.sendEmail, cooldownSeconds: 0 })).ok, true);
  assert.equal(db._otps.get("b@x.com").attempts, 3, "the new code inherits the spent guesses");
  for (let i = 0; i < 2; i++) await verifyOtp(db, { email: "b@x.com", code: "000000", secret: SECRET });
  const r = await verifyOtp(db, { email: "b@x.com", code: codeFrom(c.sent.at(-1)), secret: SECRET });
  assert.equal(r.error, "too_many_attempts", "even the right code is refused once the budget is spent");
});

test("once the guesses are spent, no further code is sent until the live one expires", async () => {
  const db = makeFakeDb();
  const c = collector();
  await signup(db, { email: "lock@x.com", password: "password1", secret: SECRET, sendEmail: c.sendEmail, newUserId: () => "ul" });
  for (let i = 0; i < 5; i++) await verifyOtp(db, { email: "lock@x.com", code: "000000", secret: SECRET });
  const row = db._otps.get("lock@x.com");
  row.created_at -= 3600; // well past the resend cooldown
  const expiresAt = row.expires_at;

  // A code sent now would be refused on arrival and would push the lockout out
  // again, so neither resend nor a repeat signup sends one or touches the row.
  const r = await resendOtp(db, { email: "lock@x.com", secret: SECRET, sendEmail: c.sendEmail, cooldownSeconds: 0 });
  assert.deepEqual(r, { ok: false, error: "cooldown" });
  const s = await signup(db, { email: "lock@x.com", password: "another-pw", secret: SECRET, sendEmail: c.sendEmail });
  assert.deepEqual(s, { ok: true, status: "pending_verification" }, "signup answers as it always does");
  assert.equal(c.sent.length, 1, "no email for a code that could not be used");
  assert.equal(db._otps.get("lock@x.com").expires_at, expiresAt, "the lockout is not extended");

  // When the live code expires, a resend starts a fresh budget and the new code works.
  row.expires_at = Math.floor(Date.now() / 1000) - 1;
  assert.equal((await resendOtp(db, { email: "lock@x.com", secret: SECRET, sendEmail: c.sendEmail, cooldownSeconds: 0 })).ok, true);
  const v = await verifyOtp(db, { email: "lock@x.com", code: codeFrom(c.sent.at(-1)), secret: SECRET });
  assert.equal(v.ok, true);
});

test("flows answer missing or non-string request fields with their normal error codes", async () => {
  const db = makeFakeDb();
  const c = collector();
  const base = { secret: SECRET, sendEmail: c.sendEmail, appUrl: "https://app.test" };
  await signup(db, { ...base, email: "in@x.com", password: "password1", newUserId: () => "uin" });
  const attemptsBefore = db._otps.get("in@x.com").attempts;

  for (const bad of [undefined, null, 42, {}, ["a@b.co"]]) {
    const label = `for ${JSON.stringify(bad)}`;
    assert.equal((await signup(db, { ...base, email: bad, password: "password1" })).error, "invalid_email", label);
    assert.equal((await signup(db, { ...base, email: "new@x.com", password: bad })).error, "weak_password", label);
    assert.equal((await verifyOtp(db, { ...base, email: bad, code: "123456" })).error, "invalid_code", label);
    assert.equal((await resendOtp(db, { ...base, email: bad })).error, "no_account", label);
    assert.deepEqual(await requestPasswordReset(db, { ...base, email: bad }), { ok: true }, label);
    assert.equal((await resetPassword(db, { ...base, token: "t", newPassword: bad })).error, "weak_password", label);
    assert.equal((await resetPassword(db, { ...base, token: bad, newPassword: "password2" })).error, "invalid_token", label);
    assert.equal((await changePassword(db, { userId: "uin", currentPassword: "password1", newPassword: bad })).error, "weak_password", label);
    assert.equal((await requestEmailChange(db, { ...base, userId: "uin", newEmail: bad })).error, "invalid_email", label);
    assert.equal((await confirmEmailChange(db, { ...base, token: bad })).error, "invalid_token", label);
  }
  for (const bad of [undefined, null, {}]) {
    assert.equal((await verifyOtp(db, { ...base, email: "in@x.com", code: bad })).error, "invalid_code");
  }
  assert.equal(db._otps.get("in@x.com").attempts, attemptsBefore, "a request with no code doesn't spend a guess");
  assert.equal((await removeUser(db, { userId: "uin", currentPassword: "password1", confirmPhrase: 42 })).error, "confirm_required");
  assert.equal((await changePassword(db, { userId: "uin", currentPassword: 42, newPassword: "password2" })).error, "invalid_credentials");
  assert.deepEqual(await changeUsername(db, { userId: "uin", name: 42 }), { ok: true });
  assert.equal((await getUserById(db, "uin")).name, null, "a non-string name is stored as no name");
  assert.equal(c.sent.length, 1, "none of it sent mail");
  assert.equal((await getUserById(db, "uin")).email, "in@x.com");
});

test("parallel guesses can't exceed the attempt cap", async () => {
  const db = makeFakeDb();
  const c = collector();
  await signup(db, { email: "p@x.com", password: "password1", secret: SECRET, sendEmail: c.sendEmail, newUserId: () => "up" });
  const results = await Promise.all(Array.from({ length: 20 }, () => verifyOtp(db, { email: "p@x.com", code: "000000", secret: SECRET })));
  assert.equal(results.filter((r) => r.error === "invalid_code").length, 5, "only 5 guesses are actually checked");
  assert.equal(db._otps.get("p@x.com").attempts, 5);
});

test("verifyOtp gives one error for unknown account, no code and wrong code", async () => {
  const db = makeFakeDb();
  assert.equal((await verifyOtp(db, { email: "nobody@x.com", code: "123456", secret: SECRET })).error, "invalid_code");
});

test("a password-reset link works once, then dies (stamp changed)", async () => {
  const db = makeFakeDb();
  await createUser(db, { id: "u1", email: "a@x.com", passwordHash: await hashPassword("oldpassw") });
  const c = collector();
  await requestPasswordReset(db, { email: "a@x.com", secret: SECRET, sendEmail: c.sendEmail, appUrl: "https://s.com" });
  const token = tokenFrom(c.sent[0]);
  assert.equal((await resetPassword(db, { token, newPassword: "newpassw1", secret: SECRET })).ok, true);
  // Replaying the same (leaked) link must fail now.
  assert.equal((await resetPassword(db, { token, newPassword: "attacker1", secret: SECRET })).error, "invalid_token");
});

test("a reset link dies if the password was changed another way first", async () => {
  const db = makeFakeDb();
  await createUser(db, { id: "u1", email: "a@x.com", passwordHash: await hashPassword("oldpassw") });
  const c = collector();
  await requestPasswordReset(db, { email: "a@x.com", secret: SECRET, sendEmail: c.sendEmail, appUrl: "https://s.com" });
  await changePassword(db, { userId: "u1", currentPassword: "oldpassw", newPassword: "changed123" });
  assert.equal((await resetPassword(db, { token: tokenFrom(c.sent[0]), newPassword: "attacker1", secret: SECRET })).error, "invalid_token");
});

test("an email-change link dies if the password changed after it was sent", async () => {
  const db = makeFakeDb();
  await createUser(db, { id: "u1", email: "old@x.com", passwordHash: await hashPassword("oldpassw") });
  const c = collector();
  await requestEmailChange(db, { userId: "u1", newEmail: "new@x.com", secret: SECRET, sendEmail: c.sendEmail, appUrl: "https://s.com" });
  await changePassword(db, { userId: "u1", currentPassword: "oldpassw", newPassword: "changed123" });
  assert.equal((await confirmEmailChange(db, { token: tokenFrom(c.sent[0]), secret: SECRET })).error, "invalid_token");
  assert.equal((await getUserById(db, "u1")).email, "old@x.com");
});

test("an OAuth-only account can't be deleted without the confirm phrase", async () => {
  const db = makeFakeDb();
  await createUser(db, { id: "uo", email: "o@x.com", passwordHash: OAUTH_ONLY_HASH });
  assert.equal((await removeUser(db, { userId: "uo" })).error, "confirm_required", "omitting confirm no longer skips the check");
  assert.equal((await removeUser(db, { userId: "uo", confirmPhrase: "delete my account" })).ok, true);
});

test("securityStamp changes with the password; verifyPasswordOrDummy is false for a missing user", async () => {
  const a = await securityStamp({ password_hash: "pbkdf2$1$a$b" });
  const b = await securityStamp({ password_hash: "pbkdf2$1$a$c" });
  assert.match(a, /^[0-9a-f]{16}$/);
  assert.notEqual(a, b);
  assert.equal(await verifyPasswordOrDummy("anything", null), false);
  assert.equal(await verifyPasswordOrDummy("rightpass", await hashPassword("rightpass")), true);
});

test("resendOtp drops a password a re-signup left pending (it may be a third party's)", async () => {
  const { verifyPassword } = await import("../dist/index.js");
  const db = makeFakeDb();
  const c = collector();
  await signup(db, { email: "r@x.com", password: "firstpass", secret: SECRET, sendEmail: c.sendEmail, newUserId: () => "ur" });
  db._otps.get("r@x.com").created_at -= 3600;
  await signup(db, { email: "r@x.com", password: "secondpass", secret: SECRET, sendEmail: c.sendEmail });
  // The second signup could come from anyone: a resend must not carry its password over.
  const rs = await resendOtp(db, { email: "r@x.com", secret: SECRET, sendEmail: c.sendEmail, cooldownSeconds: 0 });
  assert.equal(rs.ok, true);
  assert.equal(db._otps.get("r@x.com").pending_password_hash, null, "pending password dropped by the resend");
  const r = await verifyOtp(db, { email: "r@x.com", code: codeFrom(c.sent.at(-1)), secret: SECRET });
  assert.equal(r.ok, true);
  assert.ok(await verifyPassword("firstpass", await passwordOf(db, "ur")), "the original signup password stays");
  assert.equal(await verifyPassword("secondpass", await passwordOf(db, "ur")), false);
});

test("after a resend, the verifier's own password (verifyOtp password) is the one applied", async () => {
  const { verifyPassword } = await import("../dist/index.js");
  const db = makeFakeDb();
  const c = collector();
  await signup(db, { email: "v@x.com", password: "firstpass", secret: SECRET, sendEmail: c.sendEmail, newUserId: () => "uv" });
  db._otps.get("v@x.com").created_at -= 3600;
  await signup(db, { email: "v@x.com", password: "attackerpw", secret: SECRET, sendEmail: c.sendEmail });
  await resendOtp(db, { email: "v@x.com", secret: SECRET, sendEmail: c.sendEmail, cooldownSeconds: 0 });
  const r = await verifyOtp(db, { email: "v@x.com", code: codeFrom(c.sent.at(-1)), secret: SECRET, password: "ownerpass1" });
  assert.equal(r.ok, true);
  assert.ok(await verifyPassword("ownerpass1", await passwordOf(db, "uv")));
  assert.equal(await verifyPassword("attackerpw", await passwordOf(db, "uv")), false);
});

test("resendOtp on a first signup (nothing pending) still verifies with the signup password", async () => {
  const { verifyPassword } = await import("../dist/index.js");
  const db = makeFakeDb();
  const c = collector();
  await signup(db, { email: "s@x.com", password: "firstpass", secret: SECRET, sendEmail: c.sendEmail, newUserId: () => "us" });
  await resendOtp(db, { email: "s@x.com", secret: SECRET, sendEmail: c.sendEmail, cooldownSeconds: 0 });
  assert.equal(db._otps.get("s@x.com").pending_password_hash, null);
  assert.equal((await verifyOtp(db, { email: "s@x.com", code: codeFrom(c.sent.at(-1)), secret: SECRET })).ok, true);
  assert.ok(await verifyPassword("firstpass", await passwordOf(db, "us")));
});

test("verifyOtp accepts a code pasted with spaces", async () => {
  const db = makeFakeDb();
  const c = collector();
  await signup(db, { email: "t@x.com", password: "password1", secret: SECRET, sendEmail: c.sendEmail, newUserId: () => "ut" });
  const code = codeFrom(c.sent.at(-1));
  const r = await verifyOtp(db, { email: "t@x.com", code: ` ${code.slice(0, 3)} ${code.slice(3)}\n`, secret: SECRET });
  assert.equal(r.ok, true);
});

test("two signups racing for one new address don't throw a raw UNIQUE error", async () => {
  const db = makeFakeDb();
  const c = collector();
  const [a, b] = await Promise.all([
    signup(db, { email: "race@x.com", password: "password1", secret: SECRET, sendEmail: c.sendEmail }),
    signup(db, { email: "race@x.com", password: "password1", secret: SECRET, sendEmail: c.sendEmail }),
  ]);
  assert.deepEqual([a.ok, b.ok], [true, true]);
  assert.equal(db._users.size, 1);
  assert.equal(c.sent.length, 1, "only the request that created the account sends the code");
});

test("updateUserEmail reports a conflict when the address is taken mid-change", async () => {
  const db = makeFakeDb();
  await createUser(db, { id: "e1", email: "e1@x.com", passwordHash: "h" });
  // Simulate the race: the pre-check sees the address free, the UPDATE hits the UNIQUE index.
  const realPrepare = db.prepare;
  db.prepare = (sql) => {
    const stmt = realPrepare(sql);
    if (sql.includes("SELECT id FROM users WHERE email = ? AND id != ?")) {
      stmt.first = async () => {
        await createUser({ prepare: realPrepare }, { id: "e2", email: "new@x.com", passwordHash: "h" });
        return null;
      };
    }
    return stmt;
  };
  assert.deepEqual(await updateUserEmail(db, "e1", "new@x.com"), { ok: false, conflict: true });
  assert.equal((await getUserById(db, "e1")).email, "e1@x.com");
});

test("removeUser also clears the account's outstanding code", async () => {
  const db = makeFakeDb();
  const c = collector();
  await signup(db, { email: "gone@x.com", password: "password1", secret: SECRET, sendEmail: c.sendEmail, newUserId: () => "ug" });
  assert.ok(db._otps.get("gone@x.com"));
  const r = await removeUser(db, { userId: "ug", currentPassword: "password1", confirmPhrase: "delete my account" });
  assert.equal(r.ok, true);
  assert.equal(db._otps.get("gone@x.com"), undefined);
});

test("ResetPasswordPage: a server render without a token prop doesn't claim the link is broken", () => {
  // On the server the URL isn't known yet; the token arrives on the client.
  const html = renderToStaticMarkup(h(ResetPasswordPage, { forgotHref: "/forgot" }));
  assert.ok(html.includes("Choose a new password"));
  assert.ok(!html.includes("missing its token"));
  assert.ok(!html.includes('type="password"'));
  // An explicitly empty token is still reported, and announced to screen readers.
  const empty = renderToStaticMarkup(h(ResetPasswordPage, { token: "" }));
  assert.ok(empty.includes('role="alert"') && empty.includes("missing its token"));
});

test("verifyOtp with a password: the person entering the code decides the password", async () => {
  const { verifyPassword } = await import("../dist/index.js");
  const db = makeFakeDb();
  const c = collector();
  await signup(db, { email: "bind@x.com", password: "ownerpass1", secret: SECRET, sendEmail: c.sendEmail, newUserId: () => "ubind" });
  db._otps.get("bind@x.com").created_at -= 3600;
  // Someone else re-signs up for the same address; the owner receives the new code.
  await signup(db, { email: "bind@x.com", password: "intruder1", secret: SECRET, sendEmail: c.sendEmail });
  const code = codeFrom(c.sent.at(-1));
  // Too-short password is refused up front and does not spend a guess.
  assert.equal((await verifyOtp(db, { email: "bind@x.com", code, secret: SECRET, password: "short" })).error, "weak_password");
  assert.equal(db._otps.get("bind@x.com").attempts, 0);
  const r = await verifyOtp(db, { email: "bind@x.com", code, secret: SECRET, password: "ownerpass1" });
  assert.equal(r.ok, true);
  assert.ok(await verifyPassword("ownerpass1", await passwordOf(db, "ubind")));
  assert.equal(await verifyPassword("intruder1", await passwordOf(db, "ubind")), false);
});

test("verifyOtp with a password never changes a VERIFIED account's password", async () => {
  const db = makeFakeDb();
  const c = collector();
  await createUser(db, { id: "uver", email: "ver@x.com", passwordHash: await hashPassword("realpass1"), emailVerified: true });
  const before = await passwordOf(db, "uver");
  await signup(db, { email: "ver@x.com", password: "whatever1", secret: SECRET, sendEmail: c.sendEmail });
  const r = await verifyOtp(db, { email: "ver@x.com", code: codeFrom(c.sent.at(-1)), secret: SECRET, password: "newpass12" });
  assert.equal(r.ok, true);
  assert.equal(await passwordOf(db, "uver"), before);
});

test("requestEmailChange: currentPassword, when passed, must match", async () => {
  const db = makeFakeDb();
  const c = collector();
  await createUser(db, { id: "uc", email: "c@x.com", passwordHash: await hashPassword("rightpass1"), emailVerified: true });
  const base = { userId: "uc", newEmail: "c2@x.com", secret: SECRET, sendEmail: c.sendEmail, appUrl: "https://s.com" };
  assert.deepEqual(await requestEmailChange(db, { ...base, currentPassword: "wrongpass1" }), { ok: false, error: "invalid_credentials" });
  assert.deepEqual(await requestEmailChange(db, { ...base, currentPassword: "" }), { ok: false, error: "invalid_credentials" });
  assert.equal(c.sent.length, 0, "no confirm link goes out for a failed re-auth");
  assert.equal((await requestEmailChange(db, { ...base, currentPassword: "rightpass1" })).ok, true);
  assert.equal((await requestEmailChange(db, base)).ok, true, "omitted: unchanged behaviour");
  // OAuth-only accounts have no password to check.
  await createUser(db, { id: "uo", email: "o@x.com", passwordHash: OAUTH_ONLY_HASH, emailVerified: true });
  assert.equal((await requestEmailChange(db, { ...base, userId: "uo", newEmail: "o2@x.com", currentPassword: "anything" })).ok, true);
});

test("confirmEmailChange notifies the old address when given a sender", async () => {
  const db = makeFakeDb();
  const c = collector();
  await createUser(db, { id: "un", email: "old@x.com", passwordHash: await hashPassword("password1"), emailVerified: true });
  await requestEmailChange(db, { userId: "un", newEmail: "new@x.com", secret: SECRET, sendEmail: c.sendEmail, appUrl: "https://s.com" });
  const notices = collector();
  const r = await confirmEmailChange(db, { token: tokenFrom(c.sent[0]), secret: SECRET, sendEmail: notices.sendEmail, appName: "Acme" });
  assert.equal(r.ok, true);
  assert.equal(notices.sent.length, 1);
  assert.equal(notices.sent[0].to, "old@x.com");
  assert.ok(notices.sent[0].text.includes("new@x.com") && notices.sent[0].subject.includes("Acme"));
  assert.ok(!notices.sent[0].html.includes("token="), "the notice carries no link that could undo or redo the change");
});

test("confirmEmailChange still succeeds when the notice can't be sent", async () => {
  const db = makeFakeDb();
  const c = collector();
  await createUser(db, { id: "uf2", email: "old2@x.com", passwordHash: await hashPassword("password1"), emailVerified: true });
  await requestEmailChange(db, { userId: "uf2", newEmail: "new2@x.com", secret: SECRET, sendEmail: c.sendEmail, appUrl: "https://s.com" });
  const r = await confirmEmailChange(db, { token: tokenFrom(c.sent[0]), secret: SECRET, sendEmail: async () => { throw new Error("smtp down"); } });
  assert.deepEqual(r, { ok: true, userId: "uf2", email: "new2@x.com" });
});

test("a password reset can't be overwritten by a password left pending at signup", async () => {
  const { verifyPassword } = await import("../dist/index.js");
  const db = makeFakeDb();
  const c = collector();
  await signup(db, { email: "pr@x.com", password: "firstpass1", secret: SECRET, sendEmail: c.sendEmail, newUserId: () => "upr" });
  db._otps.get("pr@x.com").created_at -= 3600;
  // A second signup call leaves a different password pending with a live code.
  await signup(db, { email: "pr@x.com", password: "otherpass1", secret: SECRET, sendEmail: c.sendEmail });
  const staleCode = codeFrom(c.sent.at(-1));
  // The inbox owner resets the password via the emailed link.
  await requestPasswordReset(db, { email: "pr@x.com", secret: SECRET, sendEmail: c.sendEmail, appUrl: "https://s.com" });
  const r = await resetPassword(db, { token: tokenFrom(c.sent.at(-1)), newPassword: "resetpass1", secret: SECRET });
  assert.equal(r.ok, true);
  assert.equal((await getUserById(db, "upr")).email_verified, 1, "using the emailed link proves the inbox");
  assert.equal(db._otps.get("pr@x.com"), undefined, "outstanding code and pending password are gone");
  assert.equal((await verifyOtp(db, { email: "pr@x.com", code: staleCode, secret: SECRET })).error, "invalid_code");
  assert.ok(await verifyPassword("resetpass1", await passwordOf(db, "upr")));
});

test("changePassword drops a pending signup password too", async () => {
  const { verifyPassword } = await import("../dist/index.js");
  const db = makeFakeDb();
  const c = collector();
  await signup(db, { email: "cp@x.com", password: "firstpass1", secret: SECRET, sendEmail: c.sendEmail, newUserId: () => "ucp" });
  db._otps.get("cp@x.com").created_at -= 3600;
  await signup(db, { email: "cp@x.com", password: "otherpass1", secret: SECRET, sendEmail: c.sendEmail });
  assert.equal((await changePassword(db, { userId: "ucp", currentPassword: "firstpass1", newPassword: "chosenpass1" })).ok, true);
  // Verifying afterwards (fresh code) keeps the password the user just chose.
  await resendOtp(db, { email: "cp@x.com", secret: SECRET, sendEmail: c.sendEmail, cooldownSeconds: 0 });
  assert.equal((await verifyOtp(db, { email: "cp@x.com", code: codeFrom(c.sent.at(-1)), secret: SECRET })).ok, true);
  assert.ok(await verifyPassword("chosenpass1", await passwordOf(db, "ucp")));
});

test("email validation: same accept/reject shape, linear on hostile input", async () => {
  const db = makeFakeDb();
  const c = collector();
  const tryEmail = (email) => signup(db, { email, password: "password1", secret: SECRET, sendEmail: c.sendEmail });
  for (const bad of ["", "plain", "@x.com", "a@", "a@x", "a@.com", "a@x.", "a@@x.com", "a@b@x.com", "a b@x.com", "a@x .com", "a@x .com", "a\t@x.com"]) {
    assert.equal((await tryEmail(bad)).error, "invalid_email", JSON.stringify(bad));
  }
  for (const good of ["a@x.com", "  Mixed.Case+tag@Sub.Example.co  ", "a@x..com", "a@b.c"]) {
    assert.equal((await tryEmail(good)).ok, true, good);
  }
  // The shape that made the old pattern backtrack; must be rejected promptly.
  const t0 = performance.now();
  assert.equal((await tryEmail("!@!." + "!.".repeat(200_000))).error, "invalid_email");
  assert.ok(performance.now() - t0 < 500, "validation is not super-linear");
});

test("ForgotPasswordPage shows no error region before anything has been submitted", () => {
  const html = renderToStaticMarkup(h(ForgotPasswordPage, { loginHref: "/login" }));
  assert.ok(html.includes("Send reset link"));
  assert.ok(!html.includes('role="alert"'));
});

test("email change works for user ids and addresses that contain a colon", async () => {
  const db = makeFakeDb();
  const c = collector();
  const base = { secret: SECRET, sendEmail: c.sendEmail, appUrl: "https://s.com" };
  const tokenOf = (mail) => new URL(mail.text.match(/https?:\S+/)[0]).searchParams.get("token");
  await createUser(db, { id: "org:42:user:7", email: "colon@x.com", passwordHash: await hashPassword("password1") });
  await createUser(db, { id: "plain", email: "plain@x.com", passwordHash: await hashPassword("password1") });

  assert.equal((await requestEmailChange(db, { ...base, userId: "org:42:user:7", newEmail: "moved@x.com" })).ok, true);
  const r = await confirmEmailChange(db, { ...base, token: tokenOf(c.sent.at(-1)), sendEmail: undefined });
  assert.deepEqual(r, { ok: true, userId: "org:42:user:7", email: "moved@x.com" });

  // A colon in the address's local part is kept whole, not cut at the colon.
  assert.equal((await requestEmailChange(db, { ...base, userId: "plain", newEmail: "a:b@x.com" })).ok, true);
  const r2 = await confirmEmailChange(db, { ...base, token: tokenOf(c.sent.at(-1)), sendEmail: undefined });
  assert.deepEqual(r2, { ok: true, userId: "plain", email: "a:b@x.com" });

  // Still dies with the password, and a subject without a stamp is refused.
  await requestEmailChange(db, { ...base, userId: "org:42:user:7", newEmail: "again@x.com" });
  await changePassword(db, { userId: "org:42:user:7", currentPassword: "password1", newPassword: "password2" });
  assert.equal((await confirmEmailChange(db, { ...base, token: tokenOf(c.sent.at(-1)) })).error, "invalid_token");
  const { signToken } = await import("../dist/index.js");
  for (const subject of ["plain", "plain:", "plain:short:x@y.co", `plain:${"0".repeat(16)}:x@y.co`, `plain:${await securityStamp(await getUserById(db, "plain"))}:`]) {
    const t = await signToken(SECRET, subject, "email_change", 60);
    assert.equal((await confirmEmailChange(db, { ...base, token: t })).error, "invalid_token", subject);
  }
});

test("VerifyEmailPage: the email prop prefills the server render", () => {
  const html = renderToStaticMarkup(h(VerifyEmailPage, { email: "pre@x.com" }));
  assert.ok(html.includes('value="pre@x.com"'));
});

test("requestPasswordReset with waitUntil answers before the email is sent, for any address", async () => {
  const db = makeFakeDb();
  await createUser(db, { id: "uw", email: "wait@x.com", passwordHash: await hashPassword("password1") });
  const sent = [];
  let release;
  const gate = new Promise((r) => { release = r; });
  const sendEmail = async (m) => { await gate; sent.push(m); }; // a slow mail provider
  const deferred = [];
  const base = { secret: SECRET, sendEmail, appUrl: "https://s.com", waitUntil: (p) => deferred.push(p) };

  // Returns while the provider is still "sending": the answer no longer waits on it.
  assert.deepEqual(await requestPasswordReset(db, { ...base, email: "wait@x.com" }), { ok: true });
  assert.equal(sent.length, 0);
  assert.equal(deferred.length, 1, "the send was handed to waitUntil");
  assert.deepEqual(await requestPasswordReset(db, { ...base, email: "nobody@x.com" }), { ok: true });
  assert.equal(deferred.length, 1, "nothing to send for an unknown address");

  release();
  await Promise.all(deferred);
  assert.equal(sent.length, 1);
  const r = await resetPassword(db, { token: tokenFrom(sent[0]), newPassword: "password2", secret: SECRET });
  assert.equal(r.ok, true, "the deferred link works");

  // A failure in the background stays there.
  const failing = [];
  await requestPasswordReset(db, { ...base, email: "wait@x.com", sendEmail: async () => { throw new Error("smtp down"); }, waitUntil: (p) => failing.push(p) });
  await requestPasswordReset(db, { ...base, email: "wait@x.com", secret: "", waitUntil: (p) => failing.push(p) });
  assert.deepEqual(await Promise.all(failing), [undefined, undefined]);
});

// ---------------------------------------------------------------- links are bound to the account's email
test("a password-reset link dies once the account's email has changed", async () => {
  const db = makeFakeDb();
  await createUser(db, { id: "u1", email: "old@x.com", passwordHash: await hashPassword("oldpassw") });
  const c = collector();
  const base = { secret: SECRET, sendEmail: c.sendEmail, appUrl: "https://s.com" };
  // A reset link lands in the old inbox...
  await requestPasswordReset(db, { ...base, email: "old@x.com" });
  const resetToken = tokenFrom(c.sent.at(-1));
  // ...then the account moves to a new address.
  await requestEmailChange(db, { ...base, userId: "u1", newEmail: "new@x.com" });
  assert.equal((await confirmEmailChange(db, { token: tokenFrom(c.sent.at(-1)), secret: SECRET })).ok, true);

  const before = await passwordOf(db, "u1");
  assert.equal((await resetPassword(db, { token: resetToken, newPassword: "oldinbox1", secret: SECRET })).error, "invalid_token");
  assert.equal(await passwordOf(db, "u1"), before);

  // A link requested for the new address works as usual.
  await requestPasswordReset(db, { ...base, email: "new@x.com" });
  assert.equal((await resetPassword(db, { token: tokenFrom(c.sent.at(-1)), newPassword: "newinbox1", secret: SECRET })).ok, true);
});

test("an email-change link dies once the email has changed: no replay after a later change", async () => {
  const db = makeFakeDb();
  await createUser(db, { id: "u1", email: "a@x.com", passwordHash: await hashPassword("password1") });
  const c = collector();
  const base = { secret: SECRET, sendEmail: c.sendEmail, appUrl: "https://s.com" };
  await requestEmailChange(db, { ...base, userId: "u1", newEmail: "b@x.com" });
  const toB = tokenFrom(c.sent.at(-1));
  // Two links outstanding at once: only the first one used takes effect.
  await requestEmailChange(db, { ...base, userId: "u1", newEmail: "other@x.com" });
  const toOther = tokenFrom(c.sent.at(-1));
  assert.equal((await confirmEmailChange(db, { token: toB, secret: SECRET })).ok, true);
  assert.equal((await confirmEmailChange(db, { token: toOther, secret: SECRET })).error, "invalid_token");

  await requestEmailChange(db, { ...base, userId: "u1", newEmail: "c@x.com" });
  assert.equal((await confirmEmailChange(db, { token: tokenFrom(c.sent.at(-1)), secret: SECRET })).ok, true);
  // The old link to b@x.com must not move the account back.
  assert.equal((await confirmEmailChange(db, { token: toB, secret: SECRET })).error, "invalid_token");
  assert.equal((await getUserById(db, "u1")).email, "c@x.com");
});

test("SignupPage renders the form, the sign-in link and the SSO slot", async () => {
  const html = renderToStaticMarkup(h(SignupPage, { loginHref: "/login", ssoSlot: h("div", { id: "sso" }) }));
  assert.ok(html.includes("Create your account") && html.includes("Create account"));
  assert.ok(html.includes('type="email"') && html.includes('autoComplete="email"'));
  assert.ok(html.includes('type="password"') && html.includes('autoComplete="new-password"') && html.includes('minLength="8"'));
  assert.ok(html.includes("At least 8 characters."));
  assert.ok(html.includes('href="/login"') && html.includes('id="sso"'));
  assert.ok(!html.includes('role="alert"')); // nothing has gone wrong yet
  assert.ok(!renderToStaticMarkup(h(SignupPage, {})).includes("Sign in")); // link hidden without loginHref
  assert.ok(renderToStaticMarkup(h(SignupPage, { minPasswordLength: 12 })).includes("At least 12 characters."));

  const { readFileSync } = await import("node:fs");
  const src = readFileSync(new URL("../dist/react/SignupPage.js", import.meta.url), "utf8");
  assert.ok(!/from\s+["']next/.test(src), "SignupPage leaked next/*");
});

test("requestPasswordReset: a misconfiguration answers the same for registered and unknown addresses", async () => {
  const db = makeFakeDb();
  await createUser(db, { id: "u1", email: "a@x.com", passwordHash: await hashPassword("oldpassw") });
  const c = collector();
  const seen = [];
  const broken = [
    { secret: "", appUrl: "https://s.com" },             // secret not set
    { secret: SECRET, appUrl: undefined },                // appUrl not set
    { secret: SECRET, appUrl: "https://s.com", renderReset: () => { throw new Error("template bug"); } },
  ];
  for (const cfg of broken) {
    for (const email of ["a@x.com", "nobody@x.com"]) {
      assert.deepEqual(await requestPasswordReset(db, { sendEmail: c.sendEmail, ...cfg, email, onError: (e) => seen.push(e) }), { ok: true });
    }
  }
  assert.equal(c.sent.length, 0);
  assert.equal(seen.length, broken.length); // reported once per failure, for the real account only
  // Nor does a waitUntil that throws (ctx.waitUntil passed unbound) or a logger that rejects.
  const before = seen.length;
  assert.deepEqual(await requestPasswordReset(db, { sendEmail: c.sendEmail, secret: SECRET, appUrl: "https://s.com", email: "a@x.com",
    waitUntil: () => { throw new TypeError("Illegal invocation"); }, onError: (e) => seen.push(e) }), { ok: true });
  assert.equal(seen.length, before + 1);
  assert.equal(c.sent.length, 1); // the email still went out
  assert.deepEqual(await requestPasswordReset(db, { sendEmail: c.sendEmail, secret: "", appUrl: "https://s.com", email: "a@x.com", onError: async () => { throw new Error("log down"); } }), { ok: true });
  // A logger that throws doesn't change the answer.
  assert.deepEqual(await requestPasswordReset(db, { sendEmail: c.sendEmail, secret: "", appUrl: "https://s.com", email: "a@x.com", onError: () => { throw new Error("log down"); } }), { ok: true });
});

test("verifyOtp unverifiedOnly: a code can't stand in for the password of a verified account", async () => {
  const db = makeFakeDb();
  const c = collector();
  const base = { secret: SECRET, sendEmail: c.sendEmail };
  await signup(db, { ...base, email: "v@x.com", password: "password1" });
  // A new account verifies as usual with the option on.
  const first = await verifyOtp(db, { email: "v@x.com", code: codeFrom(c.sent.at(-1)), secret: SECRET, unverifiedOnly: true });
  assert.equal(first.ok, true);

  // Anyone can call signup for that address again; the owner gets a code.
  await signup(db, { ...base, email: "v@x.com", password: "attacker1" });
  const code = codeFrom(c.sent.at(-1));
  assert.deepEqual(await verifyOtp(db, { email: "v@x.com", code, secret: SECRET, unverifiedOnly: true }), { ok: false, error: "invalid_code" });
  // Default behaviour is unchanged: without the option the same code is accepted.
  assert.equal((await verifyOtp(db, { email: "v@x.com", code, secret: SECRET })).ok, true);
});

test("a failed send doesn't arm the resend cooldown: the retry really sends", async () => {
  const db = makeFakeDb();
  const c = collector();
  const down = async () => { throw new Error("provider down"); };
  // New account, provider down, then back up.
  assert.deepEqual(await signup(db, { email: "s@x.com", password: "password1", secret: SECRET, sendEmail: down }), { ok: false, error: "send_failed" });
  assert.equal((await signup(db, { email: "s@x.com", password: "password1", secret: SECRET, sendEmail: c.sendEmail })).ok, true);
  assert.equal(c.sent.length, 1); // was 0: the retry answered "pending" inside the cooldown and sent nothing
  assert.equal((await verifyOtp(db, { email: "s@x.com", code: codeFrom(c.sent[0]), secret: SECRET })).ok, true);

  // Same for resendOtp, and for a template that throws.
  await signup(db, { email: "r@x.com", password: "password1", secret: SECRET, sendEmail: c.sendEmail });
  db._otps.get("r@x.com").created_at -= 3600;
  assert.deepEqual(await resendOtp(db, { email: "r@x.com", secret: SECRET, sendEmail: down }), { ok: false, error: "send_failed" });
  assert.deepEqual(await resendOtp(db, { email: "r@x.com", secret: SECRET, sendEmail: c.sendEmail, renderOtp: () => { throw new Error("template bug"); } }), { ok: false, error: "send_failed" });
  assert.deepEqual(await resendOtp(db, { email: "r@x.com", secret: SECRET, sendEmail: c.sendEmail }), { ok: true, status: "sent" });
  assert.equal((await verifyOtp(db, { email: "r@x.com", code: codeFrom(c.sent.at(-1)), secret: SECRET })).ok, true);
  assert.deepEqual(await signup(db, { email: "t@x.com", password: "password1", secret: SECRET, sendEmail: c.sendEmail, renderOtp: () => { throw new Error("template bug"); } }), { ok: false, error: "send_failed" });

  // A failed send must not hand back spent guesses...
  await signup(db, { email: "g@x.com", password: "password1", secret: SECRET, sendEmail: c.sendEmail });
  for (let i = 0; i < 4; i++) await verifyOtp(db, { email: "g@x.com", code: "000000x", secret: SECRET });
  db._otps.get("g@x.com").created_at -= 3600;
  assert.equal((await resendOtp(db, { email: "g@x.com", secret: SECRET, sendEmail: down })).error, "send_failed");
  assert.equal((await resendOtp(db, { email: "g@x.com", secret: SECRET, sendEmail: c.sendEmail })).ok, true);
  assert.equal(db._otps.get("g@x.com").attempts, 4);

  // ...or disturb a code that a concurrent request stored and delivered meanwhile.
  await signup(db, { email: "p@x.com", password: "password1", secret: SECRET, sendEmail: c.sendEmail });
  let release;
  const slowFail = () => new Promise((_, reject) => { release = () => reject(new Error("timeout")); });
  const slow = resendOtp(db, { email: "p@x.com", secret: SECRET, sendEmail: slowFail, cooldownSeconds: 0 });
  while (!release) await new Promise((r) => setTimeout(r, 1));
  assert.equal((await resendOtp(db, { email: "p@x.com", secret: SECRET, sendEmail: c.sendEmail, cooldownSeconds: 0 })).ok, true);
  const delivered = codeFrom(c.sent.at(-1));
  release();
  assert.equal((await slow).error, "send_failed");
  assert.ok(db._otps.get("p@x.com").created_at > 0); // the delivered code keeps its cooldown
  assert.equal((await verifyOtp(db, { email: "p@x.com", code: delivered, secret: SECRET })).ok, true);
});

test("verifyOtp: a code sent as a JSON number keeps its leading zeros", async () => {
  const { hashOtp, upsertOtp } = await import("../dist/d1/index.js");
  const db = makeFakeDb();
  await createUser(db, { id: "z1", email: "z@x.com", passwordHash: await hashPassword("password1") });
  await upsertOtp(db, "z@x.com", await hashOtp("012345", SECRET), Math.floor(Date.now() / 1000) + 600);
  assert.equal((await verifyOtp(db, { email: "z@x.com", code: 12345, secret: SECRET })).ok, true);
});

test("requestEmailChange: a missing secret or appUrl, or a throwing template, is send_failed, not a throw", async () => {
  const db = makeFakeDb();
  await createUser(db, { id: "u1", email: "old@x.com", passwordHash: await hashPassword("password1") });
  const c = collector();
  const base = { userId: "u1", newEmail: "new@x.com", sendEmail: c.sendEmail, secret: SECRET, appUrl: "https://s.com" };
  for (const over of [{ secret: "" }, { appUrl: undefined }, { renderEmailChange: () => { throw new Error("template bug"); } }]) {
    assert.deepEqual(await requestEmailChange(db, { ...base, ...over }), { ok: false, error: "send_failed" });
  }
  assert.equal(c.sent.length, 0);
  assert.equal((await requestEmailChange(db, base)).ok, true);
});

test("createPasswordResetToken: a site-sent reset link works once, and follows the account's email and password", async () => {
  const { createPasswordResetToken, securityStamp } = await import("../dist/d1/index.js");
  const { signToken } = await import("../dist/index.js");
  const db = makeFakeDb();
  await createUser(db, { id: "u1", email: "a@x.com", passwordHash: await hashPassword("oldpassw") });
  const make = async (opts) => createPasswordResetToken(await getUserById(db, "u1"), { secret: SECRET, ...opts });
  const reset = (token, newPassword) => resetPassword(db, { token, newPassword, secret: SECRET });

  const token = await make();
  assert.equal((await reset(token, "newpassw1")).ok, true);
  assert.equal((await reset(token, "newpassw2")).error, "invalid_token"); // used

  // Dies with the address it was made for.
  const stale = await make();
  const c = collector();
  await requestEmailChange(db, { userId: "u1", newEmail: "b@x.com", secret: SECRET, sendEmail: c.sendEmail, appUrl: "https://s.com" });
  assert.equal((await confirmEmailChange(db, { token: tokenFrom(c.sent.at(-1)), secret: SECRET })).ok, true);
  assert.equal((await reset(stale, "newpassw3")).error, "invalid_token");

  // The pre-0.8.0 hand-built format (securityStamp) is refused: README "Upgrading".
  const user = await getUserById(db, "u1");
  const old = await signToken(SECRET, `u1:${await securityStamp(user)}`, "password_reset", 3600);
  assert.equal((await reset(old, "newpassw4")).error, "invalid_token");

  await assert.rejects(make({ secret: "" }));
  await assert.rejects(make({ ttlSeconds: NaN }));
});
