// Runs against the built dist/. `npm test` builds first.
// Uses Node's built-in test runner — no test framework dependency.
import { test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { createElement as h } from "react";

import {
  hashPassword,
  verifyPassword,
  signToken,
  verifyToken,
  isOwner,
  parseAllowlist,
  newUlid,
  randomSecret,
  sha256Hex,
  createSessionCookie,
  readSession,
  clearSessionCookie,
  serializeCookie,
  readCookie,
  constantTimeEqual,
  b64urlEncode,
  b64urlDecode,
  b64urlEncodeString,
  emailAllowed,
  parseDomains,
  parseAccessMode,
  signRelay,
  verifyRelay,
} from "../dist/index.js";

import {
  startOAuth,
  handleOAuthCallback,
  configuredProviders,
  isProviderConfigured,
  providerName,
  clearStateCookie,
} from "../dist/oauth.js";

import { LoginPage, SsoButtons } from "../dist/react/index.js";

// ---------------------------------------------------------------- encoding
test("b64url round-trips arbitrary bytes", () => {
  const bytes = new Uint8Array([0, 1, 250, 255, 64, 63]);
  assert.deepEqual(b64urlDecode(b64urlEncode(bytes)), bytes);
});

test("constantTimeEqual", () => {
  assert.ok(constantTimeEqual(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 3])));
  assert.ok(!constantTimeEqual(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 4])));
  assert.ok(!constantTimeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2, 3])));
});

// ---------------------------------------------------------------- passwords
test("password hash verifies and rejects", async () => {
  const h1 = await hashPassword("hunter2");
  assert.ok(h1.startsWith("pbkdf2$100000$"));
  assert.ok(await verifyPassword("hunter2", h1));
  assert.ok(!(await verifyPassword("wrong", h1)));
});

test("verifyPassword rejects malformed stored hash", async () => {
  assert.ok(!(await verifyPassword("x", "not-a-hash")));
  assert.ok(!(await verifyPassword("x", "pbkdf2$5$a$b"))); // iterations too low
});

// ---------------------------------------------------------------- tokens
test("signToken / verifyToken round-trip and purpose binding", async () => {
  const t = await signToken("secret", "user-1", "session", 3600);
  assert.equal(await verifyToken("secret", t, "session"), "user-1");
  assert.equal(await verifyToken("secret", t, "confirm"), null); // wrong purpose
  assert.equal(await verifyToken("wrong-secret", t, "session"), null);
  assert.equal(await verifyToken("secret", t + "x", "session"), null); // tampered
});

test("verifyToken rejects expired", async () => {
  const t = await signToken("secret", "u", "session", -1);
  assert.equal(await verifyToken("secret", t, "session"), null);
});

test("verifyToken returns null (not throws) on malformed/garbage tokens", async () => {
  // atob() throws a DOMException on non-base64 input; a bad token is "invalid",
  // not an error — these must all resolve to null, never reject.
  for (const bad of ["garbage.token", "...", "a.b.c", "!!!.???", ".", "x."]) {
    assert.equal(await verifyToken("secret", bad, "session"), null, `for ${JSON.stringify(bad)}`);
  }
});

// ---------------------------------------------------------------- random
test("newUlid is 26 chars and time-sortable", () => {
  const a = newUlid(1000);
  const b = newUlid(2000);
  assert.equal(a.length, 26);
  assert.ok(a < b);
});

test("randomSecret + sha256Hex", async () => {
  assert.notEqual(randomSecret(), randomSecret());
  assert.match(await sha256Hex("abc"), /^[0-9a-f]{64}$/);
});

// ---------------------------------------------------------------- owner allowlist
test("isOwner allowlist semantics", () => {
  assert.ok(isOwner("a@x.com, b@x.com", "B@X.COM")); // case-insensitive
  assert.ok(!isOwner("a@x.com", "c@x.com"));
  assert.ok(isOwner("", "anyone@x.com")); // empty allowlist => any
  assert.ok(!isOwner("a@x.com", "")); // empty email never owner
  assert.equal(parseAllowlist("a@x.com, ,b@x.com").size, 2);
});

// ---------------------------------------------------------------- cookies + session
test("serializeCookie defaults are hardened", () => {
  const c = serializeCookie("sess", "v", { maxAgeSeconds: 60 });
  assert.ok(c.includes("HttpOnly") && c.includes("Secure") && c.includes("SameSite=Lax"));
  assert.ok(c.includes("Max-Age=60"));
});

test("readCookie extracts a value", () => {
  const req = new Request("https://x.com", { headers: { Cookie: "a=1; sess=hello; b=2" } });
  assert.equal(readCookie(req, "sess"), "hello");
  assert.equal(readCookie(req, "missing"), null);
});

test("session cookie round-trips", async () => {
  const cfg = { secret: "s", cookieName: "sess" };
  const setCookie = await createSessionCookie(cfg, "owner@x.com");
  const value = setCookie.split(";")[0].split("=").slice(1).join("=");
  const req = new Request("https://x.com", { headers: { Cookie: `sess=${value}` } });
  assert.equal(await readSession(cfg, req), "owner@x.com");
  assert.ok(clearSessionCookie(cfg).includes("Max-Age=0"));
});

// ---------------------------------------------------------------- oauth: config
test("configuredProviders filters by credentials", () => {
  const cfg = {
    clients: {
      google: { clientId: "a", clientSecret: "b" },
      github: { clientId: "c", clientSecret: "d" },
      microsoft: { clientId: "e", clientSecret: "f" },
    },
    stateSecret: "x",
    redirectUri: (p) => `https://s.com/${p}`,
  };
  assert.deepEqual(configuredProviders(cfg), ["google", "github", "microsoft"]);

  const partial = { ...cfg, clients: { google: cfg.clients.google } };
  assert.deepEqual(configuredProviders(partial), ["google"]);
  assert.ok(!isProviderConfigured(partial, "github"));
  assert.equal(providerName("microsoft"), "Microsoft");
});

const OAUTH = {
  clients: {
    google: { clientId: "g-id", clientSecret: "g-sec" },
    github: { clientId: "gh-id", clientSecret: "gh-sec" },
    microsoft: { clientId: "ms-id", clientSecret: "ms-sec", tenantId: "my-tenant" },
  },
  stateSecret: "state-secret",
  redirectUri: (p) => `https://site.com/api/auth/oauth/${p}/callback`,
};

// ---------------------------------------------------------------- oauth: authorize URLs
test("google authorize url", async () => {
  const res = await startOAuth(OAUTH, "google");
  assert.equal(res.status, 302);
  const u = new URL(res.headers.get("Location"));
  assert.equal(u.origin + u.pathname, "https://accounts.google.com/o/oauth2/v2/auth");
  assert.equal(u.searchParams.get("scope"), "openid email profile");
  assert.equal(u.searchParams.get("access_type"), "online");
  assert.equal(u.searchParams.get("prompt"), "select_account");
  assert.equal(u.searchParams.get("redirect_uri"), "https://site.com/api/auth/oauth/google/callback");
  // state cookie matches the state param + is hardened
  const state = u.searchParams.get("state");
  const setCookie = res.headers.get("Set-Cookie");
  assert.ok(setCookie.includes(`oauth_state=${state}`));
  assert.ok(setCookie.includes("HttpOnly") && setCookie.includes("Secure"));
});

test("github authorize url", async () => {
  const u = new URL((await startOAuth(OAUTH, "github")).headers.get("Location"));
  assert.equal(u.origin + u.pathname, "https://github.com/login/oauth/authorize");
  assert.equal(u.searchParams.get("scope"), "read:user user:email");
  assert.equal(u.searchParams.get("access_type"), null); // no google-only params
});

test("microsoft authorize url uses tenant + response_mode", async () => {
  const u = new URL((await startOAuth(OAUTH, "microsoft")).headers.get("Location"));
  assert.equal(u.pathname, "/my-tenant/oauth2/v2.0/authorize");
  assert.equal(u.searchParams.get("response_mode"), "query");
  assert.ok(u.searchParams.get("scope").includes("User.Read"));
});

test("microsoft defaults to common tenant", async () => {
  const cfg = { ...OAUTH, clients: { microsoft: { clientId: "x", clientSecret: "y" } } };
  const u = new URL((await startOAuth(cfg, "microsoft")).headers.get("Location"));
  assert.ok(u.pathname.startsWith("/common/oauth2"));
});

test("startOAuth on unconfigured provider returns 503", async () => {
  const cfg = { ...OAUTH, clients: { google: OAUTH.clients.google } };
  assert.equal((await startOAuth(cfg, "github")).status, 503);
});

// ---------------------------------------------------------------- oauth: callback rejections (no network)
test("callback rejects missing state cookie (CSRF)", async () => {
  const r = await handleOAuthCallback(OAUTH, "google", new Request("https://site.com/cb?code=x&state=abc"));
  assert.deepEqual(r, { ok: false, error: "bad_state" });
});

test("callback rejects state mismatch (CSRF)", async () => {
  const req = new Request("https://site.com/cb?code=x&state=abc", { headers: { Cookie: "oauth_state=other" } });
  assert.equal((await handleOAuthCallback(OAUTH, "google", req)).error, "bad_state");
});

test("callback rejects forged (unsigned) state even if cookie matches param", async () => {
  const req = new Request("https://site.com/cb?code=x&state=forged", { headers: { Cookie: "oauth_state=forged" } });
  assert.equal((await handleOAuthCallback(OAUTH, "google", req)).error, "bad_state");
});

test("callback rejects missing code", async () => {
  const req = new Request("https://site.com/cb?state=abc", { headers: { Cookie: "oauth_state=abc" } });
  assert.equal((await handleOAuthCallback(OAUTH, "google", req)).error, "missing_code");
});

test("callback surfaces provider error param", async () => {
  const r = await handleOAuthCallback(OAUTH, "google", new Request("https://site.com/cb?error=access_denied"));
  assert.equal(r.error, "provider_error:access_denied");
});

test("clearStateCookie expires the cookie", () => {
  assert.ok(clearStateCookie(OAUTH).includes("Max-Age=0"));
});

// ---------------------------------------------------------------- react UI
test("LoginPage renders form with defaults", () => {
  const html = renderToStaticMarkup(h(LoginPage, {}));
  assert.ok(html.includes('type="email"'));
  assert.ok(html.includes('type="password"'));
  assert.ok(html.includes("Welcome back"));
  assert.ok(!html.includes("Create account")); // no links unless hrefs given
});

test("LoginPage renders links + sso slot when provided", () => {
  const html = renderToStaticMarkup(
    h(LoginPage, {
      signupHref: "/signup",
      forgotHref: "/forgot",
      ssoSlot: h(SsoButtons, { providers: ["google"] }),
    }),
  );
  assert.ok(html.includes("Create account"));
  assert.ok(html.includes("/forgot"));
  assert.ok(html.includes("/api/auth/oauth/google/start"));
});

test("SsoButtons renders all three providers", () => {
  const html = renderToStaticMarkup(h(SsoButtons, { providers: ["google", "github", "microsoft"] }));
  assert.equal((html.match(/\/start/g) || []).length, 3);
  assert.ok(html.includes("/api/auth/oauth/google/start"));
  assert.ok(html.includes("/api/auth/oauth/github/start"));
  assert.ok(html.includes("/api/auth/oauth/microsoft/start"));
});

test("SsoButtons renders nothing for empty list", () => {
  assert.equal(renderToStaticMarkup(h(SsoButtons, { providers: [] })), "");
});

// ---------------------------------------------------------------- access policy
test("parseDomains normalizes + strips @", () => {
  const d = parseDomains(" Aswincloud.com, @Example.COM ,, ");
  assert.deepEqual([...d].sort(), ["aswincloud.com", "example.com"]);
  assert.equal(parseDomains(undefined).size, 0);
});

test("parseAccessMode falls back to owners on unknown/empty", () => {
  assert.equal(parseAccessMode("public"), "public");
  assert.equal(parseAccessMode("DOMAIN"), "domain");
  assert.equal(parseAccessMode("owners"), "owners");
  assert.equal(parseAccessMode("nonsense"), "owners");
  assert.equal(parseAccessMode(undefined), "owners");
});

test("emailAllowed: public mode lets any non-empty email in", () => {
  assert.equal(emailAllowed({ mode: "public", email: "anyone@x.com" }), true);
  assert.equal(emailAllowed({ mode: "public", email: "" }), false);
  assert.equal(emailAllowed({ mode: "public", email: "   " }), false);
});

test("emailAllowed: owners mode is the strict allowlist", () => {
  const owners = "me@x.com, you@y.com";
  assert.equal(emailAllowed({ mode: "owners", email: "ME@X.com", owners }), true);
  assert.equal(emailAllowed({ mode: "owners", email: "stranger@z.com", owners }), false);
  // empty owners ⇒ isOwner treats as "anyone" — document that callers must supply owners.
  assert.equal(emailAllowed({ mode: "owners", email: "any@x.com", owners: "" }), true);
  assert.equal(emailAllowed({ mode: "owners", email: "", owners }), false);
});

test("emailAllowed: domain mode allows in-domain + explicit owners, rejects others", () => {
  const domains = "aswincloud.com";
  const owners = "guest@gmail.com";
  assert.equal(emailAllowed({ mode: "domain", email: "a@aswincloud.com", domains }), true);
  assert.equal(emailAllowed({ mode: "domain", email: "a@OTHER.com", domains }), false);
  // off-domain owner still allowed (union)
  assert.equal(emailAllowed({ mode: "domain", email: "guest@gmail.com", domains, owners }), true);
  // no owners list ⇒ off-domain rejected (must NOT inherit isOwner empty="anyone")
  assert.equal(emailAllowed({ mode: "domain", email: "x@other.com", domains, owners: "" }), false);
  // malformed email ⇒ false
  assert.equal(emailAllowed({ mode: "domain", email: "no-at-sign", domains }), false);
  assert.equal(emailAllowed({ mode: "domain", email: "trailing@", domains }), false);
});

// ---------------------------------------------------------------- broker relay
test("signRelay / verifyRelay round-trips claims", async () => {
  const tok = await signRelay("site-secret", { email: "u@x.com", provider: "google", nonce: "n1" });
  const claims = await verifyRelay("site-secret", tok);
  assert.deepEqual(claims, { email: "u@x.com", provider: "google", nonce: "n1", emailVerified: true });
});

test("relay carries providerUserId when present, omits it otherwise", async () => {
  // Present: round-trips and is returned.
  const withId = await signRelay("s", { email: "u@x.com", provider: "github", nonce: "n", providerUserId: "12345" });
  assert.deepEqual(await verifyRelay("s", withId), {
    email: "u@x.com",
    provider: "github",
    nonce: "n",
    providerUserId: "12345",
    emailVerified: true,
  });
  // Absent: claims have no providerUserId key (back-compat with single-key sites).
  const without = await signRelay("s", { email: "u@x.com", provider: "google", nonce: "n" });
  const claims = await verifyRelay("s", without);
  assert.equal("providerUserId" in claims, false);
  // Empty string is treated as absent (not packed).
  const empty = await signRelay("s", { email: "u@x.com", provider: "google", nonce: "n", providerUserId: "" });
  assert.equal("providerUserId" in (await verifyRelay("s", empty)), false);
});

test("verifyRelay rejects wrong secret, tamper, expiry, malformed", async () => {
  const tok = await signRelay("site-a-secret", { email: "u@x.com", provider: "github", nonce: "n" });
  assert.equal(await verifyRelay("site-b-secret", tok), null); // different site's secret
  assert.equal(await verifyRelay("site-a-secret", tok + "x"), null); // tampered
  assert.equal(await verifyRelay("site-a-secret", "garbage.token"), null); // malformed (0.3.1 fix)
  const expired = await signRelay("site-a-secret", { email: "u@x.com", provider: "google", nonce: "n" }, -1);
  assert.equal(await verifyRelay("site-a-secret", expired), null); // expired
});

test("verifyRelay rejects a token signed for a different purpose", async () => {
  // A session token must not pass as a relay (purpose binding).
  const sess = await signToken("site-secret", "u@x.com", "session", 3600);
  assert.equal(await verifyRelay("site-secret", sess), null);
});

// ---------------------------------------------------------------- oauth: Microsoft email verification
// Graph's mail / userPrincipalName are free text any tenant admin can set, so a
// Microsoft email is verified only by the ID token's xms_edov claim ("nOAuth").

const TID = "11111111-2222-3333-4444-555555555555";
const unsignedJwt = (claims) =>
  `${b64urlEncodeString(JSON.stringify({ alg: "RS256", typ: "JWT" }))}.${b64urlEncodeString(JSON.stringify(claims))}.sig`;
const msClaims = (over = {}) => ({
  aud: "ms-id",
  iss: `https://login.microsoftonline.com/${TID}/v2.0`,
  tid: TID,
  exp: Math.floor(Date.now() / 1000) + 3600,
  email: "real@example.com",
  xms_edov: true,
  ...over,
});

// Drive handleOAuthCallback for Microsoft with a valid signed state, stubbing
// the token endpoint (returning `idToken`) and Graph /me (returning `graph`).
async function microsoftCallback({ idToken, graph = { id: "graph-oid", mail: "admin-typed@victim.com" }, cfg = OAUTH }) {
  const state = await signToken(cfg.stateSecret, "nonce-1", "oauth_state", 600);
  const req = new Request(`https://site.com/cb?code=abc&state=${encodeURIComponent(state)}`, {
    headers: { cookie: `oauth_state=${state}` },
  });
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    const u = String(url);
    if (u.includes("/oauth2/v2.0/token")) {
      return Response.json({ access_token: "at", ...(idToken ? { id_token: idToken } : {}) });
    }
    if (u.startsWith("https://graph.microsoft.com/v1.0/me")) return Response.json(graph);
    throw new Error(`unexpected fetch ${u}`);
  };
  try {
    return await handleOAuthCallback(cfg, "microsoft", req);
  } finally {
    globalThis.fetch = realFetch;
  }
}
const ACCEPT_UNVERIFIED = { ...OAUTH, requireVerifiedEmail: false };

test("microsoft: xms_edov=true verifies, using the ID token's email", async () => {
  const r = await microsoftCallback({ idToken: unsignedJwt(msClaims()) });
  assert.equal(r.ok, true);
  assert.equal(r.user.email, "real@example.com", "the address xms_edov vouches for, not Graph mail");
  assert.equal(r.user.emailVerified, true);
  assert.equal(r.user.providerUserId, "graph-oid", "stable id unchanged so existing links still match");
});

test("microsoft: an admin-set Graph email without xms_edov is NOT verified (nOAuth)", async () => {
  // Default config rejects it outright.
  for (const idToken of [unsignedJwt(msClaims({ xms_edov: false })), unsignedJwt(msClaims({ xms_edov: undefined })), undefined]) {
    const r = await microsoftCallback({ idToken });
    assert.equal(r.ok, false);
    assert.equal(r.error, "email_not_verified");
  }
});

test("microsoft: requireVerifiedEmail:false passes an unverified identity through, marked unverified", async () => {
  const r = await microsoftCallback({ idToken: unsignedJwt(msClaims({ xms_edov: false })), cfg: ACCEPT_UNVERIFIED });
  assert.equal(r.ok, true);
  assert.equal(r.user.emailVerified, false);
  assert.equal(r.user.email, "admin-typed@victim.com");
});

test("microsoft: xms_edov sent as the string \"true\" also verifies", async () => {
  const r = await microsoftCallback({ idToken: unsignedJwt(msClaims({ xms_edov: "true" })) });
  assert.equal(r.ok, true);
  assert.equal(r.user.emailVerified, true);
});

test("microsoft: an ID token for another app, expired, or from a mismatched issuer is refused", async () => {
  const bad = [
    msClaims({ aud: "someone-elses-app" }),
    msClaims({ exp: Math.floor(Date.now() / 1000) - 10 }),
    msClaims({ iss: "https://login.microsoftonline.com/other-tenant/v2.0" }),
    msClaims({ tid: undefined }),
  ];
  for (const c of bad) {
    const r = await microsoftCallback({ idToken: unsignedJwt(c), cfg: ACCEPT_UNVERIFIED });
    assert.equal(r.ok, false, JSON.stringify(c));
    assert.equal(r.error, "userinfo_failed");
  }
  const notJwt = await microsoftCallback({ idToken: "not-a-jwt", cfg: ACCEPT_UNVERIFIED });
  assert.equal(notJwt.error, "userinfo_failed");
});

test("relay: emailVerified:false round-trips; verified relays are byte-identical to before", async () => {
  const unverified = await signRelay("s", { email: "u@x.com", provider: "microsoft", nonce: "n", emailVerified: false });
  assert.equal((await verifyRelay("s", unverified)).emailVerified, false);
  // A verified relay carries no extra field, so old sites see the same token shape.
  const a = await signRelay("s", { email: "u@x.com", provider: "google", nonce: "n" });
  const b = await signRelay("s", { email: "u@x.com", provider: "google", nonce: "n", emailVerified: true });
  const payloadOf = async (t) => JSON.parse(await verifyToken("s", t, "relay"));
  assert.deepEqual(await payloadOf(a), await payloadOf(b));
  assert.equal("v" in (await payloadOf(b)), false);
  assert.equal((await verifyRelay("s", a)).emailVerified, true, "old-format relays read as verified");
});

// ---------------------------------------------------------------- hardening: hostile input never throws
test("readCookie: malformed percent-encoding reads as no cookie instead of throwing", () => {
  const req = new Request("https://x", { headers: { Cookie: "a=1; sess=%E0%A4%A; b=2" } });
  assert.equal(readCookie(req, "sess"), null);
  assert.equal(readCookie(req, "b"), "2");
});

test("readCookie: exact name match, tolerant spacing, '=' inside the value", () => {
  const req = new Request("https://x", { headers: { Cookie: "xsess=no;sess=a.b=c ;  other=hello%20world" } });
  assert.equal(readCookie(req, "sess"), "a.b=c");
  assert.equal(readCookie(req, "other"), "hello world");
  assert.equal(readCookie(req, "ses"), null);
  assert.equal(readCookie(req, "s.ss"), null, "the name is a literal, not a pattern");
  assert.equal(readCookie(new Request("https://x"), "sess"), null);
});

test("readSession: a garbage session cookie is just 'not signed in'", async () => {
  const cfg = { secret: "s3cret", cookieName: "sess" };
  for (const v of ["%", "%zz.%zz", "a.b.c", "....", "=", "%E0%A4%A"]) {
    const req = new Request("https://x", { headers: { Cookie: `sess=${v}` } });
    assert.equal(await readSession(cfg, req), null, v);
  }
});

test("an empty or missing secret fails closed", async () => {
  await assert.rejects(() => signToken("", "u1", "session", 60), /secret is empty/);
  await assert.rejects(() => signToken(undefined, "u1", "session", 60), /secret is empty/);
  const t = await signToken("real-secret", "u1", "session", 60);
  assert.equal(await verifyToken("", t, "session"), null);
  assert.equal(await verifyToken(undefined, t, "session"), null);
  const req = new Request("https://x", { headers: { Cookie: `sess=${t}` } });
  assert.equal(await readSession({ secret: undefined, cookieName: "sess" }, req), null);
});

test("verifyToken only returns string subjects", async () => {
  // A validly signed payload that is not the expected shape is still invalid.
  const { createHmac } = await import("node:crypto");
  const forge = (obj) => {
    const body = b64urlEncodeString(JSON.stringify(obj));
    return `${body}.${createHmac("sha256", "k").update(body).digest("base64url")}`;
  };
  assert.equal(await verifyToken("k", forge({ s: "ok", p: "session" }), "session"), "ok");
  assert.equal(await verifyToken("k", forge({ s: { a: 1 }, p: "session" }), "session"), null);
  assert.equal(await verifyToken("k", forge(null), "session"), null);
});

test("callback: the provider error code is reduced to a safe token", async () => {
  const hostile = encodeURIComponent("x&next=//evil.example/<script>\r\nSet-Cookie: a=b");
  const r = await handleOAuthCallback(OAUTH, "google", new Request(`https://site.com/cb?error=${hostile}`));
  assert.equal(r.ok, false);
  assert.match(r.error, /^provider_error:[A-Za-z0-9_.-]+$/);
  const long = await handleOAuthCallback(OAUTH, "google", new Request(`https://site.com/cb?error=${"a".repeat(500)}`));
  assert.equal(long.error.length, "provider_error:".length + 64);
});

test("callback: a provider profile with no email or id is userinfo_failed, not a throw", async () => {
  const run = async (profile) => {
    const state = await signToken(OAUTH.stateSecret, "nonce-1", "oauth_state", 600);
    const req = new Request(`https://site.com/cb?code=abc&state=${encodeURIComponent(state)}`, {
      headers: { cookie: `oauth_state=${state}` },
    });
    const realFetch = globalThis.fetch;
    globalThis.fetch = async (url) =>
      String(url).includes("/token") ? Response.json({ access_token: "at" }) : Response.json(profile);
    try {
      return await handleOAuthCallback(OAUTH, "google", req);
    } finally {
      globalThis.fetch = realFetch;
    }
  };
  assert.deepEqual(await run({ sub: "g-1" }), { ok: false, error: "userinfo_failed" });
  assert.deepEqual(await run({ email: "a@b.com", email_verified: true }), { ok: false, error: "userinfo_failed" });
  const ok = await run({ sub: "g-1", email: " Mixed@Example.com ", email_verified: true });
  assert.deepEqual(ok, { ok: true, user: { providerUserId: "g-1", email: "mixed@example.com", emailVerified: true } });
});

test("oauth state is bound to the provider it was issued for", async () => {
  const start = await startOAuth(OAUTH, "google");
  const state = new URL(start.headers.get("Location")).searchParams.get("state");
  assert.match(await verifyToken(OAUTH.stateSecret, state, "oauth_state"), /^google:/);
  const mk = () => new Request(`https://site.com/cb?code=abc&state=${encodeURIComponent(state)}`, { headers: { cookie: `oauth_state=${state}` } });
  const realFetch = globalThis.fetch;
  let fetched = 0;
  globalThis.fetch = async () => { fetched++; return new Response("no", { status: 400 }); };
  try {
    assert.deepEqual(await handleOAuthCallback(OAUTH, "github", mk()), { ok: false, error: "bad_state" });
    assert.equal(fetched, 0, "refused before any code exchange");
    // On its own provider the state passes and the flow reaches the token exchange.
    assert.equal((await handleOAuthCallback(OAUTH, "google", mk())).error, "token_exchange_failed");
  } finally {
    globalThis.fetch = realFetch;
  }
});

test("verifyPassword: an undecodable stored hash is a failed check, not a throw", async () => {
  assert.equal(await verifyPassword("x", "pbkdf2$100000$!!not base64!!$%%%"), false);
  assert.equal(await verifyPassword("x", "pbkdf2$100000$$"), false);
});

// ---------------------------------------------------------------- token lifetime
test("signToken refuses a lifetime that isn't a finite number (it would never expire)", async () => {
  // NaN/Infinity serialize to "no expiry"; a string concatenates into a
  // timestamp centuries away. Each used to produce a token valid forever.
  for (const bad of [NaN, Infinity, -Infinity, "3600", "abc", {}, true]) {
    await assert.rejects(() => signToken("secret", "u", "session", bad), RangeError, `for ${String(bad)}`);
  }
  // Unchanged: omitted / 0 means no expiry, a positive number expires, a negative one is already expired.
  for (const forever of [undefined, 0]) {
    const t = await signToken("secret", "u", "session", forever);
    assert.equal(await verifyToken("secret", t, "session"), "u");
    assert.ok(!("e" in JSON.parse(Buffer.from(t.split(".")[0], "base64url").toString())));
  }
  const t = await signToken("secret", "u", "session", 60);
  const { e } = JSON.parse(Buffer.from(t.split(".")[0], "base64url").toString());
  assert.ok(Math.abs(e - (Math.floor(Date.now() / 1000) + 60)) <= 1);
});

test("verifyToken rejects a signed token whose expiry is not a number", async () => {
  // What older versions minted for the lifetimes above: correctly signed, but
  // with an expiry that can't be honoured. Invalid now, not eternal.
  const { createHmac } = await import("node:crypto");
  const forge = (payload) => {
    const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
    return `${body}.${createHmac("sha256", "secret").update(body).digest("base64url")}`;
  };
  assert.equal(await verifyToken("secret", forge({ s: "u", p: "session" }), "session"), "u", "the forge helper signs correctly");
  for (const e of [null, "17984052143600", "soon", {}, true]) {
    assert.equal(await verifyToken("secret", forge({ s: "u", p: "session", e }), "session"), null, `for ${JSON.stringify(e)}`);
  }
});

test("verifyToken / verifyPassword: a missing value is a failed check, not a throw", async () => {
  for (const bad of [undefined, null, 42, {}]) {
    assert.equal(await verifyToken("secret", bad, "session"), null);
    assert.equal(await verifyPassword("pw", bad), false);
    assert.equal(await verifyPassword(bad, await hashPassword("pw")), false);
  }
});

test("createSessionCookie refuses a bad ttlSeconds instead of issuing an endless session", async () => {
  for (const bad of [NaN, Infinity, 0, -60, "3600"]) {
    const cfg = { secret: "s", cookieName: "sess", ttlSeconds: bad };
    await assert.rejects(() => createSessionCookie(cfg, "u"), RangeError, `for ${String(bad)}`);
  }
  const c = await createSessionCookie({ secret: "s", cookieName: "sess", ttlSeconds: 90.7 }, "u");
  assert.ok(c.includes("Max-Age=90"), "Max-Age is a whole number of seconds");
  assert.ok((await createSessionCookie({ secret: "s", cookieName: "sess" }, "u")).includes(`Max-Age=${30 * 24 * 60 * 60}`));
});

// ---------------------------------------------------------------- cookie values
test("serializeCookie: a value can't add attributes, and round-trips through readCookie", () => {
  for (const value of ["/next; Domain=other.example", "a b", 'say "hi", ok', "back\\slash", "naïve ☃ 😀", "tab\there", "line\r\nbreak"]) {
    const header = serializeCookie("c", value);
    const attrs = header.split("; ");
    assert.deepEqual(attrs.slice(1), ["Path=/", "HttpOnly", "Secure", "SameSite=Lax"], `attributes intact for ${JSON.stringify(value)}`);
    assert.ok(/^c=[\x21\x23-\x2b\x2d-\x3a\x3c-\x5b\x5d-\x7e]*$/.test(attrs[0]), `only cookie-octets in ${attrs[0]}`);
    const req = new Request("https://x.com", { headers: { Cookie: attrs[0] } });
    assert.equal(readCookie(req, "c"), value);
  }
});

test("serializeCookie: values that were already safe are byte-identical", async () => {
  const token = await signToken("secret", "owner@x.com", "session", 60);
  for (const value of [token, "", "v", "a%20b", "abc-_.~!*'()", "k=v&x=y", encodeURIComponent("/next; x")]) {
    assert.equal(serializeCookie("c", value).split("; ")[0], `c=${value}`);
  }
});

test("isOwner / emailAllowed: a missing or non-string email is nobody, not a throw", () => {
  for (const bad of [undefined, null, 42, {}]) {
    assert.equal(isOwner("", bad), false); // not even under the allow-anyone empty list
    assert.equal(isOwner("a@x.com", bad), false);
    for (const mode of ["public", "owners", "domain"]) {
      assert.equal(emailAllowed({ mode, email: bad, owners: "a@x.com", domains: "x.com" }), false);
    }
  }
});

test("emailAllowed: a mode that isn't one of the three allows nobody", () => {
  for (const mode of [undefined, "", "Public", "everyone"]) {
    assert.equal(emailAllowed({ mode, email: "a@x.com", owners: "a@x.com", domains: "x.com" }), false);
  }
});

test("github: a profile without a user id is userinfo_failed, not the id \"undefined\"", async () => {
  const run = async (profile, emails) => {
    const state = await signToken(OAUTH.stateSecret, "github:nonce-1", "oauth_state", 600);
    const req = new Request(`https://site.com/cb?code=abc&state=${encodeURIComponent(state)}`, {
      headers: { cookie: `oauth_state=${state}` },
    });
    const realFetch = globalThis.fetch;
    globalThis.fetch = async (url) => {
      const u = String(url);
      if (u.includes("/login/oauth/access_token")) return Response.json({ access_token: "at" });
      if (u.endsWith("/user/emails")) return Response.json(emails ?? []);
      return Response.json(profile);
    };
    try {
      return await handleOAuthCallback(OAUTH, "github", req);
    } finally {
      globalThis.fetch = realFetch;
    }
  };
  assert.deepEqual(await run({ email: "a@b.com" }), { ok: false, error: "userinfo_failed" });
  assert.deepEqual(await run({ id: null, email: "a@b.com" }), { ok: false, error: "userinfo_failed" });
  assert.deepEqual(await run({ id: 7, email: "a@b.com" }), { ok: true, user: { providerUserId: "7", email: "a@b.com", emailVerified: true } });
  // The /user/emails fallback: only an explicit verified:true counts.
  assert.deepEqual(await run({ id: 7, email: null }, [{ email: "p@b.com", primary: true, verified: true }]),
    { ok: true, user: { providerUserId: "7", email: "p@b.com", emailVerified: true } });
  assert.deepEqual(await run({ id: 7, email: null }, [{ email: "p@b.com", primary: true, verified: "yes" }]),
    { ok: false, error: "email_not_verified" });
});
