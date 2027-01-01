# @aswincloud/auth

[![npm](https://img.shields.io/npm/v/@aswincloud/auth?color=cb3837&logo=npm)](https://www.npmjs.com/package/@aswincloud/auth)
[![CI](https://github.com/Aswincloud/auth/actions/workflows/ci.yml/badge.svg)](https://github.com/Aswincloud/auth/actions/workflows/ci.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)
[![zero deps](https://img.shields.io/badge/dependencies-0-brightgreen)](#)

> Drop-in auth for Cloudflare Workers sites. Write the login plumbing **once**,
> reuse it across every site — each keeping its **own** database, fully isolated.

Shared, framework-agnostic auth primitives for Cloudflare Workers sites — signed
sessions, HMAC tokens, PBKDF2 password hashing, owner allowlists, and OAuth
(Google / GitHub / Microsoft) — plus an optional React login UI.

**Each consuming site brings its own D1 database and its own secrets. Nothing in
this package links sites together.** Security rests on your per-site
`SESSION_SECRET`, not on this code being private (it's public on purpose).

## Install

```sh
npm install @aswincloud/auth
```

## New site? Each gets its OWN database

This package never shares a database between sites — every site you build gets
its own isolated D1, so nothing is linked. Setting one up is one command:

```sh
# creates the D1, prints the binding to paste into wrangler.jsonc, applies the schema
npx aswincloud-auth-setup-db mysite-db
```

Or do it by hand:

```sh
npx wrangler d1 create mysite-db          # → copy the database_id it prints
# paste into wrangler.jsonc:
#   "d1_databases": [{ "binding": "DB", "database_name": "mysite-db",
#                      "database_id": "<id>" }]
npx wrangler d1 execute mysite-db --remote \
  --file=node_modules/@aswincloud/auth/schema.sql
```

`schema.sql` creates `users`, `oauth_identities`, and `otp_codes` — all
`IF NOT EXISTS`, so re-running is safe, and you add your own app tables
alongside them in your own migrations. Then set per-site secrets
(`SESSION_SECRET`, OAuth client ids).

## Two entry points

```ts
// Core — pure Web Crypto, zero deps, runs on any Worker.
import {
  hashPassword, verifyPassword,
  signToken, verifyToken,
  createSessionCookie, readSession, clearSessionCookie,
  isOwner,
} from "@aswincloud/auth";

// Optional React login UI — only multi-user sites need this.
import { LoginPage } from "@aswincloud/auth/react";
```

Owner-only Worker sites import only the core and never pull React in.

## Owner-only site (status / console style)

```ts
const session = { secret: env.SESSION_SECRET, cookieName: "sess" };

// after verifying the user (e.g. Google OAuth) and checking the allowlist:
if (!isOwner(env.OWNER_EMAILS, email)) return new Response("forbidden", { status: 403 });
const setCookie = await createSessionCookie(session, email);

// gate a request:
const who = await readSession(session, req);
if (!who) return Response.redirect(new URL("/api/auth/login", req.url), 302);
```

`ttlSeconds` (default 30 days) must be a positive number. A value that isn't —
`NaN`, or a string read straight from an env var — throws instead of issuing a
session that never expires, so convert first: `ttlSeconds: Number(env.SESSION_TTL) || undefined`.
`signToken` likewise rejects a lifetime that isn't a finite number.

**Tip — use a `__Host-` cookie name** (`cookieName: "__Host-sess"`,
`stateCookieName: "__Host-oauth_state"`). Browsers only accept such a cookie
when it is `Secure`, has `Path=/` and no `Domain` — which is what this package
already sends — so another subdomain of your domain can't plant or overwrite
it. Renaming the session cookie signs existing users out once.

`serializeCookie(name, value)` percent-encodes characters that are not legal in
a cookie value (space, `;`, `,`, `"`, `\`, controls, non-ASCII) and `readCookie`
decodes them, so a value can't add attributes to the cookie.

## Multi-user site (shiptrack style)

```ts
const hash = await hashPassword(plainPassword);          // on signup -> store in your D1
const ok = await verifyPassword(plainPassword, hash);    // on login
const setCookie = await createSessionCookie(session, userId);
```

## OAuth — Google, GitHub, Microsoft

One config drives all three providers. Configure only the ones you have
credentials for; `configuredProviders()` tells the UI which buttons to show.

```ts
import {
  startOAuth, handleOAuthCallback, configuredProviders, isOwner,
  createSessionCookie,
} from "@aswincloud/auth";

const origin = new URL(req.url).origin;
const oauth = {
  clients: {
    google:    { clientId: env.GOOGLE_CLIENT_ID,    clientSecret: env.GOOGLE_CLIENT_SECRET },
    github:    { clientId: env.GITHUB_CLIENT_ID,    clientSecret: env.GITHUB_CLIENT_SECRET },
    microsoft: { clientId: env.MICROSOFT_CLIENT_ID, clientSecret: env.MICROSOFT_CLIENT_SECRET,
                 tenantId: env.MICROSOFT_TENANT_ID }, // optional, defaults to "common"
  },
  stateSecret: env.STATE_SECRET,
  redirectUri: (p) => `${origin}/api/auth/oauth/${p}/callback`,
};

// GET /api/auth/oauth/:provider/start
return startOAuth(oauth, provider);   // 302 to provider + signed CSRF state cookie

// GET /api/auth/oauth/:provider/callback
const r = await handleOAuthCallback(oauth, provider, req);
if (!r.ok) return Response.redirect(`${origin}/login?oauth_error=${encodeURIComponent(r.error)}`, 302);
// r.user = { providerUserId, email, emailVerified } — verified by the provider.

// Owner-only site: gate on the allowlist.
if (!isOwner(env.OWNER_EMAILS, r.user.email)) return new Response("forbidden", { status: 403 });
const setCookie = await createSessionCookie(session, r.user.email);

// Multi-user site: look up / create the user in YOUR D1, then issue the session.
// The package never touches a database — each site keeps its own, fully isolated.
```

## Who can sign in — access policy

`emailAllowed` decides whether a provider-verified email may sign in, in one of
three modes a site picks (e.g. from an `ACCESS_MODE` env):

```ts
import { emailAllowed } from "@aswincloud/auth";

// "public"  → any authenticated email
// "domain"  → only emails in ACCESS_DOMAINS (owners, if any, also allowed)
// "owners"  → only emails in the OWNER_EMAILS allowlist (strict "only me")
if (!emailAllowed({
  mode: env.ACCESS_MODE,          // "public" | "domain" | "owners"
  email: r.user.email,
  owners: env.OWNER_EMAILS,       // comma-separated
  domains: env.ACCESS_DOMAINS,    // comma-separated, e.g. "aswincloud.com"
})) return new Response("forbidden", { status: 403 });
```

`parseAccessMode(raw)` normalizes the env string (unknown ⇒ `"owners"`, the safe
default). Pure and zero-dep.

> **Set `OWNER_EMAILS` when you use `"owners"` mode.** `isOwner` treats an
> _empty_ allowlist as "any authenticated email" (the behaviour the original
> sites relied on), so `"owners"` with no owners configured lets everyone in.
> In `"domain"` mode an empty owners list adds nobody.

## Central OAuth broker (relay)

For many sites that shouldn't each register their own OAuth client, a central
broker authenticates with the provider once and relays the verified email back
to each site, signed with a **per-site shared secret** (`RELAY_SECRET`):

```ts
import { signRelay, verifyRelay } from "@aswincloud/auth";

// On the broker, after handleOAuthCallback succeeds:
const relay = await signRelay(site.relaySecret, { email, provider, nonce, providerUserId });
// → 302 back to the site with ?relay=<relay>
// providerUserId is optional: owner-only sites can omit it (token shape is then
// unchanged); multi-user sites link accounts on (provider, providerUserId).

// On the site's callback:
const claims = await verifyRelay(env.RELAY_SECRET, relayToken); // {email,provider,nonce,providerUserId?} | null
if (!claims || claims.nonce !== expectedNonce) return forbidden();
```

Short-lived (2 min) and purpose-bound; the `nonce` (echoed from the site's start
request) defends against replay. The broker Worker itself lives outside this
package; these are just the shared sign/verify helpers.

Provider notes: Google & Microsoft return verified emails; GitHub falls back to
`/user/emails` for the primary verified address. Microsoft uses your tenant in
the URL. CSRF is the HMAC-signed state cookie (checked against the returned
`state` param). Zero-dependency, pure `fetch` + Web Crypto.

## SSO buttons (React)

```tsx
import { SsoButtons } from "@aswincloud/auth/react";

// providers usually comes from configuredProviders(oauth) on the server
<SsoButtons providers={["google", "github", "microsoft"]} />
```

Renders `<a href="/api/auth/oauth/{provider}/start">` buttons with real
provider logos. Drop it into `<LoginPage ssoSlot={...} />` to get SSO + password
on one screen.

## React login UI

```tsx
import { LoginPage } from "@aswincloud/auth/react";

<LoginPage
  action="/api/auth/login"
  onSuccess={() => location.assign("/dashboard")}
  signupHref="/signup"
  forgotHref="/forgot"
/>;
```

Framework-agnostic — no `next/*` imports, so it runs on Next, Vite, or plain
React. Self-contained default styling; every element overridable via `styles`.
Navigation is yours via `onSuccess`. Drop SSO buttons in through `ssoSlot`.

## User-management flows — `@aswincloud/auth/d1`

A separate, opt-in entry point with DB-backed flows for multi-user sites:
signup + OTP verify, password reset, change password/username, self-service
email change, and account removal. The core stays zero-dep — only import `/d1`
where you need it.

Flows are **functions, not HTTP handlers**: each takes your D1 binding + plain
values and returns `{ ok: true, … } | { ok: false, error: "<code>" }` — never
throws. You own the routing, the session cookie, and the email provider.

```ts
import {
  signup, verifyOtp, requestPasswordReset, resetPassword,
  changePassword, requestEmailChange, confirmEmailChange, removeUser,
  type EmailSender,
} from "@aswincloud/auth/d1";
import { createSessionCookie } from "@aswincloud/auth";

// You inject the email provider — the package never hardcodes one:
const sendEmail: EmailSender = async ({ to, subject, html, text }) => {
  await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: { Authorization: `Bearer ${env.RESEND_API_KEY}`, "Content-Type": "application/json" },
    body: JSON.stringify({ from: env.MAIL_FROM, to, subject, html, text }),
  });
};

// POST /api/auth/forgot
await requestPasswordReset(env.DB, {
  email, secret: env.TOKEN_SECRET, sendEmail, appUrl: origin,
  waitUntil: ctx.waitUntil.bind(ctx), // send after responding, so timing doesn't reveal the account
  onError: (e) => console.error("reset email failed", e), // optional: the only place a failure shows up
}); // always { ok: true } — no account enumeration, even when misconfigured

// POST /api/auth/reset
const r = await resetPassword(env.DB, { token, newPassword, secret: env.TOKEN_SECRET });
if (!r.ok) return json({ error: r.error }, 400);

// POST /api/auth/verify  → issue the session yourself on success
const v = await verifyOtp(env.DB, { email, code, secret: env.TOKEN_SECRET });
if (v.ok) setCookie(await createSessionCookie(session, v.userId));
```

**Pass the password at verification.** Anyone can call `signup` for an address
they don't own, so the code alone proves who controls the inbox, not who chose
the password. Give `verifyOtp` the password typed by the person entering the
code and a still-unverified account is set to that one (a verified account's
password is never touched):

```ts
const v = await verifyOtp(env.DB, { email, code, password, secret: env.TOKEN_SECRET });
// <VerifyEmailPage password={passwordFromSignupForm} /> POSTs { email, code, password }
```

**Codes and existing accounts.** `signup` emails a code to any address,
registered or not, so its answer doesn't reveal which. By default `verifyOtp`
accepts that code for an already-verified account too, so an endpoint that
issues a session on success lets the code stand in for the password. If a
password (or OAuth) should be the only way into an existing account, pass
`unverifiedOnly: true` — a verified account's code then gets the ordinary
`invalid_code`. Either way, rate-limit the signup and verify endpoints.

**Email changes.** Changing the email and then resetting the password takes
over an account, so pass `currentPassword` to `requestEmailChange` to
re-authenticate the request, and `sendEmail` to `confirmEmailChange` so the old
address is told about the change (`emailChangedNoticeEmail`). Both are optional.

**Emailed links follow the inbox.** Reset and email-change links are bound to
the account's password *and* its email at the time they were sent. A reset link
stops working once the password or the email changes, and so does an
email-change link, including the one just used. (A link revives only if the
account goes back to the same email and password before it expires.) Links
issued by 0.7.1 or earlier stop working on upgrade; they last an hour by
default, so ask again for a fresh one.

**Sending a reset link yourself** (an admin "force reset", say): get the token
from `createPasswordResetToken`, and send it only to that account's address.

```ts
const token = await createPasswordResetToken(user, { secret: env.TOKEN_SECRET }); // 1h; ttlSeconds to change
const resetUrl = `${origin}/reset?token=${encodeURIComponent(token)}`;
```

**Upgrading from 0.7.1 or earlier:** if your site signs its own
`password_reset` token from `securityStamp(user)`, switch it to
`createPasswordResetToken` in the same change. `resetPassword` no longer accepts
tokens built that way. `securityStamp` itself is unchanged, so sessions bound to
it keep working.

`resendOtp` re-issues the code with the same guess budget, but **clears any
password a re-signup left pending**: anyone can call `signup` for an unverified
address, so that password may not be the inbox owner's. To let the person who
enters the code choose the password, pass `password` to `verifyOtp` (and to
`VerifyEmailPage`). Once all five guesses on a live code are spent, `resendOtp`
answers `cooldown` (and a repeat `signup` sends nothing) until that code
expires: a code sent sooner would inherit the spent budget and be refused.
`handleOAuthCallback` and these flows return error
codes rather than throwing on bad input — a missing or non-string field (an
absent JSON key) gets the flow's normal error code; a `provider_error:<code>` is reduced to
`[A-Za-z0-9_.-]` and at most 64 characters, but still `encodeURIComponent` it
before putting it in a redirect URL.

Pure email templates ship too (`passwordResetEmail`, `verifyEmail`, `otpEmail`,
`emailChangeEmail`, `emailChangedNoticeEmail`, `accountDeletedEmail`) returning
`{ subject, html, text }` — use them or write your own. Matching React pages:
`SignupPage`, `ForgotPasswordPage`, `ResetPasswordPage`, `VerifyEmailPage` from
`@aswincloud/auth/react`.

```tsx
import { SignupPage } from "@aswincloud/auth/react";

// POSTs { email, password } to /api/auth/signup (→ signup), then shows the code
// step, which POSTs { email, code, password } to /api/auth/verify (→ verifyOtp).
<SignupPage loginHref="/login" nextHref="/dashboard" />;
```

`SignupPage` keeps the chosen password in memory and sends it again with the
code, so wiring your verify endpoint to `verifyOtp({ email, code, password })`
gives you the recommended behaviour above with no extra work. Endpoints are
overridable (`action`, `verifyAction`, `resendAction`); `ssoSlot` takes
`<SsoButtons />` as on `LoginPage`.

**Branded emails** — to keep your own look instead of the built-in template,
pass a `render*` override to the sending flows; it gets the dynamic bits and
returns `{ subject, html, text }`:

```ts
await signup(env.DB, { email, password, secret, sendEmail,
  renderOtp: ({ code, ttlMinutes }) => myOtpEmail({ code, ttlMinutes }) });
// likewise: requestPasswordReset → renderReset({ resetUrl, ttlHours }),
//           requestEmailChange   → renderEmailChange({ confirmUrl, newEmail, ttlHours }).
```

When omitted, the built-in template is used (app name via `appName`).

**Schema (0.2.0):** the `users` table gained `name` + `is_admin`. New sites get
them from `schema.sql`. **Existing DBs** (created before 0.2.0) — run once:

```sql
ALTER TABLE users ADD COLUMN name TEXT;
ALTER TABLE users ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0;
```

Sites using only the core primitives (no `/d1`) need no migration.

## License

MIT
<!-- flip probe -->
