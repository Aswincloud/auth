/**
 * HMAC-SHA256 signed tokens:  <base64url(payload)>.<base64url(sig)>
 *
 * Extracted from shiptrack/tokens.ts and generalized. Used for sessions,
 * email-confirm links, password-reset links, OAuth state, etc. The `purpose`
 * is bound into the signature so a confirm token can't be replayed as a
 * session token.
 *
 * NOTE: purpose is a free-form string here (shiptrack hardcoded a union). Each
 * site picks its own purposes; keep them stable since they're part of the
 * signed payload.
 */

import { b64urlEncode, b64urlDecode } from "./encoding.js";
import { constantTimeEqual } from "./compare.js";

interface Payload {
  /** subject — the userId / email / watchId this token is about */
  s: string;
  /** purpose — bound into the signature */
  p: string;
  /** expiry, epoch seconds (optional = never expires) */
  e?: number;
}

async function hmac(secret: string, data: string): Promise<Uint8Array> {
  // A missing env var arrives here as undefined/"" and would otherwise sign with
  // an empty key (or throw an opaque import error, depending on the runtime).
  if (typeof secret !== "string" || secret.length === 0) {
    throw new TypeError("@aswincloud/auth: token secret is empty — is the secret set for this site?");
  }
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(data));
  return new Uint8Array(sig);
}

export async function signToken(
  secret: string,
  subject: string,
  purpose: string,
  expSeconds?: number,
): Promise<string> {
  const payload: Payload = { s: subject, p: purpose };
  // Omitted (or 0) means "never expires". Anything else must be a real number:
  // NaN/Infinity serialize to no expiry at all, and a string ("3600" straight
  // from an env var) concatenates into a timestamp far in the future. Either
  // would silently mint a token that never expires, so refuse instead.
  if (expSeconds !== undefined && expSeconds !== null) {
    if (typeof expSeconds !== "number" || !Number.isFinite(expSeconds)) {
      throw new RangeError("@aswincloud/auth: token lifetime must be a finite number of seconds");
    }
    if (expSeconds !== 0) payload.e = Math.floor(Date.now() / 1000) + expSeconds;
  }
  const body = b64urlEncode(new TextEncoder().encode(JSON.stringify(payload)));
  const sig = b64urlEncode(await hmac(secret, body));
  return `${body}.${sig}`;
}

/** Returns the subject if the token is valid for `purpose` and unexpired, else null. */
export async function verifyToken(
  secret: string,
  token: string,
  purpose: string,
): Promise<string | null> {
  // Callers hand this whatever a request carried (a missing JSON field arrives
  // as undefined); that is an invalid token, not a crash.
  if (typeof token !== "string") return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [body, sig] = parts as [string, string];
  let payload: Payload | null;
  try {
    // With no secret configured nothing can be trusted: hmac() throws and the
    // token is simply invalid (fail closed, without a 500 on every request).
    const expected = await hmac(secret, body);
    // Both decodes can throw on a malformed/garbage token (atob → DOMException);
    // a bad token is "invalid", not an error, so swallow and return null.
    const actual = b64urlDecode(sig);
    if (!constantTimeEqual(expected, actual)) return null;
    payload = JSON.parse(new TextDecoder().decode(b64urlDecode(body))) as Payload | null;
  } catch {
    return null;
  }
  if (!payload || typeof payload !== "object" || payload.p !== purpose) return null;
  // An expiry that is present but not a number can't be honoured; treat the
  // token as invalid rather than as one that never expires.
  if (payload.e !== undefined) {
    if (typeof payload.e !== "number" || !Number.isFinite(payload.e)) return null;
    if (payload.e < Math.floor(Date.now() / 1000)) return null;
  }
  return typeof payload.s === "string" ? payload.s : null;
}
