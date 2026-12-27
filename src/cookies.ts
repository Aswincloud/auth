/**
 * Cookie helpers. Unifies the secure-cookie builders duplicated in
 * status/auth.ts and shiptrack/auth.ts.
 */

export interface CookieOptions {
  maxAgeSeconds?: number;
  path?: string;
  httpOnly?: boolean;
  secure?: boolean;
  sameSite?: "Lax" | "Strict" | "None";
}

/**
 * Percent-encode the characters a cookie value may not contain (RFC 6265
 * cookie-octet): controls, space, `"`, `,`, `;`, `\` and anything non-ASCII.
 * Without this a value carrying "; Domain=…" would add attributes to the
 * cookie. Everything else — including "%" — is left exactly as given, so
 * tokens and values the caller already encoded are byte-identical to before.
 * readCookie() percent-decodes, so escaped values round-trip.
 */
function isUnsafeCookieChar(c: number): boolean {
  return c <= 0x20 || c >= 0x7f || c === 0x22 || c === 0x2c || c === 0x3b || c === 0x5c;
}

function escapeCookieValue(value: string): string {
  let safe = true;
  for (let i = 0; i < value.length && safe; i++) safe = !isUnsafeCookieChar(value.charCodeAt(i));
  if (safe) return value; // the common case: tokens, ids, already-encoded values
  let out = "";
  // Iterate by code point so a surrogate pair is encoded as one character.
  for (const ch of value) {
    const c = ch.codePointAt(0) as number;
    if (!isUnsafeCookieChar(c)) {
      out += ch;
    } else if (c < 0x80) {
      out += "%" + c.toString(16).toUpperCase().padStart(2, "0");
    } else {
      try {
        out += encodeURIComponent(ch);
      } catch {
        out += "%EF%BF%BD"; // a lone surrogate has no encoding; use U+FFFD
      }
    }
  }
  return out;
}

/**
 * Build a Set-Cookie header value with safe defaults (HttpOnly; Secure; SameSite=Lax; Path=/).
 *
 * Characters that are illegal in a cookie value are percent-encoded (and
 * decoded again by readCookie). A literal "%" is not touched: if your value can
 * contain one, encodeURIComponent() it yourself before passing it in.
 */
export function serializeCookie(name: string, value: string, opts: CookieOptions = {}): string {
  const {
    maxAgeSeconds,
    path = "/",
    httpOnly = true,
    secure = true,
    sameSite = "Lax",
  } = opts;
  const parts = [`${name}=${escapeCookieValue(String(value))}`, `Path=${path}`];
  if (httpOnly) parts.push("HttpOnly");
  if (secure) parts.push("Secure");
  parts.push(`SameSite=${sameSite}`);
  if (maxAgeSeconds !== undefined) parts.push(`Max-Age=${maxAgeSeconds}`);
  return parts.join("; ");
}

/** Read a single cookie value out of a Request's Cookie header. */
export function readCookie(req: Request, name: string): string | null {
  const header = req.headers.get("Cookie") ?? "";
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq < 0 || part.slice(0, eq).trim() !== name) continue;
    const raw = part.slice(eq + 1).trim();
    if (!raw) continue;
    try {
      return decodeURIComponent(raw);
    } catch {
      // A stray "%" is not valid percent-encoding. The header is attacker
      // controlled, so a bad value must read as "no cookie", never throw.
      return null;
    }
  }
  return null;
}
