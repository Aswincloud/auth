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

/** Build a Set-Cookie header value with safe defaults (HttpOnly; Secure; SameSite=Lax; Path=/). */
export function serializeCookie(name: string, value: string, opts: CookieOptions = {}): string {
  const {
    maxAgeSeconds,
    path = "/",
    httpOnly = true,
    secure = true,
    sameSite = "Lax",
  } = opts;
  const parts = [`${name}=${value}`, `Path=${path}`];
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
