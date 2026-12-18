/**
 * URL rules: redirect URIs, loopback matching (RFC 8252 §7.3), issuer and resource checks.
 */

export const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

export function parseUrl(s: string): URL | null {
  try {
    return new URL(s);
  } catch {
    return null;
  }
}

export function isLoopbackHttp(u: URL): boolean {
  return u.protocol === "http:" && LOOPBACK_HOSTS.has(u.hostname);
}

/**
 * A redirect URI a client may register: https (no fragment, no credentials),
 * or http on a loopback host. Custom schemes are refused in v1.
 */
export function checkRedirectUri(s: string): string | null {
  if (typeof s !== "string" || s.length === 0 || s.length > 2000) return "redirect URI must be a non-empty string";
  const u = parseUrl(s);
  if (!u) return `"${s}" is not a valid URL`;
  if (u.hash || s.includes("#")) return `"${s}" must not contain a fragment`;
  if (u.username || u.password) return `"${s}" must not contain a user name or password`;
  if (u.protocol === "https:") return null;
  if (isLoopbackHttp(u)) return null;
  return `"${s}" must use https (or http on localhost / 127.0.0.1 / [::1])`;
}

/**
 * Exact string match, except a loopback http redirect URI where the port is
 * ignored (native apps pick a free port at run time; RFC 8252 §7.3).
 */
export function redirectMatches(registered: string, requested: string): boolean {
  if (registered === requested) return true;
  const a = parseUrl(registered);
  const b = parseUrl(requested);
  if (!a || !b) return false;
  if (!isLoopbackHttp(a) || !isLoopbackHttp(b)) return false;
  if (a.hostname !== b.hostname) return false;
  if (b.username || b.password || b.hash || requested.includes("#")) return false;
  return a.pathname === b.pathname && a.search === b.search;
}

export function findRedirect(registered: string[], requested: string): boolean {
  return registered.some((r) => redirectMatches(r, requested));
}

/** Adds params to a redirect URI, keeping any query it already has. */
export function addParams(uri: string, params: Record<string, string | undefined>): string {
  const u = new URL(uri);
  for (const [k, v] of Object.entries(params)) if (v !== undefined) u.searchParams.set(k, v);
  return u.toString();
}

/** https, or http on a loopback host (for local development). */
export function isHttpsOrLocal(u: URL): boolean {
  return u.protocol === "https:" || isLoopbackHttp(u);
}

/** Issuer per RFC 8414: https, no query or fragment, no trailing slash. */
export function checkIssuer(s: string): string | null {
  const u = parseUrl(s);
  if (!u) return "issuer is not a valid URL";
  if (!isHttpsOrLocal(u)) return "issuer must use https (http only on localhost)";
  if (u.search || u.hash || s.includes("?") || s.includes("#")) return "issuer must not have a query or fragment";
  if (s.endsWith("/")) return "issuer must not end with a slash";
  if (u.username || u.password) return "issuer must not contain credentials";
  return null;
}

/** Resource URI per RFC 8707 / RFC 9728: absolute, no fragment. */
export function checkResource(s: string): string | null {
  const u = parseUrl(s);
  if (!u) return `resource "${s}" is not a valid URL`;
  if (!isHttpsOrLocal(u)) return `resource "${s}" must use https (http only on localhost)`;
  if (u.hash || s.includes("#")) return `resource "${s}" must not have a fragment`;
  return null;
}

/** "/.well-known/<name>" inserted before the path, as RFC 8414 §3.1 and RFC 9728 §3.1 describe. */
export function wellKnownUrl(base: string, name: string): string {
  const u = new URL(base);
  const path = u.pathname === "/" ? "" : u.pathname.replace(/\/$/, "");
  return `${u.origin}/.well-known/${name}${path}`;
}
