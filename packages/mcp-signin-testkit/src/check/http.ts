import { createHash, randomBytes } from "node:crypto";

export const b64url = (b: Buffer) => b.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
export const randomString = (n = 32) => b64url(randomBytes(n));

export function pkce() {
  const verifier = randomString(32);
  const challenge = b64url(createHash("sha256").update(verifier).digest());
  return { verifier, challenge };
}

export interface Http {
  get(url: string, headers?: Record<string, string>): Promise<Res>;
  post(url: string, body: string, headers: Record<string, string>): Promise<Res>;
  request(url: string, init: RequestInit): Promise<Res>;
}

export interface Res {
  status: number;
  headers: Headers;
  text: string;
  json: unknown;
  ms: number;
  /** Set when the request failed outright (network, timeout). */
  error?: string;
}

export function makeHttp(doFetch: typeof fetch, timeoutMs: number): Http {
  const request = async (url: string, init: RequestInit): Promise<Res> => {
    const t0 = Date.now();
    try {
      const r = await doFetch(url, { redirect: "manual", signal: AbortSignal.timeout(timeoutMs), ...init });
      const text = await r.text();
      let json: unknown;
      try {
        json = text ? JSON.parse(text) : undefined;
      } catch {
        json = undefined;
      }
      return { status: r.status, headers: r.headers, text, json, ms: Date.now() - t0 };
    } catch (e) {
      return {
        status: 0,
        headers: new Headers(),
        text: "",
        json: undefined,
        ms: Date.now() - t0,
        error: e instanceof Error ? e.message : String(e),
      };
    }
  };
  return {
    request,
    get: (url, headers = {}) => request(url, { method: "GET", headers }),
    post: (url, body, headers) => request(url, { method: "POST", body, headers }),
  };
}

export const form = (p: Record<string, string | undefined>) => {
  const s = new URLSearchParams();
  for (const [k, v] of Object.entries(p)) if (v !== undefined) s.set(k, v);
  return s.toString();
};

export const FORM = { "content-type": "application/x-www-form-urlencoded" };

export const errorOf = (r: Res): string | undefined =>
  r.json && typeof r.json === "object" ? ((r.json as Record<string, unknown>).error as string | undefined) : undefined;

/** RFC 8414 / RFC 9728 path insertion. */
export function wellKnown(base: string, name: string): string {
  const u = new URL(base);
  const path = u.pathname === "/" ? "" : u.pathname.replace(/\/$/, "");
  return `${u.origin}/.well-known/${name}${path}`;
}

export const isLoopback = (u: URL) => u.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(u.hostname);

export function parseUrl(s: string | null | undefined): URL | null {
  if (!s) return null;
  try {
    return new URL(s);
  } catch {
    return null;
  }
}
