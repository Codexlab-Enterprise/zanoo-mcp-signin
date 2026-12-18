/**
 * Client ID Metadata Documents (CIMD): the client_id is an https URL that
 * serves the client's metadata as JSON.
 *
 * This file holds the runtime-neutral parts: which URLs may be client ids,
 * how a fetched document is checked, and the fetcher contract. The Node
 * fetcher with DNS pinning lives in ./node.ts, a fetch()-based one in ./fetch.ts.
 */

import { checkRedirectUri, parseUrl } from "../urls.js";

export interface CimdFetchResult {
  /** Parsed JSON body. */
  body: unknown;
  /** Cache-Control max-age in seconds, if the server sent one. */
  maxAgeSeconds?: number;
}

/** Fetches a client metadata document. Must refuse non-public addresses, redirects, big or slow answers. */
export type CimdFetcher = (url: URL) => Promise<CimdFetchResult>;

export class CimdError extends Error {
  constructor(
    public readonly reason:
      | "invalid_url"
      | "blocked_address"
      | "dns_failed"
      | "timeout"
      | "too_large"
      | "bad_status"
      | "redirect"
      | "bad_content_type"
      | "bad_json"
      | "invalid_document"
      | "not_allowed"
      | "rate_limited",
    message: string,
  ) {
    super(message);
    this.name = "CimdError";
  }
}

/** Limits used by every fetcher. */
export const CIMD_LIMITS = {
  timeoutMs: 3000,
  maxBytes: 5 * 1024,
  minCacheMs: 5 * 60_000,
  maxCacheMs: 24 * 3_600_000,
  staleMs: 24 * 3_600_000,
} as const;

/**
 * True if `clientId` has the shape of a CIMD client id. It must be https,
 * default port, have a path, and no credentials, query, fragment or dot segments.
 */
export function isCimdClientId(clientId: string): boolean {
  return cimdUrlProblem(clientId) === null;
}

export function cimdUrlProblem(clientId: string): string | null {
  if (!clientId.startsWith("https://")) return "client_id is not an https URL";
  if (clientId.length > 2000) return "client_id URL is too long";
  const u = parseUrl(clientId);
  if (!u) return "client_id is not a valid URL";
  if (u.protocol !== "https:") return "client_id must use https";
  if (u.port !== "") return "client_id must use the default https port";
  if (u.username || u.password) return "client_id must not contain credentials";
  if (u.search || clientId.includes("?")) return "client_id must not have a query";
  if (u.hash || clientId.includes("#")) return "client_id must not have a fragment";
  if (u.pathname === "/" || u.pathname === "") return "client_id must have a path";
  // The URL parser removes . and .. segments (also %2e forms) and lower-cases the host.
  // Requiring the normal form refuses dot segments and look-alike spellings in one step.
  if (u.toString() !== clientId) return "client_id must be a normalised URL (no . or .. segments, lower-case host)";
  return null;
}

export interface CimdClient {
  clientId: string;
  name?: string;
  uri?: string;
  logoUri?: string;
  redirectUris: string[];
}

const str = (v: unknown, max: number): string | undefined => (typeof v === "string" && v.length > 0 && v.length <= max ? v : undefined);

const httpsUrl = (v: unknown): string | undefined => {
  const s = str(v, 2000);
  if (!s) return undefined;
  const u = parseUrl(s);
  return u && u.protocol === "https:" && !u.username && !u.password ? s : undefined;
};

/**
 * Checks a fetched document. The kit authenticates CIMD clients as public
 * clients ("none"): the document must allow that.
 */
export function parseCimdDocument(clientId: string, doc: unknown): CimdClient {
  if (typeof doc !== "object" || doc === null || Array.isArray(doc))
    throw new CimdError("invalid_document", "Client metadata must be a JSON object");
  const d = doc as Record<string, unknown>;
  if (d.client_id !== clientId)
    throw new CimdError("invalid_document", "The document's client_id does not equal the URL it was fetched from");

  if (!Array.isArray(d.redirect_uris) || d.redirect_uris.length === 0 || d.redirect_uris.length > 20)
    throw new CimdError("invalid_document", "redirect_uris must be a list of 1 to 20 URLs");
  const redirectUris: string[] = [];
  for (const r of d.redirect_uris) {
    const problem = typeof r === "string" ? checkRedirectUri(r) : "redirect URI must be a string";
    if (problem) throw new CimdError("invalid_document", problem);
    redirectUris.push(r as string);
  }

  // Public client: "none" must be the method or one of the supported methods.
  const method = d.token_endpoint_auth_method ?? "none";
  const supported = Array.isArray(d.token_endpoint_auth_methods_supported) ? d.token_endpoint_auth_methods_supported : [];
  if (method !== "none" && !supported.includes("none"))
    throw new CimdError(
      "invalid_document",
      `token_endpoint_auth_method "${String(method)}" is not supported; this server accepts metadata-document clients as public clients ("none")`,
    );

  if (d.grant_types !== undefined) {
    if (!Array.isArray(d.grant_types) || !d.grant_types.includes("authorization_code"))
      throw new CimdError("invalid_document", "grant_types must include authorization_code");
  }
  if (d.response_types !== undefined) {
    if (!Array.isArray(d.response_types) || !d.response_types.includes("code"))
      throw new CimdError("invalid_document", "response_types must include code");
  }

  return {
    clientId,
    name: str(d.client_name, 200),
    uri: httpsUrl(d.client_uri),
    logoUri: httpsUrl(d.logo_uri),
    redirectUris,
  };
}

/** Parses "max-age=N" from Cache-Control; returns seconds or undefined. "no-store"/"no-cache" give 0. */
export function parseMaxAge(cacheControl: string | null): number | undefined {
  if (!cacheControl) return undefined;
  const cc = cacheControl.toLowerCase();
  if (/\bno-store\b|\bno-cache\b/.test(cc)) return 0;
  const m = /\bmax-age\s*=\s*(\d+)/.exec(cc);
  return m ? Number(m[1]) : undefined;
}

/** How long to treat a fetched document as fresh, within the kit's bounds. */
export function freshForMs(maxAgeSeconds: number | undefined): number {
  const ms = maxAgeSeconds === undefined ? CIMD_LIMITS.minCacheMs : maxAgeSeconds * 1000;
  return Math.min(CIMD_LIMITS.maxCacheMs, Math.max(CIMD_LIMITS.minCacheMs, ms));
}

/** Reads a body stream up to `maxBytes`, failing if it is bigger. */
export async function readCapped(stream: ReadableStream<Uint8Array> | null, maxBytes: number): Promise<string> {
  if (!stream) return "";
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => {});
      throw new CimdError("too_large", `Client metadata is larger than ${maxBytes} bytes`);
    }
    chunks.push(value);
  }
  const all = new Uint8Array(total);
  let o = 0;
  for (const c of chunks) {
    all.set(c, o);
    o += c.byteLength;
  }
  return new TextDecoder().decode(all);
}

export function parseJsonBody(text: string, contentType: string | null): unknown {
  const ct = (contentType ?? "").split(";")[0]!.trim().toLowerCase();
  if (ct !== "application/json" && !/^application\/[a-z0-9.+-]+\+json$/.test(ct))
    throw new CimdError("bad_content_type", `Client metadata must be served as JSON, not "${ct || "nothing"}"`);
  try {
    return JSON.parse(text);
  } catch {
    throw new CimdError("bad_json", "Client metadata is not valid JSON");
  }
}
