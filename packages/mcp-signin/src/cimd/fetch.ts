/**
 * CIMD fetcher on plain fetch(), for runtimes without Node's DNS (Cloudflare
 * Workers, Deno Deploy). It refuses IP-literal hosts that are not public,
 * follows no redirects, and caps time and size. It CANNOT pin DNS: on Workers
 * turn on the `global_fetch_strictly_public` compatibility flag so the
 * platform refuses private addresses. Prefer the Node fetcher where you can.
 */

import { CIMD_LIMITS, CimdError, parseJsonBody, parseMaxAge, readCapped, type CimdFetcher } from "./index.js";
import { ipKind, isBlockedAddress } from "./address.js";

export interface FetchFetcherOptions {
  timeoutMs?: number;
  maxBytes?: number;
  fetch?: typeof fetch;
  userAgent?: string;
}

export function createFetchFetcher(options: FetchFetcherOptions = {}): CimdFetcher {
  const timeoutMs = options.timeoutMs ?? CIMD_LIMITS.timeoutMs;
  const maxBytes = options.maxBytes ?? CIMD_LIMITS.maxBytes;
  const doFetch = options.fetch ?? globalThis.fetch;
  return async (url: URL) => {
    const host = url.hostname.replace(/^\[|\]$/g, "");
    if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal"))
      throw new CimdError("blocked_address", `${host} is not a public host`);
    if (ipKind(host) !== 0 && isBlockedAddress(host)) throw new CimdError("blocked_address", `${host} is not a public address`);
    let res: Response;
    try {
      res = await doFetch(url, {
        redirect: "manual",
        signal: AbortSignal.timeout(timeoutMs),
        headers: {
          accept: "application/json",
          "user-agent": options.userAgent ?? "mcp-signin (+https://github.com/Codexlab-Enterprise/zanoo-mcp-signin)",
        },
      });
    } catch (e) {
      if ((e as Error)?.name === "TimeoutError" || (e as Error)?.name === "AbortError")
        throw new CimdError("timeout", `Client metadata took longer than ${timeoutMs} ms`);
      throw new CimdError("bad_status", "Could not fetch client metadata");
    }
    if (res.type === "opaqueredirect" || (res.status >= 300 && res.status < 400))
      throw new CimdError("redirect", "Client metadata URL redirected; redirects are not followed");
    if (res.status !== 200) throw new CimdError("bad_status", `Client metadata URL answered ${res.status}`);
    if (Number(res.headers.get("content-length") ?? "0") > maxBytes)
      throw new CimdError("too_large", `Client metadata is larger than ${maxBytes} bytes`);
    const text = await readCapped(res.body, maxBytes);
    return { body: parseJsonBody(text, res.headers.get("content-type")), maxAgeSeconds: parseMaxAge(res.headers.get("cache-control")) };
  };
}
