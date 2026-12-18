/**
 * CIMD fetcher for Node: resolves DNS once, refuses if ANY resolved address is
 * not public, then connects to that exact address (pinned), so DNS rebinding
 * cannot swap it. No redirects, a hard time limit and a size cap.
 */

import * as https from "node:https";
import type * as http from "node:http";
import { lookup as dnsLookup } from "node:dns/promises";
import type { LookupAddress } from "node:dns";
import { CIMD_LIMITS, CimdError, parseJsonBody, parseMaxAge, type CimdFetcher } from "./index.js";
import { ipKind, isBlockedAddress } from "./address.js";

export interface NodeFetcherOptions {
  timeoutMs?: number;
  maxBytes?: number;
  userAgent?: string;
  /** For tests only: replace DNS resolution. */
  resolve?: (hostname: string) => Promise<LookupAddress[]>;
  /** For tests only: replace the address rule. */
  isBlocked?: (ip: string) => boolean;
  /** For tests only: use node:http's request and a port against a local server. */
  request?: typeof https.request;
  protocol?: "https:" | "http:";
  port?: number;
}

export function createNodeFetcher(options: NodeFetcherOptions = {}): CimdFetcher {
  const timeoutMs = options.timeoutMs ?? CIMD_LIMITS.timeoutMs;
  const maxBytes = options.maxBytes ?? CIMD_LIMITS.maxBytes;
  const resolve = options.resolve ?? ((h: string) => dnsLookup(h, { all: true, verbatim: true }));
  const blocked = options.isBlocked ?? isBlockedAddress;
  const request = options.request ?? https.request;
  const ua = options.userAgent ?? "mcp-signin (+https://github.com/Codexlab-Enterprise/zanoo-mcp-signin)";

  return async (url: URL) => {
    const signal = AbortSignal.timeout(timeoutMs);
    const host = url.hostname.replace(/^\[|\]$/g, "");

    let addresses: LookupAddress[];
    const kind = ipKind(host);
    if (kind !== 0) {
      addresses = [{ address: host, family: kind }];
    } else {
      try {
        addresses = await Promise.race([
          resolve(host),
          new Promise<never>((_, rej) =>
            signal.addEventListener("abort", () => rej(new CimdError("timeout", "DNS lookup took too long")), { once: true }),
          ),
        ]);
      } catch (e) {
        if (e instanceof CimdError) throw e;
        throw new CimdError("dns_failed", `Could not resolve ${host}`);
      }
    }
    if (addresses.length === 0) throw new CimdError("dns_failed", `No address for ${host}`);
    for (const a of addresses) {
      if (blocked(a.address)) throw new CimdError("blocked_address", `${host} resolves to a non-public address`);
    }
    const pinned = addresses[0]!;

    const lookup = (
      _hostname: string,
      opts: { all?: boolean } | number | undefined,
      cb: (err: Error | null, address: string | LookupAddress[], family?: number) => void,
    ) => {
      if (typeof opts === "object" && opts?.all) cb(null, [{ address: pinned.address, family: pinned.family }]);
      else cb(null, pinned.address, pinned.family);
    };

    return new Promise((resolvePromise, reject) => {
      const req = request(
        {
          protocol: options.protocol ?? "https:",
          hostname: host,
          port: options.port ?? 443,
          path: `${url.pathname}${url.search}`,
          method: "GET",
          servername: kind === 0 ? host : undefined,
          headers: { accept: "application/json", "user-agent": ua },
          lookup: lookup as never,
          agent: false,
          signal,
        },
        (res: http.IncomingMessage) => {
          const status = res.statusCode ?? 0;
          if (status >= 300 && status < 400) {
            res.resume();
            return reject(new CimdError("redirect", "Client metadata URL redirected; redirects are not followed"));
          }
          if (status !== 200) {
            res.resume();
            return reject(new CimdError("bad_status", `Client metadata URL answered ${status}`));
          }
          const declared = Number(res.headers["content-length"] ?? "0");
          if (declared > maxBytes) {
            res.destroy();
            return reject(new CimdError("too_large", `Client metadata is larger than ${maxBytes} bytes`));
          }
          const chunks: Buffer[] = [];
          let total = 0;
          res.on("data", (c: Buffer) => {
            total += c.length;
            if (total > maxBytes) {
              res.destroy();
              reject(new CimdError("too_large", `Client metadata is larger than ${maxBytes} bytes`));
              return;
            }
            chunks.push(c);
          });
          res.on("end", () => {
            if (total > maxBytes) return;
            try {
              const body = parseJsonBody(Buffer.concat(chunks).toString("utf8"), res.headers["content-type"] ?? null);
              const cc = res.headers["cache-control"];
              resolvePromise({ body, maxAgeSeconds: parseMaxAge(Array.isArray(cc) ? cc.join(",") : (cc ?? null)) });
            } catch (e) {
              reject(e);
            }
          });
          res.on("error", () => reject(new CimdError("bad_status", "Client metadata download failed")));
        },
      );
      req.on("error", (e: Error & { name?: string }) => {
        if (signal.aborted) reject(new CimdError("timeout", `Client metadata took longer than ${timeoutMs} ms`));
        else reject(new CimdError("bad_status", `Could not fetch client metadata: ${e.message}`));
      });
      req.end();
    });
  };
}
