/**
 * Hono adapter (Node, Bun, Deno, Cloudflare Workers).
 *
 * ```ts
 * app.use("*", honoMcpSignin(auth.handle))
 * ```
 * On Workers pass `clients.cimd.fetcher: createFetchFetcher()` to createAuthServer
 * and enable the `global_fetch_strictly_public` compatibility flag.
 */
import type { WebHandler } from "./shared.js";

interface HonoContext {
  req: { raw: Request; header(name: string): string | undefined };
  env?: unknown;
}
type HonoNext = () => Promise<void>;

export interface HonoAdapterOptions {
  /** Default: CF-Connecting-IP on Workers, else undefined. Add your proxy's header here if you trust it. */
  getIp?: (c: HonoContext) => string | undefined;
}

export function honoMcpSignin(handler: WebHandler, options: HonoAdapterOptions = {}) {
  const getIp = options.getIp ?? ((c: HonoContext) => c.req.header("cf-connecting-ip"));
  return async (c: HonoContext, next: HonoNext): Promise<Response | void> => {
    const response = await handler(c.req.raw, { ip: getIp(c) });
    if (response) return response;
    await next();
  };
}

export type { WebHandler } from "./shared.js";
