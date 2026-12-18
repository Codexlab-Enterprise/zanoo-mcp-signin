/**
 * Express 4 / 5 adapter. Mount it BEFORE body parsers, or at least before
 * express.urlencoded(): the kit reads the raw body itself.
 *
 * ```ts
 * app.use(toExpress(auth.handle))
 * app.use(toExpress(resourceServer.handleMetadata))
 * ```
 */
import type { IncomingMessage, ServerResponse } from "node:http";
import { mayHandle, readNodeBody, sendWebResponse, toWebRequest, type WebHandler } from "./shared.js";

type Req = IncomingMessage & { ip?: string; body?: unknown; originalUrl?: string; readableEnded?: boolean };
type Next = (err?: unknown) => void;

export interface ExpressAdapterOptions {
  /** Default: req.ip (respects Express "trust proxy"). */
  getIp?: (req: Req) => string | undefined;
}

/** Rebuilds a body a parser already consumed. Repeated keys become repeated params, which the kit refuses. */
function rebuildBody(req: Req): string | undefined {
  const b = req.body;
  if (b === undefined || b === null) return undefined;
  if (typeof b === "string") return b;
  if (b instanceof Uint8Array) return new TextDecoder().decode(b);
  const ct = String(req.headers["content-type"] ?? "").toLowerCase();
  if (ct.startsWith("application/json")) return JSON.stringify(b);
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(b as Record<string, unknown>)) {
    if (Array.isArray(v)) for (const x of v) p.append(k, String(x));
    else if (v !== undefined) p.append(k, typeof v === "object" ? "[object]" : String(v));
  }
  return p.toString();
}

export function toExpress(handler: WebHandler, options: ExpressAdapterOptions = {}) {
  const getIp = options.getIp ?? ((req: Req) => req.ip ?? req.socket?.remoteAddress);
  return async (req: Req, res: ServerResponse, next: Next) => {
    // Not one of the kit's paths: leave the request (and its body) to your app.
    if (!mayHandle(handler, req.originalUrl ?? req.url)) return next();
    try {
      let body: Uint8Array | string | undefined;
      if (req.readableEnded || (req as { complete?: boolean }).complete) body = rebuildBody(req);
      else body = await readNodeBody(req);
      const original = req.url;
      if (req.originalUrl) req.url = req.originalUrl; // routers rewrite req.url when mounted on a path
      const request = toWebRequest(req, body);
      req.url = original;
      const response = await handler(request, { ip: getIp(req) });
      if (!response) return next();
      await sendWebResponse(res, response);
    } catch (e) {
      next(e);
    }
  };
}

export type { WebHandler } from "./shared.js";
