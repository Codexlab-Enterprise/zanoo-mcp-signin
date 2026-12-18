/**
 * Plain node:http adapter.
 *
 * ```ts
 * const handler = toNodeHandler(auth.handle)
 * http.createServer(async (req, res) => {
 *   if (await handler(req, res)) return
 *   // …your own routes
 * })
 * ```
 */
import type { IncomingMessage, ServerResponse } from "node:http";
import { readNodeBody, sendWebResponse, toWebRequest, type WebHandler } from "./shared.js";

export interface NodeAdapterOptions {
  /** How to find the caller's IP. Default: the socket address (put your own proxy logic here). */
  getIp?: (req: IncomingMessage) => string | undefined;
}

/** Returns true if the kit answered the request. */
export function toNodeHandler(handler: WebHandler, options: NodeAdapterOptions = {}) {
  const getIp = options.getIp ?? ((req: IncomingMessage) => req.socket?.remoteAddress);
  return async (req: IncomingMessage, res: ServerResponse): Promise<boolean> => {
    let body: Uint8Array | undefined;
    try {
      body = await readNodeBody(req);
    } catch {
      res.statusCode = 413;
      res.end();
      return true;
    }
    const response = await handler(toWebRequest(req, body), { ip: getIp(req) });
    if (!response) return false;
    await sendWebResponse(res, response);
    return true;
  };
}

export { toWebRequest, sendWebResponse, type WebHandler } from "./shared.js";
