/**
 * Fastify 4 / 5 adapter.
 *
 * ```ts
 * await app.register(fastifyMcpSignin(auth))
 * ```
 * It registers the kit's routes in its own scope and reads their bodies raw,
 * so your app's content-type parsers are untouched.
 */
import { sendWebResponse, toWebRequest, type WebHandler } from "./shared.js";
import type { IncomingMessage, ServerResponse } from "node:http";

/* Minimal structural types so this file does not need fastify's types at build time. */
interface FReq {
  raw: IncomingMessage;
  ip?: string;
  body?: unknown;
}
interface FReply {
  raw: ServerResponse;
  hijack(): void;
  callNotFound?: () => void;
}
interface FInstance {
  addContentTypeParser(
    ct: string | string[] | RegExp,
    opts: { parseAs: "buffer"; bodyLimit?: number },
    fn: (req: unknown, body: Buffer, done: (err: Error | null, body?: unknown) => void) => void,
  ): void;
  removeAllContentTypeParsers?: () => void;
  route(opts: { method: string[]; url: string; handler: (req: FReq, reply: FReply) => Promise<void> }): void;
}

export interface FastifyAdapterOptions {
  getIp?: (req: FReq) => string | undefined;
}

/**
 * @param target the sign-in server (`auth`), or a handler that carries its
 *   paths, such as `resourceServer.handleMetadata`.
 */
export function fastifyMcpSignin(
  target: { handle: WebHandler; paths: readonly string[] } | (WebHandler & { readonly paths: readonly string[] }),
  options: FastifyAdapterOptions = {},
) {
  const handle: WebHandler = typeof target === "function" ? target : target.handle;
  const paths = target.paths;
  const getIp = options.getIp ?? ((req: FReq) => req.ip);
  const plugin = async (app: FInstance) => {
    app.removeAllContentTypeParsers?.();
    app.addContentTypeParser("*", { parseAs: "buffer", bodyLimit: 64 * 1024 }, (_req, body, done) => done(null, body));
    for (const url of paths) {
      app.route({
        method: ["GET", "POST", "OPTIONS"],
        url,
        handler: async (req, reply) => {
          const body = req.body instanceof Uint8Array ? new Uint8Array(req.body) : undefined;
          const response = await handle(toWebRequest(req.raw, body), { ip: getIp(req) });
          reply.hijack();
          await sendWebResponse(reply.raw, response ?? new Response(null, { status: 404 }));
        },
      });
    }
  };
  // Keep the plugin's own scope (do not leak the raw parsers into the app).
  return plugin;
}

export type { WebHandler } from "./shared.js";
