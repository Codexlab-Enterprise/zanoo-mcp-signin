import type { IncomingMessage, ServerResponse } from "node:http";

/**
 * Any handler the kit exposes: the sign-in server's handle(), or a resource helper.
 * `paths` (set on auth.handle and resourceServer.handleMetadata) lets the Node and
 * Express adapters pass every other request through untouched, body included.
 * Wrapping them in your own function drops `paths`: pass them as they are.
 */
export type WebHandler = ((request: Request, context?: { ip?: string }) => Promise<Response | null> | Response | null) & {
  readonly paths?: readonly string[];
};

/** False when the handler lists its paths and this request is for none of them. */
export function mayHandle(handler: WebHandler, rawUrl: string | undefined): boolean {
  if (!handler.paths) return true;
  let pathname: string;
  try {
    pathname = new URL(rawUrl ?? "/", "http://placeholder").pathname;
  } catch {
    return false;
  }
  return handler.paths.includes(pathname);
}

const MAX = 64 * 1024;

/** Reads a Node request body (up to 64 KB). */
export async function readNodeBody(req: IncomingMessage): Promise<Uint8Array | undefined> {
  if (req.method === "GET" || req.method === "HEAD") return undefined;
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const c of req as AsyncIterable<Buffer>) {
    total += c.length;
    if (total > MAX) throw Object.assign(new Error("Request body is too large"), { status: 413 });
    chunks.push(c);
  }
  return new Uint8Array(Buffer.concat(chunks));
}

/**
 * Builds a Web Request from a Node request. Only the path and query of the
 * URL are used by the kit; the host part is a placeholder, so a spoofed Host
 * header changes nothing.
 */
export function toWebRequest(req: IncomingMessage, body?: Uint8Array | string): Request {
  const headers = new Headers();
  for (const [k, v] of Object.entries(req.headers)) {
    if (v === undefined) continue;
    if (Array.isArray(v)) for (const x of v) headers.append(k, x);
    else headers.set(k, v);
  }
  const url = new URL(req.url ?? "/", "http://mcp-signin.invalid");
  const method = (req.method ?? "GET").toUpperCase();
  return new Request(url, {
    method,
    headers,
    body: method === "GET" || method === "HEAD" ? undefined : (body as BodyInit | undefined),
  });
}

export async function sendWebResponse(res: ServerResponse, response: Response): Promise<void> {
  res.statusCode = response.status;
  response.headers.forEach((v, k) => res.setHeader(k, v));
  if (!response.body) {
    res.end();
    return;
  }
  res.end(Buffer.from(await response.arrayBuffer()));
}
