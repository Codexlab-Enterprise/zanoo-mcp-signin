import { OAuthError } from "./errors.js";

export const NO_STORE = { "cache-control": "no-store", pragma: "no-cache" } as const;

const SECURITY_HEADERS = {
  "referrer-policy": "no-referrer",
  "x-content-type-options": "nosniff",
} as const;

export function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...SECURITY_HEADERS, ...headers },
  });
}

export function oauthErrorResponse(e: OAuthError, extra: Record<string, string> = {}): Response {
  return json({ error: e.error, error_description: e.description }, e.status, { ...NO_STORE, ...e.headers, ...extra });
}

export function redirect(location: string, headers: Record<string, string> = {}): Response {
  return new Response(null, { status: 302, headers: { location, ...SECURITY_HEADERS, ...NO_STORE, ...headers } });
}

const esc = (s: string) =>
  s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);

/** Plain error page for when we must NOT redirect (unknown client or redirect_uri). */
export function errorPage(title: string, detail: string, status = 400): Response {
  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(
    title,
  )}</title><style>body{font:16px/1.5 system-ui,sans-serif;max-width:36rem;margin:4rem auto;padding:0 1rem;color:#222}h1{font-size:1.25rem}p{color:#555}</style></head><body><h1>${esc(
    title,
  )}</h1><p>${esc(detail)}</p><p>You can close this window and try connecting again from the app.</p></body></html>`;
  return new Response(html, {
    status,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
      "x-frame-options": "DENY",
      ...SECURITY_HEADERS,
      ...NO_STORE,
    },
  });
}

export const CORS_HEADERS = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET, POST, OPTIONS",
  "access-control-allow-headers": "authorization, content-type, mcp-protocol-version",
  "access-control-max-age": "600",
} as const;

export function withCors(res: Response): Response {
  const h = new Headers(res.headers);
  for (const [k, v] of Object.entries(CORS_HEADERS)) h.set(k, v);
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers: h });
}

const MAX_BODY = 64 * 1024;

async function readText(request: Request): Promise<string> {
  const len = Number(request.headers.get("content-length") ?? "0");
  if (len > MAX_BODY) throw new OAuthError("invalid_request", "Request body is too large", 413);
  const text = await request.text();
  if (text.length > MAX_BODY) throw new OAuthError("invalid_request", "Request body is too large", 413);
  return text;
}

/** Parses parameters and refuses any parameter given twice (RFC 6749 §3.1). */
export function paramsToMap(params: URLSearchParams): Map<string, string> {
  const out = new Map<string, string>();
  for (const [k, v] of params) {
    if (out.has(k)) throw new OAuthError("invalid_request", `Parameter "${k}" was given more than once`);
    out.set(k, v);
  }
  return out;
}

/** Form body (application/x-www-form-urlencoded only). */
export async function readForm(request: Request): Promise<Map<string, string>> {
  const ct = (request.headers.get("content-type") ?? "").split(";")[0]!.trim().toLowerCase();
  if (ct !== "application/x-www-form-urlencoded") {
    throw new OAuthError("invalid_request", "Send the body as application/x-www-form-urlencoded");
  }
  return paramsToMap(new URLSearchParams(await readText(request)));
}

export async function readJson(request: Request): Promise<unknown> {
  const ct = (request.headers.get("content-type") ?? "").split(";")[0]!.trim().toLowerCase();
  if (ct !== "application/json") throw new OAuthError("invalid_client_metadata", "Send the body as application/json");
  try {
    return JSON.parse(await readText(request));
  } catch (e) {
    if (e instanceof OAuthError) throw e;
    throw new OAuthError("invalid_client_metadata", "The body is not valid JSON");
  }
}
