import type { JWK } from "jose";
import { OAuthError } from "../errors.js";
import { CORS_HEADERS, errorPage, json, oauthErrorResponse, withCors } from "../http.js";
import type { GrantRecord } from "../types.js";
import { approve, deny, getInteraction, handleAuthorize, type ApproveInput, type InteractionView } from "./authorize.js";
import { buildContext, buildMetadata, type Ctx } from "./context.js";
import type { AuthServerOptions } from "./options.js";
import { handleIntrospect, handleRegister, handleRevoke } from "./other.js";
import { handleToken } from "./token.js";

export interface HandleContext {
  /** The caller's IP address, as your framework sees it (after its trusted-proxy rules). */
  ip?: string;
}

/** A grant as shown on a "Connected apps" page. */
export type GrantView = Pick<
  GrantRecord,
  "id" | "subject" | "clientId" | "clientName" | "resource" | "scopes" | "createdAt" | "updatedAt" | "lastUsedAt" | "revokedAt"
>;

export interface AuthServer {
  /**
   * Handles a request if it is for one of the kit's paths; otherwise returns null so your app can handle it.
   * Carries `handle.paths`, which the Node and Express adapters use to leave every other request (and its body) alone.
   */
  handle: ((request: Request, context?: HandleContext) => Promise<Response | null>) & { readonly paths: readonly string[] };
  /** RFC 8414 metadata this server publishes. */
  metadata: Record<string, unknown>;
  /** Public keys (for resource servers that load keys directly). */
  jwks: { keys: JWK[] };
  /** Paths the kit answers, for frameworks that register routes one by one. */
  paths: readonly string[];
  interactions: {
    /** Details for your consent page; null if unknown or expired. */
    get(id: string): Promise<InteractionView | null>;
    /** The user allowed access. Redirect the browser to `redirectTo`. Call only after checking who is logged in. */
    approve(id: string, input: ApproveInput, context?: HandleContext): Promise<{ redirectTo: string }>;
    /** The user said no. Redirect the browser to `redirectTo`. */
    deny(id: string, context?: HandleContext): Promise<{ redirectTo: string }>;
  };
  grants: {
    list(subject: string): Promise<GrantView[]>;
    get(id: string): Promise<GrantView | null>;
    /** Disconnects an app: ends the grant and every refresh token from it. */
    revoke(id: string, reason?: string): Promise<boolean>;
    revokeAllForSubject(subject: string, reason?: string): Promise<number>;
    isActive(id: string): Promise<boolean>;
  };
  /** Housekeeping: removes registered (DCR) clients unused for a long time. Run daily. */
  cleanup(): Promise<{ dcrClientsDeleted: number }>;
}

const view = (g: GrantRecord): GrantView => ({
  id: g.id,
  subject: g.subject,
  clientId: g.clientId,
  clientName: g.clientName,
  resource: g.resource,
  scopes: [...g.scopes],
  createdAt: g.createdAt,
  updatedAt: g.updatedAt,
  lastUsedAt: g.lastUsedAt,
  revokedAt: g.revokedAt,
});

/**
 * Creates the sign-in server.
 *
 * ```ts
 * const auth = await createAuthServer({
 *   issuer: "https://api.example.com/oauth",
 *   resources: [{ uri: "https://mcp.example.com/mcp", scopes: ["read", "write"] }],
 *   keys: { signing: JSON.parse(process.env.SIGNIN_KEY!) },
 *   store: memoryStore(),
 *   interaction: { url: "https://app.example.com/connect" },
 *   presets: ["chatgpt", "claude", "claude-code"],
 * })
 * ```
 */
export async function createAuthServer(options: AuthServerOptions): Promise<AuthServer> {
  const ctx: Ctx = await buildContext(options);
  const metadata = buildMetadata(ctx);
  const p = ctx.r.issuerPath;
  const mdPaths = [`/.well-known/oauth-authorization-server${p}`, `${p}/.well-known/oauth-authorization-server`];
  const route = {
    authorize: `${p}/authorize`,
    token: `${p}/token`,
    revoke: `${p}/revoke`,
    register: `${p}/register`,
    introspect: `${p}/introspect`,
    jwks: `${p}/jwks`,
  };
  const paths = [...new Set([...mdPaths, route.authorize, route.token, route.revoke, route.jwks])];
  if (ctx.r.dcr) paths.push(route.register);
  if (ctx.r.introspection.size) paths.push(route.introspect);

  const methodNotAllowed = (allow: string) => new Response(null, { status: 405, headers: { allow, ...CORS_HEADERS } });

  async function apiCall(fn: () => Promise<Response>): Promise<Response> {
    try {
      return withCors(await fn());
    } catch (e) {
      if (e instanceof OAuthError) return withCors(oauthErrorResponse(e));
      ctx.onError(e);
      return withCors(json({ error: "server_error", error_description: "Something went wrong on the server" }, 500));
    }
  }

  async function handle(request: Request, hc: HandleContext = {}): Promise<Response | null> {
    const path = new URL(request.url).pathname;
    const m = request.method.toUpperCase();
    const ip = hc.ip;

    if (mdPaths.includes(path)) {
      if (m === "OPTIONS") return new Response(null, { status: 204, headers: CORS_HEADERS });
      if (m !== "GET" && m !== "HEAD") return methodNotAllowed("GET, HEAD, OPTIONS");
      return withCors(json(metadata, 200, { "cache-control": "public, max-age=300" }));
    }
    if (path === route.jwks) {
      if (m === "OPTIONS") return new Response(null, { status: 204, headers: CORS_HEADERS });
      if (m !== "GET" && m !== "HEAD") return methodNotAllowed("GET, HEAD, OPTIONS");
      return withCors(json(ctx.keys.jwks, 200, { "cache-control": "public, max-age=300" }));
    }
    if (path === route.authorize) {
      if (m !== "GET" && m !== "POST") return new Response(null, { status: 405, headers: { allow: "GET, POST" } });
      try {
        return await handleAuthorize(ctx, request, ip);
      } catch (e) {
        ctx.onError(e);
        return errorPage("Something went wrong", "The sign-in could not be started. Please try again.", 500);
      }
    }
    const api: Record<string, (() => Promise<Response>) | undefined> = {
      [route.token]: () => handleToken(ctx, request, ip),
      [route.revoke]: () => handleRevoke(ctx, request, ip),
      ...(ctx.r.dcr ? { [route.register]: () => handleRegister(ctx, request, ip) } : {}),
      ...(ctx.r.introspection.size ? { [route.introspect]: () => handleIntrospect(ctx, request, ip) } : {}),
    };
    const fn = api[path];
    if (!fn) return null;
    if (m === "OPTIONS") return new Response(null, { status: 204, headers: CORS_HEADERS });
    if (m !== "POST") return methodNotAllowed("POST, OPTIONS");
    return apiCall(fn);
  }

  async function revokeGrant(id: string, reason?: string): Promise<boolean> {
    const now = ctx.now();
    const g = await ctx.store.grants.get(id);
    if (!g) return false;
    const changed = await ctx.store.grants.revoke(id, now);
    await ctx.store.refreshTokens.revokeByGrant(id, now);
    if (changed)
      await ctx.emit({ type: "grant.revoked", clientId: g.clientId, subject: g.subject, grantId: id, reason: reason ?? "revoked" });
    return changed;
  }

  return {
    handle: Object.assign(handle, { paths: Object.freeze([...paths]) }),
    metadata,
    jwks: ctx.keys.jwks,
    paths,
    interactions: {
      get: (id) => getInteraction(ctx, id),
      approve: (id, input, hc) => approve(ctx, id, input, hc?.ip),
      deny: (id, hc) => deny(ctx, id, hc?.ip),
    },
    grants: {
      async list(subject) {
        return (await ctx.store.grants.listBySubject(subject)).map(view);
      },
      async get(id) {
        const g = await ctx.store.grants.get(id);
        return g ? view(g) : null;
      },
      revoke: revokeGrant,
      async revokeAllForSubject(subject, reason) {
        let n = 0;
        for (const g of await ctx.store.grants.listBySubject(subject)) if (await revokeGrant(g.id, reason)) n++;
        return n;
      },
      async isActive(id) {
        const g = await ctx.store.grants.get(id);
        return !!g && g.revokedAt === undefined;
      },
    },
    async cleanup() {
      if (!ctx.r.dcr) return { dcrClientsDeleted: 0 };
      return { dcrClientsDeleted: await ctx.store.clients.deleteUnusedDcr(ctx.now() - ctx.r.dcr.unusedClientTtlMs) };
    },
  };
}
