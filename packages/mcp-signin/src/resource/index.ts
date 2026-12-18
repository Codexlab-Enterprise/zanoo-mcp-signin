/**
 * Helpers for the MCP server (the protected resource):
 * protected-resource metadata (RFC 9728), token checks with the audience
 * ALWAYS enforced (RFC 8707), and the 401 / 403 answers MCP clients expect.
 */

import { createLocalJWKSet, createRemoteJWKSet, jwtVerify, type JWK, type JWTPayload, type JWTVerifyGetKey } from "jose";
import { ConfigError } from "../errors.js";
import { checkIssuer, checkResource, wellKnownUrl } from "../urls.js";

export interface ResourceServerOptions {
  /** This MCP server's URL exactly as users enter it. Tokens must carry it as `aud`. */
  resource: string;
  /** The sign-in server's issuer. */
  issuer: string;
  /** Where to load the issuer's public keys. Default: `${issuer}/jwks`. */
  jwksUri?: string;
  /** Or give the keys directly (e.g. `auth.jwks` when both run in one process). */
  jwks?: { keys: JWK[] };
  scopesSupported?: string[];
  resourceName?: string;
  documentation?: string;
  /** Algorithms accepted. Default ["ES256", "RS256", "EdDSA"]. */
  algorithms?: string[];
  /** Clock skew allowed, seconds. Default 60. */
  clockToleranceSec?: number;
  /** Return true to refuse a token whose grant was revoked (e.g. check `auth.grants.isActive(claims.gid)` or a cache). */
  isRevoked?: (claims: AccessTokenClaims) => boolean | Promise<boolean>;
  /** Clock, for tests. */
  now?: () => number;
}

export interface AccessTokenClaims extends JWTPayload {
  sub: string;
  client_id: string;
  scope: string;
  gid: string;
}

export interface AuthResult {
  subject: string;
  clientId: string;
  scopes: string[];
  grantId: string;
  expiresAt: number;
  token: string;
  claims: AccessTokenClaims;
}

export type AuthenticateResult = { ok: true; auth: AuthResult } | { ok: false; response: Response; reason: string };

export interface ResourceServer {
  /** RFC 9728 path, e.g. "/.well-known/oauth-protected-resource/mcp". */
  metadataPath: string;
  metadataUrl: string;
  metadata: Record<string, unknown>;
  /** Answers the metadata request if `request` is for metadataPath, else null. Carries `paths` for the adapters. */
  handleMetadata: ((request: Request) => Response | null) & { readonly paths: readonly string[] };
  /** Checks the bearer token. On failure returns the exact Response to send. */
  authenticate(request: Request, options?: { scopes?: string[] }): Promise<AuthenticateResult>;
  /** Checks a token string directly. Throws on any problem. */
  verify(token: string): Promise<AuthResult>;
  /** WWW-Authenticate value asking for more scopes (for a tool that needs more access). */
  insufficientScope(scopes: string[]): Response;
  /** Shape the MCP TypeScript SDK uses for `authInfo`. */
  authInfo(auth: AuthResult): {
    token: string;
    clientId: string;
    scopes: string[];
    expiresAt: number;
    resource: URL;
    extra: Record<string, unknown>;
  };
}

const q = (s: string) => s.replace(/["\\]/g, "");

export function createResourceServer(o: ResourceServerOptions): ResourceServer {
  const rp = checkResource(o.resource);
  if (rp) throw new ConfigError(rp);
  const ip = checkIssuer(o.issuer);
  if (ip) throw new ConfigError(ip);
  if (o.jwks && o.jwksUri) throw new ConfigError("give jwks or jwksUri, not both");
  const keySet: JWTVerifyGetKey = o.jwks
    ? createLocalJWKSet(o.jwks)
    : createRemoteJWKSet(new URL(o.jwksUri ?? `${o.issuer}/jwks`), { cooldownDuration: 30_000, cacheMaxAge: 600_000 });
  const algorithms = o.algorithms ?? ["ES256", "RS256", "EdDSA"];
  const metadataUrl = wellKnownUrl(o.resource, "oauth-protected-resource");
  const metadataPath = new URL(metadataUrl).pathname;

  const metadata: Record<string, unknown> = {
    resource: o.resource,
    authorization_servers: [o.issuer],
    bearer_methods_supported: ["header"],
    ...(o.scopesSupported ? { scopes_supported: o.scopesSupported } : {}),
    ...(o.resourceName ? { resource_name: o.resourceName } : {}),
    ...(o.documentation ? { resource_documentation: o.documentation } : {}),
  };

  const challenge = (extra: Record<string, string | undefined>) => {
    const parts = [`resource_metadata="${metadataUrl}"`];
    for (const [k, v] of Object.entries(extra)) if (v) parts.push(`${k}="${q(v)}"`);
    return `Bearer ${parts.join(", ")}`;
  };
  const fail = (status: 400 | 401 | 403, reason: string, extra: Record<string, string | undefined>): AuthenticateResult => ({
    ok: false,
    reason,
    response: new Response(
      JSON.stringify(extra.error ? { error: extra.error, error_description: extra.error_description } : { error: "unauthorized" }),
      {
        status,
        headers: {
          "content-type": "application/json",
          "www-authenticate": challenge(extra),
          "cache-control": "no-store",
          "access-control-expose-headers": "www-authenticate",
        },
      },
    ),
  });

  async function verify(token: string): Promise<AuthResult> {
    const { payload } = await jwtVerify(token, keySet, {
      issuer: o.issuer,
      audience: o.resource,
      typ: "at+jwt",
      algorithms,
      clockTolerance: o.clockToleranceSec ?? 60,
      requiredClaims: ["sub", "exp", "iat", "client_id", "scope", "gid", "jti"],
      ...(o.now ? { currentDate: new Date(o.now()) } : {}),
    });
    // jose accepts an `aud` array containing our resource; we require exactly ours.
    if (Array.isArray(payload.aud) ? payload.aud.length !== 1 || payload.aud[0] !== o.resource : payload.aud !== o.resource)
      throw new Error("audience must be exactly this resource");
    const c = payload as AccessTokenClaims;
    if (typeof c.scope !== "string" || typeof c.client_id !== "string" || typeof c.gid !== "string") throw new Error("malformed claims");
    if (o.isRevoked && (await o.isRevoked(c))) throw new Error("revoked");
    return {
      subject: c.sub,
      clientId: c.client_id,
      scopes: c.scope.split(" ").filter(Boolean),
      grantId: c.gid,
      expiresAt: c.exp!,
      token,
      claims: c,
    };
  }

  const handleMetadata = Object.assign(
    function handleMetadata(request: Request): Response | null {
      if (new URL(request.url).pathname !== metadataPath) return null;
      if (request.method === "OPTIONS")
        return new Response(null, {
          status: 204,
          headers: {
            "access-control-allow-origin": "*",
            "access-control-allow-methods": "GET, OPTIONS",
            "access-control-allow-headers": "mcp-protocol-version",
          },
        });
      return new Response(JSON.stringify(metadata), {
        status: 200,
        headers: { "content-type": "application/json", "access-control-allow-origin": "*", "cache-control": "public, max-age=300" },
      });
    },
    { paths: Object.freeze([metadataPath]) },
  );

  return {
    metadataPath,
    metadataUrl,
    metadata,
    handleMetadata,
    async authenticate(request, opts = {}) {
      const url = new URL(request.url);
      if (url.searchParams.has("access_token"))
        return fail(400, "token_in_query", {
          error: "invalid_request",
          error_description: "Send the token in the Authorization header, not the URL",
        });
      const header = request.headers.get("authorization");
      if (!header) return fail(401, "missing_token", { scope: opts.scopes?.join(" ") ?? o.scopesSupported?.join(" ") });
      const m = /^bearer\s+([A-Za-z0-9\-._~+/]+=*)\s*$/i.exec(header);
      if (!m) return fail(401, "malformed_header", { error: "invalid_request", error_description: "Use: Authorization: Bearer <token>" });
      let auth: AuthResult;
      try {
        auth = await verify(m[1]!);
      } catch (e) {
        return fail(401, (e as Error)?.message ?? "invalid_token", {
          error: "invalid_token",
          error_description: "The access token is not valid",
        });
      }
      const missing = (opts.scopes ?? []).filter((s) => !auth.scopes.includes(s));
      if (missing.length)
        return fail(403, "insufficient_scope", {
          error: "insufficient_scope",
          error_description: `This needs: ${opts.scopes!.join(" ")}`,
          scope: [...new Set([...auth.scopes, ...opts.scopes!])].join(" "),
        });
      return { ok: true, auth };
    },
    verify,
    insufficientScope(scopes) {
      return (fail(403, "insufficient_scope", { error: "insufficient_scope", scope: scopes.join(" ") }) as { response: Response }).response;
    },
    authInfo(a) {
      return {
        token: a.token,
        clientId: a.clientId,
        scopes: a.scopes,
        expiresAt: a.expiresAt,
        resource: new URL(o.resource),
        extra: { subject: a.subject, grantId: a.grantId, claims: a.claims },
      };
    },
  };
}
