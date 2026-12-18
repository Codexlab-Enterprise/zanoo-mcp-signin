import { constantTimeEqual, randomToken, sha256 } from "../crypto.js";
import { OAuthError } from "../errors.js";
import { NO_STORE, json, readForm, readJson } from "../http.js";
import type { ClientRecord, TokenEndpointAuthMethod } from "../types.js";
import { checkRedirectUri, parseUrl } from "../urls.js";
import { authenticateClient, authenticateIntrospector, type Ctx } from "./context.js";

const looksLikeJwt = (t: string) => /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(t);

/** RFC 7009. Always answers 200 for a valid client, whether or not the token was known. */
export async function handleRevoke(ctx: Ctx, request: Request, ip?: string): Promise<Response> {
  await ctx.limit("revoke", ip ?? "unknown", ip);
  const form = await readForm(request);
  const client = await authenticateClient(ctx, request, form, ip);
  const token = form.get("token");
  if (!token) throw new OAuthError("invalid_request", "token is required");
  const now = ctx.now();

  const rec = await ctx.store.refreshTokens.get(await sha256(token));
  if (rec) {
    if (rec.clientId === client.clientId) {
      await ctx.store.refreshTokens.revokeFamily(rec.familyId, now);
      await ctx.emit(
        { type: "token.revoked", clientId: client.clientId, subject: rec.subject, grantId: rec.grantId, familyId: rec.familyId },
        ip,
      );
    }
  } else if (looksLikeJwt(token)) {
    // An access token: the client is disconnecting, so end its grant.
    const claims = await ctx.keys.verify(token, { issuer: ctx.r.issuer, typ: "at+jwt", nowMs: ctx.now() }).catch(() => null);
    if (claims && claims.client_id === client.clientId && typeof claims.gid === "string") {
      if (await ctx.store.grants.revoke(claims.gid, now)) {
        await ctx.store.refreshTokens.revokeByGrant(claims.gid, now);
        await ctx.emit(
          {
            type: "grant.revoked",
            clientId: client.clientId,
            subject: String(claims.sub),
            grantId: claims.gid,
            reason: "client_revoked_access_token",
          },
          ip,
        );
      }
    }
  }
  return new Response(null, { status: 200, headers: { ...NO_STORE } });
}

const metaError = (d: string) => new OAuthError("invalid_client_metadata", d);

/** RFC 7591 Dynamic Client Registration (off unless clients.dcr is set). */
export async function handleRegister(ctx: Ctx, request: Request, ip?: string): Promise<Response> {
  const dcr = ctx.r.dcr;
  if (!dcr) throw new OAuthError("invalid_request", "Registration is not available", 404);
  await ctx.limit("register", ip ?? "unknown", ip);
  if (dcr.initialAccessToken) {
    const h = request.headers.get("authorization") ?? "";
    const m = /^bearer\s+(.+)$/i.exec(h);
    if (!m || !constantTimeEqual(m[1]!.trim(), dcr.initialAccessToken))
      throw new OAuthError("invalid_token", "A valid initial access token is required", 401, {
        "www-authenticate": 'Bearer error="invalid_token"',
      });
  }
  const body = await readJson(request);
  if (typeof body !== "object" || body === null || Array.isArray(body)) throw metaError("The body must be a JSON object");
  const b = body as Record<string, unknown>;

  if (!Array.isArray(b.redirect_uris) || b.redirect_uris.length === 0 || b.redirect_uris.length > 10)
    throw new OAuthError("invalid_redirect_uri", "redirect_uris must list 1 to 10 URLs");
  for (const r of b.redirect_uris) {
    const p = typeof r === "string" ? checkRedirectUri(r) : "redirect URI must be a string";
    if (p) throw new OAuthError("invalid_redirect_uri", p);
  }
  const method = (b.token_endpoint_auth_method ?? "client_secret_basic") as TokenEndpointAuthMethod;
  if (!["none", "client_secret_basic", "client_secret_post"].includes(method))
    throw metaError(`token_endpoint_auth_method "${String(method)}" is not supported`);
  if (b.grant_types !== undefined) {
    if (!Array.isArray(b.grant_types) || b.grant_types.some((g) => g !== "authorization_code" && g !== "refresh_token"))
      throw metaError("grant_types may only contain authorization_code and refresh_token");
  }
  if (b.response_types !== undefined) {
    if (!Array.isArray(b.response_types) || b.response_types.some((g) => g !== "code"))
      throw metaError("response_types may only contain code");
  }
  const name = b.client_name;
  if (name !== undefined && (typeof name !== "string" || name.length === 0 || name.length > 100))
    throw metaError("client_name must be 1 to 100 characters");
  const httpsOpt = (k: string) => {
    const v = b[k];
    if (v === undefined) return undefined;
    const u = typeof v === "string" ? parseUrl(v) : null;
    if (!u || u.protocol !== "https:") throw metaError(`${k} must be an https URL`);
    return v as string;
  };
  const uri = httpsOpt("client_uri");
  const logoUri = httpsOpt("logo_uri");

  const now = ctx.now();
  const clientId = `dcr_${randomToken(18)}`;
  const secret = method === "none" ? undefined : randomToken(32);
  const rec: ClientRecord = {
    clientId,
    kind: "dcr",
    name: name as string | undefined,
    uri,
    logoUri,
    redirectUris: b.redirect_uris as string[],
    tokenEndpointAuthMethod: method,
    secretHash: secret ? await sha256(secret) : undefined,
    createdAt: now,
  };
  await ctx.store.clients.put(rec);
  await ctx.emit({ type: "client.registered", clientId }, ip);
  return json(
    {
      client_id: clientId,
      client_id_issued_at: Math.floor(now / 1000),
      ...(secret ? { client_secret: secret, client_secret_expires_at: 0 } : {}),
      client_name: rec.name,
      client_uri: uri,
      logo_uri: logoUri,
      redirect_uris: rec.redirectUris,
      token_endpoint_auth_method: method,
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
    },
    201,
    { ...NO_STORE },
  );
}

/** RFC 7662, for resource servers that want live answers (e.g. instant revocation). */
export async function handleIntrospect(ctx: Ctx, request: Request, ip?: string): Promise<Response> {
  await ctx.limit("introspect", ip ?? "unknown", ip);
  const form = await readForm(request);
  await authenticateIntrospector(ctx, request, form);
  const token = form.get("token");
  if (!token) throw new OAuthError("invalid_request", "token is required");
  const inactive = json({ active: false }, 200, { ...NO_STORE });
  const now = ctx.now();

  if (looksLikeJwt(token)) {
    const c = await ctx.keys.verify(token, { issuer: ctx.r.issuer, typ: "at+jwt", nowMs: ctx.now() }).catch(() => null);
    if (!c || typeof c.gid !== "string") return inactive;
    const g = await ctx.store.grants.get(c.gid);
    if (!g || g.revokedAt !== undefined) return inactive;
    return json({ ...c, active: true, token_type: "Bearer" }, 200, { ...NO_STORE });
  }
  const rec = await ctx.store.refreshTokens.get(await sha256(token));
  if (!rec || rec.revokedAt !== undefined || rec.usedAt !== undefined || rec.expiresAt <= now || rec.familyExpiresAt <= now)
    return inactive;
  const g = await ctx.store.grants.get(rec.grantId);
  if (!g || g.revokedAt !== undefined) return inactive;
  return json(
    {
      active: true,
      token_type: "refresh_token",
      client_id: rec.clientId,
      sub: rec.subject,
      aud: rec.resource,
      scope: rec.scopes.join(" "),
      exp: Math.floor(Math.min(rec.expiresAt, rec.familyExpiresAt) / 1000),
      iss: ctx.r.issuer,
    },
    200,
    { ...NO_STORE },
  );
}
