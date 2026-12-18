import { VERIFIER_RE, openSuccessor, randomToken, sealSuccessor, sha256, verifyPkce } from "../crypto.js";
import { OAuthError } from "../errors.js";
import { NO_STORE, json, readForm } from "../http.js";
import type { Claims, ClientRecord, RefreshRecord } from "../types.js";
import { authenticateClient, type Ctx } from "./context.js";

const invalidGrant = (d: string) => new OAuthError("invalid_grant", d);

interface IssueInput {
  client: ClientRecord;
  subject: string;
  resource: string;
  scopes: string[];
  claims: Claims;
  grantId: string;
}

export async function signAccessToken(ctx: Ctx, i: IssueInput): Promise<string> {
  return ctx.keys.sign(
    {
      ...i.claims,
      iss: ctx.r.issuer,
      sub: i.subject,
      aud: i.resource,
      client_id: i.client.clientId,
      scope: i.scopes.join(" "),
      gid: i.grantId,
      jti: randomToken(16),
    },
    { typ: "at+jwt", expiresInSec: Math.floor(ctx.r.ttl.access / 1000), nowSec: Math.floor(ctx.now() / 1000) },
  );
}

function tokenResponse(accessToken: string, refreshToken: string, scopes: string[], ctx: Ctx): Response {
  return json(
    {
      access_token: accessToken,
      token_type: "Bearer",
      expires_in: Math.floor(ctx.r.ttl.access / 1000),
      refresh_token: refreshToken,
      scope: scopes.join(" "),
    },
    200,
    { ...NO_STORE },
  );
}

export async function handleToken(ctx: Ctx, request: Request, ip?: string): Promise<Response> {
  await ctx.limit("token", ip ?? "unknown", ip);
  const form = await readForm(request);
  const client = await authenticateClient(ctx, request, form, ip);
  const grantType = form.get("grant_type");
  if (grantType === "authorization_code") return codeGrant(ctx, client, form, ip);
  if (grantType === "refresh_token") return refreshGrant(ctx, client, form, ip);
  throw new OAuthError("unsupported_grant_type", "grant_type must be authorization_code or refresh_token");
}

async function codeGrant(ctx: Ctx, client: ClientRecord, form: Map<string, string>, ip?: string): Promise<Response> {
  const code = form.get("code");
  const verifier = form.get("code_verifier");
  const redirectUri = form.get("redirect_uri");
  if (!code) throw new OAuthError("invalid_request", "code is required");
  if (!verifier) throw new OAuthError("invalid_request", "code_verifier is required (PKCE)");
  if (!VERIFIER_RE.test(verifier)) throw new OAuthError("invalid_request", "code_verifier is not valid");
  if (!redirectUri) throw new OAuthError("invalid_request", "redirect_uri is required");

  const now = ctx.now();
  const result = await ctx.store.codes.consume(await sha256(code), now);
  if (result.status === "missing") {
    await ctx.emit({ type: "token.rejected", clientId: client.clientId, reason: "unknown_code" }, ip);
    throw invalidGrant("The code is not valid");
  }
  const rec = result.record;
  if (result.status === "used") {
    // RFC 9700 §4.5: a code used twice may have been stolen; cancel what it produced.
    await ctx.store.refreshTokens.revokeFamily(rec.familyId, now);
    await ctx.emit(
      { type: "code.reuse_detected", clientId: rec.clientId, subject: rec.subject, grantId: rec.grantId, familyId: rec.familyId },
      ip,
    );
    throw invalidGrant("The code was already used");
  }
  if (rec.expiresAt <= now) throw invalidGrant("The code has expired");
  if (rec.clientId !== client.clientId) throw invalidGrant("The code was issued to another client");
  if (redirectUri !== rec.redirectUri) throw invalidGrant("redirect_uri does not match the sign-in request");
  const resourceParam = form.get("resource");
  if (resourceParam !== undefined && resourceParam !== rec.resource)
    throw new OAuthError("invalid_target", "resource does not match the sign-in request");
  if (!(await verifyPkce(verifier, rec.codeChallenge))) {
    await ctx.emit({ type: "token.rejected", clientId: client.clientId, reason: "pkce_failed" }, ip);
    throw invalidGrant("code_verifier does not match the code_challenge");
  }
  const grant = await ctx.store.grants.get(rec.grantId);
  if (!grant || grant.revokedAt !== undefined) throw invalidGrant("Access was revoked");

  const refresh = randomToken();
  await ctx.store.refreshTokens.put({
    hash: await sha256(refresh),
    familyId: rec.familyId,
    grantId: rec.grantId,
    clientId: rec.clientId,
    subject: rec.subject,
    resource: rec.resource,
    scopes: rec.scopes,
    claims: rec.claims,
    createdAt: now,
    expiresAt: now + ctx.r.ttl.refresh,
    familyExpiresAt: now + ctx.r.ttl.refreshMax,
  });
  const access = await signAccessToken(ctx, {
    client,
    subject: rec.subject,
    resource: rec.resource,
    scopes: rec.scopes,
    claims: rec.claims,
    grantId: rec.grantId,
  });
  await ctx.store.grants.touch(rec.grantId, now);
  await ctx.store.clients.touch(client.clientId, now).catch(() => {});
  await ctx.emit(
    {
      type: "token.issued",
      clientId: client.clientId,
      subject: rec.subject,
      grantId: rec.grantId,
      familyId: rec.familyId,
      resource: rec.resource,
      scopes: rec.scopes,
    },
    ip,
  );
  return tokenResponse(access, refresh, rec.scopes, ctx);
}

async function refreshGrant(ctx: Ctx, client: ClientRecord, form: Map<string, string>, ip?: string): Promise<Response> {
  const raw = form.get("refresh_token");
  if (!raw) throw new OAuthError("invalid_request", "refresh_token is required");
  const now = ctx.now();
  const hash = await sha256(raw);
  const rec = await ctx.store.refreshTokens.get(hash);
  if (!rec) throw invalidGrant("The refresh token is not valid");
  if (rec.clientId !== client.clientId) throw invalidGrant("The refresh token was issued to another client");
  if (rec.revokedAt !== undefined) throw invalidGrant("The refresh token was revoked");
  if (rec.expiresAt <= now || rec.familyExpiresAt <= now) throw invalidGrant("The refresh token has expired");
  const grant = await ctx.store.grants.get(rec.grantId);
  if (!grant || grant.revokedAt !== undefined) throw invalidGrant("Access was revoked");

  const resourceParam = form.get("resource");
  if (resourceParam !== undefined && resourceParam !== rec.resource)
    throw new OAuthError("invalid_target", "resource does not match this sign-in");
  const scopeParam = form.get("scope");
  let scopes = rec.scopes;
  if (scopeParam !== undefined) {
    const asked = [...new Set(scopeParam.split(" ").filter(Boolean))];
    if (asked.length === 0 || asked.some((s) => !rec.scopes.includes(s)))
      throw new OAuthError("invalid_scope", "A refresh can only keep or narrow the scopes");
    scopes = asked;
  }

  if (rec.usedAt !== undefined) return reuse(ctx, client, raw, rec, scopes, ip);

  const next = randomToken();
  const nextHash = await sha256(next);
  const nextRec: RefreshRecord = {
    hash: nextHash,
    familyId: rec.familyId,
    grantId: rec.grantId,
    clientId: rec.clientId,
    subject: rec.subject,
    resource: rec.resource,
    scopes: rec.scopes,
    claims: rec.claims,
    createdAt: now,
    expiresAt: Math.min(now + ctx.r.ttl.refresh, rec.familyExpiresAt),
    familyExpiresAt: rec.familyExpiresAt,
  };
  await ctx.store.refreshTokens.put(nextRec);
  const won = await ctx.store.refreshTokens.markUsed(hash, {
    usedAt: now,
    successorHash: nextHash,
    successorEnc: await sealSuccessor(raw, next),
  });
  if (!won) {
    // Another request with the same token won the race: behave as a retry.
    // (The record we just wrote is unreachable: its token was never handed out.)
    const latest = await ctx.store.refreshTokens.get(hash);
    if (!latest || latest.revokedAt !== undefined) throw invalidGrant("The refresh token was revoked");
    return reuse(ctx, client, raw, latest, scopes, ip);
  }
  const access = await signAccessToken(ctx, {
    client,
    subject: rec.subject,
    resource: rec.resource,
    scopes,
    claims: rec.claims,
    grantId: rec.grantId,
  });
  await ctx.store.grants.touch(rec.grantId, now);
  await ctx.emit(
    { type: "refresh.rotated", clientId: client.clientId, subject: rec.subject, grantId: rec.grantId, familyId: rec.familyId },
    ip,
  );
  return tokenResponse(access, next, scopes, ctx);
}

/**
 * A used refresh token came back. Inside the retry window, and if its
 * successor is still unused, hand back that same successor (the client's
 * answer was probably lost). Otherwise treat it as theft: revoke the family.
 */
async function reuse(ctx: Ctx, client: ClientRecord, raw: string, rec: RefreshRecord, scopes: string[], ip?: string): Promise<Response> {
  const now = ctx.now();
  if (ctx.r.ttl.retry > 0 && rec.usedAt !== undefined && now - rec.usedAt <= ctx.r.ttl.retry && rec.successorHash && rec.successorEnc) {
    const succ = await ctx.store.refreshTokens.get(rec.successorHash);
    if (succ && succ.usedAt === undefined && succ.revokedAt === undefined && succ.expiresAt > now) {
      const succRaw = await openSuccessor(raw, rec.successorEnc);
      if (succRaw && (await sha256(succRaw)) === rec.successorHash) {
        const access = await signAccessToken(ctx, {
          client,
          subject: succ.subject,
          resource: succ.resource,
          scopes,
          claims: succ.claims,
          grantId: succ.grantId,
        });
        await ctx.emit(
          { type: "refresh.retried", clientId: client.clientId, subject: succ.subject, grantId: succ.grantId, familyId: succ.familyId },
          ip,
        );
        return tokenResponse(access, succRaw, scopes, ctx);
      }
    }
  }
  await ctx.store.refreshTokens.revokeFamily(rec.familyId, now);
  await ctx.emit(
    { type: "refresh.reuse_detected", clientId: client.clientId, subject: rec.subject, grantId: rec.grantId, familyId: rec.familyId },
    ip,
  );
  throw invalidGrant("The refresh token was already used");
}
