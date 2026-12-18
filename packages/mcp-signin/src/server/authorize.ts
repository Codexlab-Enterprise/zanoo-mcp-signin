import { S256_CHALLENGE_RE, randomToken, sha256 } from "../crypto.js";
import { InteractionError, OAuthError } from "../errors.js";
import { errorPage, paramsToMap, readForm, redirect } from "../http.js";
import type { Claims, ClientRecord, InteractionRecord } from "../types.js";
import { addParams, findRedirect, parseUrl } from "../urls.js";
import { presetName, type Ctx } from "./context.js";
import { RESERVED_CLAIMS } from "./options.js";

/** Public view of a pending sign-in, for your consent page. */
export interface InteractionView {
  client: {
    id: string;
    /** Name the client gives itself. Self-asserted: show `host` next to it. */
    name?: string;
    /** The host that vouches for the client (the CIMD URL's host, or undefined for static/registered clients). */
    host?: string;
    uri?: string;
    logoUri?: string;
    kind: ClientRecord["kind"];
    /** Known client this matches ("chatgpt", "claude", …), if any. */
    preset?: string;
  };
  resource: string;
  resourceName?: string;
  scopes: string[];
  redirectHost: string;
  expiresAt: number;
}

export interface ApproveInput {
  /** Your user's id. It becomes the token's `sub`. */
  subject: string;
  /** What the user allowed; a subset of the requested scopes. Default: all requested. */
  scopes?: string[];
  /** Extra claims for the access token (not `iss`, `sub`, `aud`, …). Keep them small. */
  claims?: Claims;
}

function authError(redirectUri: string, issuer: string, state: string | undefined, error: string, description: string) {
  return redirect(addParams(redirectUri, { error, error_description: description, state, iss: issuer }));
}

export async function handleAuthorize(ctx: Ctx, request: Request, ip?: string): Promise<Response> {
  try {
    await ctx.limit("authorize", ip ?? "unknown", ip);
  } catch (e) {
    if (e instanceof OAuthError) return errorPage("Too many sign-in attempts", "Please wait a minute and try again.", 429);
    throw e;
  }

  let params: Map<string, string>;
  try {
    params = request.method === "POST" ? await readForm(request) : paramsToMap(new URL(request.url).searchParams);
  } catch (e) {
    return errorPage("This sign-in link is not valid", e instanceof OAuthError ? e.description : "The request could not be read.");
  }

  const clientId = params.get("client_id");
  if (!clientId) return errorPage("This sign-in link is not valid", "It does not say which app is asking (client_id is missing).");

  let client: ClientRecord;
  try {
    client = await ctx.resolveClient(clientId, ip);
  } catch (e) {
    await ctx.emit({ type: "authorize.rejected", clientId, reason: "unknown_client" }, ip);
    return errorPage("This app can't connect", e instanceof OAuthError ? e.description : "The app asking for access is not recognised.");
  }

  // The redirect URI must be checked before we ever redirect anywhere.
  let redirectUri = params.get("redirect_uri");
  if (!redirectUri) {
    if (client.redirectUris.length === 1) redirectUri = client.redirectUris[0]!;
    else return errorPage("This sign-in link is not valid", "redirect_uri is missing.");
  }
  if (!findRedirect(client.redirectUris, redirectUri)) {
    await ctx.emit({ type: "authorize.rejected", clientId, reason: "redirect_uri_mismatch" }, ip);
    return errorPage("This sign-in link is not valid", "The app's return address is not one it registered.");
  }

  const state = params.get("state");
  const iss = ctx.r.issuer;
  const fail = async (error: string, description: string) => {
    await ctx.emit({ type: "authorize.rejected", clientId, reason: error }, ip);
    return authError(redirectUri!, iss, state, error, description);
  };

  if (params.get("response_type") !== "code") return fail("unsupported_response_type", "Only response_type=code is supported");
  const challenge = params.get("code_challenge");
  const method = params.get("code_challenge_method");
  if (!challenge) return fail("invalid_request", "PKCE is required: send code_challenge with code_challenge_method=S256");
  if (method !== "S256") return fail("invalid_request", "code_challenge_method must be S256");
  if (!S256_CHALLENGE_RE.test(challenge)) return fail("invalid_request", "code_challenge is not a valid S256 challenge");
  if (params.has("request") || params.has("request_uri")) return fail("request_not_supported", "Request objects are not supported");

  let resourceUri = params.get("resource");
  if (!resourceUri) {
    if (ctx.r.resources.size === 1) resourceUri = [...ctx.r.resources.keys()][0]!;
    else return fail("invalid_target", "resource is required");
  }
  const resource = ctx.r.resources.get(resourceUri);
  if (!resource) return fail("invalid_target", "Unknown resource");

  const requested = (params.get("scope") ?? "").split(" ").filter((s) => s && s !== "offline_access");
  const scopes = requested.length ? [...new Set(requested)] : resource.defaultScopes;
  const unknown = scopes.filter((s) => !resource.scopes.includes(s));
  if (unknown.length) return fail("invalid_scope", `Unknown scope: ${unknown.join(" ")}`);

  const now = ctx.now();
  const id = randomToken();
  const rec: InteractionRecord = {
    idHash: await sha256(id),
    clientId,
    redirectUri,
    codeChallenge: challenge,
    resource: resourceUri,
    scopes,
    state: state ?? undefined,
    createdAt: now,
    expiresAt: now + ctx.r.ttl.interaction,
  };
  await ctx.store.interactions.put(rec);
  await ctx.emit({ type: "authorize.started", clientId, resource: resourceUri, scopes }, ip);

  if (ctx.r.autoApprove) {
    const { redirectTo } = await approve(ctx, id, { subject: ctx.r.autoApprove.subject, claims: ctx.r.autoApprove.claims }, ip);
    return redirect(redirectTo);
  }
  return redirect(addParams(ctx.r.interactionUrl, { interaction: id }), {
    // The interaction id is a bearer secret for 5 minutes; keep it out of other sites' logs.
    "referrer-policy": "no-referrer",
  });
}

export async function getInteraction(ctx: Ctx, id: string): Promise<InteractionView | null> {
  if (typeof id !== "string" || id.length < 20 || id.length > 100) return null;
  const rec = await ctx.store.interactions.get(await sha256(id), ctx.now());
  if (!rec) return null;
  const client = await ctx.resolveClient(rec.clientId).catch(() => null);
  if (!client) return null;
  const res = ctx.r.resources.get(rec.resource);
  return {
    client: {
      id: client.clientId,
      name: client.name,
      host: client.kind === "cimd" ? new URL(client.clientId).host : undefined,
      uri: client.uri,
      logoUri: client.logoUri,
      kind: client.kind,
      preset: presetName(client.clientId),
    },
    resource: rec.resource,
    resourceName: res?.name,
    scopes: [...rec.scopes],
    redirectHost: parseUrl(rec.redirectUri)?.host ?? "",
    expiresAt: rec.expiresAt,
  };
}

function checkClaims(claims: Claims | undefined): Claims {
  if (claims === undefined) return {};
  if (typeof claims !== "object" || claims === null || Array.isArray(claims))
    throw new InteractionError("invalid_claims", "claims must be an object");
  for (const k of Object.keys(claims)) {
    if (RESERVED_CLAIMS.has(k)) throw new InteractionError("invalid_claims", `claim "${k}" is set by the kit and cannot be passed`);
  }
  let s: string;
  try {
    s = JSON.stringify(claims);
  } catch {
    throw new InteractionError("invalid_claims", "claims must be plain JSON");
  }
  if (s.length > 4096) throw new InteractionError("invalid_claims", "claims must be under 4 KB");
  return JSON.parse(s) as Claims;
}

export async function approve(ctx: Ctx, id: string, input: ApproveInput, ip?: string): Promise<{ redirectTo: string }> {
  if (typeof input?.subject !== "string" || input.subject.length === 0 || input.subject.length > 255)
    throw new InteractionError("invalid_subject", "subject must be a non-empty string (your user id)");
  const claims = checkClaims(input.claims);
  const idHash = await sha256(String(id));
  const now = ctx.now();
  const peek = await ctx.store.interactions.get(idHash, now);
  if (!peek) throw new InteractionError("not_found", "This sign-in has expired or was already finished");
  const scopes = input.scopes === undefined ? peek.scopes : [...new Set(input.scopes)];
  if (scopes.length === 0 || scopes.some((s) => !peek.scopes.includes(s)))
    throw new InteractionError("invalid_scopes", "scopes must be a non-empty subset of the requested scopes");

  const rec = await ctx.store.interactions.take(idHash, now);
  if (!rec) throw new InteractionError("not_found", "This sign-in has expired or was already finished");

  const client = await ctx.resolveClient(rec.clientId, ip);
  const grant = await ctx.store.grants.upsertActive({
    newId: `g_${randomToken(18)}`,
    subject: input.subject,
    clientId: rec.clientId,
    clientName: client.name,
    resource: rec.resource,
    scopes,
    claims,
    now,
  });
  const code = randomToken();
  await ctx.store.codes.put({
    hash: await sha256(code),
    clientId: rec.clientId,
    redirectUri: rec.redirectUri,
    codeChallenge: rec.codeChallenge,
    resource: rec.resource,
    scopes,
    subject: input.subject,
    claims,
    grantId: grant.id,
    familyId: `f_${randomToken(18)}`,
    createdAt: now,
    expiresAt: now + ctx.r.ttl.code,
  });
  await ctx.emit(
    { type: "consent.approved", clientId: rec.clientId, subject: input.subject, grantId: grant.id, resource: rec.resource, scopes },
    ip,
  );
  return { redirectTo: addParams(rec.redirectUri, { code, state: rec.state, iss: ctx.r.issuer }) };
}

export async function deny(ctx: Ctx, id: string, ip?: string): Promise<{ redirectTo: string }> {
  const rec = await ctx.store.interactions.take(await sha256(String(id)), ctx.now());
  if (!rec) throw new InteractionError("not_found", "This sign-in has expired or was already finished");
  await ctx.emit({ type: "consent.denied", clientId: rec.clientId }, ip);
  return {
    redirectTo: addParams(rec.redirectUri, {
      error: "access_denied",
      error_description: "The user did not allow access",
      state: rec.state,
      iss: ctx.r.issuer,
    }),
  };
}
