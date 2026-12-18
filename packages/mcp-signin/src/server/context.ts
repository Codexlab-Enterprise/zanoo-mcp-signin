import { CimdError, cimdUrlProblem, freshForMs, parseCimdDocument, CIMD_LIMITS, type CimdFetcher } from "../cimd/index.js";
import { constantTimeEqual, randomToken, sha256 } from "../crypto.js";
import { toMs } from "../duration.js";
import { ConfigError, OAuthError } from "../errors.js";
import { checkMetadataFor, presetForClientId } from "../presets/index.js";
import type { KeyRing } from "../tokens/keys.js";
import { loadKeyRing } from "../tokens/keys.js";
import type { ClientRecord, Store } from "../types.js";
import { checkIssuer, checkRedirectUri, checkResource, isHttpsOrLocal, parseUrl } from "../urls.js";
import {
  DEFAULT_RATE_LIMITS,
  SCOPE_TOKEN_RE,
  type AuthServerOptions,
  type RateLimitName,
  type ResourceOptions,
  type SigninEvent,
} from "./options.js";

export interface Resolved {
  issuer: string;
  issuerPath: string;
  resources: Map<string, Required<Pick<ResourceOptions, "uri" | "scopes" | "defaultScopes">> & { name?: string }>;
  interactionUrl: string;
  cimd: false | { allow: (id: string) => boolean; fetcher: CimdFetcher };
  dcr: false | { initialAccessToken?: string; unusedClientTtlMs: number };
  staticClients: Map<string, ClientRecord>;
  ttl: { access: number; refresh: number; refreshMax: number; retry: number; code: number; interaction: number };
  introspection: Map<string, string>; // clientId -> secret hash
  rateLimits: Record<RateLimitName, { limit: number; windowMs: number }>;
  autoApprove?: { subject: string; claims: Record<string, unknown> };
  documentation?: string;
}

export interface Ctx {
  r: Resolved;
  store: Store;
  keys: KeyRing;
  now(): number;
  emit(e: Omit<SigninEvent, "at">, ip?: string): Promise<void>;
  warn(msg: string): void;
  onError(e: unknown): void;
  /** Throws OAuthError 429 when over the limit. */
  limit(name: RateLimitName, key: string, ip?: string): Promise<void>;
  /** Finds a client by id: static, CIMD (fetch + cache) or registered. Throws OAuthError("invalid_client"). */
  resolveClient(clientId: string, ip?: string): Promise<ClientRecord>;
  endpoints: { authorize: string; token: string; revoke: string; register?: string; introspect?: string; jwks: string };
}

function between(name: string, ms: number, min: number, max: number) {
  if (ms < min || ms > max) throw new ConfigError(`${name} must be between ${min / 1000}s and ${max / 1000}s`);
  return ms;
}

export async function buildContext(o: AuthServerOptions): Promise<Ctx> {
  const issuerProblem = checkIssuer(o.issuer);
  if (issuerProblem) throw new ConfigError(issuerProblem);
  const issuerPath = new URL(o.issuer).pathname.replace(/\/$/, "");

  if (!Array.isArray(o.resources) || o.resources.length === 0) throw new ConfigError("resources must list at least one MCP server");
  const resources: Resolved["resources"] = new Map();
  for (const res of o.resources) {
    const p = checkResource(res.uri);
    if (p) throw new ConfigError(p);
    if (resources.has(res.uri)) throw new ConfigError(`resource ${res.uri} is listed twice`);
    if (!Array.isArray(res.scopes) || res.scopes.length === 0) throw new ConfigError(`resource ${res.uri} needs at least one scope`);
    for (const s of res.scopes) if (!SCOPE_TOKEN_RE.test(s)) throw new ConfigError(`scope "${s}" has characters scopes may not use`);
    if (res.scopes.includes("offline_access")) throw new ConfigError(`do not list offline_access; refresh tokens are always issued`);
    const defaults = res.defaultScopes ?? res.scopes;
    for (const s of defaults) if (!res.scopes.includes(s)) throw new ConfigError(`default scope "${s}" is not in ${res.uri} scopes`);
    resources.set(res.uri, { uri: res.uri, scopes: [...res.scopes], defaultScopes: [...defaults], name: res.name });
  }

  const iu = parseUrl(o.interaction?.url ?? "");
  if (!iu || !isHttpsOrLocal(iu) || iu.hash) throw new ConfigError("interaction.url must be an https URL of your login/consent page");

  if (
    !o.store?.codes ||
    !o.store.refreshTokens ||
    !o.store.grants ||
    !o.store.interactions ||
    !o.store.clients ||
    !o.store.cimdCache ||
    !o.store.rateLimit
  )
    throw new ConfigError("store is missing parts; use memoryStore() or a store package");
  if (!o.keys?.signing) throw new ConfigError("keys.signing is required (run `npx mcp-signin keys generate`)");
  const keys = await loadKeyRing(o.keys.signing, o.keys.previous ?? []);

  let cimd: Resolved["cimd"] = false;
  if (o.clients?.cimd !== false) {
    const c = o.clients?.cimd || {};
    let fetcher = c.fetcher;
    if (!fetcher) {
      if (typeof process !== "undefined" && process.versions?.node) {
        const mod = await import("../cimd/node.js");
        fetcher = mod.createNodeFetcher();
      } else {
        throw new ConfigError("outside Node, pass clients.cimd.fetcher (e.g. createFetchFetcher()) or set clients.cimd to false");
      }
    }
    cimd = { allow: c.allow ?? (() => true), fetcher };
  }

  let dcr: Resolved["dcr"] = false;
  if (o.clients?.dcr) {
    const iat = o.clients.dcr.initialAccessToken;
    if (iat !== undefined && iat.length < 32) throw new ConfigError("clients.dcr.initialAccessToken must be at least 32 characters");
    dcr = { initialAccessToken: iat, unusedClientTtlMs: toMs(o.clients.dcr.unusedClientTtl ?? "30d", "clients.dcr.unusedClientTtl") };
  }

  const staticClients = new Map<string, ClientRecord>();
  for (const sc of o.clients?.static ?? []) {
    if (!sc.clientId || typeof sc.clientId !== "string") throw new ConfigError("a static client has no clientId");
    if (staticClients.has(sc.clientId)) throw new ConfigError(`static client ${sc.clientId} is listed twice`);
    if (!sc.redirectUris?.length) throw new ConfigError(`static client ${sc.clientId} needs redirectUris`);
    for (const u of sc.redirectUris) {
      const p = checkRedirectUri(u);
      if (p) throw new ConfigError(`static client ${sc.clientId}: ${p}`);
    }
    const secretHash = sc.secretHash ?? (sc.secret ? await sha256(sc.secret) : undefined);
    if (sc.secret !== undefined && sc.secret.length < 32)
      throw new ConfigError(`static client ${sc.clientId}: secret must be at least 32 characters`);
    const method = sc.tokenEndpointAuthMethod ?? (secretHash ? "client_secret_basic" : "none");
    if (method !== "none" && !secretHash) throw new ConfigError(`static client ${sc.clientId} uses ${method} but has no secret`);
    if (method === "none" && secretHash) throw new ConfigError(`static client ${sc.clientId} has a secret but uses "none"`);
    staticClients.set(sc.clientId, {
      clientId: sc.clientId,
      kind: "static",
      name: sc.name,
      redirectUris: [...sc.redirectUris],
      tokenEndpointAuthMethod: method,
      secretHash,
      createdAt: 0,
    });
  }

  const t = o.tokens ?? {};
  const ttl = {
    access: between("tokens.accessTtl", toMs(t.accessTtl ?? "1h"), 5 * 60_000, 24 * 3_600_000),
    refresh: between("tokens.refreshTtl", toMs(t.refreshTtl ?? "30d"), 3_600_000, 365 * 86_400_000),
    refreshMax: between("tokens.refreshMaxLifetime", toMs(t.refreshMaxLifetime ?? "90d"), 3_600_000, 365 * 86_400_000),
    retry: between("tokens.refreshRetryWindow", toMs(t.refreshRetryWindow ?? "10s"), 0, 60_000),
    code: between("tokens.codeTtl", toMs(t.codeTtl ?? "60s"), 10_000, 10 * 60_000),
    interaction: between("tokens.interactionTtl", toMs(t.interactionTtl ?? "5m"), 60_000, 30 * 60_000),
  };
  if (ttl.refreshMax < ttl.refresh) throw new ConfigError("tokens.refreshMaxLifetime must be at least tokens.refreshTtl");

  const introspection = new Map<string, string>();
  for (const ic of o.introspection?.clients ?? []) {
    if (!ic.secret || ic.secret.length < 32)
      throw new ConfigError(`introspection client ${ic.clientId}: secret must be at least 32 characters`);
    introspection.set(ic.clientId, await sha256(ic.secret));
  }

  const rateLimits = {} as Resolved["rateLimits"];
  for (const [k, v] of Object.entries({ ...DEFAULT_RATE_LIMITS, ...(o.rateLimits ?? {}) })) {
    rateLimits[k as RateLimitName] = { limit: v.limit, windowMs: toMs(v.window, `rateLimits.${k}.window`) };
  }

  let autoApprove: Resolved["autoApprove"];
  if (o.testing?.autoApprove) {
    if (typeof process !== "undefined" && process.env?.NODE_ENV === "production")
      throw new ConfigError("testing.autoApprove is refused when NODE_ENV=production");
    autoApprove = { subject: o.testing.autoApprove.subject, claims: o.testing.autoApprove.claims ?? {} };
  }

  const r: Resolved = {
    issuer: o.issuer,
    issuerPath,
    resources,
    interactionUrl: o.interaction.url,
    cimd,
    dcr,
    staticClients,
    ttl,
    introspection,
    rateLimits,
    autoApprove,
    documentation: o.documentation,
  };

  const now = o.now ?? (() => Date.now());
  const salt = o.eventSalt ?? randomToken(16);
  const warn = o.hooks?.onWarning ?? ((m: string) => console.warn(`[mcp-signin] ${m}`));
  const onError = o.hooks?.onError ?? ((e: unknown) => console.error("[mcp-signin] unexpected error", e));
  const ipHash = async (ip?: string) => (ip ? (await sha256(`${salt}:${ip}`)).slice(0, 22) : undefined);

  const emit: Ctx["emit"] = async (e, ip) => {
    if (!o.hooks?.onEvent) return;
    try {
      await o.hooks.onEvent({ ...e, at: now(), ipHash: await ipHash(ip) });
    } catch (err) {
      onError(err);
    }
  };

  const limit: Ctx["limit"] = async (name, key, ip) => {
    const l = r.rateLimits[name];
    const res = await o.store.rateLimit.hit(`${name}:${key}`, l.windowMs, l.limit, now());
    if (!res.allowed) {
      await emit({ type: "ratelimit.hit", reason: name }, ip);
      throw new OAuthError("rate_limited", "Too many requests; try again shortly", 429, {
        "retry-after": String(Math.max(1, Math.ceil(res.retryAfterMs / 1000))),
      });
    }
  };

  const base = o.issuer;
  const endpoints: Ctx["endpoints"] = {
    authorize: `${base}/authorize`,
    token: `${base}/token`,
    revoke: `${base}/revoke`,
    jwks: `${base}/jwks`,
    register: dcr ? `${base}/register` : undefined,
    introspect: introspection.size ? `${base}/introspect` : undefined,
  };

  const unknownClient = () => new OAuthError("invalid_client", "Unknown client", 401);

  const resolveClient: Ctx["resolveClient"] = async (clientId, ip) => {
    if (typeof clientId !== "string" || clientId.length === 0 || clientId.length > 2000) throw unknownClient();
    const st = staticClients.get(clientId);
    if (st) return st;

    if (clientId.startsWith("https://")) {
      if (!cimd) throw unknownClient();
      const problem = cimdUrlProblem(clientId);
      if (problem) throw new OAuthError("invalid_client", problem, 401);
      if (!cimd.allow(clientId)) {
        await emit({ type: "cimd.blocked", clientId, reason: "not_allowed" }, ip);
        throw new OAuthError("invalid_client", "This app is not allowed to connect to this server", 401);
      }
      const t0 = now();
      const cached = await o.store.cimdCache.get(clientId);
      let doc: unknown;
      if (cached && cached.freshUntil > t0) {
        doc = cached.document;
      } else {
        try {
          await limit("cimdHost", new URL(clientId).host, ip);
          await limit("cimdGlobal", "all", ip);
          const fetched = await cimd.fetcher(new URL(clientId));
          parseCimdDocument(clientId, fetched.body); // validate before caching
          doc = fetched.body;
          const fetchedAt = now();
          await o.store.cimdCache.put(clientId, {
            document: doc,
            fetchedAt,
            freshUntil: fetchedAt + freshForMs(fetched.maxAgeSeconds),
            staleUntil: fetchedAt + CIMD_LIMITS.staleMs,
          });
          await emit({ type: "cimd.fetched", clientId }, ip);
        } catch (e) {
          const reason = e instanceof CimdError ? e.reason : e instanceof OAuthError ? e.error : "error";
          // Keep working through a client's outage with the last good document.
          if (cached && cached.staleUntil > t0 && !(e instanceof CimdError && e.reason === "invalid_document")) {
            await emit({ type: "cimd.failed", clientId, reason: `${reason} (using cached copy)` }, ip);
            doc = cached.document;
          } else {
            await emit(
              { type: e instanceof CimdError && e.reason === "blocked_address" ? "cimd.blocked" : "cimd.failed", clientId, reason },
              ip,
            );
            throw new OAuthError(
              "invalid_client",
              e instanceof CimdError ? `Client metadata: ${e.message}` : "Could not load the client's metadata",
              401,
            );
          }
        }
      }
      let c;
      try {
        c = parseCimdDocument(clientId, doc);
      } catch (e) {
        throw new OAuthError("invalid_client", e instanceof Error ? `Client metadata: ${e.message}` : "Invalid client metadata", 401);
      }
      return {
        clientId,
        kind: "cimd",
        name: c.name,
        uri: c.uri,
        logoUri: c.logoUri,
        redirectUris: c.redirectUris,
        tokenEndpointAuthMethod: "none",
        createdAt: 0,
      };
    }

    const reg = await o.store.clients.get(clientId);
    if (reg && reg.kind === "dcr" && dcr) return reg;
    throw unknownClient();
  };

  const ctx: Ctx = { r, store: o.store, keys, now, emit, warn, onError, limit, resolveClient, endpoints };

  if (o.presets?.length) {
    for (const m of checkMetadataFor(o.presets, buildMetadata(ctx))) warn(m);
  }
  return ctx;
}

export function buildMetadata(ctx: Ctx): Record<string, unknown> {
  const { r, endpoints } = ctx;
  const scopes = [...new Set([...r.resources.values()].flatMap((x) => x.scopes))];
  const md: Record<string, unknown> = {
    issuer: r.issuer,
    authorization_endpoint: endpoints.authorize,
    token_endpoint: endpoints.token,
    revocation_endpoint: endpoints.revoke,
    jwks_uri: endpoints.jwks,
    response_types_supported: ["code"],
    response_modes_supported: ["query"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: ["none", "client_secret_basic", "client_secret_post"],
    revocation_endpoint_auth_methods_supported: ["none", "client_secret_basic", "client_secret_post"],
    scopes_supported: scopes,
    authorization_response_iss_parameter_supported: true,
    client_id_metadata_document_supported: r.cimd !== false,
  };
  if (endpoints.register) md.registration_endpoint = endpoints.register;
  if (endpoints.introspect) {
    md.introspection_endpoint = endpoints.introspect;
    md.introspection_endpoint_auth_methods_supported = ["client_secret_basic", "client_secret_post"];
  }
  if (r.documentation) md.service_documentation = r.documentation;
  return md;
}

/** Which preset (if any) a client matches, for labels. */
export const presetName = (clientId: string) => presetForClientId(clientId)?.name;

/**
 * Client authentication at the token, revocation and introspection endpoints.
 * Returns the client, or throws invalid_client (401).
 */
export async function authenticateClient(ctx: Ctx, request: Request, form: Map<string, string>, ip?: string): Promise<ClientRecord> {
  const header = request.headers.get("authorization");
  let basicId: string | undefined;
  let basicSecret: string | undefined;
  if (header && /^basic\s/i.test(header)) {
    try {
      const raw = atob(header.slice(6).trim());
      const i = raw.indexOf(":");
      if (i < 0) throw new Error();
      basicId = decodeURIComponent(raw.slice(0, i).replace(/\+/g, " "));
      basicSecret = decodeURIComponent(raw.slice(i + 1).replace(/\+/g, " "));
    } catch {
      throw new OAuthError("invalid_client", "Malformed Basic authorization header", 401, { "www-authenticate": 'Basic realm="oauth"' });
    }
  }
  const formId = form.get("client_id");
  const formSecret = form.get("client_secret");
  if (basicId !== undefined && formSecret !== undefined)
    throw new OAuthError("invalid_request", "Use only one client authentication method");
  if (basicId !== undefined && formId !== undefined && formId !== basicId)
    throw new OAuthError("invalid_request", "client_id does not match the authorization header");
  const clientId = basicId ?? formId;
  if (!clientId) throw new OAuthError("invalid_client", "client_id is required", 401);
  const method = basicId !== undefined ? "client_secret_basic" : formSecret !== undefined ? "client_secret_post" : "none";
  const client = await ctx.resolveClient(clientId, ip);
  const fail = () =>
    new OAuthError(
      "invalid_client",
      "Client authentication failed",
      401,
      method === "client_secret_basic" ? { "www-authenticate": 'Basic realm="oauth"' } : {},
    );
  if (client.tokenEndpointAuthMethod !== method) throw fail();
  if (method !== "none") {
    const secret = (basicSecret ?? formSecret)!;
    if (!client.secretHash || !constantTimeEqual(await sha256(secret), client.secretHash)) throw fail();
  }
  return client;
}

/** Authentication of introspection callers (resource servers). */
export async function authenticateIntrospector(ctx: Ctx, request: Request, form: Map<string, string>): Promise<string> {
  const header = request.headers.get("authorization");
  let id = form.get("client_id");
  let secret = form.get("client_secret");
  if (header && /^basic\s/i.test(header)) {
    try {
      const raw = atob(header.slice(6).trim());
      const i = raw.indexOf(":");
      id = decodeURIComponent(raw.slice(0, i));
      secret = decodeURIComponent(raw.slice(i + 1));
    } catch {
      id = undefined;
    }
  }
  const hash = id ? ctx.r.introspection.get(id) : undefined;
  if (!id || !secret || !hash || !constantTimeEqual(await sha256(secret), hash))
    throw new OAuthError("invalid_client", "Introspection client authentication failed", 401, {
      "www-authenticate": 'Basic realm="oauth"',
    });
  return id;
}
