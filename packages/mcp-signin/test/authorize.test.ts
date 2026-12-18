import { describe, expect, it } from "vitest";
import { createAuthServer, generateSigningKey, memoryStore, InteractionError, ConfigError } from "../src/index.js";
import { CHATGPT, CONSENT, ISSUER, RESOURCE, setup } from "./harness.js";

describe("metadata", () => {
  it("publishes what ChatGPT and Claude need [T-META-1]", async () => {
    const h = await setup();
    const res = await h.call("/.well-known/oauth-authorization-server/oauth");
    expect(res.status).toBe(200);
    const md = (await res.json()) as Record<string, unknown>;
    expect(md).toMatchObject({
      issuer: ISSUER,
      authorization_endpoint: `${ISSUER}/authorize`,
      token_endpoint: `${ISSUER}/token`,
      revocation_endpoint: `${ISSUER}/revoke`,
      jwks_uri: `${ISSUER}/jwks`,
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      code_challenge_methods_supported: ["S256"],
      authorization_response_iss_parameter_supported: true,
      client_id_metadata_document_supported: true,
      scopes_supported: ["read", "write"],
    });
    expect(md.token_endpoint_auth_methods_supported).toContain("none");
    expect(md.registration_endpoint).toBeUndefined();
    expect(res.headers.get("access-control-allow-origin")).toBe("*");
  });

  it("answers the appended well-known path too, and OPTIONS", async () => {
    const h = await setup();
    expect((await h.call("/oauth/.well-known/oauth-authorization-server")).status).toBe(200);
    expect((await h.call("/.well-known/oauth-authorization-server/oauth", { method: "OPTIONS" })).status).toBe(204);
    expect((await h.call("/.well-known/oauth-authorization-server/oauth", { method: "POST" })).status).toBe(405);
  });

  it("serves public keys only", async () => {
    const h = await setup();
    const jwks = (await (await h.call("/oauth/jwks")).json()) as { keys: Array<Record<string, unknown>> };
    expect(jwks.keys).toHaveLength(1);
    expect(jwks.keys[0]).toMatchObject({ kty: "EC", alg: "ES256", use: "sig" });
    expect(jwks.keys[0]!.d).toBeUndefined();
  });

  it("returns null for paths it does not own", async () => {
    const h = await setup();
    expect(await h.auth.handle(new Request("https://auth.example.com/other"))).toBeNull();
    expect(await h.auth.handle(new Request("https://auth.example.com/oauth/register", { method: "POST" }))).toBeNull();
  });
});

describe("authorize: client and redirect checks (never redirect to an unchecked address)", () => {
  it("unknown client gets an error page, not a redirect [T-AUTHZ-1]", async () => {
    const h = await setup();
    const a = await h.authorize({ client_id: "nobody" });
    expect(a.res.status).toBe(400);
    expect(a.res.headers.get("location")).toBeNull();
    expect(a.res.headers.get("content-type")).toContain("text/html");
    expect(a.res.headers.get("x-frame-options")).toBe("DENY");
  });

  it.each([
    ["prefix", "https://app.example.com/cbx"],
    ["path traversal", "https://app.example.com/cb/../evil"],
    ["look-alike host", "https://app.example.com.evil.test/cb"],
    ["other scheme", "http://app.example.com/cb"],
    ["extra query", "https://app.example.com/cb?next=https://evil.test"],
    ["fragment", "https://app.example.com/cb#x"],
    ["userinfo", "https://evil.test@app.example.com/cb"],
    ["loopback other host", "http://localhost:53111/callback"],
    ["loopback other path", "http://127.0.0.1:53111/callback/x"],
  ])("refuses a redirect_uri that is not registered: %s [T-AUTHZ-2]", async (_n, uri) => {
    const h = await setup();
    const a = await h.authorize({ redirect_uri: uri });
    expect(a.res.status).toBe(400);
    expect(a.res.headers.get("location")).toBeNull();
    expect(h.events.at(-1)).toMatchObject({ type: "authorize.rejected", reason: "redirect_uri_mismatch" });
  });

  it("accepts a loopback redirect on any port (RFC 8252) [T-AUTHZ-3]", async () => {
    const h = await setup();
    for (const port of ["1024", "53111", "65000"]) {
      const a = await h.authorize({ redirect_uri: `http://127.0.0.1:${port}/callback` });
      expect(a.interaction).toBeTruthy();
    }
  });

  it("refuses repeated parameters", async () => {
    const h = await setup();
    const a = await h.authorize();
    const res = await h.call(`/oauth/authorize?${a.params}&scope=read`);
    expect(res.status).toBe(400);
    expect(res.headers.get("location")).toBeNull();
  });
});

describe("authorize: request checks (error goes back to the client, with iss and state)", () => {
  const errorOf = (loc: string | null) => {
    const u = new URL(loc!);
    return {
      error: u.searchParams.get("error"),
      iss: u.searchParams.get("iss"),
      state: u.searchParams.get("state"),
      base: `${u.origin}${u.pathname}`,
    };
  };

  it("needs PKCE [T-AUTHZ-4]", async () => {
    const h = await setup();
    const a = await h.authorize({ code_challenge: "" });
    expect(errorOf(a.loc)).toEqual({ error: "invalid_request", iss: ISSUER, state: "st-1", base: "http://127.0.0.1:53111/callback" });
  });

  it("refuses plain PKCE and a malformed challenge [T-AUTHZ-5]", async () => {
    const h = await setup();
    expect(errorOf((await h.authorize({ code_challenge_method: "plain" })).loc).error).toBe("invalid_request");
    expect(errorOf((await h.authorize({ code_challenge: "short" })).loc).error).toBe("invalid_request");
    const p = await h.authorize();
    p.params.delete("code_challenge_method");
    const res = await h.call(`/oauth/authorize?${p.params}`);
    expect(errorOf(res.headers.get("location")).error).toBe("invalid_request");
  });

  it("only response_type=code", async () => {
    const h = await setup();
    expect(errorOf((await h.authorize({ response_type: "token" })).loc)).toMatchObject({ error: "unsupported_response_type", iss: ISSUER });
  });

  it("checks resource (RFC 8707) [T-AUTHZ-6]", async () => {
    const h = await setup();
    expect(errorOf((await h.authorize({ resource: "https://mcp.example.com/other" })).loc).error).toBe("invalid_target");
    const p = await h.authorize();
    p.params.delete("resource");
    const res = await h.call(`/oauth/authorize?${p.params}`);
    expect(res.headers.get("location")).toContain(CONSENT); // one resource configured: it is the default
  });

  it("checks scopes; ignores offline_access", async () => {
    const h = await setup();
    expect(errorOf((await h.authorize({ scope: "read admin" })).loc).error).toBe("invalid_scope");
    const a = await h.authorize({ scope: "read offline_access" });
    expect((await h.auth.interactions.get(a.interaction!))?.scopes).toEqual(["read"]);
    const b = await h.authorize({ scope: "" });
    expect((await h.auth.interactions.get(b.interaction!))?.scopes).toEqual(["read"]); // defaultScopes
  });

  it("refuses request objects", async () => {
    const h = await setup();
    expect(errorOf((await h.authorize({ request: "eyJ.x.y" })).loc).error).toBe("request_not_supported");
  });
});

describe("interaction hand-off", () => {
  it("sends the browser to your page with a one-time id, no referrer [T-INT-1]", async () => {
    const h = await setup();
    const a = await h.authorize();
    expect(a.res.status).toBe(302);
    expect(a.loc!.startsWith(`${CONSENT}?interaction=`)).toBe(true);
    expect(a.res.headers.get("referrer-policy")).toBe("no-referrer");
    expect(a.res.headers.get("cache-control")).toBe("no-store");
  });

  it("shows the consent page what is asked, including the vouching host for CIMD clients", async () => {
    const h = await setup();
    const a = await h.authorize({
      client_id: CHATGPT,
      redirect_uri: "https://chatgpt.com/connector_platform_oauth_redirect",
    });
    const v = await h.auth.interactions.get(a.interaction!);
    expect(v).toMatchObject({
      client: { id: CHATGPT, name: "ChatGPT", host: "chatgpt.com", kind: "cimd", preset: "chatgpt" },
      resource: RESOURCE,
      scopes: ["read", "write"],
      redirectHost: "chatgpt.com",
    });
    expect(await h.auth.interactions.get("not-a-real-interaction-id-xxxxx")).toBeNull();
  });

  it("approve gives a code that goes back with state and iss", async () => {
    const h = await setup();
    const s = await h.signIn();
    const u = new URL(s.redirectTo);
    expect(`${u.origin}${u.pathname}`).toBe("http://127.0.0.1:53111/callback");
    expect(u.searchParams.get("state")).toBe("st-1");
    expect(u.searchParams.get("iss")).toBe(ISSUER);
    expect(u.searchParams.get("code")).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });

  it("approve works once; deny afterwards fails too [T-INT-2]", async () => {
    const h = await setup();
    const a = await h.authorize();
    await h.auth.interactions.approve(a.interaction!, { subject: "u1" });
    await expect(h.auth.interactions.approve(a.interaction!, { subject: "u1" })).rejects.toBeInstanceOf(InteractionError);
    await expect(h.auth.interactions.deny(a.interaction!)).rejects.toMatchObject({ code: "not_found" });
  });

  it("interactions expire [T-INT-3]", async () => {
    const h = await setup();
    const a = await h.authorize();
    h.tick(5 * 60_000 + 1);
    expect(await h.auth.interactions.get(a.interaction!)).toBeNull();
    await expect(h.auth.interactions.approve(a.interaction!, { subject: "u1" })).rejects.toMatchObject({ code: "not_found" });
  });

  it("approve refuses scopes not asked for, reserved claims and bad subjects, without using up the interaction", async () => {
    const h = await setup();
    const a = await h.authorize({ scope: "read" });
    await expect(h.auth.interactions.approve(a.interaction!, { subject: "u1", scopes: ["write"] })).rejects.toMatchObject({
      code: "invalid_scopes",
    });
    await expect(h.auth.interactions.approve(a.interaction!, { subject: "u1", scopes: [] })).rejects.toMatchObject({
      code: "invalid_scopes",
    });
    await expect(h.auth.interactions.approve(a.interaction!, { subject: "u1", claims: { sub: "admin" } })).rejects.toMatchObject({
      code: "invalid_claims",
    });
    await expect(h.auth.interactions.approve(a.interaction!, { subject: "u1", claims: { aud: "x" } })).rejects.toMatchObject({
      code: "invalid_claims",
    });
    await expect(h.auth.interactions.approve(a.interaction!, { subject: "" })).rejects.toMatchObject({ code: "invalid_subject" });
    await expect(h.auth.interactions.approve(a.interaction!, { subject: "u1", claims: { big: "x".repeat(5000) } })).rejects.toMatchObject({
      code: "invalid_claims",
    });
    expect((await h.auth.interactions.approve(a.interaction!, { subject: "u1" })).redirectTo).toContain("code=");
  });

  it("deny sends access_denied back with state and iss", async () => {
    const h = await setup();
    const a = await h.authorize();
    const { redirectTo } = await h.auth.interactions.deny(a.interaction!);
    const u = new URL(redirectTo);
    expect(u.searchParams.get("error")).toBe("access_denied");
    expect(u.searchParams.get("iss")).toBe(ISSUER);
    expect(u.searchParams.get("state")).toBe("st-1");
    expect(u.searchParams.get("code")).toBeNull();
  });

  it("approving again for the same user and app updates one grant", async () => {
    const h = await setup();
    await h.signIn({ scope: "read" });
    await h.signIn({ scope: "read write" });
    const list = await h.auth.grants.list("user-1");
    expect(list).toHaveLength(1);
    expect(list[0]!.scopes).toEqual(["read", "write"]);
  });

  it("rate limits authorize per IP", async () => {
    const h = await setup({ rateLimits: { authorize: { limit: 2, window: "1m" } } });
    await h.authorize();
    await h.authorize();
    expect((await h.authorize()).res.status).toBe(429);
  });
});

describe("configuration", () => {
  const base = async () => ({
    issuer: ISSUER,
    resources: [{ uri: RESOURCE, scopes: ["read"] }],
    keys: { signing: await generateSigningKey() },
    store: memoryStore(),
    interaction: { url: CONSENT },
    clients: { cimd: false as const },
    hooks: { onWarning: () => {} },
  });

  it.each([
    ["issuer with trailing slash", { issuer: `${ISSUER}/` }],
    ["http issuer", { issuer: "http://auth.example.com" }],
    ["issuer with query", { issuer: `${ISSUER}?x=1` }],
    ["no resources", { resources: [] }],
    ["offline_access scope", { resources: [{ uri: RESOURCE, scopes: ["offline_access"] }] }],
    ["bad scope characters", { resources: [{ uri: RESOURCE, scopes: ['a"b'] }] }],
    ["http resource", { resources: [{ uri: "http://mcp.example.com/mcp", scopes: ["read"] }] }],
    ["http consent page", { interaction: { url: "http://app.example.com/connect" } }],
    ["access token too long", { tokens: { accessTtl: "2d" } }],
    ["retry window too long", { tokens: { refreshRetryWindow: "2m" } }],
    ["short static secret", { clients: { cimd: false, static: [{ clientId: "x", redirectUris: ["https://x/cb"], secret: "short" }] } }],
    ["bad static redirect", { clients: { cimd: false, static: [{ clientId: "x", redirectUris: ["javascript:alert(1)"] }] } }],
    ["shared-secret signing key", { keys: { signing: { kty: "oct", k: "abc" } } }],
  ])("refuses %s", async (_n, over) => {
    await expect(createAuthServer({ ...(await base()), ...(over as object) })).rejects.toBeInstanceOf(ConfigError);
  });

  it("refuses testing.autoApprove in production [T-CONF-1]", async () => {
    const before = process.env.NODE_ENV;
    process.env.NODE_ENV = "production";
    try {
      await expect(createAuthServer({ ...(await base()), testing: { autoApprove: { subject: "u" } } })).rejects.toThrow(/production/);
    } finally {
      process.env.NODE_ENV = before;
    }
  });

  it("warns when chosen presets cannot sign in", async () => {
    const warnings: string[] = [];
    await createAuthServer({ ...(await base()), presets: ["claude", "mcp-inspector"], hooks: { onWarning: (m) => void warnings.push(m) } });
    expect(warnings.join("\n")).toMatch(/Claude cannot sign in/);
    expect(warnings.join("\n")).toMatch(/MCP Inspector has no metadata document/);
  });
});
