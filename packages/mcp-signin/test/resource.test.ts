import { SignJWT, importJWK } from "jose";
import { describe, expect, it } from "vitest";
import { createResourceServer } from "../src/resource/index.js";
import { ISSUER, RESOURCE, setup, type Harness } from "./harness.js";

const rsFor = (h: Harness, over: Partial<Parameters<typeof createResourceServer>[0]> = {}) =>
  createResourceServer({
    resource: RESOURCE,
    issuer: ISSUER,
    jwks: h.auth.jwks,
    scopesSupported: ["read", "write"],
    now: () => h.clock.t,
    ...over,
  });
const req = (auth?: string, path = "/mcp") =>
  new Request(`https://mcp.example.com${path}`, { headers: auth ? { authorization: auth } : {} });

describe("protected resource metadata (RFC 9728) [T-RS-1]", () => {
  it("lives at the path-inserted well-known URL and names the issuer", async () => {
    const h = await setup();
    const rs = rsFor(h, { resourceName: "Example MCP" });
    expect(rs.metadataPath).toBe("/.well-known/oauth-protected-resource/mcp");
    const res = rs.handleMetadata(new Request(`https://mcp.example.com${rs.metadataPath}`))!;
    expect(await res.json()).toEqual({
      resource: RESOURCE,
      authorization_servers: [ISSUER],
      bearer_methods_supported: ["header"],
      scopes_supported: ["read", "write"],
      resource_name: "Example MCP",
    });
    expect(rs.handleMetadata(new Request("https://mcp.example.com/other"))).toBeNull();
  });
});

describe("authenticate", () => {
  it("no token → 401 with resource_metadata (Claude needs a real 401) [T-RS-2]", async () => {
    const h = await setup();
    const r = await rsFor(h).authenticate(req());
    expect(r.ok).toBe(false);
    if (r.ok) return;
    expect(r.response.status).toBe(401);
    const www = r.response.headers.get("www-authenticate")!;
    expect(www).toContain('resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp"');
    expect(www).toContain('scope="read write"');
  });

  it("a good token passes and maps to the MCP SDK's authInfo", async () => {
    const h = await setup();
    const t = await h.tokens({}, { claims: { ownerId: "o1" } });
    const rs = rsFor(h);
    const r = await rs.authenticate(req(`Bearer ${t.access_token}`), { scopes: ["read"] });
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.auth).toMatchObject({ subject: "user-1", clientId: "local-app", scopes: ["read", "write"] });
    expect(r.auth.claims.ownerId).toBe("o1");
    const info = rs.authInfo(r.auth);
    expect(info).toMatchObject({ clientId: "local-app", scopes: ["read", "write"] });
    expect(info.resource.toString()).toBe(RESOURCE);
  });

  it("a token for another resource is refused (audience is always checked) [T-RS-3]", async () => {
    const h = await setup();
    const t = await h.tokens();
    const other = createResourceServer({
      resource: "https://other.example.com/mcp",
      issuer: ISSUER,
      jwks: h.auth.jwks,
      now: () => h.clock.t,
    });
    const r = await other.authenticate(req(`Bearer ${t.access_token}`));
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.response.status).toBe(401);
  });

  it("refuses an audience list, a wrong issuer, a wrong typ, an expired token, and alg none [T-RS-4]", async () => {
    const h = await setup();
    const key = await importJWK(h.key, "ES256");
    const now = Math.floor(h.clock.t / 1000);
    const make = (claims: Record<string, unknown>, header: Record<string, unknown> = {}, exp = now + 600) =>
      new SignJWT({ sub: "u", client_id: "c", scope: "read", gid: "g", jti: "j", ...claims })
        .setProtectedHeader({ alg: "ES256", kid: h.key.kid!, typ: "at+jwt", ...header })
        .setIssuedAt(now - 1000)
        .setExpirationTime(exp)
        .sign(key);
    const rs = rsFor(h);
    const good = await make({ iss: ISSUER, aud: RESOURCE });
    expect((await rs.authenticate(req(`Bearer ${good}`))).ok).toBe(true);
    for (const bad of [
      await make({ iss: ISSUER, aud: [RESOURCE, "https://evil.test"] }),
      await make({ iss: "https://evil.test", aud: RESOURCE }),
      await make({ iss: ISSUER, aud: RESOURCE }, { typ: "JWT" }),
      await make({ iss: ISSUER, aud: RESOURCE }, {}, now - 120),
      `${btoa(JSON.stringify({ alg: "none", typ: "at+jwt" })).replace(/=/g, "")}.${btoa(JSON.stringify({ iss: ISSUER, aud: RESOURCE, sub: "u" })).replace(/=/g, "")}.`,
    ]) {
      const r = await rs.authenticate(req(`Bearer ${bad}`));
      expect(r.ok).toBe(false);
    }
  });

  it("missing scope → 403 insufficient_scope with the needed scopes [T-RS-5]", async () => {
    const h = await setup();
    const t = await h.tokens({ scope: "read" });
    const r = await rsFor(h).authenticate(req(`Bearer ${t.access_token}`), { scopes: ["write"] });
    expect(r.ok).toBe(false);
    if (r.ok) return;
    expect(r.response.status).toBe(403);
    expect(r.response.headers.get("www-authenticate")).toContain('error="insufficient_scope"');
    expect(r.response.headers.get("www-authenticate")).toContain('scope="read write"');
  });

  it("refuses a token in the URL [T-RS-6]", async () => {
    const h = await setup();
    const t = await h.tokens();
    const r = await rsFor(h).authenticate(req(undefined, `/mcp?access_token=${t.access_token}`));
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.response.status).toBe(400);
  });

  it("isRevoked lets the server cut off a disconnected app at once", async () => {
    const h = await setup();
    const t = await h.tokens();
    const rs = rsFor(h, { isRevoked: async (c) => !(await h.auth.grants.isActive(c.gid)) });
    expect((await rs.authenticate(req(`Bearer ${t.access_token}`))).ok).toBe(true);
    await h.auth.grants.revoke(h.decode(t.access_token).claims.gid as string);
    expect((await rs.authenticate(req(`Bearer ${t.access_token}`))).ok).toBe(false);
  });

  it("refuses malformed Authorization headers", async () => {
    const h = await setup();
    for (const hdr of ["Basic abc", "Bearer", "Bearer a b", "Bearer x,y"]) {
      expect((await rsFor(h).authenticate(req(hdr))).ok).toBe(false);
    }
  });
});

describe("introspection (RFC 7662)", () => {
  it("answers active for live tokens and inactive after revoke; needs a known caller", async () => {
    const secret = "i".repeat(40);
    const h = await setup({ introspection: { clients: [{ clientId: "rs-1", secret }] } });
    const t = await h.tokens();
    const ask = (token: string, auth = `Basic ${btoa(`rs-1:${secret}`)}`) =>
      h.call("/oauth/introspect", h.form({ token }, { authorization: auth }));
    expect((await (await ask(t.access_token)).json()) as Record<string, unknown>).toMatchObject({
      active: true,
      sub: "user-1",
      aud: RESOURCE,
    });
    expect((await (await ask(t.refresh_token)).json()) as Record<string, unknown>).toMatchObject({
      active: true,
      token_type: "refresh_token",
    });
    expect((await ask(t.access_token, `Basic ${btoa("rs-1:wrong")}`)).status).toBe(401);
    await h.auth.grants.revoke(h.decode(t.access_token).claims.gid as string);
    expect(await (await ask(t.access_token)).json()).toEqual({ active: false });
    expect(await (await ask("garbage")).json()).toEqual({ active: false });
  });
});
