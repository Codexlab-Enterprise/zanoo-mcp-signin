import { describe, expect, it } from "vitest";
import { ISSUER, RESOURCE, setup } from "./harness.js";

const err = async (res: Response) => ((await res.json()) as { error: string }).error;

describe("code exchange", () => {
  it("returns tokens with the right claims, never cached [T-TOK-1]", async () => {
    const h = await setup();
    const s = await h.signIn({}, { claims: { ownerId: "o-9" } });
    const res = await h.exchange(s);
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(res.headers.get("access-control-allow-origin")).toBe("*");
    const body = (await res.json()) as Record<string, unknown>;
    expect(body).toMatchObject({ token_type: "Bearer", expires_in: 3600, scope: "read write" });
    const { header, claims } = h.decode(body.access_token as string);
    expect(header).toMatchObject({ alg: "ES256", typ: "at+jwt" });
    expect(header.kid).toBeTruthy();
    expect(claims).toMatchObject({
      iss: ISSUER,
      sub: "user-1",
      aud: RESOURCE,
      client_id: "local-app",
      scope: "read write",
      ownerId: "o-9",
    });
    expect(claims.gid).toMatch(/^g_/);
    expect(claims.jti).toBeTruthy();
    expect(claims.exp! - claims.iat!).toBe(3600);
    expect(body.refresh_token).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });

  it("only accepts form bodies [T-TOK-2]", async () => {
    const h = await setup();
    const s = await h.signIn();
    const res = await h.call("/oauth/token", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ grant_type: "authorization_code", code: s.code }),
    });
    expect(res.status).toBe(400);
    expect(await err(res)).toBe("invalid_request");
  });

  it("refuses a wrong PKCE verifier [T-TOK-3]", async () => {
    const h = await setup();
    const s = await h.signIn();
    const res = await h.exchange({ ...s, verifier: "x".repeat(43) });
    expect(await err(res)).toBe("invalid_grant");
    expect(h.events.some((e) => e.type === "token.rejected" && e.reason === "pkce_failed")).toBe(true);
  });

  it("refuses a missing or malformed verifier", async () => {
    const h = await setup();
    const s = await h.signIn();
    expect(
      await err(
        await h.call(
          "/oauth/token",
          h.form({ grant_type: "authorization_code", code: s.code, redirect_uri: s.redirectUri, client_id: "local-app" }),
        ),
      ),
    ).toBe("invalid_request");
    expect(await err(await h.exchange({ ...s, verifier: "short" }))).toBe("invalid_request");
  });

  it("a code works once; reuse cancels the tokens it produced [T-TOK-4]", async () => {
    const h = await setup();
    const s = await h.signIn();
    const first = (await (await h.exchange(s)).json()) as { refresh_token: string };
    const again = await h.exchange(s);
    expect(await err(again)).toBe("invalid_grant");
    expect(h.events.some((e) => e.type === "code.reuse_detected")).toBe(true);
    expect(await err(await h.refresh(first.refresh_token))).toBe("invalid_grant");
  });

  it("codes expire after 60 seconds [T-TOK-5]", async () => {
    const h = await setup();
    const s = await h.signIn();
    h.tick(60_001);
    expect(await err(await h.exchange(s))).toBe("invalid_grant");
  });

  it("a code is bound to its client, redirect URI and resource [T-TOK-6]", async () => {
    const h = await setup();
    const s1 = await h.signIn();
    expect(
      await err(
        await h.exchange({ ...s1, clientId: "server-app" }, {}, { authorization: `Basic ${btoa(`server-app:${"s".repeat(40)}`)}` }),
      ),
    ).toBe("invalid_grant");
    const s2 = await h.signIn();
    expect(await err(await h.exchange({ ...s2, redirectUri: "http://127.0.0.1:9999/callback" }))).toBe("invalid_grant");
    const s3 = await h.signIn();
    expect(await err(await h.exchange(s3, { resource: "https://other.example.com/mcp" }))).toBe("invalid_target");
    const s4 = await h.signIn();
    expect((await h.exchange(s4, { resource: RESOURCE })).status).toBe(200);
  });

  it("unknown code and unknown grant type", async () => {
    const h = await setup();
    const s = await h.signIn();
    expect(await err(await h.exchange({ ...s, code: "x".repeat(43) }))).toBe("invalid_grant");
    expect(await err(await h.call("/oauth/token", h.form({ grant_type: "password", client_id: "local-app" })))).toBe(
      "unsupported_grant_type",
    );
  });

  it("a revoked grant can't finish its code exchange", async () => {
    const h = await setup();
    const s = await h.signIn();
    const [g] = await h.auth.grants.list("user-1");
    await h.auth.grants.revoke(g!.id);
    expect(await err(await h.exchange(s))).toBe("invalid_grant");
  });
});

describe("refresh", () => {
  it("rotates every time [T-REF-1]", async () => {
    const h = await setup();
    const t = await h.tokens();
    const r1 = await h.refresh(t.refresh_token);
    expect(r1.status).toBe(200);
    const b1 = (await r1.json()) as { refresh_token: string; access_token: string };
    expect(b1.refresh_token).not.toBe(t.refresh_token);
    const r2 = await h.refresh(b1.refresh_token);
    expect(r2.status).toBe(200);
  });

  it("a lost answer can be retried inside the window and gets the same tokens [T-REF-2]", async () => {
    const h = await setup();
    const t = await h.tokens();
    const b1 = (await (await h.refresh(t.refresh_token)).json()) as { refresh_token: string };
    h.tick(5_000);
    const retry = await h.refresh(t.refresh_token);
    expect(retry.status).toBe(200);
    const b2 = (await retry.json()) as { refresh_token: string };
    expect(b2.refresh_token).toBe(b1.refresh_token);
    expect(h.events.some((e) => e.type === "refresh.retried")).toBe(true);
    expect((await h.refresh(b1.refresh_token)).status).toBe(200);
  });

  it("reuse after the window revokes the whole family [T-REF-3]", async () => {
    const h = await setup();
    const t = await h.tokens();
    const b1 = (await (await h.refresh(t.refresh_token)).json()) as { refresh_token: string };
    h.tick(11_000);
    expect(await err(await h.refresh(t.refresh_token))).toBe("invalid_grant");
    expect(h.events.some((e) => e.type === "refresh.reuse_detected")).toBe(true);
    expect(await err(await h.refresh(b1.refresh_token))).toBe("invalid_grant");
  });

  it("reuse after the successor was used revokes the family, even inside the window [T-REF-4]", async () => {
    const h = await setup();
    const t = await h.tokens();
    const b1 = (await (await h.refresh(t.refresh_token)).json()) as { refresh_token: string };
    const b2 = (await (await h.refresh(b1.refresh_token)).json()) as { refresh_token: string };
    expect(await err(await h.refresh(t.refresh_token))).toBe("invalid_grant");
    expect(await err(await h.refresh(b2.refresh_token))).toBe("invalid_grant");
  });

  it("parallel refreshes with one token all get the same new token [T-REF-5]", async () => {
    const h = await setup();
    const t = await h.tokens();
    const all = await Promise.all(Array.from({ length: 10 }, () => h.refresh(t.refresh_token)));
    const bodies = (await Promise.all(all.map((r) => r.json()))) as Array<{ refresh_token?: string; error?: string }>;
    expect(bodies.every((b) => b.refresh_token)).toBe(true);
    expect(new Set(bodies.map((b) => b.refresh_token)).size).toBe(1);
  });

  it("with the retry window off, any reuse revokes the family", async () => {
    const h = await setup({ tokens: { refreshRetryWindow: 0 } });
    const t = await h.tokens();
    const b1 = (await (await h.refresh(t.refresh_token)).json()) as { refresh_token: string };
    expect(await err(await h.refresh(t.refresh_token))).toBe("invalid_grant");
    expect(await err(await h.refresh(b1.refresh_token))).toBe("invalid_grant");
  });

  it("is bound to its client [T-REF-6]", async () => {
    const h = await setup();
    const t = await h.tokens();
    const res = await h.call(
      "/oauth/token",
      h.form(
        { grant_type: "refresh_token", refresh_token: t.refresh_token },
        { authorization: `Basic ${btoa(`server-app:${"s".repeat(40)}`)}` },
      ),
    );
    expect(await err(res)).toBe("invalid_grant");
    expect((await h.refresh(t.refresh_token)).status).toBe(200); // not burnt by the wrong client
  });

  it("can narrow scopes, never widen", async () => {
    const h = await setup();
    const t = await h.tokens({ scope: "read" });
    expect(await err(await h.refresh(t.refresh_token, "local-app", { scope: "read write" }))).toBe("invalid_scope");
    const t2 = await h.tokens({ scope: "read write" });
    const narrowed = (await (await h.refresh(t2.refresh_token, "local-app", { scope: "read" })).json()) as {
      access_token: string;
      scope: string;
    };
    expect(narrowed.scope).toBe("read");
    expect(h.decode(narrowed.access_token).claims.scope).toBe("read");
  });

  it("stops when the grant is revoked", async () => {
    const h = await setup();
    const t = await h.tokens();
    await h.auth.grants.revoke(h.decode(t.access_token).claims.gid as string);
    expect(await err(await h.refresh(t.refresh_token))).toBe("invalid_grant");
  });

  it("expires after refreshTtl, and the family ends at refreshMaxLifetime [T-REF-7]", async () => {
    const h = await setup({ tokens: { refreshTtl: "2h", refreshMaxLifetime: "3h" } });
    const t = await h.tokens();
    h.tick(2 * 3_600_000 + 1);
    expect(await err(await h.refresh(t.refresh_token))).toBe("invalid_grant");

    const h2 = await setup({ tokens: { refreshTtl: "2h", refreshMaxLifetime: "3h" } });
    let rt = (await h2.tokens()).refresh_token;
    for (let i = 0; i < 3; i++) {
      h2.tick(55 * 60_000);
      const b = (await (await h2.refresh(rt)).json()) as { refresh_token: string };
      rt = b.refresh_token;
    }
    h2.tick(20 * 60_000); // 3h05m after sign-in
    expect(await err(await h2.refresh(rt))).toBe("invalid_grant");
  });

  it("checks resource on refresh", async () => {
    const h = await setup();
    const t = await h.tokens();
    expect(await err(await h.refresh(t.refresh_token, "local-app", { resource: "https://x.example.com/mcp" }))).toBe("invalid_target");
  });
});

describe("client authentication", () => {
  const basic = (id: string, secret: string) => ({ authorization: `Basic ${btoa(`${id}:${secret}`)}` });

  it("confidential clients: Basic works, a wrong secret gets 401 with a challenge [T-CLI-1]", async () => {
    const h = await setup();
    const s = await h.signIn({ client_id: "server-app", redirect_uri: "https://server.example.com/cb" });
    const bad = await h.exchange(s, {}, basic("server-app", "wrong"));
    expect(bad.status).toBe(401);
    expect(bad.headers.get("www-authenticate")).toContain("Basic");
    const ok = await h.exchange(s, {}, basic("server-app", "s".repeat(40)));
    expect(ok.status).toBe(200);
  });

  it("client_secret_post clients", async () => {
    const h = await setup();
    const s = await h.signIn({ client_id: "post-app", redirect_uri: "https://post.example.com/cb" });
    expect((await h.exchange(s, { client_secret: "p".repeat(40) })).status).toBe(200);
  });

  it("a confidential client must authenticate; a public one must not send a secret; methods must match", async () => {
    const h = await setup();
    const s = await h.signIn({ client_id: "server-app", redirect_uri: "https://server.example.com/cb" });
    expect((await h.exchange(s)).status).toBe(401);
    expect((await h.exchange(s, { client_secret: "s".repeat(40) })).status).toBe(401); // registered for Basic
    const s2 = await h.signIn();
    expect((await h.exchange(s2, { client_secret: "anything" })).status).toBe(401);
  });

  it("refuses two authentication methods at once, and a mismatching client_id", async () => {
    const h = await setup();
    const s = await h.signIn({ client_id: "server-app", redirect_uri: "https://server.example.com/cb" });
    expect((await h.exchange(s, { client_secret: "x" }, basic("server-app", "s".repeat(40)))).status).toBe(400);
    expect((await h.exchange({ ...s, clientId: "post-app" }, {}, basic("server-app", "s".repeat(40)))).status).toBe(400);
  });

  it("unknown clients get invalid_client", async () => {
    const h = await setup();
    const res = await h.call("/oauth/token", h.form({ grant_type: "refresh_token", refresh_token: "x", client_id: "ghost" }));
    expect(res.status).toBe(401);
    expect(await err(res)).toBe("invalid_client");
  });
});

describe("revocation (RFC 7009)", () => {
  it("revoking a refresh token ends its family [T-REV-1]", async () => {
    const h = await setup();
    const t = await h.tokens();
    const res = await h.call("/oauth/revoke", h.form({ token: t.refresh_token, client_id: "local-app" }));
    expect(res.status).toBe(200);
    expect(await err(await h.refresh(t.refresh_token))).toBe("invalid_grant");
  });

  it("revoking an access token disconnects the grant", async () => {
    const h = await setup();
    const t = await h.tokens();
    await h.call("/oauth/revoke", h.form({ token: t.access_token, client_id: "local-app", token_type_hint: "access_token" }));
    expect(await h.auth.grants.isActive(h.decode(t.access_token).claims.gid as string)).toBe(false);
    expect(await err(await h.refresh(t.refresh_token))).toBe("invalid_grant");
  });

  it("another client cannot revoke your tokens; unknown tokens still answer 200", async () => {
    const h = await setup();
    const t = await h.tokens();
    const other = await h.call(
      "/oauth/revoke",
      h.form({ token: t.refresh_token }, { authorization: `Basic ${btoa(`server-app:${"s".repeat(40)}`)}` }),
    );
    expect(other.status).toBe(200);
    expect((await h.refresh(t.refresh_token)).status).toBe(200);
    expect((await h.call("/oauth/revoke", h.form({ token: "nonsense", client_id: "local-app" }))).status).toBe(200);
  });

  it("grants API: list, revoke, revoke all", async () => {
    const h = await setup();
    await h.tokens();
    await h.tokens({ client_id: "post-app", redirect_uri: "https://post.example.com/cb" }).catch(() => {}); // needs secret at exchange
    const list = await h.auth.grants.list("user-1");
    expect(list.length).toBeGreaterThanOrEqual(1);
    expect(await h.auth.grants.revokeAllForSubject("user-1")).toBe(list.length);
    expect(await h.auth.grants.list("user-1")).toHaveLength(0);
    expect(h.events.filter((e) => e.type === "grant.revoked")).toHaveLength(list.length);
  });
});

describe("limits and hygiene", () => {
  it("rate limits the token endpoint with Retry-After [T-RL-1]", async () => {
    const h = await setup({ rateLimits: { token: { limit: 1, window: "1m" } } });
    const s = await h.signIn();
    await h.exchange(s);
    const res = await h.exchange(s);
    expect(res.status).toBe(429);
    expect(Number(res.headers.get("retry-after"))).toBeGreaterThan(0);
  });

  it("answers CORS preflight and refuses GET", async () => {
    const h = await setup();
    const pre = await h.call("/oauth/token", { method: "OPTIONS" });
    expect(pre.status).toBe(204);
    expect(pre.headers.get("access-control-allow-headers")).toContain("authorization");
    expect((await h.call("/oauth/token")).status).toBe(405);
  });

  it("events never contain codes, tokens or secrets [T-EVT-1]", async () => {
    const h = await setup();
    const t = await h.tokens();
    const r = (await (await h.refresh(t.refresh_token)).json()) as { refresh_token: string; access_token: string };
    const dump = JSON.stringify(h.events);
    for (const secret of [t.code, t.refresh_token, t.access_token, r.refresh_token, r.access_token, t.verifier, "203.0.113.9"]) {
      expect(dump.includes(secret)).toBe(false);
    }
    expect(h.events.every((e) => !e.ipHash || e.ipHash.length === 22)).toBe(true);
  });

  it("refuses big bodies", async () => {
    const h = await setup();
    const res = await h.call("/oauth/token", h.form({ grant_type: "x", pad: "a".repeat(70_000) }));
    expect(res.status).toBe(413);
  });
});
