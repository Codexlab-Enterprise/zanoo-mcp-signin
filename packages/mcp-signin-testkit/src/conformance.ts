/**
 * Store conformance suite. Any Store passed to createAuthServer must pass it.
 *
 * ```ts
 * import { describe, it, expect } from "vitest"
 * import { runStoreConformance } from "@zanoo/mcp-signin-testkit"
 * runStoreConformance("my store", () => myStore(), { describe, it, expect })
 * ```
 * The most important checks are the "atomic" ones: 50 parallel callers race
 * and exactly one may win. A store that fails them lets a stolen code or
 * refresh token be used twice.
 */

import type { ClientRecord, CodeRecord, InteractionRecord, RefreshRecord, Store } from "@zanoo/mcp-signin";

interface TestApi {
  describe: (name: string, fn: () => void) => void;
  it: (name: string, fn: () => Promise<void> | void, timeout?: number) => void;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  expect: (v: unknown) => any;
}

const rnd = () => Math.random().toString(36).slice(2, 12);
const PARALLEL = 50;

export function runStoreConformance(name: string, makeStore: () => Store | Promise<Store>, t: TestApi): void {
  const { describe, it, expect } = t;
  const now = Date.now();

  const code = (o: Partial<CodeRecord> = {}): CodeRecord => ({
    hash: `code-${rnd()}`,
    clientId: "c1",
    redirectUri: "https://app.example/cb",
    codeChallenge: "x".repeat(43),
    resource: "https://mcp.example/mcp",
    scopes: ["read"],
    subject: "u1",
    claims: { a: 1 },
    grantId: `g-${rnd()}`,
    familyId: `f-${rnd()}`,
    createdAt: now,
    expiresAt: now + 60_000,
    ...o,
  });
  const refresh = (o: Partial<RefreshRecord> = {}): RefreshRecord => ({
    hash: `rt-${rnd()}`,
    familyId: `f-${rnd()}`,
    grantId: `g-${rnd()}`,
    clientId: "c1",
    subject: "u1",
    resource: "https://mcp.example/mcp",
    scopes: ["read", "write"],
    claims: { owner: "o1" },
    createdAt: now,
    expiresAt: now + 86_400_000,
    familyExpiresAt: now + 7 * 86_400_000,
    ...o,
  });
  const interaction = (o: Partial<InteractionRecord> = {}): InteractionRecord => ({
    idHash: `ix-${rnd()}`,
    clientId: "c1",
    redirectUri: "https://app.example/cb",
    codeChallenge: "y".repeat(43),
    resource: "https://mcp.example/mcp",
    scopes: ["read"],
    state: "s",
    createdAt: now,
    expiresAt: now + 300_000,
    ...o,
  });

  describe(`${name}: store conformance`, () => {
    describe("clients", () => {
      it("puts, gets, touches and deletes", async () => {
        const s = await makeStore();
        const c: ClientRecord = {
          clientId: `dcr_${rnd()}`,
          kind: "dcr",
          name: "A",
          redirectUris: ["https://a/cb"],
          tokenEndpointAuthMethod: "none",
          createdAt: now,
        };
        await s.clients.put(c);
        expect(await s.clients.get(c.clientId)).toMatchObject({ clientId: c.clientId, name: "A", redirectUris: ["https://a/cb"] });
        await s.clients.touch(c.clientId, now + 5);
        expect((await s.clients.get(c.clientId))?.lastUsedAt).toBe(now + 5);
        await s.clients.delete(c.clientId);
        expect(await s.clients.get(c.clientId)).toBeNull();
      });
      it("deleteUnusedDcr removes only old DCR clients", async () => {
        const s = await makeStore();
        const old: ClientRecord = {
          clientId: `dcr_${rnd()}`,
          kind: "dcr",
          redirectUris: ["https://a/cb"],
          tokenEndpointAuthMethod: "none",
          createdAt: now - 100_000,
        };
        const used: ClientRecord = { ...old, clientId: `dcr_${rnd()}`, lastUsedAt: now };
        const stat: ClientRecord = { ...old, clientId: `st_${rnd()}`, kind: "static" };
        for (const c of [old, used, stat]) await s.clients.put(c);
        expect(await s.clients.deleteUnusedDcr(now - 50_000)).toBeGreaterThanOrEqual(1);
        expect(await s.clients.get(old.clientId)).toBeNull();
        expect(await s.clients.get(used.clientId)).not.toBeNull();
        expect(await s.clients.get(stat.clientId)).not.toBeNull();
      });
    });

    describe("interactions", () => {
      it("get returns live records only; take works once", async () => {
        const s = await makeStore();
        const r = interaction();
        await s.interactions.put(r);
        expect(await s.interactions.get(r.idHash, now)).toMatchObject({ clientId: "c1", scopes: ["read"], state: "s" });
        expect(await s.interactions.get(r.idHash, r.expiresAt + 1)).toBeNull();
        expect(await s.interactions.take(r.idHash, now)).toMatchObject({ idHash: r.idHash });
        expect(await s.interactions.take(r.idHash, now)).toBeNull();
        expect(await s.interactions.get(r.idHash, now)).toBeNull();
      });
      it("take refuses expired records", async () => {
        const s = await makeStore();
        const r = interaction({ expiresAt: now + 10 });
        await s.interactions.put(r);
        expect(await s.interactions.take(r.idHash, now + 11)).toBeNull();
      });
      it(`take is atomic: ${PARALLEL} parallel callers, one winner`, async () => {
        const s = await makeStore();
        const r = interaction();
        await s.interactions.put(r);
        const results = await Promise.all(Array.from({ length: PARALLEL }, () => s.interactions.take(r.idHash, now)));
        expect(results.filter(Boolean).length).toBe(1);
      });
    });

    describe("codes", () => {
      it("consume: ok, then used, missing for unknown", async () => {
        const s = await makeStore();
        const c = code();
        await s.codes.put(c);
        const a = await s.codes.consume(c.hash, now + 1);
        expect(a.status).toBe("ok");
        expect(a.status === "ok" && a.record).toMatchObject({ subject: "u1", claims: { a: 1 }, familyId: c.familyId });
        const b = await s.codes.consume(c.hash, now + 2);
        expect(b.status).toBe("used");
        expect(b.status === "used" && b.record.familyId).toBe(c.familyId);
        expect((await s.codes.consume(`nope-${rnd()}`, now)).status).toBe("missing");
      });
      it(`consume is atomic: ${PARALLEL} parallel callers, one "ok"`, async () => {
        const s = await makeStore();
        const c = code();
        await s.codes.put(c);
        const results = await Promise.all(Array.from({ length: PARALLEL }, (_, i) => s.codes.consume(c.hash, now + i)));
        expect(results.filter((r) => r.status === "ok").length).toBe(1);
        expect(results.filter((r) => r.status === "used").length).toBe(PARALLEL - 1);
      });
    });

    describe("grants", () => {
      it("upsertActive creates once and then updates the same grant", async () => {
        const s = await makeStore();
        const subject = `u-${rnd()}`;
        const base = { subject, clientId: "c1", clientName: "App", resource: "https://mcp.example/mcp", claims: { o: 1 } };
        const a = await s.grants.upsertActive({ ...base, newId: `g-${rnd()}`, scopes: ["read"], now });
        const b = await s.grants.upsertActive({ ...base, newId: `g-${rnd()}`, scopes: ["read", "write"], claims: { o: 2 }, now: now + 1 });
        expect(b.id).toBe(a.id);
        expect(b.scopes).toEqual(["read", "write"]);
        expect(b.claims).toEqual({ o: 2 });
        expect(b.updatedAt).toBe(now + 1);
        expect(await s.grants.listBySubject(subject)).toHaveLength(1);
      });
      it("revoke ends a grant; a later approval makes a new one; list shows active only, newest first", async () => {
        const s = await makeStore();
        const subject = `u-${rnd()}`;
        const base = { subject, clientId: "c1", resource: "https://mcp.example/mcp", scopes: ["read"], claims: {} };
        const a = await s.grants.upsertActive({ ...base, newId: `g-${rnd()}`, now });
        expect(await s.grants.revoke(a.id, now + 1)).toBe(true);
        expect(await s.grants.revoke(a.id, now + 2)).toBe(false);
        expect((await s.grants.get(a.id))?.revokedAt).toBe(now + 1);
        const b = await s.grants.upsertActive({ ...base, newId: `g-${rnd()}`, now: now + 3 });
        expect(b.id).not.toBe(a.id);
        const c = await s.grants.upsertActive({ ...base, clientId: "c2", newId: `g-${rnd()}`, now: now + 4 });
        const list = await s.grants.listBySubject(subject);
        expect(list.map((g) => g.id)).toEqual([c.id, b.id]);
        await s.grants.touch(b.id, now + 9);
        expect((await s.grants.get(b.id))?.lastUsedAt).toBe(now + 9);
        expect(await s.grants.revoke(`missing-${rnd()}`, now)).toBe(false);
      });
    });

    describe("refresh tokens", () => {
      it("markUsed wins once and stores the successor", async () => {
        const s = await makeStore();
        const r = refresh();
        await s.refreshTokens.put(r);
        expect(await s.refreshTokens.get(r.hash)).toMatchObject({
          familyId: r.familyId,
          scopes: ["read", "write"],
          claims: { owner: "o1" },
        });
        expect(await s.refreshTokens.markUsed(r.hash, { usedAt: now + 1, successorHash: "n1", successorEnc: "e1" })).toBe(true);
        expect(await s.refreshTokens.markUsed(r.hash, { usedAt: now + 2, successorHash: "n2", successorEnc: "e2" })).toBe(false);
        expect(await s.refreshTokens.get(r.hash)).toMatchObject({ usedAt: now + 1, successorHash: "n1", successorEnc: "e1" });
      });
      it(`markUsed is atomic: ${PARALLEL} parallel callers, one winner, consistent successor`, async () => {
        const s = await makeStore();
        const r = refresh();
        await s.refreshTokens.put(r);
        const wins = await Promise.all(
          Array.from({ length: PARALLEL }, (_, i) =>
            s.refreshTokens.markUsed(r.hash, { usedAt: now + i, successorHash: `n${i}`, successorEnc: `e${i}` }),
          ),
        );
        expect(wins.filter(Boolean).length).toBe(1);
        const i = wins.indexOf(true);
        expect(await s.refreshTokens.get(r.hash)).toMatchObject({ usedAt: now + i, successorHash: `n${i}`, successorEnc: `e${i}` });
      });
      it("revoked tokens cannot be marked used", async () => {
        const s = await makeStore();
        const r = refresh();
        await s.refreshTokens.put(r);
        await s.refreshTokens.revokeFamily(r.familyId, now + 1);
        expect(await s.refreshTokens.markUsed(r.hash, { usedAt: now + 2, successorHash: "n", successorEnc: "e" })).toBe(false);
        expect((await s.refreshTokens.get(r.hash))?.revokedAt).toBe(now + 1);
      });
      it("revokeFamily and revokeByGrant touch only their own tokens", async () => {
        const s = await makeStore();
        const fam = `f-${rnd()}`;
        const grant = `g-${rnd()}`;
        const a = refresh({ familyId: fam });
        const b = refresh({ familyId: fam });
        const other = refresh();
        const byGrant = refresh({ grantId: grant });
        for (const r of [a, b, other, byGrant]) await s.refreshTokens.put(r);
        await s.refreshTokens.revokeFamily(fam, now + 1);
        expect((await s.refreshTokens.get(a.hash))?.revokedAt).toBe(now + 1);
        expect((await s.refreshTokens.get(b.hash))?.revokedAt).toBe(now + 1);
        expect((await s.refreshTokens.get(other.hash))?.revokedAt).toBeUndefined();
        await s.refreshTokens.revokeByGrant(grant, now + 2);
        expect((await s.refreshTokens.get(byGrant.hash))?.revokedAt).toBe(now + 2);
        expect((await s.refreshTokens.get(other.hash))?.revokedAt).toBeUndefined();
        expect(await s.refreshTokens.get(`missing-${rnd()}`)).toBeNull();
      });
    });

    describe("records are copies", () => {
      it("changing a returned record does not change the store", async () => {
        const s = await makeStore();
        const r = refresh();
        await s.refreshTokens.put(r);
        const got = (await s.refreshTokens.get(r.hash))!;
        got.scopes.push("admin");
        got.revokedAt = 1;
        expect(await s.refreshTokens.get(r.hash)).toMatchObject({ scopes: ["read", "write"] });
        expect((await s.refreshTokens.get(r.hash))?.revokedAt).toBeUndefined();
      });
    });

    describe("CIMD cache", () => {
      it("stores and returns documents", async () => {
        const s = await makeStore();
        const id = `https://client.example/${rnd()}.json`;
        expect(await s.cimdCache.get(id)).toBeNull();
        const entry = {
          document: { client_id: id, redirect_uris: ["https://x/cb"] },
          fetchedAt: now,
          freshUntil: now + 1,
          staleUntil: now + 2,
        };
        await s.cimdCache.put(id, entry);
        expect(await s.cimdCache.get(id)).toEqual(entry);
      });
    });

    describe("rate limits", () => {
      it("allows `limit` hits per window, then refuses with retryAfter", async () => {
        const s = await makeStore();
        const key = `k-${rnd()}`;
        // Start at a window boundary so stores that count in fixed slots behave the same.
        const t0 = Math.floor(now / 60_000) * 60_000;
        for (let i = 0; i < 3; i++) expect((await s.rateLimit.hit(key, 60_000, 3, t0)).allowed).toBe(true);
        const r = await s.rateLimit.hit(key, 60_000, 3, t0 + 1000);
        expect(r.allowed).toBe(false);
        expect(r.retryAfterMs).toBeGreaterThan(0);
        expect(r.retryAfterMs).toBeLessThanOrEqual(60_000);
        expect((await s.rateLimit.hit(key, 60_000, 3, t0 + 61_000)).allowed).toBe(true);
      });
      it("counts parallel hits exactly", async () => {
        const s = await makeStore();
        const key = `k-${rnd()}`;
        const t0 = Math.floor(now / 60_000) * 60_000;
        const res = await Promise.all(Array.from({ length: 20 }, () => s.rateLimit.hit(key, 60_000, 5, t0)));
        expect(res.filter((r) => r.allowed).length).toBe(5);
      });
    });
  });
}
