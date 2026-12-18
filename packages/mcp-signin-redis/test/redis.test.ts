import { Redis } from "ioredis";
import RedisMock from "ioredis-mock";
import { afterAll, describe, expect, it } from "vitest";
import { runStoreConformance } from "@zanoo/mcp-signin-testkit";
import { redisStore, type RedisLike } from "../src/index.js";

// REDIS_URL runs the suite against a real server (CI); otherwise ioredis-mock.
const url = process.env.MCP_SIGNIN_TEST_REDIS_URL;
const conn = (url ? new Redis(url) : new RedisMock()) as unknown as RedisLike & { quit(): Promise<unknown> };
const prefix = `mcp-signin-test:${Date.now()}:`;
const store = redisStore({ redis: conn, prefix });

afterAll(async () => {
  await conn.quit();
});

runStoreConformance(url ? "redisStore (real Redis)" : "redisStore (ioredis-mock)", () => store, { describe, it, expect });

describe("redisStore extras", () => {
  it("parallel approvals for one user and app end in one active grant", async () => {
    const base = {
      subject: `race-${Date.now()}`,
      clientId: "c1",
      resource: "https://mcp.example/mcp",
      scopes: ["read"],
      claims: {},
      now: 1,
    };
    const results = await Promise.all(Array.from({ length: 20 }, (_, i) => store.grants.upsertActive({ ...base, newId: `g-race-${i}` })));
    expect(new Set(results.map((g) => g.id)).size).toBe(1);
    expect(await store.grants.listBySubject(base.subject)).toHaveLength(1);
  });

  it("touching a missing client does not create it", async () => {
    await store.clients.touch("ghost-client", 5);
    expect(await store.clients.get("ghost-client")).toBeNull();
  });

  it("keeps a missing clientName missing after an update", async () => {
    const base = { subject: `n-${Date.now()}`, clientId: "c1", resource: "https://mcp.example/mcp", scopes: ["read"], claims: {}, now: 1 };
    await store.grants.upsertActive({ ...base, newId: "g-n1", clientName: "Named" });
    const g = await store.grants.upsertActive({ ...base, newId: "g-n2", now: 2 });
    expect(g.clientName).toBeUndefined();
  });
});
