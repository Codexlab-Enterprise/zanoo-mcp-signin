import { MongoClient } from "mongodb";
import { MongoMemoryServer } from "mongodb-memory-server";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { runStoreConformance } from "@zanoo/mcp-signin-testkit";
import { mongoStore, type MongoStore } from "../src/index.js";

let server: MongoMemoryServer | undefined;
let client: MongoClient;
let store: MongoStore;
const external = process.env.MCP_SIGNIN_TEST_MONGO_URL;

beforeAll(async () => {
  let url = external;
  if (!url) {
    server = await MongoMemoryServer.create({ instance: { launchTimeout: 120_000 } });
    url = server.getUri();
  }
  client = new MongoClient(url);
  await client.connect();
  store = mongoStore({ db: client.db(`mcp_signin_test_${Date.now()}`) });
  await store.ensureIndexes();
});

afterAll(async () => {
  await client
    ?.db()
    .dropDatabase()
    .catch(() => {});
  await client?.close();
  await server?.stop();
});

runStoreConformance("mongoStore", () => store, { describe, it, expect });

describe("mongoStore indexes", () => {
  it("ensureIndexes can run again", async () => {
    await store.ensureIndexes();
    await store.ensureIndexes();
  });

  it(`parallel approvals for one user and app end in one active grant`, async () => {
    const base = {
      subject: `race-${Date.now()}`,
      clientId: "c1",
      resource: "https://mcp.example/mcp",
      scopes: ["read"],
      claims: {},
      now: 1,
    };
    const results = await Promise.all(
      Array.from({ length: 20 }, (_, i) => store.grants.upsertActive({ ...base, newId: `g-race-${i}-${Date.now()}` })),
    );
    expect(new Set(results.map((g) => g.id)).size).toBe(1);
    expect(await store.grants.listBySubject(base.subject)).toHaveLength(1);
  });

  it("returns records without MongoDB fields", async () => {
    const id = `dcr_${Date.now()}`;
    await store.clients.put({ clientId: id, kind: "dcr", redirectUris: ["https://a/cb"], tokenEndpointAuthMethod: "none", createdAt: 1 });
    const c = (await store.clients.get(id)) as unknown as Record<string, unknown>;
    expect(c._id).toBeUndefined();
    expect(Object.keys(c).sort()).toEqual(["clientId", "createdAt", "kind", "redirectUris", "tokenEndpointAuthMethod"]);
  });
});
