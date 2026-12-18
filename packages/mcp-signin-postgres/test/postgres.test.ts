import { PGlite } from "@electric-sql/pglite";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { runStoreConformance } from "@zanoo/mcp-signin-testkit";
import { cleanup, migrate, postgresStore, type Query } from "../src/index.js";

// DATABASE_URL runs the suite against a real Postgres (CI); otherwise PGlite in-process.
const url = process.env.MCP_SIGNIN_TEST_PG_URL;
let close: () => Promise<void>;
let query: Query;
const schema = `mcp_signin_test_${Date.now()}`;

beforeAll(async () => {
  if (url) {
    const pool = new pg.Pool({ connectionString: url, max: 10 });
    query = (t, p) => pool.query(t, p as unknown[]);
    close = () => pool.end();
  } else {
    const db = new PGlite();
    query = (t, p) => db.query(t, p as unknown[]);
    close = () => db.close();
  }
  await migrate(query, { schema });
});

afterAll(async () => {
  if (url) await query(`DROP SCHEMA "${schema}" CASCADE`).catch(() => {});
  await close?.();
});

const lazy = () => postgresStore({ query, schema });
runStoreConformance(url ? "postgresStore (real Postgres)" : "postgresStore (PGlite)", lazy, { describe, it, expect });

describe("postgresStore extras", () => {
  it("migrate can run again", async () => {
    await migrate(query, { schema });
    await migrate(query, { schema });
  });

  it("refuses unsafe schema names", () => {
    expect(() => postgresStore({ query, schema: 'x"; DROP TABLE y; --' })).toThrow(/schema/);
  });

  it("parallel approvals for one user and app end in one active grant", async () => {
    const s = lazy();
    const base = {
      subject: `race-${Date.now()}`,
      clientId: "c1",
      resource: "https://mcp.example/mcp",
      scopes: ["read"],
      claims: {},
      now: 1,
    };
    const results = await Promise.all(
      Array.from({ length: 20 }, (_, i) => s.grants.upsertActive({ ...base, newId: `g-race-${i}-${Date.now()}` })),
    );
    expect(new Set(results.map((g) => g.id)).size).toBe(1);
    expect(await s.grants.listBySubject(base.subject)).toHaveLength(1);
  });

  it("cleanup deletes only what nobody can use", async () => {
    const s = lazy();
    const now = Date.now();
    await s.interactions.put({
      idHash: `old-${now}`,
      clientId: "c",
      redirectUri: "https://a/cb",
      codeChallenge: "x".repeat(43),
      resource: "r",
      scopes: ["a"],
      createdAt: 0,
      expiresAt: now - 1,
    });
    await s.interactions.put({
      idHash: `live-${now}`,
      clientId: "c",
      redirectUri: "https://a/cb",
      codeChallenge: "x".repeat(43),
      resource: "r",
      scopes: ["a"],
      createdAt: 0,
      expiresAt: now + 60_000,
    });
    expect(await cleanup(query, now, { schema })).toBeGreaterThanOrEqual(1);
    expect(await s.interactions.get(`live-${now}`, now)).not.toBeNull();
  });
});
