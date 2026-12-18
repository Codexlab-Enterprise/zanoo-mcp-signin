# @zanoo/mcp-signin-postgres

Postgres store for [`@zanoo/mcp-signin`](../mcp-signin). It works with anything that has `query(text, params) => Promise<{ rows }>`: `pg` (a Pool or a Client) or PGlite.

```sh
npm install @zanoo/mcp-signin @zanoo/mcp-signin-postgres pg
```

```ts
import pg from "pg";
import { cleanup, migrate, postgresStore } from "@zanoo/mcp-signin-postgres";

const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const query = (text: string, params?: unknown[]) => pool.query(text, params);

await migrate(query); // creates tables and indexes; safe to repeat
const store = postgresStore({ query }); // or { query, schema: "auth" }

setInterval(() => cleanup(query, Date.now()), 3_600_000); // deletes rows nobody can use
```

## Tables

All tables are named `mcp_signin_*`:

- `clients`
- `interactions`
- `codes`
- `grants`
- `refresh_tokens`
- `cimd_cache`
- `rate_limits`

Times are `bigint` milliseconds. Lists and claims are `jsonb`. With `schema`, the tables go in that schema, and `migrate` creates it if it's missing.

## What is atomic, and how

Every step where exactly one caller may win is a single statement:

- **using a code:** `UPDATE … WHERE used_at IS NULL RETURNING`
- **marking a refresh token used:** `UPDATE … WHERE used_at IS NULL AND revoked_at IS NULL RETURNING`
- **taking an interaction:** `DELETE … RETURNING`
- **one active grant per user, app and resource:** `INSERT … ON CONFLICT` on the partial unique index `(subject, client_id, resource) WHERE revoked_at IS NULL`
- **rate limits:** `INSERT … ON CONFLICT DO UPDATE SET count = count + 1`

The store passes the conformance suite from `@zanoo/mcp-signin-testkit`. Set `MCP_SIGNIN_TEST_PG_URL` to run it against a real Postgres (use a throwaway database: the tests create and drop rows); otherwise it runs on PGlite.

Licence: MIT (see the repository root).
