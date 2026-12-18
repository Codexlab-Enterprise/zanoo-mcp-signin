# Stores

A store keeps clients, sign-ins in progress, codes, grants, refresh tokens, the client-document cache and rate-limit counters.

| Store    | Package                      | Use for                                                                 |
| -------- | ---------------------------- | ----------------------------------------------------------------------- |
| Memory   | built in (`memoryStore()`)   | tests, local development, one process that can lose sign-ins on restart |
| MongoDB  | `@zanoo/mcp-signin-mongodb`  | production                                                              |
| Redis    | `@zanoo/mcp-signin-redis`    | production, or only the short-lived parts                               |
| Postgres | `@zanoo/mcp-signin-postgres` | production (`pg` Pool or PGlite)                                        |

To mix stores, for example Mongo for grants and refresh tokens and Redis for the rest:

```ts
import { composeStore } from "@zanoo/mcp-signin";
const store = composeStore(mongo, {
  interactions: redis.interactions,
  codes: redis.codes,
  cimdCache: redis.cimdCache,
  rateLimit: redis.rateLimit,
});
```

## Writing your own store

Implement the `Store` interface, then run the conformance suite:

```ts
import { describe, it, expect } from "vitest";
import { runStoreConformance } from "@zanoo/mcp-signin-testkit";
runStoreConformance("my store", () => myStore(), { describe, it, expect });
```

The suite's most important checks are the **atomic** ones: 50 callers race to use one code, one refresh token or one sign-in, and exactly one may win. A store that fails them lets a stolen code be used twice.
