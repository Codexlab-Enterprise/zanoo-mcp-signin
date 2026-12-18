# @zanoo/mcp-signin-redis

Redis store for [`@zanoo/mcp-signin`](../mcp-signin), on `ioredis` 5 or 6. It implements the whole store, so Redis can be the only database for sign-in.

```sh
npm install @zanoo/mcp-signin @zanoo/mcp-signin-redis ioredis
```

```ts
import { Redis } from "ioredis";
import { redisStore } from "@zanoo/mcp-signin-redis";

const store = redisStore({ redis: new Redis(process.env.REDIS_URL!) }); // prefix defaults to "mcp-signin:"
```

**Mixing stores.** You can keep grants in another database and use Redis only for the short-lived parts:

```ts
import { composeStore } from "@zanoo/mcp-signin";

const store = composeStore(mongo, {
  interactions: redis.interactions,
  codes: redis.codes,
  cimdCache: redis.cimdCache,
  rateLimit: redis.rateLimit,
});
```

## Layout

- **Records:** each record is a Redis hash whose field values are JSON.
- **Indexes:** sets link a user to their grants, and a refresh-token family or grant to its tokens.
- **Expiry:** keys expire when the record can no longer be used. Codes last an extra hour; refresh tokens and cached client documents an extra day. Grants and clients don't expire.

## What is atomic, and how

Each step where exactly one caller may win is a single Lua script or `MULTI`, which Redis runs without interleaving:

- **using a code:** a script that checks and sets `usedAt`
- **marking a refresh token used:** a script that checks `usedAt` and `revokedAt`
- **creating or updating the one active grant per user, app and resource:** a script
- **taking an interaction:** `MULTI` with `HGETALL` and `DEL`
- **rate limits:** `INCR` on a key for each time window

**Persistence.** A Redis that loses data on restart (no AOF or RDB) also loses every sign-in. That is safe, but users have to connect again. Turn on AOF if you use Redis as the only store.

**Redis Cluster is not supported.** Scripts touch several keys that may sit in different slots. Use a single node, replicas, or Sentinel.

The store passes the conformance suite from `@zanoo/mcp-signin-testkit`. Set `MCP_SIGNIN_TEST_REDIS_URL` to run it against a real server (use a throwaway database); otherwise it runs on ioredis-mock.

Licence: MIT (see the repository root).
