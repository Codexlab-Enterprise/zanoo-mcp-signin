# @zanoo/mcp-signin-mongodb

MongoDB store for [`@zanoo/mcp-signin`](../mcp-signin). Works with the official `mongodb` driver 6 or 7.

```sh
npm install @zanoo/mcp-signin @zanoo/mcp-signin-mongodb mongodb
```

```ts
import { MongoClient } from "mongodb";
import { createAuthServer } from "@zanoo/mcp-signin";
import { mongoStore } from "@zanoo/mcp-signin-mongodb";

const client = await new MongoClient(process.env.MONGODB_URL!).connect();
const store = mongoStore({ db: client.db("app") });
await store.ensureIndexes(); // once at start-up; safe to repeat

const auth = await createAuthServer({ /* … */ store });
```

## Collections and indexes

Collections are named `mcp_signin_<name>` (change the prefix with `collectionPrefix`).

`ensureIndexes()` creates:

- a **partial unique index** on `(subject, clientId, resource)` for active grants, so two parallel approvals can't make two active grants
- **TTL indexes** on a `deleteAt` field, so MongoDB removes:
  - interactions when they expire
  - codes an hour after they expire
  - refresh tokens a day after they expire
  - cached client documents when their stale period ends
  - rate-limit windows when the window ends

## What is atomic, and how

Every step where exactly one caller may win is a single conditional write on one document:

- **taking an interaction:** `findOneAndDelete`
- **using a code:** `findOneAndUpdate` where `usedAt` doesn't exist yet
- **marking a refresh token used:** `updateOne` where `usedAt` and `revokedAt` don't exist yet
- **rate limits:** `$inc` with upsert

The store passes the conformance suite from `@zanoo/mcp-signin-testkit`, including 50 parallel callers per race. Set `MCP_SIGNIN_TEST_MONGO_URL` to run it against a real server (use a throwaway database); otherwise it runs on mongodb-memory-server.

Client metadata documents are stored as JSON strings, because client-supplied key names could clash with MongoDB's special field names.

Licence: MIT (see the repository root).
