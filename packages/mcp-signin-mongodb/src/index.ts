/**
 * MongoDB store for @zanoo/mcp-signin.
 *
 * ```ts
 * const store = mongoStore({ db: client.db("app") })
 * await store.ensureIndexes() // once at start-up; safe to repeat
 * ```
 *
 * Atomicity: every "one caller wins" operation is a single conditional
 * findOneAndUpdate / findOneAndDelete / updateOne on one document, which
 * MongoDB applies atomically. Grants use a partial unique index on
 * (subject, clientId, resource) for active grants, so two parallel approvals
 * cannot create two active grants.
 */

import type { Collection, Db, Document } from "mongodb";
import type { CimdCacheEntry, ClientRecord, CodeRecord, GrantRecord, InteractionRecord, RefreshRecord, Store } from "@zanoo/mcp-signin";

export interface MongoStoreOptions {
  db: Db;
  /** Prefix for the collection names. Default "mcp_signin_". */
  collectionPrefix?: string;
}

export interface MongoStore extends Store {
  /** Creates the indexes (unique keys and TTL clean-up). Idempotent. */
  ensureIndexes(): Promise<void>;
}

const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const INTERNAL = ["_id", "deleteAt", "active"] as const;

/** Drops undefined values (the driver would store them as null). */
function clean<T extends object>(o: T): Document {
  const out: Document = {};
  for (const [k, v] of Object.entries(o)) if (v !== undefined) out[k] = v;
  return out;
}

/** Plain record without MongoDB's own fields. */
function plain<T>(doc: Document | null): T | null {
  if (!doc) return null;
  const out: Document = { ...doc };
  for (const k of INTERNAL) delete out[k];
  for (const [k, v] of Object.entries(out)) if (v === null) delete out[k];
  return out as T;
}

const isDuplicate = (e: unknown) => (e as { code?: number })?.code === 11000;

export function mongoStore(options: MongoStoreOptions): MongoStore {
  const p = options.collectionPrefix ?? "mcp_signin_";
  const col = (n: string): Collection<Document> => options.db.collection<Document>(`${p}${n}`);
  const clients = col("clients");
  const interactions = col("interactions");
  const codes = col("codes");
  const grants = col("grants");
  const refresh = col("refresh_tokens");
  const cimd = col("cimd_cache");
  const rate = col("rate_limits");

  return {
    async ensureIndexes() {
      await Promise.all([
        clients.createIndex({ kind: 1, lastUsedAt: 1, createdAt: 1 }, { name: "dcr_cleanup" }),
        interactions.createIndex({ deleteAt: 1 }, { name: "ttl", expireAfterSeconds: 0 }),
        codes.createIndex({ deleteAt: 1 }, { name: "ttl", expireAfterSeconds: 0 }),
        grants.createIndex(
          { subject: 1, clientId: 1, resource: 1 },
          { name: "one_active_grant", unique: true, partialFilterExpression: { active: true } },
        ),
        grants.createIndex({ subject: 1, active: 1, createdAt: -1 }, { name: "by_subject" }),
        refresh.createIndex({ familyId: 1 }, { name: "by_family" }),
        refresh.createIndex({ grantId: 1 }, { name: "by_grant" }),
        refresh.createIndex({ deleteAt: 1 }, { name: "ttl", expireAfterSeconds: 0 }),
        cimd.createIndex({ deleteAt: 1 }, { name: "ttl", expireAfterSeconds: 0 }),
        rate.createIndex({ deleteAt: 1 }, { name: "ttl", expireAfterSeconds: 0 }),
      ]);
    },

    clients: {
      async get(id) {
        return plain<ClientRecord>(await clients.findOne({ _id: id as never }));
      },
      async put(r) {
        await clients.replaceOne({ _id: r.clientId as never }, clean({ _id: r.clientId, ...r }), { upsert: true });
      },
      async delete(id) {
        await clients.deleteOne({ _id: id as never });
      },
      async touch(id, at) {
        await clients.updateOne({ _id: id as never }, { $set: { lastUsedAt: at } });
      },
      async deleteUnusedDcr(before) {
        const r = await clients.deleteMany({
          kind: "dcr",
          $or: [{ lastUsedAt: { $lt: before } }, { lastUsedAt: { $exists: false }, createdAt: { $lt: before } }],
        });
        return r.deletedCount;
      },
    },

    interactions: {
      async put(r) {
        await interactions.insertOne(clean({ _id: r.idHash, ...r, deleteAt: new Date(r.expiresAt) }));
      },
      async get(h, now) {
        return plain<InteractionRecord>(await interactions.findOne({ _id: h as never, expiresAt: { $gt: now } }));
      },
      async take(h, now) {
        const doc = await interactions.findOneAndDelete({ _id: h as never });
        const r = plain<InteractionRecord>(doc);
        return r && r.expiresAt > now ? r : null;
      },
    },

    codes: {
      async put(r) {
        await codes.insertOne(clean({ _id: r.hash, ...r, deleteAt: new Date(r.expiresAt + HOUR) }));
      },
      async consume(h, at) {
        const won = await codes.findOneAndUpdate(
          { _id: h as never, usedAt: { $exists: false } },
          { $set: { usedAt: at } },
          { returnDocument: "after" },
        );
        if (won) return { status: "ok", record: plain<CodeRecord>(won)! };
        const existing = plain<CodeRecord>(await codes.findOne({ _id: h as never }));
        return existing ? { status: "used", record: existing } : { status: "missing" };
      },
    },

    grants: {
      async upsertActive(i) {
        for (let attempt = 0; attempt < 5; attempt++) {
          const update: Document = { $set: clean({ scopes: i.scopes, claims: i.claims, clientName: i.clientName, updatedAt: i.now }) };
          if (i.clientName === undefined) update.$unset = { clientName: "" };
          const existing = await grants.findOneAndUpdate(
            { subject: i.subject, clientId: i.clientId, resource: i.resource, active: true },
            update,
            { returnDocument: "after" },
          );
          if (existing) return plain<GrantRecord>(existing)!;
          const g: GrantRecord = {
            id: i.newId,
            subject: i.subject,
            clientId: i.clientId,
            clientName: i.clientName,
            resource: i.resource,
            scopes: i.scopes,
            claims: i.claims,
            createdAt: i.now,
            updatedAt: i.now,
          };
          try {
            await grants.insertOne(clean({ _id: g.id, ...g, active: true }));
            return g;
          } catch (e) {
            if (!isDuplicate(e)) throw e; // another approval won the race: update theirs
          }
        }
        throw new Error("mcp-signin-mongodb: could not upsert grant");
      },
      async get(id) {
        return plain<GrantRecord>(await grants.findOne({ _id: id as never }));
      },
      async listBySubject(subject) {
        const docs = await grants.find({ subject, active: true }).sort({ createdAt: -1 }).toArray();
        return docs.map((d) => plain<GrantRecord>(d)!);
      },
      async revoke(id, at) {
        const r = await grants.updateOne(
          { _id: id as never, revokedAt: { $exists: false } },
          { $set: { revokedAt: at }, $unset: { active: "" } },
        );
        return r.modifiedCount === 1;
      },
      async touch(id, at) {
        await grants.updateOne({ _id: id as never }, { $set: { lastUsedAt: at } });
      },
    },

    refreshTokens: {
      async put(r) {
        await refresh.insertOne(clean({ _id: r.hash, ...r, deleteAt: new Date(Math.min(r.expiresAt, r.familyExpiresAt) + DAY) }));
      },
      async get(h) {
        return plain<RefreshRecord>(await refresh.findOne({ _id: h as never }));
      },
      async markUsed(h, u) {
        const r = await refresh.updateOne(
          { _id: h as never, usedAt: { $exists: false }, revokedAt: { $exists: false } },
          { $set: { usedAt: u.usedAt, successorHash: u.successorHash, successorEnc: u.successorEnc } },
        );
        return r.modifiedCount === 1;
      },
      async revokeFamily(familyId, at) {
        await refresh.updateMany({ familyId, revokedAt: { $exists: false } }, { $set: { revokedAt: at } });
      },
      async revokeByGrant(grantId, at) {
        await refresh.updateMany({ grantId, revokedAt: { $exists: false } }, { $set: { revokedAt: at } });
      },
    },

    cimdCache: {
      async get(id) {
        const d = await cimd.findOne({ _id: id as never });
        if (!d) return null;
        return {
          document: JSON.parse(d.document as string),
          fetchedAt: d.fetchedAt,
          freshUntil: d.freshUntil,
          staleUntil: d.staleUntil,
        } as CimdCacheEntry;
      },
      async put(id, e) {
        // Stored as a string: client documents may use key names MongoDB treats specially.
        await cimd.replaceOne(
          { _id: id as never },
          {
            document: JSON.stringify(e.document),
            fetchedAt: e.fetchedAt,
            freshUntil: e.freshUntil,
            staleUntil: e.staleUntil,
            deleteAt: new Date(e.staleUntil),
          },
          { upsert: true },
        );
      },
    },

    rateLimit: {
      async hit(key, windowMs, limit, now) {
        const bucket = Math.floor(now / windowMs);
        const end = (bucket + 1) * windowMs;
        for (let attempt = 0; ; attempt++) {
          try {
            const doc = await rate.findOneAndUpdate(
              { _id: `${key}:${bucket}` as never },
              { $inc: { count: 1 }, $setOnInsert: { deleteAt: new Date(end) } },
              { upsert: true, returnDocument: "after" },
            );
            const count = (doc?.count as number) ?? 1;
            return count <= limit ? { allowed: true, retryAfterMs: 0 } : { allowed: false, retryAfterMs: Math.max(1, end - now) };
          } catch (e) {
            if (!isDuplicate(e) || attempt >= 3) throw e;
          }
        }
      },
    },
  };
}
