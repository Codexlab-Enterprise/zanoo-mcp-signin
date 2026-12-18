/**
 * Redis store for @zanoo/mcp-signin (ioredis 5 or 6).
 *
 * ```ts
 * const store = redisStore({ redis: new Redis(process.env.REDIS_URL) })
 * ```
 *
 * Layout: each record is a Redis hash whose field values are JSON. Every
 * "one caller wins" step is a single Lua script or MULTI, which Redis runs
 * without interleaving. Records clean themselves up with key expiry.
 *
 * Redis Cluster: scripts touch several keys of one user or one token family,
 * which may live in different slots. Use a single node, a replica set or
 * Sentinel; Cluster is not supported in this version.
 */

import type { CimdCacheEntry, ClientRecord, CodeRecord, GrantRecord, InteractionRecord, RefreshRecord, Store } from "@zanoo/mcp-signin";

/** The ioredis methods this store uses (a real Redis or ioredis-mock). */
export interface RedisLike {
  hset(key: string, ...args: (string | number)[]): Promise<number>;
  hgetall(key: string): Promise<Record<string, string>>;
  del(...keys: string[]): Promise<number>;
  get(key: string): Promise<string | null>;
  set(key: string, value: string, ...args: (string | number)[]): Promise<unknown>;
  smembers(key: string): Promise<string[]>;
  srem(key: string, ...members: string[]): Promise<number>;
  eval(script: string, numKeys: number, ...args: (string | number)[]): Promise<unknown>;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  multi(): any;
}

export interface RedisStoreOptions {
  redis: RedisLike;
  /** Key prefix. Default "mcp-signin:". */
  prefix?: string;
}

const HOUR = 3_600_000;
const DAY = 24 * HOUR;

/** Hash fields from a record (undefined values are left out). */
function fields(o: object): string[] {
  const out: string[] = [];
  for (const [k, v] of Object.entries(o)) if (v !== undefined) out.push(k, JSON.stringify(v));
  return out;
}

function decode<T>(h: Record<string, string> | null | undefined, required: string): T | null {
  if (!h || Object.keys(h).length === 0 || h[required] === undefined) return null;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(h)) out[k] = JSON.parse(v);
  return out as T;
}

const CONSUME_CODE = `
if redis.call('EXISTS', KEYS[1]) == 0 then return 'missing' end
if redis.call('HEXISTS', KEYS[1], 'usedAt') == 1 then return 'used' end
redis.call('HSET', KEYS[1], 'usedAt', ARGV[1])
return 'ok'`;

const MARK_USED = `
if redis.call('EXISTS', KEYS[1]) == 0 then return 0 end
if redis.call('HEXISTS', KEYS[1], 'usedAt') == 1 then return 0 end
if redis.call('HEXISTS', KEYS[1], 'revokedAt') == 1 then return 0 end
redis.call('HSET', KEYS[1], 'usedAt', ARGV[1], 'successorHash', ARGV[2], 'successorEnc', ARGV[3])
return 1`;

const REVOKE_IF_PRESENT = `
if redis.call('EXISTS', KEYS[1]) == 0 then return 0 end
if redis.call('HEXISTS', KEYS[1], 'revokedAt') == 1 then return 0 end
redis.call('HSET', KEYS[1], 'revokedAt', ARGV[1])
return 1`;

const SET_IF_PRESENT = `
if redis.call('EXISTS', KEYS[1]) == 0 then return 0 end
redis.call('HSET', KEYS[1], ARGV[1], ARGV[2])
return 1`;

/*
 * KEYS: 1 active-grant key, 2 subject's grant set
 * ARGV: 1 grant key prefix, 2 new id, 3 scopes, 4 claims, 5 updatedAt, 6 clientName ('' = none),
 *       7.. full new record as field/value pairs
 */
const UPSERT_GRANT = `
local id = redis.call('GET', KEYS[1])
if id then
  local gk = ARGV[1] .. id
  if redis.call('EXISTS', gk) == 1 and redis.call('HEXISTS', gk, 'revokedAt') == 0 then
    redis.call('HSET', gk, 'scopes', ARGV[3], 'claims', ARGV[4], 'updatedAt', ARGV[5])
    if ARGV[6] == '' then redis.call('HDEL', gk, 'clientName') else redis.call('HSET', gk, 'clientName', ARGV[6]) end
    return id
  end
end
local gk = ARGV[1] .. ARGV[2]
for i = 7, #ARGV, 2 do redis.call('HSET', gk, ARGV[i], ARGV[i + 1]) end
redis.call('SET', KEYS[1], ARGV[2])
redis.call('SADD', KEYS[2], ARGV[2])
return ARGV[2]`;

/* KEYS: 1 grant key, 2 active key, 3 subject set. ARGV: 1 revokedAt, 2 grant id */
const REVOKE_GRANT = `
if redis.call('EXISTS', KEYS[1]) == 0 then return 0 end
if redis.call('HEXISTS', KEYS[1], 'revokedAt') == 1 then return 0 end
redis.call('HSET', KEYS[1], 'revokedAt', ARGV[1])
if redis.call('GET', KEYS[2]) == ARGV[2] then redis.call('DEL', KEYS[2]) end
redis.call('SREM', KEYS[3], ARGV[2])
return 1`;

export function redisStore(options: RedisStoreOptions): Store {
  const r = options.redis;
  const p = options.prefix ?? "mcp-signin:";
  const k = {
    client: (id: string) => `${p}client:${id}`,
    dcrSet: `${p}clients:dcr`,
    ix: (h: string) => `${p}ix:${h}`,
    code: (h: string) => `${p}code:${h}`,
    grant: (id: string) => `${p}grant:${id}`,
    grantPrefix: `${p}grant:`,
    active: (s: string, c: string, res: string) => `${p}grant-active:${JSON.stringify([s, c, res])}`,
    subjectSet: (s: string) => `${p}grants-of:${s}`,
    rt: (h: string) => `${p}rt:${h}`,
    family: (f: string) => `${p}rt-family:${f}`,
    rtByGrant: (g: string) => `${p}rt-grant:${g}`,
    cimd: (id: string) => `${p}cimd:${id}`,
    rate: (key: string, bucket: number) => `${p}rl:${key}:${bucket}`,
  };

  const revokeMembers = async (set: string, at: number) => {
    for (const h of await r.smembers(set)) await r.eval(REVOKE_IF_PRESENT, 1, k.rt(h), JSON.stringify(at));
  };

  return {
    clients: {
      async get(id) {
        return decode<ClientRecord>(await r.hgetall(k.client(id)), "clientId");
      },
      async put(c) {
        const m = r
          .multi()
          .del(k.client(c.clientId))
          .hset(k.client(c.clientId), ...fields(c));
        if (c.kind === "dcr") m.sadd(k.dcrSet, c.clientId);
        await m.exec();
      },
      async delete(id) {
        await r.multi().del(k.client(id)).srem(k.dcrSet, id).exec();
      },
      async touch(id, at) {
        await r.eval(SET_IF_PRESENT, 1, k.client(id), "lastUsedAt", JSON.stringify(at));
      },
      async deleteUnusedDcr(before) {
        let n = 0;
        for (const id of await r.smembers(k.dcrSet)) {
          const c = decode<ClientRecord>(await r.hgetall(k.client(id)), "clientId");
          if (!c) {
            await r.srem(k.dcrSet, id);
          } else if ((c.lastUsedAt ?? c.createdAt) < before) {
            await r.multi().del(k.client(id)).srem(k.dcrSet, id).exec();
            n++;
          }
        }
        return n;
      },
    },

    interactions: {
      async put(x) {
        await r
          .multi()
          .hset(k.ix(x.idHash), ...fields(x))
          .pexpireat(k.ix(x.idHash), x.expiresAt)
          .exec();
      },
      async get(h, now) {
        const x = decode<InteractionRecord>(await r.hgetall(k.ix(h)), "idHash");
        return x && x.expiresAt > now ? x : null;
      },
      async take(h, now) {
        const res = (await r.multi().hgetall(k.ix(h)).del(k.ix(h)).exec()) as Array<[Error | null, unknown]>;
        const x = decode<InteractionRecord>(res?.[0]?.[1] as Record<string, string>, "idHash");
        return x && x.expiresAt > now ? x : null;
      },
    },

    codes: {
      async put(c) {
        await r
          .multi()
          .hset(k.code(c.hash), ...fields(c))
          .pexpireat(k.code(c.hash), c.expiresAt + HOUR)
          .exec();
      },
      async consume(h, at) {
        const status = (await r.eval(CONSUME_CODE, 1, k.code(h), JSON.stringify(at))) as string;
        if (status === "missing") return { status: "missing" };
        const rec = decode<CodeRecord>(await r.hgetall(k.code(h)), "hash");
        if (!rec) return { status: "missing" };
        return { status: status === "ok" ? "ok" : "used", record: rec };
      },
    },

    grants: {
      async upsertActive(i) {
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
        const id = (await r.eval(
          UPSERT_GRANT,
          2,
          k.active(i.subject, i.clientId, i.resource),
          k.subjectSet(i.subject),
          k.grantPrefix,
          i.newId,
          JSON.stringify(i.scopes),
          JSON.stringify(i.claims),
          JSON.stringify(i.now),
          i.clientName === undefined ? "" : JSON.stringify(i.clientName),
          ...fields(g),
        )) as string;
        return decode<GrantRecord>(await r.hgetall(k.grant(id)), "id")!;
      },
      async get(id) {
        return decode<GrantRecord>(await r.hgetall(k.grant(id)), "id");
      },
      async listBySubject(subject) {
        const out: GrantRecord[] = [];
        for (const id of await r.smembers(k.subjectSet(subject))) {
          const g = decode<GrantRecord>(await r.hgetall(k.grant(id)), "id");
          if (g && g.revokedAt === undefined) out.push(g);
        }
        return out.sort((a, b) => b.createdAt - a.createdAt);
      },
      async revoke(id, at) {
        const g = decode<GrantRecord>(await r.hgetall(k.grant(id)), "id");
        if (!g) return false;
        const n = await r.eval(
          REVOKE_GRANT,
          3,
          k.grant(id),
          k.active(g.subject, g.clientId, g.resource),
          k.subjectSet(g.subject),
          JSON.stringify(at),
          id,
        );
        return Number(n) === 1;
      },
      async touch(id, at) {
        await r.eval(SET_IF_PRESENT, 1, k.grant(id), "lastUsedAt", JSON.stringify(at));
      },
    },

    refreshTokens: {
      async put(t) {
        const until = Math.min(t.expiresAt, t.familyExpiresAt) + DAY;
        await r
          .multi()
          .hset(k.rt(t.hash), ...fields(t))
          .pexpireat(k.rt(t.hash), until)
          .sadd(k.family(t.familyId), t.hash)
          .pexpireat(k.family(t.familyId), t.familyExpiresAt + DAY)
          .sadd(k.rtByGrant(t.grantId), t.hash)
          .pexpireat(k.rtByGrant(t.grantId), until)
          .exec();
      },
      async get(h) {
        return decode<RefreshRecord>(await r.hgetall(k.rt(h)), "hash");
      },
      async markUsed(h, u) {
        const n = await r.eval(
          MARK_USED,
          1,
          k.rt(h),
          JSON.stringify(u.usedAt),
          JSON.stringify(u.successorHash),
          JSON.stringify(u.successorEnc),
        );
        return Number(n) === 1;
      },
      async revokeFamily(familyId, at) {
        await revokeMembers(k.family(familyId), at);
      },
      async revokeByGrant(grantId, at) {
        await revokeMembers(k.rtByGrant(grantId), at);
      },
    },

    cimdCache: {
      async get(id) {
        const v = await r.get(k.cimd(id));
        return v ? (JSON.parse(v) as CimdCacheEntry) : null;
      },
      async put(id, e) {
        // The server checks staleUntil itself; the key may live a day longer for clean-up only.
        await r
          .multi()
          .set(k.cimd(id), JSON.stringify(e))
          .pexpireat(k.cimd(id), e.staleUntil + DAY)
          .exec();
      },
    },

    rateLimit: {
      async hit(key, windowMs, limit, now) {
        const bucket = Math.floor(now / windowMs);
        const end = (bucket + 1) * windowMs;
        const res = (await r
          .multi()
          .incr(k.rate(key, bucket))
          .pexpireat(k.rate(key, bucket), end + 1000)
          .exec()) as Array<[Error | null, unknown]>;
        const count = Number(res?.[0]?.[1] ?? 1);
        return count <= limit ? { allowed: true, retryAfterMs: 0 } : { allowed: false, retryAfterMs: Math.max(1, end - now) };
      },
    },
  };
}
