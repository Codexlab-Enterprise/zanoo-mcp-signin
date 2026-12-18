import type {
  CimdCacheEntry,
  ClientRecord,
  CodeRecord,
  GrantRecord,
  InteractionRecord,
  RefreshRecord,
  Store,
} from "../types.js";

const clone = <T>(v: T): T => structuredClone(v);

/**
 * In-memory store. For tests, local development and single-process servers
 * that accept losing every sign-in on restart. JavaScript runs one call at a
 * time, so every "atomic" operation here is atomic.
 */
export function memoryStore(): Store {
  const clients = new Map<string, ClientRecord>();
  const interactions = new Map<string, InteractionRecord>();
  const codes = new Map<string, CodeRecord>();
  const grants = new Map<string, GrantRecord>();
  const refresh = new Map<string, RefreshRecord>();
  const cimd = new Map<string, CimdCacheEntry>();
  const windows = new Map<string, { start: number; count: number }>();
  let sweepAt = 0;

  const sweep = (now: number) => {
    if (now < sweepAt) return;
    sweepAt = now + 60_000;
    for (const [k, v] of interactions) if (v.expiresAt <= now) interactions.delete(k);
    for (const [k, v] of codes) if (v.expiresAt + 3_600_000 <= now) codes.delete(k);
    for (const [k, v] of refresh) if (Math.min(v.expiresAt, v.familyExpiresAt) + 86_400_000 <= now) refresh.delete(k);
    for (const [k, v] of windows) if (v.start + 3_600_000 <= now) windows.delete(k);
  };

  return {
    clients: {
      async get(id) {
        const c = clients.get(id);
        return c ? clone(c) : null;
      },
      async put(r) {
        clients.set(r.clientId, clone(r));
      },
      async delete(id) {
        clients.delete(id);
      },
      async touch(id, at) {
        const c = clients.get(id);
        if (c) c.lastUsedAt = at;
      },
      async deleteUnusedDcr(before) {
        let n = 0;
        for (const [k, c] of clients) {
          if (c.kind === "dcr" && (c.lastUsedAt ?? c.createdAt) < before) {
            clients.delete(k);
            n++;
          }
        }
        return n;
      },
    },
    interactions: {
      async put(r) {
        sweep(r.createdAt);
        interactions.set(r.idHash, clone(r));
      },
      async get(h, now) {
        const r = interactions.get(h);
        return r && r.expiresAt > now ? clone(r) : null;
      },
      async take(h, now) {
        const r = interactions.get(h);
        if (!r) return null;
        interactions.delete(h);
        return r.expiresAt > now ? r : null;
      },
    },
    codes: {
      async put(r) {
        sweep(r.createdAt);
        codes.set(r.hash, clone(r));
      },
      async consume(h, at) {
        const r = codes.get(h);
        if (!r) return { status: "missing" };
        if (r.usedAt !== undefined) return { status: "used", record: clone(r) };
        r.usedAt = at;
        return { status: "ok", record: clone(r) };
      },
    },
    grants: {
      async upsertActive(i) {
        for (const g of grants.values()) {
          if (g.subject === i.subject && g.clientId === i.clientId && g.resource === i.resource && g.revokedAt === undefined) {
            g.scopes = [...i.scopes];
            g.claims = clone(i.claims);
            g.clientName = i.clientName;
            g.updatedAt = i.now;
            return clone(g);
          }
        }
        const g: GrantRecord = {
          id: i.newId,
          subject: i.subject,
          clientId: i.clientId,
          clientName: i.clientName,
          resource: i.resource,
          scopes: [...i.scopes],
          claims: clone(i.claims),
          createdAt: i.now,
          updatedAt: i.now,
        };
        grants.set(g.id, g);
        return clone(g);
      },
      async get(id) {
        const g = grants.get(id);
        return g ? clone(g) : null;
      },
      async listBySubject(subject) {
        return [...grants.values()]
          .filter((g) => g.subject === subject && g.revokedAt === undefined)
          .sort((a, b) => b.createdAt - a.createdAt)
          .map(clone);
      },
      async revoke(id, at) {
        const g = grants.get(id);
        if (!g || g.revokedAt !== undefined) return false;
        g.revokedAt = at;
        return true;
      },
      async touch(id, at) {
        const g = grants.get(id);
        if (g) g.lastUsedAt = at;
      },
    },
    refreshTokens: {
      async put(r) {
        sweep(r.createdAt);
        refresh.set(r.hash, clone(r));
      },
      async get(h) {
        const r = refresh.get(h);
        return r ? clone(r) : null;
      },
      async markUsed(h, u) {
        const r = refresh.get(h);
        if (!r || r.usedAt !== undefined || r.revokedAt !== undefined) return false;
        r.usedAt = u.usedAt;
        r.successorHash = u.successorHash;
        r.successorEnc = u.successorEnc;
        return true;
      },
      async revokeFamily(familyId, at) {
        for (const r of refresh.values()) if (r.familyId === familyId && r.revokedAt === undefined) r.revokedAt = at;
      },
      async revokeByGrant(grantId, at) {
        for (const r of refresh.values()) if (r.grantId === grantId && r.revokedAt === undefined) r.revokedAt = at;
      },
    },
    cimdCache: {
      async get(id) {
        const e = cimd.get(id);
        return e ? clone(e) : null;
      },
      async put(id, e) {
        cimd.set(id, clone(e));
      },
    },
    rateLimit: {
      async hit(key, windowMs, limit, now) {
        const w = windows.get(key);
        if (!w || now - w.start >= windowMs) {
          windows.set(key, { start: now, count: 1 });
          return { allowed: 1 <= limit, retryAfterMs: 0 };
        }
        w.count++;
        if (w.count <= limit) return { allowed: true, retryAfterMs: 0 };
        return { allowed: false, retryAfterMs: w.start + windowMs - now };
      },
    },
  };
}

/** Use one store for most things and another for some parts (e.g. Redis for codes and rate limits). */
export function composeStore(base: Store, overrides: Partial<Store>): Store {
  return { ...base, ...overrides };
}
