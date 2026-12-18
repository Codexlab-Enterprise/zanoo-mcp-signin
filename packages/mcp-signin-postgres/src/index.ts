/**
 * Postgres store for @zanoo/mcp-signin. Works with `pg` (Pool or Client) and
 * PGlite: anything with `query(text, params) => Promise<{ rows }>`.
 *
 * ```ts
 * const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL })
 * const query = (text: string, params?: unknown[]) => pool.query(text, params)
 * await migrate(query)              // once at start-up; safe to repeat
 * const store = postgresStore({ query })
 * setInterval(() => cleanup(query, Date.now()), 3_600_000)
 * ```
 *
 * Atomicity: single statements only. `UPDATE … WHERE used_at IS NULL
 * RETURNING`, `DELETE … RETURNING`, and `INSERT … ON CONFLICT` on a partial
 * unique index (one active grant per user, app and resource).
 */

import type {
  CimdCacheEntry,
  ClientRecord,
  CodeRecord,
  GrantRecord,
  InteractionRecord,
  RefreshRecord,
  Store,
} from "@zanoo/mcp-signin";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type Query = (text: string, params?: unknown[]) => Promise<{ rows: any[] }>;

export interface PostgresStoreOptions {
  query: Query;
  /** Schema for the tables. Default: the connection's search_path. */
  schema?: string;
}

const HOUR = 3_600_000;
const DAY = 24 * HOUR;

function names(schema?: string) {
  if (schema !== undefined && !/^[A-Za-z_][A-Za-z0-9_]{0,62}$/.test(schema)) throw new Error(`Invalid schema name "${schema}"`);
  const t = (n: string) => (schema ? `"${schema}".mcp_signin_${n}` : `mcp_signin_${n}`);
  return {
    clients: t("clients"),
    interactions: t("interactions"),
    codes: t("codes"),
    grants: t("grants"),
    refresh: t("refresh_tokens"),
    cimd: t("cimd_cache"),
    rate: t("rate_limits"),
  };
}

/** Creates the tables and indexes. Idempotent. */
export async function migrate(query: Query, options: { schema?: string } = {}): Promise<void> {
  const n = names(options.schema);
  const statements = [
    ...(options.schema ? [`CREATE SCHEMA IF NOT EXISTS "${options.schema}"`] : []),
    `CREATE TABLE IF NOT EXISTS ${n.clients} (
      client_id text PRIMARY KEY, kind text NOT NULL, created_at bigint NOT NULL, last_used_at bigint, data jsonb NOT NULL)`,
    `CREATE INDEX IF NOT EXISTS mcp_signin_clients_dcr ON ${n.clients} (kind, last_used_at, created_at)`,
    `CREATE TABLE IF NOT EXISTS ${n.interactions} (id_hash text PRIMARY KEY, expires_at bigint NOT NULL, data jsonb NOT NULL)`,
    `CREATE INDEX IF NOT EXISTS mcp_signin_interactions_exp ON ${n.interactions} (expires_at)`,
    `CREATE TABLE IF NOT EXISTS ${n.codes} (hash text PRIMARY KEY, expires_at bigint NOT NULL, used_at bigint, data jsonb NOT NULL)`,
    `CREATE INDEX IF NOT EXISTS mcp_signin_codes_exp ON ${n.codes} (expires_at)`,
    `CREATE TABLE IF NOT EXISTS ${n.grants} (
      id text PRIMARY KEY, subject text NOT NULL, client_id text NOT NULL, client_name text, resource text NOT NULL,
      scopes jsonb NOT NULL, claims jsonb NOT NULL, created_at bigint NOT NULL, updated_at bigint NOT NULL,
      last_used_at bigint, revoked_at bigint)`,
    `CREATE UNIQUE INDEX IF NOT EXISTS mcp_signin_grants_one_active ON ${n.grants} (subject, client_id, resource) WHERE revoked_at IS NULL`,
    `CREATE INDEX IF NOT EXISTS mcp_signin_grants_subject ON ${n.grants} (subject, created_at DESC)`,
    `CREATE TABLE IF NOT EXISTS ${n.refresh} (
      hash text PRIMARY KEY, family_id text NOT NULL, grant_id text NOT NULL, expires_at bigint NOT NULL,
      family_expires_at bigint NOT NULL, used_at bigint, successor_hash text, successor_enc text, revoked_at bigint,
      data jsonb NOT NULL)`,
    `CREATE INDEX IF NOT EXISTS mcp_signin_refresh_family ON ${n.refresh} (family_id)`,
    `CREATE INDEX IF NOT EXISTS mcp_signin_refresh_grant ON ${n.refresh} (grant_id)`,
    `CREATE INDEX IF NOT EXISTS mcp_signin_refresh_exp ON ${n.refresh} (expires_at)`,
    `CREATE TABLE IF NOT EXISTS ${n.cimd} (client_id text PRIMARY KEY, stale_until bigint NOT NULL, entry jsonb NOT NULL)`,
    `CREATE TABLE IF NOT EXISTS ${n.rate} (key text NOT NULL, bucket bigint NOT NULL, count integer NOT NULL, expires_at bigint NOT NULL, PRIMARY KEY (key, bucket))`,
    `CREATE INDEX IF NOT EXISTS mcp_signin_rate_exp ON ${n.rate} (expires_at)`,
  ];
  for (const s of statements) await query(s);
}

/** Deletes rows nobody can use any more. Run every hour or so. Returns rows deleted. */
export async function cleanup(query: Query, now: number, options: { schema?: string } = {}): Promise<number> {
  const n = names(options.schema);
  let total = 0;
  const run = async (sql: string, params: unknown[]) => {
    const r = await query(`${sql} RETURNING 1`, params);
    total += r.rows.length;
  };
  await run(`DELETE FROM ${n.interactions} WHERE expires_at < $1`, [now]);
  await run(`DELETE FROM ${n.codes} WHERE expires_at < $1`, [now - HOUR]);
  await run(`DELETE FROM ${n.refresh} WHERE LEAST(expires_at, family_expires_at) < $1`, [now - DAY]);
  await run(`DELETE FROM ${n.cimd} WHERE stale_until < $1`, [now]);
  await run(`DELETE FROM ${n.rate} WHERE expires_at < $1`, [now]);
  return total;
}

const num = (v: unknown): number | undefined => (v === null || v === undefined ? undefined : Number(v));
const json = (v: unknown): unknown => (typeof v === "string" ? JSON.parse(v) : v);

/** Drops undefined values so stored JSON matches the record. */
function data(o: object, omit: string[] = []): string {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(o)) if (v !== undefined && !omit.includes(k)) out[k] = v;
  return JSON.stringify(out);
}

function withOptional<T>(base: Record<string, unknown>, extra: Record<string, unknown>): T {
  const out: Record<string, unknown> = { ...base };
  for (const [k, v] of Object.entries(extra)) if (v !== undefined) out[k] = v;
  return out as T;
}

export function postgresStore(options: PostgresStoreOptions): Store {
  const q = options.query;
  const n = names(options.schema);

  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const client = (r: any): ClientRecord => withOptional(json(r.data) as Record<string, unknown>, { lastUsedAt: num(r.last_used_at) });
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const code = (r: any): CodeRecord => withOptional(json(r.data) as Record<string, unknown>, { usedAt: num(r.used_at) });
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const grant = (r: any): GrantRecord =>
    withOptional(
      {
        id: r.id,
        subject: r.subject,
        clientId: r.client_id,
        resource: r.resource,
        scopes: json(r.scopes),
        claims: json(r.claims),
        createdAt: Number(r.created_at),
        updatedAt: Number(r.updated_at),
      },
      { clientName: r.client_name ?? undefined, lastUsedAt: num(r.last_used_at), revokedAt: num(r.revoked_at) },
    );
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const refresh = (r: any): RefreshRecord =>
    withOptional(json(r.data) as Record<string, unknown>, {
      usedAt: num(r.used_at),
      successorHash: r.successor_hash ?? undefined,
      successorEnc: r.successor_enc ?? undefined,
      revokedAt: num(r.revoked_at),
    });

  return {
    clients: {
      async get(id) {
        const { rows } = await q(`SELECT * FROM ${n.clients} WHERE client_id = $1`, [id]);
        return rows[0] ? client(rows[0]) : null;
      },
      async put(c) {
        await q(
          `INSERT INTO ${n.clients} (client_id, kind, created_at, last_used_at, data) VALUES ($1, $2, $3, $4, $5::jsonb)
           ON CONFLICT (client_id) DO UPDATE SET kind = EXCLUDED.kind, created_at = EXCLUDED.created_at,
             last_used_at = EXCLUDED.last_used_at, data = EXCLUDED.data`,
          [c.clientId, c.kind, c.createdAt, c.lastUsedAt ?? null, data(c, ["lastUsedAt"])],
        );
      },
      async delete(id) {
        await q(`DELETE FROM ${n.clients} WHERE client_id = $1`, [id]);
      },
      async touch(id, at) {
        await q(`UPDATE ${n.clients} SET last_used_at = $2 WHERE client_id = $1`, [id, at]);
      },
      async deleteUnusedDcr(before) {
        const { rows } = await q(
          `DELETE FROM ${n.clients} WHERE kind = 'dcr' AND COALESCE(last_used_at, created_at) < $1 RETURNING client_id`,
          [before],
        );
        return rows.length;
      },
    },

    interactions: {
      async put(x) {
        await q(`INSERT INTO ${n.interactions} (id_hash, expires_at, data) VALUES ($1, $2, $3::jsonb)`, [x.idHash, x.expiresAt, data(x)]);
      },
      async get(h, now) {
        const { rows } = await q(`SELECT data FROM ${n.interactions} WHERE id_hash = $1 AND expires_at > $2`, [h, now]);
        return rows[0] ? (json(rows[0].data) as InteractionRecord) : null;
      },
      async take(h, now) {
        const { rows } = await q(`DELETE FROM ${n.interactions} WHERE id_hash = $1 RETURNING data, expires_at`, [h]);
        return rows[0] && Number(rows[0].expires_at) > now ? (json(rows[0].data) as InteractionRecord) : null;
      },
    },

    codes: {
      async put(c) {
        await q(`INSERT INTO ${n.codes} (hash, expires_at, used_at, data) VALUES ($1, $2, $3, $4::jsonb)`, [
          c.hash,
          c.expiresAt,
          c.usedAt ?? null,
          data(c, ["usedAt"]),
        ]);
      },
      async consume(h, at) {
        const won = await q(`UPDATE ${n.codes} SET used_at = $2 WHERE hash = $1 AND used_at IS NULL RETURNING *`, [h, at]);
        if (won.rows[0]) return { status: "ok", record: code(won.rows[0]) };
        const { rows } = await q(`SELECT * FROM ${n.codes} WHERE hash = $1`, [h]);
        return rows[0] ? { status: "used", record: code(rows[0]) } : { status: "missing" };
      },
    },

    grants: {
      async upsertActive(i) {
        const { rows } = await q(
          `INSERT INTO ${n.grants} (id, subject, client_id, client_name, resource, scopes, claims, created_at, updated_at)
           VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7::jsonb, $8, $8)
           ON CONFLICT (subject, client_id, resource) WHERE revoked_at IS NULL
           DO UPDATE SET scopes = EXCLUDED.scopes, claims = EXCLUDED.claims, client_name = EXCLUDED.client_name,
             updated_at = EXCLUDED.updated_at
           RETURNING *`,
          [i.newId, i.subject, i.clientId, i.clientName ?? null, i.resource, JSON.stringify(i.scopes), JSON.stringify(i.claims), i.now],
        );
        return grant(rows[0]);
      },
      async get(id) {
        const { rows } = await q(`SELECT * FROM ${n.grants} WHERE id = $1`, [id]);
        return rows[0] ? grant(rows[0]) : null;
      },
      async listBySubject(subject) {
        const { rows } = await q(`SELECT * FROM ${n.grants} WHERE subject = $1 AND revoked_at IS NULL ORDER BY created_at DESC`, [subject]);
        return rows.map(grant);
      },
      async revoke(id, at) {
        const { rows } = await q(`UPDATE ${n.grants} SET revoked_at = $2 WHERE id = $1 AND revoked_at IS NULL RETURNING id`, [id, at]);
        return rows.length === 1;
      },
      async touch(id, at) {
        await q(`UPDATE ${n.grants} SET last_used_at = $2 WHERE id = $1`, [id, at]);
      },
    },

    refreshTokens: {
      async put(t) {
        await q(
          `INSERT INTO ${n.refresh} (hash, family_id, grant_id, expires_at, family_expires_at, used_at, successor_hash, successor_enc, revoked_at, data)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb)`,
          [
            t.hash,
            t.familyId,
            t.grantId,
            t.expiresAt,
            t.familyExpiresAt,
            t.usedAt ?? null,
            t.successorHash ?? null,
            t.successorEnc ?? null,
            t.revokedAt ?? null,
            data(t, ["usedAt", "successorHash", "successorEnc", "revokedAt"]),
          ],
        );
      },
      async get(h) {
        const { rows } = await q(`SELECT * FROM ${n.refresh} WHERE hash = $1`, [h]);
        return rows[0] ? refresh(rows[0]) : null;
      },
      async markUsed(h, u) {
        const { rows } = await q(
          `UPDATE ${n.refresh} SET used_at = $2, successor_hash = $3, successor_enc = $4
           WHERE hash = $1 AND used_at IS NULL AND revoked_at IS NULL RETURNING hash`,
          [h, u.usedAt, u.successorHash, u.successorEnc],
        );
        return rows.length === 1;
      },
      async revokeFamily(familyId, at) {
        await q(`UPDATE ${n.refresh} SET revoked_at = $2 WHERE family_id = $1 AND revoked_at IS NULL`, [familyId, at]);
      },
      async revokeByGrant(grantId, at) {
        await q(`UPDATE ${n.refresh} SET revoked_at = $2 WHERE grant_id = $1 AND revoked_at IS NULL`, [grantId, at]);
      },
    },

    cimdCache: {
      async get(id) {
        const { rows } = await q(`SELECT entry FROM ${n.cimd} WHERE client_id = $1`, [id]);
        return rows[0] ? (json(rows[0].entry) as CimdCacheEntry) : null;
      },
      async put(id, e) {
        await q(
          `INSERT INTO ${n.cimd} (client_id, stale_until, entry) VALUES ($1, $2, $3::jsonb)
           ON CONFLICT (client_id) DO UPDATE SET stale_until = EXCLUDED.stale_until, entry = EXCLUDED.entry`,
          [id, e.staleUntil, JSON.stringify(e)],
        );
      },
    },

    rateLimit: {
      async hit(key, windowMs, limit, now) {
        const bucket = Math.floor(now / windowMs);
        const end = (bucket + 1) * windowMs;
        const { rows } = await q(
          `INSERT INTO ${n.rate} (key, bucket, count, expires_at) VALUES ($1, $2, 1, $3)
           ON CONFLICT (key, bucket) DO UPDATE SET count = ${n.rate}.count + 1 RETURNING count`,
          [key, bucket, end],
        );
        const count = Number(rows[0]?.count ?? 1);
        return count <= limit ? { allowed: true, retryAfterMs: 0 } : { allowed: false, retryAfterMs: Math.max(1, end - now) };
      },
    },
  };
}
