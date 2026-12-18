/**
 * Records the kit stores, and the storage contract every store must meet.
 *
 * Secrets (codes, refresh tokens, interaction ids, client secrets) are never
 * stored in the clear: only their SHA-256 hash (base64url) is kept.
 * Times are milliseconds since the epoch.
 */

export type TokenEndpointAuthMethod = "none" | "client_secret_post" | "client_secret_basic";

export type ClientKind = "cimd" | "dcr" | "static";

export interface ClientRecord {
  clientId: string;
  kind: ClientKind;
  name?: string;
  uri?: string;
  logoUri?: string;
  redirectUris: string[];
  tokenEndpointAuthMethod: TokenEndpointAuthMethod;
  /** SHA-256 (base64url) of the client secret, for confidential clients. */
  secretHash?: string;
  createdAt: number;
  lastUsedAt?: number;
}

export interface InteractionRecord {
  /** SHA-256 of the interaction id handed to the browser. */
  idHash: string;
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  resource: string;
  scopes: string[];
  state?: string;
  createdAt: number;
  expiresAt: number;
}

export type Claims = Record<string, unknown>;

export interface CodeRecord {
  hash: string;
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  resource: string;
  scopes: string[];
  subject: string;
  claims: Claims;
  grantId: string;
  /** Refresh-token family the tokens issued from this code belong to. */
  familyId: string;
  createdAt: number;
  expiresAt: number;
  usedAt?: number;
}

export interface GrantRecord {
  id: string;
  subject: string;
  clientId: string;
  clientName?: string;
  resource: string;
  scopes: string[];
  claims: Claims;
  createdAt: number;
  updatedAt: number;
  lastUsedAt?: number;
  revokedAt?: number;
}

export interface RefreshRecord {
  hash: string;
  familyId: string;
  grantId: string;
  clientId: string;
  subject: string;
  resource: string;
  scopes: string[];
  claims: Claims;
  createdAt: number;
  expiresAt: number;
  /** Hard end of the whole family (sliding renewals stop here). */
  familyExpiresAt: number;
  usedAt?: number;
  successorHash?: string;
  /** The successor refresh token, encrypted with a key only the holder of this token can derive. */
  successorEnc?: string;
  revokedAt?: number;
}

export interface CimdCacheEntry {
  document: unknown;
  fetchedAt: number;
  freshUntil: number;
  staleUntil: number;
}

export type ConsumeResult<T> =
  | { status: "ok"; record: T }
  | { status: "used"; record: T }
  | { status: "missing" };

export interface RateLimitResult {
  allowed: boolean;
  retryAfterMs: number;
}

export interface GrantUpsertInput {
  /** Id to use if a new grant has to be created. */
  newId: string;
  subject: string;
  clientId: string;
  clientName?: string;
  resource: string;
  scopes: string[];
  claims: Claims;
  now: number;
}

/**
 * The storage contract. Every method that says "atomic" must be safe when
 * many processes call it at once: exactly one caller may win.
 * `runStoreConformance()` from `@zanoo/mcp-signin-testkit` checks all of it.
 */
export interface Store {
  clients: {
    get(clientId: string): Promise<ClientRecord | null>;
    put(record: ClientRecord): Promise<void>;
    delete(clientId: string): Promise<void>;
    touch(clientId: string, at: number): Promise<void>;
    /** Delete DCR clients not used (or created, if never used) since `before`. Returns how many. */
    deleteUnusedDcr(before: number): Promise<number>;
  };
  interactions: {
    put(record: InteractionRecord): Promise<void>;
    /** Returns the record if present and not expired at `now`. */
    get(idHash: string, now: number): Promise<InteractionRecord | null>;
    /** Atomic: removes and returns the record; null if missing, expired or already taken. */
    take(idHash: string, now: number): Promise<InteractionRecord | null>;
  };
  codes: {
    put(record: CodeRecord): Promise<void>;
    /**
     * Atomic: marks the code used at `at` and returns it with status "ok".
     * If it was already used, returns status "used" with the record.
     * Expiry is checked by the caller.
     */
    consume(hash: string, at: number): Promise<ConsumeResult<CodeRecord>>;
  };
  grants: {
    /** Updates the active (not revoked) grant for subject+client+resource, or creates one with `newId`. */
    upsertActive(input: GrantUpsertInput): Promise<GrantRecord>;
    get(id: string): Promise<GrantRecord | null>;
    /** Active grants of a subject, newest first. */
    listBySubject(subject: string): Promise<GrantRecord[]>;
    /** Returns false if the grant was missing or already revoked. */
    revoke(id: string, at: number): Promise<boolean>;
    touch(id: string, at: number): Promise<void>;
  };
  refreshTokens: {
    put(record: RefreshRecord): Promise<void>;
    get(hash: string): Promise<RefreshRecord | null>;
    /**
     * Atomic: sets usedAt/successor only if the token is not used and not revoked.
     * Returns true for the single caller that won.
     */
    markUsed(hash: string, update: { usedAt: number; successorHash: string; successorEnc: string }): Promise<boolean>;
    revokeFamily(familyId: string, at: number): Promise<void>;
    revokeByGrant(grantId: string, at: number): Promise<void>;
  };
  cimdCache: {
    get(clientId: string): Promise<CimdCacheEntry | null>;
    put(clientId: string, entry: CimdCacheEntry): Promise<void>;
  };
  rateLimit: {
    /** Counts one hit for `key` in a window of `windowMs`. */
    hit(key: string, windowMs: number, limit: number, now: number): Promise<RateLimitResult>;
  };
}
