import type { JWK } from "jose";
import type { CimdFetcher } from "../cimd/index.js";
import type { Duration } from "../duration.js";
import type { PresetName } from "../presets/index.js";
import type { Claims, Store, TokenEndpointAuthMethod } from "../types.js";

export interface ResourceOptions {
  /** The MCP server's URL exactly as users enter it, e.g. "https://mcp.example.com/mcp". */
  uri: string;
  /** Every scope this resource understands. */
  scopes: string[];
  /** Scopes given when a client asks for none. Defaults to all `scopes`. */
  defaultScopes?: string[];
  name?: string;
}

export interface StaticClientOptions {
  clientId: string;
  name?: string;
  redirectUris: string[];
  /** Defaults to "none" without a secret, "client_secret_basic" with one. */
  tokenEndpointAuthMethod?: TokenEndpointAuthMethod;
  /** The client secret in plain text (hashed at start-up), or… */
  secret?: string;
  /** …its SHA-256 base64url hash. */
  secretHash?: string;
}

export interface CimdOptions {
  /** Only CIMD client ids this returns true for may connect. Default: any public https client id. */
  allow?: (clientId: string) => boolean;
  /** How to download documents. Default on Node: the DNS-pinning fetcher. */
  fetcher?: CimdFetcher;
}

export interface DcrOptions {
  /** If set, registration needs `Authorization: Bearer <this>`. */
  initialAccessToken?: string;
  /** DCR clients unused for this long are removed by cleanup(). Default 30d. */
  unusedClientTtl?: Duration;
}

export interface RateLimit {
  limit: number;
  window: Duration;
}

export type RateLimitName = "authorize" | "token" | "register" | "revoke" | "introspect" | "cimdHost" | "cimdGlobal";

export type SigninEventType =
  | "authorize.started"
  | "authorize.rejected"
  | "consent.approved"
  | "consent.denied"
  | "token.issued"
  | "token.rejected"
  | "refresh.rotated"
  | "refresh.retried"
  | "refresh.reuse_detected"
  | "code.reuse_detected"
  | "grant.revoked"
  | "token.revoked"
  | "client.registered"
  | "cimd.fetched"
  | "cimd.blocked"
  | "cimd.failed"
  | "ratelimit.hit";

/** What happened. Never contains tokens, codes or secrets. */
export interface SigninEvent {
  type: SigninEventType;
  at: number;
  clientId?: string;
  subject?: string;
  grantId?: string;
  familyId?: string;
  resource?: string;
  scopes?: string[];
  /** SHA-256 of the client IP with a per-server salt (not reversible without the salt). */
  ipHash?: string;
  reason?: string;
}

export interface AuthServerOptions {
  /** This server's issuer URL, e.g. "https://api.example.com/oauth". No trailing slash. */
  issuer: string;
  /** The MCP servers (protected resources) this sign-in serves. */
  resources: ResourceOptions[];
  keys: {
    /** Private signing key as a JWK (EC P-256, RSA ≥ 2048 or Ed25519). `npx mcp-signin keys generate` makes one. */
    signing: JWK;
    /** Old public keys still accepted while tokens signed with them expire. */
    previous?: JWK[];
  };
  store: Store;
  /** Your login + consent page. The kit redirects there with `?interaction=<id>`. */
  interaction: { url: string };
  clients?: {
    /** Client ID Metadata Documents. On by default. `false` turns them off. */
    cimd?: false | CimdOptions;
    /** Dynamic Client Registration (deprecated in MCP). Off by default. */
    dcr?: false | DcrOptions;
    static?: StaticClientOptions[];
  };
  tokens?: {
    /** Access token life. Default "1h" (5m–24h). */
    accessTtl?: Duration;
    /** Refresh token life, renewed on each use. Default "30d". */
    refreshTtl?: Duration;
    /** Hard end of a sign-in, however often it refreshes. Default "90d". */
    refreshMaxLifetime?: Duration;
    /** A refresh token used again within this time returns the same new tokens. Default "10s" (0–60s). */
    refreshRetryWindow?: Duration;
    /** Authorization code life. Default "60s". */
    codeTtl?: Duration;
    /** Time the user has on your login/consent page. Default "5m". */
    interactionTtl?: Duration;
  };
  /** Lets your resource servers ask about tokens (RFC 7662). */
  introspection?: { clients: Array<{ clientId: string; secret: string }> };
  rateLimits?: Partial<Record<RateLimitName, RateLimit>>;
  /** The MCP clients you expect; start-up warns if settings would stop them signing in. */
  presets?: PresetName[];
  /** Link published in metadata as service_documentation. */
  documentation?: string;
  hooks?: {
    onEvent?: (event: SigninEvent) => void | Promise<void>;
    onWarning?: (message: string) => void;
    /** Unexpected errors (the client only sees "server_error"). */
    onError?: (error: unknown) => void;
  };
  /** Salt for ipHash in events. Default: random per process. */
  eventSalt?: string;
  /** NEVER in production: signs every request in as this user without a login page. Refused when NODE_ENV=production. */
  testing?: { autoApprove?: { subject: string; claims?: Claims } };
  /** Clock, for tests. */
  now?: () => number;
}

export const DEFAULT_RATE_LIMITS: Record<RateLimitName, RateLimit> = {
  authorize: { limit: 60, window: "1m" },
  token: { limit: 120, window: "1m" },
  register: { limit: 20, window: "1h" },
  revoke: { limit: 60, window: "1m" },
  introspect: { limit: 600, window: "1m" },
  cimdHost: { limit: 10, window: "1m" },
  cimdGlobal: { limit: 100, window: "1m" },
};

/** Claim names the kit sets itself; extra claims may not use them. */
export const RESERVED_CLAIMS = new Set(["iss", "sub", "aud", "exp", "nbf", "iat", "jti", "client_id", "scope", "gid", "cnf", "typ"]);

/** RFC 6749 scope-token characters. */
export const SCOPE_TOKEN_RE = /^[\x21\x23-\x5B\x5D-\x7E]+$/;
