export type CheckStatus = "pass" | "fail" | "skip" | "warn";

export type CheckArea = "metadata" | "authorize" | "cimd" | "token" | "refresh" | "audience" | "cors" | "dcr";

export interface CheckResult {
  /** Stable id, e.g. "authz.redirect.suffix". */
  id: string;
  area: CheckArea;
  title: string;
  status: CheckStatus;
  /** What was seen. */
  detail: string;
  /** Where the rule comes from. */
  rfc: string;
  /** How to fix it (for fail / warn). */
  fix: string;
}

/**
 * Drives a real login for servers that show a login page.
 * Receives the authorize URL and the redirect URI the checker uses; must
 * return the final URL the browser lands on (the redirect URI with ?code=…).
 */
export type LoginFn = (input: { authorizeUrl: string; redirectUri: string }) => Promise<string>;

export interface CheckOptions {
  /** The sign-in server's issuer, exactly as in its metadata. */
  issuer: string;
  /** The MCP server URL (protected resource), exactly as users enter it. */
  resource: string;
  /** A client that can sign in. If missing and the server offers registration, the checker registers one. */
  clientId?: string;
  /** Secret for a confidential client (sent with HTTP Basic). */
  clientSecret?: string;
  /** Redirect URI registered for the client. Default http://127.0.0.1:53682/callback. */
  redirectUri?: string;
  /** Scope to ask for. Default: none (server default). */
  scope?: string;
  /** A second resource on the same issuer; a token for `resource` must be refused there. */
  resourceB?: string;
  /** Run the registration (DCR) checks even if metadata does not list it. */
  dcr?: boolean;
  /** Login for servers that do not auto-approve (a function, or a path to an ESM module exporting one as default). */
  login?: LoginFn | string;
  /** Run checks that wait (code expiry: ~65 s). */
  slow?: boolean;
  /** Per-request time limit, ms. Default 10000. */
  timeoutMs?: number;
  /** fetch to use (tests). */
  fetch?: typeof fetch;
}

export interface CheckReport {
  issuer: string;
  resource: string;
  startedAt: string;
  durationMs: number;
  results: CheckResult[];
  counts: Record<CheckStatus, number>;
  ok: boolean;
}
