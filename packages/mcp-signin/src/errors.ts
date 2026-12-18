/** An OAuth error answer (RFC 6749 §5.2 and friends). */
export class OAuthError extends Error {
  constructor(
    public readonly error: string,
    public readonly description: string,
    public readonly status = 400,
    public readonly headers: Record<string, string> = {},
  ) {
    super(`${error}: ${description}`);
    this.name = "OAuthError";
  }
}

/** Wrong configuration given to createAuthServer / createResourceServer. */
export class ConfigError extends Error {
  constructor(message: string) {
    super(`mcp-signin config: ${message}`);
    this.name = "ConfigError";
  }
}

/** interactions.approve/deny called with an unknown, expired or already used interaction. */
export class InteractionError extends Error {
  constructor(
    public readonly code: "not_found" | "invalid_scopes" | "invalid_claims" | "invalid_subject",
    message: string,
  ) {
    super(message);
    this.name = "InteractionError";
  }
}
