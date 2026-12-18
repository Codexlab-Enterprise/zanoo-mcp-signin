# Production checklist

**Before going live:**

- [ ] `issuer`, resource URIs and the consent page are all **https**.
- [ ] The signing key lives in a secret store, not in the repo.
- [ ] A real store is used (Mongo, Redis or Postgres), with indexes/migrations run.
- [ ] The real client IP reaches the kit (trusted-proxy settings).
- [ ] `clients.cimd.allow` is limited to the clients you support, if you want that.
- [ ] `testing.autoApprove` is not set. It's refused when `NODE_ENV=production`, but don't rely on that.
- [ ] Your consent page:
  - checks the logged-in user before `approve`
  - shows `client.host` and the scopes
  - sends `X-Frame-Options: DENY` / `frame-ancestors 'none'`
- [ ] `hooks.onEvent` writes to your audit log; you alert on `refresh.reuse_detected` and `code.reuse_detected`.
- [ ] Your MCP server uses `createResourceServer` and answers 401 with `resource_metadata`.
- [ ] You decided whether you need instant cut-off on Disconnect (`isRevoked`).
- [ ] `auth.cleanup()` runs daily if DCR is on.
- [ ] `npx @zanoo/mcp-signin-testkit <issuer> --resource <mcp url>` passes against staging.
- [ ] You've signed in from ChatGPT, Claude and Claude Code against staging.

**Firewalls:** don't IP-allowlist the sign-in endpoints. OpenAI and Anthropic publish egress ranges but call them best-effort, and a WAF that blocks them breaks sign-in.
