# @zanoo/mcp-signin

**Sign-in for MCP servers, so ChatGPT, Claude and Claude Code can connect to your product. It keeps your own login and comes with safe defaults.**

You already have users and a login. To let them connect your product to ChatGPT or Claude, your MCP server needs an OAuth 2.1 sign-in in front of it. This kit is that sign-in:

- It runs the OAuth part (metadata, authorize, token, refresh, revoke).
- It hands the browser to **your** login and consent page.
- It gives your MCP server the token checks the MCP spec requires.

```sh
npm install @zanoo/mcp-signin
```

- **Bring your own login.** Your users stay in your database. The kit never sees passwords.
- **Works with ChatGPT, Claude, Claude Code and VS Code.** Client ID Metadata Documents are on by default, with tested presets.
- **Safe by default.**
  - PKCE S256 only, exact redirect matching, and `iss` on every response.
  - Refresh tokens rotate, and reusing one revokes the whole chain.
  - Client documents are fetched with DNS pinning and private addresses refused.
  - The audience is always checked.
- **Any framework.** The core runs on Web `Request`/`Response`, with adapters for Express, Fastify, Hono and plain `node:http`. It runs on Node 20.19+, Bun, Deno and Workers.
- **Any database.** Memory store built in. MongoDB, Redis and Postgres stores come as separate packages, and one test suite checks any store.
- **One dependency:** [`jose`](https://github.com/panva/jose).

## Quick start (Express)

```ts
import express from "express";
import { createAuthServer, memoryStore } from "@zanoo/mcp-signin";
import { toExpress } from "@zanoo/mcp-signin/express";
import { createResourceServer } from "@zanoo/mcp-signin/resource";

const auth = await createAuthServer({
  issuer: "https://api.example.com/oauth",
  resources: [{ uri: "https://mcp.example.com/mcp", scopes: ["notes.read", "notes.write"] }],
  keys: { signing: JSON.parse(process.env.SIGNIN_KEY!) }, // npx mcp-signin keys generate
  store: memoryStore(), // use @zanoo/mcp-signin-mongodb / -redis / -postgres in production
  interaction: { url: "https://app.example.com/connect" }, // your login + consent page
  presets: ["chatgpt", "claude", "claude-code"],
});

const app = express();
app.use(toExpress(auth.handle)); // before body parsers

// Your consent page: the user is already logged in to YOUR app here.
app.get("/connect", requireLogin, async (req, res) => {
  const it = await auth.interactions.get(String(req.query.interaction));
  if (!it) return res.status(400).send("This link has expired. Start again from the app.");
  res.setHeader("X-Frame-Options", "DENY");
  res.render("consent", { it }); // show it.client.name AND it.client.host, and it.scopes
});
app.post("/connect", requireLogin, express.urlencoded({ extended: false }), async (req, res) => {
  const id = String(req.body.interaction);
  const result =
    req.body.decision === "allow"
      ? await auth.interactions.approve(id, { subject: req.user.id, claims: { org: req.user.orgId } })
      : await auth.interactions.deny(id);
  res.redirect(result.redirectTo);
});
```

Your MCP server checks tokens with the resource helper:

```ts
const rs = createResourceServer({
  resource: "https://mcp.example.com/mcp",
  issuer: "https://api.example.com/oauth",
  scopesSupported: ["notes.read", "notes.write"],
});

mcpApp.use(toExpress(rs.handleMetadata)); // /.well-known/oauth-protected-resource/mcp
mcpApp.post("/mcp", async (req, res, next) => {
  const r = await rs.authenticate(toWebRequest(req), { scopes: ["notes.read"] });
  if (!r.ok) return sendWebResponse(res, r.response); // 401 with resource_metadata, or 403 insufficient_scope
  req.auth = rs.authInfo(r.auth); // the MCP TypeScript SDK's AuthInfo shape
  next();
});
```

## What happens during a sign-in

1. **ChatGPT calls your MCP server.** The resource helper answers 401 and points ChatGPT to the protected-resource metadata, which names your issuer.
2. **ChatGPT opens `/oauth/authorize`** with its client id (`https://chatgpt.com/oauth/client.json`). The kit:
   - downloads and checks that document
   - checks the redirect URI, PKCE, resource and scopes
   - sends the browser to **your** page with `?interaction=…`
3. **Your page shows who is asking and what they want.** The user presses **Allow**, and your backend calls `auth.interactions.approve()`.
4. **The kit sends the browser back to ChatGPT with a one-time code.** ChatGPT swaps the code (with its PKCE verifier) for an access token (1 h) and a refresh token (rotating).
5. **Your MCP server checks each call** with `rs.authenticate()`.

## Connected apps page

```ts
await auth.grants.list(user.id); // [{ id, clientId, clientName, scopes, lastUsedAt, … }]
await auth.grants.revoke(grantId); // disconnect: refresh tokens die now
```

Access tokens are JWTs and stay valid until they expire. To cut a disconnected app off instantly, pass `isRevoked` to `createResourceServer`:

```ts
createResourceServer({ …, isRevoked: async (claims) => !(await auth.grants.isActive(claims.gid)) });
```

## Options you'll most likely change

| Option                                     | Default           | Notes                                                                                   |
| ------------------------------------------ | ----------------- | --------------------------------------------------------------------------------------- |
| `clients.cimd.allow`                       | any public client | e.g. `allowOnly(["chatgpt", "claude", "claude-code"])` from `@zanoo/mcp-signin/presets` |
| `clients.dcr`                              | off               | Dynamic Client Registration is deprecated in MCP; turn it on only for older clients     |
| `clients.static`                           | none              | Your own apps, partners, MCP Inspector (`inspectorClient()`)                            |
| `tokens.accessTtl`                         | `1h`              | 5m–24h                                                                                  |
| `tokens.refreshTtl` / `refreshMaxLifetime` | `30d` / `90d`     | sliding, then a hard end                                                                |
| `tokens.refreshRetryWindow`                | `10s`             | a lost refresh answer can be retried once; `0` turns it off                             |
| `hooks.onEvent`                            | —                 | audit log: sign-ins, refreshes, reuse detected, revocations                             |
| `rateLimits`                               | sensible          | pass the real client IP from your framework                                             |

## Keys

```sh
npx mcp-signin keys generate          # ES256 private JWK, one line: store as a secret
npx mcp-signin keys generate --alg RS256
```

To rotate, put the new key in `keys.signing` and the old one in `keys.previous` until the old tokens have expired.

## Security

- [THREATS.md](../../THREATS.md) lists each attack, the rule that stops it and the test that proves it.
- Please report vulnerabilities privately; see [SECURITY.md](../../SECURITY.md).
- Check your own server (built with this kit or not) with the test kit:

```sh
npx @zanoo/mcp-signin-testkit https://api.example.com/oauth --resource https://mcp.example.com/mcp
```

## Not in v1

- Login itself
- OpenID Connect ID tokens
- DPoP
- device flow
- client_credentials
- `private_key_jwt` client authentication
- a built-in consent page (see the examples)

## Credits

We learned from:

- [node-oidc-provider](https://github.com/panva/node-oidc-provider)
- [Cloudflare's workers-oauth-provider](https://github.com/cloudflare/workers-oauth-provider)
- [Better Auth](https://better-auth.com)
- [mcp-sso](https://www.npmjs.com/package/mcp-sso)
- the [MCP TypeScript SDK](https://github.com/modelcontextprotocol/typescript-sdk)

Thank you.

MIT © Codexlab Enterprise (Zanoo)
