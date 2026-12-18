# Connect ChatGPT, Claude, Claude Code and VS Code

The kit's default metadata already has what each client needs. Pass `presets` to get start-up warnings if you change something that would stop one of them signing in.

```ts
createAuthServer({ …, presets: ["chatgpt", "claude", "claude-code", "vscode"] })
```

To allow **only** these clients:

```ts
import { allowOnly } from "@zanoo/mcp-signin/presets";
clients: {
  cimd: {
    allow: allowOnly(["chatgpt", "claude", "claude-code"]);
  }
}
```

| Client        | Client id (live, 2026-12-19)                          | Returns to                                                          | Notes                                                                                                                                                                                               |
| ------------- | ----------------------------------------------------- | ------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| ChatGPT       | `https://chatgpt.com/oauth/client.json`               | `https://chatgpt.com/connector_platform_oauth_redirect`             | Uses these stable values only when the server sends `iss` (the kit does). Its document prefers `private_key_jwt` but allows `none`, which the kit uses.                                             |
| Claude        | `https://claude.ai/oauth/mcp-oauth-client-metadata`   | `https://claude.ai/api/mcp/auth_callback`                           | Uses CIMD only if metadata has `client_id_metadata_document_supported` **and** `none` (the kit has both). Needs a real 401 from your MCP server. Uses only the first `authorization_servers` entry. |
| Claude Code   | `https://claude.ai/oauth/claude-code-client-metadata` | `http://localhost/callback`, `http://127.0.0.1/callback` (any port) | The kit ignores the port for loopback addresses.                                                                                                                                                    |
| VS Code       | `https://vscode.dev/oauth/client-metadata.json`       | `http://127.0.0.1:33418/`, `https://vscode.dev/redirect`            |                                                                                                                                                                                                     |
| MCP Inspector | none (no hosted document)                             | `http://localhost:6274/oauth/callback`                              | Add `inspectorClient()` to `clients.static` for local testing.                                                                                                                                      |

## Testing with the real clients

1. **Deploy to a public HTTPS URL.** ChatGPT and Claude must reach your server, and the server must reach their client documents.
2. **ChatGPT:** Settings → Apps → developer mode → add your MCP server URL.
3. **Claude:** Settings → Connectors → Add custom connector → your MCP server URL.
4. **Claude Code:** `claude mcp add --transport http my-server https://mcp.example.com/mcp`, then `/mcp` to sign in.
5. **Check the outcome.** Watch `hooks.onEvent`. You should see `authorize.started` → `consent.approved` → `token.issued`, and later `refresh.rotated`.

## When a client can't connect

| You see                                      | Likely cause                                                                                                                  |
| -------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| Error page "This app can't connect"          | CIMD download failed (check `cimd.failed` / `cimd.blocked` events), or `allow` refused it                                     |
| Client says it can't find the sign-in server | Your MCP server must answer 401 with `WWW-Authenticate: Bearer resource_metadata="…"`, and the metadata must name your issuer |
| Works in the browser, refresh fails later    | Check `refresh.reuse_detected` events: a client or proxy may be sending the same refresh token twice outside the 10 s window  |
