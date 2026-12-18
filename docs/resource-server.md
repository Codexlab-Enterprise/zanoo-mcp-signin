# The MCP server side

```ts
import { createResourceServer } from "@zanoo/mcp-signin/resource";

const rs = createResourceServer({
  resource: "https://mcp.example.com/mcp", // exactly what users type
  issuer: "https://api.example.com/oauth",
  scopesSupported: ["notes.read", "notes.write"],
  // Optional instant cut-off on Disconnect (one store read per request):
  // isRevoked: async (claims) => !(await auth.grants.isActive(String(claims.gid))),
});
```

| You need                               | Call                                                                                            |
| -------------------------------------- | ----------------------------------------------------------------------------------------------- |
| Protected-resource metadata (RFC 9728) | `rs.handleMetadata(request)` at `rs.metadataPath` (`/.well-known/oauth-protected-resource/mcp`) |
| Check a request                        | `const r = await rs.authenticate(request, { scopes: ["notes.read"] })`                          |
| Not signed in / bad token              | `r.response` is a 401 with `WWW-Authenticate: Bearer resource_metadata="…"`                     |
| Missing scope                          | `r.response` is a 403 with `error="insufficient_scope"` and the scopes needed                   |
| MCP SDK `authInfo`                     | `rs.authInfo(r.auth)`                                                                           |
| A tool needs more access mid-session   | `return rs.insufficientScope(["notes.write"])`                                                  |

**The audience check can't be turned off.** A token made for another server is refused, even if it's otherwise valid. This is what stops a malicious server from replaying tokens.
