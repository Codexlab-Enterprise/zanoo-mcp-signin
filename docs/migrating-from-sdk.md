# Migrating from the MCP SDK's `mcpAuthRouter`

The MCP TypeScript SDK v2 moved its authorization-server helpers to `@modelcontextprotocol/server-legacy/auth` and froze them.

| SDK (legacy)                                          | This kit                                                          |
| ----------------------------------------------------- | ----------------------------------------------------------------- |
| `mcpAuthRouter({ provider, issuerUrl })`              | `createAuthServer({ issuer, … })` + `toExpress(auth.handle)`      |
| `OAuthServerProvider.authorize()` rendering your page | `interaction.url` + `interactions.get/approve/deny`               |
| `OAuthRegisteredClientsStore`                         | static clients, CIMD (default) or DCR (opt-in)                    |
| You store codes and tokens                            | the store does it, with atomic single use                         |
| `requireBearerAuth({ verifier })`                     | `createResourceServer().authenticate()` (audience always checked) |
| `mcpAuthMetadataRouter`                               | `rs.handleMetadata`                                               |

**Behaviour that changes:**

- **DCR is off by default.** Turn it on with `clients.dcr: {}` if old clients need it.
- **Refresh tokens rotate, and reuse revokes the chain.** Clients that keep using an old refresh token will be signed out.
- **`plain` PKCE is refused.**
