# Examples

| Example                                  | Shows                                                                                                                                                                      |
| ---------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [express-own-login](express-own-login)   | Express, your own login with cookie sessions, a consent page with CSRF and anti-framing headers, a Connected apps page, and an MCP server (official SDK v2). Memory store. |
| [fastify-mongodb](fastify-mongodb)       | Fastify plugin, the MongoDB store, per-user MCP tools.                                                                                                                     |
| [hono-workers](hono-workers)             | Cloudflare Workers with Hono, the fetch-based CIMD fetcher plus `global_fetch_strictly_public`, the Postgres store through Hyperdrive.                                     |
| [conformance-server](conformance-server) | **Test only.** Auto-approves every sign-in so `mcp-signin-check` and the official MCP conformance suite can run. Never deploy it.                                          |

All examples print or use a signing key. Make a real one with `npx mcp-signin keys generate` and keep it secret.
