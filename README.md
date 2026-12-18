# MCP Sign-in Kit

**Open-source OAuth 2.1 sign-in for MCP servers.** It lets ChatGPT, Claude, Claude Code and other MCP clients sign your users in, keeps your own login, and comes with safe defaults.

Built and used in production by [Zanoo](https://zanoo.in) for "Zanoo in ChatGPT and Claude". MIT licensed.

| Package                                                      | What it is                                                                                                             |
| ------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------- |
| [`@zanoo/mcp-signin`](packages/mcp-signin)                   | Sign-in server, MCP resource helpers, client presets, Express / Fastify / Hono / node adapters, memory store           |
| [`@zanoo/mcp-signin-mongodb`](packages/mcp-signin-mongodb)   | MongoDB store                                                                                                          |
| [`@zanoo/mcp-signin-redis`](packages/mcp-signin-redis)       | Redis store                                                                                                            |
| [`@zanoo/mcp-signin-postgres`](packages/mcp-signin-postgres) | Postgres store (works with `pg` and PGlite)                                                                            |
| [`@zanoo/mcp-signin-testkit`](packages/mcp-signin-testkit)   | `mcp-signin-check`: checks **any** MCP sign-in server for the mistakes that matter, and a conformance suite for stores |

**Start here:** [packages/mcp-signin/README.md](packages/mcp-signin/README.md). Then see the [docs](docs/) and [examples](examples/).

## Why this exists

The official MCP TypeScript SDK now only checks tokens. Its sign-in server is deprecated, with advice to use a dedicated library. The options so far were:

- tied to one platform (Cloudflare Workers)
- tied to one framework (Express)
- a full identity system that takes over your users
- small projects with risky defaults: refresh tokens that stay valid after use, and client documents fetched without SSRF protection

This kit puts the safe choices in by default. Every rule is in [THREATS.md](THREATS.md), each tied to a test.

## Security

- [THREATS.md](THREATS.md): the threat model; CI checks every rule has a test.
- [SECURITY.md](SECURITY.md): report vulnerabilities privately.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). We use the DCO (`git commit -s`).
