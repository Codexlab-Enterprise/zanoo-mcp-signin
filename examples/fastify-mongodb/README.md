# Fastify + MongoDB

```sh
pnpm install && pnpm -r build
MONGODB_URL=mongodb://localhost:27017 \
SIGNING_KEY="$(npx mcp-signin keys generate)" \
DEMO_PASSWORD=change-me \
pnpm --filter example-fastify-mongodb start
```

Connect `http://localhost:3001/mcp` from Claude Code, VS Code or MCP Inspector (client id `mcp-inspector`).

The sign-in state lives in `mcp_signin_*` collections, so restarts and several instances work. `auth.cleanup()` runs daily to remove unused registered clients.
