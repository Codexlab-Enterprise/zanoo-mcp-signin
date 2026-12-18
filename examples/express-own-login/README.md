# Express with your own login

```sh
pnpm install && pnpm -r build
pnpm --filter example-express-own-login start
```

It prints the demo password. Then connect:

- **Claude Code:** `claude mcp add --transport http notes http://localhost:3000/mcp`, then `/mcp` to sign in.
- **VS Code:** add `http://localhost:3000/mcp` as an HTTP MCP server.
- **MCP Inspector:** `npx @modelcontextprotocol/inspector`, URL `http://localhost:3000/mcp`, client id `mcp-inspector`.
- **ChatGPT / claude.ai** need a public https address. Put the app behind one (a tunnel is fine for testing), set `PUBLIC_URL=https://…` and `HOST=0.0.0.0`, and add `PUBLIC_URL/mcp` as a connector.

Pages: `/login`, `/connect` (consent), `/connected-apps` (disconnect).

What to copy into your app:

- Check **your** session on `/connect`; if nobody is signed in, send them to your login and back.
- Show `client.host` next to the client's name: the name is self-asserted, the host is not.
- Keep the CSRF token and the `frame-ancestors 'none'` / `X-Frame-Options: DENY` headers on the consent page.
- Use a database store and a fixed `SIGNING_KEY` in production.
