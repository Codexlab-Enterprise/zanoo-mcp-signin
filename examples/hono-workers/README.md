# Cloudflare Workers + Hono + Postgres (Hyperdrive)

1. Create a Postgres database and a Hyperdrive config for it; put its id in `wrangler.toml`.
2. Create the tables once: `DATABASE_URL=postgres://… pnpm --filter example-hono-workers migrate`
3. Secrets:
   ```sh
   npx mcp-signin keys generate | npx wrangler secret put SIGNING_KEY
   npx wrangler secret put DEMO_PASSWORD
   ```
4. Set `PUBLIC_URL` in `wrangler.toml` to your workers.dev or custom domain, then `pnpm --filter example-hono-workers deploy`.

**Keep `global_fetch_strictly_public` in `compatibility_flags`.** Workers have no DNS API, so the kit cannot check where a client's metadata URL points; that flag makes Cloudflare refuse private and internal addresses.

Memory stores do not work on Workers: each isolate has its own memory.
