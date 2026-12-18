/**
 * Example: MCP server + sign-in on Cloudflare Workers with Hono.
 *
 * Workers differences from Node:
 * - No Node DNS, so CIMD documents are fetched with createFetchFetcher(), and the
 *   `global_fetch_strictly_public` compatibility flag (wrangler.toml) makes the
 *   platform refuse private addresses. That flag is REQUIRED.
 * - Isolates do not share memory, so the store must be a database. Here: Postgres
 *   through Hyperdrive with @zanoo/mcp-signin-postgres. Run migrate() once from
 *   your machine (see README).
 * - Secrets (SIGNING_KEY, DEMO_PASSWORD) come from `wrangler secret put`.
 */
import { Hono } from "hono";
import { McpServer, WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/server";
import { Client } from "pg";
import { z } from "zod";
import { createAuthServer, createFetchFetcher, type AuthServer } from "@zanoo/mcp-signin";
import { honoMcpSignin } from "@zanoo/mcp-signin/hono";
import { allowOnly } from "@zanoo/mcp-signin/presets";
import { createResourceServer, type ResourceServer } from "@zanoo/mcp-signin/resource";
import { postgresStore, type Query } from "@zanoo/mcp-signin-postgres";

interface Env {
  PUBLIC_URL: string;
  SIGNING_KEY: string; // JWK JSON from `npx mcp-signin keys generate`
  DEMO_PASSWORD: string;
  HYPERDRIVE: { connectionString: string };
}

// Hyperdrive pools the real connections, so one short-lived client per query is cheap.
function hyperdriveQuery(env: Env): Query {
  return async (text, params) => {
    const client = new Client({ connectionString: env.HYPERDRIVE.connectionString });
    await client.connect();
    try {
      return await client.query(text, params);
    } finally {
      await client.end();
    }
  };
}

let cached: Promise<{ auth: AuthServer; rs: ResourceServer }> | undefined;
function setup(env: Env) {
  cached ??= (async () => {
    const base = env.PUBLIC_URL.replace(/\/$/, "");
    const auth = await createAuthServer({
      issuer: `${base}/oauth`,
      resources: [{ uri: `${base}/mcp`, name: "Echo demo", scopes: ["echo"] }],
      keys: { signing: JSON.parse(env.SIGNING_KEY) },
      store: postgresStore({ query: hyperdriveQuery(env) }),
      interaction: { url: `${base}/connect` },
      clients: { cimd: { allow: allowOnly(["chatgpt", "claude", "claude-code", "vscode"]), fetcher: createFetchFetcher() } },
    });
    const rs = createResourceServer({ resource: `${base}/mcp`, issuer: `${base}/oauth`, jwks: auth.jwks, scopesSupported: ["echo"] });
    return { auth, rs };
  })().catch((e) => {
    cached = undefined; // try again on the next request
    throw e;
  });
  return cached;
}

const esc = (v: unknown) =>
  String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
const html = (body: string, status = 200) =>
  new Response(
    `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Connect</title><body style="font:16px system-ui;max-width:32rem;margin:3rem auto">${body}`,
    {
      status,
      headers: {
        "content-type": "text/html; charset=utf-8",
        "cache-control": "no-store",
        "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https:; frame-ancestors 'none'",
        "x-frame-options": "DENY",
        "referrer-policy": "no-referrer",
      },
    },
  );

const app = new Hono<{ Bindings: Env }>();

// The kit's endpoints and the resource metadata.
app.use("*", async (c, next) => {
  const { auth, rs } = await setup(c.env);
  return honoMcpSignin(async (req, hc) => (await auth.handle(req, hc)) ?? rs.handleMetadata(req))(c, next);
});

// Demo consent: one password stands in for your real login. In your app, check
// your own session here and show who is signed in.
app.get("/connect", async (c) => {
  const { auth } = await setup(c.env);
  const id = c.req.query("interaction") ?? "";
  const v = await auth.interactions.get(id);
  if (!v) return html("<p>This link has expired. Start again from your app.</p>", 400);
  const who = v.client.host ? `${esc(v.client.name ?? v.client.host)} (${esc(v.client.host)})` : esc(v.client.name ?? v.client.id);
  return html(`<h1>Connect ${who}?</h1><p>It asks for: ${esc(v.scopes.join(", "))}. You will be sent to <b>${esc(v.redirectHost)}</b>.</p>
<form method="post"><input type="hidden" name="interaction" value="${esc(id)}">
<p><label>Password <input type="password" name="password"></label></p>
<button name="decision" value="allow">Allow</button> <button name="decision" value="deny">Cancel</button></form>`);
});

app.post("/connect", async (c) => {
  const { auth } = await setup(c.env);
  const form = await c.req.formData();
  const id = String(form.get("interaction") ?? "");
  const ip = c.req.header("cf-connecting-ip");
  try {
    if (form.get("decision") !== "allow") return c.redirect((await auth.interactions.deny(id, { ip })).redirectTo, 303);
    if (form.get("password") !== c.env.DEMO_PASSWORD) return html("<p>Wrong password. Go back and try again.</p>", 401);
    return c.redirect((await auth.interactions.approve(id, { subject: "demo-user" }, { ip })).redirectTo, 303);
  } catch {
    return html("<p>This link has expired or was already used. Start again from your app.</p>", 400);
  }
});

app.post("/mcp", async (c) => {
  const { rs } = await setup(c.env);
  const result = await rs.authenticate(c.req.raw, { scopes: ["echo"] });
  if (!result.ok) return result.response;
  const server = new McpServer({ name: "echo-demo", version: "1.0.0" });
  server.registerTool(
    "echo",
    { description: "Echo text back", inputSchema: z.object({ text: z.string().max(500) }) },
    async ({ text }, ctx) => ({
      content: [{ type: "text", text: `${String(ctx.http?.authInfo?.extra?.subject)} said: ${text}` }],
    }),
  );
  const transport = new WebStandardStreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  await server.connect(transport);
  return transport.handleRequest(c.req.raw, { authInfo: rs.authInfo(result.auth) });
});
app.all("/mcp", (c) => c.body(null, 405, { allow: "POST" }));

export default app;
