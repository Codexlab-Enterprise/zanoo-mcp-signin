/**
 * Example: Fastify + MongoDB. The sign-in server and the MCP server run in one
 * process; tokens, grants and codes live in MongoDB so restarts and several
 * instances work.
 *
 * Run:  MONGODB_URL=mongodb://localhost:27017 SIGNING_KEY="$(npx mcp-signin keys generate)" \
 *       DEMO_PASSWORD=change-me pnpm --filter example-fastify-mongodb start
 *
 * The consent page here asks for a password. In your app, read your own
 * session instead and show who is signed in.
 */
import Fastify from "fastify";
import { MongoClient } from "mongodb";
import { McpServer } from "@modelcontextprotocol/server";
import { NodeStreamableHTTPServerTransport } from "@modelcontextprotocol/node";
import { z } from "zod";
import { createAuthServer } from "@zanoo/mcp-signin";
import { fastifyMcpSignin } from "@zanoo/mcp-signin/fastify";
import { toWebRequest } from "@zanoo/mcp-signin/node";
import { allowOnly, inspectorClient } from "@zanoo/mcp-signin/presets";
import { createResourceServer } from "@zanoo/mcp-signin/resource";
import { mongoStore } from "@zanoo/mcp-signin-mongodb";

const need = (name: string) => process.env[name] ?? (console.error(`Set ${name}`), process.exit(1));
const PORT = Number(process.env.PORT ?? 3001);
const BASE = (process.env.PUBLIC_URL ?? `http://localhost:${PORT}`).replace(/\/$/, "");
const DEMO_PASSWORD = need("DEMO_PASSWORD");

const mongo = await new MongoClient(need("MONGODB_URL")).connect();
const store = mongoStore({ db: mongo.db(process.env.MONGODB_DB ?? "mcp_demo") });
await store.ensureIndexes();

const auth = await createAuthServer({
  issuer: `${BASE}/oauth`,
  resources: [{ uri: `${BASE}/mcp`, name: "Tasks demo", scopes: ["tasks"] }],
  keys: { signing: JSON.parse(need("SIGNING_KEY")) },
  store,
  interaction: { url: `${BASE}/connect` },
  clients: { cimd: { allow: allowOnly(["chatgpt", "claude", "claude-code", "vscode"]) }, static: [inspectorClient()] },
});
const rs = createResourceServer({
  resource: `${BASE}/mcp`,
  issuer: `${BASE}/oauth`,
  jwks: auth.jwks,
  scopesSupported: ["tasks"],
  isRevoked: async (claims) => !(await auth.grants.isActive(String(claims.gid))), // disconnect works at once
});
setInterval(() => void auth.cleanup(), 24 * 3_600_000).unref();

const app = Fastify({ logger: true, trustProxy: process.env.TRUST_PROXY === "1" });

// The kit's routes and the resource metadata, each in its own plugin scope.
await app.register(fastifyMcpSignin(auth));
await app.register(fastifyMcpSignin(rs.handleMetadata));

app.addContentTypeParser("application/x-www-form-urlencoded", { parseAs: "string", bodyLimit: 8192 }, (_req, body, done) =>
  done(null, Object.fromEntries(new URLSearchParams(body as string))),
);

const esc = (v: unknown) =>
  String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
const SECURITY_HEADERS = {
  "content-type": "text/html; charset=utf-8",
  "cache-control": "no-store",
  "content-security-policy":
    "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https: http://localhost:* http://127.0.0.1:*; frame-ancestors 'none'",
  "x-frame-options": "DENY",
  "referrer-policy": "no-referrer",
};

app.get<{ Querystring: { interaction?: string } }>("/connect", async (req, reply) => {
  const id = req.query.interaction ?? "";
  const v = await auth.interactions.get(id);
  reply.headers(SECURITY_HEADERS);
  if (!v) return reply.code(400).send("<p>This link has expired. Start again from your app.</p>");
  const who = v.client.host ? `${esc(v.client.name ?? v.client.host)} (${esc(v.client.host)})` : esc(v.client.name ?? v.client.id);
  return reply.send(`<!doctype html><meta charset="utf-8"><title>Connect</title><body style="font:16px system-ui;max-width:32rem;margin:3rem auto">
<h1>Connect ${who}?</h1><p>It asks for: ${esc(v.scopes.join(", "))}. You will be sent to <b>${esc(v.redirectHost)}</b>.</p>
<form method="post"><input type="hidden" name="interaction" value="${esc(id)}">
<p><label>Password <input type="password" name="password"></label></p>
<button name="decision" value="allow">Allow</button> <button name="decision" value="deny">Cancel</button></form>`);
});

app.post<{ Body: Record<string, string> }>("/connect", async (req, reply) => {
  const { interaction = "", decision, password } = req.body ?? {};
  reply.headers(SECURITY_HEADERS);
  try {
    if (decision !== "allow") return reply.redirect((await auth.interactions.deny(interaction, { ip: req.ip })).redirectTo, 303);
    if (password !== DEMO_PASSWORD) return reply.code(401).send("<p>Wrong password. Go back and try again.</p>");
    return reply.redirect((await auth.interactions.approve(interaction, { subject: "demo-user" }, { ip: req.ip })).redirectTo, 303);
  } catch {
    return reply.code(400).send("<p>This link has expired or was already used. Start again from your app.</p>");
  }
});

const tasks = mongo.db(process.env.MONGODB_DB ?? "mcp_demo").collection<{ user: string; text: string; at: Date }>("tasks");

app.post("/mcp", async (req, reply) => {
  const result = await rs.authenticate(toWebRequest(req.raw), { scopes: ["tasks"] });
  if (!result.ok) {
    reply.code(result.response.status);
    result.response.headers.forEach((v, k) => void reply.header(k, v));
    return reply.send(await result.response.text());
  }
  const user = result.auth.subject;
  const server = new McpServer({ name: "tasks-demo", version: "1.0.0" });
  server.registerTool(
    "add_task",
    { description: "Add a task", inputSchema: z.object({ text: z.string().min(1).max(300) }) },
    async ({ text }) => {
      await tasks.insertOne({ user, text, at: new Date() });
      return { content: [{ type: "text", text: "Added." }] };
    },
  );
  server.registerTool("list_tasks", { description: "List your tasks", inputSchema: z.object({}) }, async () => {
    const list = await tasks.find({ user }).sort({ at: -1 }).limit(50).toArray();
    return { content: [{ type: "text", text: list.map((t) => `- ${t.text}`).join("\n") || "No tasks." }] };
  });
  const transport = new NodeStreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  reply.hijack();
  reply.raw.on("close", () => void server.close());
  await server.connect(transport);
  await transport.handleRequest(Object.assign(req.raw, { auth: rs.authInfo(result.auth) }), reply.raw, req.body);
});

await app.listen({ port: PORT, host: process.env.HOST ?? "127.0.0.1" });
