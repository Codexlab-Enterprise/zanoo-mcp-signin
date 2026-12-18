/**
 * Example: an MCP server on Express that signs people in with ITS OWN login.
 *
 * - /login              your login page (here: one demo user, cookie session)
 * - /connect            the consent page the kit sends people to
 * - /connected-apps     where people see and disconnect apps
 * - /mcp                the MCP server (official SDK v2), protected by the kit
 * - /oauth/...          the sign-in endpoints, answered by the kit
 *
 * Run:  pnpm --filter example-express-own-login start
 * Then: add http://localhost:3000/mcp in MCP Inspector, Claude Code
 *       (`claude mcp add --transport http demo http://localhost:3000/mcp`) or VS Code.
 * ChatGPT and claude.ai need a public https URL: set PUBLIC_URL.
 */
import { randomBytes, timingSafeEqual } from "node:crypto";
import express, { type Request as ExpressRequest, type Response as ExpressResponse } from "express";
import { createMcpExpressApp } from "@modelcontextprotocol/express";
import { NodeStreamableHTTPServerTransport } from "@modelcontextprotocol/node";
import { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
import { createAuthServer, generateSigningKey, memoryStore, type InteractionView } from "@zanoo/mcp-signin";
import { toExpress } from "@zanoo/mcp-signin/express";
import { toWebRequest } from "@zanoo/mcp-signin/node";
import { allowOnly, inspectorClient } from "@zanoo/mcp-signin/presets";
import { createResourceServer } from "@zanoo/mcp-signin/resource";

const PORT = Number(process.env.PORT ?? 3000);
const BASE = (process.env.PUBLIC_URL ?? `http://localhost:${PORT}`).replace(/\/$/, "");
const ISSUER = `${BASE}/oauth`;
const RESOURCE = `${BASE}/mcp`;
const SECURE_COOKIES = BASE.startsWith("https://");

// ---------------------------------------------------------------- your users
// A real app uses its own user table and password hashing. One demo user here.
const DEMO_USER = { id: "user_demo", login: "demo", name: "Demo User" };
const DEMO_PASSWORD = process.env.DEMO_PASSWORD ?? randomBytes(6).toString("base64url");

// ------------------------------------------------------------- sign-in server
if (!process.env.SIGNING_KEY)
  console.warn("SIGNING_KEY not set: using a throwaway key (tokens stop working on restart). Make one with: npx mcp-signin keys generate");
const auth = await createAuthServer({
  issuer: ISSUER,
  resources: [{ uri: RESOURCE, name: "Notes demo", scopes: ["notes:read", "notes:write"] }],
  keys: { signing: process.env.SIGNING_KEY ? JSON.parse(process.env.SIGNING_KEY) : await generateSigningKey() },
  store: memoryStore(), // use @zanoo/mcp-signin-mongodb / -redis / -postgres in production
  interaction: { url: `${BASE}/connect` },
  clients: {
    // ChatGPT, Claude, Claude Code and VS Code connect by URL (CIMD). Only these may connect.
    cimd: { allow: allowOnly(["chatgpt", "claude", "claude-code", "vscode"]) },
    // MCP Inspector has no hosted client document: give it a fixed client id.
    static: [inspectorClient()],
  },
  hooks: { onEvent: (e) => console.log("[signin]", e.type, e.clientId ?? "") },
});

const rs = createResourceServer({
  resource: RESOURCE,
  issuer: ISSUER,
  jwks: auth.jwks, // same process; a separate MCP server would use jwksUri: `${ISSUER}/jwks`
  scopesSupported: ["notes:read", "notes:write"],
  resourceName: "Notes demo",
  // "Disconnect" takes effect at once, not when the access token expires.
  // (One store read per request; leave it out to rely on short token lifetimes.)
  isRevoked: async (claims) => !(await auth.grants.isActive(String(claims.gid))),
});

// ------------------------------------------------------------ cookie sessions
interface Session {
  userId?: string;
  csrf: string;
}
const sessions = new Map<string, Session>();

function session(req: ExpressRequest, res: ExpressResponse): Session {
  const sid = /(?:^|;\s*)sid=([A-Za-z0-9_-]{43})/.exec(req.headers.cookie ?? "")?.[1];
  const found = sid ? sessions.get(sid) : undefined;
  if (found) return found;
  const id = randomBytes(32).toString("base64url");
  const fresh: Session = { csrf: randomBytes(32).toString("base64url") };
  sessions.set(id, fresh);
  res.setHeader("set-cookie", `sid=${id}; Path=/; HttpOnly; SameSite=Lax${SECURE_COOKIES ? "; Secure" : ""}`);
  return fresh;
}

function csrfOk(s: Session, sent: unknown): boolean {
  if (typeof sent !== "string") return false;
  const a = Buffer.from(sent),
    b = Buffer.from(s.csrf);
  return a.length === b.length && timingSafeEqual(a, b);
}

const esc = (v: unknown) =>
  String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);

function page(res: ExpressResponse, title: string, body: string, status = 200) {
  res.status(status).set({
    "content-type": "text/html; charset=utf-8",
    "cache-control": "no-store",
    // Consent pages must never load in a frame (clickjacking).
    "content-security-policy":
      "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https: http://localhost:* http://127.0.0.1:*; frame-ancestors 'none'",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
  }).send(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>${esc(title)}</title>
<style>body{font:16px system-ui;max-width:32rem;margin:3rem auto;padding:0 1rem}button{font:inherit;padding:.5rem 1rem;margin-right:.5rem}.muted{color:#666}li{margin:.4rem 0}</style>
<h1>${esc(title)}</h1>${body}`);
}

/** Only same-site paths after login (no open redirect). */
const safeNext = (v: unknown) =>
  typeof v === "string" && v.startsWith("/") && !v.startsWith("//") && !v.includes("\\") ? v : "/connected-apps";

// ------------------------------------------------------------------- the app
const app = createMcpExpressApp({
  host: process.env.HOST ?? "127.0.0.1",
  allowedHosts: [new URL(BASE).hostname, "localhost", "127.0.0.1"],
});
app.set("trust proxy", process.env.TRUST_PROXY === "1"); // only behind a proxy you control

// The kit's endpoints and the resource metadata document.
app.use(toExpress(auth.handle));
app.use(toExpress(rs.handleMetadata));

const form = express.urlencoded({ extended: false, limit: "8kb" });

app.get("/login", (req, res) => {
  const s = session(req, res);
  page(
    res,
    "Sign in",
    `<form method="post">
<input type="hidden" name="csrf" value="${esc(s.csrf)}"><input type="hidden" name="next" value="${esc(safeNext(req.query.next))}">
<p><label>User <input name="login" value="demo" autocomplete="username"></label></p>
<p><label>Password <input name="password" type="password" autocomplete="current-password"></label></p>
<button>Sign in</button></form>`,
  );
});

app.post("/login", form, (req, res) => {
  const s = session(req, res);
  if (!csrfOk(s, req.body.csrf)) return page(res, "Sign in", "<p>Form expired. Go back and try again.</p>", 400);
  if (req.body.login !== DEMO_USER.login || req.body.password !== DEMO_PASSWORD)
    return page(
      res,
      "Sign in",
      `<p>Wrong user or password.</p><p><a href="/login?next=${encodeURIComponent(safeNext(req.body.next))}">Try again</a></p>`,
      401,
    );
  s.userId = DEMO_USER.id;
  s.csrf = randomBytes(32).toString("base64url"); // new token after login
  res.redirect(303, safeNext(req.body.next));
});

function consentBody(v: InteractionView, id: string, csrf: string): string {
  const who = v.client.host
    ? `<b>${esc(v.client.name ?? v.client.host)}</b> <span class="muted">(${esc(v.client.host)})</span>`
    : `<b>${esc(v.client.name ?? v.client.id)}</b>`;
  const scopes = v.scopes
    .map((s) => `<li><label><input type="checkbox" name="scope" value="${esc(s)}" checked> ${esc(s)}</label></li>`)
    .join("");
  return `<p>${who} wants to use <b>${esc(v.resourceName ?? v.resource)}</b> as <b>${esc(DEMO_USER.name)}</b>.</p>
<p class="muted">After you allow it you will be sent to <b>${esc(v.redirectHost)}</b>.</p>
<form method="post"><input type="hidden" name="interaction" value="${esc(id)}"><input type="hidden" name="csrf" value="${esc(csrf)}">
<ul>${scopes}</ul>
<button name="decision" value="allow">Allow</button><button name="decision" value="deny">Cancel</button></form>`;
}

app.get("/connect", async (req, res) => {
  const s = session(req, res);
  const id = typeof req.query.interaction === "string" ? req.query.interaction : "";
  if (!s.userId) return res.redirect(303, `/login?next=${encodeURIComponent(`/connect?interaction=${id}`)}`);
  const view = await auth.interactions.get(id);
  if (!view) return page(res, "Link expired", "<p>This sign-in link has expired. Start again from your app.</p>", 400);
  page(res, "Connect an app", consentBody(view, id, s.csrf));
});

app.post("/connect", form, async (req, res) => {
  const s = session(req, res);
  if (!s.userId) return page(res, "Signed out", "<p>Sign in and start again from your app.</p>", 401);
  if (!csrfOk(s, req.body.csrf)) return page(res, "Form expired", "<p>Start again from your app.</p>", 400);
  const id = String(req.body.interaction ?? "");
  const scopes = ([] as string[]).concat(req.body.scope ?? []);
  try {
    const { redirectTo } =
      req.body.decision === "allow"
        ? await auth.interactions.approve(id, { subject: s.userId, scopes }, { ip: req.ip })
        : await auth.interactions.deny(id, { ip: req.ip });
    res.redirect(303, redirectTo);
  } catch {
    page(res, "Link expired", "<p>This sign-in link has expired or was already used. Start again from your app.</p>", 400);
  }
});

app.get("/connected-apps", async (req, res) => {
  const s = session(req, res);
  if (!s.userId) return res.redirect(303, "/login?next=/connected-apps");
  const grants = await auth.grants.list(s.userId);
  const rows = grants
    .map(
      (
        g,
      ) => `<li><b>${esc(g.clientName ?? g.clientId)}</b> <span class="muted">${esc(g.scopes.join(", "))} · since ${new Date(g.createdAt).toLocaleDateString()}</span>
<form method="post" action="/connected-apps/revoke" style="display:inline"><input type="hidden" name="csrf" value="${esc(s.csrf)}"><input type="hidden" name="grant" value="${esc(g.id)}"><button>Disconnect</button></form></li>`,
    )
    .join("");
  page(res, "Connected apps", grants.length ? `<ul>${rows}</ul>` : "<p>No apps connected.</p>");
});

app.post("/connected-apps/revoke", form, async (req, res) => {
  const s = session(req, res);
  if (!s.userId || !csrfOk(s, req.body.csrf)) return page(res, "Form expired", "<p>Reload and try again.</p>", 400);
  const grant = await auth.grants.get(String(req.body.grant ?? ""));
  if (grant?.subject === s.userId) await auth.grants.revoke(grant.id, "user");
  res.redirect(303, "/connected-apps");
});

// ------------------------------------------------------------------ MCP server
const notes = new Map<string, string[]>(); // per user

function mcpServer(): McpServer {
  const server = new McpServer({ name: "notes-demo", version: "1.0.0" });
  server.registerTool("list_notes", { description: "List your notes", inputSchema: z.object({}) }, async (_args, ctx) => {
    const user = String(ctx.http?.authInfo?.extra?.subject ?? "");
    return { content: [{ type: "text", text: (notes.get(user) ?? []).join("\n") || "No notes yet." }] };
  });
  server.registerTool(
    "add_note",
    { description: "Add a note", inputSchema: z.object({ text: z.string().min(1).max(500) }) },
    async ({ text }, ctx) => {
      const info = ctx.http?.authInfo;
      if (!info?.scopes.includes("notes:write"))
        return { isError: true, content: [{ type: "text", text: "This app was not allowed to write notes." }] };
      const user = String(info.extra?.subject ?? "");
      notes.set(user, [...(notes.get(user) ?? []), text]);
      return { content: [{ type: "text", text: "Saved." }] };
    },
  );
  return server;
}

app.post("/mcp", async (req, res) => {
  const result = await rs.authenticate(toWebRequest(req), { scopes: ["notes:read"] });
  if (!result.ok) {
    result.response.headers.forEach((v, k) => res.setHeader(k, v));
    return res.status(result.response.status).send(await result.response.text());
  }
  (req as ExpressRequest & { auth?: unknown }).auth = rs.authInfo(result.auth);
  const server = mcpServer();
  const transport = new NodeStreamableHTTPServerTransport({ sessionIdGenerator: undefined }); // stateless
  res.on("close", () => void server.close());
  await server.connect(transport);
  await transport.handleRequest(req, res, req.body);
});
app.all("/mcp", (_req, res) => res.status(405).set("allow", "POST").end());

app.listen(PORT, process.env.HOST ?? "127.0.0.1", () => {
  console.log(`MCP server: ${RESOURCE}`);
  console.log(`Sign in as "demo" with password: ${DEMO_PASSWORD}`);
});
