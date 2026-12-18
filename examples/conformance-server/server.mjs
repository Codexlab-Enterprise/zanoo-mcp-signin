// TEST ONLY. Auto-approves every sign-in as "conformance-user" so the official
// MCP conformance suite and mcp-signin-check can run without a browser.
// The kit refuses testing.autoApprove when NODE_ENV=production.
import * as http from "node:http";
import { createAuthServer, generateSigningKey, memoryStore } from "@zanoo/mcp-signin";
import { toNodeHandler, sendWebResponse, toWebRequest } from "@zanoo/mcp-signin/node";
import { createResourceServer } from "@zanoo/mcp-signin/resource";

const PORT = Number(process.env.PORT ?? 4100);
const BASE = `http://127.0.0.1:${PORT}`;
const RESOURCE = `${BASE}/mcp`;
const RESOURCE_B = `${BASE}/mcp-b`; // a second resource: a token for one must fail at the other

const auth = await createAuthServer({
  issuer: `${BASE}/oauth`,
  resources: [
    { uri: RESOURCE, scopes: ["read", "write"] },
    { uri: RESOURCE_B, scopes: ["read"] },
  ],
  keys: { signing: await generateSigningKey() },
  store: memoryStore(),
  interaction: { url: `${BASE}/consent` },
  clients: {
    static: [{ clientId: "conformance", name: "Conformance", redirectUris: ["http://127.0.0.1/callback", "http://localhost/callback"] }],
  },
  testing: { autoApprove: { subject: "conformance-user" } },
  rateLimits: { authorize: { limit: 10_000, window: "1m" }, token: { limit: 10_000, window: "1m" } },
  hooks: { onWarning() {} },
});
const rs = createResourceServer({ resource: RESOURCE, issuer: `${BASE}/oauth`, jwks: auth.jwks, scopesSupported: ["read", "write"] });
const rsB = createResourceServer({ resource: RESOURCE_B, issuer: `${BASE}/oauth`, jwks: auth.jwks, scopesSupported: ["read"] });

const authHandler = toNodeHandler(auth.handle);
const metaHandlers = [toNodeHandler(rs.handleMetadata), toNodeHandler(rsB.handleMetadata)];

http
  .createServer(async (req, res) => {
    if (await authHandler(req, res)) return;
    for (const h of metaHandlers) if (await h(req, res)) return;
    const path = (req.url ?? "").split("?")[0];
    const target = path === "/mcp" ? rs : path === "/mcp-b" ? rsB : null;
    if (target) {
      const r = await target.authenticate(toWebRequest(req));
      if (!r.ok) return sendWebResponse(res, r.response);
      res.setHeader("content-type", "application/json");
      return res.end(JSON.stringify({ jsonrpc: "2.0", id: null, result: { user: r.auth.subject } }));
    }
    res.statusCode = 404;
    res.end();
  })
  .listen(PORT, "127.0.0.1", () => console.log(`conformance server on ${BASE} (TEST ONLY)`));
