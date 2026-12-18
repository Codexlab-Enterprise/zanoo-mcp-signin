// The CommonJS build loads and creates a server on the current Node version.
const { createAuthServer, generateSigningKey, memoryStore } = require("../packages/mcp-signin/dist/index.cjs");
const { createResourceServer } = require("../packages/mcp-signin/dist/resource/index.cjs");
(async () => {
  const auth = await createAuthServer({
    issuer: "https://auth.example.com/oauth",
    resources: [{ uri: "https://mcp.example.com/mcp", scopes: ["read"] }],
    keys: { signing: await generateSigningKey() },
    store: memoryStore(),
    interaction: { url: "https://app.example.com/connect" },
    clients: { cimd: false },
    hooks: { onWarning() {} },
  });
  const md = await auth.handle(new Request("https://auth.example.com/.well-known/oauth-authorization-server/oauth"));
  if (md.status !== 200) throw new Error("smoke (CJS) failed");
  createResourceServer({ resource: "https://mcp.example.com/mcp", issuer: "https://auth.example.com/oauth", jwks: auth.jwks });
  console.log(`CJS smoke ok on Node ${process.versions.node}`);
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
