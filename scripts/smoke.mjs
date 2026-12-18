// Runs the BUILT package (dist) through a sign-in on the current Node version (ESM).
import { createAuthServer, generateSigningKey, memoryStore } from "../packages/mcp-signin/dist/index.js";
import { createResourceServer } from "../packages/mcp-signin/dist/resource/index.js";
import { createHash, randomBytes } from "node:crypto";

const b64 = (b) => b.toString("base64url");
const auth = await createAuthServer({
  issuer: "https://auth.example.com/oauth",
  resources: [{ uri: "https://mcp.example.com/mcp", scopes: ["read"] }],
  keys: { signing: await generateSigningKey() },
  store: memoryStore(),
  interaction: { url: "https://app.example.com/connect" },
  clients: { cimd: false, static: [{ clientId: "smoke", redirectUris: ["http://127.0.0.1/cb"] }] },
  hooks: { onWarning() {} },
});
const verifier = b64(randomBytes(32));
const challenge = b64(createHash("sha256").update(verifier).digest());
const q = new URLSearchParams({
  response_type: "code",
  client_id: "smoke",
  redirect_uri: "http://127.0.0.1:1/cb",
  code_challenge: challenge,
  code_challenge_method: "S256",
  resource: "https://mcp.example.com/mcp",
});
const a = await auth.handle(new Request(`https://auth.example.com/oauth/authorize?${q}`));
const id = new URL(a.headers.get("location")).searchParams.get("interaction");
const { redirectTo } = await auth.interactions.approve(id, { subject: "u" });
const code = new URL(redirectTo).searchParams.get("code");
const t = await auth.handle(
  new Request("https://auth.example.com/oauth/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      code_verifier: verifier,
      redirect_uri: "http://127.0.0.1:1/cb",
      client_id: "smoke",
    }),
  }),
);
const body = await t.json();
const rs = createResourceServer({ resource: "https://mcp.example.com/mcp", issuer: "https://auth.example.com/oauth", jwks: auth.jwks });
const r = await rs.authenticate(new Request("https://mcp.example.com/mcp", { headers: { authorization: `Bearer ${body.access_token}` } }));
if (!r.ok) throw new Error("smoke (ESM) failed");
console.log(`ESM smoke ok on Node ${process.versions.node}`);
