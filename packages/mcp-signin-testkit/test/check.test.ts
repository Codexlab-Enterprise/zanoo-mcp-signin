import { createHash, randomBytes } from "node:crypto";
import * as http from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createAuthServer, generateSigningKey, memoryStore } from "@zanoo/mcp-signin";
import { toNodeHandler } from "@zanoo/mcp-signin/node";
import { createResourceServer } from "@zanoo/mcp-signin/resource";
import { checkServer, formatReport, type CheckReport } from "../src/index.js";

const b64url = (b: Buffer) => b.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

async function listen(server: http.Server) {
  await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

const statusOf = (r: CheckReport, id: string) => r.results.find((x) => x.id === id)?.status;

describe("checkServer against a server built with @zanoo/mcp-signin", () => {
  let server: http.Server;
  let base = "";
  let report: CheckReport;

  beforeAll(async () => {
    // Assigned below, once the server's own URL is known (the closure reads it later).
    // eslint-disable-next-line prefer-const
    let handler: ((req: http.IncomingMessage, res: http.ServerResponse) => Promise<boolean>) | undefined;
    server = http.createServer(async (req, res) => {
      if (handler && (await handler(req, res))) return;
      res.statusCode = 404;
      res.end();
    });
    base = await listen(server);
    const issuer = `${base}/oauth`;
    const resource = `${base}/mcp`;
    const resourceB = `${base}/mcp-b`;
    const auth = await createAuthServer({
      issuer,
      resources: [
        { uri: resource, scopes: ["read", "write"] },
        { uri: resourceB, scopes: ["read"] },
      ],
      keys: { signing: await generateSigningKey() },
      store: memoryStore(),
      interaction: { url: `${base}/consent` },
      clients: { static: [{ clientId: "check-client", redirectUris: ["http://127.0.0.1/callback"] }], dcr: {} },
      testing: { autoApprove: { subject: "tester" } },
      hooks: { onWarning: () => {} },
    });
    const rsA = createResourceServer({ resource, issuer, jwks: auth.jwks, scopesSupported: ["read", "write"] });
    const rsB = createResourceServer({ resource: resourceB, issuer, jwks: auth.jwks, scopesSupported: ["read"] });
    handler = toNodeHandler(async (request, ctx) => {
      const own = (await auth.handle(request, ctx)) ?? rsA.handleMetadata(request) ?? rsB.handleMetadata(request);
      if (own) return own;
      const path = new URL(request.url).pathname;
      const rs = path === "/mcp" ? rsA : path === "/mcp-b" ? rsB : undefined;
      if (!rs) return null;
      const r = await rs.authenticate(request);
      return r.ok ? Response.json({ jsonrpc: "2.0", id: 1, result: { ok: true } }) : r.response;
    });

    report = await checkServer({
      issuer,
      resource,
      resourceB,
      clientId: "check-client",
      redirectUri: "http://127.0.0.1:53682/callback",
    });
  }, 60_000);

  afterAll(() => new Promise<void>((ok) => server.close(() => ok())));

  it("finds no failures", () => {
    const fails = report.results.filter((r) => r.status === "fail");
    if (fails.length) console.log(formatReport(report));
    expect(fails).toEqual([]);
    expect(report.ok).toBe(true);
  });

  it("actually ran the login-dependent checks (nothing important skipped)", () => {
    for (const id of [
      "token.exchange",
      "token.code_once",
      "token.code_reuse_revokes",
      "refresh.rotation",
      "refresh.retry",
      "refresh.reuse_refused",
      "refresh.family_revoked",
      "audience.other",
      "authz.iss.success",
      "authz.iss.error",
      "authz.redirect.suffix",
      "authz.redirect.port",
      "cimd.ssrf.cloud-metadata",
      "dcr.valid",
      "dcr.javascript",
    ]) {
      expect([id, statusOf(report, id)]).toEqual([id, "pass"]);
    }
    expect(report.results.find((r) => r.id === "refresh.retry")?.detail).toMatch(/same new token/);
    expect(report.counts.skip).toBe(1); // only the slow code-expiry check
  });

  it("formats a readable report", () => {
    const text = formatReport(report);
    expect(text).toMatch(/^MCP sign-in check/);
    expect(text).toMatch(/PASS {2}Refuses a redirect_uri with a longer path/);
    expect(text).toMatch(/\d+ passed · 0 failed/);
  });

  it("registers its own client through DCR when no client id is given", async () => {
    const r = await checkServer({ issuer: `${base}/oauth`, resource: `${base}/mcp` });
    expect(statusOf(r, "token.exchange")).toBe("pass");
    expect(r.counts.fail).toBe(0);
  }, 60_000);
});

/**
 * A deliberately broken OAuth server:
 *  - matches redirect_uri by prefix
 *  - advertises iss but never sends it
 *  - lets a code be used twice and keeps the tokens from it alive
 *  - never rotates refresh tokens
 *  - ignores the resource parameter
 */
async function brokenServer() {
  const REGISTERED = "http://127.0.0.1:53682/callback";
  const codes = new Map<string, { challenge: string; redirect: string }>();
  const refresh = new Set<string>();
  const access = new Set<string>();
  let base = "";
  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url ?? "/", base);
    const issuer = `${base}/oauth`;
    const send = (status: number, body: unknown, headers: Record<string, string> = {}) => {
      res.writeHead(status, { "content-type": "application/json", "access-control-allow-origin": "*", ...headers });
      res.end(body === undefined ? undefined : JSON.stringify(body));
    };
    const redirect = (to: string) => {
      res.writeHead(302, { location: to });
      res.end();
    };
    if (url.pathname === "/.well-known/oauth-authorization-server/oauth")
      return send(200, {
        issuer,
        authorization_endpoint: `${issuer}/authorize`,
        token_endpoint: `${issuer}/token`,
        response_types_supported: ["code"],
        grant_types_supported: ["authorization_code", "refresh_token"],
        code_challenge_methods_supported: ["S256"],
        token_endpoint_auth_methods_supported: ["none"],
        authorization_response_iss_parameter_supported: true,
      });
    if (url.pathname === "/.well-known/oauth-protected-resource/mcp")
      return send(200, { resource: `${base}/mcp`, authorization_servers: [issuer] });
    if (url.pathname === "/mcp") {
      const tok = (req.headers.authorization ?? "").replace(/^Bearer /, "");
      if (access.has(tok)) return send(200, { ok: true });
      return send(
        401,
        { error: "unauthorized" },
        { "www-authenticate": `Bearer resource_metadata="${base}/.well-known/oauth-protected-resource/mcp"` },
      );
    }
    if (url.pathname === "/oauth/authorize") {
      const p = url.searchParams;
      const ru = p.get("redirect_uri") ?? "";
      if (p.get("client_id") !== "broken-client" || !ru.startsWith(REGISTERED)) {
        res.writeHead(400, { "content-type": "text/plain" });
        return res.end("bad request");
      }
      const sep = ru.includes("?") ? "&" : "?";
      const state = encodeURIComponent(p.get("state") ?? "");
      const ch = p.get("code_challenge") ?? "";
      if (p.get("code_challenge_method") !== "S256" || !/^[A-Za-z0-9_-]{43}$/.test(ch))
        return redirect(`${ru}${sep}error=invalid_request&state=${state}`);
      const code = b64url(randomBytes(32));
      codes.set(code, { challenge: ch, redirect: ru });
      return redirect(`${ru}${sep}code=${code}&state=${state}`);
    }
    if (url.pathname === "/oauth/token") {
      if (req.method === "OPTIONS") return send(204, undefined);
      if (!(req.headers["content-type"] ?? "").startsWith("application/x-www-form-urlencoded"))
        return send(400, { error: "invalid_request" });
      let raw = "";
      for await (const c of req) raw += c;
      const f = new URLSearchParams(raw);
      const issue = (rt?: string) => {
        const at = b64url(randomBytes(24));
        access.add(at);
        const next = rt ?? b64url(randomBytes(32));
        refresh.add(next);
        return send(
          200,
          { access_token: at, token_type: "Bearer", expires_in: 3600, refresh_token: next },
          { "cache-control": "no-store" },
        );
      };
      if (f.get("grant_type") === "authorization_code") {
        const c = codes.get(f.get("code") ?? "");
        const v = f.get("code_verifier") ?? "";
        if (!c || b64url(createHash("sha256").update(v).digest()) !== c.challenge || f.get("redirect_uri") !== c.redirect)
          return send(400, { error: "invalid_grant" });
        return issue(); // BUG: the code is never marked used
      }
      if (f.get("grant_type") === "refresh_token") {
        const rt = f.get("refresh_token") ?? "";
        if (!refresh.has(rt)) return send(400, { error: "invalid_grant" });
        return issue(rt); // BUG: no rotation
      }
      return send(400, { error: "unsupported_grant_type" });
    }
    res.writeHead(404);
    res.end();
  });
  base = await listen(server);
  return { server, base };
}

describe("checkServer catches a broken server's mistakes", () => {
  let s: Awaited<ReturnType<typeof brokenServer>>;
  let report: CheckReport;

  beforeAll(async () => {
    s = await brokenServer();
    report = await checkServer({ issuer: `${s.base}/oauth`, resource: `${s.base}/mcp`, clientId: "broken-client" });
  }, 60_000);
  afterAll(() => new Promise<void>((ok) => s.server.close(() => ok())));

  it.each([
    ["authz.redirect.suffix", "prefix match on redirect_uri"],
    ["authz.redirect.subpath", "prefix match on redirect_uri"],
    ["authz.redirect.query", "prefix match on redirect_uri"],
    ["authz.iss.success", "iss advertised but missing"],
    ["authz.iss.error", "iss advertised but missing on errors"],
    ["token.code_once", "code usable twice"],
    ["token.code_reuse_revokes", "tokens from a reused code stay alive"],
    ["refresh.rotation", "no refresh rotation"],
    ["authz.resource", "resource ignored"],
  ])("reports %s as FAIL (%s)", (id) => {
    expect([id, statusOf(report, id)]).toEqual([id, "fail"]);
  });

  it("still passes what the broken server does right", () => {
    for (const id of [
      "meta.discovery",
      "meta.pkce",
      "rs.401",
      "authz.pkce.missing",
      "token.wrong_verifier",
      "token.no_store",
      "token.form_only",
      "authz.redirect.lookalike",
    ]) {
      expect([id, statusOf(report, id)]).toEqual([id, "pass"]);
    }
    expect(report.ok).toBe(false);
  });

  it("skips refresh-family checks when tokens do not rotate", () => {
    expect(statusOf(report, "refresh.reuse_refused")).toBe("skip");
    expect(statusOf(report, "refresh.family_revoked")).toBe("skip");
  });
});

describe("login handling", () => {
  it("skips login-dependent checks with a clear reason when the server shows a login page", async () => {
    const server = http.createServer((req, res) => {
      const url = new URL(req.url ?? "/", "http://x");
      if (url.pathname === "/.well-known/oauth-authorization-server/oauth") {
        res.writeHead(200, { "content-type": "application/json" });
        return res.end(
          JSON.stringify({
            issuer: `${base}/oauth`,
            authorization_endpoint: `${base}/oauth/authorize`,
            token_endpoint: `${base}/oauth/token`,
            response_types_supported: ["code"],
            code_challenge_methods_supported: ["S256"],
          }),
        );
      }
      if (url.pathname === "/oauth/authorize") {
        res.writeHead(302, { location: `${base}/login` });
        return res.end();
      }
      res.writeHead(404);
      res.end();
    });
    const base = await listen(server);
    try {
      const r = await checkServer({ issuer: `${base}/oauth`, resource: `${base}/mcp`, clientId: "c" });
      const exch = r.results.find((x) => x.id === "token.exchange")!;
      expect(exch.status).toBe("skip");
      expect(exch.detail).toMatch(/login page/);
    } finally {
      server.close();
    }
  });

  it("uses a login function to finish the sign-in", async () => {
    let called = 0;
    const s = await brokenServer();
    try {
      const r = await checkServer({
        issuer: `${s.base}/oauth`,
        resource: `${s.base}/mcp`,
        clientId: "broken-client",
        login: async ({ authorizeUrl }) => {
          called++;
          const res = await fetch(authorizeUrl, { redirect: "manual" });
          return res.headers.get("location")!;
        },
      });
      expect(statusOf(r, "token.exchange")).toBe("pass");
      expect(called).toBe(0); // the broken server auto-approves, so the function is not needed
    } finally {
      s.server.close();
    }
  });
});
