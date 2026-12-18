import * as http from "node:http";
import type { AddressInfo } from "node:net";
import express from "express";
import Fastify from "fastify";
import { Hono } from "hono";
import { describe, expect, it } from "vitest";
import { toExpress } from "../src/adapters/express.js";
import { fastifyMcpSignin } from "../src/adapters/fastify.js";
import { honoMcpSignin } from "../src/adapters/hono.js";
import { toNodeHandler } from "../src/adapters/node.js";
import { setup } from "./harness.js";

async function listen(server: http.Server) {
  await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

/** Signs in through a running server over real HTTP. */
async function flowOverHttp(base: string, h: Awaited<ReturnType<typeof setup>>) {
  const s = await h.signIn();
  const res = await fetch(`${base}/oauth/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code: s.code,
      code_verifier: s.verifier,
      redirect_uri: s.redirectUri,
      client_id: "local-app",
    }),
  });
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
}

describe("adapters", () => {
  it("Express: works even after body parsers ran; other routes untouched [T-ADP-1]", async () => {
    const h = await setup();
    const app = express();
    app.use(express.urlencoded({ extended: false }));
    app.use(express.json());
    app.use(toExpress(h.auth.handle));
    app.get("/hello", (_req, res) => void res.json({ hi: true }));
    const server = http.createServer(app);
    const base = await listen(server);
    try {
      const md = await fetch(`${base}/.well-known/oauth-authorization-server/oauth`);
      expect(md.status).toBe(200);
      const r = await flowOverHttp(base, h);
      expect(r.status).toBe(200);
      expect(r.body.access_token).toBeTruthy();
      expect(await (await fetch(`${base}/hello`)).json()).toEqual({ hi: true });
      // Repeated params survive the parser and are still refused.
      const dup = await fetch(`${base}/oauth/token`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: "grant_type=refresh_token&grant_type=authorization_code&client_id=local-app",
      });
      expect(dup.status).toBe(400);
    } finally {
      server.close();
    }
  });

  it("Express: authorize redirects to the consent page", async () => {
    const h = await setup();
    const app = express();
    app.use(toExpress(h.auth.handle));
    const server = http.createServer(app);
    const base = await listen(server);
    try {
      const a = await h.authorize();
      const res = await fetch(`${base}/oauth/authorize?${a.params}`, { redirect: "manual" });
      expect(res.status).toBe(302);
      expect(res.headers.get("location")).toContain("interaction=");
    } finally {
      server.close();
    }
  });

  it("Fastify: own scope for raw bodies; the app's JSON routes still parse [T-ADP-2]", async () => {
    const h = await setup();
    const app = Fastify();
    await app.register(fastifyMcpSignin(h.auth));
    app.post("/echo", async (req) => ({ got: req.body }));
    const base = await app.listen({ port: 0, host: "127.0.0.1" });
    try {
      const r = await flowOverHttp(base, h);
      expect(r.status).toBe(200);
      const echo = await fetch(`${base}/echo`, { method: "POST", headers: { "content-type": "application/json" }, body: '{"a":1}' });
      expect(await echo.json()).toEqual({ got: { a: 1 } });
      expect((await fetch(`${base}/oauth/jwks`)).status).toBe(200);
      expect((await fetch(`${base}/oauth/token`, { method: "OPTIONS" })).status).toBe(204);
    } finally {
      await app.close();
    }
  });

  it("Hono [T-ADP-3]", async () => {
    const h = await setup();
    const app = new Hono();
    app.use("*", honoMcpSignin(h.auth.handle));
    app.get("/hello", (c) => c.json({ hi: true }));
    const s = await h.signIn();
    const res = await app.request("/oauth/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: s.code,
        code_verifier: s.verifier,
        redirect_uri: s.redirectUri,
        client_id: "local-app",
      }).toString(),
    });
    expect(res.status).toBe(200);
    expect(await (await app.request("/hello")).json()).toEqual({ hi: true });
  });

  it("plain node:http", async () => {
    const h = await setup();
    const handler = toNodeHandler(h.auth.handle);
    const server = http.createServer(async (req, res) => {
      if (await handler(req, res)) return;
      res.statusCode = 404;
      res.end();
    });
    const base = await listen(server);
    try {
      expect((await flowOverHttp(base, h)).status).toBe(200);
      expect((await fetch(`${base}/nothing`)).status).toBe(404);
    } finally {
      server.close();
    }
  });
  it("Express: the app's own POST routes keep their bodies when the kit is mounted first [T-ADP-4]", async () => {
    const h = await setup();
    const app = express();
    app.use(toExpress(h.auth.handle)); // before the parsers
    app.post("/login", express.urlencoded({ extended: false }), (req, res) => void res.json(req.body));
    app.post("/upload", express.raw({ type: "*/*", limit: "1mb" }), (req, res) => void res.json({ bytes: (req.body as Buffer).length }));
    const server = http.createServer(app);
    const base = await listen(server);
    try {
      const login = await fetch(`${base}/login`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: "user=demo&pw=x",
      });
      expect(await login.json()).toEqual({ user: "demo", pw: "x" });
      const big = await fetch(`${base}/upload`, {
        method: "POST",
        headers: { "content-type": "application/octet-stream" },
        body: new Uint8Array(200_000),
      });
      expect(await big.json()).toEqual({ bytes: 200_000 });
      expect((await flowOverHttp(base, h)).status).toBe(200);
    } finally {
      server.close();
    }
  });

  it("node:http: other requests are not read, even when larger than the kit's 64 KB cap [T-ADP-4]", async () => {
    const h = await setup();
    const kit = toNodeHandler(h.auth.handle);
    const server = http.createServer(async (req, res) => {
      if (await kit(req, res)) return;
      let n = 0;
      for await (const c of req) n += (c as Buffer).length;
      res.end(String(n));
    });
    const base = await listen(server);
    try {
      const r = await fetch(`${base}/app/upload`, { method: "POST", body: new Uint8Array(200_000) });
      expect(r.status).toBe(200);
      expect(await r.text()).toBe("200000");
      expect((await flowOverHttp(base, h)).status).toBe(200);
    } finally {
      server.close();
    }
  });

  it("handlers carry their paths [T-ADP-4]", async () => {
    const h = await setup();
    expect(h.auth.handle.paths).toContain("/oauth/token");
    expect(h.auth.handle.paths).toContain("/.well-known/oauth-authorization-server/oauth");
  });
});
