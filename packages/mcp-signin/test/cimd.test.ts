import * as http from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { CimdError, createFetchFetcher, isBlockedAddress, isCimdClientId, parseCimdDocument } from "../src/index.js";
import { cimdUrlProblem } from "../src/cimd/index.js";
import { createNodeFetcher } from "../src/cimd/node.js";
import { CHATGPT, chatgptDoc, setup } from "./harness.js";

describe("which client ids are CIMD URLs [T-CIMD-1]", () => {
  it.each([
    ["https://chatgpt.com/oauth/client.json", true],
    ["https://claude.ai/oauth/mcp-oauth-client-metadata", true],
    ["http://chatgpt.com/oauth/client.json", false],
    ["https://chatgpt.com:8443/client.json", false],
    ["https://chatgpt.com/", false],
    ["https://chatgpt.com", false],
    ["https://chatgpt.com/client.json?x=1", false],
    ["https://chatgpt.com/client.json#x", false],
    ["https://user:pw@chatgpt.com/client.json", false],
    ["https://chatgpt.com/a/../client.json", false],
    ["https://chatgpt.com/a/%2e%2e/client.json", false],
    ["https://ChatGPT.com/client.json", false],
    ["not a url", false],
  ])("%s → %s", (id, ok) => {
    expect(isCimdClientId(id)).toBe(ok);
    if (!ok) expect(cimdUrlProblem(id)).toBeTruthy();
  });
});

describe("document checks [T-CIMD-2]", () => {
  it("accepts ChatGPT's live document (prefers private_key_jwt, supports none)", () => {
    expect(parseCimdDocument(CHATGPT, chatgptDoc)).toMatchObject({ name: "ChatGPT", redirectUris: chatgptDoc.redirect_uris });
  });
  it("accepts Claude Code's loopback document", () => {
    const id = "https://claude.ai/oauth/claude-code-client-metadata";
    const doc = {
      client_id: id,
      client_name: "Claude Code",
      redirect_uris: ["http://localhost/callback", "http://127.0.0.1/callback"],
      token_endpoint_auth_method: "none",
      grant_types: ["authorization_code", "refresh_token"],
    };
    expect(parseCimdDocument(id, doc).redirectUris).toHaveLength(2);
  });
  it.each([
    ["client_id differs", { ...chatgptDoc, client_id: "https://evil.test/client.json" }],
    ["no redirect_uris", { ...chatgptDoc, redirect_uris: [] }],
    ["javascript redirect", { ...chatgptDoc, redirect_uris: ["javascript:alert(1)"] }],
    ["http non-loopback redirect", { ...chatgptDoc, redirect_uris: ["http://chatgpt.com/cb"] }],
    ["private_key_jwt only", { ...chatgptDoc, token_endpoint_auth_methods_supported: ["private_key_jwt"] }],
    ["no authorization_code grant", { ...chatgptDoc, grant_types: ["refresh_token"] }],
    ["not an object", ["x"]],
    ["too many redirects", { ...chatgptDoc, redirect_uris: Array.from({ length: 21 }, (_, i) => `https://chatgpt.com/cb${i}`) }],
  ])("refuses: %s", (_n, doc) => {
    expect(() => parseCimdDocument(CHATGPT, doc)).toThrow(CimdError);
  });
  it("drops a non-https logo and an over-long name instead of trusting them", () => {
    const c = parseCimdDocument(CHATGPT, { ...chatgptDoc, logo_uri: "http://x/logo.png", client_name: "x".repeat(201) });
    expect(c.logoUri).toBeUndefined();
    expect(c.name).toBeUndefined();
  });
});

describe("address rule (SSRF) [T-SSRF-1]", () => {
  it.each([
    ["127.0.0.1", true],
    ["127.255.0.9", true],
    ["10.1.2.3", true],
    ["172.16.0.1", true],
    ["172.31.255.255", true],
    ["172.32.0.1", false],
    ["192.168.1.1", true],
    ["169.254.169.254", true],
    ["100.64.0.1", true],
    ["0.0.0.0", true],
    ["224.0.0.1", true],
    ["255.255.255.255", true],
    ["198.18.0.1", true],
    ["8.8.8.8", false],
    ["104.18.32.47", false],
    ["::", true],
    ["::1", true],
    ["[::1]", true],
    ["::ffff:127.0.0.1", true],
    ["::ffff:7f00:1", true],
    ["::ffff:8.8.8.8", false],
    ["::127.0.0.1", true],
    ["fe80::1", true],
    ["fe80::1%en0", true],
    ["fc00::1", true],
    ["fd00:ec2::254", true],
    ["2001:db8::1", true],
    ["2001::1", true],
    ["64:ff9b::7f00:1", true],
    ["2002:7f00:1::1", true],
    ["ff02::1", true],
    ["2606:4700:4700::1111", false],
    ["2a00:1450:4001:80b::200e", false],
    ["not-an-ip", true],
    ["1.2.3", true],
    ["1.2.3.256", true],
    ["1:2:3:4:5:6:7:8:9", true],
  ])("%s blocked=%s", (ip, blocked) => {
    expect(isBlockedAddress(ip)).toBe(blocked);
  });
});

describe("Node fetcher (pinned DNS, no redirects, caps) [T-SSRF-2]", () => {
  let server: http.Server;
  let port = 0;
  const routes: Record<string, (res: http.ServerResponse) => void> = {
    "/ok.json": (res) => {
      res.writeHead(200, { "content-type": "application/json", "cache-control": "max-age=3600" });
      res.end(JSON.stringify({ hello: "world" }));
    },
    "/redirect.json": (res) => {
      res.writeHead(302, { location: "http://169.254.169.254/latest/meta-data" });
      res.end();
    },
    "/big.json": (res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(`{"x":"${"a".repeat(6000)}"}`);
    },
    "/big-declared.json": (res) => {
      res.writeHead(200, { "content-type": "application/json", "content-length": "999999" });
      res.end("{}");
    },
    "/slow.json": (res) => {
      setTimeout(() => {
        res.writeHead(200, { "content-type": "application/json" });
        res.end("{}");
      }, 1500);
    },
    "/html": (res) => {
      res.writeHead(200, { "content-type": "text/html" });
      res.end("<html>");
    },
    "/badjson": (res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end("{nope");
    },
  };

  beforeAll(async () => {
    server = http.createServer((req, res) => {
      const r = routes[req.url ?? ""];
      if (r) r(res);
      else {
        res.writeHead(404);
        res.end();
      }
    });
    await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
    port = (server.address() as AddressInfo).port;
  });
  afterAll(() => new Promise<void>((ok) => server.close(() => ok())));

  /** A fetcher that resolves every name to the local test server and allows loopback (tests only). */
  const local = (o: { timeoutMs?: number } = {}) =>
    createNodeFetcher({
      resolve: async () => [{ address: "127.0.0.1", family: 4 }],
      isBlocked: () => false,
      request: http.request as never,
      protocol: "http:",
      port,
      ...o,
    });

  it("downloads JSON and reads max-age", async () => {
    expect(await local()(new URL("https://client.example/ok.json"))).toEqual({ body: { hello: "world" }, maxAgeSeconds: 3600 });
  });
  it.each([
    ["/redirect.json", "redirect"],
    ["/big.json", "too_large"],
    ["/big-declared.json", "too_large"],
    ["/html", "bad_content_type"],
    ["/badjson", "bad_json"],
    ["/missing", "bad_status"],
  ])("%s → %s", async (path, reason) => {
    await expect(local()(new URL(`https://client.example${path}`))).rejects.toMatchObject({ reason });
  });
  it("gives up when slow", async () => {
    await expect(local({ timeoutMs: 300 })(new URL("https://client.example/slow.json"))).rejects.toMatchObject({ reason: "timeout" });
  });
  it("refuses before connecting when ANY resolved address is private (rebinding mix)", async () => {
    let connected = false;
    const f = createNodeFetcher({
      resolve: async () => [
        { address: "93.184.216.34", family: 4 },
        { address: "10.0.0.5", family: 4 },
      ],
      request: ((...args: unknown[]) => {
        connected = true;
        return (http.request as (...a: unknown[]) => http.ClientRequest)(...args);
      }) as never,
    });
    await expect(f(new URL("https://rebind.example/client.json"))).rejects.toMatchObject({ reason: "blocked_address" });
    expect(connected).toBe(false);
  });
  it("refuses private IP literals and names that resolve to loopback (real rule)", async () => {
    const f = createNodeFetcher({ resolve: async () => [{ address: "127.0.0.1", family: 4 }] });
    await expect(f(new URL("https://localtest.example/c.json"))).rejects.toMatchObject({ reason: "blocked_address" });
    await expect(createNodeFetcher()(new URL("https://10.0.0.1/c.json"))).rejects.toMatchObject({ reason: "blocked_address" });
    await expect(createNodeFetcher()(new URL("https://[::1]/c.json"))).rejects.toMatchObject({ reason: "blocked_address" });
  });
  it("connects to the address it checked, not a new lookup (pinning)", async () => {
    let lookups = 0;
    const f = createNodeFetcher({
      resolve: async () => {
        lookups++;
        return [{ address: "127.0.0.1", family: 4 }];
      },
      isBlocked: () => false,
      request: http.request as never,
      protocol: "http:",
      port,
    });
    await f(new URL("https://pinned.example/ok.json"));
    expect(lookups).toBe(1);
  });
});

describe("fetch() fetcher [T-SSRF-3]", () => {
  const fake = (res: Response) => (async () => res) as unknown as typeof fetch;
  it("refuses local names and private IP literals without fetching", async () => {
    let called = false;
    const f = createFetchFetcher({
      fetch: (async () => {
        called = true;
        return new Response("{}");
      }) as unknown as typeof fetch,
    });
    for (const u of ["https://localhost/c.json", "https://x.internal/c.json", "https://10.0.0.1/c.json", "https://[fd00::1]/c.json"])
      await expect(f(new URL(u))).rejects.toMatchObject({ reason: "blocked_address" });
    expect(called).toBe(false);
  });
  it("does not follow redirects and caps size", async () => {
    await expect(
      createFetchFetcher({ fetch: fake(new Response(null, { status: 301, headers: { location: "/x" } })) })(
        new URL("https://a.example/c.json"),
      ),
    ).rejects.toMatchObject({ reason: "redirect" });
    await expect(
      createFetchFetcher({ fetch: fake(new Response("x".repeat(6000), { headers: { "content-type": "application/json" } })) })(
        new URL("https://a.example/c.json"),
      ),
    ).rejects.toMatchObject({ reason: "too_large" });
    expect(
      await createFetchFetcher({
        fetch: fake(new Response('{"a":1}', { headers: { "content-type": "application/json", "cache-control": "max-age=60" } })),
      })(new URL("https://a.example/c.json")),
    ).toEqual({ body: { a: 1 }, maxAgeSeconds: 60 });
  });
  it("asks fetch not to follow redirects", async () => {
    let init: RequestInit | undefined;
    await createFetchFetcher({
      fetch: (async (_u: URL, i: RequestInit) => {
        init = i;
        return new Response("{}", { headers: { "content-type": "application/json" } });
      }) as unknown as typeof fetch,
    })(new URL("https://a.example/c.json"));
    expect(init?.redirect).toBe("manual");
  });
});

describe("CIMD in the server [T-CIMD-3]", () => {
  const chatgpt = { client_id: CHATGPT, redirect_uri: "https://chatgpt.com/connector_platform_oauth_redirect" };

  it("ChatGPT signs in end to end with its real document", async () => {
    const h = await setup();
    const t = await h.tokens(chatgpt);
    expect(h.decode(t.access_token).claims.client_id).toBe(CHATGPT);
    expect(h.fetchCalls).toEqual([CHATGPT]); // cached between authorize, approve and token
  });

  it("an allow rule keeps other apps out", async () => {
    const { allowOnly } = await import("../src/presets/index.js");
    const h = await setup({ clients: { cimd: { allow: allowOnly(["claude"]), fetcher: async () => ({ body: chatgptDoc }) } } });
    const a = await h.authorize(chatgpt);
    expect(a.res.status).toBe(400);
    expect(h.events.some((e) => e.type === "cimd.blocked" && e.reason === "not_allowed")).toBe(true);
  });

  it("a document that fails to load shows an error page", async () => {
    const h = await setup();
    const a = await h.authorize({ client_id: "https://unknown.example/client.json", redirect_uri: "https://unknown.example/cb" });
    expect(a.res.status).toBe(400);
    expect(a.res.headers.get("location")).toBeNull();
  });

  it("keeps working through the client's outage with the last good copy (stale-if-error)", async () => {
    const h = await setup();
    await h.authorize(chatgpt);
    h.tick(20 * 60_000); // past fresh (10 min), within stale (24 h)
    h.fetchFail.on = true;
    const a = await h.authorize(chatgpt);
    expect(a.interaction).toBeTruthy();
    expect(h.events.some((e) => e.type === "cimd.failed" && /cached/.test(e.reason ?? ""))).toBe(true);
    h.tick(25 * 3_600_000);
    expect((await h.authorize(chatgpt)).res.status).toBe(400);
  });

  it("does not cache an invalid document", async () => {
    const h = await setup();
    h.docs.set(CHATGPT, { ...chatgptDoc, client_id: "https://evil.test/x.json" });
    expect((await h.authorize(chatgpt)).res.status).toBe(400);
    h.docs.set(CHATGPT, chatgptDoc);
    expect((await h.authorize(chatgpt)).interaction).toBeTruthy();
  });

  it("rate limits document downloads per host", async () => {
    const h = await setup({ rateLimits: { cimdHost: { limit: 2, window: "1m" } } });
    for (let i = 0; i < 2; i++) {
      h.docs.set(`https://many.example/c${i}.json`, {
        client_id: `https://many.example/c${i}.json`,
        redirect_uris: ["https://many.example/cb"],
      });
      expect(
        (await h.authorize({ client_id: `https://many.example/c${i}.json`, redirect_uri: "https://many.example/cb" })).interaction,
      ).toBeTruthy();
    }
    h.docs.set("https://many.example/c9.json", { client_id: "https://many.example/c9.json", redirect_uris: ["https://many.example/cb"] });
    expect((await h.authorize({ client_id: "https://many.example/c9.json", redirect_uri: "https://many.example/cb" })).res.status).toBe(
      400,
    );
  });

  it("CIMD clients are public: a secret is refused", async () => {
    const h = await setup();
    const s = await h.signIn(chatgpt);
    expect((await h.exchange(s, { client_secret: "x" })).status).toBe(401);
  });

  it("CIMD off: https client ids are unknown", async () => {
    const h = await setup({ clients: { cimd: false, static: [] } });
    expect((await h.authorize(chatgpt)).res.status).toBe(400);
    expect(
      ((await (await h.call("/.well-known/oauth-authorization-server/oauth")).json()) as Record<string, unknown>)
        .client_id_metadata_document_supported,
    ).toBe(false);
  });
});
