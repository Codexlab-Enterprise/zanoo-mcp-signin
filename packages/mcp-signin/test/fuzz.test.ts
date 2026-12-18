/**
 * Fuzz tests for the parsers that see attacker-controlled input. A fixed seed
 * keeps failures reproducible; set MCP_SIGNIN_FUZZ_SEED and
 * MCP_SIGNIN_FUZZ_RUNS to explore further.
 */
import { describe, expect, it } from "vitest";
import { OAuthError } from "../src/errors.js";
import { readForm } from "../src/http.js";
import { checkRedirectUri, redirectMatches } from "../src/urls.js";
import { CimdError, cimdUrlProblem, parseCimdDocument } from "../src/cimd/index.js";
import { isBlockedAddress } from "../src/cimd/address.js";
import { verifyPkce } from "../src/crypto.js";

const SEED = Number(process.env.MCP_SIGNIN_FUZZ_SEED ?? 20261219);
const RUNS = Number(process.env.MCP_SIGNIN_FUZZ_RUNS ?? 3000);

/** mulberry32: small, seeded, good enough for test inputs. */
function rng(seed: number) {
  let a = seed >>> 0;
  const next = () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const int = (n: number) => Math.floor(next() * n);
  const pick = <T>(xs: readonly T[]): T => xs[int(xs.length)]!;
  return { next, int, pick };
}

// Characters that often break URL handling.
const NASTY = [
  "/",
  "\\",
  "@",
  ":",
  "?",
  "#",
  "%",
  "%2f",
  "%2F",
  "%00",
  "%0a",
  ".",
  "..",
  "/..",
  "/./",
  "//",
  "&",
  "=",
  ";",
  " ",
  "\t",
  "\n",
  "\u0000",
  "\u200b",
  "ｅ",
  "İ",
  "A",
  "z",
  "0",
  "9",
  "-",
  "_",
  "~",
  "[",
  "]",
  "!",
  "$",
  "'",
  "(",
  ")",
  "*",
  "+",
  ",",
  "example.com",
  "evil.com",
  "localhost",
  "127.0.0.1",
  "[::1]",
  ":443",
  ":80",
  ":8080",
];

function mutate(r: ReturnType<typeof rng>, s: string): string {
  let out = s;
  const steps = 1 + r.int(3);
  for (let i = 0; i < steps; i++) {
    const at = r.int(out.length + 1);
    switch (r.int(5)) {
      case 0: // insert
        out = out.slice(0, at) + r.pick(NASTY) + out.slice(at);
        break;
      case 1: // delete one char
        out = out.slice(0, at) + out.slice(at + 1);
        break;
      case 2: // change case of one char
        out = out.slice(0, at) + (out[at] ?? "").toUpperCase() + out.slice(at + 1);
        break;
      case 3: // append
        out += r.pick(NASTY);
        break;
      default: // replace one char
        out = out.slice(0, at) + r.pick(NASTY) + out.slice(at + 1);
    }
  }
  return out;
}

const REGISTERED_HTTPS = [
  "https://chatgpt.com/connector_platform_oauth_redirect",
  "https://claude.ai/api/mcp/auth_callback",
  "https://app.example.com/cb?x=1",
];
const REGISTERED_LOOPBACK = ["http://localhost/callback", "http://127.0.0.1/callback", "http://[::1]/cb", "http://127.0.0.1:33418/"];

describe("fuzz: redirect URI matching [T-FUZZ-1]", () => {
  it("an https redirect URI matches only itself, character for character", () => {
    const r = rng(SEED);
    for (let i = 0; i < RUNS; i++) {
      const reg = r.pick(REGISTERED_HTTPS);
      const req = mutate(r, reg);
      expect(redirectMatches(reg, req), `${reg} vs ${JSON.stringify(req)}`).toBe(req === reg);
    }
  });

  it("a loopback redirect URI matches only on another port, nothing else", () => {
    const r = rng(SEED + 1);
    for (let i = 0; i < RUNS; i++) {
      const reg = r.pick(REGISTERED_LOOPBACK);
      const req = mutate(r, reg);
      if (!redirectMatches(reg, req) || req === reg) continue;
      const a = new URL(reg);
      const b = new URL(req);
      expect(b.protocol, req).toBe("http:");
      expect(b.hostname, req).toBe(a.hostname);
      expect(b.pathname, req).toBe(a.pathname);
      expect(b.search, req).toBe(a.search);
      expect(b.username + b.password + b.hash, req).toBe("");
      expect(req.includes("#"), req).toBe(false);
    }
  });

  it("checkRedirectUri never throws and only accepts https or loopback http without fragments or credentials", () => {
    const r = rng(SEED + 2);
    for (let i = 0; i < RUNS; i++) {
      const s = mutate(r, r.pick([...REGISTERED_HTTPS, ...REGISTERED_LOOPBACK, "javascript:alert(1)", "data:text/html,x"]));
      const problem = checkRedirectUri(s);
      if (problem !== null) continue;
      const u = new URL(s);
      expect(["https:", "http:"], s).toContain(u.protocol);
      if (u.protocol === "http:") expect(["localhost", "127.0.0.1", "[::1]"], s).toContain(u.hostname);
      expect(u.username + u.password + u.hash, s).toBe("");
      expect(s.includes("#"), s).toBe(false);
    }
  });
});

describe("fuzz: CIMD client ids and documents [T-FUZZ-2]", () => {
  it("an accepted client id is a normalised https URL with a path and no query, fragment or credentials", () => {
    const r = rng(SEED + 3);
    const seeds = ["https://chatgpt.com/oauth/client.json", "https://claude.ai/oauth/mcp-oauth-client-metadata", "https://a.example/x"];
    for (let i = 0; i < RUNS; i++) {
      const id = mutate(r, r.pick(seeds));
      if (cimdUrlProblem(id) !== null) continue;
      const u = new URL(id);
      expect(u.protocol, id).toBe("https:");
      expect(u.href, id).toBe(id);
      expect(u.port, id).toBe("");
      expect(u.pathname.length > 1, id).toBe(true);
      expect(u.search + u.hash + u.username + u.password, id).toBe("");
    }
  });

  it("parseCimdDocument only ever throws CimdError, whatever the document", () => {
    const r = rng(SEED + 4);
    const id = "https://client.example/meta.json";
    const values: unknown[] = [
      null,
      0,
      -1,
      1e309,
      "",
      "x",
      true,
      [],
      {},
      ["https://client.example/cb"],
      { a: 1 },
      "none",
      "authorization_code",
    ];
    const keys = [
      "client_id",
      "client_name",
      "redirect_uris",
      "token_endpoint_auth_method",
      "grant_types",
      "response_types",
      "scope",
      "logo_uri",
      "client_uri",
      "__proto__",
      "constructor",
    ];
    for (let i = 0; i < RUNS; i++) {
      const doc: Record<string, unknown> = r.next() < 0.7 ? { client_id: id, redirect_uris: ["https://client.example/cb"] } : {};
      for (let k = 0, n = r.int(5); k < n; k++) doc[r.pick(keys)] = r.pick(values);
      try {
        const c = parseCimdDocument(id, r.next() < 0.05 ? r.pick(values) : doc);
        expect(c.redirectUris.length).toBeGreaterThan(0);
      } catch (e) {
        expect(e, JSON.stringify(doc)).toBeInstanceOf(CimdError);
      }
    }
  });
});

describe("fuzz: blocked addresses [T-FUZZ-3]", () => {
  const ip4 = (r: ReturnType<typeof rng>) => [r.int(256), r.int(256), r.int(256), r.int(256)];
  const privateV4 = (o: number[]) => {
    const [a, b] = o as [number, number];
    return (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      a >= 224 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127)
    );
  };

  it("never throws on arbitrary strings", () => {
    const r = rng(SEED + 5);
    for (let i = 0; i < RUNS; i++)
      expect(typeof isBlockedAddress(mutate(r, r.pick(["127.0.0.1", "::1", "::ffff:10.0.0.1", "8.8.8.8", "fe80::1"])))).toBe("boolean");
  });

  it("private, loopback, link-local, CGNAT and multicast IPv4 are blocked, also when written as IPv4-mapped IPv6", () => {
    const r = rng(SEED + 6);
    for (let i = 0; i < RUNS; i++) {
      const o = ip4(r);
      if (!privateV4(o)) continue;
      const v4 = o.join(".");
      expect(isBlockedAddress(v4), v4).toBe(true);
      expect(isBlockedAddress(`::ffff:${v4}`), `::ffff:${v4}`).toBe(true);
    }
  });

  it("an IPv4-mapped IPv6 address gets the same answer as the IPv4 address", () => {
    const r = rng(SEED + 7);
    for (let i = 0; i < RUNS; i++) {
      const v4 = ip4(r).join(".");
      expect(isBlockedAddress(`::ffff:${v4}`), v4).toBe(isBlockedAddress(v4));
    }
  });
});

describe("fuzz: request bodies and PKCE [T-FUZZ-4]", () => {
  it("readForm returns a map or throws OAuthError, and refuses repeated parameters", async () => {
    const r = rng(SEED + 8);
    const parts = [
      "grant_type=authorization_code",
      "code=abc",
      "a=1",
      "a=2",
      "=",
      "&",
      "%",
      "%zz",
      "x",
      "redirect_uri=https%3A%2F%2Fa",
      "+",
      "%00",
      "é",
    ];
    for (let i = 0; i < RUNS / 3; i++) {
      const body = Array.from({ length: r.int(6) }, () => r.pick(parts)).join(r.pick(["&", "", "&&"]));
      const req = new Request("http://x/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body });
      try {
        const m = await readForm(req);
        const keys = [...new URLSearchParams(body).keys()];
        expect(new Set(keys).size, body).toBe(keys.length);
        expect(m.size, body).toBe(keys.length);
      } catch (e) {
        expect(e, body).toBeInstanceOf(OAuthError);
      }
    }
  });

  it("verifyPkce never throws and accepts nothing but the right verifier", async () => {
    const r = rng(SEED + 9);
    const challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"; // RFC 7636 appendix B
    const good = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    expect(await verifyPkce(good, challenge)).toBe(true);
    for (let i = 0; i < RUNS / 3; i++) {
      const v = mutate(r, good);
      if (v === good) continue;
      expect(await verifyPkce(v, challenge), v).toBe(false);
    }
  });
});
