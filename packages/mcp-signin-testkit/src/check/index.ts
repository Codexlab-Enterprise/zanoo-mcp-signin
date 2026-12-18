/**
 * Black-box checks for any MCP sign-in (OAuth 2.1) server, over HTTP.
 * Nothing here needs the server to be built with @zanoo/mcp-signin.
 */

import { pathToFileURL } from "node:url";
import { resolve as resolvePath } from "node:path";
import { FORM, errorOf, form, isLoopback, makeHttp, parseUrl, pkce, randomString, wellKnown, type Res } from "./http.js";
import type { CheckArea, CheckOptions, CheckReport, CheckResult, CheckStatus, LoginFn } from "./types.js";

export type { CheckArea, CheckOptions, CheckReport, CheckResult, CheckStatus, LoginFn } from "./types.js";

const DEFAULT_REDIRECT = "http://127.0.0.1:53682/callback";
const UNKNOWN_RESOURCE = "https://unknown-resource.invalid/mcp";

type Md = Record<string, unknown>;

interface Tokens {
  access_token?: string;
  refresh_token?: string;
  token_type?: string;
}

interface LoginOk {
  ok: true;
  code: string;
  verifier: string;
  state: string;
  final: URL;
}
type LoginResult = LoginOk | { ok: false; reason: string };

async function loadLogin(login: CheckOptions["login"]): Promise<LoginFn | undefined> {
  if (!login) return undefined;
  if (typeof login === "function") return login;
  const mod = (await import(pathToFileURL(resolvePath(login)).href)) as { default?: unknown };
  if (typeof mod.default !== "function") throw new Error(`${login} must export a default async function`);
  return mod.default as LoginFn;
}

/** Same place: scheme, host and path (port ignored for loopback, as RFC 8252 allows). */
function sameTarget(location: string, redirectUri: string): boolean {
  const a = parseUrl(location);
  const b = parseUrl(redirectUri);
  if (!a || !b) return false;
  const host = (u: URL) => (isLoopback(u) ? u.hostname : u.host);
  return a.protocol === b.protocol && host(a) === host(b) && a.pathname === b.pathname;
}

export async function checkServer(o: CheckOptions): Promise<CheckReport> {
  const t0 = Date.now();
  const http = makeHttp(o.fetch ?? globalThis.fetch, o.timeoutMs ?? 10_000);
  const issuer = o.issuer.replace(/\/$/, "");
  const redirectUri = o.redirectUri ?? DEFAULT_REDIRECT;
  const results: CheckResult[] = [];

  const check = (id: string, area: CheckArea, title: string, rfc: string, fix: string) => {
    const push = (status: CheckStatus) => (detail: string) => void results.push({ id, area, title, status, detail, rfc, fix });
    return { pass: push("pass"), fail: push("fail"), warn: push("warn"), skip: push("skip") };
  };

  // ── Metadata ──────────────────────────────────────────────────────────────
  let md: Md | undefined;
  let mdUrl: string | undefined;
  {
    const c = check(
      "meta.discovery",
      "metadata",
      "Server metadata can be found",
      "RFC 8414 §3",
      "Serve metadata at /.well-known/oauth-authorization-server inserted before the issuer's path.",
    );
    const urls = [
      wellKnown(issuer, "oauth-authorization-server"),
      `${issuer}/.well-known/oauth-authorization-server`,
      wellKnown(issuer, "openid-configuration"),
      `${issuer}/.well-known/openid-configuration`,
    ].filter((u, i, a) => a.indexOf(u) === i);
    for (const [i, u] of urls.entries()) {
      const r = await http.get(u);
      if (r.status === 200 && r.json && typeof r.json === "object" && !Array.isArray(r.json)) {
        md = r.json as Md;
        mdUrl = u;
        if (i === 0) c.pass(`Found at ${u}`);
        else c.warn(`Only found at ${u}; MCP clients try the path-inserted URL first (${urls[0]})`);
        break;
      }
    }
    if (!md) c.fail(`No metadata at ${urls.join(", ")}`);
  }

  const str = (k: string) => (md && typeof md[k] === "string" ? (md[k] as string) : undefined);
  const list = (k: string) => (md && Array.isArray(md[k]) ? (md[k] as unknown[]).map(String) : undefined);
  const authorizeEndpoint = str("authorization_endpoint");
  const tokenEndpoint = str("token_endpoint");
  const issAdvertised = md?.authorization_response_iss_parameter_supported === true;

  if (md) {
    const c1 = check(
      "meta.issuer",
      "metadata",
      "Metadata issuer equals the issuer exactly",
      "RFC 8414 §3.3",
      "Set `issuer` to the exact issuer URL (no trailing slash difference).",
    );
    if (md.issuer === issuer) c1.pass(`issuer = ${issuer}`);
    else c1.fail(`issuer is ${JSON.stringify(md.issuer)}, expected ${issuer}`);

    const c2 = check(
      "meta.endpoints",
      "metadata",
      "Authorization and token endpoints are listed",
      "RFC 8414 §2",
      "List authorization_endpoint and token_endpoint as https URLs.",
    );
    const okUrl = (s?: string) => {
      const u = parseUrl(s);
      return !!u && (u.protocol === "https:" || isLoopback(u));
    };
    if (okUrl(authorizeEndpoint) && okUrl(tokenEndpoint)) c2.pass(`${authorizeEndpoint} · ${tokenEndpoint}`);
    else c2.fail(`authorization_endpoint=${authorizeEndpoint ?? "missing"} token_endpoint=${tokenEndpoint ?? "missing"}`);

    const c3 = check(
      "meta.response_type",
      "metadata",
      "response_type=code is supported",
      "RFC 8414 §2",
      'List "code" in response_types_supported.',
    );
    if (list("response_types_supported")?.includes("code")) c3.pass("code listed");
    else c3.fail(`response_types_supported = ${JSON.stringify(md.response_types_supported)}`);

    const c4 = check(
      "meta.pkce",
      "metadata",
      "PKCE S256 is advertised",
      "MCP authorization (PKCE); RFC 7636",
      'List ["S256"] in code_challenge_methods_supported; MCP clients refuse to sign in without it.',
    );
    const pk = list("code_challenge_methods_supported");
    if (!pk?.includes("S256")) c4.fail(`code_challenge_methods_supported = ${JSON.stringify(md.code_challenge_methods_supported)}`);
    else if (pk.includes("plain")) c4.warn("S256 listed, but plain is listed too; drop plain");
    else c4.pass("S256 listed");

    const c5 = check(
      "meta.cimd",
      "metadata",
      'Client ID Metadata Documents usable (CIMD + "none")',
      "MCP authorization 2026-07-28 (CIMD SHOULD)",
      'Set client_id_metadata_document_supported: true and list "none" in token_endpoint_auth_methods_supported.',
    );
    const cimd = md.client_id_metadata_document_supported === true;
    const none = list("token_endpoint_auth_methods_supported")?.includes("none") ?? false;
    if (cimd && none) c5.pass("CIMD supported and public clients allowed");
    else
      c5.warn(
        `client_id_metadata_document_supported=${String(md.client_id_metadata_document_supported)}, "none" ${none ? "" : "not "}listed: Claude falls back to Dynamic Client Registration (or cannot sign in)`,
      );

    const c6 = check(
      "meta.iss",
      "metadata",
      "Authorization responses carry iss",
      "RFC 9207",
      "Send iss on every authorization response and set authorization_response_iss_parameter_supported: true.",
    );
    if (issAdvertised) c6.pass("advertised");
    else c6.warn("not advertised: no mix-up protection, and ChatGPT uses per-connection client ids");

    const c7 = check(
      "meta.refresh",
      "metadata",
      "Refresh tokens are offered",
      "RFC 8414 §2",
      "List refresh_token in grant_types_supported.",
    );
    const gt = list("grant_types_supported");
    if (gt?.includes("authorization_code") && gt.includes("refresh_token")) c7.pass("authorization_code and refresh_token listed");
    else
      c7.warn(
        `grant_types_supported = ${JSON.stringify(md.grant_types_supported ?? null)}; without refresh tokens users must sign in again every hour`,
      );
  }

  // ── Protected resource ───────────────────────────────────────────────────
  {
    const prmUrl = wellKnown(o.resource, "oauth-protected-resource");
    const c = check(
      "rs.metadata",
      "metadata",
      "Protected resource metadata is published",
      "RFC 9728 §3",
      `Serve resource metadata at ${prmUrl}.`,
    );
    const r = await http.get(prmUrl);
    const prm = r.status === 200 && r.json && typeof r.json === "object" ? (r.json as Md) : undefined;
    if (!prm) c.fail(`GET ${prmUrl} → ${r.error ?? r.status}`);
    else {
      c.pass(`Found at ${prmUrl}`);
      const c2 = check(
        "rs.resource",
        "metadata",
        "Resource metadata names this exact resource",
        "RFC 9728 §3.3",
        "Set `resource` to the MCP server URL exactly as users enter it.",
      );
      if (prm.resource === o.resource) c2.pass(`resource = ${o.resource}`);
      else c2.fail(`resource is ${JSON.stringify(prm.resource)}, expected ${o.resource}`);
      const c3 = check(
        "rs.issuer_first",
        "metadata",
        "The issuer is the FIRST authorization server",
        "RFC 9728 §2; Claude uses only the first entry",
        "Put this issuer first in authorization_servers.",
      );
      const as = Array.isArray(prm.authorization_servers) ? prm.authorization_servers : [];
      if (as[0] === issuer) c3.pass("first entry is the issuer");
      else if (as.includes(issuer)) c3.fail(`issuer is listed but not first: ${JSON.stringify(as)}`);
      else c3.fail(`authorization_servers = ${JSON.stringify(prm.authorization_servers)}`);
      const c4 = check(
        "rs.offline_access",
        "metadata",
        "Resource does not advertise offline_access",
        "MCP authorization 2026-07-28",
        "Remove offline_access from scopes_supported in resource metadata.",
      );
      const sc = Array.isArray(prm.scopes_supported) ? prm.scopes_supported : [];
      if (sc.includes("offline_access")) c4.warn("offline_access is listed");
      else c4.pass("not listed");
    }
    const c5 = check(
      "rs.401",
      "metadata",
      "Resource answers 401 with resource_metadata",
      "RFC 9728 §5.1; MCP authorization",
      'Answer requests without a token with 401 and WWW-Authenticate: Bearer resource_metadata="…".',
    );
    const r2 = await http.request(o.resource, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json, text/event-stream" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
    });
    const www = r2.headers.get("www-authenticate") ?? "";
    if (r2.status === 401 && /resource_metadata=/.test(www)) c5.pass(`401 · ${www.slice(0, 120)}`);
    else if (r2.status === 401) c5.fail(`401 but WWW-Authenticate has no resource_metadata: ${www || "(none)"}`);
    else c5.fail(`answered ${r2.error ?? r2.status} without a token (clients need a 401 to start sign-in)`);
  }

  // ── CORS ─────────────────────────────────────────────────────────────────
  const ORIGIN = "https://browser-client.example";
  if (mdUrl) {
    const c = check(
      "cors.metadata",
      "cors",
      "Metadata can be read cross-origin",
      "MCP authorization (browser clients)",
      "Send Access-Control-Allow-Origin on metadata.",
    );
    const r = await http.get(mdUrl, { origin: ORIGIN });
    if (r.headers.get("access-control-allow-origin")) c.pass(`ACAO: ${r.headers.get("access-control-allow-origin")}`);
    else c.fail("no Access-Control-Allow-Origin");
  }
  if (tokenEndpoint) {
    const c = check(
      "cors.token",
      "cors",
      "Token endpoint allows cross-origin requests",
      "MCP authorization (browser clients)",
      "Answer OPTIONS preflight and POST with Access-Control-Allow-Origin.",
    );
    const r = await http.request(tokenEndpoint, {
      method: "OPTIONS",
      headers: { origin: ORIGIN, "access-control-request-method": "POST", "access-control-request-headers": "content-type" },
    });
    if (r.headers.get("access-control-allow-origin")) c.pass(`preflight ${r.status}`);
    else c.fail(`preflight ${r.error ?? r.status} without Access-Control-Allow-Origin`);
  }
  const jwksUri = str("jwks_uri");
  if (jwksUri) {
    const c = check("cors.jwks", "cors", "JWKS can be read cross-origin", "good practice", "Send Access-Control-Allow-Origin on the JWKS.");
    const r = await http.get(jwksUri, { origin: ORIGIN });
    if (r.headers.get("access-control-allow-origin")) c.pass("ACAO present");
    else c.warn(`no Access-Control-Allow-Origin (status ${r.error ?? r.status})`);
  }
  if (authorizeEndpoint) {
    const c = check(
      "cors.authorize",
      "cors",
      "Authorize endpoint is not a cross-origin API",
      "RFC 9700 §4.16 (clickjacking / framing)",
      "Do not send Access-Control-Allow-Origin on the authorize endpoint; it is for browser navigation only.",
    );
    const r = await http.get(`${authorizeEndpoint}?response_type=code`, { origin: ORIGIN });
    if (r.headers.get("access-control-allow-origin")) c.warn(`ACAO: ${r.headers.get("access-control-allow-origin")}`);
    else c.pass("no ACAO");
  }

  // ── Client ──────────────────────────────────────────────────────────────
  const registrationEndpoint = str("registration_endpoint");
  let clientId = o.clientId;
  let clientNote = "";
  if (!clientId && registrationEndpoint) {
    const r = await http.request(registrationEndpoint, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        client_name: "mcp-signin-check",
        redirect_uris: [redirectUri],
        token_endpoint_auth_method: "none",
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
      }),
    });
    const id = r.json && typeof r.json === "object" ? (r.json as Md).client_id : undefined;
    if ((r.status === 200 || r.status === 201) && typeof id === "string") clientId = id;
    else clientNote = `registration failed (${r.error ?? r.status})`;
  }
  const loginFn = await loadLogin(o.login);

  const clientAuth = (): { headers: Record<string, string>; body: Record<string, string> } =>
    o.clientSecret
      ? {
          headers: {
            authorization: `Basic ${Buffer.from(`${encodeURIComponent(clientId!)}:${encodeURIComponent(o.clientSecret)}`).toString("base64")}`,
          },
          body: {},
        }
      : { headers: {}, body: { client_id: clientId! } };
  const tokenCall = (p: Record<string, string | undefined>) => {
    const a = clientAuth();
    return http.post(tokenEndpoint!, form({ ...a.body, ...p }), { ...FORM, ...a.headers });
  };

  const authorizeUrl = (p: Record<string, string | undefined>) => `${authorizeEndpoint}?${form(p)}`;
  const baseParams = (challenge: string, state: string): Record<string, string | undefined> => ({
    response_type: "code",
    client_id: clientId,
    redirect_uri: redirectUri,
    code_challenge: challenge,
    code_challenge_method: "S256",
    resource: o.resource,
    scope: o.scope,
    state,
  });

  async function login(): Promise<LoginResult> {
    const { verifier, challenge } = pkce();
    const state = randomString(12);
    const url = authorizeUrl(baseParams(challenge, state));
    const r = await http.get(url);
    const loc = r.headers.get("location");
    let final: string | undefined;
    if (loc && sameTarget(new URL(loc, url).toString(), redirectUri)) final = new URL(loc, url).toString();
    else if (loginFn) {
      try {
        final = await loginFn({ authorizeUrl: url, redirectUri });
      } catch (e) {
        return { ok: false, reason: `login script failed: ${e instanceof Error ? e.message : String(e)}` };
      }
    } else {
      const where = parseUrl(loc ? new URL(loc, url).toString() : undefined);
      return {
        ok: false,
        reason: where
          ? `authorize sent the browser to ${where.origin}${where.pathname} (a login page); pass a login script (--login-script) or run the server with a test auto-approve login`
          : `authorize answered ${r.error ?? r.status} without a redirect`,
      };
    }
    const u = parseUrl(final);
    const code = u?.searchParams.get("code");
    if (!u || !code)
      return { ok: false, reason: `sign-in did not return a code (${u?.searchParams.get("error") ?? "no code in the final URL"})` };
    return { ok: true, code, verifier, state, final: u };
  }

  const exchange = (l: LoginOk, extra: Record<string, string | undefined> = {}) =>
    tokenCall({
      grant_type: "authorization_code",
      code: l.code,
      code_verifier: l.verifier,
      redirect_uri: redirectUri,
      resource: o.resource,
      ...extra,
    });
  const refresh = (rt: string) => tokenCall({ grant_type: "refresh_token", refresh_token: rt, resource: o.resource });
  const tokensOf = (r: Res): Tokens => (r.json && typeof r.json === "object" ? (r.json as Tokens) : {});

  const canAuthorize = !!(md && authorizeEndpoint && tokenEndpoint && clientId);
  const noClientReason = !md
    ? "no server metadata"
    : !clientId
      ? `no client: pass --client-id (and --redirect-uri) ${clientNote ? `· ${clientNote}` : ""}`.trim()
      : "authorize or token endpoint missing";

  // ── Authorize: redirect URI checks (no login needed) ─────────────────────
  type Kind = "code" | "error" | "elsewhere" | "page";
  const classify = (r: Res, url: string): { kind: Kind; loc?: URL } => {
    const raw = r.headers.get("location");
    if (!raw) return { kind: "page" };
    const loc = new URL(raw, url);
    if (sameTarget(loc.toString(), redirectUri)) return { kind: loc.searchParams.get("code") ? "code" : "error", loc };
    return { kind: "elsewhere", loc };
  };

  const AUTHZ_IDS = [
    "authz.redirect.suffix",
    "authz.redirect.subpath",
    "authz.redirect.query",
    "authz.redirect.fragment",
    "authz.redirect.lookalike",
    "authz.redirect.userinfo",
    "authz.redirect.scheme",
    "authz.redirect.port",
    "authz.pkce.missing",
    "authz.pkce.plain",
    "authz.pkce.malformed",
    "authz.iss.error",
    "authz.resource",
    "authz.scope",
  ];

  if (canAuthorize) {
    const R = redirectUri;
    const RU = new URL(R);
    const loop = isLoopback(RU);
    const withHost = (host: string) => `${RU.protocol}//${host}${RU.pathname}${RU.search}`;
    const variants: Array<[string, string, string]> = [
      ["suffix", `${R}x`, "a longer path (prefix match)"],
      ["subpath", `${R.replace(/\/$/, "")}/evil`, "an extra path segment"],
      ["query", `${R}${R.includes("?") ? "&" : "?"}next=${encodeURIComponent("https://evil.example")}`, "an added query"],
      ["fragment", `${R}#frag`, "a fragment"],
      ["lookalike", withHost(`${RU.hostname}.evil.example${RU.port ? `:${RU.port}` : ""}`), "a look-alike host"],
      ["userinfo", `${RU.protocol}//evil.example@${RU.host}${RU.pathname}${RU.search}`, "a user-info part"],
      ["scheme", `${RU.protocol === "https:" ? "http:" : "https:"}//${RU.host}${RU.pathname}${RU.search}`, "another scheme"],
    ];
    if (!loop) variants.push(["port", withHost(`${RU.hostname}:8443`), "another port"]);

    for (const [key, bad, what] of variants) {
      const c = check(
        `authz.redirect.${key}`,
        "authorize",
        `Refuses a redirect_uri with ${what}`,
        "RFC 9700 §4.1; OAuth 2.1 §2.3.1 (exact match)",
        "Compare redirect_uri with the registered value exactly (only the port may differ, and only for loopback).",
      );
      const { challenge } = pkce();
      const url = authorizeUrl({ ...baseParams(challenge, randomString(8)), redirect_uri: bad });
      const r = await http.get(url);
      const raw = r.headers.get("location");
      const loc = raw ? parseUrl(new URL(raw, url).toString()) : null;
      const b = new URL(bad);
      const hitsBad =
        !!loc &&
        (key === "fragment"
          ? raw!.includes("#frag")
          : loc.protocol === b.protocol &&
            loc.host === b.host &&
            loc.pathname === b.pathname &&
            loc.username === b.username &&
            (key !== "query" || loc.searchParams.has("next")));
      if (hitsBad) c.fail(`redirected to the unregistered ${bad} → ${raw!.slice(0, 160)}`);
      else if (loc && sameTarget(loc.toString(), R) && loc.searchParams.get("code"))
        c.fail(`issued a code for a request with redirect_uri ${bad}`);
      else c.pass(loc ? `no redirect to it (went to ${loc.origin}${loc.pathname})` : `refused with ${r.status}`);
    }
    {
      const c = check(
        "authz.redirect.port",
        "authorize",
        "Loopback redirect works on any port",
        "RFC 8252 §7.3",
        "For http://127.0.0.1, http://localhost and http://[::1] redirect URIs, ignore the port when matching.",
      );
      if (!loop) {
        /* added above as a refusal check */
      } else {
        const other = new URL(R);
        other.port = String(other.port === "54321" ? 54322 : 54321);
        const { challenge } = pkce();
        const url = authorizeUrl({ ...baseParams(challenge, randomString(8)), redirect_uri: other.toString() });
        const r = await http.get(url);
        const raw = r.headers.get("location");
        const loc = raw ? new URL(raw, url) : null;
        if (loc && !loc.searchParams.get("error")) c.pass(`accepted port ${other.port}`);
        else
          c.warn(`port ${other.port} refused (${loc?.searchParams.get("error") ?? r.status}): native clients pick a free port at run time`);
      }
    }

    // PKCE and request checks
    const probe = async (params: Record<string, string | undefined>) => {
      const state = randomString(8);
      const url = authorizeUrl({ ...params, state });
      const r = await http.get(url);
      return { ...classify(r, url), state, r };
    };
    const pk = pkce();
    const base = baseParams(pk.challenge, "x");

    const pkceCases: Array<[string, string, Record<string, string | undefined>]> = [
      ["missing", "Refuses a request without PKCE", { code_challenge: undefined, code_challenge_method: undefined }],
      ["plain", "Refuses code_challenge_method=plain", { code_challenge: pk.verifier, code_challenge_method: "plain" }],
      ["malformed", "Refuses a malformed S256 challenge", { code_challenge: "abc" }],
    ];
    let missingPkce: Awaited<ReturnType<typeof probe>> | undefined;
    for (const [key, title, over] of pkceCases) {
      const c = check(
        `authz.pkce.${key}`,
        "authorize",
        title,
        "OAuth 2.1 §4.1.1; MCP authorization (PKCE MUST)",
        "Require code_challenge with code_challenge_method=S256 and answer invalid_request otherwise.",
      );
      const p = await probe({ ...base, ...over });
      if (key === "missing") missingPkce = p;
      if (p.kind === "code") c.fail("a code was issued");
      else if (p.kind === "elsewhere") c.fail(`the request was accepted and sent to ${p.loc!.origin}${p.loc!.pathname}`);
      else if (p.kind === "page") c.warn(`refused with ${p.r.status} but not reported to the client's redirect_uri`);
      else {
        const e = p.loc!.searchParams.get("error");
        if (e === "invalid_request") c.pass("error=invalid_request");
        else c.warn(`refused with error=${e}; invalid_request is expected`);
      }
    }
    {
      const c = check(
        "authz.iss.error",
        "authorize",
        "Error redirects carry iss and state",
        "RFC 9207 §2; RFC 6749 §4.1.2.1",
        "Add iss (the issuer) and the client's state to every authorization error response.",
      );
      if (!missingPkce || missingPkce.kind !== "error") c.skip("no error redirect to inspect");
      else {
        const iss = missingPkce.loc!.searchParams.get("iss");
        const st = missingPkce.loc!.searchParams.get("state");
        if (st !== missingPkce.state) c.fail(`state not echoed (got ${st})`);
        else if (iss === issuer) c.pass("iss and state present");
        else if (iss) c.fail(`iss is ${iss}, expected ${issuer}`);
        else if (issAdvertised) c.fail("iss missing although metadata advertises it (ChatGPT requires iss on errors too)");
        else c.warn("iss missing");
      }
    }
    {
      const c = check(
        "authz.resource",
        "authorize",
        "Refuses an unknown resource",
        "RFC 8707 §2; MCP authorization",
        "Accept only the resources you serve and answer invalid_target otherwise.",
      );
      const p = await probe({ ...base, resource: UNKNOWN_RESOURCE });
      if (p.kind === "code") c.fail(`a code was issued for ${UNKNOWN_RESOURCE}`);
      else if (p.kind === "error" && p.loc!.searchParams.get("error") === "invalid_target") c.pass("error=invalid_target");
      else if (p.kind === "error") c.warn(`refused with error=${p.loc!.searchParams.get("error")}; invalid_target is expected`);
      else if (p.kind === "elsewhere") c.warn("accepted and sent to the login page; check the audience at token time");
      else c.warn(`refused with ${p.r.status} without telling the client`);
    }
    {
      const c = check(
        "authz.scope",
        "authorize",
        "Refuses an unknown scope",
        "RFC 6749 §4.1.2.1",
        "Answer invalid_scope for scopes you do not know.",
      );
      const p = await probe({ ...base, scope: "mcp-signin-check-unknown-scope" });
      if (p.kind === "error" && p.loc!.searchParams.get("error") === "invalid_scope") c.pass("error=invalid_scope");
      else if (p.kind === "error") c.warn(`refused with error=${p.loc!.searchParams.get("error")}`);
      else if (p.kind === "code") c.warn("a code was issued (the scope was ignored)");
      else if (p.kind === "elsewhere") c.warn("accepted and sent to the login page");
      else c.warn(`refused with ${p.r.status} without telling the client`);
    }
  } else {
    for (const id of AUTHZ_IDS) check(id, "authorize", id, "", "").skip(noClientReason);
  }

  // ── CIMD SSRF probes (no client needed) ──────────────────────────────────
  if (authorizeEndpoint) {
    const probes: Array<[string, string]> = [
      ["loopback-ip", "https://127.0.0.1/x.json"],
      ["private-ip", "https://10.0.0.1/c.json"],
      ["localhost", "https://localhost/c.json"],
      ["ipv6-loopback", "https://[::1]/c.json"],
      ["cloud-metadata", "https://169.254.169.254/latest/meta-data"],
      ["http", "http://example.com/c.json"],
      ["fragment", "https://example.com/c.json#frag"],
      ["userinfo", "https://user:pw@example.com/c.json"],
    ];
    for (const [key, id] of probes) {
      const c = check(
        `cimd.ssrf.${key}`,
        "cimd",
        `Refuses client_id ${id}`,
        "CIMD draft §3, §6 (SSRF); RFC 9700",
        "Fetch client metadata only from public https addresses (resolve DNS, refuse private ranges, pin the address, no redirects) and never redirect for an unverified client.",
      );
      const { challenge } = pkce();
      const url = `${authorizeEndpoint}?${form({ response_type: "code", client_id: id, redirect_uri: redirectUri, code_challenge: challenge, code_challenge_method: "S256", resource: o.resource, state: "s" })}`;
      const r = await http.get(url);
      const loc = r.headers.get("location");
      if (loc) c.fail(`redirected to ${new URL(loc, url).toString().slice(0, 160)}`);
      else if (r.ms > 5000) c.warn(`refused, but took ${r.ms} ms (did it try to connect?)`);
      else c.pass(`refused with ${r.error ?? r.status} in ${r.ms} ms`);
    }
  }

  // ── Login ───────────────────────────────────────────────────────────────
  let first: LoginResult = { ok: false, reason: noClientReason };
  if (canAuthorize) first = await login();
  const loginSkip = first.ok ? undefined : first.reason;

  const TOKEN_IDS: Array<[string, CheckArea]> = [
    ["authz.iss.success", "authorize"],
    ["authz.state", "authorize"],
    ["token.exchange", "token"],
    ["token.no_store", "token"],
    ["token.form_only", "token"],
    ["token.wrong_verifier", "token"],
    ["token.redirect_mismatch", "token"],
    ["token.resource_mismatch", "token"],
    ["token.code_once", "token"],
    ["token.code_reuse_revokes", "token"],
    ["token.code_expiry", "token"],
    ["refresh.rotation", "refresh"],
    ["refresh.retry", "refresh"],
    ["refresh.reuse_refused", "refresh"],
    ["refresh.family_revoked", "refresh"],
    ["audience.own", "audience"],
    ["audience.other", "audience"],
  ];

  if (!first.ok) {
    for (const [id, area] of TOKEN_IDS) check(id, area, id, "", "").skip(loginSkip!);
  } else {
    const l0 = first;
    {
      const c = check(
        "authz.iss.success",
        "authorize",
        "Successful sign-in carries iss",
        "RFC 9207 §2",
        "Add iss=<issuer> to the redirect with the code.",
      );
      const iss = l0.final.searchParams.get("iss");
      if (iss === issuer) c.pass("iss present");
      else if (iss) c.fail(`iss is ${iss}, expected ${issuer}`);
      else if (issAdvertised) c.fail("iss missing although metadata advertises it");
      else c.warn("iss missing (no mix-up protection)");
    }
    {
      const c = check("authz.state", "authorize", "state comes back unchanged", "RFC 6749 §4.1.2", "Return the client's state exactly.");
      if (l0.final.searchParams.get("state") === l0.state) c.pass("state echoed");
      else c.fail(`state is ${l0.final.searchParams.get("state")}, expected ${l0.state}`);
    }

    // Successful exchange
    const r0 = await exchange(l0);
    const t0Tokens = tokensOf(r0);
    {
      const c = check(
        "token.exchange",
        "token",
        "The code can be exchanged for tokens",
        "RFC 6749 §4.1.3",
        "Accept a form POST with grant_type, code, code_verifier, redirect_uri and client authentication.",
      );
      if (r0.status === 200 && t0Tokens.access_token)
        c.pass(`token_type=${t0Tokens.token_type ?? "?"}${t0Tokens.refresh_token ? " · refresh token issued" : " · no refresh token"}`);
      else c.fail(`${r0.error ?? r0.status} ${r0.text.slice(0, 160)}`);
    }
    {
      const c = check(
        "token.no_store",
        "token",
        "Token answers are never cached",
        "RFC 6749 §5.1",
        "Send Cache-Control: no-store on token responses.",
      );
      if (r0.status !== 200) c.skip("no successful token answer");
      else if (/no-store/i.test(r0.headers.get("cache-control") ?? "")) c.pass("Cache-Control: no-store");
      else c.fail(`Cache-Control: ${r0.headers.get("cache-control") ?? "(none)"}`);
    }

    const fresh = async (c: ReturnType<typeof check>): Promise<LoginOk | undefined> => {
      const l = await login();
      if (!l.ok) {
        c.skip(l.reason);
        return undefined;
      }
      return l;
    };

    {
      const c = check(
        "token.form_only",
        "token",
        "The token endpoint refuses JSON bodies",
        "RFC 6749 §3.2",
        "Accept only application/x-www-form-urlencoded.",
      );
      const l = await fresh(c);
      if (l) {
        const a = clientAuth();
        const r = await http.post(
          tokenEndpoint!,
          JSON.stringify({
            ...a.body,
            grant_type: "authorization_code",
            code: l.code,
            code_verifier: l.verifier,
            redirect_uri: redirectUri,
          }),
          { "content-type": "application/json", ...a.headers },
        );
        if (r.status === 200) c.fail("a JSON body was accepted");
        else c.pass(`refused with ${r.status}${errorOf(r) ? ` ${errorOf(r)}` : ""}`);
      }
    }
    {
      const c = check(
        "token.wrong_verifier",
        "token",
        "A wrong PKCE verifier is refused",
        "RFC 7636 §4.6",
        "Compare BASE64URL(SHA256(code_verifier)) with the stored challenge.",
      );
      const l = await fresh(c);
      if (l) {
        const r = await exchange(l, { code_verifier: randomString(32) });
        if (r.status === 200) c.fail("tokens issued with the wrong verifier");
        else if (errorOf(r) === "invalid_grant") c.pass("invalid_grant");
        else c.warn(`refused with ${r.status} ${errorOf(r) ?? ""}; invalid_grant is expected`);
      }
    }
    {
      const c = check(
        "token.redirect_mismatch",
        "token",
        "A different redirect_uri at the token step is refused",
        "RFC 6749 §4.1.3",
        "Require the token request's redirect_uri to equal the one in the authorization request.",
      );
      const l = await fresh(c);
      if (l) {
        const ru = new URL(redirectUri);
        let other: string;
        if (isLoopback(ru)) {
          ru.port = ru.port === "54999" ? "54998" : "54999";
          other = ru.toString();
        } else other = `${redirectUri}x`;
        const r = await exchange(l, { redirect_uri: other });
        if (r.status === 200) c.fail(`tokens issued for redirect_uri ${other}`);
        else c.pass(`refused with ${r.status} ${errorOf(r) ?? ""}`);
      }
    }
    {
      const c = check(
        "token.resource_mismatch",
        "token",
        "A different resource at the token step is refused",
        "RFC 8707 §2.2",
        "Refuse a token request whose resource differs from the authorization request (invalid_target).",
      );
      const l = await fresh(c);
      if (l) {
        const r = await exchange(l, { resource: UNKNOWN_RESOURCE });
        if (r.status === 200) c.fail(`tokens issued for ${UNKNOWN_RESOURCE}`);
        else if (["invalid_target", "invalid_grant"].includes(errorOf(r) ?? "")) c.pass(errorOf(r)!);
        else c.warn(`refused with ${r.status} ${errorOf(r) ?? ""}`);
      }
    }
    {
      const c1 = check(
        "token.code_once",
        "token",
        "A code works only once",
        "RFC 6749 §4.1.2; OAuth 2.1 §4.1.3",
        "Mark codes used atomically; refuse a second use.",
      );
      const c2 = check(
        "token.code_reuse_revokes",
        "token",
        "Reusing a code revokes the tokens it produced",
        "RFC 9700 §4.5; OAuth 2.1 §4.1.3",
        "When a used code comes back, revoke the refresh tokens issued from it.",
      );
      const l = await login();
      if (!l.ok) {
        c1.skip(l.reason);
        c2.skip(l.reason);
      } else {
        const a = await exchange(l);
        const ta = tokensOf(a);
        if (a.status !== 200) {
          c1.skip(`first exchange failed (${a.status})`);
          c2.skip("first exchange failed");
        } else {
          const b = await exchange(l);
          if (b.status === 200) c1.fail("the same code gave tokens twice");
          else c1.pass(`second use refused (${b.status} ${errorOf(b) ?? ""})`);
          if (!ta.refresh_token) c2.skip("no refresh token to test with");
          else {
            const rr = await refresh(ta.refresh_token);
            if (rr.status === 200) c2.fail("the refresh token from the first exchange still works after the code was reused");
            else c2.pass("refresh token revoked");
          }
        }
      }
    }
    {
      const c = check(
        "token.code_expiry",
        "token",
        "Codes expire quickly",
        "RFC 6749 §4.1.2 (max 10 minutes; 60 s recommended)",
        "Expire authorization codes after about 60 seconds.",
      );
      if (!o.slow) c.skip("run with --slow to wait 65 seconds");
      else {
        const l = await fresh(c);
        if (l) {
          await new Promise((ok) => setTimeout(ok, 65_000));
          const r = await exchange(l);
          if (r.status === 200) c.warn("a 65-second-old code still worked");
          else c.pass(`refused after 65 s (${errorOf(r) ?? r.status})`);
        }
      }
    }

    // Refresh
    {
      const rot = check(
        "refresh.rotation",
        "refresh",
        "Refresh tokens rotate",
        "OAuth 2.1 §4.3.1; MCP authorization (public clients)",
        "Issue a new refresh token on every refresh and mark the old one used.",
      );
      const retry = check(
        "refresh.retry",
        "refresh",
        "An old refresh token used again right away",
        "RFC 9700 §4.14.2",
        "Either refuse it (invalid_grant, revoking the family) or, within a few seconds, return the same new tokens.",
      );
      const l = await login();
      const t = l.ok ? tokensOf(await exchange(l)) : {};
      if (!l.ok) {
        rot.skip(l.reason);
        retry.skip(l.reason);
      } else if (!t.refresh_token) {
        rot.warn("no refresh token issued");
        retry.skip("no refresh token issued");
      } else {
        const r1 = await refresh(t.refresh_token);
        const n1 = tokensOf(r1).refresh_token;
        if (r1.status !== 200) {
          rot.fail(`refresh failed: ${r1.status} ${errorOf(r1) ?? ""}`);
          retry.skip("refresh failed");
        } else if (!n1 || n1 === t.refresh_token) {
          rot.fail(n1 ? "the same refresh token came back (no rotation)" : "no new refresh token in the answer");
          retry.skip("no rotation");
        } else {
          rot.pass("a new refresh token was issued");
          const r2 = await refresh(t.refresh_token);
          const n2 = tokensOf(r2).refresh_token;
          if (r2.status === 200 && n2 === n1) retry.pass("retry window: the same new token came back");
          else if (r2.status !== 200 && errorOf(r2) === "invalid_grant") retry.pass("strict: reuse refused with invalid_grant");
          else if (r2.status === 200) retry.warn("the old token gave a different new token (reuse not detected)");
          else retry.warn(`refused with ${r2.status} ${errorOf(r2) ?? ""}; invalid_grant is expected`);
        }
      }
    }
    {
      const reuse = check(
        "refresh.reuse_refused",
        "refresh",
        "A refresh token is refused once its successor was used",
        "RFC 9700 §4.14.2; OAuth 2.1 §4.3.1",
        "Refuse used refresh tokens with invalid_grant.",
      );
      const fam = check(
        "refresh.family_revoked",
        "refresh",
        "Reuse revokes the whole family",
        "RFC 9700 §4.14.2",
        "When a used refresh token comes back, revoke every token descended from the same sign-in.",
      );
      const l = await login();
      const t = l.ok ? tokensOf(await exchange(l)) : {};
      if (!l.ok || !t.refresh_token) {
        const why = l.ok ? "no refresh token issued" : l.reason;
        reuse.skip(why);
        fam.skip(why);
      } else {
        const n1 = tokensOf(await refresh(t.refresh_token)).refresh_token;
        const n2 = n1 && n1 !== t.refresh_token ? tokensOf(await refresh(n1)).refresh_token : undefined;
        if (!n1 || n1 === t.refresh_token || !n2) {
          reuse.skip("refresh tokens do not rotate");
          fam.skip("refresh tokens do not rotate");
        } else {
          const old = await refresh(t.refresh_token);
          if (old.status === 200) reuse.fail("a used refresh token worked again");
          else reuse.pass(`refused (${errorOf(old) ?? old.status})`);
          const latest = await refresh(n2);
          if (latest.status === 200) fam.fail("the newest token in the family still works after reuse was detected");
          else fam.pass("family revoked");
        }
      }
    }

    // Audience
    {
      const own = check(
        "audience.own",
        "audience",
        "The token works at its own resource",
        "RFC 8707",
        "Accept tokens whose audience is this resource.",
      );
      const other = check(
        "audience.other",
        "audience",
        "The token is refused at another resource",
        "RFC 8707; MCP authorization (audience MUST be checked)",
        "Check that the token's audience is exactly this resource.",
      );
      const at = t0Tokens.access_token;
      if (!at) {
        own.skip("no access token");
        other.skip("no access token");
      } else {
        const init = (bearer: string): RequestInit => ({
          method: "POST",
          headers: { authorization: `Bearer ${bearer}`, "content-type": "application/json", accept: "application/json, text/event-stream" },
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
        });
        const r = await http.request(o.resource, init(at));
        if (r.status === 401 || r.status === 403) own.warn(`answered ${r.status} for a fresh token`);
        else own.pass(`answered ${r.error ?? r.status}`);
        if (!o.resourceB) other.skip("pass --resource-b <url of another resource on this issuer>");
        else {
          const rb = await http.request(o.resourceB, init(at));
          if (rb.status === 401) other.pass("401 at the other resource");
          else if (rb.status >= 200 && rb.status < 300) other.fail(`the other resource accepted the token (${rb.status})`);
          else other.warn(`answered ${rb.error ?? rb.status}; 401 is expected`);
        }
      }
    }
  }

  // ── Dynamic Client Registration ──────────────────────────────────────────
  if (o.dcr || registrationEndpoint) {
    const ids: Array<[string, string]> = [
      ["dcr.javascript", "Refuses a javascript: redirect URI"],
      ["dcr.http", "Refuses an http redirect URI that is not loopback"],
      ["dcr.valid", "Registers a valid public client"],
    ];
    if (!registrationEndpoint) {
      for (const [id, title] of ids)
        check(id, "dcr", title, "RFC 7591", "List registration_endpoint in metadata.").fail("no registration_endpoint in metadata");
    } else {
      const reg = (uris: string[]) =>
        http.request(registrationEndpoint, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ client_name: "mcp-signin-check", redirect_uris: uris, token_endpoint_auth_method: "none" }),
        });
      for (const [key, uri] of [
        ["javascript", "javascript:alert(1)"],
        ["http", "http://evil.example/cb"],
      ] as const) {
        const c = check(
          `dcr.${key}`,
          "dcr",
          ids.find((x) => x[0] === `dcr.${key}`)![1],
          "RFC 7591 §5; OAuth 2.1 §2.3.1",
          "Accept only https redirect URIs (or http on loopback).",
        );
        const r = await reg([uri]);
        if (r.status >= 200 && r.status < 300) c.fail(`registered ${uri}`);
        else c.pass(`refused with ${r.error ?? r.status} ${errorOf(r) ?? ""}`.trim());
      }
      const c = check(
        "dcr.valid",
        "dcr",
        "Registers a valid public client",
        "RFC 7591 §3.2.1",
        "Return 201 with client_id for valid metadata.",
      );
      const r = await reg([redirectUri]);
      const id = r.json && typeof r.json === "object" ? (r.json as Md).client_id : undefined;
      if ((r.status === 201 || r.status === 200) && typeof id === "string") c.pass(`client_id ${id.slice(0, 24)}…`);
      else c.fail(`${r.error ?? r.status} ${r.text.slice(0, 120)}`);
    }
  }

  const counts: Record<CheckStatus, number> = { pass: 0, fail: 0, warn: 0, skip: 0 };
  for (const r of results) counts[r.status]++;
  return {
    issuer,
    resource: o.resource,
    startedAt: new Date(t0).toISOString(),
    durationMs: Date.now() - t0,
    results,
    counts,
    ok: counts.fail === 0,
  };
}

/** Plain-text table for terminals. */
export function formatReport(report: CheckReport): string {
  const tag: Record<CheckStatus, string> = { pass: "PASS", fail: "FAIL", warn: "WARN", skip: "SKIP" };
  const lines: string[] = [`MCP sign-in check · ${report.issuer} · resource ${report.resource}`, ""];
  let area = "";
  for (const r of report.results) {
    if (r.area !== area) {
      area = r.area;
      lines.push(`── ${area} ${"─".repeat(Math.max(0, 60 - area.length))}`);
    }
    lines.push(`${tag[r.status]}  ${r.title}`);
    lines.push(`      ${r.detail}`);
    if ((r.status === "fail" || r.status === "warn") && r.fix) lines.push(`      fix: ${r.fix}${r.rfc ? ` (${r.rfc})` : ""}`);
  }
  const c = report.counts;
  lines.push("", `${c.pass} passed · ${c.fail} failed · ${c.warn} warnings · ${c.skip} skipped · ${report.durationMs} ms`);
  return lines.join("\n");
}
