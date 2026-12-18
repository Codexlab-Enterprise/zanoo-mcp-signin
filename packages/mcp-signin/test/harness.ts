import { decodeJwt, decodeProtectedHeader } from "jose";
import {
  createAuthServer,
  generateSigningKey,
  memoryStore,
  CimdError,
  type AuthServerOptions,
  type CimdFetcher,
  type SigninEvent,
} from "../src/index.js";
import { randomToken, sha256 } from "../src/crypto.js";

export const ISSUER = "https://auth.example.com/oauth";
export const RESOURCE = "https://mcp.example.com/mcp";
export const CONSENT = "https://app.example.com/connect";
export const IP = "203.0.113.9";
export const CHATGPT = "https://chatgpt.com/oauth/client.json";

export const chatgptDoc = {
  client_id: CHATGPT,
  client_name: "ChatGPT",
  client_uri: "https://chatgpt.com/",
  redirect_uris: ["https://chatgpt.com/connector_platform_oauth_redirect"],
  token_endpoint_auth_method: "private_key_jwt",
  token_endpoint_auth_methods_supported: ["none", "private_key_jwt"],
  grant_types: ["authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:jwt-bearer"],
  response_types: ["code"],
};

export async function setup(over: Partial<AuthServerOptions> = {}) {
  const key = await generateSigningKey();
  const clock = { t: Date.UTC(2026, 11, 19, 10, 0, 0) };
  const events: SigninEvent[] = [];
  const docs = new Map<string, unknown>([[CHATGPT, chatgptDoc]]);
  const fetchCalls: string[] = [];
  const fetchFail = { on: false };
  const fetcher: CimdFetcher = async (url) => {
    fetchCalls.push(url.toString());
    if (fetchFail.on) throw new CimdError("timeout", "simulated outage");
    const d = docs.get(url.toString());
    if (!d) throw new CimdError("bad_status", "Client metadata URL answered 404");
    return { body: structuredClone(d), maxAgeSeconds: 600 };
  };
  const auth = await createAuthServer({
    issuer: ISSUER,
    resources: [{ uri: RESOURCE, scopes: ["read", "write"], defaultScopes: ["read"] }],
    keys: { signing: key },
    store: memoryStore(),
    interaction: { url: CONSENT },
    clients: {
      cimd: { fetcher },
      static: [
        { clientId: "local-app", redirectUris: ["http://127.0.0.1/callback", "https://app.example.com/cb"] },
        { clientId: "server-app", redirectUris: ["https://server.example.com/cb"], secret: "s".repeat(40) },
        {
          clientId: "post-app",
          redirectUris: ["https://post.example.com/cb"],
          secret: "p".repeat(40),
          tokenEndpointAuthMethod: "client_secret_post",
        },
      ],
    },
    hooks: {
      onEvent: (e) => void events.push(e),
      onWarning: () => {},
      onError: (e) => {
        throw e;
      },
    },
    now: () => clock.t,
    ...over,
  });

  const call = async (path: string, init?: RequestInit) => {
    const res = await auth.handle(new Request(`https://auth.example.com${path}`, init), { ip: IP });
    if (!res) throw new Error(`kit did not handle ${path}`);
    return res;
  };
  const form = (body: Record<string, string>, headers: Record<string, string> = {}): RequestInit => ({
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", ...headers },
    body: new URLSearchParams(body).toString(),
  });

  async function pkce() {
    const verifier = randomToken(32);
    return { verifier, challenge: await sha256(verifier) };
  }

  /** Runs authorize and returns the interaction id. */
  async function authorize(p: Record<string, string> = {}) {
    const { verifier, challenge } = await pkce();
    const params = new URLSearchParams({
      response_type: "code",
      client_id: "local-app",
      redirect_uri: "http://127.0.0.1:53111/callback",
      code_challenge: challenge,
      code_challenge_method: "S256",
      resource: RESOURCE,
      scope: "read write",
      state: "st-1",
      ...p,
    });
    const res = await call(`/oauth/authorize?${params}`);
    const loc = res.headers.get("location");
    const interaction = loc && loc.startsWith(CONSENT) ? new URL(loc).searchParams.get("interaction") : null;
    return { res, loc, interaction, verifier, challenge, params };
  }

  /** Full sign-in up to the code. */
  async function signIn(
    p: Record<string, string> = {},
    approve: { subject?: string; scopes?: string[]; claims?: Record<string, unknown> } = {},
  ) {
    const a = await authorize(p);
    if (!a.interaction) throw new Error(`authorize did not reach consent: ${a.res.status} ${a.loc}`);
    const { redirectTo } = await auth.interactions.approve(a.interaction, { subject: "user-1", ...approve });
    const u = new URL(redirectTo);
    return {
      ...a,
      redirectTo,
      code: u.searchParams.get("code")!,
      redirectUri: a.params.get("redirect_uri")!,
      clientId: a.params.get("client_id")!,
    };
  }

  async function exchange(
    s: { code: string; verifier: string; redirectUri: string; clientId: string },
    extra: Record<string, string> = {},
    headers: Record<string, string> = {},
  ) {
    return call(
      "/oauth/token",
      form(
        {
          grant_type: "authorization_code",
          code: s.code,
          code_verifier: s.verifier,
          redirect_uri: s.redirectUri,
          client_id: s.clientId,
          ...extra,
        },
        headers,
      ),
    );
  }

  async function tokens(p: Record<string, string> = {}, approve: Parameters<typeof signIn>[1] = {}) {
    const s = await signIn(p, approve);
    const res = await exchange(s);
    const body = (await res.json()) as {
      access_token: string;
      refresh_token: string;
      scope: string;
      expires_in: number;
      token_type: string;
    };
    if (res.status !== 200) throw new Error(`exchange failed: ${JSON.stringify(body)}`);
    return { ...s, ...body };
  }

  const refresh = (refreshToken: string, clientId = "local-app", extra: Record<string, string> = {}) =>
    call("/oauth/token", form({ grant_type: "refresh_token", refresh_token: refreshToken, client_id: clientId, ...extra }));

  return {
    auth,
    key,
    clock,
    tick: (ms: number) => (clock.t += ms),
    events,
    docs,
    fetchCalls,
    fetchFail,
    call,
    form,
    pkce,
    authorize,
    signIn,
    exchange,
    tokens,
    refresh,
    decode: (t: string) => ({ header: decodeProtectedHeader(t), claims: decodeJwt(t) }),
  };
}

export type Harness = Awaited<ReturnType<typeof setup>>;
