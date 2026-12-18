# Threat model

This is the security checklist for `@zanoo/mcp-signin`. Each row names an attack, the rule that stops it, where the code is, and the test that proves it. CI runs `pnpm threats:check`, which fails if a row lists a test id that no test file contains, or a row has no test at all.

Sources:

- RFC 9700 (OAuth 2.0 Security Best Current Practice)
- the MCP authorization spec (revision 2026-07-28)
- RFC 6749 (OAuth 2.0)
- RFC 7636 (PKCE)
- RFC 8252 (native apps and loopback redirects)
- RFC 8707 (resource indicators)
- RFC 9207 (the `iss` parameter)
- RFC 9728 (protected resource metadata)
- the CIMD draft (OAuth Client ID Metadata Documents)

## What we protect

- **Access to a user's data.** Access tokens and refresh tokens must reach only the app the user approved, for only the server they approved it for.
- **The server's network.** A client metadata download must never let a stranger make the sign-in server call internal addresses.
- **Users' trust in the consent screen.** The user must see who is really asking.

## Who attacks

1. **A malicious website or app** that tricks a user into starting a sign-in.
2. **Someone who can read or replay a code or token**, from browser history, logs, a proxy or a leaked device.
3. **A malicious "client"** that publishes a metadata document, or registers through DCR.
4. **A malicious MCP server** that receives a token meant for someone else and replays it elsewhere.

## Rules

| #   | Attack                                                    | Rule                                                                                                                                                                                                    | Code                                                                        | Test                                                       |
| --- | --------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------- | ---------------------------------------------------------- |
| 1   | Open redirect / code theft via an attacker's redirect URI | `redirect_uri` must **exactly** equal a registered one (loopback: port ignored only). Bad client or redirect gets an error **page**, never a redirect.                                                  | `src/server/authorize.ts`, `src/urls.ts`                                    | T-AUTHZ-1, T-AUTHZ-2, T-AUTHZ-3, T-FUZZ-1                  |
| 2   | Code interception                                         | PKCE required, **S256 only**; challenge format checked; verifier checked in constant time                                                                                                               | `src/server/authorize.ts`, `src/crypto.ts`, `src/server/token.ts`           | T-AUTHZ-4, T-AUTHZ-5, T-TOK-3, T-FUZZ-4                    |
| 3   | Mix-up attacks (a client talking to several servers)      | `iss` added to every authorization response, success or error (RFC 9207); advertised in metadata                                                                                                        | `src/server/authorize.ts`                                                   | T-AUTHZ-4, T-META-1                                        |
| 4   | Code replay                                               | Codes are single use (atomic consume). A second use revokes the tokens issued from the first (RFC 9700 §4.5). Codes live 60 s.                                                                          | `src/server/token.ts`, store `codes.consume`                                | T-TOK-4, T-TOK-5                                           |
| 5   | Code used by another client or with another redirect      | Code bound to client, exact redirect URI and resource                                                                                                                                                   | `src/server/token.ts`                                                       | T-TOK-6                                                    |
| 6   | Token sent to the wrong server (confused deputy)          | `resource` required/checked at authorize and token; `aud` is exactly the resource; the resource helper **always** checks it and refuses audience lists                                                  | `src/server/authorize.ts`, `src/resource/index.ts`                          | T-AUTHZ-6, T-RS-3, T-RS-4                                  |
| 7   | Refresh token theft                                       | Rotation on every use; reuse revokes the whole family; the retry window returns the same successor only while it is unused, sealed with a key only the old token's holder can derive                    | `src/server/token.ts`, `src/crypto.ts`                                      | T-REF-1, T-REF-2, T-REF-3, T-REF-4, T-REF-5                |
| 8   | Refresh token used by another client                      | Bound to its client; a wrong client does not burn it                                                                                                                                                    | `src/server/token.ts`                                                       | T-REF-6                                                    |
| 9   | Long-lived stolen sessions                                | Refresh life (30 d sliding) and a hard family end (90 d); revoked grants stop refresh                                                                                                                   | `src/server/token.ts`                                                       | T-REF-7                                                    |
| 10  | Weak client authentication                                | Confidential clients must use their registered method; secrets stored as SHA-256 and compared in constant time; public clients may not send secrets                                                     | `src/server/context.ts`                                                     | T-CLI-1                                                    |
| 11  | SSRF through client metadata URLs                         | https, default port, no credentials/query/fragment/dot segments; DNS resolved once, **every** address must be public; connect to the checked address (pinning); no redirects; 3 s, 5 KB caps; JSON only | `src/cimd/*`                                                                | T-CIMD-1, T-SSRF-1, T-SSRF-2, T-SSRF-3, T-FUZZ-2, T-FUZZ-3 |
| 12  | Forged or swapped client metadata                         | Document's `client_id` must equal its URL; redirect URIs validated; must allow `none`; invalid documents never cached; consent page shows the URL's host, not just the self-chosen name                 | `src/cimd/index.ts`, `src/server/authorize.ts`                              | T-CIMD-2, T-CIMD-3, T-FUZZ-2                               |
| 13  | Consent replay / double approval                          | Interaction ids are random 256-bit, stored hashed, single use, expire in 5 min; approve validates before consuming                                                                                      | `src/server/authorize.ts`                                                   | T-INT-1, T-INT-2, T-INT-3                                  |
| 14  | Privilege escalation via claims                           | Extra claims cannot use reserved names (`sub`, `aud`, `scope`, …); approved scopes must be a subset of requested; size capped                                                                           | `src/server/authorize.ts`                                                   | T-INT-2                                                    |
| 15  | Tokens in URLs and logs                                   | Resource helper refuses `access_token` in the query; responses carry `no-store` and `Referrer-Policy: no-referrer`; events never contain tokens, codes, secrets or raw IPs                              | `src/resource/index.ts`, `src/http.ts`, `src/server/context.ts`             | T-RS-6, T-TOK-1, T-EVT-1                                   |
| 16  | Clickjacking the error and consent pages                  | Error page sends `frame-ancestors 'none'` and `X-Frame-Options: DENY` (your consent page must too; see the examples)                                                                                    | `src/http.ts`                                                               | T-AUTHZ-1                                                  |
| 17  | Brute force and floods                                    | Rate limits on authorize, token, revoke, register, introspect, metadata downloads per host and overall                                                                                                  | `src/server/context.ts`                                                     | T-RL-1, T-CIMD-3                                           |
| 18  | Missing sign-in challenge                                 | Resource answers 401 with `resource_metadata` (and 403 `insufficient_scope` with the needed scopes)                                                                                                     | `src/resource/index.ts`                                                     | T-RS-2, T-RS-5                                             |
| 19  | Algorithm confusion                                       | Only EC P-256, RSA ≥ 2048 or Ed25519 signing keys; no shared-secret keys; `typ: at+jwt` required; `alg: none` refused                                                                                   | `src/tokens/keys.ts`, `src/resource/index.ts`                               | T-RS-4                                                     |
| 20  | Test shortcuts left on in production                      | `testing.autoApprove` refused when `NODE_ENV=production`                                                                                                                                                | `src/server/context.ts`                                                     | T-CONF-1                                                   |
| 21  | Cross-site requests to the authorize page                 | No CORS on authorize; CORS (no credentials) only on token, metadata, JWKS, revoke, register, introspect                                                                                                 | `src/server/index.ts`, `src/http.ts`                                        | T-ADP-2, T-META-1                                          |
| 22  | Body parsing differences between frameworks               | Adapters hand the raw body to the kit; repeated parameters are refused even after an Express parser ran                                                                                                 | `src/adapters/*`, `src/http.ts`                                             | T-ADP-1, T-ADP-2, T-ADP-3, T-FUZZ-4                        |
| 23  | The kit eating the host app's requests                    | `auth.handle` and `rs.handleMetadata` carry their `paths`; the Express and node:http adapters pass every other request through without reading its body or applying the kit's 64 KB cap                 | `src/adapters/shared.ts`, `src/adapters/express.ts`, `src/adapters/node.ts` | T-ADP-4                                                    |

## What the kit does NOT protect (your part)

- **Your login.** The kit trusts whoever your backend says approved. Check the logged-in user before calling `interactions.approve`.
- **Your consent page.** Show the client's host and the scopes, and send anti-framing headers. The examples do this.
- **Instant revocation of access tokens.** Access tokens are JWTs and stay valid until they expire (default 1 h). Use `isRevoked` on the resource side, or introspection, if you need instant cut-off.
- **Your signing key.** Keep it in a secret store. Rotate it with `keys.previous`.
- **IP addresses behind proxies.** Pass the real client IP from your framework's trusted-proxy settings, or rate limits will lump everyone together.
- **Runtimes without DNS pinning.** On Workers, the fetch-based metadata downloader can't pin DNS. Turn on `global_fetch_strictly_public`.
